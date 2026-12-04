//! Sign: electronic signatures with an audit trail.
//!
//! * `SignRequest` (numbered document): a PDF, its signers (sequential routing orders or
//!   parallel) and fields placed per signer role. Actions `send`, `remind`, `resend`, `void` and
//!   `verify`; `SignTemplate.create_request` makes one from a reusable template.
//! * Signers act through public, token-authenticated endpoints (`site.rs`): view the PDF with
//!   their own fields, sign (drawn PNG or typed), or decline. Links are HMAC tokens under a key
//!   in Sign Settings; access codes are Argon2id hashes.
//! * `SignEvent` is the append-only, hash-chained audit trail.
//! * When the last signer signs, `seal.rs` stamps every value onto the original pages, appends an
//!   audit certificate as an incremental update and stores the sealed PDF with its SHA-256.
//! * Links and copies are emailed with the workspace's own wording (message templates) through the server's mailer;
//!   without one, actions return copyable links and people get in-app notifications.

mod bulk;
mod document;
mod envelope;
mod event;
mod keys;
mod notice;
mod pades;
mod payments;
mod pdf;
mod provider;
mod reports;
mod request;
mod seal;
mod seal_key;
mod settings;
mod signature;
mod signing;
mod site;
mod template;
mod token;
mod tsa;
mod upkeep;

use chrono::{DateTime, NaiveDate, NaiveTime, SecondsFormat, TimeZone, Utc};
use ferrum_domain::reports::ReportSource;
use ferrum_kernel::{Ctx, Doc, Error, HookRegistry, Kernel, Result};
use serde_json::Value;
use std::sync::Arc;
use uuid::Uuid;

include!(concat!(env!("OUT_DIR"), "/packages.rs"));
include!(concat!(env!("OUT_DIR"), "/ui.rs"));

/// This app's manifest (`app.yaml`).
pub const MANIFEST: &str = include_str!("../app.yaml");

/// The manifest of the connector app with Payments (`connectors/payments/app.yaml`): its package is `sign_payments`, its
/// code this crate's (`payments.rs`). It ships with Sign.
pub const PAYMENTS_CONNECTOR_MANIFEST: &str = include_str!("../connectors/payments/app.yaml");

/// This app's metadata packages, embedded at build time.
pub fn packages() -> std::result::Result<Vec<ferrum_meta::Package>, ferrum_meta::MetaError> {
    ferrum_meta::catalog::load_embedded(EMBEDDED)
}

/// Registers this app's document hooks and its public signing endpoints.
/// Call it inside the platform's registration of the app, `hooks.app("sign", …)`: it takes its own vault handle
/// there, which reads its secret fields (`keys.rs`).
pub fn register(hooks: &mut HookRegistry) {
    let site: Arc<dyn ferrum_kernel::Site> = Arc::new(site::SignSite);
    keys::remember(&site, hooks.vault());
    hooks
        .register("SignSettings", Arc::new(settings::SettingsHook))
        .register("SignTemplate", Arc::new(template::TemplateHook))
        .register("SignRequest", Arc::new(request::RequestHook))
        .register("SignBulkSend", Arc::new(bulk::BulkHook))
        .register("SignEvent", Arc::new(event::EventHook))
        // Payments' events about payments at signing (the sink itself looks only where the connector is installed).
        .add_event_sink(Arc::new(payments::PaymentEvents))
        .add_site("sign", site);
    hooks.scoped(&[payments::PACKAGE.to_string()], |h| {
        h.register("SignRequest", Arc::new(payments::PaymentHook));
    });
}

/// The SHA-256 of the workspace's seal certificate, made if this is the first use; none when the workspace chose no seal.
/// For checking from outside that one key serves every seal (tests, the operator).
#[doc(hidden)]
pub async fn workspace_seal(k: &Kernel, tenant: uuid::Uuid) -> ferrum_kernel::Result<Option<String>> {
    let mut tx = k.db.tenant_tx(tenant).await?;
    let found = seal_key::load(k, &mut tx, tenant).await?;
    tx.commit().await?;
    found.map(|s| s.certificate_sha256()).transpose()
}

/// A seal key (PKCS#8 PEM, P-384 or P-256) and a self-signed certificate for it, as Set Seal takes them. For tests.
#[doc(hidden)]
pub fn made_seal(p384: bool) -> (String, String) {
    use x509_cert::der::EncodePem;
    let key = if p384 {
        seal_key::Key::P384(p384::ecdsa::SigningKey::random(&mut p384::elliptic_curve::rand_core::OsRng))
    } else {
        seal_key::Key::P256(p256::ecdsa::SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng))
    };
    let cert = seal_key::self_signed(&key, "Made").expect("a certificate");
    (key.pem().expect("a key"), cert.to_pem(x509_cert::der::pem::LineEnding::LF).expect("a certificate"))
}

/// A certificate authority for tests: its key (PKCS#8 PEM) and self-signed certificate (PEM), to stand as a trust service's
/// anchor.
#[doc(hidden)]
pub fn made_authority() -> (String, String) {
    use x509_cert::der::EncodePem;
    let key = seal_key::Key::P256(p256::ecdsa::SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng));
    let cert = seal_key::issue(&key, "Test Trust Anchor", None, true, None).expect("a certificate");
    (key.pem().expect("a key"), cert.to_pem(x509_cert::der::pem::LineEnding::LF).expect("a certificate"))
}

/// A signer's key (PKCS#8 PEM) and certificate (PEM) issued by the authority `(key, certificate)` of [`made_authority`],
/// naming `name` with `email` as its alternative name. For tests.
#[doc(hidden)]
pub fn made_signer(authority: &(String, String), name: &str, email: &str) -> (String, String) {
    use x509_cert::der::{DecodePem, EncodePem};
    let ca_key = seal_key::Key::parse(&authority.0).expect("the authority's key");
    let ca = x509_cert::Certificate::from_pem(authority.1.as_bytes()).expect("the authority's certificate");
    let key = seal_key::Key::P256(p256::ecdsa::SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng));
    let cert = seal_key::issue(&key, name, Some((&ca_key, &ca)), false, Some(email)).expect("a certificate");
    (key.pem().expect("a key"), cert.to_pem(x509_cert::der::pem::LineEnding::LF).expect("a certificate"))
}

/// A signer's key and certificate as [`made_signer`], with no e-mail address: the subject carries `number` as its serial
/// number (OID 2.5.4.5), as a qualified certificate for a natural person does. For tests.
#[doc(hidden)]
pub fn made_numbered_signer(authority: &(String, String), name: &str, number: &str) -> (String, String) {
    use std::str::FromStr;
    use x509_cert::der::{DecodePem, EncodePem};
    let ca_key = seal_key::Key::parse(&authority.0).expect("the authority's key");
    let ca = x509_cert::Certificate::from_pem(authority.1.as_bytes()).expect("the authority's certificate");
    let key = seal_key::Key::P256(p256::ecdsa::SigningKey::random(&mut p256::elliptic_curve::rand_core::OsRng));
    let subject = x509_cert::name::Name::from_str(&format!("CN={name},2.5.4.5={number}")).expect("a name");
    let cert = seal_key::issue_as(&key, subject, Some((&ca_key, &ca)), false, None, &[]).expect("a certificate");
    (key.pem().expect("a key"), cert.to_pem(x509_cert::der::pem::LineEnding::LF).expect("a certificate"))
}

/// Each signature of a PDF, oldest first: whether it checks over its own revision, and its certificate's subject. For
/// tests.
#[doc(hidden)]
pub fn signatures_in(pdf: &[u8]) -> Vec<(bool, Option<String>)> {
    pades::each(pdf).into_iter().map(|c| (c.valid, c.subject)).collect()
}

/// This app's reports.
pub fn reports() -> Vec<Arc<dyn ReportSource>> {
    vec![Arc::new(reports::SignReports)]
}

/// Upkeep for one workspace, called by the platform as it comes due; must be idempotent and cheap.
/// Expires overdue requests, sends due reminders (each once) and retries sealing that failed.
pub async fn maintenance(k: &Kernel, tenant: Uuid) -> Result<()> {
    upkeep::run(k, tenant).await
}

/// Upkeep's step that validates `sign_completed_is_sealed` once no Completed request lacks its seal: 1 when it did, 0 when
/// there was nothing to do or a request is still left. For tests (upkeep runs it with the other steps).
#[doc(hidden)]
pub async fn seal_check(k: &Kernel, tenant: Uuid) -> Result<usize> {
    upkeep::check_seals(k, &Ctx::system(tenant, k.registry.schema(tenant).await?)).await
}

// ───────────────────────────── shared helpers ─────────────────────────────

pub(crate) use ferrum_domain::util::{b, elevated, id, rows, s};

pub(crate) const PACKAGE: &str = "sign";

/// Now, to the millisecond: the precision timestamps are stored and hashed with.
pub(crate) fn now() -> DateTime<Utc> {
    let n = Utc::now();
    Utc.timestamp_millis_opt(n.timestamp_millis()).single().unwrap_or(n)
}

/// RFC 3339 UTC with milliseconds, the kernel's canonical date-time form.
pub(crate) fn ts(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Millis, true)
}

pub(crate) fn time(doc: &Doc, key: &str) -> Option<DateTime<Utc>> {
    s(doc, key).and_then(|v| ferrum_kernel::value::parse_datetime(v).ok())
}

pub(crate) fn int(doc: &Doc, key: &str) -> i64 {
    doc.get(key).and_then(Value::as_i64).unwrap_or(0)
}

pub(crate) fn doc_id(doc: &Doc) -> Result<Uuid> {
    id(doc, "id").ok_or_else(|| Error::internal("record without id"))
}

/// A date-time as people read it on the certificate and in mail: `2026-10-29 14:03:12 UTC`.
pub(crate) fn human(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%d %H:%M:%S UTC").to_string()
}

/// The first instant after `day` ends in the IANA zone `tz` (local midnight, which a DST change
/// may skip: then the first hour that exists). Unknown zones count as UTC.
pub(crate) fn end_of_day(day: NaiveDate, tz: &str) -> DateTime<Utc> {
    let next = day.succ_opt().unwrap_or(day);
    let utc = next.and_time(NaiveTime::MIN).and_utc();
    match tz.parse::<chrono_tz::Tz>() {
        Ok(zone) => (0..=3)
            .filter_map(|h| next.and_hms_opt(h, 0, 0))
            .find_map(|local| zone.from_local_datetime(&local).earliest())
            .map(|t| t.with_timezone(&Utc))
            .unwrap_or(utc),
        Err(_) => utc,
    }
}

/// Locks a request's row, then reads the request in a statement of its own. A locking read alone
/// returns the child rows (signers, fields) as they were when it started waiting for the lock —
/// before the transaction it waited for committed — so concurrent signers would not see each other.
pub(crate) async fn lock_request(k: &Kernel, ctx: &Ctx, tx: &mut ferrum_kernel::Tx, id: Uuid) -> Result<Doc> {
    let found: Option<Uuid> = sqlx::query_scalar("select id from e_sign_request where tenant_id = $1 and id = $2 for update")
        .bind(ctx.tenant)
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?;
    found.ok_or_else(|| Error::NotFound("Sign Request".into()))?;
    k.get_tx(ctx, tx, "SignRequest", id, false).await
}

/// Whether this app's emails can go out: the server has a mailer (the platform's messages send through it).
pub(crate) fn can_email(k: &ferrum_kernel::Kernel) -> bool {
    k.mailer.is_some()
}

/// The physical table of a child table field.
pub(crate) fn child_table(ctx: &Ctx, entity: &str, field: &str) -> Result<String> {
    ctx.schema
        .entity(entity)
        .and_then(|e| e.children.get(field))
        .map(|c| ferrum_kernel::ddl::q(&c.table))
        .ok_or_else(|| Error::internal(format!("{entity}.{field} is not a table")))
}

/// Text cut to `max` characters, without control characters, trimmed.
pub(crate) fn clean(v: &str, max: usize) -> String {
    v.chars().filter(|c| !c.is_control()).take(max).collect::<String>().trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Datelike, Duration};

    #[test]
    fn packages_are_valid() {
        let mut all = ferrum_domain::packages().expect("platform packages");
        all.extend(super::packages().expect("app packages").into_iter().filter(|p| p.name() != payments::PACKAGE));
        let catalog = ferrum_meta::Catalog::from_packages(all).unwrap_or_else(|e| panic!("{e}"));
        let schema = ferrum_meta::effective::build(&catalog, &[PACKAGE.to_string()], &[], 1).unwrap_or_else(|e| panic!("{e}"));
        assert!(schema.warnings.is_empty(), "{:?}", schema.warnings);
        // The signing key and (S11-G5, design B2.2) the seal key: the only secrets, both write-only.
        assert!(schema.entity("SignSettings").is_some_and(|e| e.secret_fields().count() == 2));
        for e in ["SignRequest", "SignTemplate", "SignEvent", "SignDocument", "SignBulkSend"] {
            assert!(schema.entity(e).is_some(), "{e}");
        }
        assert!(MANIFEST.contains("packages: [sign]"));
    }

    /// S11-G8: Sign's Payments connector loads beside ERP and Payments, uses exactly Payments' five operations at the
    /// versions it was built for, and its manifest names its package.
    #[test]
    fn the_payments_connector_is_valid() {
        let mut all = ferrum_domain::packages().expect("platform packages");
        all.extend(ferrum_app_erp::packages().expect("ERP's packages"));
        all.extend(ferrum_app_payments::packages().expect("Payments' packages"));
        all.extend(super::packages().expect("app packages"));
        let catalog = ferrum_meta::Catalog::from_packages(all).unwrap_or_else(|e| panic!("{e}"));
        let schema =
            ferrum_meta::effective::build(&catalog, &[PACKAGE.into(), "payments".into(), payments::PACKAGE.into()], &[], 1).unwrap_or_else(|e| panic!("{e}"));
        assert!(schema.entity("SignRequest").is_some_and(|e| e.def.fields.iter().any(|f| f.name == "spay_account")));
        let uses: Vec<(&str, &str)> =
            catalog.package(payments::PACKAGE).unwrap().manifest.uses.iter().map(|u| (u.capability.as_str(), u.version.as_str())).collect();
        assert_eq!(
            uses,
            [(payments::CREATE, "^0.1"), (payments::READ, "^0.1"), (payments::CAPTURE, "^0.1"), (payments::VOID, "^0.1"), (payments::ACCOUNT, "^0.1")]
        );
        assert!(super::PAYMENTS_CONNECTOR_MANIFEST.contains("packages: [sign_payments]"));
    }

    /// One path for people and agents: every action a person can press says what it does, what it returns and what
    /// "done" means (Ferrum docs/guides/06, scripts/agent_parity.py).
    #[test]
    fn every_visible_action_has_a_full_contract() {
        let mut all = ferrum_domain::packages().expect("platform packages");
        all.extend(super::packages().expect("app packages").into_iter().filter(|p| p.name() != payments::PACKAGE));
        let catalog = ferrum_meta::Catalog::from_packages(all).unwrap_or_else(|e| panic!("{e}"));
        let schema = ferrum_meta::effective::build(&catalog, &[PACKAGE.to_string()], &[], 1).unwrap_or_else(|e| panic!("{e}"));
        let mut seen = 0;
        for name in ["SignSettings", "SignTemplate", "SignRequest", "SignEvent"] {
            for a in schema.entity(name).expect(name).def.actions.iter().filter(|a| !a.hidden) {
                let c = a.contract.as_ref().unwrap_or_else(|| panic!("{name}.{} has no contract", a.name));
                assert!(c.effect.is_some() && c.returns.is_some() && c.completion.is_some(), "{name}.{}: effect, returns, completion", a.name);
                seen += 1;
            }
        }
        assert!(seen >= 7);
    }

    #[test]
    fn the_signing_page_sends_no_referrer() {
        // Its address carries the signer's link (and a session): opening the payment page must not pass it on.
        assert!(include_str!("../ui/dist/index.html").contains(r#"<meta name="referrer" content="no-referrer""#));
    }

    #[test]
    fn the_interface_is_a_release_the_platform_takes() {
        let m = ferrum_apps::AppManifest::parse(MANIFEST).expect("app.yaml");
        assert_eq!(m.routes(), vec![("sign".to_string(), vec![])]);
        assert_eq!(m.public_paths(), vec!["sign/s"], "the signer's page");
        let files = UI.iter().map(|(p, b)| (p.to_string(), b.to_vec())).collect();
        let ui = ferrum_apps::ui::prepare("sign", files).expect("ui/dist is an interface release");
        assert!(UI.iter().any(|(p, _)| *p == "index.html") && !UI.iter().any(|(p, _)| p.starts_with('.')), "{}", ui.digest);
    }

    #[test]
    fn days_end_at_local_midnight_across_dst() {
        let d = |y, m, day| NaiveDate::from_ymd_opt(y, m, day).unwrap();
        let at = |s: &str| DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc);
        // New York: 8 March 2026 has 23 hours, 1 November 2026 has 25.
        assert_eq!(end_of_day(d(2026, 3, 7), "America/New_York"), at("2026-03-08T05:00:00Z"));
        assert_eq!(end_of_day(d(2026, 3, 8), "America/New_York"), at("2026-03-09T04:00:00Z"));
        assert_eq!(end_of_day(d(2026, 10, 31), "America/New_York"), at("2026-11-01T04:00:00Z"));
        assert_eq!(end_of_day(d(2026, 11, 1), "America/New_York"), at("2026-11-02T05:00:00Z"));
        assert_eq!(end_of_day(d(2026, 10, 29), "Asia/Kolkata"), at("2026-10-29T18:30:00Z"));
        assert_eq!(end_of_day(d(2026, 10, 29), "Not/AZone"), at("2026-10-30T00:00:00Z"));
        // Every day of the year, in zones with DST at 02:00, at midnight (Santiago) and by half an
        // hour (Lord Howe): the end is the first instant of the next local day.
        for tz in ["America/New_York", "America/Santiago", "Australia/Lord_Howe", "Europe/London", "Asia/Kolkata"] {
            let zone: chrono_tz::Tz = tz.parse().unwrap();
            let mut day = d(2026, 1, 1);
            while day.year() == 2026 {
                let end = end_of_day(day, tz);
                assert_eq!(end.with_timezone(&zone).date_naive(), day.succ_opt().unwrap(), "{tz} {day}");
                assert_eq!((end - Duration::seconds(1)).with_timezone(&zone).date_naive(), day, "{tz} {day}");
                day = day.succ_opt().unwrap();
            }
        }
    }

    #[test]
    fn timestamps_keep_milliseconds() {
        let t = now();
        assert_eq!(t.timestamp_subsec_nanos() % 1_000_000, 0);
        assert_eq!(time(&serde_json::json!({"at": ts(t)}).as_object().cloned().unwrap(), "at"), Some(t));
        assert_eq!(clean(" a\u{0}b\tc ", 3), "ab");
    }
}
