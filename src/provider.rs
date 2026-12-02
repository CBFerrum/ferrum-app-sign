//! Advanced and Qualified signatures, and identity checks, through a provider's connection (S11-G6, design B2.4
//! "S-advanced"). The provider is a connection the workspace made from Sign's templates (`sign_remote_signing`: the Cloud
//! Signature Consortium API; `sign_identity`: an OpenID Connect sign-in). What Sign needs to know of it is the
//! description's `meta.sign`: its role (`signing` or `identity`), the browser addresses it sends a signer to, its client
//! id, and what it returns. No vendor is named here.
//!
//! Each provider step is a round trip through the signer's browser: `POST /signing/{token}/provider/start` answers the
//! provider's address, and the provider sends the signer back to `GET /provider/return?state=&code=`. The `state` names the
//! signer, the step and when it ends, under the workspace's signing key; the PKCE verifier is derived from it. Nothing about
//! the round trip is stored but the prepared revision of phase 2.
//!
//! Phase 1 (identity; for a digital signature also the signer's certificate): the provider's token, then its credentials
//! (signing) or the person it confirmed (identity), recorded on the signer under the request's lock.
//! Phase 2 (the digital signature): the signer's revision is prepared and stored before they leave (`pending_*`); on return
//! the service signs its hash, Sign verifies the signature with the signer's certificate, writes the CMS into the revision,
//! and under the request's lock (the same pending digest, still in time) makes it the working document and the signer Signed.

use crate::event::{self, Entry};
use crate::notice::{self, Outbox};
use crate::pades::{self, Place, Signed};
use crate::request::{self, set_signer};
use crate::seal_key::Hash;
use crate::signing::{self, Client, Gate, Ink, Reply, Submission};
use crate::{child_table, doc_id, document, human, id, now, rows, s, seal, settings, time, token, ts};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ferrum_kernel::connections::{self, Call};
use ferrum_kernel::{Ctx, Doc, Error, Kernel, Result, SiteResponse, Tx, with_retry};
use hmac::{Hmac, Mac};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode, EncodePem};

const STATE: &[u8] = b"ferrum-sign/provider/v1";
const PKCE: &[u8] = b"ferrum-sign/pkce/v1";
/// Minutes a provider step, and a prepared revision, last.
pub const MINUTES: i64 = 15;
/// Certificates in a provider's chain, at most.
const MAX_CHAIN: usize = 10;

/// Whether the request is signed digitally by each signer through a trust service (Advanced or Qualified).
pub fn digital(request: &Doc) -> bool {
    matches!(s(request, "signature_level"), Some("Advanced" | "Qualified"))
}

/// The connection a signer's provider step goes through: the trust service for a digital signature, else the identity
/// provider.
pub fn connection_of(request: &Doc) -> Option<&str> {
    if digital(request) { s(request, "signing_provider") } else { s(request, "identity_provider") }
}

/// What Sign reads of a provider's connection: its description's `meta.sign`, and the hosts it may send a browser to.
#[derive(Debug, Clone)]
pub struct Provider {
    pub name: String,
    /// `signing` (a remote signing service) or `identity` (it only says who someone is).
    pub role: String,
    /// `raw_signature`: the service signs the hash of Sign's signed attributes; `cms`: it returns a CMS over the document's
    /// digest.
    pub returns: String,
    identify: String,
    authorize: Option<String>,
    client_id: String,
    pub assurance: Option<String>,
    /// Bytes reserved for the signature in the PDF.
    pub room: usize,
    /// `scheme://host` of the base, and of each allowed host (https).
    hosts: Vec<String>,
}

impl Provider {
    pub fn from_description(name: &str, d: &Value) -> std::result::Result<Provider, String> {
        let m = d.pointer("/meta/sign").ok_or_else(|| format!("the connection {name} is not described for Sign (meta.sign)"))?;
        let text = |k: &str| m.get(k).and_then(Value::as_str).map(str::trim).filter(|v| !v.is_empty()).map(str::to_string);
        let role = text("role").ok_or("meta.sign.role is missing")?;
        if !matches!(role.as_str(), "signing" | "identity") {
            return Err(format!("meta.sign.role {role} is neither signing nor identity"));
        }
        let returns = text("returns").unwrap_or_else(|| "raw_signature".into());
        if !matches!(returns.as_str(), "raw_signature" | "cms") {
            return Err(format!("meta.sign.returns {returns} is neither raw_signature nor cms"));
        }
        let mut hosts = vec![origin(d.get("base").and_then(Value::as_str).unwrap_or_default()).ok_or("the connection's base is not an address")?];
        for h in d.get("allowed_hosts").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str) {
            hosts.push(format!("https://{}", h.trim().to_lowercase()));
        }
        let p = Provider {
            name: name.to_string(),
            identify: text("identify").ok_or("meta.sign.identify is missing")?,
            authorize: text("authorize"),
            client_id: text("client_id").ok_or("meta.sign.client_id is missing")?,
            assurance: text("assurance"),
            room: m.get("placeholder_bytes").and_then(Value::as_u64).map_or(24576, |n| n.clamp(8192, 65536) as usize),
            role,
            returns,
            hosts,
        };
        if p.role == "signing" && p.authorize.is_none() {
            return Err("meta.sign.authorize is missing: a signing service needs it".into());
        }
        Ok(p)
    }

    /// A browser address from `template`, `{name}` placeholders filled with `vars` percent-encoded; refused unless it is on
    /// the connection's own hosts.
    pub fn url(&self, template: &str, vars: &[(&str, &str)]) -> Result<String> {
        let mut out = template.to_string();
        for (k, v) in vars {
            out = out.replace(&format!("{{{k}}}"), &percent(v));
        }
        match origin(&out) {
            Some(o) if self.hosts.contains(&o) => Ok(out),
            _ => Err(Error::invalid(format!("the connection {} would send the signer to a host that is not its own", self.name))),
        }
    }
}

/// `scheme://host[:port]` of an address, in lower case: https, or http (only a base the platform allowed, as in tests).
fn origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_lowercase();
    let host = rest.split(['/', '?', '#']).next()?.to_lowercase();
    ((scheme == "https" || scheme == "http") && !host.is_empty() && !host.contains('@') && !host.contains('\\')).then(|| format!("{scheme}://{host}"))
}

/// A value as a URL query takes it: unreserved characters as they are, every other byte `%XX`.
fn percent(v: &str) -> String {
    v.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

/// The provider connection `name` of the workspace, as Sign reads it; refused when it is missing, turned off or not
/// described for Sign.
pub async fn load(tx: &mut Tx, tenant: Uuid, name: &str) -> Result<Provider> {
    let d: Option<Value> = sqlx::query_scalar("select description from conn where tenant_id = $1 and name = $2 and enabled")
        .bind(tenant)
        .bind(name)
        .fetch_optional(&mut **tx)
        .await?;
    let d = d.ok_or_else(|| Error::invalid(format!("the connection {name} does not exist or is turned off")))?;
    Provider::from_description(name, &d).map_err(Error::invalid)
}

// ───────────────────────────── the round trip's state ─────────────────────────────

fn state_mac(key: &[u8], tenant: Uuid, request: Uuid, signer: Uuid, phase: u8, exp: i64) -> Hmac<Sha256> {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(STATE);
    for part in [tenant.as_bytes().as_slice(), request.as_bytes(), signer.as_bytes(), &[phase], &exp.to_be_bytes()] {
        m.update(part);
    }
    m
}

/// `exp ‖ phase ‖ signer ‖ HMAC(…)[..16]`, base64url: which signer, which step, until when, under the workspace's key.
pub fn state(key: &[u8], tenant: Uuid, request: Uuid, signer: Uuid, phase: u8, exp: i64) -> String {
    let mut raw = exp.to_be_bytes().to_vec();
    raw.push(phase);
    raw.extend_from_slice(signer.as_bytes());
    raw.extend_from_slice(&state_mac(key, tenant, request, signer, phase, exp).finalize().into_bytes()[..16]);
    URL_SAFE_NO_PAD.encode(raw)
}

/// What a state says (`exp`, phase, signer, tag), unchecked.
pub fn read_state(state: &str) -> Option<(i64, u8, Uuid, Vec<u8>)> {
    let raw = URL_SAFE_NO_PAD.decode(state).ok().filter(|r| r.len() == 41)?;
    Some((i64::from_be_bytes(raw[..8].try_into().ok()?), raw[8], Uuid::from_slice(&raw[9..25]).ok()?, raw[25..].to_vec()))
}

/// Whether `tag` is the workspace's for this signer, request, phase and end (compared in constant time).
pub fn state_valid(key: &[u8], tenant: Uuid, request: Uuid, signer: Uuid, phase: u8, exp: i64, tag: &[u8]) -> bool {
    tag.len() == 16 && state_mac(key, tenant, request, signer, phase, exp).verify_truncated_left(tag).is_ok()
}

/// The PKCE verifier of a state: derived, so nothing is stored.
pub fn verifier(key: &[u8], state: &str) -> String {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(PKCE);
    m.update(state.as_bytes());
    URL_SAFE_NO_PAD.encode(m.finalize().into_bytes())
}

/// The S256 challenge of a verifier.
pub fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

// ───────────────────────────── certificates ─────────────────────────────

/// A provider's chain (base64 DER certificates, the signer's first), at most ten, the signer's valid now.
pub fn parse_chain(v: &Value) -> std::result::Result<Vec<Certificate>, String> {
    let items = v.as_array().ok_or("the service gave no certificate chain")?;
    if items.is_empty() || items.len() > MAX_CHAIN {
        return Err(format!("the service's certificate chain has {} certificates (1 to {MAX_CHAIN})", items.len()));
    }
    let chain = items
        .iter()
        .map(|c| {
            let der = c.as_str().and_then(|b| STANDARD.decode(b.trim()).ok()).ok_or("a certificate of the chain is not base64")?;
            Certificate::from_der(&der).map_err(|e| format!("a certificate of the chain cannot be read ({e})"))
        })
        .collect::<std::result::Result<Vec<_>, String>>()?;
    let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let v = &chain[0].tbs_certificate.validity;
    if at < v.not_before.to_unix_duration() || at > v.not_after.to_unix_duration() {
        return Err("the signer's certificate is not valid now".into());
    }
    Ok(chain)
}

/// The chain kept on a signer (PEM).
fn chain_of(signer: &Doc) -> Result<Vec<Certificate>> {
    let pem = s(signer, "certificate_chain").ok_or_else(|| Error::invalid("confirm who you are with the trust service first"))?;
    Certificate::load_pem_chain(pem.as_bytes()).map_err(|e| Error::internal(format!("the signer's certificate chain: {e}")))
}

/// The signature algorithm a certificate's key signs a SHA-256 hash with: ECDSA, or RSA PKCS#1 v1.5.
fn algorithm_of(cert: &Certificate) -> Result<&'static str> {
    match cert.tbs_certificate.subject_public_key_info.algorithm.oid.to_string().as_str() {
        "1.2.840.10045.2.1" => Ok("1.2.840.10045.4.3.2"),
        "1.2.840.113549.1.1.1" => Ok(pades::RSA_SHA256),
        other => Err(Error::invalid(format!("the signer's certificate has a key Sign does not check ({other})"))),
    }
}

/// An ECDSA signature as the CMS carries it (DER), whether the service gave DER or `r ‖ s`; other signatures as given.
fn der_signature(algorithm: &str, sig: Vec<u8>) -> Vec<u8> {
    if algorithm == pades::RSA_SHA256 || sig.first() == Some(&0x30) {
        return sig;
    }
    match sig.len() {
        64 => p256::ecdsa::Signature::from_slice(&sig).map(|s| s.to_der().as_bytes().to_vec()).unwrap_or(sig),
        96 => p384::ecdsa::Signature::from_slice(&sig).map(|s| s.to_der().as_bytes().to_vec()).unwrap_or(sig),
        _ => sig,
    }
}

// ───────────────────────────── the steps ─────────────────────────────

/// The signer, still able to act: the request open, the signer at their turn and not done.
fn at_turn(request: &Doc, signer: Uuid) -> Result<Doc> {
    let sg = rows(request, "signers").into_iter().find(|r| id(r, "id") == Some(signer)).ok_or_else(|| Error::NotFound("signing link".into()))?;
    let open = matches!(s(request, "status"), Some("Sent" | "In Progress")) && time(request, "expires_at").is_none_or(|t| t > now());
    if !open || matches!(s(&sg, "status"), Some("Signed" | "Declined" | "Not Needed" | "Waiting")) {
        return Err(Error::Conflict("the request changed meanwhile: open your link again".into()));
    }
    Ok(sg)
}

/// Wrong answers from a provider count towards the signer's lockout, as wrong codes do.
fn locked(signer: &Doc) -> Result<()> {
    match time(signer, "locked_until").filter(|u| *u > now()) {
        Some(until) => Err(Error::TooManyRequests(format!("too many failed attempts; try again after {}", human(until)))),
        None => Ok(()),
    }
}

/// The current working revision of a digital request (the original for the first signer) with its SHA-256, checked.
async fn working_of(k: &Kernel, tenant: Uuid, request: &Doc) -> Result<(Vec<u8>, String)> {
    let (path, sha) = match s(request, "working_document") {
        Some(p) => (p, s(request, "working_sha256")),
        None => (s(request, "document").unwrap_or_default(), s(request, "document_sha256")),
    };
    let file = document::file_id(path).ok_or_else(|| Error::invalid("the request has no document"))?;
    let bytes = document::bytes(k, tenant, file).await?;
    let got = hex::encode(Sha256::digest(&bytes));
    if Some(got.as_str()) != sha {
        return Err(Error::invalid("the document no longer matches its SHA-256; it was changed after sending"));
    }
    Ok((bytes, got))
}

async fn call(k: &Kernel, sys: &Ctx, connection: &str, operation: &str, inputs: Value, key: Option<String>, secrets: &[String]) -> Result<Value> {
    let c = Call { connection: connection.into(), operation: operation.into(), inputs, key, entity: Some("SignRequest".into()), ..Default::default() };
    connections::call_with_secrets(k, sys, Some("sign"), &c, secrets).await
}

/// `POST /signing/{token}/provider/start`: the address of the signer's next step with their provider (`{redirect, phase}`).
pub async fn start(k: &Kernel, tenant: Uuid, token_str: &str, c: &Client) -> Result<Reply> {
    let opened = signing::with_link(k, tenant, token_str, c, |o, mut tx, sys| async move {
        locked(&o.signer)?;
        if request::identity_step(&o.request, &o.signer) != Some("provider") {
            return Err(Error::invalid("no provider step is asked of you"));
        }
        let verified = o.signer.get("identity_verified_at").is_some_and(|v| !v.is_null());
        let phase: u8 = match (verified, digital(&o.request)) {
            (false, _) => 1,
            (true, true) => 2,
            (true, false) => return Err(Error::invalid("your identity is already confirmed")),
        };
        let name = connection_of(&o.request).ok_or_else(|| Error::invalid("the request names no provider"))?.to_string();
        let provider = load(&mut tx, sys.tenant, &name).await?;
        let out = Outbox::load(k, &sys, &mut tx).await?;
        tx.commit().await?;
        Ok((o.request, o.signer, o.key, provider, out.site_url("provider/return"), phase))
    })
    .await?;
    let (request, signer, key, provider, redirect_uri, phase) = match opened {
        Gate::Open(v) => v,
        Gate::Gone(m, st) => return Ok(Reply::Gone(m, st)),
    };
    let (rid, sid) = (doc_id(&request)?, doc_id(&signer)?);
    let state = state(&key, tenant, rid, sid, phase, now().timestamp() + MINUTES * 60);
    let challenge = challenge(&verifier(&key, &state));
    let mut vars = vec![("client_id", provider.client_id.clone()), ("redirect_uri", redirect_uri), ("state", state), ("challenge", challenge)];
    let template = if phase == 1 {
        provider.identify.clone()
    } else {
        let hash = prepare(k, tenant, rid, sid, &provider).await?;
        vars.push(("hash", URL_SAFE_NO_PAD.encode(hash)));
        vars.push(("credential", s(&signer, "provider_reference").unwrap_or_default().to_string()));
        provider.authorize.clone().unwrap_or_default()
    };
    let vars: Vec<(&str, &str)> = vars.iter().map(|(a, b)| (*a, b.as_str())).collect();
    Ok(Reply::Ok(json!({"redirect": provider.url(&template, &vars)?, "phase": phase})))
}

/// Phase 2, before the signer leaves: their revision of the working document (their Signature box as the signature's
/// widget, their name and the date in it, room for the signature) is stored, and recorded on them under the request's lock
/// with the hash the service will sign and until when. Answers what the service is asked to sign.
async fn prepare(k: &Kernel, tenant: Uuid, rid: Uuid, sid: Uuid, provider: &Provider) -> Result<Vec<u8>> {
    let sys = signing::system(k, tenant).await?;
    let mut tx = k.db.tenant_tx(tenant).await?;
    let request = k.get_tx(&sys, &mut tx, "SignRequest", rid, false).await?;
    tx.commit().await?;
    let signer = at_turn(&request, sid)?;
    let chain = chain_of(&signer)?;
    let (working, sha) = working_of(k, tenant, &request).await?;
    let role = document::role_key(s(&signer, "role").unwrap_or_default());
    let field = rows(&request, "fields")
        .into_iter()
        .find(|f| document::role_key(s(f, "role").unwrap_or_default()) == role && s(f, "field_type") == Some("Signature"))
        .ok_or_else(|| Error::invalid("the request has no Signature field for you"))?;
    let rect = [document::coord(&field, "x"), document::coord(&field, "y"), document::coord(&field, "width"), document::coord(&field, "height")];
    let [Some(x), Some(y), Some(w), Some(h)] = rect else { return Err(Error::invalid("your Signature field has no box")) };
    let name = s(&signer, "name").unwrap_or_default().to_string();
    let lines = vec![format!("Signed digitally by {name}"), human(now())];
    let (page, room) = (crate::int(&field, "page").max(1) as u32, provider.room);
    let placed = tokio::task::spawn_blocking(move || {
        pades::place(&working, &Place { certify: None, widget: Some((page, [x, y, w, h], lines)), room, name: &name }, now())
    })
    .await
    .map_err(|_| Error::internal("preparing the signature failed"))?
    .map_err(Error::invalid)?;
    let attributes = pades::attributes(&placed, Hash::S256, &chain[0]).map_err(Error::invalid)?;
    let hash = Sha256::digest(pades::signed_bytes(&attributes).map_err(Error::invalid)?).to_vec();
    let (b, c) = pades::ranges(&placed).map_err(Error::invalid)?;
    let byte_digest = Hash::S256.digest(&[&placed[..b], &placed[c..]]);
    let stored = k.store_file(&sys, None, "signature-pending.pdf", "application/pdf", &placed).await?;
    let file: Uuid = stored.get("id").and_then(Value::as_str).and_then(|v| v.parse().ok()).ok_or_else(|| Error::internal("stored file without id"))?;
    let digest = hex::encode(&hash);
    let recorded = with_retry(|| async {
        let mut tx = k.db.tenant_tx(tenant).await?;
        let request = crate::lock_request(k, &sys, &mut tx, rid).await?;
        let signer = at_turn(&request, sid)?;
        // Another signer's revision may have come first, or the working document moved: start again from the new one.
        let now_sha = s(&request, "working_sha256").or(s(&request, "document_sha256"));
        if now_sha != Some(sha.as_str()) {
            return Err(Error::Conflict("the document changed meanwhile: start again".into()));
        }
        let old = s(&signer, "pending_file").and_then(|v| v.parse::<Uuid>().ok());
        let until = now() + chrono::Duration::minutes(MINUTES);
        set_signer(k, &sys, &mut tx, sid, json!({"pending_file": file.to_string(), "pending_digest": digest, "pending_until": ts(until)})).await?;
        tx.commit().await?;
        Ok(old)
    })
    .await;
    match recorded {
        Ok(old) => {
            if let Some(old) = old {
                let _ = k.delete_file(&sys, old).await;
            }
            Ok(if provider.returns == "cms" { byte_digest } else { hash })
        }
        Err(e) => {
            let _ = k.delete_file(&sys, file).await;
            Err(e)
        }
    }
}

/// `GET /provider/return?state=&code=` (or `&error=`): the provider sends the signer back; the step is finished, then the
/// signer goes back to their page with `provider=done|refused|expired|later`.
pub async fn back(k: &Kernel, tenant: Uuid, query: &Map<String, Value>, c: &Client) -> Result<SiteResponse> {
    let q = |key: &str| query.get(key).and_then(Value::as_str).map(|v| crate::clean(v, 2048));
    let not_found = || Error::NotFound("provider step".into());
    let state = q("state").ok_or_else(not_found)?;
    let (exp, phase, sid, tag) = read_state(&state).ok_or_else(not_found)?;
    let sys = signing::system(k, tenant).await?;
    let mut tx = k.db.tenant_tx(tenant).await?;
    let table = child_table(&sys, "SignRequest", "signers")?;
    let rid: Uuid = sqlx::query_scalar(sqlx::AssertSqlSafe(format!("select parent_id from {table} where tenant_id = $1 and id = $2")))
        .bind(tenant)
        .bind(sid)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(not_found)?;
    let key = token::signing_key(k, &mut tx, tenant).await?;
    if !(phase == 1 || phase == 2) || !state_valid(&key, tenant, rid, sid, phase, exp, &tag) {
        return Err(not_found());
    }
    let request = k.get_tx(&sys, &mut tx, "SignRequest", rid, false).await?;
    let signer = rows(&request, "signers").into_iter().find(|r| id(r, "id") == Some(sid)).ok_or_else(not_found)?;
    let name = connection_of(&request).ok_or_else(not_found)?.to_string();
    let out = Outbox::load(k, &sys, &mut tx).await?;
    let provider = load(&mut tx, tenant, &name).await;
    tx.commit().await?;
    let page = if notice::linked(&signer) { out.session_link(&request, &signer, 60, false)?.0 } else { out.link(&request, &signer)? };
    let to = |outcome: &str| SiteResponse {
        status: 302,
        content_type: "text/plain".into(),
        headers: vec![("location".into(), format!("{page}{}provider={outcome}", if page.contains('?') { '&' } else { '?' }))],
        body: Vec::new(),
    };
    if exp < now().timestamp() {
        return Ok(to("expired"));
    }
    let provider = provider?;
    let code = match q("code") {
        Some(code) => code,
        None => {
            refused(k, &sys, rid, sid, &provider, &q("error").unwrap_or_else(|| "no answer".into())).await?;
            return Ok(to("refused"));
        }
    };
    let finished = match phase {
        1 => identified(k, &sys, rid, sid, &provider, &code, &verifier(&key, &state), &out.site_url("provider/return")).await.map(|_| false),
        _ => signed(k, &sys, rid, sid, &provider, &code, &verifier(&key, &state), &out.site_url("provider/return"), c).await,
    };
    match finished {
        Ok(last) => {
            if last {
                // The last signature: seal now. A failure is kept on the request and retried by maintenance.
                let _ = seal::seal(k, tenant, rid).await;
            }
            Ok(to("done"))
        }
        Err(Error::Unavailable(_) | Error::Retryable(_)) => Ok(to("later")),
        Err(Error::Conflict(_)) => Ok(to("expired")),
        Err(e) => {
            refused(k, &sys, rid, sid, &provider, &e.to_string()).await?;
            Ok(to("refused"))
        }
    }
}

/// The provider's token for the code it gave the signer's browser.
async fn access_token(k: &Kernel, sys: &Ctx, provider: &Provider, code: &str, verifier: &str, redirect_uri: &str) -> Result<String> {
    let got = call(
        k,
        sys,
        &provider.name,
        "token",
        json!({"code": code, "redirect_uri": redirect_uri, "verifier": verifier}),
        None,
        &[code.to_string(), verifier.to_string()],
    )
    .await?;
    got.get("access_token").and_then(Value::as_str).map(str::to_string).ok_or_else(|| Error::Unavailable("the provider gave no access token".into()))
}

/// Phase 1 on return: who the provider says the signer is (and, for a signing service, their certificate), recorded on the
/// signer under the request's lock; a repeat with the same reference changes nothing.
async fn identified(k: &Kernel, sys: &Ctx, rid: Uuid, sid: Uuid, provider: &Provider, code: &str, verifier: &str, redirect_uri: &str) -> Result<()> {
    let access = access_token(k, sys, provider, code, verifier, redirect_uri).await?;
    let secrets = [access.clone()];
    let mut values = json!({"identity_verified_at": ts(now()), "identity_channel": "provider"});
    let (subject, reference, assurance) = if provider.role == "signing" {
        let creds = call(k, sys, &provider.name, "credentials", json!({"access_token": access}), None, &secrets).await?;
        let credential = creds.get("credential").and_then(Value::as_str).ok_or_else(|| Error::invalid("the service named no signing credential"))?.to_string();
        let chain = parse_chain(creds.get("chain").unwrap_or(&Value::Null)).map_err(Error::invalid)?;
        let leaf = &chain[0].tbs_certificate;
        let mut pem = String::new();
        for cert in &chain {
            pem.push_str(&cert.to_pem(x509_cert::der::pem::LineEnding::LF).map_err(|e| Error::internal(e.to_string()))?);
        }
        let subject = leaf.subject.to_string();
        values["certificate_subject"] = json!(crate::clean(&subject, 500));
        values["certificate_issuer"] = json!(crate::clean(&leaf.issuer.to_string(), 500));
        values["certificate_serial"] = json!(hex::encode(leaf.serial_number.as_bytes()));
        values["certificate_chain"] = json!(pem);
        (subject, credential, provider.assurance.clone())
    } else {
        let who = call(k, sys, &provider.name, "userinfo", json!({"access_token": access}), None, &secrets).await?;
        let subject = who.get("subject").and_then(Value::as_str).ok_or_else(|| Error::invalid("the provider named nobody"))?.to_string();
        let reference = who.get("reference").and_then(Value::as_str).map_or_else(|| subject.clone(), str::to_string);
        let assurance = who.get("assurance").and_then(Value::as_str).map(str::to_string).or_else(|| provider.assurance.clone());
        (subject, reference, assurance)
    };
    values["provider_subject"] = json!(crate::clean(&subject, 500));
    values["provider_reference"] = json!(crate::clean(&reference, 200));
    values["assurance"] = json!(assurance.as_deref().map(|a| crate::clean(a, 100)));
    with_retry(|| async {
        let mut tx = k.db.tenant_tx(sys.tenant).await?;
        let request = crate::lock_request(k, sys, &mut tx, rid).await?;
        let signer = at_turn(&request, sid)?;
        let done =
            signer.get("identity_verified_at").is_some_and(|v| !v.is_null()) && s(&signer, "provider_reference") == values["provider_reference"].as_str();
        if !done {
            set_signer(k, sys, &mut tx, sid, values.clone()).await?;
            let detail = format!("{} ({}, {})", provider.name, assurance.as_deref().unwrap_or("no level given"), crate::clean(&subject, 300));
            let actor = s(&signer, "email").unwrap_or_default().to_string();
            event::record(k, sys, &mut tx, &request, Entry::new("Identity Verified", &actor).signer(&signer).details(detail)).await?;
        }
        tx.commit().await?;
        Ok(())
    })
    .await
}

/// Phase 2 on return: the service signs the prepared revision's hash; the signature is checked with the signer's
/// certificate, written into the revision, and the revision becomes the working document with the signer Signed, under the
/// request's lock and only while the same revision is pending. Answers whether everyone has now signed.
#[allow(clippy::too_many_arguments)]
async fn signed(k: &Kernel, sys: &Ctx, rid: Uuid, sid: Uuid, provider: &Provider, code: &str, verifier: &str, redirect_uri: &str, c: &Client) -> Result<bool> {
    let mut tx = k.db.tenant_tx(sys.tenant).await?;
    let request = k.get_tx(sys, &mut tx, "SignRequest", rid, false).await?;
    let settings = settings::load(k, sys, &mut tx).await?;
    tx.commit().await?;
    let signer = at_turn(&request, sid)?;
    let pending = s(&signer, "pending_file").and_then(|v| v.parse::<Uuid>().ok());
    let digest = s(&signer, "pending_digest").map(str::to_string);
    let (Some(pending), Some(digest)) = (pending, digest) else { return Err(Error::Conflict("nothing is waiting for your signature: start again".into())) };
    if time(&signer, "pending_until").is_none_or(|t| t <= now()) {
        return Err(Error::Conflict("the prepared signature expired: start again".into()));
    }
    let chain = chain_of(&signer)?;
    let algorithm = algorithm_of(&chain[0])?;
    let placed = document::bytes(k, sys.tenant, pending).await?;
    let attributes = pades::attributes(&placed, Hash::S256, &chain[0]).map_err(Error::invalid)?;
    let message = pades::signed_bytes(&attributes).map_err(Error::invalid)?;
    let hash = Sha256::digest(&message).to_vec();
    if hex::encode(&hash) != digest {
        return Err(Error::Conflict("the prepared signature changed: start again".into()));
    }
    let (b, cut) = pades::ranges(&placed).map_err(Error::invalid)?;
    let byte_digest = Hash::S256.digest(&[&placed[..b], &placed[cut..]]);
    let access = access_token(k, sys, provider, code, verifier, redirect_uri).await?;
    let asked = if provider.returns == "cms" { &byte_digest } else { &hash };
    let answer = call(
        k,
        sys,
        &provider.name,
        "sign_hash",
        json!({"access_token": access, "credential": s(&signer, "provider_reference"), "hash": STANDARD.encode(asked), "algo": algorithm}),
        // One call per prepared revision: a new start prepares a new file, so a refused answer is never replayed to it.
        Some(format!("sign:{rid}:{sid}:{pending}")),
        std::slice::from_ref(&access),
    )
    .await?;
    let value = answer.get("signature").and_then(Value::as_str).ok_or_else(|| Error::Unavailable("the service gave no signature".into()))?;
    let raw =
        STANDARD.decode(value.trim()).or_else(|_| URL_SAFE_NO_PAD.decode(value.trim())).map_err(|_| Error::invalid("the service's signature is not base64"))?;
    let finished = if provider.returns == "cms" {
        pades::put(placed, &raw).map_err(Error::invalid)?
    } else {
        if !pades::verifies(&chain[0], algorithm, &message, &raw) {
            return Err(Error::invalid("the service returned a signature that does not verify with your certificate"));
        }
        let signature = der_signature(algorithm, raw);
        let one =
            Signed { hash: Hash::S256, attributes, signature, algorithm: x509_cert::der::asn1::ObjectIdentifier::new_unwrap(algorithm), chain: chain.clone() };
        let token = match &settings.timestamp_connection {
            Some(connection) => Some(crate::tsa::stamp(k, sys, connection, &crate::tsa::imprint_of(&one.signature)).await?.0),
            None => None,
        };
        pades::assemble(placed, &one, token.as_deref()).map_err(Error::invalid)?
    };
    // The whole file checks: the digest is the prepared one and the signature verifies under the certificate in it.
    match pades::check(&finished) {
        Some(c) if c.valid && c.certificate_sha256.as_deref() == chain[0].to_der().ok().map(|d| hex::encode(Sha256::digest(d))).as_deref() => {}
        Some(c) => return Err(Error::invalid(format!("the signed document does not check: {}", c.problem.unwrap_or_else(|| "another certificate".into())))),
        None => return Err(Error::invalid("the signed document carries no signature")),
    }
    let sha = hex::encode(Sha256::digest(&finished));
    let stored = k.store_file(sys, None, "signed-working.pdf", "application/pdf", &finished).await?;
    let file: Uuid = stored.get("id").and_then(Value::as_str).and_then(|v| v.parse().ok()).ok_or_else(|| Error::internal("stored file without id"))?;
    let subject = s(&signer, "certificate_subject").unwrap_or_default().to_string();
    let applied = with_retry(|| async {
        let mut tx = k.db.tenant_tx(sys.tenant).await?;
        let request = crate::lock_request(k, sys, &mut tx, rid).await?;
        let signer = at_turn(&request, sid)?;
        // Only the revision prepared for this signer, while it is still in time: a late or repeated return does nothing.
        if s(&signer, "pending_digest") != Some(digest.as_str()) || time(&signer, "pending_until").is_none_or(|t| t <= now()) {
            return Err(Error::Conflict("the prepared signature is no longer current: start again".into()));
        }
        let old = s(&request, "working_document").and_then(document::file_id);
        document::attach(&mut tx, sys.tenant, file, "SignRequest", rid).await?;
        k.set_values_tx(sys, &mut tx, "SignRequest", rid, crate::request::obj(json!({"working_document": format!("/files/{file}"), "working_sha256": sha})))
            .await?;
        set_signer(k, sys, &mut tx, sid, json!({"pending_file": null, "pending_digest": null, "pending_until": null})).await?;
        let role = document::role_key(s(&signer, "role").unwrap_or_default());
        let today = sys.today().to_string();
        let values = rows(&request, "fields")
            .into_iter()
            .filter(|f| document::role_key(s(f, "role").unwrap_or_default()) == role)
            .filter_map(|f| {
                let v = match s(&f, "field_type") {
                    Some("Signature") => format!("Signed digitally by {}", s(&signer, "name").unwrap_or_default()),
                    Some("Name") => s(&signer, "name").unwrap_or_default().to_string(),
                    Some("Date Signed") => today.clone(),
                    _ => return None,
                };
                Some((doc_id(&f).ok()?, v))
            })
            .collect();
        let plan = Submission {
            signature: Some(Ink::Typed(s(&signer, "name").unwrap_or_default().to_string())),
            initials: None,
            values,
            images: Vec::new(),
            method: Some(format!(
                "signed digitally through {} ({}, {})",
                provider.name,
                s(&signer, "assurance").unwrap_or("no level given"),
                crate::clean(&subject, 300)
            )),
        };
        let key = token::signing_key(k, &mut tx, sys.tenant).await?;
        let o = signing::Opened { request, signer, key };
        let (_, all) = signing::apply_signature(k, sys, &mut tx, &o, plan, c, &digest).await?;
        tx.commit().await?;
        Ok((old, all))
    })
    .await;
    match applied {
        Ok((old, all)) => {
            let _ = k.delete_file(sys, pending).await;
            if let Some(old) = old {
                let _ = k.delete_file(sys, old).await;
            }
            Ok(all)
        }
        Err(e) => {
            let _ = k.delete_file(sys, file).await;
            Err(e)
        }
    }
}

/// A provider's refusal: in the trail, and a failed attempt towards the signer's lockout.
async fn refused(k: &Kernel, sys: &Ctx, rid: Uuid, sid: Uuid, provider: &Provider, why: &str) -> Result<()> {
    with_retry(|| async {
        let mut tx = k.db.tenant_tx(sys.tenant).await?;
        let request = crate::lock_request(k, sys, &mut tx, rid).await?;
        let Some(signer) = rows(&request, "signers").into_iter().find(|r| id(r, "id") == Some(sid)) else { return Ok(()) };
        let failed = crate::int(&signer, "failed_attempts") + 1;
        let mut values = json!({"failed_attempts": failed});
        if failed >= signing::MAX_ATTEMPTS {
            values["locked_until"] = json!(ts(now() + chrono::Duration::minutes(signing::LOCKOUT_MINUTES)));
        }
        set_signer(k, sys, &mut tx, sid, values).await?;
        let actor = s(&signer, "email").unwrap_or_default().to_string();
        let detail = format!("{}: {}", provider.name, crate::clean(why, 300));
        event::record(k, sys, &mut tx, &request, Entry::new("Provider Refused", &actor).signer(&signer).details(detail)).await?;
        tx.commit().await?;
        Ok(())
    })
    .await
}

/// Upkeep: prepared revisions nobody came back for are forgotten (their files deleted) once their time is over.
pub async fn forget_stale(k: &Kernel, ctx: &Ctx) -> Result<usize> {
    let table = child_table(ctx, "SignRequest", "signers")?;
    let mut tx = k.db.tenant_tx(ctx.tenant).await?;
    let stale: Vec<(Uuid, Uuid)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "select parent_id, id from {table} where tenant_id = $1 and pending_file is not null and pending_until < now() limit 100"
    )))
    .bind(ctx.tenant)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let mut done = 0;
    for (rid, sid) in stale {
        let file = with_retry(|| async {
            let mut tx = k.db.tenant_tx(ctx.tenant).await?;
            let request = crate::lock_request(k, ctx, &mut tx, rid).await?;
            let Some(signer) = rows(&request, "signers").into_iter().find(|r| id(r, "id") == Some(sid)) else { return Ok(None) };
            if time(&signer, "pending_until").is_none_or(|t| t > now()) {
                return Ok(None);
            }
            let file = s(&signer, "pending_file").and_then(|v| v.parse::<Uuid>().ok());
            set_signer(k, ctx, &mut tx, sid, json!({"pending_file": null, "pending_digest": null, "pending_until": null})).await?;
            tx.commit().await?;
            Ok(file)
        })
        .await?;
        if let Some(f) = file {
            let _ = k.delete_file(ctx, f).await;
            done += 1;
        }
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn described(identify: &str) -> Value {
        json!({"base": "https://qtsp.example/csc/v2", "allowed_hosts": ["login.qtsp.example"], "meta": {"sign": {
            "role": "signing", "returns": "raw_signature", "identify": identify, "client_id": "c 1&x",
            "authorize": "https://login.qtsp.example/authorize?hash={hash}&state={state}"}}})
    }

    #[test]
    fn meta_urls_stay_on_the_connections_hosts() {
        let p = Provider::from_description("qtsp", &described("https://qtsp.example/oauth2/authorize?client_id={client_id}")).unwrap();
        assert!(p.url("https://qtsp.example/oauth2/authorize?client_id={client_id}", &[("client_id", "a")]).is_ok());
        assert!(p.url("https://login.qtsp.example/authorize", &[]).is_ok(), "an allowed host");
        for bad in ["https://evil.example/x", "http://qtsp.example/x", "https://qtsp.example@evil.example/x", "javascript:alert(1)", "{x}"] {
            assert!(p.url(bad, &[("x", "https://qtsp.example")]).is_err(), "{bad}");
        }
        // A placeholder cannot change the host: its value is percent-encoded.
        assert!(p.url("https://qtsp.example/{x}", &[("x", "@evil.example/")]).unwrap().starts_with("https://qtsp.example/%40evil.example%2F"));
        assert!(Provider::from_description("x", &json!({"base": "https://a.example"})).unwrap_err().contains("meta.sign"));
        let mut no_authorize = described("https://qtsp.example/a");
        no_authorize["meta"]["sign"].as_object_mut().unwrap().remove("authorize");
        assert!(Provider::from_description("x", &no_authorize).unwrap_err().contains("authorize"));
    }

    #[test]
    fn placeholders_are_percent_encoded() {
        assert_eq!(percent("a b&c=d/é~"), "a%20b%26c%3Dd%2F%C3%A9~");
        let p = Provider::from_description("qtsp", &described("https://qtsp.example/a?client_id={client_id}")).unwrap();
        assert_eq!(p.url("https://qtsp.example/a?client_id={client_id}", &[("client_id", "c 1&x")]).unwrap(), "https://qtsp.example/a?client_id=c%201%26x");
    }

    #[test]
    fn a_state_for_another_signer_or_phase_is_refused() {
        let (key, tenant, request, signer) = (b"k".repeat(32), Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let st = state(&key, tenant, request, signer, 1, 1_900_000_000);
        let (exp, phase, who, tag) = read_state(&st).unwrap();
        assert_eq!((exp, phase, who), (1_900_000_000, 1, signer));
        assert!(state_valid(&key, tenant, request, signer, phase, exp, &tag));
        assert!(!state_valid(&key, tenant, request, signer, 2, exp, &tag), "another phase");
        assert!(!state_valid(&key, tenant, request, Uuid::now_v7(), phase, exp, &tag), "another signer");
        assert!(!state_valid(&key, tenant, Uuid::now_v7(), signer, phase, exp, &tag), "another request");
        assert!(!state_valid(&key, tenant, request, signer, phase, exp + 60, &tag), "a later end");
        assert!(!state_valid(&b"o".repeat(32), tenant, request, signer, phase, exp, &tag), "another workspace key");
        assert!(read_state("short").is_none());
        // The verifier is the state's, and its challenge is S256.
        let v = verifier(&key, &st);
        assert_eq!(v, verifier(&key, &st));
        assert_ne!(v, verifier(&key, &state(&key, tenant, request, signer, 2, 1_900_000_000)));
        assert_eq!(challenge(&v), URL_SAFE_NO_PAD.encode(Sha256::digest(v.as_bytes())));
    }
}
