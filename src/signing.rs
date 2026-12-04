//! What signers do through their links: open the request (only their own fields), fetch the PDF,
//! sign or decline. Every operation locks the request row, so concurrent signers and double
//! submissions serialize; a repeated identical signature is answered like the first.
//!
//! Unknown, malformed or forged tokens are "not found" whatever the reason. A genuine link of a
//! request that is closed, or of a signer who has acted, is "gone" (410) with a message.

use crate::document::{self, coord, role_key};
use crate::event::{self, Entry};
use crate::notice::{self, Outbox};
use crate::request::{self, obj, set_signer};
use crate::{child_table, clean, doc_id, human, id, int, now, pdf, rows, s, seal, signature, time, token, ts};
use ferrum_kernel::{Ctx, Doc, Error, FieldError, Kernel, Result, SiteResponse, Tx, with_retry};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Wrong access codes before a signer is locked out for [`LOCKOUT_MINUTES`].
pub const MAX_ATTEMPTS: i64 = 5;
pub const LOCKOUT_MINUTES: i64 = 15;
/// Largest signing request body (two images and some text values).
pub const MAX_SIGN_BODY: usize = 1024 * 1024;
const MAX_TEXT: usize = 500;

/// Who is calling: the address (hashed before it is kept), the browser, the access code, and the session a signer
/// whose link is not mailed opens their page with (`token::session_token`).
pub struct Client {
    pub ip: String,
    pub user_agent: Option<String>,
    pub access_code: Option<String>,
    pub session: Option<String>,
    /// The brand of the address the page was reached at (the platform's `x-ferrum-brand`).
    pub host_brand: Option<Uuid>,
}

pub enum Reply {
    Ok(Value),
    Gone(String, Value),
}

impl Reply {
    pub fn into_response(self) -> SiteResponse {
        match self {
            Reply::Ok(v) => SiteResponse::json(200, &v),
            Reply::Gone(message, state) => {
                let mut body = json!({"error": "gone", "message": message});
                if let (Value::Object(b), Value::Object(st)) = (&mut body, state) {
                    b.extend(st);
                }
                SiteResponse::json(410, &body)
            }
        }
    }
}

fn not_found() -> Error {
    Error::NotFound("signing link".into())
}

pub async fn system(k: &Kernel, tenant: Uuid) -> Result<Ctx> {
    let mut ctx = Ctx::system(tenant, k.registry.schema(tenant).await?);
    ctx.request_id = format!("sign-{}", Uuid::now_v7());
    Ok(ctx)
}

/// A link opened under the request's row lock.
pub(crate) struct Opened {
    pub(crate) request: Doc,
    pub(crate) signer: Doc,
    pub(crate) key: Vec<u8>,
}

impl Opened {
    fn ip_hash(&self, c: &Client) -> String {
        token::ip_hash(&self.key, &c.ip)
    }
    fn state(&self) -> Value {
        json!({"request_status": s(&self.request, "status"), "signer_status": s(&self.signer, "status")})
    }
    fn my_fields(&self) -> Vec<Doc> {
        let role = role_key(s(&self.signer, "role").unwrap_or_default());
        rows(&self.request, "fields").into_iter().filter(|f| role_key(s(f, "role").unwrap_or_default()) == role).collect()
    }
}

async fn open(k: &Kernel, sys: &Ctx, tx: &mut Tx, token_str: &str, c: &Client) -> Result<Opened> {
    let (signer_id, tag) = token::parse(token_str).ok_or_else(not_found)?;
    let table = child_table(sys, "SignRequest", "signers")?;
    let row: Option<(Uuid, Option<String>, Option<String>)> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!("select parent_id, email, delivery from {table} where tenant_id = $1 and id = $2")))
            .bind(sys.tenant)
            .bind(signer_id)
            .fetch_optional(&mut **tx)
            .await?;
    let (parent, email, delivery) = row.ok_or_else(not_found)?;
    let key = token::signing_key(k, tx, sys.tenant).await?;
    // The tag is checked before anything is locked: forged tokens cost a lookup, nothing more.
    let email = email.unwrap_or_default();
    if !token::link_valid(&key, sys.tenant, parent, signer_id, &email, &tag) {
        return Err(not_found());
    }
    // A signer whose link is not mailed opens their page only with a session the requesting app was given minutes ago.
    let linked = delivery.as_deref().is_some_and(|d| d != "Email");
    if linked && !c.session.as_deref().is_some_and(|t| token::session_valid(&key, sys.tenant, signer_id, &email, t, now().timestamp())) {
        return Err(not_found());
    }
    let request = crate::lock_request(k, sys, tx, parent).await.map_err(|e| match e {
        Error::NotFound(_) => not_found(),
        other => other,
    })?;
    let signer = rows(&request, "signers").into_iter().find(|r| id(r, "id") == Some(signer_id)).ok_or_else(not_found)?;
    // A correction may have changed the email while the lock was awaited.
    if s(&signer, "email").unwrap_or_default() != email || s(&request, "status") == Some("Draft") {
        return Err(not_found());
    }
    Ok(Opened { request, signer, key })
}

/// Whether the link may be used now: `Ok(Some(message))` when it is gone for good.
fn gate(o: &Opened) -> Result<Option<String>> {
    let gone = match s(&o.request, "status") {
        Some("Completed") => Some("Everyone has signed this document; the link no longer works."),
        Some("Declined") => Some("This request was declined, so it can no longer be signed."),
        Some("Voided") => Some("The sender withdrew this request."),
        Some("Expired") => Some("This request has expired."),
        _ if time(&o.request, "expires_at").is_some_and(|t| t <= now()) => Some("This request has expired."),
        _ => match s(&o.signer, "status") {
            Some("Signed") => Some("You have already signed this document."),
            Some("Declined") => Some("You declined to sign this document."),
            Some("Not Needed") => Some("Another signer of your group signed this document for you all."),
            _ => None,
        },
    };
    if let Some(m) = gone {
        return Ok(Some(m.to_string()));
    }
    if s(&o.signer, "status") == Some("Waiting") {
        return Err(Error::Forbidden("it is not your turn to sign yet; you will be sent the link again when it is".into()));
    }
    Ok(None)
}

/// Checks the signer's access code, when they have one. A wrong code counts towards a lockout and
/// is recorded; the caller commits that before returning the error.
async fn access(k: &Kernel, sys: &Ctx, tx: &mut Tx, o: &Opened, c: &Client) -> Result<Option<Error>> {
    let Some(hash) = s(&o.signer, "access_code_hash").map(str::to_string) else { return Ok(None) };
    let at = now();
    if let Some(until) = time(&o.signer, "locked_until").filter(|u| *u > at) {
        return Ok(Some(Error::TooManyRequests(format!("too many wrong access codes; try again after {}", human(until)))));
    }
    let Some(code) = c.access_code.as_deref().map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(Some(Error::Unauthorized("enter the access code the sender gave you".into())));
    };
    let signer = doc_id(&o.signer)?;
    if token::code_matches(code, &hash).await {
        if int(&o.signer, "failed_attempts") > 0 || o.signer.get("locked_until").is_some_and(|v| !v.is_null()) {
            set_signer(k, sys, tx, signer, json!({"failed_attempts": 0, "locked_until": null})).await?;
        }
        return Ok(None);
    }
    let failed = int(&o.signer, "failed_attempts") + 1;
    let locked = (failed >= MAX_ATTEMPTS).then(|| at + chrono::Duration::minutes(LOCKOUT_MINUTES));
    set_signer(k, sys, tx, signer, json!({"failed_attempts": if locked.is_some() { 0 } else { failed }, "locked_until": locked.map(ts)})).await?;
    let detail = if locked.is_some() { format!("wrong access code; locked for {LOCKOUT_MINUTES} minutes") } else { "wrong access code".to_string() };
    let actor = s(&o.signer, "email").unwrap_or_default().to_string();
    event::record(k, sys, tx, &o.request, Entry::new("Access Denied", &actor).signer(&o.signer).client(&o.ip_hash(c), c.user_agent.as_deref()).details(detail))
        .await?;
    Ok(Some(match locked {
        Some(until) => Error::TooManyRequests(format!("too many wrong access codes; try again after {}", human(until))),
        None => Error::Forbidden("wrong access code".into()),
    }))
}

/// The most devices kept per signer.
const DEVICES: usize = 20;

/// First access through a link: the signer has viewed the request. A device not seen before (a keyed hash of its
/// address and browser) is kept, and after the first it is in the trail: a forwarded link shows.
async fn mark_viewed(k: &Kernel, sys: &Ctx, tx: &mut Tx, o: &Opened, c: &Client) -> Result<()> {
    let device = token::ip_hash(&o.key, &format!("{}|{}", c.ip, c.user_agent.as_deref().unwrap_or_default()));
    let mut devices: Vec<String> =
        o.signer.get("devices").and_then(Value::as_array).map(|a| a.iter().filter_map(|d| d.as_str().map(str::to_string)).collect()).unwrap_or_default();
    let first = o.signer.get("viewed_at").is_none_or(Value::is_null);
    let new_device = !devices.contains(&device);
    if !first && !new_device {
        return Ok(());
    }
    let another = new_device && !devices.is_empty();
    if new_device {
        devices.push(device);
        let extra = devices.len().saturating_sub(DEVICES);
        devices.drain(..extra);
    }
    let mut patch = json!({"devices": devices});
    if first {
        patch["status"] = json!("Viewed");
        patch["viewed_at"] = json!(ts(now()));
    }
    set_signer(k, sys, tx, doc_id(&o.signer)?, patch).await?;
    if first || another {
        let actor = s(&o.signer, "email").unwrap_or_default().to_string();
        let entry = Entry::new("Viewed", &actor).signer(&o.signer).client(&o.ip_hash(c), c.user_agent.as_deref());
        event::record(k, sys, tx, &o.request, if first { entry } else { entry.details("another device") }).await?;
    }
    Ok(())
}

/// A link that is still usable, or gone for good (with a message).
pub enum Gate<T> {
    Open(T),
    Gone(String, Value),
}

impl Gate<Value> {
    pub fn reply(self) -> Reply {
        match self {
            Gate::Open(v) => Reply::Ok(v),
            Gate::Gone(m, st) => Reply::Gone(m, st),
        }
    }
}

/// Opens a link, applies the gate and the access code, records the first view, then runs `then`
/// in the same transaction (which `then` commits).
pub(crate) async fn with_link<T, F, Fut>(k: &Kernel, tenant: Uuid, token_str: &str, c: &Client, then: F) -> Result<Gate<T>>
where
    F: Fn(Opened, Tx, Ctx) -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    let sys = system(k, tenant).await?;
    with_retry(|| async {
        let mut tx = k.db.tenant_tx(tenant).await?;
        let o = open(k, &sys, &mut tx, token_str, c).await?;
        if let Some(message) = gate(&o)? {
            tx.rollback().await?;
            return Ok(Gate::Gone(message, o.state()));
        }
        if let Some(e) = access(k, &sys, &mut tx, &o, c).await? {
            tx.commit().await?;
            return Err(e);
        }
        mark_viewed(k, &sys, &mut tx, &o, c).await?;
        then(o, tx, sys.clone()).await.map(Gate::Open)
    })
    .await
}

fn field_view(f: &Doc, signer: &Doc) -> Value {
    let mut v = json!({
        "id": s(f, "id"), "field_type": s(f, "field_type"), "label": s(f, "label"), "page": int(f, "page"),
        "x": coord(f, "x"), "y": coord(f, "y"), "width": coord(f, "width"), "height": coord(f, "height"), "required": crate::b(f, "required"),
        "document_no": document::document_no(f),
    });
    match s(f, "field_type") {
        Some("Dropdown") => v["options"] = json!(document::choices(f)),
        Some("Radio") => {
            v["options"] = json!(document::choices(f));
            v["option_boxes"] = json!(document::option_boxes(f));
        }
        Some("Number") => {
            v["min_value"] = json!(s(f, "min_value"));
            v["max_value"] = json!(s(f, "max_value"));
            v["decimals"] = json!(int(f, "decimals"));
        }
        Some("Attachment") => {
            v["accept"] = json!(document::accepted(f));
            // What the signer already uploaded for it: its name and size, never another signer's.
            let up = signer.get("attachments").and_then(|a| a.get(s(f, "id").unwrap_or_default()));
            v["uploaded"] = json!(up.map(|u| json!({"name": u.get("name"), "size": u.get("size"), "file": u.get("file")})));
        }
        _ => {}
    }
    v
}

/// `GET /signing/{token}`: the request as this signer may see it.
pub async fn view(k: &Kernel, tenant: Uuid, token_str: &str, c: &Client) -> Result<Reply> {
    let gate = with_link(k, tenant, token_str, c, |o, mut tx, sys| async move {
        let settings = crate::settings::load(k, &sys, &mut tx).await?;
        let sender = notice::sender_of(&mut tx, tenant, &o.request).await?;
        let slug = crate::settings::slug(&mut tx, tenant).await?;
        let payment = crate::payments::view(k, &sys, &mut tx, &o.request, &o.signer).await?;
        tx.commit().await?;
        // Sign Settings' brand, else the address's, else the workspace's default.
        let brand = k.public_brand(tenant, settings.brand, c.host_brand).await?.map(|b| b.boot(&slug));
        let r = &o.request;
        let mine = o.my_fields();
        let needs = |t: &str| mine.iter().any(|f| s(f, "field_type") == Some(t));
        let pages_of =
            |ps: &[pdf::PageSize]| -> Vec<Value> { ps.iter().enumerate().map(|(i, p)| json!({"page": i + 1, "width": p.width, "height": p.height})).collect() };
        let pages: Vec<Value> = pages_of(&document::page_sizes(r).unwrap_or_default());
        // Every document of the request: the main one first (`pages` above stays its pages, for pages that know of one).
        let documents: Vec<Value> =
            document::documents(r).iter().map(|d| json!({"n": d.n, "name": d.name, "sha256": d.sha256, "pages": pages_of(&d.pages)})).collect();
        Ok(json!({
            "request": {
                "number": s(r, "number"), "title": s(r, "title"), "message": s(r, "message"), "status": s(r, "status"),
                "signing_mode": s(r, "signing_mode"), "expires_at": s(r, "expires_at"), "document_name": s(r, "document_name"),
                "document_sha256": s(r, "document_sha256"), "pages": pages, "documents": documents,
                "sender": {"organization": settings.sender_name, "name": sender.as_ref().map(|x| &x.0), "email": sender.as_ref().map(|x| &x.1)},
            },
            "signer": {"role": s(&o.signer, "role"), "name": s(&o.signer, "name"), "email": s(&o.signer, "email"), "status": "Viewed"},
            "fields": mine.iter().map(|f| field_view(f, &o.signer)).collect::<Vec<_>>(),
            "needs": {"signature": needs("Signature"), "initials": needs("Initials")},
            "identity": {"code": request::code_channel(r, &o.signer), "verified": o.signer.get("identity_verified_at").is_some_and(|v| !v.is_null())},
            // A step with a provider (who they are; for a digital signature, then the signature itself): its connection and
            // which step is next (1, then 2 for a digital signature).
            "provider": (request::identity_step(r, &o.signer) == Some("provider")).then(|| json!({
                "name": crate::provider::connection_of(r), "digital": crate::provider::digital(r), "level": s(r, "signature_level"),
                "next": if o.signer.get("identity_verified_at").is_none_or(Value::is_null) { 1 } else { 2 },
            })),
            "can_reassign": crate::b(r, "allow_reassign"),
            // Where the page sends the signer when they are done: given with a link the app that opened the page asked for,
            // never for a mailed link.
            "return_url": notice::linked(&o.signer).then(|| s(&o.signer, "return_url")).flatten(),
            // The workspace's own words, or null: the page shows Sign's sentence in the signer's language.
            "consent": settings.consent_text,
            "brand": brand,
            // A payment collected at signing: how much, where it stands, whether this signer pays (S11-G8).
            "payment": payment,
        }))
    })
    .await?;
    Ok(gate.reply())
}

/// `POST /signing/{token}/payment`: the paying signer's payment page (`{pay_url}`), started under the request's lock.
pub async fn pay(k: &Kernel, tenant: Uuid, token_str: &str, c: &Client) -> Result<Reply> {
    let gate = with_link(k, tenant, token_str, c, |o, mut tx, sys| async move {
        // Paying is part of signing: with a code or a provider step asked, only once it is confirmed (a forwarded link
        // opens no payment page).
        if code_pending(&o) {
            tx.commit().await?;
            return Err(Error::Forbidden("confirm who you are before paying".into()));
        }
        let answer = crate::payments::start(k, &sys, &mut tx, &o.request, &o.signer).await;
        // Kept: the payment's page, or the sender told that the payment can no longer be taken.
        if answer.is_ok() || matches!(&answer, Err(Error::Unavailable(m)) if m == crate::payments::UNAVAILABLE) {
            tx.commit().await?;
        }
        answer
    })
    .await?;
    Ok(gate.reply())
}

/// `GET /signing/{token}/document?n=`: the original PDF `(file name, bytes)`, after checking it
/// still matches its hash.
pub async fn document(k: &Kernel, tenant: Uuid, token_str: &str, c: &Client, n: usize) -> Result<Gate<(String, Vec<u8>)>> {
    let gate = with_link(k, tenant, token_str, c, |o, tx, _sys| async move {
        tx.commit().await?;
        // Document `n` of the request (1 is the main one).
        let d = document::documents(&o.request).into_iter().find(|d| d.n == n).ok_or_else(not_found)?;
        Ok((d.file, d.sha256, d.name))
    })
    .await?;
    let (file, sha, name) = match gate {
        Gate::Open(v) => v,
        Gate::Gone(m, st) => return Ok(Gate::Gone(m, st)),
    };
    let bytes = document::bytes(k, tenant, file).await.map_err(|_| Error::Unavailable("the document cannot be read right now".into()))?;
    if hex::encode(Sha256::digest(&bytes)) != sha {
        return Err(Error::Unavailable("the document failed its integrity check; contact the sender".into()));
    }
    Ok(Gate::Open((name, bytes)))
}

/// A drawn (PNG data URL) or typed mark.
pub(crate) enum Ink {
    Drawn(String),
    Typed(String),
    /// Typed in a script the standard fonts cannot show: the browser's drawing of it (stamped) and the text (kept).
    Rendered(String, String),
}

fn ink(v: Option<&Value>, what: &str) -> std::result::Result<Option<Ink>, FieldError> {
    let bad = |m: String| FieldError::new(what, m);
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(m)) => match (m.get("image").and_then(Value::as_str), m.get("text").and_then(Value::as_str)) {
            (Some(url), None) => {
                signature::decode(&signature::png_bytes(url).map_err(bad)?).map_err(bad)?;
                Ok(Some(Ink::Drawn(url.to_string())))
            }
            (None, Some(t)) => Ok(Some(Ink::Typed(signature::typed(t).map_err(bad)?))),
            // Typed text with the browser's drawing of it: the drawing is kept only when the fonts cannot show the text.
            (Some(url), Some(t)) => {
                let t = signature::typed(t).map_err(bad)?;
                if pdf::shows(&t) {
                    return Ok(Some(Ink::Typed(t)));
                }
                signature::decode(&signature::png_bytes(url).map_err(bad)?).map_err(bad)?;
                Ok(Some(Ink::Rendered(url.to_string(), t)))
            }
            _ => Err(bad("send {\"image\": \"data:image/png;base64,...\"}, {\"text\": \"...\"} or both".into())),
        },
        Some(_) => Err(bad("send either {\"image\": ...} or {\"text\": ...}".into())),
    }
}

/// The validated submission: the signer's marks and every field's value.
pub(crate) struct Submission {
    pub(crate) signature: Option<Ink>,
    pub(crate) initials: Option<Ink>,
    pub(crate) values: Vec<(Uuid, String)>,
    /// How they signed, for the trail, when not drawn or typed on the page (a digital signature).
    pub(crate) method: Option<String>,
}

fn prepare(o: &Opened, body: &Map<String, Value>, today: &str) -> Result<Submission> {
    let mut errors = Vec::new();
    if body.get("consent") != Some(&Value::Bool(true)) {
        errors.push(FieldError::new("consent", "confirm that you agree to sign electronically"));
    }
    let mine = o.my_fields();
    let empty = Map::new();
    let values = match body.get("values") {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(m)) => m,
        Some(_) => return Err(Error::field("values", "must be an object of field id → value")),
    };
    // Only the signer's own mark may be drawn by their browser; a field's value is stamped as typed.
    if body.get("images").is_some_and(|v| !v.is_null()) {
        return Err(Error::field("images", "a field's value is stamped as typed; only your signature and initials may be drawn"));
    }
    for key in values.keys() {
        let entry = mine.iter().find(|f| s(f, "id") == Some(key.as_str()));
        if !entry.is_some_and(|f| matches!(s(f, "field_type"), Some("Text" | "Checkbox" | "Dropdown" | "Radio" | "Number" | "Attachment"))) {
            errors.push(FieldError::new(format!("values.{key}"), "is not one of your fields that take a value"));
        }
    }
    let signature = ink(body.get("signature"), "signature").unwrap_or_else(|e| {
        errors.push(e);
        None
    });
    let mut initials = ink(body.get("initials"), "initials").unwrap_or_else(|e| {
        errors.push(e);
        None
    });
    let has = |t: &str| mine.iter().any(|f| s(f, "field_type") == Some(t));
    if has("Signature") && signature.is_none() {
        errors.push(FieldError::new("signature", "draw or type your signature"));
    }
    if has("Initials") && initials.is_none() {
        let from = match &signature {
            Some(Ink::Typed(t) | Ink::Rendered(_, t)) => t.clone(),
            _ => s(&o.signer, "name").unwrap_or_default().to_string(),
        };
        let derived = signature::initials_of(&from);
        if derived.is_empty() {
            errors.push(FieldError::new("initials", "add your initials"));
        } else {
            initials = Some(Ink::Typed(derived));
        }
    }
    let mut out = Vec::new();
    for f in &mine {
        let fid = doc_id(f)?;
        let label = s(f, "label").or(s(f, "field_type")).unwrap_or("field").to_string();
        let required = crate::b(f, "required");
        let at = |m: &str| FieldError::new(format!("values.{fid}"), format!("{label}: {m}"));
        let value = match s(f, "field_type") {
            Some("Signature") => signature.as_ref().map(|i| match i {
                Ink::Drawn(_) => "Drawn signature".to_string(),
                Ink::Typed(t) | Ink::Rendered(_, t) => t.clone(),
            }),
            Some("Initials") => initials.as_ref().map(|i| match i {
                Ink::Drawn(_) => "Drawn initials".to_string(),
                Ink::Typed(t) | Ink::Rendered(_, t) => t.clone(),
            }),
            Some("Name") => s(&o.signer, "name").map(str::to_string),
            Some("Date Signed") => Some(today.to_string()),
            Some("Checkbox") => match values.get(fid.to_string().as_str()) {
                None | Some(Value::Null) | Some(Value::Bool(false)) if required => {
                    errors.push(at("tick this box to sign"));
                    None
                }
                None | Some(Value::Null) | Some(Value::Bool(false)) => Some("No".to_string()),
                Some(Value::Bool(true)) => Some("Yes".to_string()),
                Some(_) => {
                    errors.push(at("must be true or false"));
                    None
                }
            },
            Some("Dropdown" | "Radio") => match values.get(fid.to_string().as_str()) {
                None | Some(Value::Null) => {
                    if required {
                        errors.push(at("choose one"));
                    }
                    None
                }
                Some(Value::String(v)) if document::choices(f).iter().any(|c| c == v) => Some(v.clone()),
                Some(_) => {
                    errors.push(at("is not one of the choices"));
                    None
                }
            },
            Some("Number") => match values.get(fid.to_string().as_str()) {
                None | Some(Value::Null) => {
                    if required {
                        errors.push(at("is required"));
                    }
                    None
                }
                Some(v @ (Value::String(_) | Value::Number(_))) => match number(f, v) {
                    Ok(n) if pdf::fit_text(&n, coord(f, "width").unwrap_or_default(), coord(f, "height").unwrap_or_default()).is_some() => Some(n),
                    Ok(_) => {
                        errors.push(at("too long to fit its box"));
                        None
                    }
                    Err(m) => {
                        errors.push(at(&m));
                        None
                    }
                },
                Some(_) => {
                    errors.push(at("must be a number"));
                    None
                }
            },
            Some("Attachment") => {
                let uploaded = o.signer.get("attachments").and_then(|a| a.get(fid.to_string())).and_then(|u| u.get("file")).and_then(Value::as_str);
                match (values.get(fid.to_string().as_str()), uploaded) {
                    (None | Some(Value::Null), None) => {
                        if required {
                            errors.push(at("upload a file"));
                        }
                        None
                    }
                    // The value is the file this signer uploaded for this field, no other.
                    (None | Some(Value::Null), Some(file)) => Some(file.to_string()),
                    (Some(Value::String(v)), Some(file)) if v == file => Some(file.to_string()),
                    (Some(_), _) => {
                        errors.push(at("is not the file you uploaded here"));
                        None
                    }
                }
            }
            _ => match values.get(fid.to_string().as_str()) {
                None | Some(Value::Null) => None,
                Some(Value::String(t)) => Some(clean(t, MAX_TEXT + 1)).filter(|t| !t.is_empty()),
                Some(_) => {
                    errors.push(at("must be text"));
                    None
                }
            }
            .and_then(|t| {
                if t.chars().count() > MAX_TEXT {
                    errors.push(at(&format!("at most {MAX_TEXT} characters")));
                    None
                } else if pdf::fit_text(&t, coord(f, "width").unwrap_or_default(), coord(f, "height").unwrap_or_default()).is_none() {
                    errors.push(at("too long to fit its box"));
                    None
                } else {
                    Some(t)
                }
            }),
        };
        match value {
            Some(v) => out.push((fid, v)),
            None if required && s(f, "field_type") == Some("Text") => errors.push(at("is required")),
            None => {}
        }
    }
    if errors.is_empty() { Ok(Submission { signature, initials, values: out, method: None }) } else { Err(Error::Validation(errors)) }
}

/// A Number field's value: a decimal with at most the field's places, within its bounds, as text without trailing zeros.
fn number(f: &Doc, v: &Value) -> std::result::Result<String, String> {
    let given = match v {
        Value::String(t) => Value::String(t.trim().to_string()),
        other => other.clone(),
    };
    let d = ferrum_kernel::value::parse_decimal(&given).map_err(|_| "must be a number".to_string())?.normalize();
    let places = int(f, "decimals").clamp(0, 6) as u32;
    if d.scale() > places {
        return Err(if places == 0 { "must be a whole number".into() } else { format!("at most {places} places after the point") });
    }
    for (key, below) in [("min_value", true), ("max_value", false)] {
        if let Some(Ok(b)) = s(f, key).map(|b| ferrum_kernel::value::parse_decimal(&Value::String(b.to_string())))
            && (if below { d < b } else { d > b })
        {
            return Err(format!("must be {} {}", if below { "at least" } else { "at most" }, b.normalize()));
        }
    }
    Ok(d.to_string())
}

/// `POST /signing/{token}/sign`.
pub async fn sign(k: &Kernel, tenant: Uuid, token_str: &str, c: &Client, raw: &[u8]) -> Result<Reply> {
    if raw.len() > MAX_SIGN_BODY {
        return Err(Error::invalid(format!("the request is larger than {} KB", MAX_SIGN_BODY / 1024)));
    }
    let body: Map<String, Value> = match serde_json::from_slice(raw) {
        Ok(Value::Object(m)) => m,
        _ => return Err(Error::invalid("send a JSON object")),
    };
    let submission = hex::encode(Sha256::digest(raw));
    let sys = system(k, tenant).await?;
    // Values the document's standard fonts cannot show, printed by the PDF service before the transaction that records them.
    let printed = print_values(k, &sys, token_str, c, &body).await?;
    let recorded = with_retry(|| async {
        let mut tx = k.db.tenant_tx(tenant).await?;
        let o = open(k, &sys, &mut tx, token_str, c).await?;
        // A repeated submission (a retry after a lost answer) gets the first one's answer.
        if s(&o.signer, "status") == Some("Signed") {
            tx.rollback().await?;
            if s(&o.signer, "submission_hash") == Some(submission.as_str()) {
                return Ok((Reply::Ok(json!({"status": "Signed", "request_status": s(&o.request, "status"), "replayed": true})), None, vec![]));
            }
            return Err(Error::Conflict("you have already signed this document".into()));
        }
        if let Some(message) = gate(&o)? {
            tx.rollback().await?;
            return Ok((Reply::Gone(message, o.state()), None, vec![]));
        }
        if let Some(e) = access(k, &sys, &mut tx, &o, c).await? {
            tx.commit().await?;
            return Err(e);
        }
        if crate::provider::digital(&o.request) {
            tx.rollback().await?;
            return Err(Error::Forbidden("this request is signed digitally through your trust service: approve your signature there".into()));
        }
        if code_pending(&o) {
            tx.rollback().await?;
            let why = if request::code_channel(&o.request, &o.signer).is_some() {
                "confirm the code we sent you before signing"
            } else {
                "confirm who you are before signing"
            };
            return Err(Error::Forbidden(why.into()));
        }
        // The signer who pays signs once their payment is authorised (S11-G8).
        crate::payments::gate(&sys, &o.request, &o.signer)?;
        let plan = prepare(&o, &body, &sys.today().to_string())?;
        // Each printed value is kept beside the value it prints, the file the request's; only for the value it printed.
        let kept: Vec<(Uuid, Uuid)> =
            printed.iter().filter(|(fid, _, v)| plan.values.iter().any(|(f, w)| f == fid && w == v)).map(|(fid, file, _)| (*fid, *file)).collect();
        let rid = doc_id(&o.request)?;
        let (status, all_signed) = apply_signature(k, &sys, &mut tx, &o, plan, c, &submission).await?;
        for (fid, file) in &kept {
            k.set_child_values_tx(&sys, &mut tx, "SignRequest", "fields", *fid, obj(json!({"value_file": file.to_string()}))).await?;
            document::attach(&mut tx, tenant, *file, "SignRequest", rid).await?;
        }
        tx.commit().await?;
        Ok((Reply::Ok(json!({"status": "Signed", "request_status": status, "replayed": false})), all_signed.then_some(rid), kept))
    })
    .await;
    // A refusal, or a value not kept: its printed form goes.
    let kept: Vec<Uuid> = recorded.as_ref().map(|r| r.2.iter().map(|(_, f)| *f).collect()).unwrap_or_default();
    let unkept: Vec<Uuid> = printed.iter().filter(|(_, f, _)| !kept.contains(f)).map(|(_, f, _)| *f).collect();
    for file in unkept {
        let _ = k.delete_file(&sys, file).await;
    }
    let (reply, seal_id, _) = recorded?;
    let Some(rid) = seal_id else { return Ok(reply) };
    // The last signature: seal now. A failure is kept on the request and retried by maintenance.
    let completed = matches!(seal::seal(k, tenant, rid).await, Ok(true));
    Ok(match reply {
        Reply::Ok(mut v) => {
            if completed {
                v["request_status"] = json!("Completed");
            }
            Reply::Ok(v)
        }
        other => other,
    })
}

/// The field types whose value is stamped as text (see `seal::stamps`).
const TEXT_MARKS: [&str; 5] = ["Name", "Date Signed", "Text", "Dropdown", "Number"];

/// sign-font: the values of a submission the document's standard fonts cannot show, each printed by the server's PDF service
/// as a one-line PDF the size of its box and stored: `(field row, file, value)`. Run before (and outside) the transaction
/// that records the signature, and only for a signer the link, its code and its turn let sign now (anything else is
/// refused by that transaction, with nothing printed).
async fn print_values(k: &Kernel, sys: &Ctx, token_str: &str, c: &Client, body: &Map<String, Value>) -> Result<Vec<(Uuid, Uuid, String)>> {
    let mut tx = k.db.tenant_tx(sys.tenant).await?;
    let opened = open(k, sys, &mut tx, token_str, c).await;
    tx.rollback().await?;
    let Ok(o) = opened else { return Ok(vec![]) };
    let ready = s(&o.signer, "status") != Some("Signed")
        && matches!(gate(&o), Ok(None))
        && !crate::provider::digital(&o.request)
        && !code_pending(&o)
        && crate::payments::gate(&sys, &o.request, &o.signer).is_ok()
        && code_given(&o, c).await;
    let Some(plan) = ready.then(|| prepare(&o, body, &sys.today().to_string()).ok()).flatten() else { return Ok(vec![]) };
    let fields = o.my_fields();
    let todo: Vec<(&Doc, Uuid, String)> = plan
        .values
        .iter()
        .filter(|(_, v)| !pdf::shows(v))
        .filter_map(|(fid, v)| fields.iter().find(|f| id(f, "id") == Some(*fid)).map(|f| (f, *fid, v.clone())))
        .filter(|(f, _, _)| s(f, "field_type").is_some_and(|t| TEXT_MARKS.contains(&t)))
        .collect();
    if todo.is_empty() {
        return Ok(vec![]);
    }
    if !k.pdf_enabled() {
        let errors = todo
            .iter()
            .map(|(f, fid, _)| {
                let label = s(f, "label").or(s(f, "field_type")).unwrap_or("field");
                FieldError::new(
                    format!("values.{fid}"),
                    format!("{label}: this value has characters the document's fonts cannot show, and this server has no PDF service to print them"),
                )
            })
            .collect();
        return Err(Error::Validation(errors));
    }
    let mut made: Vec<(Uuid, Uuid, String)> = Vec::new();
    for (f, fid, v) in todo {
        match print_one(k, sys, f, &v).await {
            Ok(file) => made.push((fid, file, v)),
            Err(e) => {
                for (_, file, _) in &made {
                    let _ = k.delete_file(sys, *file).await;
                }
                return Err(e);
            }
        }
    }
    Ok(made)
}

/// Whether the signer's access code, when they have one, is the one given (read only: [`access`] counts a wrong one).
async fn code_given(o: &Opened, c: &Client) -> bool {
    let Some(hash) = s(&o.signer, "access_code_hash") else { return true };
    if time(&o.signer, "locked_until").is_some_and(|u| u > now()) {
        return false;
    }
    match c.access_code.as_deref().map(str::trim).filter(|v| !v.is_empty()) {
        Some(code) => token::code_matches(code, hash).await,
        None => false,
    }
}

/// One value printed by the PDF service: a page the size of the field's box, the value on one line at the size a Text mark
/// would take, escaped; checked to be one page and stored.
async fn print_one(k: &Kernel, sys: &Ctx, f: &Doc, v: &str) -> Result<Uuid> {
    let (w, h) = (coord(f, "width").unwrap_or_default(), coord(f, "height").unwrap_or_default());
    let size = pdf::text_size(v, w, h);
    let html = format!(
        "<!doctype html><meta charset=utf-8><style>@page{{size:{w}pt {h}pt;margin:0}}html,body{{margin:0}}div{{width:{w}pt;height:{h}pt;line-height:{h}pt;font-size:{size}pt;white-space:nowrap;overflow:hidden;font-family:sans-serif}}</style><div dir=auto>{}</div>",
        escape(v)
    );
    let bytes = k.html_to_pdf(&html).await?;
    let pages = tokio::task::spawn_blocking({
        let bytes = bytes.clone();
        move || pdf::inspect(&bytes)
    })
    .await
    .map_err(|_| Error::internal("reading a printed value failed"))?
    .map_err(|e| Error::internal(format!("the PDF service printed a value that cannot be read: {e}")))?;
    if pages.len() != 1 {
        return Err(Error::internal("the PDF service printed a value on more than one page"));
    }
    let stored = k.store_file(sys, None, "value.pdf", "application/pdf", &bytes).await?;
    stored.get("id").and_then(Value::as_str).and_then(|v| v.parse().ok()).ok_or_else(|| Error::internal("stored file without id"))
}

/// Text as HTML takes it: `& < > " '` escaped.
fn escape(v: &str) -> String {
    v.chars()
        .map(|ch| match ch {
            '&' => "&amp;".to_string(),
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '"' => "&quot;".to_string(),
            '\'' => "&#39;".to_string(),
            other => other.to_string(),
        })
        .collect()
}

pub(crate) async fn apply_signature(k: &Kernel, sys: &Ctx, tx: &mut Tx, o: &Opened, plan: Submission, c: &Client, submission: &str) -> Result<(String, bool)> {
    let at = ts(now());
    let mut values = json!({
        "status": "Signed", "signed_at": at, "ip_hash": o.ip_hash(c), "user_agent": c.user_agent.as_deref().map(|u| clean(u, 500)),
        "submission_hash": submission, "failed_attempts": 0, "locked_until": null,
    });
    for (kind, mark) in [("signature", &plan.signature), ("initials", &plan.initials)] {
        match mark {
            Some(Ink::Drawn(url)) => values[format!("{kind}_image")] = json!(url),
            Some(Ink::Typed(t)) => values[format!("{kind}_text")] = json!(t),
            Some(Ink::Rendered(url, t)) => {
                values[format!("{kind}_image")] = json!(url);
                values[format!("{kind}_text")] = json!(t);
            }
            None => {}
        }
    }
    let sid = doc_id(&o.signer)?;
    set_signer(k, sys, tx, sid, values).await?;
    for (fid, v) in &plan.values {
        k.set_child_values_tx(sys, tx, "SignRequest", "fields", *fid, obj(json!({"value": v}))).await?;
    }
    let actor = s(&o.signer, "email").unwrap_or_default().to_string();
    let method = match (&plan.method, &plan.signature) {
        (Some(m), _) => m.as_str(),
        (None, Some(Ink::Drawn(_))) => "signature drawn",
        (None, Some(Ink::Rendered(..))) => "signature typed, drawn by the signer's browser",
        _ => "signature typed",
    };
    let method = match s(&o.signer, "hosted_by") {
        Some(host) if s(&o.signer, "delivery") == Some("In Person") => format!("{method}; signed in person, hosted by {host}"),
        _ => method.to_string(),
    };
    event::record(k, sys, tx, &o.request, Entry::new("Signed", &actor).signer(&o.signer).client(&o.ip_hash(c), c.user_agent.as_deref()).details(method))
        .await?;

    // The others of their group are not needed any more: one of them signed for all.
    let rid = doc_id(&o.request)?;
    if let Some(group) = s(&o.signer, "signing_group").map(str::to_lowercase) {
        for other in rows(&o.request, "signers").iter().filter(|r| {
            id(r, "id") != Some(sid)
                && s(r, "signing_group").is_some_and(|g| g.to_lowercase() == group)
                && !matches!(s(r, "status"), Some("Signed" | "Declined" | "Not Needed"))
        }) {
            set_signer(k, sys, tx, doc_id(other)?, json!({"status": "Not Needed"})).await?;
            let detail = format!("{} signed for the group", s(&o.signer, "name").unwrap_or("another signer"));
            event::record(k, sys, tx, &o.request, Entry::new("Not Needed", "system").signer(other).details(detail)).await?;
        }
    }
    // Who signs next: the request as it now stands.
    let mut after = k.get_tx(sys, tx, "SignRequest", rid, false).await?;
    let all_signed = request::signed_by_all(&after);
    if !all_signed && request::sequential(&after) {
        let next: Vec<Doc> = request::turn(&after).into_iter().filter(|r| s(r, "status") == Some("Waiting")).collect();
        if !next.is_empty() {
            let out = Outbox::load(k, sys, tx).await?;
            let mut links = Vec::new();
            for sg in &next {
                set_signer(k, sys, tx, doc_id(sg)?, json!({"status": "Sent", "sent_at": at})).await?;
            }
            after = k.get_tx(sys, tx, "SignRequest", rid, false).await?;
            for sg in request::turn(&after).iter().filter(|r| next.iter().any(|n| n.get("id") == r.get("id"))) {
                let emailed = out.invite(k, sys, tx, &after, sg, false).await?;
                let detail = notice::given(sg, emailed, false);
                event::record(k, sys, tx, &after, Entry::new("Sent", "system").signer(sg).details(detail)).await?;
                links.push(notice::link_row(&out, &after, sg, emailed)?);
            }
            if !out.mail {
                let names: Vec<&str> = next.iter().filter_map(|r| s(r, "name")).collect();
                let title = format!("{}: it is {}'s turn to sign", s(&after, "number").unwrap_or_default(), names.join(", "));
                let body: Vec<String> = links.iter().filter_map(|l| Some(format!("{}: {}", l["email"].as_str()?, l["url"].as_str()?))).collect();
                notice::notify_sender(tx, sys.tenant, &after, &title, Some(&format!("Send them their link:\n{}", body.join("\n")))).await?;
            }
        }
    }
    let status = if s(&after, "status") == Some("Sent") { "In Progress" } else { s(&after, "status").unwrap_or("In Progress") };
    k.update_tx(sys, tx, "SignRequest", rid, obj(json!({"status": status})), None).await?;
    Ok((status.to_string(), all_signed))
}

/// `POST /signing/{token}/decline` with `{reason}`.
pub async fn decline(k: &Kernel, tenant: Uuid, token_str: &str, c: &Client, raw: &[u8]) -> Result<Reply> {
    let body: Map<String, Value> = match serde_json::from_slice(raw) {
        Ok(Value::Object(m)) if raw.len() <= 64 * 1024 => m,
        _ => return Err(Error::invalid("send a JSON object with a reason")),
    };
    let reason = body
        .get("reason")
        .and_then(Value::as_str)
        .map(|r| clean(r, 1000))
        .filter(|r| !r.is_empty())
        .ok_or_else(|| Error::field("reason", "tell the sender why you decline"))?;
    let sys = system(k, tenant).await?;
    with_retry(|| async {
        let mut tx = k.db.tenant_tx(tenant).await?;
        let o = open(k, &sys, &mut tx, token_str, c).await?;
        if s(&o.signer, "status") == Some("Declined") {
            tx.rollback().await?;
            return Ok(Reply::Ok(json!({"status": "Declined", "request_status": s(&o.request, "status"), "replayed": true})));
        }
        if let Some(message) = gate(&o)? {
            tx.rollback().await?;
            return Ok(Reply::Gone(message, o.state()));
        }
        if let Some(e) = access(k, &sys, &mut tx, &o, c).await? {
            tx.commit().await?;
            return Err(e);
        }
        let at = ts(now());
        let sid = doc_id(&o.signer)?;
        let ua = c.user_agent.as_deref().map(|u| clean(u, 500));
        set_signer(
            k,
            &sys,
            &mut tx,
            sid,
            json!({"status": "Declined", "declined_at": at, "decline_reason": reason, "ip_hash": o.ip_hash(c), "user_agent": ua}),
        )
        .await?;
        let actor = s(&o.signer, "email").unwrap_or_default().to_string();
        event::record(
            k,
            &sys,
            &mut tx,
            &o.request,
            Entry::new("Declined", &actor).signer(&o.signer).client(&o.ip_hash(c), c.user_agent.as_deref()).details(reason.clone()),
        )
        .await?;
        let rid = doc_id(&o.request)?;
        let done = k.update_tx(&sys, &mut tx, "SignRequest", rid, obj(json!({"status": "Declined"})), None).await?;
        crate::envelope::ended(k, &mut tx, &sys, &done, "Declined").await?;
        let title = format!("{} declined {}", s(&o.signer, "name").unwrap_or("A signer"), s(&done, "number").unwrap_or_default());
        notice::notify_sender(&mut tx, tenant, &done, &title, Some(&reason)).await?;
        tx.commit().await?;
        Ok(Reply::Ok(json!({"status": "Declined", "request_status": "Declined", "replayed": false})))
    })
    .await
}

/// `POST /signing/{token}/code`: sends the signer the one-time code their request asks for, by e-mail or text
/// message (the platform's codes: ten minutes, once, five tries, five sends an hour).
pub async fn send_code(k: &Kernel, tenant: Uuid, token_str: &str, c: &Client) -> Result<Reply> {
    let gate = with_link(k, tenant, token_str, c, |o, mut tx, sys| async move {
        let channel = request::code_channel(&o.request, &o.signer).ok_or_else(|| Error::invalid("no code is asked of you"))?;
        let to = code_recipient(&o.signer, channel)?;
        k.send_code(&mut tx, &sys, &code_purpose(&o.signer)?, CODE_TEMPLATE, &to, channel).await?;
        let actor = s(&o.signer, "email").unwrap_or_default().to_string();
        let detail = if channel == "email" { "One-time code sent by e-mail".to_string() } else { "One-time code sent by text message".to_string() };
        event::record(
            k,
            &sys,
            &mut tx,
            &o.request,
            Entry::new("Code Sent", &actor).signer(&o.signer).client(&o.ip_hash(c), c.user_agent.as_deref()).details(detail),
        )
        .await?;
        tx.commit().await?;
        Ok(json!({"sent": true, "channel": channel}))
    })
    .await?;
    Ok(gate.reply())
}

/// `POST /signing/{token}/verify` with `{code}`: confirms the signer's identity for this request. A wrong code
/// counts against the platform's five tries and is refused.
pub async fn confirm_code(k: &Kernel, tenant: Uuid, token_str: &str, c: &Client, raw: &[u8]) -> Result<Reply> {
    let code = match serde_json::from_slice::<Value>(raw) {
        Ok(Value::Object(m)) if raw.len() <= 4096 => m.get("code").and_then(Value::as_str).map(|v| clean(v, 12)).filter(|v| !v.is_empty()),
        _ => None,
    }
    .ok_or_else(|| Error::field("code", "enter the code we sent you"))?;
    let gate = with_link(k, tenant, token_str, c, |o, mut tx, sys| {
        let code = code.clone();
        async move {
            let channel = request::code_channel(&o.request, &o.signer).ok_or_else(|| Error::invalid("no code is asked of you"))?;
            let to = code_recipient(&o.signer, channel)?;
            if !k.verify_code(&mut tx, &sys, &code_purpose(&o.signer)?, &to, &code).await? {
                tx.commit().await?;
                return Err(Error::Forbidden("that code is wrong or no longer works: ask for a new one".into()));
            }
            set_signer(k, &sys, &mut tx, doc_id(&o.signer)?, json!({"identity_verified_at": ts(now()), "identity_channel": channel})).await?;
            let actor = s(&o.signer, "email").unwrap_or_default().to_string();
            let detail =
                if channel == "email" { "Confirmed a one-time code sent to their e-mail address" } else { "Confirmed a one-time code sent to their phone" };
            event::record(
                k,
                &sys,
                &mut tx,
                &o.request,
                Entry::new("Identity Verified", &actor).signer(&o.signer).client(&o.ip_hash(c), c.user_agent.as_deref()).details(detail),
            )
            .await?;
            tx.commit().await?;
            Ok(json!({"verified": true, "channel": channel}))
        }
    })
    .await?;
    Ok(gate.reply())
}

/// The message template a signer's code is sent with (`messages:` in the package).
const CODE_TEMPLATE: &str = "sign.signing_code";

fn code_purpose(signer: &Doc) -> Result<String> {
    Ok(format!("sign:{}", doc_id(signer)?))
}

fn code_recipient(signer: &Doc, channel: &str) -> Result<ferrum_kernel::messages::Recipient> {
    let to = if channel == "text" { s(signer, "phone") } else { s(signer, "email") };
    to.map(ferrum_kernel::messages::Recipient::address).ok_or_else(|| Error::invalid("the sender gave no address to send your code to"))
}

/// `POST /signing/{token}/reassign` with `{name, email, reason}`: a signer hands their signature over to someone
/// else, when the request allows it. Their link stops working; the new signer gets one of their own.
pub async fn reassign(k: &Kernel, tenant: Uuid, token_str: &str, c: &Client, raw: &[u8]) -> Result<Reply> {
    let body: Map<String, Value> = match serde_json::from_slice(raw) {
        Ok(Value::Object(m)) if raw.len() <= 64 * 1024 => m,
        _ => return Err(Error::invalid("send a JSON object with the new signer's name and email, and why")),
    };
    let text = |k: &str, max: usize| body.get(k).and_then(Value::as_str).map(|v| clean(v, max)).filter(|v| !v.is_empty());
    let name = text("name", 140).ok_or_else(|| Error::field("name", "who signs instead of you"))?;
    let email = text("email", 254).map(|e| e.to_lowercase()).filter(|e| e.contains('@')).ok_or_else(|| Error::field("email", "their email address"))?;
    let reason = text("reason", 1000).ok_or_else(|| Error::field("reason", "say why"))?;
    let gate = with_link(k, tenant, token_str, c, |o, mut tx, sys| {
        let (name, email, reason) = (name.clone(), email.clone(), reason.clone());
        async move {
            if !crate::b(&o.request, "allow_reassign") {
                return Err(Error::Forbidden("the sender does not let this request be handed over".into()));
            }
            let was = format!("{} <{}>", s(&o.signer, "name").unwrap_or_default(), s(&o.signer, "email").unwrap_or_default());
            let sid = doc_id(&o.signer)?;
            set_signer(
                k,
                &sys,
                &mut tx,
                sid,
                // A provider step under way belongs to the person before: its revision is ended (upkeep deletes its file), its
                // certificate and identity go, and a new nonce makes its state count no more.
                json!({"name": name, "email": email, "status": "Sent", "sent_at": ts(now()), "viewed_at": null, "failed_attempts": 0, "locked_until": null,
                       "identity_verified_at": null, "identity_channel": null, "identity_number": null, "reassigned_from": format!("{was}: {reason}"),
                       "pending_digest": null, "pending_until": ts(now()), "pending_base": null, "pending_made": null, "pending_window": null, "stamp_wait_until": null,
                       "certificate_subject": null, "certificate_issuer": null, "certificate_serial": null, "certificate_chain": null,
                       "provider_subject": null, "provider_reference": null, "assurance": null,
                       "provider_nonce": hex::encode(rand::random::<[u8; 16]>())}),
            )
            .await?;
            let after = k.get_tx(&sys, &mut tx, "SignRequest", doc_id(&o.request)?, false).await?;
            let signer = rows(&after, "signers").into_iter().find(|r| id(r, "id") == Some(sid)).ok_or_else(not_found)?;
            event::record(
                k,
                &sys,
                &mut tx,
                &after,
                Entry::new("Reassigned", &was).signer(&signer).client(&o.ip_hash(c), c.user_agent.as_deref()).details(format!("from {was}: {reason}")),
            )
            .await?;
            let out = Outbox::load(k, &sys, &mut tx).await?;
            let emailed = out.invite(k, &sys, &mut tx, &after, &signer, false).await?;
            if !emailed {
                let link = out.link(&after, &signer)?;
                let title = format!("{} handed {} to {name}", was, s(&after, "number").unwrap_or_default());
                notice::notify_sender(&mut tx, tenant, &after, &title, Some(&format!("{reason}\nSend them their link: {link}"))).await?;
            }
            tx.commit().await?;
            Ok(json!({"reassigned": true}))
        }
    })
    .await?;
    Ok(gate.reply())
}

/// `POST /verify` with a PDF as the body: is it a document sealed here, unchanged?
pub async fn verify_presented(k: &Kernel, tenant: Uuid, bytes: &[u8]) -> Result<Value> {
    if bytes.is_empty() {
        return Err(Error::field("file", "send the PDF as the request body"));
    }
    let sha = hex::encode(Sha256::digest(bytes));
    let sys = system(k, tenant).await?;
    let mut tx = k.db.tenant_tx(tenant).await?;
    let more = child_table(&sys, "SignRequest", "more_documents")?;
    // A document sealed here is the request's main one or one of its further documents.
    let found: Option<Uuid> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "select r.id from e_sign_request r where r.tenant_id = $1 and r.status = 'Completed' and (r.sealed_sha256 = $2 or exists \
         (select 1 from {more} m where m.tenant_id = r.tenant_id and m.parent_id = r.id and m.sealed_sha256 = $2)) limit 1"
    )))
    .bind(tenant)
    .bind(&sha)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(rid) = found else {
        tx.commit().await?;
        return Ok(
            json!({"valid": false, "sha256": sha, "message": "This file does not match any document sealed here: it is not one, or it was changed after signing."}),
        );
    };
    let doc = k.get_tx(&sys, &mut tx, "SignRequest", rid, false).await?;
    tx.commit().await?;
    // The stored copy must still match its record too.
    let matched = document::documents(&doc).into_iter().find(|d| d.sealed_sha256.as_deref() == Some(sha.as_str()));
    let stored = match matched.as_ref().and_then(|d| d.sealed_document.as_deref()).and_then(document::file_id) {
        Some(f) => document::bytes(k, tenant, f).await.ok().map(|b| hex::encode(Sha256::digest(&b))),
        None => None,
    };
    if stored.as_deref() != Some(sha.as_str()) {
        return Ok(json!({"valid": false, "sha256": sha, "message": "The sealed copy kept here no longer matches its record; contact the sender."}));
    }
    let signers: Vec<Value> =
        rows(&doc, "signers").iter().map(|r| json!({"name": s(r, "name"), "role": s(r, "role"), "signed_at": s(r, "signed_at")})).collect();
    let seal = crate::pades::check(bytes)
        .map(|c| json!({"valid": c.valid, "problem": c.problem, "subject": c.subject, "certificate_sha256": c.certificate_sha256, "timestamp": c.timestamp}));
    if seal.as_ref().is_some_and(|s| s["valid"] == json!(false)) {
        return Ok(json!({"valid": false, "sha256": sha, "seal": seal, "message": "The workspace's digital seal in this file does not verify."}));
    }
    Ok(json!({
        "valid": true, "sha256": sha, "seal": seal,
        "request": {"number": s(&doc, "number"), "title": s(&doc, "title"), "completed_at": s(&doc, "completed_at"), "signers": signers},
    }))
}

/// Largest file a signer attaches.
pub const MAX_ATTACHMENT: usize = 10 * 1024 * 1024;
/// Uploads one signer may make for one Attachment field (each replaces the last).
const MAX_UPLOADS: i64 = 3;

/// The kind of a file by its first bytes, not by what the caller says it is: `(kind, content type)`.
pub fn sniff(bytes: &[u8]) -> Option<(&'static str, &'static str)> {
    if bytes.starts_with(b"%PDF-") {
        Some(("pdf", "application/pdf"))
    } else if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(("png", "image/png"))
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(("jpg", "image/jpeg"))
    } else {
        None
    }
}

/// `POST /signing/{token}/attachments/{field}`: the file is the body; `name` is the caller's name for it. Checked by its
/// first bytes against the field's kinds, stored outside any transaction only after the link has been checked, then
/// attached to the request and recorded on the signer under the request's lock; a file refused after it was stored is
/// deleted again. A new upload replaces the last (at most three per field).
pub async fn attach(k: &Kernel, tenant: Uuid, token_str: &str, c: &Client, field: &str, name: &str, bytes: &[u8]) -> Result<Reply> {
    if bytes.is_empty() || bytes.len() > MAX_ATTACHMENT {
        return Err(Error::invalid(format!("send a file of 1 byte to {} MB", MAX_ATTACHMENT / 1024 / 1024)));
    }
    let fid: Uuid = field.parse().map_err(|_| not_found())?;
    // First the link, the field and the count, with nothing stored yet: an outsider with no valid link stores nothing.
    let kinds = with_link(k, tenant, token_str, c, |o, tx, _sys| async move {
        tx.commit().await?;
        // An upload is part of signing: with a code asked, only once it is confirmed (a forwarded link stores nothing).
        if code_pending(&o) {
            return Err(Error::Forbidden("confirm the code we sent you before uploading".into()));
        }
        let f = o.my_fields().into_iter().find(|f| id(f, "id") == Some(fid)).filter(|f| s(f, "field_type") == Some("Attachment")).ok_or_else(not_found)?;
        if upload_count(&o.signer, fid) >= MAX_UPLOADS {
            return Err(Error::invalid("you have uploaded a file here too many times"));
        }
        Ok(document::accepted(&f))
    })
    .await?;
    let kinds = match kinds {
        Gate::Open(v) => v,
        Gate::Gone(m, st) => return Ok(Reply::Gone(m, st)),
    };
    let (kind, mime) = sniff(bytes)
        .filter(|(kind, _)| kinds.iter().any(|a| a == kind))
        .ok_or_else(|| Error::invalid(format!("this field takes {} files; the file is not one", kinds.join(", "))))?;
    let sys = system(k, tenant).await?;
    let clean_name = {
        let n = clean(name, 100);
        let n: String = n.chars().filter(|ch| !matches!(ch, '/' | '\\' | '"' | '<' | '>')).collect();
        if n.trim().is_empty() { format!("attachment.{kind}") } else { n.trim().to_string() }
    };
    let stored = k.store_file(&sys, None, &clean_name, mime, bytes).await?;
    let file: Uuid = stored.get("id").and_then(Value::as_str).and_then(|v| v.parse().ok()).ok_or_else(|| Error::internal("stored file without id"))?;
    let sha = hex::encode(Sha256::digest(bytes));
    let size = bytes.len();
    let recorded = with_link(k, tenant, token_str, c, |o, mut tx, sys| {
        let (clean_name, sha) = (clean_name.clone(), sha.clone());
        async move {
            // Under the request's lock, again: another upload may have used the last place.
            let f = o.my_fields().into_iter().find(|f| id(f, "id") == Some(fid)).filter(|f| s(f, "field_type") == Some("Attachment")).ok_or_else(not_found)?;
            let uploads = upload_count(&o.signer, fid);
            if uploads >= MAX_UPLOADS {
                tx.rollback().await?;
                return Err(Error::invalid("you have uploaded a file here too many times"));
            }
            let mut all = o.signer.get("attachments").and_then(Value::as_object).cloned().unwrap_or_default();
            let replaced = all.get(&fid.to_string()).and_then(|u| u.get("file")).and_then(Value::as_str).and_then(|v| v.parse::<Uuid>().ok());
            all.insert(fid.to_string(), json!({"file": file, "name": clean_name, "size": size, "sha256": sha, "uploads": uploads + 1}));
            document::attach(&mut tx, tenant, file, "SignRequest", doc_id(&o.request)?).await?;
            set_signer(k, &sys, &mut tx, doc_id(&o.signer)?, json!({"attachments": Value::Object(all)})).await?;
            let actor = s(&o.signer, "email").unwrap_or_default().to_string();
            let detail = format!("{}: {clean_name} ({size} bytes, SHA-256 {sha})", s(&f, "label").unwrap_or("Attachment"));
            event::record(
                k,
                &sys,
                &mut tx,
                &o.request,
                Entry::new("Attachment Added", &actor).signer(&o.signer).client(&o.ip_hash(c), c.user_agent.as_deref()).details(detail),
            )
            .await?;
            tx.commit().await?;
            Ok(replaced)
        }
    })
    .await;
    match recorded {
        Ok(Gate::Open(replaced)) => {
            if let Some(old) = replaced {
                let _ = k.delete_file(&sys, old).await;
            }
            Ok(Reply::Ok(json!({"field": fid, "name": clean_name, "size": size, "file": file})))
        }
        Ok(Gate::Gone(m, st)) => {
            let _ = k.delete_file(&sys, file).await;
            Ok(Reply::Gone(m, st))
        }
        Err(e) => {
            let _ = k.delete_file(&sys, file).await;
            Err(e)
        }
    }
}

/// The request asks this signer for a one-time code they have not confirmed yet: they may look, not act.
fn code_pending(o: &Opened) -> bool {
    request::identity_step(&o.request, &o.signer).is_some() && o.signer.get("identity_verified_at").is_none_or(Value::is_null)
}

fn upload_count(signer: &Doc, field: Uuid) -> i64 {
    signer.get("attachments").and_then(|a| a.get(field.to_string())).and_then(|u| u.get("uploads")).and_then(Value::as_i64).unwrap_or(0)
}
