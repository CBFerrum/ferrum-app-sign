//! Sign end to end against a real PostgreSQL (`FERRUM_SIGN_TEST_DATABASE_URL`, default
//! `postgres://ferrum:ferrum@localhost:5432/ferrum_sign_test`; the database is reset first).
//!
//! Senders draft requests through the records API and run their actions; signers act only
//! through the public endpoints with the tokens of their links, as the signing page does. One
//! workspace has no Mail (links are handed out), the other has the real Mail app (links and the
//! sealed copies are emailed). Covered: drafting refusals, sequential and parallel signing with
//! two signers, access codes and lockout, every token misuse, idempotent and concurrent
//! submissions, sealing (stamped pages + certificate as an incremental update), verification
//! and tamper detection, the append-only hash-chained trail, decline, void, expiry, reminders
//! exactly once, corrections, templates, permissions and reports.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ferrum_kernel::tenant::NewTenant;
use ferrum_kernel::{Ctx, Db, DbConfig, Doc, Error, HookRegistry, Kernel, KernelSettings, ListQuery, SiteRequest, SiteResponse};
use ferrum_meta::Catalog;
use hmac::{Hmac, Mac};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

/// A programmable payment provider (Payments' own stand-in, tests/common of ferrum-app-payments), for payment at signing.
#[path = "common/fakepay.rs"]
mod fakepay;

const PASSWORD: &str = "Correct-Horse-9";

fn obj(v: Value) -> Doc {
    v.as_object().cloned().unwrap()
}

fn uid(v: &Doc) -> Uuid {
    v["id"].as_str().unwrap().parse().unwrap()
}

fn sha(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

/// A refusal of the expected kind.
#[track_caller]
fn refused<T: std::fmt::Debug>(r: Result<T, Error>, kind: &str) -> String {
    let ok = matches!(
        (&r, kind),
        (Err(Error::NotFound(_)), "not found")
            | (Err(Error::Forbidden(_)), "forbidden")
            | (Err(Error::Invalid(_) | Error::Validation(_)), "invalid")
            | (Err(Error::Conflict(_)), "conflict")
            | (Err(Error::Unauthorized(_)), "unauthorized")
            | (Err(Error::TooManyRequests(_)), "too many")
    );
    assert!(ok, "expected {kind}, got {r:?}");
    match r {
        Err(Error::Validation(v)) => v.iter().map(|f| f.message.clone()).collect::<Vec<_>>().join("; "),
        Err(e) => e.to_string(),
        Ok(_) => unreachable!(),
    }
}

// ───────────────────────────── fixtures ─────────────────────────────

/// A two-page PDF: page 1 portrait Letter, page 2 the same box shown rotated 90° (landscape).
fn contract_pdf(label: &str) -> Vec<u8> {
    use lopdf::{Dictionary, Document, Object, Stream};
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    let mut font = Dictionary::new();
    font.set("Type", Object::Name(b"Font".to_vec()));
    font.set("Subtype", Object::Name(b"Type1".to_vec()));
    font.set("BaseFont", Object::Name(b"Helvetica".to_vec()));
    let font = doc.add_object(font);
    let mut fonts = Dictionary::new();
    fonts.set("F1", font);
    let mut res = Dictionary::new();
    res.set("Font", fonts);
    let mut kids = vec![];
    for (i, rotate) in [0i64, 90].into_iter().enumerate() {
        let body = format!("BT /F1 14 Tf 72 720 Td ({label}, page {}) Tj ET", i + 1);
        let content = doc.add_object(Stream::new(Dictionary::new(), body.into_bytes()));
        let mut page = Dictionary::new();
        page.set("Type", Object::Name(b"Page".to_vec()));
        page.set("Parent", pages_id);
        page.set("Contents", content);
        page.set("Resources", res.clone());
        page.set("MediaBox", vec![Object::Integer(0), Object::Integer(0), Object::Integer(612), Object::Integer(792)]);
        if rotate != 0 {
            page.set("Rotate", rotate);
        }
        kids.push(Object::Reference(doc.add_object(page)));
    }
    let mut tree = Dictionary::new();
    tree.set("Type", Object::Name(b"Pages".to_vec()));
    tree.set("Count", 2i64);
    tree.set("Kids", kids);
    doc.objects.insert(pages_id, Object::Dictionary(tree));
    let mut catalog = Dictionary::new();
    catalog.set("Type", Object::Name(b"Catalog".to_vec()));
    catalog.set("Pages", pages_id);
    let catalog = doc.add_object(catalog);
    doc.trailer.set("Root", catalog);
    let mut out = Vec::new();
    doc.save_to(&mut out).unwrap();
    out
}

/// A one-page PDF of `w` × `h` points with one line of text in a standard font: what the PDF service stand-in prints a
/// value as.
fn page_pdf(w: i64, h: i64) -> Vec<u8> {
    use lopdf::{Dictionary, Document, Object, Stream};
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    let mut font = Dictionary::new();
    font.set("Type", Object::Name(b"Font".to_vec()));
    font.set("Subtype", Object::Name(b"Type1".to_vec()));
    font.set("BaseFont", Object::Name(b"Helvetica".to_vec()));
    let mut fonts = Dictionary::new();
    fonts.set("F1", doc.add_object(font));
    let mut res = Dictionary::new();
    res.set("Font", fonts);
    let content = doc.add_object(Stream::new(Dictionary::new(), b"BT /F1 10 Tf 2 5 Td (printed) Tj ET".to_vec()));
    let mut page = Dictionary::new();
    page.set("Type", Object::Name(b"Page".to_vec()));
    page.set("Parent", pages_id);
    page.set("Contents", content);
    page.set("Resources", res);
    page.set("MediaBox", vec![Object::Integer(0), Object::Integer(0), Object::Integer(w), Object::Integer(h)]);
    let kid = doc.add_object(page);
    let mut tree = Dictionary::new();
    tree.set("Type", Object::Name(b"Pages".to_vec()));
    tree.set("Count", 1i64);
    tree.set("Kids", vec![Object::Reference(kid)]);
    doc.objects.insert(pages_id, Object::Dictionary(tree));
    let mut catalog = Dictionary::new();
    catalog.set("Type", Object::Name(b"Catalog".to_vec()));
    catalog.set("Pages", pages_id);
    let catalog = doc.add_object(catalog);
    doc.trailer.set("Root", catalog);
    let mut out = Vec::new();
    doc.save_to(&mut out).unwrap();
    out
}

/// A drawn signature: a transparent canvas with a dark stroke, as a PNG data URL.
fn drawn(w: u32, h: u32) -> String {
    let mut data = vec![0u8; (w * h * 4) as usize];
    for (i, p) in data.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let (x, y) = (i as u32 % w, i as u32 / w);
        if y.abs_diff(h / 2 + (x % 20) / 4) <= 1 && x > 4 && x < w - 4 {
            p.copy_from_slice(&[17, 17, 17, 255]);
        }
    }
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, w, h);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        enc.write_header().unwrap().write_image_data(&data).unwrap();
    }
    format!("data:image/png;base64,{}", STANDARD.encode(out))
}

fn blank(w: u32, h: u32) -> String {
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, w, h);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        enc.write_header().unwrap().write_image_data(&vec![0u8; (w * h * 4) as usize]).unwrap();
    }
    format!("data:image/png;base64,{}", STANDARD.encode(out))
}

/// The platform's object storage, in memory, with a way to tamper with a stored file.
#[derive(Default)]
struct MemStore(Mutex<HashMap<String, Vec<u8>>>);

#[async_trait::async_trait]
impl ferrum_kernel::files::FileStore for MemStore {
    async fn put(&self, key: &str, data: &[u8]) -> ferrum_kernel::Result<()> {
        self.0.lock().unwrap().insert(key.to_string(), data.to_vec());
        Ok(())
    }
    async fn get(&self, key: &str) -> ferrum_kernel::Result<Vec<u8>> {
        self.0.lock().unwrap().get(key).cloned().ok_or_else(|| Error::NotFound("object".into()))
    }
    async fn delete(&self, key: &str) -> ferrum_kernel::Result<()> {
        self.0.lock().unwrap().remove(key);
        Ok(())
    }
}

impl MemStore {
    /// Flips one byte in the middle of a stored file; returns the original bytes.
    fn tamper(&self, file: Uuid) -> Vec<u8> {
        let mut map = self.0.lock().unwrap();
        let (_, data) = map.iter_mut().find(|(k, _)| k.ends_with(&file.to_string())).expect("stored object");
        let before = data.clone();
        let mid = data.len() / 2;
        data[mid] ^= 0x20;
        before
    }
    fn restore(&self, file: Uuid, bytes: Vec<u8>) {
        let mut map = self.0.lock().unwrap();
        let (_, data) = map.iter_mut().find(|(k, _)| k.ends_with(&file.to_string())).expect("stored object");
        *data = bytes;
    }
}

/// A PDF service standing in for Gotenberg: every page it is sent comes back as a two-page PDF.
async fn fake_pdf_renderer() -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                let n = sock.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                let head = String::from_utf8_lossy(&buf[..end]).to_lowercase();
                let len: usize = head.lines().find_map(|l| l.strip_prefix("content-length:")).and_then(|v| v.trim().parse().ok()).unwrap_or(0);
                if buf.len() >= end + 4 + len {
                    break;
                }
            }
            let body = contract_pdf("Generated quote");
            let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(&body).await;
        }
    });
    format!("http://{addr}")
}

/// What the PDF service stand-in of [`pdf_service`] saw: each request's path and body (as text), how many sessions of the
/// suite's database were idle inside a transaction when it was called; `then`, SQL it runs (on its own connection) before
/// it answers; `answer`, the PDF it answers (a two-page one when unset).
#[derive(Default)]
struct Converted {
    paths: Vec<String>,
    bodies: Vec<String>,
    idle_in_transaction: Vec<i64>,
    then: Option<String>,
    answer: Option<Vec<u8>>,
}

/// A PDF service standing in for Gotenberg that records what it is asked (see [`Converted`]).
async fn pdf_service(pool: sqlx::PgPool) -> (String, Arc<Mutex<Converted>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let seen = Arc::new(Mutex::new(Converted::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            let (head, body) = loop {
                let n = sock.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    break (String::new(), Vec::new());
                }
                buf.extend_from_slice(&chunk[..n]);
                let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                let head = String::from_utf8_lossy(&buf[..end]).to_string();
                let len: usize = head
                    .to_lowercase()
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().to_string()))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                if buf.len() >= end + 4 + len {
                    break (head, buf[end + 4..end + 4 + len].to_vec());
                }
            };
            let idle: i64 = sqlx::query_scalar("select count(*) from pg_stat_activity where datname = current_database() and state = 'idle in transaction'")
                .fetch_one(&pool)
                .await
                .unwrap_or(-1);
            let (then, answer) = {
                let mut s = log.lock().unwrap();
                s.paths.push(head.lines().next().unwrap_or_default().split(' ').nth(1).unwrap_or_default().to_string());
                s.bodies.push(String::from_utf8_lossy(&body).to_string());
                s.idle_in_transaction.push(idle);
                (s.then.take(), s.answer.clone())
            };
            if let Some(sql) = then {
                sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&pool).await.expect("the stand-in's change");
            }
            let body = answer.unwrap_or_else(|| contract_pdf("Converted"));
            let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(&body).await;
        }
    });
    (format!("http://{addr}"), seen)
}

// ───────────────────────────── harness ─────────────────────────────

/// The tests share one database, which each resets.
static DB: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct T {
    k: Arc<Kernel>,
    store: Arc<MemStore>,
    /// Sign's own handle on the vault, as its registration was given it: what reads its secret fields.
    sign: ferrum_kernel::vault::Vault,
    /// The handles of the test's own apps (each package of `boot_with`'s, as an app of its name).
    apps: HashMap<String, ferrum_kernel::vault::Vault>,
}

/// The server's mailer in memory: `(to, subject, html, attached file names)`.
#[derive(Default)]
struct TestMailer(Mutex<Vec<(String, String, String, Vec<String>)>>);

#[async_trait::async_trait]
impl ferrum_kernel::Mailer for TestMailer {
    async fn send(&self, to: &str, subject: &str, html: &str) -> ferrum_kernel::Result<()> {
        self.0.lock().unwrap().push((to.into(), subject.into(), html.into(), vec![]));
        Ok(())
    }
    fn can_attach(&self) -> bool {
        true
    }
    async fn send_with(&self, to: &str, subject: &str, html: &str, files: &[ferrum_kernel::MailAttachment]) -> ferrum_kernel::Result<()> {
        self.0.lock().unwrap().push((to.into(), subject.into(), html.into(), files.iter().map(|f| f.file_name.clone()).collect()));
        Ok(())
    }
}

struct Tenant {
    id: Uuid,
    admin: Ctx,
}

impl T {
    async fn tenant(&self, slug: &str, packages: &[&str], tz: &str) -> Tenant {
        let id = self
            .k
            .create_tenant(NewTenant {
                slug: slug.into(),
                name: format!("{} Corp", slug[..1].to_uppercase() + &slug[1..]),
                admin_email: format!("admin@{slug}.test"),
                admin_password: PASSWORD.into(),
                admin_name: None,
                packages: packages.iter().map(|p| p.to_string()).collect(),
                settings: Some(json!({"timezone": tz})),
            })
            .await
            .expect("tenant");
        let session = self.k.login(slug, &format!("admin@{slug}.test"), PASSWORD).await.expect("login");
        let admin = self.k.load_ctx(id, session.user, Some(session.token_version), "it".into()).await.expect("ctx");
        Tenant { id, admin }
    }

    async fn user(&self, t: &Tenant, email: &str, name: &str, roles: &[&str]) -> Ctx {
        let roles: Vec<String> = roles.iter().map(|r| r.to_string()).collect();
        let id = self.k.create_user(&t.admin, email, name, Some(PASSWORD), &roles, false).await.expect("user");
        self.k.load_ctx(t.id, id, None, "it".into()).await.expect("ctx")
    }

    fn sys(&self, t: &Tenant) -> Ctx {
        Ctx::system(t.id, t.admin.schema.clone())
    }

    async fn upload(&self, ctx: &Ctx, name: &str, bytes: &[u8]) -> String {
        let f = self.k.store_file(ctx, None, name, "application/pdf", bytes).await.expect("upload");
        format!("/files/{}", f["id"].as_str().unwrap())
    }

    async fn get(&self, ctx: &Ctx, entity: &str, id: Uuid) -> Doc {
        self.k.get(ctx, entity, id, false).await.unwrap_or_else(|e| panic!("get {entity}: {e:?}"))
    }

    async fn action(&self, ctx: &Ctx, id: Uuid, action: &str, params: Value) -> Value {
        self.k.run_action(ctx, "SignRequest", id, action, params).await.unwrap_or_else(|e| panic!("{action}: {e:?}"))
    }

    async fn list(&self, ctx: &Ctx, entity: &str, filters: Value) -> Vec<Doc> {
        let q = ListQuery {
            filters: ferrum_kernel::query::parse_filters(&filters).unwrap(),
            limit: Some(500),
            sort: Some("created_at asc".into()),
            ..Default::default()
        };
        self.k.list(ctx, entity, &q).await.unwrap_or_else(|e| panic!("list {entity}: {e:?}")).rows
    }

    /// The request's audit trail as `event:role` strings, in order.
    async fn trail(&self, t: &Tenant, request: Uuid) -> Vec<String> {
        let mut tx = self.k.db.tenant_tx(t.id).await.unwrap();
        let rows: Vec<(String, Option<String>)> = sqlx::query_as("select event, role from e_sign_event where tenant_id = $1 and request = $2 order by seq")
            .bind(t.id)
            .bind(request)
            .fetch_all(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        rows.into_iter().map(|(e, r)| r.map_or(e.clone(), |r| format!("{e}:{r}"))).collect()
    }

    async fn count(&self, t: &Tenant, request: Uuid, prefix: &str) -> usize {
        self.trail(t, request).await.iter().filter(|e| e.starts_with(prefix)).count()
    }

    /// `POST /verify` with a PDF.
    async fn verify_pdf(&self, t: &Tenant, bytes: Vec<u8>) -> Value {
        let resp = self.site(t, "POST", "/verify", None, bytes).await.expect("verify");
        serde_json::from_slice(&resp.body).unwrap()
    }

    async fn sql(&self, t: &Tenant, sql: &str, id: Uuid) -> Result<u64, sqlx::Error> {
        let mut tx = self.k.db.tenant_tx(t.id).await.unwrap();
        let n = sqlx::query(sqlx::AssertSqlSafe(sql.to_string())).bind(t.id).bind(id).execute(&mut *tx).await?.rows_affected();
        tx.commit().await?;
        Ok(n)
    }

    async fn scalar<O: Send + Unpin + for<'r> sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres>>(&self, t: &Tenant, sql: &str, id: Uuid) -> O {
        let mut tx = self.k.db.tenant_tx(t.id).await.unwrap();
        let v = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_string())).bind(t.id).bind(id).fetch_one(&mut *tx).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
        tx.commit().await.unwrap();
        v
    }

    /// Bell notifications of a user, newest last: `(title, body)`.
    async fn notifications(&self, t: &Tenant, user: &Ctx) -> Vec<(String, Option<String>)> {
        let mut tx = self.k.db.tenant_tx(t.id).await.unwrap();
        let rows = sqlx::query_as("select title, body from notification where tenant_id = $1 and user_id = $2 order by created_at, id")
            .bind(t.id)
            .bind(user.user)
            .fetch_all(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        rows
    }

    async fn key(&self, t: &Tenant) -> Vec<u8> {
        let mut tx = self.k.db.tenant_tx(t.id).await.unwrap();
        let id: Uuid = sqlx::query_scalar("select id from e_sign_settings where tenant_id = $1").bind(t.id).fetch_one(&mut *tx).await.unwrap();
        let hexed = self.sign.field(&self.k, &mut tx, t.id, "SignSettings", id, "signing_key").await.unwrap().expect("signing key");
        tx.commit().await.unwrap();
        hex::decode(hexed.as_str()).unwrap()
    }

    /// One call to the public site, as the server hands it to the package.
    async fn site(&self, t: &Tenant, method: &str, path: &str, code: Option<&str>, body: Vec<u8>) -> Result<SiteResponse, Error> {
        let code: Vec<(&str, &str)> = code.map(|c| ("x-access-code", c)).into_iter().collect();
        self.site_with(t, method, path, &code, body).await
    }

    /// [`site`](Self::site) with the request's headers (`user-agent` by default).
    async fn site_with(&self, t: &Tenant, method: &str, path: &str, extra: &[(&str, &str)], body: Vec<u8>) -> Result<SiteResponse, Error> {
        self.site_as(t, None, method, path, extra, body).await
    }

    /// [`site_with`](Self::site_with) for a caller who carries a site session (a signed-in customer): the platform hands the
    /// package that person's context.
    async fn site_as(&self, t: &Tenant, user: Option<&Ctx>, method: &str, path: &str, extra: &[(&str, &str)], body: Vec<u8>) -> Result<SiteResponse, Error> {
        let mut headers = Map::new();
        headers.insert("user-agent".into(), json!("Mozilla/5.0 (it) Firefox/140.0"));
        for (k, v) in extra {
            headers.insert(k.to_string(), json!(v));
        }
        let (path, query) = path.split_once('?').unwrap_or((path, ""));
        let query: Map<String, Value> = query.split('&').filter_map(|p| p.split_once('=')).map(|(k, v)| (k.to_string(), json!(v))).collect();
        let req =
            SiteRequest { tenant: t.id, user: user.cloned(), method: method.into(), path: path.into(), query, headers, body, client_ip: "203.0.113.7".into() };
        let resp = self.k.hooks.site("sign").expect("sign site").handle(&self.k, req).await?;
        assert!(resp.headers.iter().any(|(k, v)| k == "cache-control" && v == "no-store"));
        Ok(resp)
    }

    /// A JSON call: `(status, body)`.
    async fn json(&self, t: &Tenant, method: &str, path: &str, code: Option<&str>, body: Option<Value>) -> Result<(u16, Value), Error> {
        let resp = self.site(t, method, path, code, body.map(|b| b.to_string().into_bytes()).unwrap_or_default()).await?;
        assert_eq!(resp.content_type, "application/json");
        Ok((resp.status, serde_json::from_slice(&resp.body).unwrap()))
    }

    async fn view(&self, t: &Tenant, token: &str, code: Option<&str>) -> Result<(u16, Value), Error> {
        self.json(t, "GET", &format!("/signing/{token}"), code, None).await
    }

    async fn sign(&self, t: &Tenant, token: &str, code: Option<&str>, body: Value) -> Result<(u16, Value), Error> {
        self.json(t, "POST", &format!("/signing/{token}/sign"), code, Some(body)).await
    }

    async fn report(&self, ctx: &Ctx, name: &str, params: &[(&str, &str)]) -> Value {
        let p: HashMap<String, String> = params.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        ferrum_domain::reports::run(&self.k, ctx, name, &p).await.unwrap_or_else(|e| panic!("report {name}: {e:?}"))
    }

    async fn maintenance(&self, tenant: &Tenant) {
        ferrum_app_sign::maintenance(&self.k, tenant.id).await.expect("maintenance");
    }
}

/// The token at the end of a signing URL.
fn token_of(url: &str) -> String {
    url.rsplit('/').next().unwrap().to_string()
}

/// A link's token computed independently from the documented format: the signer row id and the
/// first 16 bytes of HMAC-SHA256 over length-prefixed context, tenant, request, signer and email.
fn token_for(key: &[u8], tenant: Uuid, request: Uuid, signer: Uuid, email: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    for part in [b"ferrum-sign/link/v1".as_slice(), tenant.as_bytes(), request.as_bytes(), signer.as_bytes(), email.to_lowercase().as_bytes()] {
        mac.update(&(part.len() as u32).to_be_bytes());
        mac.update(part);
    }
    let mut raw = signer.as_bytes().to_vec();
    raw.extend_from_slice(&mac.finalize().into_bytes()[..16]);
    URL_SAFE_NO_PAD.encode(raw)
}

fn signer_row(doc: &Doc, role: &str) -> Doc {
    doc["signers"].as_array().unwrap().iter().find(|r| r["role"] == json!(role)).unwrap().as_object().cloned().unwrap()
}

fn field_id(doc: &Doc, label: &str) -> String {
    doc["fields"].as_array().unwrap().iter().find(|r| r["label"] == json!(label)).unwrap()["id"].as_str().unwrap().to_string()
}

fn field(role: &str, kind: &str, label: &str, page: i64, x: i64, y: i64, w: i64, h: i64) -> Value {
    json!({"role": role, "field_type": kind, "label": label, "page": page, "x": x, "y": y, "width": w, "height": h})
}

/// A one-signer request asking for a code by text message, sent; returns it and the signer's token.
async fn code_request(t: &T, sender: &Ctx, pdf: &[u8], who: &str, phone: &str) -> (Uuid, String) {
    let req = json!({"title": format!("Code for {who}"), "document": t.upload(sender, &format!("{who}.pdf"), pdf).await, "verify_identity": "Text Code",
        "signers": [{"role": "Signer", "name": who, "email": format!("{who}@loan.test"), "phone": phone}],
        "fields": [field("Signer", "Signature", "S", 1, 72, 600, 200, 50)]});
    let id = uid(&t.k.insert(sender, "SignRequest", obj(req)).await.unwrap());
    let sent = t.action(sender, id, "send", json!({})).await;
    (id, token_of(sent["signers"][0]["url"].as_str().unwrap()))
}

/// Asks for a code on the public route and reads it as a test may: from the platform's test channel, where a
/// delivery holds it in the clear (everywhere else it is sealed).
async fn mailed_code(t: &T, acme: &Tenant, token: &str, phone: &str) -> String {
    let (status, _) = t.json(acme, "POST", &format!("/signing/{token}/code"), None, None).await.unwrap();
    assert_eq!(status, 200);
    texted_code(t, acme, phone).await
}

/// The latest code the test channel delivered to `phone`.
async fn texted_code(t: &T, acme: &Tenant, phone: &str) -> String {
    let mut tx = t.k.db.system_tx().await.unwrap();
    // Only rows this statement can lock, and only those still in the future: another scenario's runner may hold the rest
    // (two statements making every workspace's jobs due, in different orders, deadlocked: 40P01).
    sqlx::query("update job set run_at = now() where id in (select id from job where status = 'queued' and run_at > now() for update skip locked)")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    while t.k.run_jobs_once(4).await.unwrap() > 0 {}
    let sent = ferrum_kernel::messages::test_deliveries(acme.id).into_iter().rev().find(|d| d.0 == phone).expect("the code was delivered");
    let text = sent.1["text"].as_str().unwrap().to_string();
    text.split(|c: char| !c.is_ascii_digit()).find(|w| w.len() == 6).unwrap_or_else(|| panic!("no six-digit code in {text:?}")).to_string()
}

#[test]
fn sign_end_to_end() {
    let _db = DB.lock().unwrap_or_else(|e| e.into_inner());
    // Same runtime shape as the server: unoptimized async hook chains need more than 2 MiB.
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().thread_stack_size(16 << 20).build().unwrap();
    rt.block_on(async { tokio::spawn(scenario()).await.unwrap() });
}

async fn scenario() {
    let url = std::env::var("FERRUM_SIGN_TEST_DATABASE_URL").unwrap_or_else(|_| "postgres://ferrum:ferrum@localhost:5432/ferrum_sign_test".into());
    let db = Db::connect(DbConfig { url: url.clone(), max_connections: 16, ..Default::default() }).await.expect("connect");
    sqlx::raw_sql("drop schema if exists vault cascade; drop schema if exists public cascade; create schema public;").execute(&db.pool).await.expect("reset");
    ferrum_kernel::vault::open(&db, opener(&url), false).await.expect("the vault");
    let mut packages = ferrum_domain::packages().expect("platform packages");
    packages.extend(sign_packages(false));
    let catalog = Catalog::from_packages(packages).expect("catalog");
    let mut hooks = HookRegistry::default();
    ferrum_domain::register(&mut hooks);
    let sign_packages: Vec<String> = sign_packages(false).iter().map(|p| p.name().to_string()).collect();
    let mut sign = None;
    hooks.app("sign", &sign_packages, |h| {
        ferrum_app_sign::register(h);
        sign = Some(h.vault());
    });
    hooks.own("sign", &sign_packages);
    ferrum_domain::reports::set_sources(ferrum_app_sign::reports().into_iter().map(|r| ("sign".to_string(), r)).collect()).expect("Sign's reports");
    let settings = KernelSettings { pdf_url: Some(fake_pdf_renderer().await), ..Default::default() };
    let k = Kernel::boot(db, catalog, hooks, settings, None).await.expect("boot");
    let store = Arc::new(MemStore::default());
    k.set_file_store(store.clone());
    let t = T { k: k.clone(), store, sign: sign.expect("Sign's handle"), apps: HashMap::new() };

    // ───────────── a workspace without Mail, in New York ─────────────
    let acme = t.tenant("acme", &["sign"], "America/New_York").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let ravi = t.user(&acme, "ravi@acme.test", "Ravi Kumar", &["Sign User"]).await;
    let mira = t.user(&acme, "mira@acme.test", "Mira Chen", &["Sign Manager"]).await;
    let nobody = t.user(&acme, "nobody@acme.test", "No Role", &[]).await;
    t.k.insert(&mira, "SignSettings", obj(json!({"sender_name": "Acme Corp", "reminder_every_days": 1, "max_reminders": 2}))).await.expect("settings");

    let pdf = contract_pdf("Master Services Agreement");
    let document = t.upload(&asha, "msa.pdf", &pdf).await;

    // ───────────── drafting: only real PDFs, fields inside their pages ─────────────
    let signers = json!([
        {"role": "Client", "name": "Jane Doe", "email": "Jane@Client.test", "signing_order": 1},
        {"role": "Company", "name": "Ravi Kumar", "email": "ravi@acme.test", "signing_order": 2, "access_code": "BLUE-4242"},
    ]);
    let fields = json!([
        field("Client", "Signature", "Client signature", 1, 72, 600, 200, 50),
        field("Client", "Date Signed", "Client date", 1, 300, 620, 120, 20),
        field("Client", "Text", "Company name", 1, 72, 560, 250, 20),
        field("Client", "Checkbox", "I accept the terms", 1, 72, 530, 14, 14),
        field("Client", "Initials", "Client initials", 2, 700, 560, 50, 30),
        field("Company", "Signature", "Company signature", 2, 72, 480, 220, 60),
        field("Company", "Name", "Company signatory", 2, 72, 550, 220, 20),
    ]);
    let draft = |doc: &str, fields: Value| json!({"title": "Master Services Agreement", "message": "Please sign by Friday.", "document": doc, "signers": signers, "fields": fields});
    let text = t.k.store_file(&asha, None, "notes.txt", "text/plain", b"hello, not a pdf").await.unwrap();
    let m = refused(t.k.insert(&asha, "SignRequest", obj(draft(&format!("/files/{}", text["id"].as_str().unwrap()), fields.clone()))).await, "invalid");
    assert!(m.contains("not a PDF"), "{m}");
    let fake = t.upload(&asha, "fake.pdf", b"%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\ntrailer << >>\n%%EOF").await;
    let m = refused(t.k.insert(&asha, "SignRequest", obj(draft(&fake, fields.clone()))).await, "invalid");
    assert!(m.contains("cannot be read") || m.contains("no pages"), "a broken PDF with a PDF header: {m}");
    let ravis = t.upload(&ravi, "ravi.pdf", &pdf).await;
    assert!(refused(t.k.insert(&asha, "SignRequest", obj(draft(&ravis, fields.clone()))).await, "invalid").contains("may not use it"), "someone else's upload");
    let mut outside = fields.clone();
    outside[0]["x"] = json!(500); // 500 + 200 > 612
    assert!(refused(t.k.insert(&asha, "SignRequest", obj(draft(&document, outside))).await, "invalid").contains("outside page 1"));
    let mut landscape = fields.clone();
    landscape[4]["y"] = json!(600); // page 2 is displayed 792 × 612: 600 + 30 > 612
    assert!(refused(t.k.insert(&asha, "SignRequest", obj(draft(&document, landscape))).await, "invalid").contains("outside page 2"));
    let mut missing_page = fields.clone();
    missing_page[0]["page"] = json!(3);
    assert!(refused(t.k.insert(&asha, "SignRequest", obj(draft(&document, missing_page))).await, "invalid").contains("page 3 does not exist"));
    let mut stranger = fields.clone();
    stranger[0]["role"] = json!("Witness");
    assert!(refused(t.k.insert(&asha, "SignRequest", obj(draft(&document, stranger))).await, "invalid").contains("no signer has the role Witness"));
    let short_code = json!({"title": "x", "document": document, "signers": [{"role": "A", "name": "A", "email": "a@x.test", "access_code": "123"}]});
    assert!(refused(t.k.insert(&asha, "SignRequest", obj(short_code)).await, "invalid").contains("4 to 64"));

    let msa = t.k.insert(&asha, "SignRequest", obj(draft(&document, fields.clone()))).await.expect("draft");
    let msa_id = uid(&msa);
    assert_eq!(msa["status"], json!("Draft"));
    assert!(msa["number"].as_str().unwrap().starts_with("SIGN-"));
    assert_eq!((msa["page_count"].clone(), msa["page_sizes"].clone()), (json!(2), json!([[612.0, 792.0], [792.0, 612.0]])));
    assert_eq!(msa["document_sha256"], json!(sha(&pdf)));
    assert_eq!((msa["document_name"].clone(), msa["sender_email"].clone()), (json!("msa.pdf"), json!("asha@acme.test")));
    let company = signer_row(&msa, "Company");
    assert!(company["access_code"].is_null() && company["access_code_hash"].as_str().unwrap().starts_with("$argon2id$"), "access codes are kept hashed");
    assert!(signer_row(&msa, "Client")["email"] == json!("jane@client.test"));
    let attached: String = t.scalar(&acme, "select entity from file_object where tenant_id = $1 and id = $2", document[7..].parse().unwrap()).await;
    assert_eq!(attached, "SignRequest", "the upload now belongs to the request");

    // A signer without a signature field cannot be sent.
    let lone = t
        .k
        .insert(&asha, "SignRequest", obj(json!({"title": "No signature", "document": document, "signers": [{"role": "A", "name": "Ann", "email": "ann@x.test"}], "fields": [field("A", "Text", "Note", 1, 10, 10, 100, 20)]})))
        .await
        .unwrap();
    assert!(refused(t.k.run_action(&asha, "SignRequest", uid(&lone), "send", json!({})).await, "invalid").contains("required Signature field"));
    t.k.delete(&asha, "SignRequest", uid(&lone), None).await.expect("drafts can be deleted");

    // ───────────── sending without Mail: copyable links, sequential order ─────────────
    let sent = t.action(&asha, msa_id, "send", json!({})).await;
    assert_eq!(sent["status"], json!("Sent"));
    let links = sent["signers"].as_array().unwrap();
    assert_eq!(links.len(), 1, "sequential: only the first signer is asked");
    assert_eq!((links[0]["role"].clone(), links[0]["emailed"].clone()), (json!("Client"), json!(false)));
    let client_url = links[0]["url"].as_str().unwrap().to_string();
    assert!(client_url.starts_with("/api/site/acme/sign/s/"), "{client_url}");
    let client = token_of(&client_url);
    let msa = t.get(&asha, "SignRequest", msa_id).await;
    let today = acme.admin.today();
    assert_eq!(msa["expires_on"], json!((today + chrono::Days::new(30)).to_string()));
    let ny: chrono_tz::Tz = "America/New_York".parse().unwrap();
    let local_midnight = chrono::TimeZone::from_local_datetime(&ny, &(today + chrono::Days::new(31)).and_hms_opt(0, 0, 0).unwrap()).earliest().unwrap();
    assert_eq!(msa["expires_at"].as_str().unwrap(), local_midnight.with_timezone(&chrono::Utc).to_rfc3339_opts(chrono::SecondsFormat::Millis, true));
    assert_eq!((signer_row(&msa, "Client")["status"].clone(), signer_row(&msa, "Company")["status"].clone()), (json!("Sent"), json!("Waiting")));
    assert!(
        t.notifications(&acme, &asha)
            .await
            .iter()
            .any(|(title, body)| title.starts_with("Signing links for") && body.as_deref().unwrap_or_default().contains(&client))
    );
    assert_eq!(t.trail(&acme, msa_id).await, vec!["Sent:Client"]);
    let original_file: Uuid = document[7..].parse().unwrap();
    let frozen: String = t.scalar(&acme, "select entity from file_object where tenant_id = $1 and id = $2", original_file).await;
    assert_eq!(frozen, "SignEvent", "the original belongs to the audit trail once sent");
    refused(t.k.delete_file(&asha, original_file).await, "forbidden");
    refused(t.k.delete_file(&mira, original_file).await, "forbidden");
    assert_eq!(t.k.read_file(&asha, original_file).await.expect("the sender still reads it").2, pdf);
    // Sent requests do not change, except corrections of signers who have not signed.
    assert!(refused(t.k.update(&asha, "SignRequest", msa_id, obj(json!({"title": "Changed"})), None).await, "invalid").contains("cannot change"));
    refused(t.k.delete(&asha, "SignRequest", msa_id, None).await, "invalid");

    // ───────────── every token misuse is refused ─────────────
    let key = t.key(&acme).await;
    let company_row = signer_row(&msa, "Company");
    let company_token = token_for(&key, acme.id, msa_id, uid(&company_row), "ravi@acme.test");
    assert_eq!(token_for(&key, acme.id, msa_id, uid(&signer_row(&msa, "Client")), "jane@client.test"), client, "the documented format");
    let mut flipped = client.clone().into_bytes();
    flipped[30] = if flipped[30] == b'A' { b'B' } else { b'A' };
    let flipped = String::from_utf8(flipped).unwrap();
    for bad in [flipped.as_str(), "short", &format!("{}!", &client[..42]), &format!("{client}A")] {
        refused(t.view(&acme, bad, None).await, "not found");
        refused(t.sign(&acme, bad, None, json!({"consent": true})).await, "not found");
    }
    let other = token_for(&key, Uuid::now_v7(), msa_id, uid(&company_row), "ravi@acme.test");
    refused(t.view(&acme, &other, None).await, "not found");
    let wrong_email = token_for(&key, acme.id, msa_id, uid(&company_row), "someone@else.test");
    refused(t.view(&acme, &wrong_email, None).await, "not found");
    assert!(
        refused(t.view(&acme, &company_token, Some("BLUE-4242")).await, "forbidden").contains("not your turn"),
        "sequential: only the current signer's link works"
    );
    assert_eq!(t.site(&acme, "GET", "/s/short", None, vec![]).await.err().map(|e| e.status()), Some(404));
    let page = t.site(&acme, "GET", &format!("/s/{client}"), None, vec![]).await.unwrap();
    assert!(page.content_type.starts_with("text/html") && page.headers.iter().any(|(k, v)| k == "content-security-policy" && v.contains("default-src 'none'")));

    // ───────────── the first signer: own fields only, validation, idempotency ─────────────
    let (status, view) = t.view(&acme, &client, None).await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(view["fields"].as_array().unwrap().len(), 5, "only the Client's fields");
    assert!(view["fields"].as_array().unwrap().iter().all(|f| f["label"] != json!("Company signature")));
    assert_eq!((view["needs"]["signature"].clone(), view["needs"]["initials"].clone()), (json!(true), json!(true)));
    assert_eq!(view["request"]["sender"]["organization"], json!("Acme Corp"));
    assert_eq!(view["request"]["pages"][1], json!({"page": 2, "width": 792.0, "height": 612.0}));
    t.view(&acme, &client, None).await.unwrap();
    let doc_resp = t.site(&acme, "GET", &format!("/signing/{client}/document"), None, vec![]).await.unwrap();
    assert_eq!((doc_resp.content_type.as_str(), doc_resp.body == pdf), ("application/pdf", true));
    assert_eq!(t.trail(&acme, msa_id).await, vec!["Sent:Client", "Viewed:Client"], "one view event, however often the link is opened");

    let msa = t.get(&asha, "SignRequest", msa_id).await;
    let (company_name, accept, company_signatory) = (field_id(&msa, "Company name"), field_id(&msa, "I accept the terms"), field_id(&msa, "Company signatory"));
    let good =
        json!({"consent": true, "signature": {"image": drawn(600, 200)}, "values": {company_name.clone(): "Client Industries LLC", accept.clone(): true}});
    let with = |patch: Value| {
        let mut b = good.clone();
        for (k, v) in patch.as_object().unwrap() {
            b[k] = v.clone();
        }
        b
    };
    assert!(refused(t.sign(&acme, &client, None, with(json!({"consent": false}))).await, "invalid").contains("agree to sign electronically"));
    assert!(refused(t.sign(&acme, &client, None, with(json!({"signature": {"image": "data:image/jpeg;base64,/9j/4AAQ"}}))).await, "invalid").contains("PNG"));
    assert!(refused(t.sign(&acme, &client, None, with(json!({"signature": {"image": blank(600, 200)}}))).await, "invalid").contains("empty"));
    assert!(refused(t.sign(&acme, &client, None, with(json!({"signature": {"image": drawn(8, 4)}}))).await, "invalid").contains("pixels"));
    assert!(refused(t.sign(&acme, &client, None, with(json!({"signature": null}))).await, "invalid").contains("draw or type"));
    let long = "A very long company name that cannot possibly fit into a box this small, Incorporated".repeat(2);
    assert!(
        refused(t.sign(&acme, &client, None, with(json!({"values": {company_name.clone(): long, accept.clone(): true}}))).await, "invalid")
            .contains("too long")
    );
    assert!(
        refused(t.sign(&acme, &client, None, with(json!({"values": {company_name.clone(): "Client Industries LLC"}}))).await, "invalid")
            .contains("tick this box")
    );
    assert!(
        refused(t.sign(&acme, &client, None, with(json!({"values": {company_signatory.clone(): "me"}}))).await, "invalid").contains("not one of your"),
        "someone else's field"
    );

    let (status, signed) = t.sign(&acme, &client, None, good.clone()).await.unwrap();
    assert_eq!(
        (status, signed["status"].clone(), signed["request_status"].clone(), signed["replayed"].clone()),
        (200, json!("Signed"), json!("In Progress"), json!(false))
    );
    let (_, again) = t.sign(&acme, &client, None, good.clone()).await.unwrap();
    assert_eq!(again["replayed"], json!(true), "a double submit gets the first answer");
    refused(t.sign(&acme, &client, None, with(json!({"signature": {"text": "Jane Doe"}}))).await, "conflict");
    let (status, gone) = t.view(&acme, &client, None).await.unwrap();
    assert_eq!((status, gone["error"].clone()), (410, json!("gone")), "single use: the link closes after signing");
    assert!(gone["message"].as_str().unwrap().contains("already signed"));
    let msa = t.get(&asha, "SignRequest", msa_id).await;
    let jane = signer_row(&msa, "Client");
    assert_eq!((jane["status"].clone(), jane["initials_text"].clone()), (json!("Signed"), json!("JD")), "initials from the name when not given");
    assert_eq!(jane["ip_hash"].as_str().unwrap().len(), 32);
    assert_ne!(jane["ip_hash"], json!("203.0.113.7"), "addresses are kept hashed");
    assert_eq!(jane["user_agent"], json!("Mozilla/5.0 (it) Firefox/140.0"));
    let values: HashMap<String, Value> =
        msa["fields"].as_array().unwrap().iter().map(|f| (f["label"].as_str().unwrap().to_string(), f["value"].clone())).collect();
    assert_eq!(values["Company name"], json!("Client Industries LLC"));
    assert_eq!(values["I accept the terms"], json!("Yes"));
    assert_eq!(values["Client date"], json!(today.to_string()));
    assert_eq!(values["Client signature"], json!("Drawn signature"));
    assert!(values["Company signatory"].is_null(), "the next signer's fields are untouched");
    assert_eq!(msa["status"], json!("In Progress"));
    assert_eq!(signer_row(&msa, "Company")["status"], json!("Sent"), "now it is the Company's turn");
    let turn = t.notifications(&acme, &asha).await.into_iter().find(|(title, _)| title.contains("turn to sign")).expect("the sender is told");
    assert!(turn.1.unwrap().contains(&company_token), "with the next signer's link, as no Mail is installed");

    // ───────────── the second signer: access code and lockout ─────────────
    let m = refused(t.view(&acme, &company_token, None).await, "unauthorized");
    assert!(m.contains("access code"));
    for _ in 0..4 {
        refused(t.view(&acme, &company_token, Some("WRONG-1111")).await, "forbidden");
    }
    assert!(refused(t.view(&acme, &company_token, Some("WRONG-1111")).await, "too many").contains("try again after"));
    refused(t.view(&acme, &company_token, Some("BLUE-4242")).await, "too many");
    let denied = t.trail(&acme, msa_id).await.iter().filter(|e| e.starts_with("Access Denied")).count();
    assert_eq!(denied, 5);
    let table = "e_sign_request__signers";
    t.sql(&acme, &format!("update {table} set locked_until = now() - interval '1 minute' where tenant_id = $1 and id = $2"), uid(&company_row)).await.unwrap();
    let (status, _) = t.view(&acme, &company_token, Some("BLUE-4242")).await.unwrap();
    assert_eq!(status, 200);
    refused(t.sign(&acme, &company_token, None, json!({"consent": true, "signature": {"text": "Ravi Kumar"}})).await, "unauthorized");
    let (_, done) = t.sign(&acme, &company_token, Some("BLUE-4242"), json!({"consent": true, "signature": {"text": "Ravi Kumar"}})).await.unwrap();
    assert_eq!(done["request_status"], json!("Completed"), "the last signature seals the document");

    // ───────────── the sealed PDF ─────────────
    let msa = t.get(&asha, "SignRequest", msa_id).await;
    assert_eq!(msa["status"], json!("Completed"));
    assert!(msa["completed_at"].is_string() && msa["seal_error"].is_null());
    let sealed_file: Uuid = msa["sealed_document"].as_str().unwrap()[7..].parse().unwrap();
    let (name, ctype, sealed) = t.k.read_file(&asha, sealed_file).await.expect("the sender downloads the sealed PDF");
    assert_eq!((name.as_str(), ctype.as_str()), ("Master Services Agreement - signed.pdf", "application/pdf"));
    assert_eq!(msa["sealed_sha256"], json!(sha(&sealed)));
    let parsed = lopdf::Document::load_mem(&sealed).expect("the sealed PDF parses");
    let pages = parsed.get_pages();
    assert!(pages.len() >= 3, "two pages and the certificate");
    let page_text = |n: u32| String::from_utf8_lossy(&parsed.get_page_content(pages[&n])).to_string();
    assert!(page_text(1).contains("Do") && page_text(1).contains(&hex::encode("Client Industries LLC")), "page 1 carries the drawn signature and the text");
    assert!(page_text(2).contains("0 1 -1 0 612 0 cm") && page_text(2).contains(&hex::encode("Ravi Kumar")), "the rotated page is stamped upright");
    let certificate = page_text(3);
    for expected in ["Certificate of Completion", "Original document SHA-256", msa["number"].as_str().unwrap(), "Jane Doe <jane@client.test>, Client"] {
        assert!(certificate.contains(&hex::encode(expected)), "certificate shows {expected}");
    }
    let events = t.list(&asha, "SignEvent", json!({"request": msa_id.to_string()})).await;
    let completed = events.iter().find(|e| e["event"] == json!("Completed")).expect("completed event");
    let details = completed["details"].as_str().unwrap();
    let prefix: usize = details.split("its first ").nth(1).unwrap().split(' ').next().unwrap().parse().unwrap();
    let signed_sha = details.split("signed document SHA-256 ").nth(1).unwrap().split(' ').next().unwrap();
    assert_eq!(sha(&sealed[..prefix]), signed_sha, "the signed document is a verifiable prefix of the sealed file");
    assert!(certificate.contains(&hex::encode(format!("Signed document SHA-256: {signed_sha}"))), "and its hash is on the certificate");
    assert_eq!(lopdf::Document::load_mem(&sealed[..prefix]).unwrap().get_pages().len(), 2);
    let trail = t.trail(&acme, msa_id).await;
    assert_eq!(&trail[..3], ["Sent:Client", "Viewed:Client", "Signed:Client"]);
    assert_eq!(&trail[trail.len() - 3..], ["Viewed:Company", "Signed:Company", "Completed"]);
    assert!(t.notifications(&acme, &asha).await.iter().any(|(title, _)| title.ends_with("is signed by everyone")));
    for token in [&client, &company_token] {
        assert_eq!(t.view(&acme, token, Some("BLUE-4242")).await.unwrap().0, 410, "links stop working once complete");
    }

    // ───────────── verification and tamper detection ─────────────
    let report = t.action(&asha, msa_id, "verify", json!({})).await;
    assert_eq!(report["valid"], json!(true), "{report}");
    assert_eq!((report["audit_trail"]["events"].clone(), report["sealed"]["readable"].clone()), (json!(trail.len()), json!(true)));
    refused(t.json(&acme, "POST", "/verify", None, None).await, "invalid");
    let genuine = t.verify_pdf(&acme, sealed.clone()).await;
    assert_eq!((genuine["valid"].clone(), genuine["request"]["number"].clone()), (json!(true), msa["number"].clone()));
    assert_eq!(t.verify_pdf(&acme, pdf.clone()).await["valid"], json!(false), "the unsigned original is not a sealed document");
    let mut edited = sealed.clone();
    let at = edited.len() / 3;
    edited[at] ^= 1;
    assert_eq!(t.verify_pdf(&acme, edited).await["valid"], json!(false), "a changed copy does not verify");
    let kept = t.store.tamper(sealed_file);
    let broken = t.action(&asha, msa_id, "verify", json!({})).await;
    assert_eq!((broken["valid"].clone(), broken["sealed"]["ok"].clone()), (json!(false), json!(false)), "tampering with the stored file is detected");
    assert_eq!(t.verify_pdf(&acme, sealed.clone()).await["valid"], json!(false), "and the public check no longer vouches for it");
    t.store.restore(sealed_file, kept);
    assert_eq!(t.action(&asha, msa_id, "verify", json!({})).await["valid"], json!(true));

    // The audit trail is append-only.
    let first_event = uid(&events[0]);
    assert!(
        t.sql(&acme, "update e_sign_event set details = 'edited' where tenant_id = $1 and id = $2", first_event).await.is_err(),
        "the database refuses edits"
    );
    refused(t.k.update(&acme.admin, "SignEvent", first_event, obj(json!({"details": "edited"})), None).await, "forbidden");
    refused(t.k.delete(&acme.admin, "SignEvent", first_event, None).await, "forbidden");
    refused(
        t.k.insert(&acme.admin, "SignEvent", obj(json!({"request": msa_id.to_string(), "seq": 99, "event": "Signed", "occurred_at": "2026-01-01T00:00:00Z"})))
            .await,
        "forbidden",
    );
    refused(t.k.update(&mira, "SignEvent", first_event, obj(json!({"details": "edited"})), None).await, "forbidden");

    // ───────────── parallel signing: concurrent signers and double submits ─────────────
    let nda =
        t.k.insert(
            &asha,
            "SignRequest",
            obj(json!({
                "title": "Mutual NDA", "document": t.upload(&asha, "nda.pdf", &contract_pdf("Mutual NDA")).await, "signing_mode": "Parallel",
                "signers": [{"role": "Party A", "name": "Ann Lee", "email": "ann@a.test"}, {"role": "Party B", "name": "Bo Park", "email": "bo@b.test"}],
                "fields": [field("Party A", "Signature", "A signs", 1, 72, 100, 200, 50), field("Party B", "Signature", "B signs", 1, 320, 100, 200, 50)],
            })),
        )
        .await
        .unwrap();
    let nda_id = uid(&nda);
    let sent = t.action(&asha, nda_id, "send", json!({})).await;
    let tokens: Vec<String> = sent["signers"].as_array().unwrap().iter().map(|l| token_of(l["url"].as_str().unwrap())).collect();
    assert_eq!(tokens.len(), 2, "parallel: everyone is asked at once");
    let body_a = json!({"consent": true, "signature": {"image": drawn(400, 120)}});
    let body_b = json!({"consent": true, "signature": {"text": "Bo Park"}});
    let (a1, a2, b) = tokio::join!(
        t.sign(&acme, &tokens[0], None, body_a.clone()),
        t.sign(&acme, &tokens[0], None, body_a.clone()),
        t.sign(&acme, &tokens[1], None, body_b.clone())
    );
    for r in [&a1, &a2, &b] {
        assert_eq!(r.as_ref().unwrap().0, 200, "{r:?}");
    }
    let nda = t.get(&asha, "SignRequest", nda_id).await;
    assert_eq!(nda["status"], json!("Completed"));
    let trail = t.trail(&acme, nda_id).await;
    assert_eq!(trail.iter().filter(|e| e.starts_with("Signed:Party A")).count(), 1, "the double submit signed once");
    assert_eq!(trail.iter().filter(|e| *e == "Completed").count(), 1, "sealed exactly once");
    let sealed_copies: i64 = t
        .scalar(&acme, "select count(*) from file_object f join e_sign_event e on e.tenant_id = f.tenant_id and e.id = f.record_id where f.tenant_id = $1 and e.request = $2 and f.file_name like '%signed.pdf'", nda_id)
        .await;
    assert_eq!(sealed_copies, 1);
    assert_eq!(t.action(&asha, nda_id, "verify", json!({})).await["valid"], json!(true));
    // Removing an event by hand breaks the chain, and verification says so.
    t.sql(&acme, "delete from e_sign_event where tenant_id = $1 and request = $2 and seq = 2", nda_id).await.unwrap();
    let broken = t.action(&asha, nda_id, "verify", json!({})).await;
    assert_eq!((broken["valid"].clone(), broken["audit_trail"]["problem"].clone()), (json!(false), json!("event 2 is missing")));

    // ───────────── decline ─────────────
    let one = |title: &str, mode: &str, signers: Value, fields: Value, doc: String| json!({"title": title, "document": doc, "signing_mode": mode, "signers": signers, "fields": fields});
    let two = json!([{"role": "A", "name": "Ann Lee", "email": "ann@a.test", "signing_order": 1}, {"role": "B", "name": "Bo Park", "email": "bo@b.test", "signing_order": 2}]);
    let two_fields = json!([field("A", "Signature", "A", 1, 72, 100, 200, 50), field("B", "Signature", "B", 1, 320, 100, 200, 50)]);
    let lease =
        t.k.insert(&asha, "SignRequest", obj(one("Lease", "Parallel", two.clone(), two_fields.clone(), t.upload(&asha, "lease.pdf", &pdf).await)))
            .await
            .unwrap();
    let lease_id = uid(&lease);
    let sent = t.action(&asha, lease_id, "send", json!({})).await;
    let lt: Vec<String> = sent["signers"].as_array().unwrap().iter().map(|l| token_of(l["url"].as_str().unwrap())).collect();
    refused(t.json(&acme, "POST", &format!("/signing/{}/decline", lt[0]), None, Some(json!({"reason": "  "}))).await, "invalid");
    let (status, declined) = t.json(&acme, "POST", &format!("/signing/{}/decline", lt[0]), None, Some(json!({"reason": "The rent is wrong"}))).await.unwrap();
    assert_eq!((status, declined["status"].clone()), (200, json!("Declined")));
    let (_, again) = t.json(&acme, "POST", &format!("/signing/{}/decline", lt[0]), None, Some(json!({"reason": "The rent is wrong"}))).await.unwrap();
    assert_eq!(again["replayed"], json!(true));
    let lease = t.get(&asha, "SignRequest", lease_id).await;
    assert_eq!((lease["status"].clone(), signer_row(&lease, "A")["decline_reason"].clone()), (json!("Declined"), json!("The rent is wrong")));
    let (status, gone) = t.sign(&acme, &lt[1], None, json!({"consent": true, "signature": {"text": "Bo Park"}})).await.unwrap();
    assert_eq!(status, 410, "the other signer can no longer sign");
    assert!(gone["message"].as_str().unwrap().contains("declined"));
    assert!(
        t.notifications(&acme, &asha).await.iter().any(|(title, body)| title.starts_with("Ann Lee declined") && body.as_deref() == Some("The rent is wrong"))
    );
    assert_eq!(t.trail(&acme, lease_id).await.last().map(String::as_str), Some("Declined:A"));
    refused(t.k.run_action(&asha, "SignRequest", lease_id, "void", json!({})).await, "invalid");

    // ───────────── void ─────────────
    // What the actions read, their pages ask for: one signer to resend to, and why it is voided.
    let asks = |action: &str| -> Vec<String> {
        let ent = asha.schema.entity("SignRequest").unwrap();
        ent.def.actions.iter().find(|a| a.name == action).unwrap().params.iter().map(|p| p.name.clone()).collect()
    };
    assert_eq!((asks("resend"), asks("void")), (vec!["signer".to_string()], vec!["reason".to_string()]));
    let loan =
        t.k.insert(&asha, "SignRequest", obj(one("Loan", "Sequential", two.clone(), two_fields.clone(), t.upload(&asha, "loan.pdf", &pdf).await)))
            .await
            .unwrap();
    let loan_id = uid(&loan);
    let sent = t.action(&asha, loan_id, "send", json!({})).await;
    let loan_token = token_of(sent["signers"][0]["url"].as_str().unwrap());
    refused(t.k.run_action(&ravi, "SignRequest", loan_id, "void", json!({})).await, "not found");
    assert_eq!(t.action(&asha, loan_id, "void", json!({"reason": "Terms changed"})).await["status"], json!("Voided"));
    let (status, gone) = t.view(&acme, &loan_token, None).await.unwrap();
    assert!(status == 410 && gone["message"].as_str().unwrap().contains("withdrew"));
    refused(t.k.run_action(&asha, "SignRequest", loan_id, "void", json!({})).await, "invalid");
    refused(t.k.run_action(&asha, "SignRequest", loan_id, "remind", json!({})).await, "invalid");
    assert_eq!(t.get(&asha, "SignRequest", loan_id).await["void_reason"], json!("Terms changed"));
    assert_eq!(t.trail(&acme, loan_id).await, vec!["Sent:A", "Voided"]);

    // ───────────── expiry ─────────────
    let quote =
        t.k.insert(&asha, "SignRequest", obj(one("Quote", "Parallel", two.clone(), two_fields.clone(), t.upload(&asha, "quote.pdf", &pdf).await)))
            .await
            .unwrap();
    let quote_id = uid(&quote);
    let sent = t.action(&asha, quote_id, "send", json!({})).await;
    let quote_token = token_of(sent["signers"][0]["url"].as_str().unwrap());
    t.sql(&acme, "update e_sign_request set expires_at = now() - interval '1 minute' where tenant_id = $1 and id = $2", quote_id).await.unwrap();
    let (status, gone) = t.view(&acme, &quote_token, None).await.unwrap();
    assert!(status == 410 && gone["message"].as_str().unwrap().contains("expired"), "an expired link is refused even before maintenance runs");
    t.maintenance(&acme).await;
    t.maintenance(&acme).await;
    assert_eq!(t.get(&asha, "SignRequest", quote_id).await["status"], json!("Expired"));
    assert_eq!(t.trail(&acme, quote_id).await.iter().filter(|e| *e == "Expired").count(), 1, "expired once");
    assert!(t.notifications(&acme, &asha).await.iter().any(|(title, _)| title.ends_with("expired before everyone signed")));

    // ───────────── reminders on cadence, each exactly once ─────────────
    let deal =
        t.k.insert(&asha, "SignRequest", obj(one("Deal", "Parallel", two.clone(), two_fields.clone(), t.upload(&asha, "deal.pdf", &pdf).await))).await.unwrap();
    let deal_id = uid(&deal);
    t.action(&asha, deal_id, "send", json!({})).await;
    t.maintenance(&acme).await;
    assert_eq!(t.count(&acme, deal_id, "Reminded").await, 0, "not due yet");
    t.sql(&acme, &format!("update {table} set sent_at = now() - interval '25 hours' where tenant_id = $1 and parent_id = $2"), deal_id).await.unwrap();
    let (r1, r2) = tokio::join!(ferrum_app_sign::maintenance(&t.k, acme.id), ferrum_app_sign::maintenance(&t.k, acme.id));
    r1.unwrap();
    r2.unwrap();
    t.maintenance(&acme).await;
    assert_eq!(t.count(&acme, deal_id, "Reminded").await, 2, "one reminder for each of the two signers, even with concurrent runs");
    let deal = t.get(&asha, "SignRequest", deal_id).await;
    assert_eq!((signer_row(&deal, "A")["reminders_sent"].clone(), signer_row(&deal, "B")["reminders_sent"].clone()), (json!(1), json!(1)));
    assert!(t.notifications(&acme, &asha).await.iter().any(|(title, _)| title == "Ann Lee has not signed yet" || title.starts_with("Ann Lee has not signed")));
    t.sql(&acme, &format!("update {table} set last_reminded_at = now() - interval '25 hours' where tenant_id = $1 and parent_id = $2"), deal_id).await.unwrap();
    t.maintenance(&acme).await;
    t.maintenance(&acme).await;
    assert_eq!(t.count(&acme, deal_id, "Reminded").await, 4, "the second round");
    t.sql(&acme, &format!("update {table} set last_reminded_at = now() - interval '25 hours' where tenant_id = $1 and parent_id = $2"), deal_id).await.unwrap();
    t.maintenance(&acme).await;
    assert_eq!(t.count(&acme, deal_id, "Reminded").await, 4, "no more than max_reminders (2) per signer");
    let manual = t.action(&asha, deal_id, "remind", json!({})).await;
    assert_eq!(manual["reminded"].as_array().unwrap().len(), 2, "the sender can still remind by hand");
    assert!(manual["reminded"][0]["url"].is_string(), "with the link to pass on, as there is no Mail");

    // ───────────── corrections and resending ─────────────
    let gift =
        t.k.insert(&asha, "SignRequest", obj(one("Gift Deed", "Sequential", two.clone(), two_fields.clone(), t.upload(&asha, "gift.pdf", &pdf).await)))
            .await
            .unwrap();
    let gift_id = uid(&gift);
    let sent = t.action(&asha, gift_id, "send", json!({})).await;
    let old_token = token_of(sent["signers"][0]["url"].as_str().unwrap());
    let gift = t.get(&asha, "SignRequest", gift_id).await;
    let mut rows = gift["signers"].clone();
    rows[0]["email"] = json!("ann.lee@a.test");
    t.k.update(&asha, "SignRequest", gift_id, obj(json!({"signers": rows})), None).await.expect("correct a signer's email");
    refused(t.view(&acme, &old_token, None).await, "not found");
    let resent = t.action(&asha, gift_id, "resend", json!({"signer": "A"})).await;
    let new_token = token_of(resent["resent"][0]["url"].as_str().unwrap());
    assert_ne!(new_token, old_token);
    assert_eq!(t.view(&acme, &new_token, None).await.unwrap().0, 200);
    assert!(refused(t.k.run_action(&asha, "SignRequest", gift_id, "resend", json!({"signer": "B"})).await, "invalid").contains("cannot sign now"));
    let trail = t.trail(&acme, gift_id).await;
    assert!(trail.contains(&"Corrected:A".to_string()) && trail.contains(&"Resent:A".to_string()));
    t.sign(&acme, &new_token, None, json!({"consent": true, "signature": {"text": "Ann Lee"}})).await.unwrap();
    let gift = t.get(&asha, "SignRequest", gift_id).await;
    let mut rows = gift["signers"].clone();
    rows[0]["email"] = json!("someone@else.test");
    assert!(refused(t.k.update(&asha, "SignRequest", gift_id, obj(json!({"signers": rows})), None).await, "invalid").contains("already signed"));

    // ───────────── templates ─────────────
    let template_pdf = t.upload(&mira, "service.pdf", &contract_pdf("Service Agreement")).await;
    let roles = json!([{"role": "Client", "signing_order": 1}, {"role": "Company", "signing_order": 2, "default_name": "Ravi Kumar", "default_email": "ravi@acme.test"}]);
    let tfields =
        json!([field("Client", "Signature", "Client signs", 1, 72, 600, 200, 50), field("Company", "Signature", "Company signs", 2, 72, 400, 200, 50)]);
    let mut bad = tfields.clone();
    bad[1]["y"] = json!(590);
    refused(
        t.k.insert(&mira, "SignTemplate", obj(json!({"template_name": "Service", "document": template_pdf, "roles": roles, "fields": bad}))).await,
        "invalid",
    );
    let template = t.k.insert(&mira, "SignTemplate", obj(json!({"template_name": "Service", "title": "Service Agreement", "document": template_pdf, "roles": roles, "fields": tfields, "expiry_days": 7}))).await.expect("template");
    refused(t.k.insert(&asha, "SignTemplate", obj(json!({"template_name": "Mine", "document": template_pdf, "roles": roles}))).await, "forbidden");
    let made =
        t.k.run_action(
            &asha,
            "SignTemplate",
            uid(&template),
            "create_request",
            json!({"signers": [{"role": "client", "name": "Jane Doe", "email": "jane@client.test"}]}),
        )
        .await
        .expect("create from template");
    assert_eq!(made["entity"], json!("SignRequest"));
    let from_template = t.get(&asha, "SignRequest", made["id"].as_str().unwrap().parse().unwrap()).await;
    assert_eq!(
        (from_template["title"].clone(), from_template["template"].clone(), from_template["status"].clone()),
        (json!("Service Agreement"), template["id"].clone(), json!("Draft"))
    );
    assert_eq!(from_template["fields"].as_array().unwrap().len(), 2);
    assert_eq!(
        (signer_row(&from_template, "Client")["email"].clone(), signer_row(&from_template, "Company")["email"].clone()),
        (json!("jane@client.test"), json!("ravi@acme.test"))
    );
    assert_ne!(from_template["document"], template["document"], "the request has its own copy of the PDF");
    assert_eq!(from_template["document_sha256"], template["document_sha256"]);
    assert_eq!(from_template["created_by"], json!(asha.user.to_string()), "the request is the caller's");
    let sent = t.action(&asha, uid(&from_template), "send", json!({})).await;
    assert_eq!(
        t.get(&asha, "SignRequest", uid(&from_template)).await["expires_on"],
        json!((today + chrono::Days::new(7)).to_string()),
        "the template's expiry"
    );
    assert_eq!(sent["signers"].as_array().unwrap().len(), 1);
    refused(t.k.run_action(&nobody, "SignTemplate", uid(&template), "create_request", json!({})).await, "forbidden");
    assert!(
        refused(t.k.run_action(&asha, "SignTemplate", uid(&template), "create_request", json!({"signers": [{"role": "Witness"}]})).await, "invalid")
            .contains("no role")
    );
    t.k.update(&mira, "SignTemplate", uid(&template), obj(json!({"disabled": true})), None).await.unwrap();
    refused(t.k.run_action(&asha, "SignTemplate", uid(&template), "create_request", json!({})).await, "invalid");

    // ───────────── permissions: senders see their own requests ─────────────
    refused(t.k.get(&ravi, "SignRequest", msa_id, false).await, "not found");
    refused(t.k.run_action(&ravi, "SignRequest", msa_id, "verify", json!({})).await, "not found");
    refused(t.k.read_file(&ravi, sealed_file).await, "not found");
    assert!(t.list(&ravi, "SignRequest", json!({})).await.is_empty());
    assert!(t.list(&ravi, "SignEvent", json!({})).await.is_empty(), "nor their audit trails");
    let own = t.k.insert(&ravi, "SignRequest", obj(json!({"title": "Ravi's own", "document": ravis}))).await.expect("ravi drafts with his own upload");
    assert_eq!(t.list(&ravi, "SignRequest", json!({})).await.len(), 1);
    assert!(t.list(&asha, "SignRequest", json!({})).await.iter().all(|r| r["id"] != own["id"]));
    assert_eq!(t.list(&mira, "SignRequest", json!({})).await.len(), 9, "the manager sees every request");
    assert!(!t.list(&asha, "SignEvent", json!({"request": msa_id.to_string()})).await.is_empty(), "the sender reads her trail");
    refused(t.k.run_action(&asha, "SignSettings", uid(&t.list(&mira, "SignSettings", json!({})).await[0]), "rotate_signing_key", json!({})).await, "forbidden");
    refused(t.k.list(&nobody, "SignRequest", &ListQuery::default()).await.map(|p| p.rows.len()), "forbidden");
    let linked =
        t.k.insert(&asha, "SignRequest", obj(json!({"title": "Linked", "document": document, "reference_entity": "SignRequest", "reference_id": own["id"]})))
            .await;
    assert!(refused(linked, "invalid").contains("cannot read it"), "a request can only link records its sender can read");

    // ───────────── reports ─────────────
    let by_status = t.report(&asha, "sign_requests_by_status", &[]).await;
    let count = |r: &Value, status: &str| r["rows"].as_array().unwrap().iter().find(|x| x["status"] == json!(status)).unwrap()["requests"].clone();
    assert_eq!(
        ["Completed", "Declined", "Voided", "Expired", "Sent", "In Progress", "Draft"].map(|s| count(&by_status, s)),
        [json!(2), json!(1), json!(1), json!(1), json!(2), json!(1), json!(0)]
    );
    assert_eq!(by_status["totals"]["requests"], json!(8), "asha's requests only");
    let ravis_view = t.report(&ravi, "sign_requests_by_status", &[]).await;
    assert_eq!((ravis_view["totals"]["requests"].clone(), count(&ravis_view, "Draft")), (json!(1), json!(1)));
    assert_eq!(t.report(&mira, "sign_requests_by_status", &[]).await["totals"]["requests"], json!(9));
    let times = t.report(&asha, "sign_completion_time", &[("group_by", "Template")]).await;
    assert_eq!(times["totals"]["completed"], json!(2));
    assert!(times["totals"]["average_hours"].as_str().unwrap().parse::<f64>().unwrap() >= 0.0);
    let pending = t.report(&asha, "sign_pending_signatures", &[]).await;
    let waiting: HashMap<String, i64> =
        pending["rows"].as_array().unwrap().iter().map(|r| (r["signer"].as_str().unwrap().to_string(), r["pending"].as_i64().unwrap())).collect();
    assert_eq!(waiting.get("ann@a.test"), Some(&1), "Deal");
    assert_eq!(waiting.get("bo@b.test"), Some(&2), "Deal and Gift Deed");
    assert_eq!(waiting.get("jane@client.test"), Some(&1), "the request from the template");
    refused(ferrum_domain::reports::run(&t.k, &nobody, "sign_pending_signatures", &HashMap::new()).await, "forbidden");

    // ───────────── identity by a one-time code (DC-40) ─────────────
    // Codes are sealed on their way out; a test reads them from the platform's test channel.
    let channel: ferrum_kernel::messages::ChannelInput =
        serde_json::from_value(json!({"kind": "text", "name": "Test", "description": {"test": true}})).unwrap();
    t.k.save_message_channel(&acme.admin, None, &channel).await.expect("test channel");
    let by_text = json!({"title": "Guarantee", "document": t.upload(&asha, "g.pdf", &pdf).await,
        "signers": [{"role": "Guarantor", "name": "Gus", "email": "gus@loan.test", "verify_identity": "Text Code"}],
        "fields": [field("Guarantor", "Signature", "G", 1, 72, 600, 200, 50)]});
    let by_text = uid(&t.k.insert(&asha, "SignRequest", obj(by_text)).await.unwrap());
    assert!(refused(t.k.run_action(&asha, "SignRequest", by_text, "send", json!({})).await, "invalid").contains("code by text message"));
    let loan = json!({"title": "Loan agreement", "document": t.upload(&asha, "loan.pdf", &pdf).await, "verify_identity": "Text Code",
        "signers": [{"role": "Borrower", "name": "Bea Borrower", "email": "bea@loan.test", "phone": "+4917011111111"}],
        "fields": [field("Borrower", "Signature", "B", 1, 72, 600, 200, 50)]});
    let loan_id = uid(&t.k.insert(&asha, "SignRequest", obj(loan)).await.unwrap());
    let sent = t.action(&asha, loan_id, "send", json!({})).await;
    let bea = token_of(sent["signers"][0]["url"].as_str().unwrap());
    let (_, seen) = t.view(&acme, &bea, None).await.unwrap();
    assert_eq!(seen["identity"], json!({"code": "text", "verified": false}));
    let signs = json!({"consent": true, "signature": {"text": "Bea Borrower"}});
    assert!(refused(t.sign(&acme, &bea, None, signs.clone()).await, "forbidden").contains("confirm the code"));
    let (status, said) = t.json(&acme, "POST", &format!("/signing/{bea}/code"), None, None).await.unwrap();
    assert_eq!((status, said["channel"].as_str()), (200, Some("text")));
    let code = texted_code(&t, &acme, "+4917011111111").await;
    let wrong = if code == "000000" { "111111" } else { "000000" };
    refused(t.json(&acme, "POST", &format!("/signing/{bea}/verify"), None, Some(json!({"code": wrong}))).await, "forbidden");
    let (_, ok) = t.json(&acme, "POST", &format!("/signing/{bea}/verify"), None, Some(json!({"code": code}))).await.unwrap();
    assert_eq!(ok["verified"], json!(true));
    let (_, done) = t.sign(&acme, &bea, None, signs).await.unwrap();
    assert_eq!(done["request_status"], json!("Completed"));
    let trail = t.trail(&acme, loan_id).await;
    assert!(trail.iter().any(|e| e == "Code Sent:Borrower") && trail.iter().any(|e| e == "Identity Verified:Borrower"), "{trail:?}");
    assert_eq!(signer_row(&t.get(&asha, "SignRequest", loan_id).await, "Borrower")["identity_channel"], json!("text"));

    // ───────────── the one-time code through the public routes: expired, too many tries, once only ─────────────
    let signs = json!({"consent": true, "signature": {"text": "Signer"}});
    let verify = |token: &str, code: &str| {
        let (t, acme, path, body) = (&t, &acme, format!("/signing/{token}/verify"), json!({"code": code}));
        async move { t.json(acme, "POST", &path, None, Some(body)).await }
    };
    // Expired: a correct code that has outlived its ten minutes is refused, and the signer may not sign.
    let (_, eve) = code_request(&t, &asha, &pdf, "eve", "+4917022222222").await;
    let late = mailed_code(&t, &acme, &eve, "+4917022222222").await;
    let mut tx = t.k.db.tenant_tx(acme.id).await.unwrap();
    sqlx::query("update message_code set expires_at = now() - interval '1 minute' where tenant_id = $1 and recipient = '+4917022222222'")
        .bind(acme.id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(refused(verify(&eve, &late).await, "forbidden").contains("no longer works"));
    assert!(refused(t.sign(&acme, &eve, None, signs.clone()).await, "forbidden").contains("confirm the code"));
    // Too many tries: five wrong codes use the code up; the right one is refused after them, a new one works.
    let (_, tom) = code_request(&t, &asha, &pdf, "tom", "+4917033333333").await;
    let right = mailed_code(&t, &acme, &tom, "+4917033333333").await;
    let wrong = if right == "000000" { "111111" } else { "000000" };
    for _ in 0..5 {
        refused(verify(&tom, wrong).await, "forbidden");
    }
    assert!(refused(verify(&tom, &right).await, "forbidden").contains("no longer works"), "the sixth try fails even with the right code");
    assert!(refused(t.sign(&acme, &tom, None, signs.clone()).await, "forbidden").contains("confirm the code"));
    let fresh = mailed_code(&t, &acme, &tom, "+4917033333333").await;
    assert_eq!(verify(&tom, &fresh).await.unwrap().1["verified"], json!(true), "a new code starts again");
    // Once: a code that worked does not work again (here for a signer who is already confirmed).
    assert!(refused(verify(&tom, &fresh).await, "forbidden").contains("no longer works"));

    // ───────────── a group, a copy, and a signature handed over (DC-38, DC-45, DC-46) ─────────────
    let board = json!({"title": "Board consent", "document": t.upload(&asha, "board.pdf", &pdf).await, "allow_reassign": true,
        "signers": [
            {"role": "Director A", "name": "Dee", "email": "dee@board.test", "signing_order": 1, "signing_group": "Directors"},
            {"role": "Director B", "name": "Dan", "email": "dan@board.test", "signing_order": 1, "signing_group": "Directors", "identity_number": "PNOEE-38001085718"},
            {"role": "Secretary", "name": "Sec", "email": "sec@board.test", "signing_order": 2},
            {"role": "Auditor", "name": "Aud", "email": "aud@board.test", "action": "Receive a Copy"}],
        "fields": [field("Director A", "Signature", "DA", 1, 72, 100, 200, 50), field("Director B", "Signature", "DB", 1, 320, 100, 200, 50),
                   field("Secretary", "Signature", "S", 1, 72, 300, 200, 50)]});
    let board_id = uid(&t.k.insert(&asha, "SignRequest", obj(board)).await.unwrap());
    let sent = t.action(&asha, board_id, "send", json!({})).await;
    let asked: Vec<&str> = sent["signers"].as_array().unwrap().iter().map(|l| l["role"].as_str().unwrap()).collect();
    assert_eq!(asked, ["Director A", "Director B"], "the group together; the copy is never asked to sign");
    let link = |role: &str| token_of(sent["signers"].as_array().unwrap().iter().find(|l| l["role"] == json!(role)).unwrap()["url"].as_str().unwrap());
    let (dee, dan) = (link("Director A"), link("Director B"));
    let handover = json!({"name": "Dora", "email": "dora@board.test", "reason": "Dan is away"});
    let (_, moved) = t.json(&acme, "POST", &format!("/signing/{dan}/reassign"), None, Some(handover)).await.unwrap();
    assert_eq!(moved["reassigned"], json!(true));
    refused(t.view(&acme, &dan, None).await, "not found");
    let b = signer_row(&t.get(&asha, "SignRequest", board_id).await, "Director B");
    assert_eq!(b["email"], json!("dora@board.test"));
    assert!(b["reassigned_from"].as_str().unwrap().contains("Dan <dan@board.test>: Dan is away"));
    assert!(b["identity_number"].is_null(), "the person before's identity number goes with them (review L-g): {b:?}");
    t.sign(&acme, &dee, None, json!({"consent": true, "signature": {"text": "Dee"}})).await.unwrap();
    let after = t.get(&asha, "SignRequest", board_id).await;
    assert_eq!((signer_row(&after, "Director B")["status"].clone(), signer_row(&after, "Secretary")["status"].clone()), (json!("Not Needed"), json!("Sent")));
    let key = t.key(&acme).await;
    let sec = token_for(&key, acme.id, board_id, uid(&signer_row(&after, "Secretary")), "sec@board.test");
    let (_, done) = t.sign(&acme, &sec, None, json!({"consent": true, "signature": {"text": "Sec"}})).await.unwrap();
    assert_eq!(done["request_status"], json!("Completed"), "the group signed once, the secretary after");
    assert!(t.trail(&acme, board_id).await.iter().any(|e| e == "Reassigned:Director B" || e == "Not Needed:Director B"));
    assert_eq!(signer_row(&t.get(&asha, "SignRequest", board_id).await, "Auditor")["signed_at"], Value::Null);

    // ───────────── a request's own reminders (DC-49) ─────────────
    let quiet = json!({"title": "Quiet", "document": t.upload(&asha, "q.pdf", &pdf).await, "reminder_every_days": 0,
        "signers": [{"role": "Q", "name": "Quinn", "email": "quinn@q.test"}], "fields": [field("Q", "Signature", "Q", 1, 72, 600, 200, 50)]});
    let quiet_id = uid(&t.k.insert(&asha, "SignRequest", obj(quiet)).await.unwrap());
    t.action(&asha, quiet_id, "send", json!({})).await;
    t.sql(&acme, "update e_sign_request__signers set sent_at = now() - interval '5 days' where tenant_id = $1 and parent_id = $2", quiet_id).await.unwrap();
    t.maintenance(&acme).await;
    assert_eq!(t.count(&acme, quiet_id, "Reminded").await, 0, "its own setting: no reminders, though the workspace reminds daily");

    // ───────────── a workspace's own record sent for signature by configuration only (DC-47) ─────────────
    let quote = json!({"name": "XQuote", "label": "Quote", "kind": "master", "title_field": "title", "fields": [
        {"name": "title", "type": "data", "required": true}, {"name": "customer", "type": "data"}, {"name": "customer_email", "type": "email"},
        {"name": "status", "type": "select", "options": ["Open", "Out for Signature", "Signed"], "default": "Open"}]});
    let send_it = json!({"name": "x_send_to_sign", "label": "Send to Sign", "permission": "write", "effects": [
        {"type": "generate", "template": "x_quote.letter"},
        {"type": "invoke", "capability": "sign.sign_request.create", "input": {"values":
            "{'title': doc.title, 'document': results[0].url, 'source_sha256': results[0].sha256, 'send_on_create': true, 'reference_entity': 'XQuote', \
              'reference_id': doc.id, 'verify_identity': 'None', 'signers': [{'role': 'Customer', 'name': doc.customer, 'email': doc.customer_email}]}"}},
        {"type": "set_fields", "values": {"status": "'Out for Signature'"}}]});
    let custom = |op: Value| -> ferrum_kernel::customize::NewCustomization { serde_json::from_value(json!({"entity": "XQuote", "op": op})).unwrap() };
    t.k.batch_customizations(&acme.admin, vec![custom(json!({"op": "define_entity", "entity": quote}))], false).await.map_err(|(_, e)| e).expect("the entity");
    // The administrator again, with the workspace's schema as it now is.
    let session = t.k.login("acme", "admin@acme.test", PASSWORD).await.expect("login");
    let admin = t.k.load_ctx(acme.id, session.user, Some(session.token_version), "it".into()).await.expect("ctx");
    let letter: ferrum_meta::DocumentDef =
        serde_json::from_value(json!({"key": "x_quote.letter", "label": "Quote letter", "entity": "XQuote", "output": "page",
        "languages": {"en": {"body": "<h1>{{ doc.title }}</h1><p>For {{ doc.customer }}</p>"}}}))
        .unwrap();
    t.k.save_document_template(&admin, &letter).await.expect("its letter");
    t.k.batch_customizations(&admin, vec![custom(json!({"op": "add_action", "action": send_it}))], false).await.map_err(|(_, e)| e).expect("its button");
    let session = t.k.login("acme", "admin@acme.test", PASSWORD).await.expect("login");
    let admin = t.k.load_ctx(acme.id, session.user, Some(session.token_version), "it".into()).await.expect("ctx");
    ferrum_kernel::automation::save(
        &t.k,
        &admin,
        &obj(json!({"name": "Quotes signed", "entity": "SignRequest", "event": "updated",
            "condition": "doc.status == 'Completed' && doc.reference_entity == 'XQuote'",
            "actions": [{"type": "find", "entity": "XQuote", "by": {"id": "doc.reference_id"}, "update": {"status": "'Signed'"}}]})),
    )
    .await
    .expect("the record moves when it is signed");
    let q = t.k.insert(&admin, "XQuote", obj(json!({"title": "Quote Q-7", "customer": "Cora Client", "customer_email": "cora@client.test"}))).await.unwrap();
    let q_id = uid(&q);
    t.k.run_action(&admin, "XQuote", q_id, "x_send_to_sign", Value::Null).await.expect("sent by its button");
    // Its file was generated in the button's own transaction: upkeep adds the page and sends it once that commits.
    t.maintenance(&acme).await;
    assert_eq!(t.get(&admin, "XQuote", q_id).await["status"], json!("Out for Signature"));
    let made = t.list(&mira, "SignRequest", json!({"reference_entity": "XQuote", "reference_id": q_id.to_string()})).await;
    assert_eq!(made.len(), 1);
    let req = t.get(&mira, "SignRequest", uid(&made[0])).await;
    assert_eq!(
        (req["status"].clone(), req["page_count"].clone(), req["signature_page"].clone()),
        (json!("Sent"), json!(3), json!(3)),
        "a signature page added"
    );
    assert_eq!(req["fields"].as_array().unwrap().iter().map(|f| (f["role"].clone(), f["page"].clone())).collect::<Vec<_>>(), [(json!("Customer"), json!(3))]);
    let cora = token_for(&key, acme.id, uid(&req), uid(&signer_row(&req, "Customer")), "cora@client.test");
    let (_, done) = t.sign(&acme, &cora, None, json!({"consent": true, "signature": {"text": "Cora Client"}})).await.unwrap();
    assert_eq!(done["request_status"], json!("Completed"));
    let events: i64 =
        t.scalar(&acme, "select count(*) from outbox where tenant_id = $1 and topic = 'sign.request_completed' and record_id = $2", uid(&req)).await;
    assert_eq!(events, 1, "the event carries the record it is about");
    while t.k.dispatch_outbox_once().await.unwrap_or(0) > 0 {}
    assert_eq!(t.get(&admin, "XQuote", q_id).await["status"], json!("Signed"), "moved by the workspace's automation");
    // The digest names the file generated: another file is refused.
    let other = json!({"title": "Swapped", "document": t.upload(&asha, "x.pdf", &pdf).await, "source_sha256": "00".repeat(32), "send_on_create": true,
        "signers": [{"role": "C", "name": "C", "email": "c@x.test"}]});
    assert!(refused(t.k.insert(&asha, "SignRequest", obj(other)).await, "invalid").contains("not the one generated"));
}

#[test]
fn a_page_where_there_is_no_pdf_service_cannot_start_a_signature() {
    let _db = DB.lock().unwrap_or_else(|e| e.into_inner());
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().thread_stack_size(16 << 20).build().unwrap();
    rt.block_on(async { tokio::spawn(no_pdf_service()).await.unwrap() });
}

/// F4 of the second walk: a button that generates a document, sends it for signature and sets the record's status
/// on a server with no PDF service. The page cannot be signed, so the press is refused whole: the record keeps its
/// status, and no request, file or "sent" state is left behind.
async fn no_pdf_service() {
    let t = boot(KernelSettings::default()).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let quote = json!({"name": "XQuote", "label": "Quote", "kind": "master", "title_field": "title", "fields": [
        {"name": "title", "type": "data", "required": true}, {"name": "customer", "type": "data"}, {"name": "customer_email", "type": "email"},
        {"name": "status", "type": "select", "options": ["Open", "Out for Signature", "Signed"], "default": "Open"}]});
    let send_it = json!({"name": "x_send_to_sign", "label": "Send to Sign", "permission": "write", "effects": [
        {"type": "generate", "template": "x_quote.letter"},
        {"type": "invoke", "capability": "sign.sign_request.create", "input": {"values":
            "{'title': doc.title, 'document': results[0].url, 'source_sha256': results[0].sha256, 'send_on_create': true, 'reference_entity': 'XQuote', \
              'reference_id': doc.id, 'signers': [{'role': 'Customer', 'name': doc.customer, 'email': doc.customer_email}]}"}},
        {"type": "set_fields", "values": {"status": "'Out for Signature'"}}]});
    let custom = |op: Value| -> ferrum_kernel::customize::NewCustomization { serde_json::from_value(json!({"entity": "XQuote", "op": op})).unwrap() };
    t.k.batch_customizations(&acme.admin, vec![custom(json!({"op": "define_entity", "entity": quote}))], false).await.map_err(|(_, e)| e).expect("the entity");
    let session = t.k.login("acme", "admin@acme.test", PASSWORD).await.expect("login");
    let admin = t.k.load_ctx(acme.id, session.user, Some(session.token_version), "it".into()).await.expect("ctx");
    let letter: ferrum_meta::DocumentDef =
        serde_json::from_value(json!({"key": "x_quote.letter", "label": "Quote letter", "entity": "XQuote", "output": "page",
        "languages": {"en": {"body": "<h1>{{ doc.title }}</h1><p>For {{ doc.customer }}</p>"}}}))
        .unwrap();
    t.k.save_document_template(&admin, &letter).await.expect("its letter");
    t.k.batch_customizations(&admin, vec![custom(json!({"op": "add_action", "action": send_it}))], false).await.map_err(|(_, e)| e).expect("its button");
    let session = t.k.login("acme", "admin@acme.test", PASSWORD).await.expect("login");
    let admin = t.k.load_ctx(acme.id, session.user, Some(session.token_version), "it".into()).await.expect("ctx");
    let q = t.k.insert(&admin, "XQuote", obj(json!({"title": "Quote Q-7", "customer": "Cora Client", "customer_email": "cora@client.test"}))).await.unwrap();
    let q_id = uid(&q);
    let said = refused(t.k.run_action(&admin, "XQuote", q_id, "x_send_to_sign", Value::Null).await, "invalid");
    assert!(said.contains("FERRUM_PDF_URL"), "the person is told which service is missing: {said}");
    t.maintenance(&acme).await;
    assert_eq!(t.get(&admin, "XQuote", q_id).await["status"], json!("Open"), "the record stays where it was");
    assert!(t.list(&t.sys(&acme), "SignRequest", json!({})).await.is_empty(), "no orphan request");
    let files: i64 = t.scalar(&acme, "select count(*) from file_object where tenant_id = $1 and record_id = $2", q_id).await;
    assert_eq!(files, 0, "no generated file kept for a signature that was not sent");
}

#[test]
fn a_signers_link_goes_through_the_link_host() {
    let _db = DB.lock().unwrap_or_else(|e| e.into_inner());
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().thread_stack_size(16 << 20).build().unwrap();
    rt.block_on(async { tokio::spawn(link_host()).await.unwrap() });
}

/// A signer is someone outside the workspace. With no address of Sign's (nor Mail's), the link they are given is the
/// platform's for people outside: through the operator's link host (`/go/{workspace}/p`), so it keeps working when the
/// workspace's address changes, to the signing endpoints, which every host of the workspace serves. With an address of
/// Sign's own, it is as before; with none at all, it is relative, as `sign_end_to_end` shows.
async fn link_host() {
    let settings = KernelSettings { public_url: Some("https://erp.acme.test".into()), link_host: Some("go.acme.test".into()), ..Default::default() };
    let t = boot(settings).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let mira = t.user(&acme, "mira@acme.test", "Mira Chen", &["Sign Manager"]).await;
    let pdf = contract_pdf("Order form");
    let send = |title: &'static str| {
        let (t, asha, pdf) = (&t, asha.clone(), pdf.clone());
        async move {
            let request = json!({"title": title, "document": t.upload(&asha, "order.pdf", &pdf).await,
                "signers": [{"role": "Client", "name": "Jane Doe", "email": "jane@client.test"}],
                "fields": [field("Client", "Signature", "Client signature", 1, 72, 600, 200, 50)]});
            let id = uid(&t.k.insert(&asha, "SignRequest", obj(request)).await.unwrap());
            t.action(&asha, id, "send", json!({})).await["signers"][0]["url"].as_str().unwrap().to_string()
        }
    };
    let link = send("Order").await;
    assert!(link.starts_with("https://go.acme.test/go/acme/p/api/site/acme/sign/s/"), "{link}");
    let token = token_of(&link);
    assert!(t.view(&acme, &token, None).await.unwrap().0 == 200, "the link's token is the signer's");
    // Sending made the settings (their signing key); an address of Sign's own goes in them.
    let settings = t.list(&mira, "SignSettings", json!({})).await;
    t.k.update(&mira, "SignSettings", uid(&settings[0]), obj(json!({"public_url": "https://sign.acme.test/"})), None).await.unwrap();
    let link = send("Another order").await;
    assert!(link.starts_with("https://sign.acme.test/api/site/acme/sign/s/"), "{link}");
}

/// A kernel with Sign alone on the suite's database, emptied first.
async fn boot(settings: KernelSettings) -> T {
    boot_with(settings, vec![]).await
}

/// A package of a test's own, from its files.
fn package(files: &[(&str, &str)]) -> ferrum_meta::Package {
    let files: std::collections::BTreeMap<String, String> = files.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    ferrum_meta::catalog::load_package_files(&files).expect("the test's package")
}

/// [`boot`] with packages of the test's own beside Sign's, and Sign's reports.
async fn boot_with(settings: KernelSettings, extra: Vec<ferrum_meta::Package>) -> T {
    boot_mailed(settings, extra, None).await
}

/// Sign's packages: its Payments connector (which depends on Payments) only with `payments`.
fn sign_packages(payments: bool) -> Vec<ferrum_meta::Package> {
    ferrum_app_sign::packages().expect("app packages").into_iter().filter(|p| payments || p.name() != "sign_payments").collect()
}

/// [`boot_with`] on a server that has a mailer.
async fn boot_mailed(settings: KernelSettings, extra: Vec<ferrum_meta::Package>, mail: Option<Arc<TestMailer>>) -> T {
    boot_full(settings, extra, mail, false).await
}

/// [`boot_mailed`]; with `payments`, also ERP and Payments (registered as the server does) and Sign's Payments connector.
async fn boot_full(settings: KernelSettings, extra: Vec<ferrum_meta::Package>, mail: Option<Arc<TestMailer>>, payments: bool) -> T {
    let url = std::env::var("FERRUM_SIGN_TEST_DATABASE_URL").unwrap_or_else(|_| "postgres://ferrum:ferrum@localhost:5432/ferrum_sign_test".into());
    let db = Db::connect(DbConfig { url: url.clone(), max_connections: 16, ..Default::default() }).await.expect("connect");
    sqlx::raw_sql("drop schema if exists vault cascade; drop schema if exists public cascade; create schema public;").execute(&db.pool).await.expect("reset");
    ferrum_kernel::vault::open(&db, opener(&url), false).await.expect("the vault");
    let mut packages = ferrum_domain::packages().expect("platform packages");
    if payments {
        packages.extend(ferrum_app_erp::packages().expect("ERP's packages"));
        packages.extend(ferrum_app_payments::packages().expect("Payments' packages"));
    }
    packages.extend(sign_packages(payments));
    let names: Vec<String> = extra.iter().map(|p| p.name().to_string()).collect();
    packages.extend(extra);
    let mut hooks = HookRegistry::default();
    ferrum_domain::register(&mut hooks);
    if payments {
        let erp_packages: Vec<String> = ferrum_app_erp::packages().unwrap().iter().map(|p| p.name().to_string()).collect();
        hooks.app("erp", &[], ferrum_app_erp::register);
        hooks.own("erp", &erp_packages);
        let payments_packages: Vec<String> = ferrum_app_payments::packages().unwrap().iter().map(|p| p.name().to_string()).collect();
        hooks.app("payments", &[], ferrum_app_payments::register);
        hooks.own("payments", &payments_packages);
    }
    let sign_packages: Vec<String> = sign_packages(payments).iter().map(|p| p.name().to_string()).collect();
    let mut sign = None;
    hooks.app("sign", &sign_packages, |h| {
        ferrum_app_sign::register(h);
        sign = Some(h.vault());
    });
    hooks.own("sign", &sign_packages);
    let mut apps = HashMap::new();
    for name in names {
        // An app's id has dashes where its package's name has underscores.
        let id = name.replace('_', "-");
        hooks.app(&id, std::slice::from_ref(&name), |h| {
            apps.insert(name.clone(), h.vault());
        });
        hooks.own(&id, std::slice::from_ref(&name));
    }
    let reports = ferrum_app_sign::reports().into_iter().map(|r| ("sign".to_string(), r)).collect();
    ferrum_domain::reports::set_sources(reports).expect("Sign's reports");
    let mailer = mail.clone().map(|m| m as Arc<dyn ferrum_kernel::Mailer>);
    let k = Kernel::boot(db, Catalog::from_packages(packages).expect("catalog"), hooks, settings, mailer).await.expect("boot");
    if payments {
        ferrum_domain::maintenance(&k).await.expect("partitions");
    }
    let store = Arc::new(MemStore::default());
    k.set_file_store(store.clone());
    T { k, store, sign: sign.expect("Sign's handle"), apps }
}

/// K0-7 (S9): a role that reads Sign Requests but not some of their fields. Reports group, filter and aggregate only on
/// what the caller may read: a grouping on a hidden field is refused, and a report whose figures come from a hidden field
/// is refused rather than answered.
const AUDIT: &str = "package: sign_audit\nversion: 0.1.0\ndepends: [sign]\nroles:\n  - name: Sign Auditor\n    permissions:\n      \
- {entity: SignRequest, read: true, hide: [sender_email]}\n      - {entity: SignTemplate, read: true}\n  - name: Sign Clerk\n    permissions:\n      \
- {entity: SignRequest, read: true, hide: [completed_at, signers]}\n";

#[test]
fn a_report_refuses_grouping_by_a_field_the_caller_cannot_read() {
    run(reports_by_readable_fields());
}

async fn reports_by_readable_fields() {
    let t = boot_with(KernelSettings::default(), vec![package(&[("package.yaml", AUDIT)])]).await;
    let acme = t.tenant("acme", &["sign", "sign_audit"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let auditor = t.user(&acme, "audit@acme.test", "Ari Auditor", &["Sign Auditor"]).await;
    let clerk = t.user(&acme, "clerk@acme.test", "Cy Clerk", &["Sign Clerk"]).await;
    let pdf = contract_pdf("Report");
    let draft = json!({"title": "Reported", "document": t.upload(&asha, "r.pdf", &pdf).await,
        "signers": [{"role": "Client", "name": "Cleo", "email": "cleo@client.test"}], "fields": [field("Client", "Signature", "C", 1, 72, 600, 200, 50)]});
    let id = uid(&t.k.insert(&asha, "SignRequest", obj(draft)).await.unwrap());
    let sent = t.action(&asha, id, "send", json!({})).await;
    t.sign(&acme, &token_of(sent["signers"][0]["url"].as_str().unwrap()), None, json!({"consent": true, "signature": {"text": "Cleo"}})).await.unwrap();
    let run = |ctx: Ctx, name: &'static str, params: Vec<(&'static str, &'static str)>| {
        let t = &t;
        async move {
            let p: HashMap<String, String> = params.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            ferrum_domain::reports::run(&t.k, &ctx, name, &p).await
        }
    };
    // The auditor reads requests but not who sent them: no grouping by sender; by month and template, yes.
    let m = refused(run(auditor.clone(), "sign_completion_time", vec![("group_by", "Sender")]).await, "forbidden");
    assert!(m.contains("sender_email"), "{m}");
    assert_eq!(run(auditor.clone(), "sign_completion_time", vec![]).await.expect("by month")["totals"]["completed"], json!(1));
    assert_eq!(run(auditor.clone(), "sign_completion_time", vec![("group_by", "Template")]).await.expect("by template")["rows"][0]["completed"], json!(1));
    // The clerk cannot read when requests completed, nor their signers: the reports made of those are refused, not
    // answered with figures computed from them; the count by status, which reads neither, is answered.
    assert!(refused(run(clerk.clone(), "sign_completion_time", vec![]).await, "forbidden").contains("completed_at"));
    assert!(refused(run(clerk.clone(), "sign_pending_signatures", vec![]).await, "forbidden").contains("signers"));
    let counts = run(clerk.clone(), "sign_requests_by_status", vec![]).await.expect("by status");
    assert_eq!(counts["totals"]["requests"], json!(1));
}

fn run(scenario: impl std::future::Future<Output = ()> + Send + 'static) {
    let _db = DB.lock().unwrap_or_else(|e| e.into_inner());
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().thread_stack_size(16 << 20).build().unwrap();
    rt.block_on(async { tokio::spawn(scenario).await.unwrap() });
}

#[test]
fn a_failed_seal_is_retried_with_a_copy_recipient_and_a_group() {
    run(seal_retries());
}

/// sign-1: a request whose seal failed is retried by upkeep until it is sealed, once, whoever else is on it (a
/// recipient of a copy never signs; a group's other members are Not Needed). While it fails, a person is told why
/// (the sender, or the Sign Managers for a request no person made), once, and the reason stays on the request. And no
/// request is ever Completed without its seal: the database refuses it.
async fn seal_retries() {
    let t = boot(KernelSettings::default()).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let mira = t.user(&acme, "mira@acme.test", "Mira Chen", &["Sign Manager"]).await;
    let pdf = contract_pdf("Retry");
    let backdate = |id: Uuid| {
        let t = &t;
        let acme = &acme;
        async move {
            t.sql(acme, "update e_sign_request set updated_at = now() - interval '5 minutes' where tenant_id = $1 and id = $2", id).await.unwrap();
        }
    };
    let copy = json!({"title": "With a copy", "signers": [
            {"role": "Client", "name": "Cleo", "email": "cleo@client.test"},
            {"role": "Auditor", "name": "Aud", "email": "aud@audit.test", "action": "Receive a Copy"}],
        "fields": [field("Client", "Signature", "C", 1, 72, 600, 200, 50)]});
    let group = json!({"title": "With a group", "signers": [
            {"role": "Director A", "name": "Dee", "email": "dee@board.test", "signing_group": "Directors"},
            {"role": "Director B", "name": "Dan", "email": "dan@board.test", "signing_group": "Directors"}],
        "fields": [field("Director A", "Signature", "DA", 1, 72, 100, 200, 50), field("Director B", "Signature", "DB", 1, 320, 100, 200, 50)]});
    // The group's request is made by no person (as a configured step's may be): its failure goes to the managers.
    let sys = t.sys(&acme);
    for (mut draft, who, by_person) in [(copy, "Client", true), (group, "Director A", false)] {
        draft["document"] = json!(t.upload(&asha, "retry.pdf", &pdf).await);
        let ctx = if by_person { asha.clone() } else { sys.clone() };
        let id = uid(&t.k.insert(&ctx, "SignRequest", obj(draft)).await.unwrap());
        let sent = t.k.run_action(&ctx, "SignRequest", id, "send", json!({})).await.unwrap();
        let link = sent["signers"].as_array().unwrap().iter().find(|l| l["role"] == json!(who)).unwrap()["url"].as_str().unwrap().to_string();
        let original: Uuid = t.get(&sys, "SignRequest", id).await["document"].as_str().unwrap()[7..].parse().unwrap();

        // The last signature cannot be sealed: the stored original was changed.
        let kept = t.store.tamper(original);
        let (status, signed) = t.sign(&acme, &token_of(&link), None, json!({"consent": true, "signature": {"text": "Signer"}})).await.unwrap();
        assert_eq!((status, signed["request_status"].clone()), (200, json!("In Progress")), "{who}: signed, not sealed");
        let r = t.get(&sys, "SignRequest", id).await;
        assert!(r["sealed_document"].is_null() && r["seal_error"].as_str().unwrap().contains("no longer matches"), "{who}: the reason is kept");
        let told = if by_person { &asha } else { &mira };
        let notices = |n: Vec<(String, Option<String>)>| -> Vec<Option<String>> {
            n.into_iter().filter(|(title, _)| title.contains("could not be sealed")).map(|(_, b)| b).collect()
        };
        let first = notices(t.notifications(&acme, told).await);
        assert_eq!(first.len(), 1, "{who}: a person is told");
        assert!(first[0].as_deref().unwrap_or_default().contains("no longer matches"), "{who}: with the reason");

        // Still failing: upkeep tries again, says it failed, keeps the reason, tells nobody twice.
        backdate(id).await;
        let again = ferrum_app_sign::maintenance(&t.k, acme.id).await;
        assert!(again.as_ref().is_err_and(|e| e.to_string().contains("sealing failed")), "{who}: upkeep tried and failed: {again:?}");
        assert_eq!(t.get(&sys, "SignRequest", id).await["status"], json!("In Progress"));
        assert_eq!(notices(t.notifications(&acme, told).await).len(), 1, "{who}: told once");

        // No path completes it without its seal, not even a write straight to the table.
        let bare = t.sql(&acme, "update e_sign_request set status = 'Completed' where tenant_id = $1 and id = $2", id).await;
        assert!(bare.is_err(), "{who}: the database refuses Completed without a seal");
        let _ = t.k.update(&mira, "SignRequest", id, obj(json!({"status": "Completed"})), None).await;
        assert_eq!(t.get(&sys, "SignRequest", id).await["status"], json!("In Progress"), "{who}: a manager cannot complete it either");

        // Mended: the next upkeep seals it, once, however many run at the same moment.
        t.store.restore(original, kept);
        backdate(id).await;
        let (a, b) = tokio::join!(ferrum_app_sign::maintenance(&t.k, acme.id), ferrum_app_sign::maintenance(&t.k, acme.id));
        a.expect("upkeep");
        b.expect("upkeep");
        t.maintenance(&acme).await;
        let r = t.get(&sys, "SignRequest", id).await;
        assert_eq!(r["status"], json!("Completed"), "{who}: retried and sealed");
        assert!(r["sealed_document"].is_string() && r["sealed_sha256"].is_string() && r["seal_error"].is_null());
        assert_eq!(t.count(&acme, id, "Completed").await, 1, "{who}: sealed exactly once");
        let sealed: i64 = t.scalar(&acme, "select count(*) from outbox where tenant_id = $1 and topic = 'sign.request_completed' and record_id = $2", id).await;
        assert_eq!(sealed, 1, "{who}: completed once on the outbox");
    }
}

/// S11-G1: two apps of the test's own. `quotes` declares that it uses Sign's create; `nosy` declares nothing of Sign's.
const QUOTES: &str = "package: quotes\nversion: 0.1.0\ndepends: [sign]\nuses:\n  - {capability: sign.sign_request.create, version: '^0.3'}\n";
const NOSY: &str = "package: nosy\nversion: 0.1.0\ndepends: [sign]\n";

impl T {
    /// App `app`'s call for `ctx`'s person, in a transaction of its own committed when it is done.
    async fn call(&self, app: &str, ctx: &Ctx, inv: ferrum_kernel::capability::Invocation) -> Result<ferrum_kernel::capability::Receipt, Error> {
        let mut tx = self.k.db.tenant_tx(ctx.tenant).await.unwrap();
        let done = self.k.call_tx(&self.apps[app], ctx, &mut tx, &inv).await;
        if done.is_ok() {
            tx.commit().await.unwrap();
        } else {
            tx.rollback().await.unwrap();
        }
        done
    }
}

#[test]
fn sign_is_reached_through_its_operations() {
    run(operations());
}

/// S11-G1a: another app asks for a signature through the gate, once per key, and is told by events; a request it makes
/// asks its signers for a code sent to their own address; void says so on the outbox; and the gate refuses an app that
/// declared no use and a person without the right.
async fn operations() {
    use ferrum_kernel::capability::Invocation;
    let t = boot_with(KernelSettings::default(), vec![package(&[("package.yaml", QUOTES)]), package(&[("package.yaml", NOSY)])]).await;
    let acme = t.tenant("acme", &["sign", "quotes", "nosy"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let ravi = t.user(&acme, "ravi@acme.test", "Ravi Kumar", &["Sign User"]).await;
    let sys = t.sys(&acme);
    let pdf = contract_pdf("Quote");
    let values = |doc: &str| {
        json!({"title": "Quote Q-1", "document": doc, "send_on_create": true,
        "signers": [{"role": "Customer", "name": "Cora", "email": "cora@client.test"}],
        "fields": [field("Customer", "Signature", "Sign", 1, 72, 600, 200, 50)]})
    };
    let doc = t.upload(&asha, "quote.pdf", &pdf).await;
    let ask = Invocation::new("sign.sign_request.create", json!({"values": values(&doc)})).key("quote:Q-1:1");

    // create_through_call_tx_sends_once_per_key
    let first = t.call("quotes", &asha, ask.clone()).await.expect("the app's use");
    let again = t.call("quotes", &asha, ask.clone()).await.expect("the same key");
    assert!(!first.repeated && again.repeated, "a repeat is answered, not repeated");
    let id = uid(first.result.as_object().unwrap());
    assert_eq!(uid(again.result.as_object().unwrap()), id);
    assert_eq!(t.list(&sys, "SignRequest", json!({})).await.len(), 1, "one request");
    let r = t.get(&sys, "SignRequest", id).await;
    assert_eq!((r["status"].clone(), r["sender_email"].clone()), (json!("Sent"), json!("asha@acme.test")), "sent at once, the person its sender");
    assert_eq!(t.trail(&acme, id).await, vec!["Sent:Customer"], "sent once");

    // requests_from_apps_ask_for_an_email_code_by_default
    assert_eq!(r["verify_identity"], json!("Email Code"));
    let key = t.key(&acme).await;
    let cora = token_for(&key, acme.id, id, uid(&signer_row(&r, "Customer")), "cora@client.test");
    let signs = json!({"consent": true, "signature": {"text": "Cora"}});
    assert!(refused(t.sign(&acme, &cora, None, signs.clone()).await, "forbidden").contains("confirm the code"));
    let mine =
        t.k.insert(
            &asha,
            "SignRequest",
            obj(json!({"title": "Mine", "document": t.upload(&asha, "m.pdf", &pdf).await,
        "signers": [{"role": "C", "name": "Cy", "email": "cy@x.test"}], "fields": [field("C", "Signature", "S", 1, 72, 600, 200, 50)]})),
        )
        .await
        .unwrap();
    assert!(mine["verify_identity"].is_null(), "a request made on the screen asks for no code unless chosen");

    // a_caller_without_the_use_is_refused
    let other = Invocation::new("sign.sign_request.create", json!({"values": values(&t.upload(&asha, "q2.pdf", &pdf).await)})).key("nosy:1");
    refused(t.call("nosy", &asha, other).await, "forbidden");
    let void = Invocation::new("sign.sign_request.void", json!({"id": id, "params": {"reason": "x"}})).key("void:1");
    refused(t.call("quotes", &asha, void).await, "forbidden");
    assert_eq!(t.list(&sys, "SignRequest", json!({})).await.len(), 2, "nothing made by a refused call");

    // a_sign_user_cannot_void_another_users_request
    let theirs = Invocation::new("sign.sign_request.void", json!({"id": id, "params": {"reason": "not mine"}})).key("ravi:void");
    assert!(t.k.invoke(&ravi, theirs).await.is_err(), "Ravi cannot void Asha's request");
    assert_eq!(t.get(&sys, "SignRequest", id).await["status"], json!("Sent"));

    // void_says_so_on_the_outbox, through the gate with a key
    let voided =
        t.k.invoke(&asha, Invocation::new("sign.sign_request.void", json!({"id": id, "params": {"reason": "Price changed"}})).key("asha:void")).await.unwrap();
    assert_eq!(voided.result["status"], json!("Voided"));
    let mut tx = t.k.db.tenant_tx(acme.id).await.unwrap();
    let rows: Vec<Value> = sqlx::query_scalar("select payload from outbox where tenant_id = $1 and topic = 'sign.request_voided' and record_id = $2")
        .bind(acme.id)
        .bind(id)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(rows.len(), 1, "one event");
    assert_eq!((rows[0]["reason"].clone(), rows[0]["status"].clone()), (json!("Price changed"), json!("Voided")));
    let (status, _) = t.view(&acme, &cora, None).await.unwrap();
    assert_eq!(status, 410, "every link refused");
}

#[test]
fn a_link_signer_opens_the_page_only_with_a_session() {
    run(link_delivery());
}

/// S11-G1b: a signer whose link is not mailed (delivery Link) is signed through a page the requesting app opens with
/// `signing_link`: a session bound to that signer and a moment at most an hour away. Their bare link opens nothing; a
/// forged or past session opens nothing; framing needs a site the workspace allows; a person without write on the
/// request gets no link. Every new device that opens a link is in the trail.
async fn link_delivery() {
    use ferrum_kernel::capability::Invocation;
    let t = boot(KernelSettings::default()).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let ravi = t.user(&acme, "ravi@acme.test", "Ravi Kumar", &["Sign User"]).await;
    let pdf = contract_pdf("Linked");
    let draft = json!({"title": "Linked", "document": t.upload(&asha, "l.pdf", &pdf).await,
        "signers": [{"role": "Guest", "name": "Gil", "email": "gil@guest.test", "delivery": "Link"},
                    {"role": "Host", "name": "Hana", "email": "hana@acme.test"}],
        "fields": [field("Guest", "Signature", "G", 1, 72, 600, 200, 50), field("Host", "Signature", "H", 1, 320, 600, 200, 50)],
        "signing_mode": "Parallel"});
    let id = uid(&t.k.insert(&asha, "SignRequest", obj(draft)).await.unwrap());
    let sent = t.action(&asha, id, "send", json!({})).await;
    let rows = sent["signers"].as_array().unwrap();
    let guest_row = rows.iter().find(|l| l["role"] == json!("Guest")).unwrap();
    assert!(guest_row.get("url").is_none() && guest_row["delivery"] == json!("Link"), "no link handed out for the app's signer: {guest_row}");
    let r = t.get(&asha, "SignRequest", id).await;
    let key = t.key(&acme).await;
    let gil = token_for(&key, acme.id, id, uid(&signer_row(&r, "Guest")), "gil@guest.test");
    refused(t.view(&acme, &gil, None).await, "not found");

    // A person who may not change the request gets no link.
    let ask = |minutes: i64, embed: bool| {
        Invocation::new("sign.sign_request.signing_link", json!({"id": id, "params": {"signer": "Guest", "minutes": minutes, "embed": embed}}))
    };
    assert!(t.k.invoke(&ravi, ask(10, false).key("ravi")).await.is_err(), "Ravi cannot issue Asha's signer a link");
    assert!(
        t.k.invoke(&asha, Invocation::new("sign.sign_request.signing_link", json!({"id": id, "params": {"signer": "Host"}})).key("host")).await.is_err(),
        "a mailed signer's link is not issued this way"
    );
    assert!(t.k.invoke(&asha, ask(61, false).key("long")).await.is_err(), "at most an hour");
    let m = refused(t.k.invoke(&asha, ask(10, true).key("framed")).await, "invalid");
    assert!(m.contains("allow"), "framing needs an allowed site: {m}");

    let given = t.k.invoke(&asha, ask(10, false).key("asha:1")).await.expect("a link").result;
    let url = given["url"].as_str().unwrap().to_string();
    assert!(url.contains(&format!("/sign/s/acme/{gil}?e=")) && !url.contains("embed"), "{url}");
    let session = url.split("?e=").nth(1).unwrap().to_string();
    let open = |session: String| {
        let (t, acme, gil) = (&t, &acme, gil.clone());
        async move { t.site_with(acme, "GET", &format!("/signing/{gil}"), &[("x-sign-session", &session)], vec![]).await }
    };
    assert_eq!(open(session.clone()).await.expect("the page opens").status, 200);
    assert!(t.trail(&acme, id).await.contains(&"Link Issued:Guest".to_string()));
    // Forged, another signer's, or past its moment: nothing.
    let host = uid(&signer_row(&r, "Host"));
    for bad in [
        format!("{}A", &session[..session.len() - 1]),
        session_for(&key, acme.id, host, "gil@guest.test", chrono::Utc::now().timestamp() + 600),
        session_for(&key, acme.id, uid(&signer_row(&r, "Guest")), "gil@guest.test", chrono::Utc::now().timestamp() - 1),
    ] {
        refused(open(bad).await, "not found");
    }

    // Framed, once the workspace allows a site for the signing page.
    t.k.insert(&acme.admin, "Embedding", obj(json!({"page": "sign/s", "origins": "https://partner.example"}))).await.expect("an embedding");
    let framed = t.k.invoke(&asha, ask(5, true).key("asha:2")).await.expect("a framed link").result;
    assert!(framed["url"].as_str().unwrap().ends_with("&embed=1"));

    // Devices: the same browser again is nothing new; another one is in the trail.
    open(session.clone()).await.unwrap();
    assert_eq!(t.count(&acme, id, "Viewed").await, 1);
    t.site_with(&acme, "GET", &format!("/signing/{gil}"), &[("x-sign-session", &session), ("user-agent", "Other/1.0")], vec![]).await.unwrap();
    assert_eq!(t.count(&acme, id, "Viewed").await, 2, "another device is recorded");
    let mut tx = t.k.db.tenant_tx(acme.id).await.unwrap();
    let details: Vec<Option<String>> =
        sqlx::query_scalar("select details from e_sign_event where tenant_id = $1 and request = $2 and event = 'Viewed' order by seq")
            .bind(acme.id)
            .bind(id)
            .fetch_all(&mut *tx)
            .await
            .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(details, [None, Some("another device".to_string())]);

    // No reminder goes to a signer whose page the app opens.
    t.sql(&acme, "update e_sign_request__signers set sent_at = now() - interval '9 days' where tenant_id = $1 and parent_id = $2", id).await.unwrap();
    t.maintenance(&acme).await;
    let reminded = t.trail(&acme, id).await.into_iter().filter(|e| e.starts_with("Reminded")).collect::<Vec<_>>();
    assert_eq!(reminded, ["Reminded:Host"], "the mailed signer only");

    // The session signs.
    let (status, done) = t
        .site_with(
            &acme,
            "POST",
            &format!("/signing/{gil}/sign"),
            &[("x-sign-session", &session)],
            json!({"consent": true, "signature": {"text": "Gil"}}).to_string().into_bytes(),
        )
        .await
        .map(|r| (r.status, serde_json::from_slice::<Value>(&r.body).unwrap()))
        .unwrap();
    assert_eq!((status, done["status"].clone()), (200, json!("Signed")));

    // in_person_needs_a_person_at_the_screen: a host signed in at this screen, who says they checked who signs.
    let draft = json!({"title": "Counter", "document": t.upload(&asha, "c.pdf", &pdf).await,
        "signers": [{"role": "Customer", "name": "Cleo", "email": "cleo@client.test", "delivery": "In Person"}],
        "fields": [field("Customer", "Signature", "C", 1, 72, 600, 200, 50)]});
    let counter = uid(&t.k.insert(&asha, "SignRequest", obj(draft)).await.unwrap());
    t.action(&asha, counter, "send", json!({})).await;
    let host = |checked: bool| json!({"signer": "Customer", "checked_identity": checked});
    // Asha's context as loaded for a job, a key or an app is not at a screen.
    let m = refused(t.k.run_action(&asha, "SignRequest", counter, "signing_link", host(true)).await, "forbidden");
    assert!(m.contains("at this screen"), "{m}");
    let mut at_screen = asha.clone();
    at_screen.made = ferrum_kernel::ctx::Made::Screen;
    assert!(at_screen.at_screen());
    refused(t.k.run_action(&at_screen, "SignRequest", counter, "signing_link", host(false)).await, "invalid");
    let given = t.k.run_action(&at_screen, "SignRequest", counter, "signing_link", host(true)).await.expect("hosted");
    let url = given["url"].as_str().unwrap();
    let (token, session) = url.rsplit('/').next().unwrap().split_once("?e=").unwrap();
    let r = t.get(&asha, "SignRequest", counter).await;
    assert_eq!(signer_row(&r, "Customer")["hosted_by"], json!("asha@acme.test"));
    let (status, _) = t
        .site_with(
            &acme,
            "POST",
            &format!("/signing/{token}/sign"),
            &[("x-sign-session", session)],
            json!({"consent": true, "signature": {"text": "Cleo"}}).to_string().into_bytes(),
        )
        .await
        .map(|r| (r.status, ()))
        .unwrap();
    assert_eq!(status, 200);
    let r = t.get(&asha, "SignRequest", counter).await;
    assert_eq!(r["status"], json!("Completed"));
    let sealed: Uuid = r["sealed_document"].as_str().unwrap()[7..].parse().unwrap();
    let (_, _, bytes) = t.k.read_file(&asha, sealed).await.unwrap();
    let parsed = lopdf::Document::load_mem(&bytes).unwrap();
    let text: String = parsed.get_pages().values().map(|p| String::from_utf8_lossy(&parsed.get_page_content(*p)).to_string()).collect();
    assert!(text.contains(&hex::encode("hosted")), "the certificate names the host");
    let mut tx = t.k.db.tenant_tx(acme.id).await.unwrap();
    let signed: Option<String> = sqlx::query_scalar("select details from e_sign_event where tenant_id = $1 and request = $2 and event = 'Signed'")
        .bind(acme.id)
        .bind(counter)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(signed.as_deref(), Some("signature typed; signed in person, hosted by asha@acme.test"));
}

/// A session computed from the documented format, independently of Sign's code.
#[test]
fn a_signing_link_carries_a_return_address_of_this_workspace() {
    run(return_address());
}

/// sign-return-url: the app that opens a signer's page may name where the page sends them when they are done: only an https
/// address of this workspace's own. The page answers it; a link issued without one clears it.
async fn return_address() {
    use ferrum_kernel::capability::Invocation;
    let t = boot(KernelSettings { public_url: Some("https://erp.acme.test".into()), ..Default::default() }).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let draft = json!({"title": "Back", "document": t.upload(&asha, "b.pdf", &contract_pdf("Back")).await,
        "signers": [{"role": "Guest", "name": "Gil", "email": "gil@guest.test", "delivery": "Link"}],
        "fields": [field("Guest", "Signature", "G", 1, 72, 600, 200, 50)]});
    let id = uid(&t.k.insert(&asha, "SignRequest", obj(draft)).await.unwrap());
    t.action(&asha, id, "send", json!({})).await;
    let ask = |back: Option<&str>, key: &str| {
        let mut params = json!({"signer": "Guest", "minutes": 10});
        if let Some(b) = back {
            params["return_url"] = json!(b);
        }
        Invocation::new("sign.sign_request.signing_link", json!({"id": id, "params": params})).key(key)
    };
    let page = |url: String| {
        let (t, acme) = (&t, &acme);
        async move {
            let (path, session) = url.split_once("?e=").unwrap();
            let token = path.rsplit('/').next().unwrap().to_string();
            let r = t.site_with(acme, "GET", &format!("/signing/{token}"), &[("x-sign-session", session)], vec![]).await.expect("the page opens");
            serde_json::from_slice::<Value>(&r.body).unwrap()
        }
    };
    let back = "https://erp.acme.test/forms/f/x?signed=1";
    let given = t.k.invoke(&asha, ask(Some(back), "back:1")).await.expect("a link with a return address").result;
    assert_eq!(page(given["url"].as_str().unwrap().to_string()).await["return_url"], json!(back));
    for (bad, key) in [("https://evil.test/x", "back:2"), ("http://erp.acme.test/x", "back:3")] {
        let m = refused(t.k.invoke(&asha, ask(Some(bad), key)).await, "invalid");
        assert!(m.contains("the signer is sent back only to an https address of this workspace"), "{bad}: {m}");
    }
    let plain = t.k.invoke(&asha, ask(None, "back:4")).await.expect("a link without one").result;
    assert_eq!(page(plain["url"].as_str().unwrap().to_string()).await["return_url"], Value::Null, "a link issued without it clears it");
}

fn session_for(key: &[u8], tenant: Uuid, signer: Uuid, email: &str, expires: i64) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    for part in [b"ferrum-sign/session/v1".as_slice(), tenant.as_bytes(), signer.as_bytes(), email.as_bytes(), &expires.to_be_bytes()] {
        mac.update(&(part.len() as u32).to_be_bytes());
        mac.update(part);
    }
    let mut raw = expires.to_be_bytes().to_vec();
    raw.extend_from_slice(&mac.finalize().into_bytes()[..16]);
    URL_SAFE_NO_PAD.encode(raw)
}

/// What opens the test's vault: the database password of `url`, with Argon2id kept cheap for tests.
fn opener(url: &str) -> ferrum_kernel::vault::Opener {
    ferrum_kernel::vault::Opener {
        database_url: url.to_string(),
        file: "/nonexistent/root.key".into(),
        kdf: ferrum_kernel::vault::Kdf { m_kib: 64, t: 1, p: 1 },
        ..Default::default()
    }
}

impl T {
    /// A statement without parameters in the workspace's schema, as an upgrade's SQL runs.
    async fn exec(&self, t: &Tenant, sql: &str) {
        let mut tx = self.k.db.tenant_tx(t.id).await.unwrap();
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql.to_string())).execute(&mut *tx).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
        tx.commit().await.unwrap();
    }

    async fn scalar0<O: Send + Unpin + for<'r> sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres>>(&self, t: &Tenant, sql: &str) -> O {
        let mut tx = self.k.db.tenant_tx(t.id).await.unwrap();
        let v = sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_string())).fetch_one(&mut *tx).await.unwrap_or_else(|e| panic!("{sql}: {e}"));
        tx.commit().await.unwrap();
        v
    }

    /// Whether the database has checked `sign_completed_is_sealed` over the rows that were there.
    async fn seal_constraint_checked(&self, t: &Tenant) -> bool {
        self.scalar0(t, "select convalidated from pg_constraint where conname = 'sign_completed_is_sealed' and conrelid = 'e_sign_request'::regclass").await
    }

    /// A request with one signer, sent; its draft's file stays the stored original.
    async fn one_signer_request(&self, sender: &Ctx, title: &str, pdf: &[u8]) -> (Uuid, String) {
        let draft = json!({"title": title, "document": self.upload(sender, "one.pdf", pdf).await,
            "signers": [{"role": "Client", "name": "Cleo", "email": "cleo@client.test"}],
            "fields": [field("Client", "Signature", "C", 1, 72, 600, 200, 50)]});
        let id = uid(&self.k.insert(sender, "SignRequest", obj(draft)).await.unwrap());
        let sent = self.action(sender, id, "send", json!({})).await;
        (id, token_of(sent["signers"][0]["url"].as_str().unwrap()))
    }
}

#[test]
fn a_signed_in_customer_is_served_a_signing_link_like_anyone() {
    run(signed_in_customer());
}

/// S4-P4 (20 Nov): a person who carries a site session (a customer signed in on the workspace's site) reaches the
/// package's public routes as the platform hands them over, with that person's context. The link's token is the right
/// on these pages, not the session: every route answers exactly as it does for a caller with no session, whatever the
/// answer is (a page, a refusal, a closed request), and signing leaves the same trail.
async fn signed_in_customer() {
    let t = boot(KernelSettings::default()).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let pdf = contract_pdf("Customer");
    let (plain, plain_token) = t.one_signer_request(&asha, "Without a session", &pdf).await;
    let (session, session_token) = t.one_signer_request(&asha, "With a session", &pdf).await;
    // What a caller gets, whoever they are: status and body, or the refusal.
    // (The page's CSP nonce is new on every answer: masked.)
    let answer = |r: Result<ferrum_kernel::SiteResponse, Error>| {
        r.map(|r| {
            let mut body = String::from_utf8_lossy(&r.body).into_owned();
            while let Some(at) = body.find("nonce=\"").map(|i| i + 7) {
                let end = body[at..].find('"').map_or(body.len(), |e| at + e);
                body.replace_range(at..end, "N");
                body.replace_range(at - 7..at - 1, "nonce_");
            }
            (r.status, r.content_type, body)
        })
        .map_err(|e| format!("{e:?}"))
    };
    for who in [None, Some(&asha)] {
        let open = answer(t.site_as(&acme, who, "GET", &format!("/s/{plain_token}"), &[], vec![]).await);
        assert!(open.as_ref().is_ok_and(|(status, _, _)| *status == 200), "the page opens for {:?}: {open:?}", who.map(|w| w.email.clone()));
    }
    for (what, path, method) in [
        ("the page", "/s/{t}", "GET"),
        ("the request", "/signing/{t}", "GET"),
        ("the document", "/signing/{t}/document", "GET"),
        ("a link nobody was given", "/signing/not-a-link", "GET"),
        ("a code asked for", "/signing/{t}/code", "POST"),
    ] {
        let path = path.replace("{t}", &plain_token);
        let without = answer(t.site_as(&acme, None, method, &path, &[], vec![]).await);
        let with = answer(t.site_as(&acme, Some(&asha), method, &path, &[], vec![]).await);
        assert_eq!(with, without, "{what}: the same answer with and without a site session");
    }
    // Signing: through the session's request and the plain one, the same outcome and the same trail.
    let body = json!({"consent": true, "signature": {"text": "Cleo Client"}}).to_string().into_bytes();
    let signed_plain = t.site_as(&acme, None, "POST", &format!("/signing/{plain_token}/sign"), &[], body.clone()).await.unwrap();
    let signed_session = t.site_as(&acme, Some(&asha), "POST", &format!("/signing/{session_token}/sign"), &[], body).await.unwrap();
    assert_eq!((signed_session.status, signed_plain.status), (200, 200));
    let (a, b): (Value, Value) = (serde_json::from_slice(&signed_plain.body).unwrap(), serde_json::from_slice(&signed_session.body).unwrap());
    assert_eq!((&a["request_status"], &b["request_status"]), (&json!("Completed"), &json!("Completed")));
    // (The plain request was opened by the page checks above, so its trail has Viewed: the rest is what is compared.)
    let without_views = |trail: Vec<String>| trail.into_iter().filter(|e| !e.starts_with("Viewed")).collect::<Vec<_>>();
    assert_eq!(without_views(t.trail(&acme, plain).await), without_views(t.trail(&acme, session).await), "the session changes nothing in the trail");
    // The person is no one in the trail: the signer is.
    let actors: Vec<String> = {
        let mut tx = t.k.db.tenant_tx(acme.id).await.unwrap();
        let rows = sqlx::query_scalar("select actor from e_sign_event where tenant_id = $1 and request = $2 and event = 'Signed'")
            .bind(acme.id)
            .bind(session)
            .fetch_all(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        rows
    };
    assert_eq!(actors, vec!["cleo@client.test".to_string()], "the trail names the signer, not the signed-in person");
    // A finished request answers the same too.
    for path in [format!("/signing/{plain_token}"), format!("/signing/{plain_token}/document")] {
        let (without, with) =
            (answer(t.site_as(&acme, None, "GET", &path, &[], vec![]).await), answer(t.site_as(&acme, Some(&asha), "GET", &path, &[], vec![]).await));
        assert_eq!(with, without, "{path} once completed");
    }
}

/// The migration that adds `sign_completed_is_sealed`, as a workspace's upgrade runs it.
const SEAL_CONSTRAINT: &str = include_str!("../packages/sign/sql/002_completed_is_sealed.sql");

#[test]
fn an_old_completed_request_without_its_seal_does_not_stop_the_upgrade() {
    run(legacy_unsealed());
}

/// sign-1-window: a workspace that already holds Completed requests without their seal still upgrades (the constraint
/// is added `not valid`, so no row is checked and no write is held), the database refuses every new completion without a
/// seal from that moment, upkeep seals the old requests (once, whatever runs together; "Sealed" in the trail, the
/// original "Completed" kept, nothing sent again) or, for one it cannot seal, tells a person once; and only when no such
/// row is left does it validate the constraint.
async fn legacy_unsealed() {
    let t = boot(KernelSettings::default()).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let sys = t.sys(&acme);
    let pdf = contract_pdf("Old");
    let body = json!({"consent": true, "signature": {"text": "Cleo Client"}});
    let mut old = vec![];
    for title in ["Old one", "Old two"] {
        let (id, token) = t.one_signer_request(&asha, title, &pdf).await;
        let (status, signed) = t.sign(&acme, &token, None, body.clone()).await.unwrap();
        assert_eq!((status, signed["request_status"].clone()), (200, json!("Completed")), "{title} was sealed the normal way");
        old.push(id);
    }
    let (kept, stuck) = (old[0], old[1]);
    // The workspace as an older release left it: no constraint, two Completed requests with no seal.
    t.exec(&acme, "alter table e_sign_request drop constraint sign_completed_is_sealed").await;
    for id in &old {
        t.sql(&acme, "update e_sign_request set sealed_document = null, sealed_sha256 = null where tenant_id = $1 and id = $2", *id).await.unwrap();
    }
    let (_pending, _) = t.one_signer_request(&asha, "Still open", &pdf).await;
    let open: Uuid = t.scalar0(&acme, "select id from e_sign_request where status = 'Sent' limit 1").await;

    // The upgrade: its SQL must go through over those rows, leaving the constraint unchecked.
    t.exec(&acme, SEAL_CONSTRAINT).await;
    assert!(!t.seal_constraint_checked(&acme).await, "added not valid: the old rows were not checked");
    let refused = t.sql(&acme, "update e_sign_request set status = 'Completed' where tenant_id = $1 and id = $2", open).await;
    assert!(refused.is_err(), "a new completion without a seal is refused from the first moment");
    assert_eq!(t.scalar0::<i64>(&acme, "select count(*) from e_sign_request where status = 'Completed' and sealed_document is null").await, 2);

    // The stored original of one cannot be read back unchanged: its seal cannot be rebuilt.
    let original: Uuid = t.get(&sys, "SignRequest", stuck).await["document"].as_str().unwrap()[7..].parse().unwrap();
    let before = t.store.tamper(original);
    // Two upkeeps at once: the sealable one is sealed once; the other fails for both and is told once.
    let (a, b) = tokio::join!(ferrum_app_sign::maintenance(&t.k, acme.id), ferrum_app_sign::maintenance(&t.k, acme.id));
    assert!(a.is_err() || b.is_err(), "upkeep says the stuck one could not be sealed");
    let r = t.get(&sys, "SignRequest", kept).await;
    assert!(r["sealed_document"].is_string() && r["sealed_sha256"].is_string(), "the old request is sealed");
    assert_eq!(r["status"], json!("Completed"));
    assert_eq!(t.count(&acme, kept, "Completed").await, 1, "its completion is not recorded again");
    assert_eq!(t.count(&acme, kept, "Sealed").await, 1, "sealed exactly once, however many upkeeps ran");
    assert_eq!(t.action(&asha, kept, "verify", json!({})).await["valid"], json!(true), "the trail still verifies");
    let r = t.get(&sys, "SignRequest", stuck).await;
    assert!(r["sealed_document"].is_null());
    assert_eq!(t.count(&acme, stuck, "Seal Failed").await, 1, "a person is told in the trail once");
    let told = |n: Vec<(String, Option<String>)>| n.into_iter().filter(|(title, _)| title.contains("could not be sealed")).count();
    assert_eq!(told(t.notifications(&acme, &asha).await), 1);
    assert!(ferrum_app_sign::maintenance(&t.k, acme.id).await.is_err());
    assert_eq!((t.count(&acme, stuck, "Seal Failed").await, told(t.notifications(&acme, &asha).await)), (1, 1), "told once, not every minute");
    assert!(!t.seal_constraint_checked(&acme).await, "not validated while an unsealed Completed request is left");
    assert_eq!(ferrum_app_sign::seal_check(&t.k, acme.id).await.expect("the check waits, without an error"), 0);

    // Mended: sealed, and only now is the constraint checked, by upkeep, safe to repeat.
    t.store.restore(original, before);
    t.maintenance(&acme).await;
    let r = t.get(&sys, "SignRequest", stuck).await;
    assert!(r["sealed_document"].is_string() && r["sealed_sha256"].is_string());
    assert_eq!((t.count(&acme, stuck, "Completed").await, t.count(&acme, stuck, "Sealed").await), (1, 1));
    assert_eq!(t.action(&asha, stuck, "verify", json!({})).await["valid"], json!(true));
    assert!(t.seal_constraint_checked(&acme).await, "validated once no unsealed Completed request is left");
    t.maintenance(&acme).await;
    assert!(t.seal_constraint_checked(&acme).await);
    let refused = t.sql(&acme, "update e_sign_request set status = 'Completed' where tenant_id = $1 and id = $2", open).await;
    assert!(refused.is_err(), "and still refuses a completion without a seal");
}

#[test]
fn signers_get_the_workspaces_own_wording_and_brand() {
    run(wording());
}

/// S11-G4: a workspace without the Mail app, on a server with a mailer. Links and signed copies are sent from the
/// package's message templates (through the platform's messages, not Comms' records): the workspace's edit of a template
/// is in the next mail; the signing link is a secret value, so the message log holds a placeholder, never the token; the
/// signing page carries the workspace's brand and its own consent sentence.
async fn wording() {
    let mail = Arc::new(TestMailer::default());
    let t = boot_mailed(KernelSettings::default(), vec![], Some(mail.clone())).await;
    let globex = t.tenant("globex", &["sign"], "UTC").await;
    let gina = t.user(&globex, "gina@globex.test", "Gina Ortiz", &["Sign User"]).await;
    let pdf = contract_pdf("Wording");
    let order = |title: &str| {
        json!({"title": title, "document": null, "signers": [{"role": "Supplier", "name": "Sam Supplier", "email": "sam@supplier.test"}],
            "fields": [field("Supplier", "Signature", "Sign", 1, 72, 600, 200, 50)]})
    };
    let make = |title: &'static str| {
        let (t, gina, pdf) = (&t, &gina, &pdf);
        async move {
            let mut draft = order(title);
            draft["document"] = json!(t.upload(gina, "po.pdf", pdf).await);
            uid(&t.k.insert(gina, "SignRequest", obj(draft)).await.unwrap())
        }
    };
    let po_id = make("Purchase Order").await;
    assert!(refused(t.k.run_action(&gina, "SignRequest", po_id, "send", json!({})).await, "invalid").contains("Public URL"), "emailed links must be absolute");
    // The first send created the settings row with the signing key: complete it.
    let settings = t.list(&globex.admin, "SignSettings", json!({})).await;
    assert_eq!(settings.len(), 1);
    let settings_id = uid(&settings[0]);
    assert_eq!(t.get(&globex.admin, "SignSettings", settings_id).await["signing_key"], json!(true), "the key is a secret: reads only say it is set");
    t.k.update(&globex.admin, "SignSettings", settings_id, obj(json!({"public_url": "https://erp.globex.test/"})), None).await.unwrap();
    let sent = t.action(&gina, po_id, "send", json!({})).await;
    assert_eq!((sent["signers"][0]["emailed"].clone(), sent["signers"][0].get("url").is_none()), (json!(true), true), "emailed, so no link in the answer");
    let deliver = || async { while t.k.dispatch_outbox_once().await.unwrap_or(0) > 0 {} };
    deliver().await;
    let sent_mail = || mail.0.lock().unwrap().clone();
    let first = sent_mail();
    assert_eq!(first.len(), 1, "one invitation, with Mail or not");
    assert_eq!(first[0].0, "sam@supplier.test");
    assert!(first[0].1.contains("please sign \"Purchase Order\""), "the package's invitation wording: {}", first[0].1);
    let prefix = "https://erp.globex.test/api/site/globex/sign/s/";
    // (The template's escaping writes a slash as an entity; a browser reads it back.)
    let body = first[0].2.replace("&#x2f;", "/");
    let start = body.find(prefix).unwrap_or_else(|| panic!("an absolute signing link in the email: {body}"));
    let token: String = body[start + prefix.len()..].chars().take(43).collect();
    // The link is a secret of its message: the log keeps a placeholder, not the token.
    let log = t.k.message_log(&gina, Some(("SignRequest", po_id)), None, 20).await.unwrap();
    assert!(!log.is_empty() && !serde_json::to_string(&log).unwrap().contains(&token), "the message log never holds the signing link");

    // The signing page: the workspace's brand and its own consent sentence (none set: null, the page words it).
    let brand = uid(&t.k.insert(&globex.admin, "Brand", obj(json!({"brand_name": "Globex Legal", "primary_color": "#aa3300"}))).await.unwrap());
    let (_, view) = t.view(&globex, &token, None).await.unwrap();
    assert!(view["consent"].is_null(), "no custom sentence: the page words its own");
    t.k.update(
        &globex.admin,
        "SignSettings",
        settings_id,
        obj(json!({"brand": brand.to_string(), "consent_text": "  I accept Globex's purchase terms.  "})),
        None,
    )
    .await
    .unwrap();
    let (_, view) = t.view(&globex, &token, None).await.unwrap();
    assert_eq!(view["brand"]["name"], json!("Globex Legal"), "the signing page carries the settings' brand");
    assert_eq!(view["consent"], json!("I accept Globex's purchase terms."), "a custom consent is shown, trimmed");
    let (_, done) = t.sign(&globex, &token, None, json!({"consent": true, "signature": {"image": drawn(500, 150)}})).await.unwrap();
    assert_eq!(done["request_status"], json!("Completed"));
    let po = t.get(&gina, "SignRequest", po_id).await;
    deliver().await;
    let mails = sent_mail();
    let copy = mails.iter().find(|m| m.1.starts_with("Signed:")).expect("the signer is sent a copy");
    assert_eq!(copy.3, vec!["Purchase Order - signed.pdf".to_string()], "the sealed PDF is attached");
    assert!(copy.2.contains(po["sealed_sha256"].as_str().unwrap()));
    assert_eq!(
        t.get(&gina, "SignRequest", po_id).await["sealed_document"].as_str().map(|d| d.len()),
        po["sealed_document"].as_str().map(|d| d.len()),
        "sealing is unchanged"
    );

    // An edit of the reminder template is in the next reminder.
    let read = t.k.message_template(&globex.admin, "sign.reminder").await.unwrap();
    let mut def: ferrum_meta::MessageDef = serde_json::from_value(read["template"].clone()).unwrap();
    def.languages.get_mut("en").unwrap().email.as_mut().unwrap().subject = "Nudge: {{ doc.title }}".into();
    t.k.save_message_template(&globex.admin, &def).await.unwrap();
    let second = make("Second Order").await;
    t.action(&gina, second, "send", json!({})).await;
    t.action(&gina, second, "remind", json!({})).await;
    deliver().await;
    assert!(sent_mail().iter().any(|m| m.1 == "Nudge: Second Order"), "the workspace's wording: {:?}", sent_mail().iter().map(|m| &m.1).collect::<Vec<_>>());
}

#[test]
fn choices_numbers_and_attachments_are_filled_in_and_checked() {
    run(richer_fields());
}

fn choice(role: &str, kind: &str, label: &str, y: i64, extra: Value) -> Value {
    let mut f = field(role, kind, label, 1, 72, y, 150, 20);
    for (k, v) in extra.as_object().unwrap() {
        f[k] = v.clone();
    }
    f
}

/// S11-G2: Dropdown, Radio, Number and Attachment fields. A draft refuses a field without what it needs; the signer's
/// answer must be one of the choices, a number within its places and bounds; an upload is checked by its bytes against
/// the field's kinds, is the signer's own and no one else's, at most three times, and a stranger's link stores nothing.
async fn richer_fields() {
    let t = boot(KernelSettings::default()).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let pdf = contract_pdf("Fields");
    let png: Vec<u8> = b"\x89PNG\r\n\x1a\n-not really an image-".to_vec();
    let draft = |fields: Vec<Value>| {
        json!({"title": "Fields", "signing_mode": "Parallel", "fields": fields,
            "signers": [{"role": "Client", "name": "Cleo", "email": "cleo@client.test"}, {"role": "Other", "name": "Omar", "email": "omar@client.test"}]})
    };
    // The values of a submission, by field id.
    let values = |pairs: &[(&String, Value)]| Value::Object(pairs.iter().map(|(k, v)| ((*k).clone(), v.clone())).collect());
    let plan = choice("Client", "Dropdown", "Plan", 500, json!({"options": ["Basic", "Pro"]}));
    let colour = choice("Client", "Radio", "Colour", 460, json!({"options": ["Red", "Blue"], "option_boxes": [[72, 460, 14, 14], [120, 460, 14, 14]]}));
    let seats = choice("Client", "Number", "Seats", 420, json!({"min_value": "1", "max_value": "10", "decimals": 0}));
    let card = choice("Client", "Attachment", "ID card", 380, json!({"accept": "pdf,png"}));
    let theirs = choice("Other", "Attachment", "Their ID", 340, json!({}));
    let mark = field("Client", "Signature", "C", 1, 72, 600, 200, 50);

    // A draft refuses a field without what it needs.
    for (bad, why) in [
        (choice("Client", "Dropdown", "Plan", 500, json!({})), "choices"),
        (choice("Client", "Dropdown", "Plan", 500, json!({"options": ["A", "a"]})), "same"),
        (choice("Client", "Radio", "Colour", 460, json!({"options": ["Red", "Blue"], "option_boxes": [[72, 460, 14, 14]]})), "one box"),
        (choice("Client", "Radio", "Colour", 460, json!({"options": ["Red"], "option_boxes": [[72, 2000, 14, 14]]})), "inside the page"),
        (choice("Client", "Number", "Seats", 420, json!({"min_value": "5", "max_value": "2"})), "larger"),
        (choice("Client", "Number", "Seats", 420, json!({"min_value": "five"})), "not a number"),
        (choice("Client", "Attachment", "ID", 380, json!({"accept": "pdf,exe"})), "list kinds"),
    ] {
        let mut d = draft(vec![bad]);
        d["document"] = json!(t.upload(&asha, "f.pdf", &pdf).await);
        let m = refused(t.k.insert(&asha, "SignRequest", obj(d)).await, "invalid");
        assert!(m.contains(why), "{why}: {m}");
    }
    let mut d = draft(vec![plan, colour, seats, card, theirs, mark, field("Other", "Signature", "O", 1, 320, 600, 200, 50)]);
    d["document"] = json!(t.upload(&asha, "f.pdf", &pdf).await);
    let id = uid(&t.k.insert(&asha, "SignRequest", obj(d)).await.unwrap());
    let sent = t.action(&asha, id, "send", json!({})).await;
    let r = t.get(&asha, "SignRequest", id).await;
    let link = |role: &str| token_of(sent["signers"].as_array().unwrap().iter().find(|l| l["role"] == json!(role)).unwrap()["url"].as_str().unwrap());
    let (mine, other) = (&link("Client"), &link("Other"));
    let (plan_id, colour_id, seats_id, card_id, theirs_id) =
        (field_id(&r, "Plan"), field_id(&r, "Colour"), field_id(&r, "Seats"), field_id(&r, "ID card"), field_id(&r, "Their ID"));

    // What the page is told of each field.
    let (_, view) = t.view(&acme, mine, None).await.unwrap();
    let f = |label: &str| view["fields"].as_array().unwrap().iter().find(|f| f["label"] == json!(label)).unwrap().clone();
    assert_eq!(f("Plan")["options"], json!(["Basic", "Pro"]));
    assert_eq!(f("Colour")["option_boxes"].as_array().unwrap().len(), 2);
    assert_eq!((f("Seats")["max_value"].clone(), f("Seats")["decimals"].clone()), (json!("10"), json!(0)));
    assert_eq!((f("ID card")["accept"].clone(), f("ID card")["uploaded"].clone()), (json!(["pdf", "png"]), Value::Null));
    assert!(view["fields"].as_array().unwrap().iter().all(|f| f["label"] != json!("Their ID")), "another role's field is not shown");

    // Answers: each wrong one is refused with its reason, nothing is signed.
    let ink = json!({"text": "Cleo Client"});
    let answer = |values: Value| json!({"consent": true, "signature": ink, "values": values});
    let tries = [
        (json!({}), "choose one"),
        (values(&[(&plan_id, json!("Gold")), (&colour_id, json!("Red")), (&seats_id, json!("5"))]), "not one of the choices"),
        (values(&[(&plan_id, json!("Pro")), (&colour_id, json!("Red")), (&seats_id, json!("11"))]), "at most 10"),
        (values(&[(&plan_id, json!("Pro")), (&colour_id, json!("Red")), (&seats_id, json!("2.5"))]), "whole number"),
        (values(&[(&plan_id, json!("Pro")), (&colour_id, json!("Red")), (&seats_id, json!("many"))]), "must be a number"),
        (values(&[(&plan_id, json!("Pro")), (&colour_id, json!("Red")), (&seats_id, json!("5"))]), "upload a file"),
    ];
    for (values, why) in tries {
        let m = refused(t.sign(&acme, mine, None, answer(values)).await, "invalid");
        assert!(m.contains(why), "{why}: {m}");
    }

    // Uploads: the bytes decide, not the name; the field's kinds; the signer's own; three at most; a stranger stores nothing.
    let upload = |token: &str, field: &str, name: &'static str, bytes: Vec<u8>| {
        let (t, acme) = (&t, &acme);
        let (token, field) = (token.to_string(), field.to_string());
        async move { t.site_with(acme, "POST", &format!("/signing/{token}/attachments/{field}"), &[("x-file-name", name)], bytes).await }
    };
    let files = || t.scalar0::<i64>(&acme, "select count(*) from file_object");
    let before = files().await;
    refused(upload(mine, &card_id, "id.pdf", b"MZ\x90\x00 an executable named .pdf".to_vec()).await, "invalid");
    refused(upload(mine, &card_id, "id.jpg", b"\xFF\xD8\xFF\xE0 a jpeg the field does not take".to_vec()).await, "invalid");
    refused(upload(&"A".repeat(43), &card_id, "id.png", png.clone()).await, "not found");
    refused(upload(mine, &plan_id, "id.png", png.clone()).await, "not found");
    assert_eq!(files().await, before, "a refused upload leaves no file behind");
    let ok = upload(mine, &card_id, "../my id.png", png.clone()).await.unwrap();
    assert_eq!(ok.status, 200);
    let first: Value = serde_json::from_slice(&ok.body).unwrap();
    assert!(!first["name"].as_str().unwrap().contains('/'), "path characters are not kept: {first}");
    // Another signer's upload is theirs: this signer cannot sign with it.
    let ok = upload(other, &theirs_id, "theirs.png", png.clone()).await.unwrap();
    let theirs_file: Value = serde_json::from_slice(&ok.body).unwrap();
    let m = refused(
        t.sign(
            &acme,
            mine,
            None,
            answer(values(&[(&plan_id, json!("Pro")), (&colour_id, json!("Red")), (&seats_id, json!("5")), (&card_id, theirs_file["file"].clone())])),
        )
        .await,
        "invalid",
    );
    assert!(m.contains("not the file you uploaded"), "{m}");
    // Replacing it twice more is allowed; a fourth upload is not; the replaced files are gone.
    upload(mine, &card_id, "second.png", png.clone()).await.unwrap();
    let third = upload(mine, &card_id, "third.png", png.clone()).await.unwrap();
    let third: Value = serde_json::from_slice(&third.body).unwrap();
    let m = refused(upload(mine, &card_id, "fourth.png", png.clone()).await, "invalid");
    assert!(m.contains("too many"), "{m}");
    assert_eq!(files().await, before + 2, "one file per field is kept: the signer's last and the other signer's");
    assert_eq!(t.count(&acme, id, "Attachment Added").await, 4);

    // Signing with the right answers completes the request; the values are kept as given.
    let (status, done) = t
        .sign(
            &acme,
            mine,
            None,
            answer(values(&[(&plan_id, json!("Pro")), (&colour_id, json!("Blue")), (&seats_id, json!("07")), (&card_id, third["file"].clone())])),
        )
        .await
        .unwrap();
    assert_eq!(status, 200, "{done}");
    let r = t.get(&asha, "SignRequest", id).await;
    let value = |label: &str| r["fields"].as_array().unwrap().iter().find(|f| f["label"] == json!(label)).unwrap()["value"].clone();
    assert_eq!((value("Plan"), value("Colour"), value("Seats")), (json!("Pro"), json!("Blue"), json!("7")), "a number is kept without leading zeros");
    assert_eq!(value("ID card"), third["file"]);
    let (status, _) = t
        .sign(&acme, other, None, json!({"consent": true, "signature": {"text": "Omar Other"}, "values": values(&[(&theirs_id, theirs_file["file"].clone())])}))
        .await
        .unwrap();
    assert_eq!(status, 200);
    let r = t.get(&asha, "SignRequest", id).await;
    assert_eq!(r["status"], json!("Completed"), "{}", r["seal_error"]);
}

#[test]
fn an_upload_waits_for_the_signers_code() {
    run(upload_after_code());
}

/// Review M3: where the request asks a signer for a one-time code, an attachment is stored only once the code is confirmed (a
/// forwarded link stores nothing and cannot use up the signer's uploads).
async fn upload_after_code() {
    let t = boot(KernelSettings::default()).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let pdf = contract_pdf("Code first");
    let channel: ferrum_kernel::messages::ChannelInput =
        serde_json::from_value(json!({"kind": "text", "name": "Test", "description": {"test": true}})).unwrap();
    t.k.save_message_channel(&acme.admin, None, &channel).await.expect("test channel");
    let phone = "+4917044444444";
    let req = json!({"title": "Code first", "document": t.upload(&asha, "c.pdf", &pdf).await, "verify_identity": "Text Code",
        "signers": [{"role": "Signer", "name": "Ivy", "email": "ivy@loan.test", "phone": phone}],
        "fields": [field("Signer", "Signature", "S", 1, 72, 600, 200, 50), choice("Signer", "Attachment", "ID", 380, json!({"accept": "png"}))]});
    let id = uid(&t.k.insert(&asha, "SignRequest", obj(req)).await.unwrap());
    let sent = t.action(&asha, id, "send", json!({})).await;
    let token = token_of(sent["signers"][0]["url"].as_str().unwrap());
    let att = field_id(&t.get(&asha, "SignRequest", id).await, "ID");
    let path = format!("/signing/{token}/attachments/{att}");
    let png = b"\x89PNG\r\n\x1a\n-not really an image-".to_vec();
    let files = || t.scalar0::<i64>(&acme, "select count(*) from file_object");
    let before = files().await;
    let m = refused(t.site_with(&acme, "POST", &path, &[("x-file-name", "id.png")], png.clone()).await, "forbidden");
    assert!(m.contains("confirm the code"), "{m}");
    assert_eq!(files().await, before, "nothing is stored before the code");
    let code = mailed_code(&t, &acme, &token, phone).await;
    let (status, _) = t.json(&acme, "POST", &format!("/signing/{token}/verify"), None, Some(json!({"code": code}))).await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(t.site_with(&acme, "POST", &path, &[("x-file-name", "id.png")], png).await.unwrap().status, 200, "with the code confirmed it is stored");
    assert_eq!(files().await, before + 1);
}

#[test]
fn several_documents_are_signed_and_sealed_in_one_request() {
    run(several_documents());
}

/// S11-G3: one request, three documents. A box names the document it is on; the signer reads each one; sealing stamps each
/// with its own values (one certificate, on the main document, listing all three hashes); every document is checked by
/// `verify` and by the public check, and the original of none can be changed after sending.
async fn several_documents() {
    let t = boot(KernelSettings::default()).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let sys = t.sys(&acme);
    let (one, two, three) = (contract_pdf("One"), contract_pdf("Two"), contract_pdf("Three"));
    let on = |n: i64, mut f: Value| {
        f["document_no"] = json!(n);
        f
    };
    let (tr, ar, o, tw, th) = (&t, &asha, &one, &two, &three);
    let draft = move |fields: Vec<Value>| async move {
        json!({"title": "Three documents", "document": tr.upload(ar, "one.pdf", o).await,
            "more_documents": [{"document": tr.upload(ar, "two.pdf", tw).await}, {"document": tr.upload(ar, "three.pdf", th).await}],
            "signers": [{"role": "Client", "name": "Cleo", "email": "cleo@client.test"}], "fields": fields})
    };
    // A box on a document the request does not have is refused.
    let m = refused(t.k.insert(&asha, "SignRequest", obj(draft(vec![on(4, field("Client", "Signature", "S", 1, 72, 600, 200, 50))]).await)).await, "invalid");
    assert!(m.contains("3 documents"), "{m}");
    let fields = vec![
        field("Client", "Signature", "S1", 1, 72, 600, 200, 50),
        on(2, field("Client", "Text", "Note", 1, 72, 500, 200, 22)),
        on(3, field("Client", "Initials", "Ini", 2, 100, 100, 56, 32)),
    ];
    let id = uid(&t.k.insert(&asha, "SignRequest", obj(draft(fields).await)).await.unwrap());
    let sent = t.action(&asha, id, "send", json!({})).await;
    let token = token_of(sent["signers"][0]["url"].as_str().unwrap());
    let r = t.get(&asha, "SignRequest", id).await;
    assert_eq!(r["more_documents"].as_array().unwrap().len(), 2);
    assert!(r["more_documents"][0]["document_sha256"].is_string() && r["more_documents"][1]["page_count"] == json!(2), "each document is measured");

    // The signer is shown three documents and reads each.
    let (_, view) = t.view(&acme, &token, None).await.unwrap();
    assert_eq!(view["request"]["documents"].as_array().unwrap().len(), 3);
    let on_docs: Vec<i64> = view["fields"].as_array().unwrap().iter().map(|f| f["document_no"].as_i64().unwrap()).collect();
    assert_eq!(on_docs, vec![1, 2, 3], "each box says which document it is on");
    for (n, bytes) in [(1, &one), (2, &two), (3, &three)] {
        let got = t.site(&acme, "GET", &format!("/signing/{token}/document?n={n}"), None, vec![]).await.unwrap();
        assert_eq!(sha(&got.body), sha(bytes), "document {n} is the one sent");
    }
    refused(t.site(&acme, "GET", &format!("/signing/{token}/document?n=4"), None, vec![]).await, "not found");

    let note = field_id(&r, "Note");
    let (status, done) =
        t.sign(&acme, &token, None, json!({"consent": true, "signature": {"text": "Cleo Client"}, "values": {note.clone(): "Seen"}})).await.unwrap();
    assert_eq!((status, done["request_status"].clone()), (200, json!("Completed")), "{done}");
    let r = t.get(&asha, "SignRequest", id).await;
    let sealed: Vec<(String, String)> = std::iter::once(&r)
        .chain(r["more_documents"].as_array().unwrap().iter().map(|d| d.as_object().unwrap()).collect::<Vec<_>>())
        .map(|d| (d["sealed_document"].as_str().unwrap().to_string(), d["sealed_sha256"].as_str().unwrap().to_string()))
        .collect();
    assert_eq!(sealed.iter().map(|x| &x.1).collect::<std::collections::HashSet<_>>().len(), 3, "three different sealed files");
    assert_eq!(t.count(&acme, id, "Completed").await, 1);
    let payload: Value = t.scalar(&acme, "select payload from outbox where tenant_id = $1 and topic = 'sign.request_completed' and record_id = $2", id).await;
    assert_eq!(payload["documents"].as_array().unwrap().len(), 3, "the outbox names every sealed document");

    // Checked: the request's own verify, and a presented second document.
    let verdict = t.action(&asha, id, "verify", json!({})).await;
    assert_eq!(verdict["valid"], json!(true), "{verdict}");
    assert_eq!(verdict["documents"].as_array().unwrap().len(), 2);
    let file_of = |p: &str| -> Uuid { p[7..].parse().unwrap() };
    let second = t.k.read_file(&sys, file_of(&sealed[1].0)).await.unwrap().2;
    let presented = t.verify_pdf(&acme, second.clone()).await;
    assert_eq!((presented["valid"].clone(), presented["request"]["number"].clone()), (json!(true), r["number"].clone()), "{presented}");
    // One changed byte in the third sealed file: the request no longer verifies, and says which.
    let third = file_of(&sealed[2].0);
    let kept = t.store.tamper(third);
    let verdict = t.action(&asha, id, "verify", json!({})).await;
    assert_eq!(verdict["valid"], json!(false));
    assert_eq!(verdict["documents"][1]["sealed"]["ok"], json!(false), "document 3 is the one named");
    assert_eq!(verdict["documents"][0]["sealed"]["ok"], json!(true));
    t.store.restore(third, kept);
    assert_eq!(t.action(&asha, id, "verify", json!({})).await["valid"], json!(true));
}

#[test]
fn the_signing_page_may_be_framed_only_where_the_manager_allowed() {
    run(embedding());
}

/// S4-S1: `allow_embedding` writes the workspace's Embedding for `sign/s` (once, replaced by the next call); the platform
/// then frames the page for those sites only. An origin that is a path or plain http, or no site at all, is refused; a
/// Sign User cannot.
async fn embedding() {
    let t = boot(KernelSettings::default()).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let mira = t.user(&acme, "mira@acme.test", "Mira Chen", &["Sign Manager"]).await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let settings = uid(&t.k.insert(&mira, "SignSettings", obj(json!({"sender_name": "Acme Corp"}))).await.unwrap());
    let allow = |who: &Ctx, origins: &str| {
        let (k, who, origins) = (t.k.clone(), who.clone(), origins.to_string());
        async move { k.run_action(&who, "SignSettings", settings, "allow_embedding", json!({"origins": origins})).await }
    };
    assert!(t.k.embedders(acme.id, "sign/s").await.unwrap().is_empty(), "nowhere before");
    let done = allow(&mira, "https://www.example.com\nhttps://shop.example.org").await.unwrap();
    assert_eq!(done["page"], json!("sign/s"));
    assert_eq!(t.k.embedders(acme.id, "sign/s").await.unwrap(), vec!["https://www.example.com".to_string(), "https://shop.example.org".to_string()]);
    allow(&mira, "https://only.example.net").await.unwrap();
    assert_eq!(t.k.embedders(acme.id, "sign/s").await.unwrap(), vec!["https://only.example.net".to_string()], "replaced, not added to");
    assert_eq!(t.scalar0::<i64>(&acme, "select count(*) from e_embedding where page = 'sign/s'").await, 1, "one record, however often it is set");
    for bad in ["https://www.example.com/path", "http://evil.test", "   ", "not a site"] {
        refused(allow(&mira, bad).await, "invalid");
    }
    assert_eq!(t.k.embedders(acme.id, "sign/s").await.unwrap(), vec!["https://only.example.net".to_string()], "a refused call changes nothing");
    refused(allow(&asha, "https://www.example.com").await, "forbidden");
}

#[test]
fn a_bulk_send_makes_one_request_per_recipient() {
    run(bulk());
}

/// S11-G7: a bulk send is checked whole at `start`, then sent by upkeep a row at a time, each row once however many
/// upkeeps run together (the bulk's and the row's locks, the request and the row's mark in one transaction); a row that
/// fails is recorded and the others go on; the daily limit pauses sending; people are forgotten once their request is made
/// (and a failed row's after a month); cancelling forgets the rest.
async fn bulk() {
    let t = boot(KernelSettings::default()).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let mira = t.user(&acme, "mira@acme.test", "Mira Chen", &["Sign Manager"]).await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let ravi = t.user(&acme, "ravi@acme.test", "Ravi Kumar", &["Sign User"]).await;
    let pdf = contract_pdf("Bulk");
    let template = {
        let draft = json!({"template_name": "Welcome", "title": "Welcome pack", "document": t.upload(&mira, "w.pdf", &pdf).await,
            "roles": [{"role": "Client", "signing_order": 1}], "fields": [field("Client", "Signature", "S", 1, 72, 600, 200, 50)]});
        uid(&t.k.insert(&mira, "SignTemplate", obj(draft)).await.unwrap())
    };
    let table = ferrum_kernel::ddl::q(&acme.admin.schema.entity("SignBulkSend").unwrap().children["recipients"].table);
    let person = |i: usize| json!({"Client": {"name": format!("Person {i}"), "email": format!("p{i}@client.test")}}).to_string();
    let bulk_of = |who: &Ctx, rows: Vec<String>| {
        let (k, who) = (t.k.clone(), who.clone());
        async move {
            let recipients: Vec<Value> = rows.into_iter().map(|s| json!({"signers": s})).collect();
            uid(&k.insert(&who, "SignBulkSend", obj(json!({"title": "Welcome", "template": template.to_string(), "recipients": recipients}))).await.unwrap())
        }
    };
    let start = |who: &Ctx, id: Uuid| {
        let (k, who) = (t.k.clone(), who.clone());
        async move { k.run_action(&who, "SignBulkSend", id, "start", json!({})).await }
    };
    let made = |bulk: Uuid| t.scalar::<i64>(&acme, "select count(*) from e_sign_request where tenant_id = $1 and bulk_send = $2", bulk);

    // Checked whole at start: a role the template lacks, an address that is no address; nothing starts.
    let wrong = bulk_of(&asha, vec![person(1), json!({"Boss": {"name": "B", "email": "b@x.test"}}).to_string()]).await;
    assert!(refused(start(&asha, wrong).await, "invalid").contains("no role"));
    let wrong_mail = bulk_of(&asha, vec![json!({"Client": {"name": "B", "email": "not-an-address"}}).to_string()]).await;
    assert!(refused(start(&asha, wrong_mail).await, "invalid").contains("email address"));
    assert_eq!(t.get(&asha, "SignBulkSend", wrong).await["status"], json!("Draft"));

    // Five recipients; one row is spoiled after it was checked, as a failure at sending would be.
    let id = bulk_of(&asha, (1..=5).map(person).collect()).await;
    assert!(start(&ravi, id).await.is_err(), "another Sign User cannot start it");
    assert!(t.list(&ravi, "SignBulkSend", json!({})).await.is_empty(), "a Sign User sees only their own bulk sends");
    let started = start(&asha, id).await.unwrap();
    assert_eq!((started["status"].clone(), started["rows"].clone()), (json!("Sending"), json!(5)));
    t.sql(&acme, &format!("update {table} set signers = 'not json' where tenant_id = $1 and parent_id = $2 and row_no = 3"), id).await.unwrap();

    // Two upkeeps at the same moment: each row is made once.
    let (a, b) = tokio::join!(ferrum_app_sign::maintenance(&t.k, acme.id), ferrum_app_sign::maintenance(&t.k, acme.id));
    a.expect("upkeep");
    b.expect("upkeep");
    assert_eq!(made(id).await, 4, "four requests, one per recipient that could be made");
    let b = t.get(&asha, "SignBulkSend", id).await;
    assert_eq!((b["status"].clone(), b["sent"].clone(), b["failed"].clone()), (json!("Done With Failures"), json!(4), json!(1)));
    let rows = b["recipients"].as_array().unwrap();
    assert_eq!(rows.iter().map(|r| r["status"].as_str().unwrap()).collect::<Vec<_>>(), vec!["Sent", "Sent", "Failed", "Sent", "Sent"]);
    assert!(rows[2]["error"].as_str().unwrap().contains("JSON"), "the reason is kept: {}", rows[2]["error"]);
    assert!(rows.iter().filter(|r| r["status"] == json!("Sent")).all(|r| r["signers"].is_null() && r["request"].is_string()), "sent rows forget their people");
    assert!(rows[2]["signers"].is_string(), "a failed row keeps its people to be fixed");
    let first = t.get(&asha, "SignRequest", rows[0]["request"].as_str().unwrap().parse().unwrap()).await;
    assert_eq!((first["sender_email"].clone(), first["status"].clone(), first["title"].clone()), (json!("asha@acme.test"), json!("Sent"), json!("Welcome")));
    // A failed row's people are forgotten a month after the bulk send last changed.
    t.sql(&acme, "update e_sign_bulk_send set updated_at = now() - interval '31 days' where tenant_id = $1 and id = $2", id).await.unwrap();
    t.maintenance(&acme).await;
    assert!(t.get(&asha, "SignBulkSend", id).await["recipients"][2]["signers"].is_null());

    // The daily limit pauses sending, and room made later lets it go on.
    // (Sending made the settings row with the signing key: its limit is what is changed.)
    let settings = uid(&t.list(&mira, "SignSettings", json!({})).await[0]);
    t.k.update(&mira, "SignSettings", settings, obj(json!({"bulk_per_day": 2})), None).await.unwrap();
    let capped = bulk_of(&asha, (6..=9).map(person).collect()).await;
    start(&asha, capped).await.unwrap();
    t.maintenance(&acme).await;
    assert_eq!(
        (made(capped).await, t.get(&asha, "SignBulkSend", capped).await["status"].clone()),
        (0, json!("Sending")),
        "four were made today: the limit of 2 is reached"
    );
    t.k.update(&mira, "SignSettings", settings, obj(json!({"bulk_per_day": 6})), None).await.unwrap();
    t.maintenance(&acme).await;
    assert_eq!(made(capped).await, 2, "room for two more");
    t.k.update(&mira, "SignSettings", settings, obj(json!({"bulk_per_day": 100})), None).await.unwrap();
    t.maintenance(&acme).await;
    assert_eq!((made(capped).await, t.get(&asha, "SignBulkSend", capped).await["status"].clone()), (4, json!("Done")));

    // Stopping forgets the rows not yet sent and sends no more.
    let stopped = bulk_of(&asha, (10..=12).map(person).collect()).await;
    start(&asha, stopped).await.unwrap();
    t.k.run_action(&asha, "SignBulkSend", stopped, "stop", json!({})).await.unwrap();
    t.maintenance(&acme).await;
    let b = t.get(&asha, "SignBulkSend", stopped).await;
    assert_eq!((b["status"].clone(), made(stopped).await), (json!("Cancelled"), 0));
    assert!(b["recipients"].as_array().unwrap().iter().all(|r| r["signers"].is_null() && r["status"] == json!("Waiting")));

    // A deterministic race: two upkeeps both read the row as waiting, then queue on the bulk send's lock, held here until both
    // are seen blocked (the second queues behind the first, so it counts when what blocks it is blocked here). Two rows, so the
    // bulk send is still Sending when the second gets the lock: it finds the first row made and makes none, then each row is
    // made by whichever upkeep locks it first.
    let raced = bulk_of(&asha, vec![person(13), person(14)]).await;
    start(&asha, raced).await.unwrap();
    let mut hold = t.k.db.tenant_tx(acme.id).await.unwrap();
    let pid: i32 = sqlx::query_scalar("select pg_backend_pid()").fetch_one(&mut *hold).await.unwrap();
    sqlx::query("select 1 from e_sign_bulk_send where tenant_id = $1 and id = $2 for update").bind(acme.id).bind(raced).execute(&mut *hold).await.unwrap();
    let upkeep = || {
        let (k, tenant) = (t.k.clone(), acme.id);
        tokio::spawn(async move { ferrum_app_sign::maintenance(&k, tenant).await })
    };
    let (a, b) = (upkeep(), upkeep());
    let mut blocked = 0i64;
    for _ in 0..1200 {
        blocked = sqlx::query_scalar(
            "select count(*) from pg_stat_activity a where $1 = any(pg_blocking_pids(a.pid)) \
             or exists (select 1 from unnest(pg_blocking_pids(a.pid)) b where $1 = any(pg_blocking_pids(b)))",
        )
        .bind(pid)
        .fetch_one(&t.k.db.pool)
        .await
        .unwrap();
        if blocked >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(blocked, 2, "both upkeeps wait on the bulk send's lock");
    hold.commit().await.unwrap();
    a.await.unwrap().expect("upkeep");
    b.await.unwrap().expect("upkeep");
    assert_eq!(made(raced).await, 2, "each row is made once");
}

#[test]
fn a_finished_document_carries_the_workspaces_digital_seal() {
    run(digital_seal());
}

/// S11-G5: every finished document is signed digitally by the workspace's key (one key per workspace, made once however
/// many seals start at the same moment); the request's verify and the public check find the seal valid, name who it says it
/// is, and find it broken by one changed byte; the audit trail travels inside the file; a seal key that does not match its
/// certificate, or is an RSA key, is refused when saved; choosing no seal gives a file without one.
async fn digital_seal() {
    use p256::pkcs8::{EncodePrivateKey, LineEnding};
    let t = boot(KernelSettings::default()).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let mira = t.user(&acme, "mira@acme.test", "Mira Chen", &["Sign Manager"]).await;
    let sys = t.sys(&acme);
    let pdf = contract_pdf("Sealed");

    // One key, made once: two first seals at the same moment get the same certificate.
    let (a, b) = tokio::join!(ferrum_app_sign::workspace_seal(&t.k, acme.id), ferrum_app_sign::workspace_seal(&t.k, acme.id));
    let (a, b) = (a.unwrap().expect("a seal"), b.unwrap().expect("a seal"));
    assert_eq!(a, b, "one key serves both");
    assert_eq!(ferrum_app_sign::workspace_seal(&t.k, acme.id).await.unwrap(), Some(a.clone()), "and the next call");

    let (id, token) = t.one_signer_request(&asha, "Sealed", &pdf).await;
    let (status, done) = t.sign(&acme, &token, None, json!({"consent": true, "signature": {"text": "Cleo Client"}})).await.unwrap();
    assert_eq!((status, done["request_status"].clone()), (200, json!("Completed")), "{done}");
    let r = t.get(&asha, "SignRequest", id).await;
    let file: Uuid = r["sealed_document"].as_str().unwrap()[7..].parse().unwrap();
    let bytes = t.k.read_file(&sys, file).await.unwrap().2;
    let verdict = t.action(&asha, id, "verify", json!({})).await;
    assert_eq!(verdict["valid"], json!(true), "{verdict}");
    assert_eq!(verdict["seal"]["valid"], json!(true), "{verdict}");
    assert_eq!(verdict["seal"]["certificate_sha256"], json!(a), "the file was sealed with the workspace's key");
    assert!(verdict["seal"]["subject"].as_str().unwrap().contains("Sign seal"));
    let presented = t.verify_pdf(&acme, bytes.clone()).await;
    assert_eq!((presented["valid"].clone(), presented["seal"]["valid"].clone()), (json!(true), json!(true)), "{presented}");

    // The audit trail travels inside the file, as the chain has it.
    let doc = lopdf::Document::load_mem(&bytes).expect("the sealed file reads");
    let names = doc
        .catalog()
        .unwrap()
        .get(b"Names")
        .and_then(|n| doc.dereference(n))
        .unwrap()
        .1
        .as_dict()
        .unwrap()
        .get(b"EmbeddedFiles")
        .and_then(|n| doc.dereference(n))
        .unwrap()
        .1
        .as_dict()
        .unwrap()
        .get(b"Names")
        .unwrap()
        .as_array()
        .unwrap()
        .clone();
    let spec = doc
        .dereference(&names[1])
        .unwrap()
        .1
        .as_dict()
        .unwrap()
        .get(b"EF")
        .and_then(|e| doc.dereference(e))
        .unwrap()
        .1
        .as_dict()
        .unwrap()
        .get(b"F")
        .and_then(|f| doc.dereference(f))
        .unwrap()
        .1
        .as_stream()
        .unwrap()
        .clone();
    let embedded: Value = serde_json::from_slice(&spec.content).expect("the trail is JSON");
    let events = embedded["events"].as_array().unwrap();
    let kept: Vec<String> = {
        let mut tx = t.k.db.tenant_tx(acme.id).await.unwrap();
        let rows = sqlx::query_scalar("select event_hash from e_sign_event where tenant_id = $1 and request = $2 order by seq")
            .bind(acme.id)
            .bind(id)
            .fetch_all(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        rows
    };
    assert_eq!(
        events.iter().map(|e| e["event_hash"].as_str().unwrap().to_string()).collect::<Vec<_>>(),
        kept[..kept.len() - 1].to_vec(),
        "every event up to the completion, as chained"
    );

    // One changed byte: the request no longer verifies, the file presented is refused.
    let mut changed = bytes.clone();
    let at = changed.len() / 3;
    changed[at] ^= 0x01;
    assert_eq!(t.verify_pdf(&acme, changed).await["valid"], json!(false));
    let kept_bytes = t.store.tamper(file);
    let verdict = t.action(&asha, id, "verify", json!({})).await;
    assert_eq!((verdict["valid"].clone(), verdict["seal"]["valid"].clone()), (json!(false), json!(false)), "{verdict}");
    t.store.restore(file, kept_bytes);

    // A key set in Sign Settings: it must be one of the two curves and match its certificate; nothing changes when refused.
    let settings = uid(&t.list(&mira, "SignSettings", json!({})).await[0]);
    let certificate = t.get(&mira, "SignSettings", settings).await["seal_certificate"].as_str().unwrap().to_string();
    let foreign = p256::SecretKey::random(&mut p256::elliptic_curve::rand_core::OsRng).to_pkcs8_pem(LineEnding::LF).unwrap().to_string();
    let set = |params: Value| {
        let (k, who) = (t.k.clone(), mira.clone());
        async move { k.run_action(&who, "SignSettings", settings, "set_seal", params).await }
    };
    let m = refused(set(json!({"seal_key": foreign, "seal_certificate": certificate})).await, "invalid");
    assert!(m.contains("not for the seal key"), "{m}");
    let rsa = "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEAu7vjTXgGDKrVZyeX\n-----END PRIVATE KEY-----\n";
    let m = refused(set(json!({"seal_key": rsa, "seal_certificate": certificate})).await, "invalid");
    assert!(m.contains("RSA keys are not accepted"), "{m}");
    refused(set(json!({"seal_key": foreign})).await, "invalid");
    refused(t.k.run_action(&asha, "SignSettings", settings, "set_seal", json!({"seal_key": foreign, "seal_certificate": certificate})).await, "forbidden");
    assert_eq!(ferrum_app_sign::workspace_seal(&t.k, acme.id).await.unwrap(), Some(a.clone()), "the seal is as it was");

    // Review H1: a key set with Set Seal is a secret parameter: the audit log keeps it redacted, never the key.
    let (key384, cert384) = ferrum_app_sign::made_seal(true);
    let done = set(json!({"seal_key": key384, "seal_certificate": cert384})).await.unwrap();
    assert!(done["sealed_by"].as_str().unwrap().contains("Sign seal"), "{done}");
    let logged: i64 =
        t.scalar(&acme, "select count(*) from audit_event where tenant_id = $1 and record_id = $2 and action = 'action:set_seal'", settings).await;
    assert_eq!(logged, 1, "Set Seal is in the audit log");
    let leaked: i64 =
        t.scalar(&acme, "select count(*) from audit_event where tenant_id = $1 and $2::uuid is not null and diff::text like '%PRIVATE KEY%'", settings).await;
    assert_eq!(leaked, 0, "no private key in any audit entry");
    let now = ferrum_app_sign::workspace_seal(&t.k, acme.id).await.unwrap().unwrap();
    assert_ne!(now, a, "the next seal is by the key set");

    // No seal chosen: the file is as it was before, signed by nobody.
    t.k.update(&mira, "SignSettings", settings, obj(json!({"seal": "None"})), None).await.unwrap();
    assert_eq!(ferrum_app_sign::workspace_seal(&t.k, acme.id).await.unwrap(), None);
    let (plain, token) = t.one_signer_request(&asha, "Not sealed", &pdf).await;
    t.sign(&acme, &token, None, json!({"consent": true, "signature": {"text": "Cleo Client"}})).await.unwrap();
    let verdict = t.action(&asha, plain, "verify", json!({})).await;
    assert_eq!((verdict["valid"].clone(), verdict["seal"].clone()), (json!(true), Value::Null), "{verdict}");
}

// ───────────────────────────── S11-G6: providers ─────────────────────────────

/// What the stand-in services saw (the PKCE verifiers sent with codes, how many hashes were signed) and who they are being
/// now: the certificate `credentials/list` gives and the key `signHash` signs with, the e-mail address `userinfo` says. With
/// `forge`, the service signs another hash than the one it was asked to.
#[derive(Default)]
struct Seen {
    verifiers: Vec<String>,
    signed: usize,
    forge: bool,
    cert: Vec<u8>,
    key: Option<p256::ecdsa::SigningKey>,
    email: String,
    /// What `userinfo` says of the address: `email_verified` true unless set (null leaves it out).
    verified_as: Option<Value>,
    /// SQL the service runs (once, as the workspace) when it is asked to sign: what changes while the signer is away.
    then: Option<(String, sqlx::PgPool)>,
}

/// A remote signing service (Cloud Signature Consortium API v2) and an OpenID Connect provider standing in on one local
/// port: tokens for any code, one credential (the current certificate), `signHash` with the current key, and a person.
async fn stand_in() -> (String, Arc<Mutex<Seen>>) {
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let seen = Arc::new(Mutex::new(Seen::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let kept = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            let (head, body) = loop {
                let n = sock.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    break (String::new(), Vec::new());
                }
                buf.extend_from_slice(&chunk[..n]);
                let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                let head = String::from_utf8_lossy(&buf[..end]).to_string();
                let len: usize = head
                    .to_lowercase()
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().to_string()))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                if buf.len() >= end + 4 + len {
                    break (head, buf[end + 4..end + 4 + len].to_vec());
                }
            };
            let path = head.split_whitespace().nth(1).unwrap_or_default().to_string();
            let text = String::from_utf8_lossy(&body).to_string();
            let answer = if path.ends_with("/token") {
                let verifier = text.split('&').find_map(|p| p.strip_prefix("code_verifier=")).unwrap_or_default().to_string();
                kept.lock().unwrap().verifiers.push(verifier);
                json!({"access_token": "stand-in-token", "token_type": "Bearer"})
            } else if path.ends_with("/credentials/list") {
                json!({"credentialIDs": ["cred-1"], "credentialInfos": [{"cert": {"certificates": [STANDARD.encode(&kept.lock().unwrap().cert)]}}]})
            } else if path.ends_with("/signatures/signHash") {
                let asked: Value = serde_json::from_str(&text).unwrap_or_default();
                let mut hash = STANDARD.decode(asked["hashes"][0].as_str().unwrap_or_default()).unwrap_or_default();
                if kept.lock().unwrap().forge {
                    hash = Sha256::digest(b"another document").to_vec();
                }
                let then = kept.lock().unwrap().then.take();
                if let Some((sql, pool)) = then {
                    sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&pool).await.expect("the stand-in's change");
                }
                let key = kept.lock().unwrap().key.clone().expect("a signer's key");
                let sig: p256::ecdsa::Signature = key.sign_prehash(&hash).unwrap();
                kept.lock().unwrap().signed += 1;
                json!({"signatures": [STANDARD.encode(sig.to_der().as_bytes())]})
            } else if path.ends_with("/userinfo") {
                {
                    let k = kept.lock().unwrap();
                    let mut who = json!({"sub": "person-42", "name": "Ivy Identity", "email": k.email.clone(), "email_verified": true});
                    match &k.verified_as {
                        Some(Value::Null) => drop(who.as_object_mut().unwrap().remove("email_verified")),
                        Some(v) => who["email_verified"] = v.clone(),
                        None => {}
                    }
                    who
                }
            } else {
                json!({"error": "not here"})
            };
            let body = answer.to_string();
            let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(body.as_bytes()).await;
        }
    });
    (format!("http://{addr}"), seen)
}

/// A provider connection on the stand-in, as a workspace makes it from Sign's templates.
fn provider_connection(name: &str, base: &str, role: &str, anchor: &str) -> ferrum_kernel::connections::ConnectionInput {
    let form = json!({"grant_type": "authorization_code", "code": "{{ inputs.code }}", "redirect_uri": "{{ inputs.redirect_uri }}",
        "code_verifier": "{{ inputs.verifier }}", "client_id": "{{ secret.client_id }}"});
    let bearer = json!({"authorization": "Bearer {{ inputs.access_token }}"});
    let description = json!({
        "base": base, "apps": ["sign"],
        "meta": {"sign": {"role": role, "returns": "raw_signature", "client_id": "sign-client", "assurance": "qualified", "placeholder_bytes": 16384, "trust_anchors": [{"pem": anchor, "qualified": true}],
            "identify": format!("{base}/oauth2/authorize?client_id={{client_id}}&redirect_uri={{redirect_uri}}&state={{state}}&code_challenge={{challenge}}"),
            "authorize": format!("{base}/oauth2/authorize?credentialID={{credential}}&hash={{hash}}&state={{state}}&code_challenge={{challenge}}")}},
        "operations": {
            "token": {"method": "POST", "path": "/oauth2/token", "form": form, "result": {"access_token": "/access_token"}, "inputs": ["code", "redirect_uri", "verifier"], "changes": false},
            "credentials": {"method": "POST", "path": "/credentials/list", "headers": bearer, "body": "{\"credentialInfo\": true}",
                "result": {"credential": "/credentialIDs/0", "chain": "/credentialInfos/0/cert/certificates"}, "inputs": ["access_token"], "changes": false},
            "sign_hash": {"method": "POST", "path": "/signatures/signHash", "headers": bearer,
                "body": "{\"credentialID\": {{ inputs.credential | json }}, \"hashes\": [{{ inputs.hash | json }}], \"signAlgo\": {{ inputs.algo | json }}}",
                "result": {"signature": "/signatures/0"}, "inputs": ["access_token", "credential", "hash", "algo"], "changes": true, "idempotency_header": "Idempotency-Key"},
            "userinfo": {"method": "GET", "path": "/userinfo", "headers": bearer, "result": {"subject": "/name", "reference": "/sub", "email": "/email", "email_verified": "/email_verified"}, "inputs": ["access_token"], "changes": false},
        }
    });
    serde_json::from_value(json!({"name": name, "label": name, "description": description, "secrets": {"client_id": "sign-client"}, "enabled": true}))
        .expect("a connection")
}

/// A query parameter of an address.
fn param(url: &str, name: &str) -> String {
    url.split(['?', '&']).find_map(|p| p.strip_prefix(&format!("{name}="))).unwrap_or_else(|| panic!("{name} in {url}")).to_string()
}

#[test]
fn a_qualified_signer_signs_in_two_phases() {
    run(qualified());
}

/// S11-G6: Advanced and Qualified through a trust service, and identity through a provider. Sending refuses what a digital
/// signature cannot carry; each signer confirms who they are (their certificate), then approves their signature, which Sign
/// checks with that certificate before the revision becomes the working document; a replayed or stale return does nothing;
/// the last signature completes the request with the signed document as it is and a separate certificate the workspace
/// seals. A signer whose check is Provider is confirmed by the identity provider, on the trail and the certificate.
async fn qualified() {
    let t = boot(KernelSettings { webhooks_allow_private: true, ..Default::default() }).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let (seen, authority, base) = providers(&t, &acme).await;
    let pdf = contract_pdf("Qualified");
    let both = |a: &str, b: &str| {
        json!([{"role": "Ana", "name": "Ana Alves", "email": "ana@client.test", "signing_order": 1}, {"role": "Ben", "name": "Ben Berg", "email": "ben@client.test", "signing_order": 2}])
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                let mut r = r.clone();
                r["role"] = json!(if r["role"] == json!("Ana") { a } else { b });
                r
            })
            .collect::<Vec<_>>()
    };
    let draft = |extra: Value| {
        let (t, asha) = (&t, &asha);
        let pdf = pdf.clone();
        async move {
            let mut d = json!({"title": "Qualified", "document": t.upload(asha, "q.pdf", &pdf).await, "signature_level": "Qualified", "signing_provider": "qtsp",
                "signers": both("Ana", "Ben"),
                "fields": [field("Ana", "Signature", "A", 1, 72, 600, 200, 50), field("Ana", "Name", "AN", 1, 72, 660, 200, 20),
                           field("Ben", "Signature", "B", 1, 320, 600, 200, 50), field("Ben", "Date Signed", "BD", 1, 320, 660, 200, 20)]});
            for (k, v) in extra.as_object().unwrap() {
                d[k] = v.clone();
            }
            uid(&t.k.insert(asha, "SignRequest", obj(d)).await.unwrap())
        }
    };

    // Sending refuses what a digital signature cannot carry.
    for (extra, why) in [
        (json!({"signing_mode": "Parallel"}), "Sequential"),
        (json!({"signing_provider": "idp"}), "only confirms"),
        (json!({"signing_provider": "nobody"}), "does not exist"),
        (
            json!({"fields": [field("Ana", "Signature", "A", 1, 72, 600, 200, 50), field("Ana", "Text", "T", 1, 72, 660, 200, 20), field("Ben", "Signature", "B", 1, 320, 600, 200, 50)]}),
            "only Signature",
        ),
    ] {
        let id = draft(extra).await;
        let m = refused(t.k.run_action(&asha, "SignRequest", id, "send", json!({})).await, "invalid");
        assert!(m.contains(why), "{why}: {m}");
    }

    // The details of a request's events of one kind, joined.
    let details = |request: Uuid, event: &'static str| {
        let (t, acme) = (&t, &acme);
        async move {
            let mut tx = t.k.db.tenant_tx(acme.id).await.unwrap();
            let v: Vec<Option<String>> =
                sqlx::query_scalar("select details from e_sign_event where tenant_id = $1 and request = $2 and event = $3 order by seq")
                    .bind(acme.id)
                    .bind(request)
                    .bind(event)
                    .fetch_all(&mut *tx)
                    .await
                    .unwrap();
            tx.commit().await.unwrap();
            v.into_iter().flatten().collect::<Vec<_>>().join(" | ")
        }
    };
    let id = draft(json!({})).await;
    let sent = t.action(&asha, id, "send", json!({})).await;
    let link = |role: &str| token_of(sent["signers"].as_array().unwrap().iter().find(|l| l["role"] == json!(role)).unwrap()["url"].as_str().unwrap());
    let ana = link("Ana");
    let (_, view) = t.view(&acme, &ana, None).await.unwrap();
    assert_eq!((view["provider"]["name"].clone(), view["provider"]["next"].clone()), (json!("qtsp"), json!(1)), "{view}");
    let m = refused(t.sign(&acme, &ana, None, json!({"consent": true, "signature": {"text": "Ana"}})).await, "forbidden");
    assert!(m.contains("digitally"), "{m}");

    // Phase 1: who Ana is, and her certificate. The PKCE verifier the service gets is the challenge's.
    let step = |token: &str| {
        let (t, acme, token) = (&t, &acme, token.to_string());
        async move { t.json(acme, "POST", &format!("/signing/{token}/provider/start"), None, Some(json!({}))).await.unwrap().1 }
    };
    let back = |state: &str| {
        let (t, acme, state) = (&t, &acme, state.to_string());
        async move {
            let r = t.site(acme, "GET", &format!("/provider/return?state={state}&code=c-1"), None, vec![]).await.unwrap();
            assert_eq!(r.status, 302);
            r.headers.iter().find(|(k, _)| k == "location").unwrap().1.clone()
        }
    };
    // Someone else's certificate at the same service (a forwarded link): refused, on the trail with what the service said,
    // and nothing is recorded on Ana.
    acting_for(&seen, &authority, "Eve Other", "eve@else.test");
    let eve = back(&param(step(&ana).await["redirect"].as_str().unwrap(), "state")).await;
    assert!(eve.ends_with("provider=refused"), "another person's certificate: {eve}");
    assert!(details(id, "Provider Refused").await.contains("eve@else.test"), "{}", details(id, "Provider Refused").await);
    assert!(signer_row(&t.get(&asha, "SignRequest", id).await, "Ana")["certificate_subject"].is_null(), "nothing recorded for the wrong person");
    acting_for(&seen, &authority, "Ana Alves", "ANA@client.test");
    let first = step(&ana).await;
    let url = first["redirect"].as_str().unwrap().to_string();
    assert!(url.starts_with(&base), "the service's own host: {url}");
    let state = param(&url, "state");
    assert!(back(&state).await.ends_with("provider=done"));
    let verifier = seen.lock().unwrap().verifiers.last().cloned().unwrap();
    assert_eq!(URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())), param(&url, "code_challenge"), "PKCE: the verifier matches the challenge");
    let r = t.get(&asha, "SignRequest", id).await;
    let ana_row = signer_row(&r, "Ana");
    assert!(ana_row["certificate_subject"].as_str().unwrap().contains("Ana Alves"), "{ana_row:?}");
    assert_eq!((ana_row["provider_reference"].clone(), ana_row["assurance"].clone()), (json!("cred-1"), json!("qualified")));
    assert_eq!(t.count(&acme, id, "Identity Verified").await, 1);
    assert!(back(&state).await.ends_with("provider=done"), "a repeated phase 1 changes nothing");
    assert_eq!(t.count(&acme, id, "Identity Verified").await, 1);

    // Phase 2: the prepared revision's hash goes to the service, the signature comes back and is checked.
    let second = step(&ana).await;
    assert_eq!(second["phase"], json!(2));
    let url = second["redirect"].as_str().unwrap().to_string();
    assert_eq!(param(&url, "credentialID"), "cred-1");
    // A deterministic race: the return queues on the request's lock, held here until it is seen blocked, and meanwhile the
    // prepared revision is replaced (as a second start would). Under the lock the return finds another revision: nothing is applied.
    let signers = ferrum_kernel::ddl::q(&acme.admin.schema.entity("SignRequest").unwrap().children["signers"].table);
    let replace = format!("update {signers} set pending_digest = 'replaced' where tenant_id = $1 and parent_id = $2 and pending_file is not null");
    let mut hold = t.k.db.tenant_tx(acme.id).await.unwrap();
    let pid: i32 = sqlx::query_scalar("select pg_backend_pid()").fetch_one(&mut *hold).await.unwrap();
    sqlx::query("select 1 from e_sign_request where tenant_id = $1 and id = $2 for update").bind(acme.id).bind(id).execute(&mut *hold).await.unwrap();
    let swap = async {
        let mut blocked = 0i64;
        for _ in 0..1200 {
            blocked = sqlx::query_scalar("select count(*) from pg_stat_activity where $1 = any(pg_blocking_pids(pid))")
                .bind(pid)
                .fetch_one(&t.k.db.pool)
                .await
                .unwrap();
            if blocked >= 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(blocked, 1, "the return waits on the request's lock");
        sqlx::query(sqlx::AssertSqlSafe(replace)).bind(acme.id).bind(id).execute(&mut *hold).await.unwrap();
        hold.commit().await.unwrap();
    };
    let (raced, ()) = tokio::join!(back(&param(&url, "state")), swap);
    assert!(raced.ends_with("provider=expired"), "a replaced revision is not signed: {raced}");
    assert_ne!(signer_row(&t.get(&asha, "SignRequest", id).await, "Ana")["status"], json!("Signed"));
    let state2 = param(step(&ana).await["redirect"].as_str().unwrap(), "state");
    assert!(back(&state2).await.ends_with("provider=done"));
    let r = t.get(&asha, "SignRequest", id).await;
    assert_eq!((signer_row(&r, "Ana")["status"].clone(), r["status"].clone()), (json!("Signed"), json!("In Progress")));
    assert!(details(id, "Signed").await.contains("signed digitally through qtsp"), "{}", details(id, "Signed").await);
    // A replayed return does nothing: no second signature is asked or recorded.
    let asked = seen.lock().unwrap().signed;
    assert!(back(&state2).await.ends_with("provider=expired"));
    let signed_now = seen.lock().unwrap().signed;
    assert_eq!((signed_now, t.count(&acme, id, "Signed").await), (asked, 1));

    // Ben: a prepared revision left too long is refused, and upkeep forgets it; started again, it completes the request.
    // Ben's turn now: his link, given to the sender again (no mail goes out here).
    let ben = token_of(t.action(&asha, id, "resend", json!({"signer": "Ben"})).await["resent"][0]["url"].as_str().unwrap());
    acting_for(&seen, &authority, "Ben Berg", "ben@client.test");
    back(&param(step(&ben).await["redirect"].as_str().unwrap(), "state")).await;
    let stale = param(step(&ben).await["redirect"].as_str().unwrap(), "state");
    t.sql(
        &acme,
        &format!("update {signers} set pending_until = now() - interval '1 minute' where tenant_id = $1 and parent_id = $2 and pending_file is not null"),
        id,
    )
    .await
    .unwrap();
    assert!(back(&stale).await.ends_with("provider=expired"));
    assert_ne!(signer_row(&t.get(&asha, "SignRequest", id).await, "Ben")["status"], json!("Signed"), "a stale revision signs nothing");
    t.maintenance(&acme).await;
    assert!(signer_row(&t.get(&asha, "SignRequest", id).await, "Ben")["pending_file"].is_null(), "upkeep forgot the stale revision");
    assert!(back(&param(step(&ben).await["redirect"].as_str().unwrap(), "state")).await.ends_with("provider=done"));
    let r = t.get(&asha, "SignRequest", id).await;
    assert_eq!(r["status"], json!("Completed"), "{}", r["seal_error"]);
    assert!(r["certificate_document"].is_string() && r["certificate_sha256"].is_string());
    let verdict = t.action(&asha, id, "verify", json!({})).await;
    assert_eq!(
        (verdict["valid"].clone(), verdict["seal"]["valid"].clone(), verdict["certificate"]["ok"].clone()),
        (json!(true), json!(true), json!(true)),
        "{verdict}"
    );
    assert!(verdict["seal"]["subject"].as_str().unwrap().contains("Ben Berg"), "the last signature is the signer's own: {verdict}");

    // Identity only: a signer whose check is Provider signs as usual once the identity provider confirmed them.
    let plain = {
        let d = json!({"title": "Identity", "document": t.upload(&asha, "i.pdf", &pdf).await, "verify_identity": "Provider", "identity_provider": "idp",
            "signers": [{"role": "Ivy", "name": "Ivy", "email": "ivy@client.test"}], "fields": [field("Ivy", "Signature", "I", 1, 72, 600, 200, 50)]});
        uid(&t.k.insert(&asha, "SignRequest", obj(d)).await.unwrap())
    };
    let sent = t.action(&asha, plain, "send", json!({})).await;
    let ivy = token_of(sent["signers"][0]["url"].as_str().unwrap());
    refused(t.sign(&acme, &ivy, None, json!({"consent": true, "signature": {"text": "Ivy"}})).await, "forbidden");
    acting_for(&seen, &authority, "Ivy", "ivy@client.test");
    assert!(back(&param(step(&ivy).await["redirect"].as_str().unwrap(), "state")).await.ends_with("provider=done"));
    assert!(details(plain, "Identity Verified").await.contains("Ivy Identity"));
    let (status, _) = t.sign(&acme, &ivy, None, json!({"consent": true, "signature": {"text": "Ivy"}})).await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(t.get(&asha, "SignRequest", plain).await["status"], json!("Completed"));
}

/// The stand-in trust service and identity provider, saved as the workspace's connections `qtsp` (its trust anchor a test
/// authority, marked qualified) and `idp`; and that authority, to issue signers' certificates.
async fn providers(t: &T, acme: &Tenant) -> (Arc<Mutex<Seen>>, (String, String), String) {
    let authority = ferrum_app_sign::made_authority();
    let (base, seen) = stand_in().await;
    t.k.save_connection_def(&acme.admin, None, &provider_connection("qtsp", &base, "signing", &authority.1)).await.expect("the trust service");
    t.k.save_connection_def(&acme.admin, None, &provider_connection("idp", &base, "identity", &authority.1)).await.expect("the identity provider");
    (seen, authority, base)
}

/// A signer at the stand-in trust service: a key, a certificate the authority issued naming their e-mail address.
struct Person {
    key: p256::ecdsa::SigningKey,
    cert: Vec<u8>,
    email: String,
}

fn person(authority: &(String, String), name: &str, email: &str) -> Person {
    use p256::pkcs8::DecodePrivateKey;
    use x509_cert::der::{DecodePem, Encode};
    let (key, cert) = ferrum_app_sign::made_signer(authority, name, email);
    Person {
        key: p256::ecdsa::SigningKey::from_pkcs8_pem(&key).unwrap(),
        cert: x509_cert::Certificate::from_pem(cert.as_bytes()).unwrap().to_der().unwrap(),
        email: email.to_string(),
    }
}

/// The stand-in services act for `p` from now on: its certificate and key, its e-mail address confirmed.
fn act(seen: &Arc<Mutex<Seen>>, p: &Person) {
    let mut s = seen.lock().unwrap();
    (s.key, s.cert, s.email) = (Some(p.key.clone()), p.cert.clone(), p.email.clone());
}

fn acting_for(seen: &Arc<Mutex<Seen>>, authority: &(String, String), name: &str, email: &str) {
    act(seen, &person(authority, name, email));
}

/// One round with the signer's provider: the step starts, the provider sends the browser back with a code; where it lands.
async fn provider_round(t: &T, acme: &Tenant, token: &str) -> String {
    let (_, step) = t.json(acme, "POST", &format!("/signing/{token}/provider/start"), None, Some(json!({}))).await.unwrap();
    let state = param(step["redirect"].as_str().unwrap(), "state");
    let r = t.site(acme, "GET", &format!("/provider/return?state={state}&code=c-1"), None, vec![]).await.unwrap();
    assert_eq!(r.status, 302);
    r.headers.iter().find(|(k, _)| k == "location").unwrap().1.clone()
}

/// The details of a request's events of one kind, joined.
async fn event_details(t: &T, acme: &Tenant, request: Uuid, event: &str) -> String {
    let mut tx = t.k.db.tenant_tx(acme.id).await.unwrap();
    let v: Vec<Option<String>> = sqlx::query_scalar("select details from e_sign_event where tenant_id = $1 and request = $2 and event = $3 order by seq")
        .bind(acme.id)
        .bind(request)
        .bind(event)
        .fetch_all(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    v.into_iter().flatten().collect::<Vec<_>>().join(" | ")
}

#[test]
fn a_provider_signature_that_does_not_verify_is_refused() {
    run(forged_signature());
}

/// S11-G6: a signature the service returns that does not verify with the signer's certificate is refused before anything is
/// applied, on the trail; started again with a good one, the signer signs.
async fn forged_signature() {
    let t = boot(KernelSettings { webhooks_allow_private: true, ..Default::default() }).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let (seen, authority, _) = providers(&t, &acme).await;
    let d = json!({"title": "Forged", "document": t.upload(&asha, "f.pdf", &contract_pdf("Forged")).await, "signature_level": "Qualified",
        "signing_provider": "qtsp", "signers": [{"role": "Ana", "name": "Ana Alves", "email": "ana@client.test", "signing_order": 1}],
        "fields": [field("Ana", "Signature", "A", 1, 72, 600, 200, 50)]});
    let id = uid(&t.k.insert(&asha, "SignRequest", obj(d)).await.unwrap());
    let sent = t.action(&asha, id, "send", json!({})).await;
    let ana = token_of(sent["signers"][0]["url"].as_str().unwrap());
    // A certificate that does not chain to the connection's trust anchor (another authority) is refused.
    acting_for(&seen, &ferrum_app_sign::made_authority(), "Ana Alves", "ana@client.test");
    assert!(provider_round(&t, &acme, &ana).await.ends_with("provider=refused"), "a certificate off the trust anchors");
    let why = event_details(&t, &acme, id, "Provider Refused").await;
    assert!(why.contains("does not chain to a trust anchor"), "refused by the chain check: {why}");
    assert!(signer_row(&t.get(&asha, "SignRequest", id).await, "Ana")["certificate_subject"].is_null());
    acting_for(&seen, &authority, "Ana Alves", "ana@client.test");
    assert!(provider_round(&t, &acme, &ana).await.ends_with("provider=done"), "phase 1");
    seen.lock().unwrap().forge = true;
    assert!(provider_round(&t, &acme, &ana).await.ends_with("provider=refused"), "a signature that does not verify is refused");
    assert_ne!(signer_row(&t.get(&asha, "SignRequest", id).await, "Ana")["status"], json!("Signed"), "nothing is applied");
    let why = event_details(&t, &acme, id, "Provider Refused").await;
    assert!(why.contains("does not verify with your certificate"), "refused by the check with the certificate: {why}");
    seen.lock().unwrap().forge = false;
    assert!(provider_round(&t, &acme, &ana).await.ends_with("provider=done"), "started again, it signs");
    assert_eq!(signer_row(&t.get(&asha, "SignRequest", id).await, "Ana")["status"], json!("Signed"));
}

#[test]
fn a_digital_signature_survives_an_unreachable_authority() {
    run(digital_unstamped());
}

/// sign-L2: the time-stamping authority answers 503 when a digital signer comes back: the signature is embedded without a
/// token, the signer is Signed after ONE signHash at the service, and the trail says it went without a stamp.
async fn digital_unstamped() {
    let t = boot(KernelSettings { webhooks_allow_private: true, ..Default::default() }).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let mira = t.user(&acme, "mira@acme.test", "Mira Chen", &["Sign Manager"]).await;
    let (seen, authority, _) = providers(&t, &acme).await;
    t.k.save_connection_def(&acme.admin, None, &tsa_connection("tsa_down", &stand_in_down().await)).await.expect("the authority out of service");
    let d = json!({"title": "Unstamped", "document": t.upload(&asha, "u.pdf", &contract_pdf("Unstamped")).await, "signature_level": "Qualified",
        "signing_provider": "qtsp", "signers": [{"role": "Ana", "name": "Ana Alves", "email": "ana@client.test", "signing_order": 1}],
        "fields": [field("Ana", "Signature", "A", 1, 72, 600, 200, 50)]});
    let id = uid(&t.k.insert(&asha, "SignRequest", obj(d)).await.unwrap());
    let sent = t.action(&asha, id, "send", json!({})).await;
    let ana = token_of(sent["signers"][0]["url"].as_str().unwrap());
    let settings = uid(&t.list(&mira, "SignSettings", json!({})).await[0]);
    t.k.update(&mira, "SignSettings", settings, obj(json!({"timestamp_connection": "tsa_down"})), None).await.unwrap();
    acting_for(&seen, &authority, "Ana Alves", "ana@client.test");
    assert!(provider_round(&t, &acme, &ana).await.ends_with("provider=done"), "phase 1");
    let back = provider_round(&t, &acme, &ana).await;
    assert!(back.ends_with("provider=done"), "signed although the authority is down: {back}");
    assert_eq!(signer_row(&t.get(&asha, "SignRequest", id).await, "Ana")["status"], json!("Signed"));
    assert_eq!(seen.lock().unwrap().signed, 1, "one signature at the trust service");
    let details = event_details(&t, &acme, id, "Signed").await;
    assert!(details.contains("Signed without a time stamp: the authority was unreachable"), "{details}");
}

#[test]
fn preparing_a_signature_is_limited_per_signer() {
    run(prepare_limited());
}

/// sign-L6: each phase-2 start builds and stores a revision; five in a quarter hour per signer, the sixth is refused, and
/// a quarter hour later it is allowed again.
async fn prepare_limited() {
    let t = boot(KernelSettings { webhooks_allow_private: true, ..Default::default() }).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let (seen, authority, _) = providers(&t, &acme).await;
    let d = json!({"title": "Limited", "document": t.upload(&asha, "l.pdf", &contract_pdf("Limited")).await, "signature_level": "Qualified",
        "signing_provider": "qtsp", "signers": [{"role": "Ana", "name": "Ana Alves", "email": "ana@client.test", "signing_order": 1}],
        "fields": [field("Ana", "Signature", "A", 1, 72, 600, 200, 50)]});
    let id = uid(&t.k.insert(&asha, "SignRequest", obj(d)).await.unwrap());
    let sent = t.action(&asha, id, "send", json!({})).await;
    let ana = token_of(sent["signers"][0]["url"].as_str().unwrap());
    acting_for(&seen, &authority, "Ana Alves", "ana@client.test");
    assert!(provider_round(&t, &acme, &ana).await.ends_with("provider=done"), "phase 1");
    let start = || {
        let (t, acme, path) = (&t, &acme, format!("/signing/{ana}/provider/start"));
        async move { t.json(acme, "POST", &path, None, Some(json!({}))).await }
    };
    for n in 1..=5 {
        let (_, step) = start().await.unwrap_or_else(|e| panic!("start {n}: {e:?}"));
        assert!(step["redirect"].is_string() && step["phase"] == json!(2), "start {n}: {step}");
    }
    let m = refused(start().await, "too many");
    assert!(m.contains("too many attempts to sign: try again in a few minutes"), "{m}");
    let signers = ferrum_kernel::ddl::q(&acme.admin.schema.entity("SignRequest").unwrap().children["signers"].table);
    t.sql(&acme, &format!("update {signers} set pending_window = pending_window - interval '16 minutes' where tenant_id = $1 and parent_id = $2"), id)
        .await
        .unwrap();
    let (_, step) = start().await.expect("a quarter hour later");
    assert!(step["redirect"].is_string(), "{step}");
}

/// sign-matcher: a Qualified request for Ana whose identity number on the request is `number` (none when `None`), sent;
/// the stand-in service acts for a certificate with no e-mail address whose subject carries PNOEE-38001085718. Answers the
/// request, Ana's link and the signers' table.
async fn numbered(t: &T, acme: &Tenant, asha: &Ctx, number: Option<&str>) -> (Uuid, String, String) {
    use p256::pkcs8::DecodePrivateKey;
    use x509_cert::der::{DecodePem, Encode};
    let (seen, authority, _) = providers(t, acme).await;
    let mut ana = json!({"role": "Ana", "name": "Ana Alves", "email": "ana@client.test", "signing_order": 1});
    if let Some(n) = number {
        ana["identity_number"] = json!(n);
    }
    let d = json!({"title": "Numbered", "document": t.upload(asha, "n.pdf", &contract_pdf("Numbered")).await, "signature_level": "Qualified",
        "signing_provider": "qtsp", "signers": [ana], "fields": [field("Ana", "Signature", "A", 1, 72, 600, 200, 50)]});
    let id = uid(&t.k.insert(asha, "SignRequest", obj(d)).await.unwrap());
    let sent = t.action(asha, id, "send", json!({})).await;
    let (key, cert) = ferrum_app_sign::made_numbered_signer(&authority, "Ana Alves", "PNOEE-38001085718");
    act(
        &seen,
        &Person {
            key: p256::ecdsa::SigningKey::from_pkcs8_pem(&key).unwrap(),
            cert: x509_cert::Certificate::from_pem(cert.as_bytes()).unwrap().to_der().unwrap(),
            email: String::new(),
        },
    );
    let signers = ferrum_kernel::ddl::q(&acme.admin.schema.entity("SignRequest").unwrap().children["signers"].table);
    (id, token_of(sent["signers"][0]["url"].as_str().unwrap()), signers)
}

#[test]
fn a_certificate_without_an_address_matches_by_identity_number() {
    run(matched_by_number());
}

/// sign-matcher: the certificate names no e-mail address; its subject's serial number is the identity number the sender
/// gave (written in another case, with a space): Ana is confirmed, and the trail says how.
async fn matched_by_number() {
    let t = boot(KernelSettings { webhooks_allow_private: true, ..Default::default() }).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let (id, ana, _) = numbered(&t, &acme, &asha, Some("pnoee-38001085718 ")).await;
    assert!(provider_round(&t, &acme, &ana).await.ends_with("provider=done"), "phase 1");
    let details = event_details(&t, &acme, id, "Identity Verified").await;
    assert!(details.ends_with("matched by identity number"), "{details}");
}

#[test]
fn another_identity_number_is_refused_and_counted() {
    run(another_number());
}

/// sign-matcher: the certificate carries another identity number than the one the sender gave: refused, on the trail with
/// the number the certificate carries, and counted as a failed attempt.
async fn another_number() {
    let t = boot(KernelSettings { webhooks_allow_private: true, ..Default::default() }).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let (id, ana, signers) = numbered(&t, &acme, &asha, Some("PNOEE-49002124277")).await;
    assert!(provider_round(&t, &acme, &ana).await.ends_with("provider=refused"), "another person's number");
    let why = event_details(&t, &acme, id, "Provider Refused").await;
    assert!(why.contains("confirmed the identity number PNOEE-38001085718, not the person this link was sent to"), "{why}");
    let failed: i64 = t.scalar(&acme, &format!("select coalesce(failed_attempts, 0)::bigint from {signers} where tenant_id = $1 and parent_id = $2"), id).await;
    assert_eq!(failed, 1, "counted towards the lockout");
    assert_eq!(t.count(&acme, id, "Identity Verified").await, 0);
}

#[test]
fn no_number_on_the_signer_never_matches_by_number() {
    run(no_number());
}

/// sign-matcher: without an identity number on the signer, a certificate with a number and no address matches nobody.
async fn no_number() {
    let t = boot(KernelSettings { webhooks_allow_private: true, ..Default::default() }).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let (id, ana, _) = numbered(&t, &acme, &asha, None).await;
    assert!(provider_round(&t, &acme, &ana).await.ends_with("provider=refused"), "no number given, none matches");
    assert_eq!(t.count(&acme, id, "Identity Verified").await, 0);
}

#[test]
fn two_digital_signers_of_one_order_both_end_up_in_the_document() {
    run(same_order());
}

/// S11-G6 review H1: two signers of one order prepare their revisions from the same document; the first to return signs;
/// the second's return, prepared before that signature, applies nothing and they prepare again on the current document.
/// The finished document carries both signatures, each checking over its own revision.
async fn same_order() {
    let t = boot(KernelSettings { webhooks_allow_private: true, ..Default::default() }).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let (seen, authority, _) = providers(&t, &acme).await;
    let d = json!({"title": "Both", "document": t.upload(&asha, "b.pdf", &contract_pdf("Both")).await, "signature_level": "Qualified",
        "signing_provider": "qtsp",
        "signers": [{"role": "Ana", "name": "Ana Alves", "email": "ana@client.test", "signing_order": 1},
                    {"role": "Ben", "name": "Ben Berg", "email": "ben@client.test", "signing_order": 1}],
        "fields": [field("Ana", "Signature", "A", 1, 72, 600, 200, 50), field("Ben", "Signature", "B", 1, 320, 600, 200, 50)]});
    let id = uid(&t.k.insert(&asha, "SignRequest", obj(d)).await.unwrap());
    let sent = t.action(&asha, id, "send", json!({})).await;
    let link = |role: &str| token_of(sent["signers"].as_array().unwrap().iter().find(|l| l["role"] == json!(role)).unwrap()["url"].as_str().unwrap());
    let (ana, ben) = (link("Ana"), link("Ben"));
    let (ana_p, ben_p) = (person(&authority, "Ana Alves", "ana@client.test"), person(&authority, "Ben Berg", "ben@client.test"));
    let step = |token: &str| {
        let (t, acme, token) = (&t, &acme, token.to_string());
        async move {
            param(
                t.json(acme, "POST", &format!("/signing/{token}/provider/start"), None, Some(json!({}))).await.unwrap().1["redirect"].as_str().unwrap(),
                "state",
            )
        }
    };
    let back = |state: String| {
        let (t, acme) = (&t, &acme);
        async move {
            let r = t.site(acme, "GET", &format!("/provider/return?state={state}&code=c-1"), None, vec![]).await.unwrap();
            r.headers.iter().find(|(k, _)| k == "location").unwrap().1.clone()
        }
    };
    act(&seen, &ana_p);
    assert!(back(step(&ana).await).await.ends_with("provider=done"), "Ana's certificate");
    act(&seen, &ben_p);
    assert!(back(step(&ben).await).await.ends_with("provider=done"), "Ben's certificate");
    // Both prepare from the original; Ana returns first.
    act(&seen, &ana_p);
    let ana_state = step(&ana).await;
    act(&seen, &ben_p);
    let ben_state = step(&ben).await;
    act(&seen, &ana_p);
    assert!(back(ana_state).await.ends_with("provider=done"));
    act(&seen, &ben_p);
    let late = back(ben_state).await;
    assert!(late.ends_with("provider=expired"), "Ben's revision was made before Ana's signature: {late}");
    let r = t.get(&asha, "SignRequest", id).await;
    assert_ne!(signer_row(&r, "Ben")["status"], json!("Signed"), "nothing applied for Ben");
    assert_eq!(r["status"], json!("In Progress"));
    // Ben prepares again, on the document Ana signed.
    assert!(back(step(&ben).await).await.ends_with("provider=done"));
    let r = t.get(&asha, "SignRequest", id).await;
    assert_eq!(r["status"], json!("Completed"), "{}", r["seal_error"]);
    let file: Uuid = r["sealed_document"].as_str().unwrap()[7..].parse().unwrap();
    let bytes = t.k.read_file(&t.sys(&acme), file).await.unwrap().2;
    let signatures = ferrum_app_sign::signatures_in(&bytes);
    assert_eq!(signatures.len(), 2, "both signatures are in the document: {signatures:?}");
    assert!(signatures.iter().all(|(valid, _)| *valid), "each checks over its revision: {signatures:?}");
    let names: Vec<String> = signatures.iter().map(|(_, s)| s.clone().unwrap_or_default()).collect();
    assert!(names[0].contains("Ana Alves") && names[1].contains("Ben Berg"), "{names:?}");
}

#[test]
fn a_provider_return_needs_the_workspaces_state_and_refusals_lock_the_step() {
    run(provider_returns());
}

/// S11-G6: a return from a provider is taken only with a state the workspace made for that signer (one changed bit finds
/// nothing); the provider's refusals count towards the signer's lockout as wrong codes do, and a locked signer cannot start
/// the step.
async fn provider_returns() {
    let t = boot(KernelSettings { webhooks_allow_private: true, ..Default::default() }).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let (seen, _, _) = providers(&t, &acme).await;
    seen.lock().unwrap().email = "iris@client.test".into();
    let d = json!({"title": "Returns", "document": t.upload(&asha, "r.pdf", &contract_pdf("Returns")).await, "verify_identity": "Provider",
        "identity_provider": "idp", "allow_reassign": true, "signers": [{"role": "Iris", "name": "Iris", "email": "iris@client.test"}],
        "fields": [field("Iris", "Signature", "I", 1, 72, 600, 200, 50)]});
    let id = uid(&t.k.insert(&asha, "SignRequest", obj(d)).await.unwrap());
    let sent = t.action(&asha, id, "send", json!({})).await;
    let iris = token_of(sent["signers"][0]["url"].as_str().unwrap());
    let start = || {
        let (t, acme, path) = (&t, &acme, format!("/signing/{iris}/provider/start"));
        async move { t.json(acme, "POST", &path, None, Some(json!({}))).await }
    };
    let return_to = |query: String| {
        let (t, acme) = (&t, &acme);
        async move { t.site(acme, "GET", &format!("/provider/return?{query}"), None, vec![]).await }
    };

    // A state one bit off is not the workspace's: nothing is found and nobody is confirmed.
    let state = param(start().await.unwrap().1["redirect"].as_str().unwrap(), "state");
    let mut forged = URL_SAFE_NO_PAD.decode(&state).unwrap();
    *forged.last_mut().unwrap() ^= 1;
    refused(return_to(format!("state={}&code=c-1", URL_SAFE_NO_PAD.encode(&forged))).await.map(|r| r.status), "not found");
    assert_eq!(t.count(&acme, id, "Identity Verified").await, 0, "a forged state confirms nobody");

    // Turning back at the provider is on the trail but is no failed attempt; an address the provider does not say it verified
    // (left out, or false as text) is refused as another person is, and five of those (signing::MAX_ATTEMPTS) lock the step.
    let state = param(start().await.unwrap().1["redirect"].as_str().unwrap(), "state");
    let r = return_to(format!("state={state}&error=access_denied")).await.unwrap();
    assert!(r.headers.iter().any(|(k, v)| k == "location" && v.ends_with("provider=refused")));
    for unverified in [Value::Null, json!("false")] {
        seen.lock().unwrap().verified_as = Some(unverified.clone());
        assert!(provider_round(&t, &acme, &iris).await.ends_with("provider=refused"), "the signer's address, not verified ({unverified})");
    }
    seen.lock().unwrap().verified_as = None;
    seen.lock().unwrap().email = "eve@else.test".into();
    for _ in 0..2 {
        assert!(provider_round(&t, &acme, &iris).await.ends_with("provider=refused"), "another person");
    }
    start().await.expect("one turning back and four refusals do not lock the step");
    assert_eq!(t.count(&acme, id, "Identity Verified").await, 0, "an unverified address confirms nobody");
    assert!(provider_round(&t, &acme, &iris).await.ends_with("provider=refused"));
    assert_eq!(t.count(&acme, id, "Provider Refused").await, 6);
    assert_eq!(t.count(&acme, id, "Identity Verified").await, 0, "nobody else is confirmed");
    let m = refused(start().await, "too many");
    assert!(m.contains("too many failed attempts"), "a locked signer cannot start the step: {m}");
    let signers = ferrum_kernel::ddl::q(&acme.admin.schema.entity("SignRequest").unwrap().children["signers"].table);
    t.sql(&acme, &format!("update {signers} set failed_attempts = 0, locked_until = null where tenant_id = $1 and parent_id = $2"), id).await.unwrap();

    // Handed over during the step: the state the person before started with counts no more, even when the provider confirms
    // the new signer's address.
    let old = param(start().await.unwrap().1["redirect"].as_str().unwrap(), "state");
    let handover = json!({"name": "Rex", "email": "rex@client.test", "reason": "Iris is away"});
    let (_, moved) = t.json(&acme, "POST", &format!("/signing/{iris}/reassign"), None, Some(handover)).await.unwrap();
    assert_eq!(moved["reassigned"], json!(true));
    seen.lock().unwrap().email = "rex@client.test".into();
    refused(return_to(format!("state={old}&code=c-1")).await.map(|r| r.status), "not found");
    assert_eq!(t.count(&acme, id, "Identity Verified").await, 0, "the step before the handover confirms nobody");
}

#[test]
fn a_typed_devanagari_signature_is_stamped_as_an_image_and_kept_as_text() {
    run(any_script());
}

/// SGN-14, as decided after the batch's review (M3): a typed signature the PDF's fonts cannot show arrives with the
/// browser's drawing of it: the drawing is stamped, the text is kept (signer, trail), and the trail says the browser drew
/// it. A field's value never takes a drawing: it is stamped as typed, and a body that sends one is refused. A drawing of a
/// mark the fonts show is ignored. (sign-font: a value the fonts cannot show is printed by the server's PDF service.)
async fn any_script() {
    let url = std::env::var("FERRUM_SIGN_TEST_DATABASE_URL").unwrap_or_else(|_| "postgres://ferrum:ferrum@localhost:5432/ferrum_sign_test".into());
    let (base, seen) = pdf_service(sqlx::PgPool::connect(&url).await.expect("the stand-in's connection")).await;
    seen.lock().unwrap().answer = Some(page_pdf(200, 20));
    let t = boot(KernelSettings { pdf_url: Some(base), ..Default::default() }).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let pdf = contract_pdf("Scripts");
    let request = |who: &str| {
        let (t, asha, pdf, who) = (&t, &asha, pdf.clone(), who.to_string());
        async move {
            let d = json!({"title": "Scripts", "document": t.upload(asha, "s.pdf", &pdf).await,
                "signers": [{"role": "Client", "name": who, "email": "client@client.test"}],
                "fields": [field("Client", "Signature", "S", 1, 72, 600, 200, 50), field("Client", "Name", "N", 1, 72, 660, 200, 20),
                           json!({"role": "Client", "field_type": "Text", "label": "Greeting", "page": 1, "x": 72, "y": 700, "width": 200, "height": 20, "required": false})]});
            let id = uid(&t.k.insert(asha, "SignRequest", obj(d)).await.unwrap());
            let sent = t.action(asha, id, "send", json!({})).await;
            (id, token_of(sent["signers"][0]["url"].as_str().unwrap()))
        }
    };
    // What is kept on the signer's hidden columns: the mark's image and text.
    let signers = ferrum_kernel::ddl::q(&acme.admin.schema.entity("SignRequest").unwrap().children["signers"].table);
    let kept = |id: Uuid| {
        let (t, acme, signers) = (&t, &acme, signers.clone());
        async move {
            let mut tx = t.k.db.tenant_tx(acme.id).await.unwrap();
            let (text, image): (Option<String>, bool) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "select signature_text, signature_image is not null from {signers} where tenant_id = $1 and parent_id = $2"
            )))
            .bind(acme.id)
            .bind(id)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
            tx.commit().await.unwrap();
            (json!(text), image, t.get(&t.sys(acme), "SignRequest", id).await["status"].clone())
        }
    };
    let (id, token) = request("राम शर्मा").await;
    let greeting = field_id(&t.get(&asha, "SignRequest", id).await, "Greeting");
    let name = field_id(&t.get(&asha, "SignRequest", id).await, "N");
    let drawn_values = json!({"consent": true, "signature": {"text": "राम", "image": drawn(240, 60)}, "values": {greeting.clone(): "नमस्ते"},
        "images": {name: drawn(200, 20)}});
    let m = refused(t.sign(&acme, &token, None, drawn_values).await, "invalid");
    assert!(m.contains("only your signature and initials may be drawn"), "a value never takes a drawing: {m}");
    let body = json!({"consent": true, "signature": {"text": "राम", "image": drawn(240, 60)}, "values": {greeting.clone(): "नमस्ते"}});
    let (status, done) = t.sign(&acme, &token, None, body).await.unwrap();
    assert_eq!(status, 200, "{done}");
    assert_eq!(kept(id).await, (json!("राम"), true, json!("Completed")), "the text is kept and the drawing stamped");
    let r = t.get(&asha, "SignRequest", id).await;
    assert_eq!(r["fields"].as_array().unwrap().iter().find(|f| f["label"] == json!("Greeting")).unwrap()["value"], json!("नमस्ते"));
    let trail = event_details(&t, &acme, id, "Signed").await;
    assert!(trail.contains("drawn by the signer's browser"), "{trail}");

    let (id, token) = request("Ram Sharma").await;
    let greeting = field_id(&t.get(&asha, "SignRequest", id).await, "Greeting");
    let body = json!({"consent": true, "signature": {"text": "Ram", "image": drawn(240, 60)}, "values": {greeting.clone(): "Hello"}});
    t.sign(&acme, &token, None, body).await.unwrap();
    assert_eq!(kept(id).await, (json!("Ram"), false, json!("Completed")), "a drawing of a mark the fonts show is ignored");
}

// ───────────────────────────── S11-G5: the time-stamping authority ─────────────────────────────

#[derive(der::Sequence)]
struct TsImprint {
    algorithm: x509_cert::spki::AlgorithmIdentifierOwned,
    digest: der::asn1::OctetString,
}

#[derive(der::Sequence)]
struct TsReq {
    version: u8,
    imprint: TsImprint,
    nonce: der::asn1::Int,
    cert_req: bool,
}

#[derive(der::Sequence)]
struct TstInfo {
    version: u8,
    policy: der::asn1::ObjectIdentifier,
    imprint: TsImprint,
    serial: der::asn1::Int,
    gen_time: der::asn1::GeneralizedTime,
    #[asn1(optional = "true")]
    nonce: Option<der::asn1::Int>,
}

/// One DER element: its tag, its length in the shortest form, its content.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let n = content.len();
    let mut out = vec![tag];
    match n {
        0..=127 => out.push(n as u8),
        128..=255 => out.extend([0x81, n as u8]),
        _ => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(content);
    out
}

/// The time every stand-in stamp states.
const STAMPED_AT: u64 = 1_800_000_000;

/// An RFC 3161 authority standing in: it grants a token for the digest and nonce it is asked, at [`STAMPED_AT`].
async fn stand_in_tsa() -> String {
    use der::{Decode, Encode};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            let body = loop {
                let n = sock.read(&mut chunk).await.unwrap_or(0);
                if n == 0 {
                    break Vec::new();
                }
                buf.extend_from_slice(&chunk[..n]);
                let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else { continue };
                let head = String::from_utf8_lossy(&buf[..end]).to_lowercase();
                let len: usize =
                    head.lines().find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().to_string())).and_then(|v| v.parse().ok()).unwrap_or(0);
                if buf.len() >= end + 4 + len {
                    break buf[end + 4..end + 4 + len].to_vec();
                }
            };
            let Ok(req) = TsReq::from_der(&body) else { continue };
            let info = TstInfo {
                version: 1,
                policy: der::asn1::ObjectIdentifier::new_unwrap("1.2.3.4"),
                imprint: req.imprint,
                serial: der::asn1::Int::new(&[1]).unwrap(),
                gen_time: der::asn1::GeneralizedTime::from_unix_duration(std::time::Duration::from_secs(STAMPED_AT)).unwrap(),
                nonce: Some(req.nonce),
            };
            let econtent = der::asn1::OctetString::new(info.to_der().unwrap()).unwrap().to_der().unwrap();
            let ts_info_type = [0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x04];
            let encap = tlv(0x30, &[ts_info_type.to_vec(), tlv(0xa0, &econtent)].concat());
            let signed = tlv(0x30, &[vec![0x02, 0x01, 0x03, 0x31, 0x00], encap].concat());
            let signed_data_type = [0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
            let token = tlv(0x30, &[signed_data_type.to_vec(), tlv(0xa0, &signed)].concat());
            let answer = tlv(0x30, &[vec![0x30, 0x03, 0x02, 0x01, 0x00], token].concat());
            let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/timestamp-reply\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", answer.len());
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(&answer).await;
        }
    });
    format!("http://{addr}")
}

#[test]
fn a_tsa_answer_is_kept_in_the_signature() {
    run(time_stamped());
}

/// S11-G5: with a time-stamping authority, the seal carries its stamp (the verify names its time). What happens when the
/// authority cannot be reached is in the sign-L1 tests below.
async fn time_stamped() {
    let t = boot(KernelSettings { webhooks_allow_private: true, ..Default::default() }).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let mira = t.user(&acme, "mira@acme.test", "Mira Chen", &["Sign Manager"]).await;
    let base = stand_in_tsa().await;
    t.k.save_connection_def(&acme.admin, None, &tsa_connection("tsa", &base)).await.expect("the authority");
    let pdf = contract_pdf("Stamped");
    let body = json!({"consent": true, "signature": {"text": "Cleo Client"}});
    // Sending makes the settings row; then the authority is chosen.
    let (first, token) = t.one_signer_request(&asha, "Stamped", &pdf).await;
    let settings = uid(&t.list(&mira, "SignSettings", json!({})).await[0]);
    t.k.update(&mira, "SignSettings", settings, obj(json!({"timestamp_connection": "tsa"})), None).await.unwrap();
    t.sign(&acme, &token, None, body).await.unwrap();
    let verdict = t.action(&asha, first, "verify", json!({})).await;
    assert_eq!((verdict["valid"].clone(), verdict["seal"]["timestamp"].clone()), (json!(true), json!(STAMPED_AT)), "{verdict}");
}

/// A connection to an RFC 3161 authority at `base`, as a copy of the Sign Timestamp template would be.
fn tsa_connection(name: &str, base: &str) -> ferrum_kernel::connections::ConnectionInput {
    serde_json::from_value(json!({"name": name, "label": name, "enabled": true, "description": {
        "base": base, "apps": ["sign"], "operations": {"stamp": {"method": "POST", "path": "/",
            "body": {"file": "{{ inputs.request_file }}", "content_type": "application/timestamp-query", "max_bytes": 4096},
            "result": {"token_file": {"file": {"max_bytes": 65536}}}, "inputs": ["request_file"], "changes": false}}}}))
    .unwrap()
}

/// An authority out of service: every request is answered 503.
async fn stand_in_down() -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut chunk = [0u8; 8192];
            let _ = sock.read(&mut chunk).await;
            let _ = sock.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        }
    });
    format!("http://{addr}")
}

/// Every text run on the pages of a request's sealed PDF, decoded and joined by spaces (the certificate wraps its lines
/// between words, so a sentence reads whole).
async fn sealed_text(t: &T, ctx: &Ctx, request: Uuid) -> String {
    let doc = t.get(ctx, "SignRequest", request).await;
    let file: Uuid = doc["sealed_document"].as_str().expect("a sealed PDF")[7..].parse().unwrap();
    let (_, _, bytes) = t.k.read_file(ctx, file).await.unwrap();
    let pdf = lopdf::Document::load_mem(&bytes).unwrap();
    let mut out = Vec::new();
    for (_, page) in pdf.get_pages() {
        let content = String::from_utf8_lossy(&pdf.get_page_content(page)).to_string();
        for part in content.split('<').skip(1) {
            if let Some((hex, rest)) = part.split_once('>')
                && rest.trim_start().starts_with("Tj")
                && let Ok(b) = hex::decode(hex)
            {
                out.push(String::from_utf8_lossy(&b).to_string());
            }
        }
    }
    out.join(" ")
}

/// sign-L1's setting: the workspace's seal asks `tsa_down` (503 to everything), `tsa` (answering) is beside it; one request
/// is signed and its seal waits, the signature and the request's last change moved `hours` back.
async fn waiting_seal(hours: i64) -> (T, Tenant, Ctx, Ctx, Uuid, Uuid) {
    let t = boot(KernelSettings { webhooks_allow_private: true, ..Default::default() }).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let mira = t.user(&acme, "mira@acme.test", "Mira Chen", &["Sign Manager"]).await;
    let (up, down) = (stand_in_tsa().await, stand_in_down().await);
    t.k.save_connection_def(&acme.admin, None, &tsa_connection("tsa", &up)).await.expect("the authority");
    t.k.save_connection_def(&acme.admin, None, &tsa_connection("tsa_down", &down)).await.expect("the authority out of service");
    let (id, token) = t.one_signer_request(&asha, "Late", &contract_pdf("Late")).await;
    let settings = uid(&t.list(&mira, "SignSettings", json!({})).await[0]);
    t.k.update(&mira, "SignSettings", settings, obj(json!({"timestamp_connection": "tsa_down"})), None).await.unwrap();
    t.sign(&acme, &token, None, json!({"consent": true, "signature": {"text": "Cleo Client"}})).await.unwrap();
    let r = t.get(&asha, "SignRequest", id).await;
    assert!(r["status"] == json!("In Progress") && r["sealed_document"].is_null(), "not sealed while the authority answers 503: {r:?}");
    let signers = ferrum_kernel::ddl::q(&acme.admin.schema.entity("SignRequest").unwrap().children["signers"].table);
    t.sql(&acme, &format!("update {signers} set signed_at = now() - make_interval(hours => {hours}) where tenant_id = $1 and parent_id = $2"), id)
        .await
        .unwrap();
    t.sql(&acme, &format!("update e_sign_request set updated_at = now() - make_interval(hours => {hours}) where tenant_id = $1 and id = $2"), id)
        .await
        .unwrap();
    (t, acme, asha, mira, settings, id)
}

#[test]
fn a_late_seal_still_takes_a_time_stamp_when_the_authority_answers() {
    run(late_seal_stamped());
}

/// sign-L1: a day after the last signature the authority is still asked; when it answers, the seal carries its stamp.
async fn late_seal_stamped() {
    let (t, acme, asha, mira, settings, id) = waiting_seal(25).await;
    t.k.update(&mira, "SignSettings", settings, obj(json!({"timestamp_connection": "tsa"})), None).await.unwrap();
    t.maintenance(&acme).await;
    let verdict = t.action(&asha, id, "verify", json!({})).await;
    assert_eq!(
        (verdict["status"].clone(), verdict["valid"].clone(), verdict["seal"]["timestamp"].clone()),
        (json!("Completed"), json!(true), json!(STAMPED_AT)),
        "late, the seal still holds the authority's token: {verdict}"
    );
    let text = sealed_text(&t, &asha, id).await;
    assert!(text.contains("time-stamped by a time-stamping authority"), "{text}");
    assert!(!event_details(&t, &acme, id, "Completed").await.contains("Sealed without a time stamp"));
}

#[test]
fn an_unreachable_authority_after_a_day_seals_without_a_stamp_and_says_so() {
    run(unreachable_after_a_day());
}

/// sign-L1: unreachable (503) a day after the last signature: sealed without a stamp, and the certificate and the
/// Completed event say why.
async fn unreachable_after_a_day() {
    let (t, acme, asha, _, _, id) = waiting_seal(25).await;
    t.maintenance(&acme).await;
    let verdict = t.action(&asha, id, "verify", json!({})).await;
    assert_eq!(
        (verdict["status"].clone(), verdict["valid"].clone(), verdict["seal"]["valid"].clone(), verdict["seal"]["timestamp"].clone()),
        (json!("Completed"), json!(true), json!(true), Value::Null),
        "{verdict}"
    );
    let text = sealed_text(&t, &asha, id).await;
    assert!(text.contains("not time-stamped: the time-stamping authority was unreachable for a day"), "{text}");
    let details = event_details(&t, &acme, id, "Completed").await;
    assert!(details.contains("Sealed without a time stamp: the authority was unreachable"), "{details}");
}

#[test]
fn an_unreachable_authority_within_the_day_leaves_the_request_unsealed() {
    run(unreachable_within_the_day());
}

/// sign-L1: unreachable an hour after the last signature: the seal fails and waits for upkeep to try again.
async fn unreachable_within_the_day() {
    let (t, acme, asha, _, _, id) = waiting_seal(1).await;
    let outcome = ferrum_app_sign::maintenance(&t.k, acme.id).await;
    assert!(matches!(outcome, Err(Error::Unavailable(_))), "the seal is not made: {outcome:?}");
    let r = t.get(&asha, "SignRequest", id).await;
    assert!(r["status"] == json!("In Progress") && r["sealed_document"].is_null() && r["seal_error"].is_string(), "{r:?}");
}

/// An authority that answers, but never a time stamp (a refusal with no token).
async fn stand_in_wrong() -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut chunk = [0u8; 8192];
            let _ = sock.read(&mut chunk).await;
            let body = b"\x30\x03\x02\x01\x02";
            let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/timestamp-reply\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            let _ = sock.write_all(head.as_bytes()).await;
            let _ = sock.write_all(body).await;
        }
    });
    format!("http://{addr}")
}

#[test]
fn a_wrong_stamp_on_a_digital_signature_waits_and_is_not_the_signers_failure() {
    run(digital_wrong_stamp());
}

/// review Low-4: the authority answers wrongly when a digital signer comes back: nothing is applied, the return answers
/// `later` (not counted towards the lockout), and the next start waits, so no second signature is spent before then.
async fn digital_wrong_stamp() {
    let t = boot(KernelSettings { webhooks_allow_private: true, ..Default::default() }).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let mira = t.user(&acme, "mira@acme.test", "Mira Chen", &["Sign Manager"]).await;
    let (seen, authority, _) = providers(&t, &acme).await;
    t.k.save_connection_def(&acme.admin, None, &tsa_connection("tsa_wrong", &stand_in_wrong().await)).await.expect("the wrong authority");
    let d = json!({"title": "Wrong stamp", "document": t.upload(&asha, "w.pdf", &contract_pdf("Wrong stamp")).await, "signature_level": "Qualified",
        "signing_provider": "qtsp", "signers": [{"role": "Ana", "name": "Ana Alves", "email": "ana@client.test", "signing_order": 1}],
        "fields": [field("Ana", "Signature", "A", 1, 72, 600, 200, 50)]});
    let id = uid(&t.k.insert(&asha, "SignRequest", obj(d)).await.unwrap());
    let sent = t.action(&asha, id, "send", json!({})).await;
    let ana = token_of(sent["signers"][0]["url"].as_str().unwrap());
    let settings = uid(&t.list(&mira, "SignSettings", json!({})).await[0]);
    t.k.update(&mira, "SignSettings", settings, obj(json!({"timestamp_connection": "tsa_wrong"})), None).await.unwrap();
    acting_for(&seen, &authority, "Ana Alves", "ana@client.test");
    assert!(provider_round(&t, &acme, &ana).await.ends_with("provider=done"), "phase 1");
    let back = provider_round(&t, &acme, &ana).await;
    assert!(back.ends_with("provider=later"), "the authority's fault, not the signer's: {back}");
    let row = signer_row(&t.get(&asha, "SignRequest", id).await, "Ana");
    assert!(row["status"] != json!("Signed") && row["failed_attempts"].as_i64().unwrap_or(0) == 0, "nothing applied, nothing counted: {row:?}");
    assert_eq!(seen.lock().unwrap().signed, 1);
    let start = format!("/signing/{ana}/provider/start");
    let m = refused(t.json(&acme, "POST", &start, None, Some(json!({}))).await, "too many");
    assert!(m.contains("try again after"), "{m}");
    assert_eq!(seen.lock().unwrap().signed, 1, "no second signature before the wait is over");
    let signers = ferrum_kernel::ddl::q(&acme.admin.schema.entity("SignRequest").unwrap().children["signers"].table);
    t.sql(&acme, &format!("update {signers} set stamp_wait_until = now() - interval '1 minute' where tenant_id = $1 and parent_id = $2"), id).await.unwrap();
    let (_, step) = t.json(&acme, "POST", &start, None, Some(json!({}))).await.expect("after the wait");
    assert!(step["redirect"].is_string(), "{step}");
}

#[test]
fn a_wrong_answer_from_the_authority_is_not_unreachable() {
    run(wrong_answer_after_a_day());
}

/// review L-f: an authority that answers, but with something that is not a time stamp for this digest, is not
/// "unreachable": a day late, the seal still waits (and says why) instead of going without a stamp.
async fn wrong_answer_after_a_day() {
    let (t, acme, asha, mira, settings, id) = waiting_seal(25).await;
    t.k.save_connection_def(&acme.admin, None, &tsa_connection("tsa_wrong", &stand_in_wrong().await)).await.expect("the wrong authority");
    t.k.update(&mira, "SignSettings", settings, obj(json!({"timestamp_connection": "tsa_wrong"})), None).await.unwrap();
    let outcome = ferrum_app_sign::maintenance(&t.k, acme.id).await;
    assert!(!matches!(outcome, Err(Error::Unavailable(_))), "a wrong answer is not unreachable: {outcome:?}");
    let r = t.get(&asha, "SignRequest", id).await;
    assert!(r["status"] == json!("In Progress") && r["sealed_document"].is_null() && r["seal_error"].is_string(), "never sealed unstamped: {r:?}");
}

#[test]
fn a_missing_time_stamp_connection_never_seals_unstamped() {
    run(missing_connection_after_a_day());
}

/// sign-L1 (the lead's question 2): the settings name a connection that does not exist (the old `time_stamped` half).
/// Only an UNREACHABLE authority falls back after a day; a missing one is any other error: even a day late the seal is
/// not made, the reason is kept for the sender, and upkeep keeps trying until the setting is put right.
async fn missing_connection_after_a_day() {
    let (t, acme, asha, mira, settings, id) = waiting_seal(25).await;
    t.k.update(&mira, "SignSettings", settings, obj(json!({"timestamp_connection": "nowhere"})), None).await.unwrap();
    let outcome = ferrum_app_sign::maintenance(&t.k, acme.id).await;
    assert!(!matches!(outcome, Err(Error::Unavailable(_))), "a missing connection is not an unreachable authority: {outcome:?}");
    let r = t.get(&asha, "SignRequest", id).await;
    assert!(r["status"] == json!("In Progress") && r["sealed_document"].is_null() && r["seal_error"].is_string(), "never sealed unstamped: {r:?}");
    // Put right, the next retry (its wait since the failure over) seals it with the authority's stamp.
    t.k.update(&mira, "SignSettings", settings, obj(json!({"timestamp_connection": "tsa"})), None).await.unwrap();
    t.sql(&acme, "update e_sign_request set updated_at = now() - interval '1 hour' where tenant_id = $1 and id = $2", id).await.unwrap();
    t.maintenance(&acme).await;
    let verdict = t.action(&asha, id, "verify", json!({})).await;
    assert_eq!((verdict["status"].clone(), verdict["seal"]["timestamp"].clone()), (json!("Completed"), json!(STAMPED_AT)), "{verdict}");
}

// ───────────────────────────── S11-G3-office ─────────────────────────────

/// A Word file's bytes: a ZIP's magic, then anything.
fn docx() -> Vec<u8> {
    let mut b = b"PK\x03\x04".to_vec();
    b.extend((0..512u32).map(|i| (i * 7 % 251) as u8));
    b
}

/// A request for Cleo with `terms.docx` as its document: sent as it is made (`queued`), or a person's draft with a
/// Signature box.
async fn office_request(t: &T, sender: &Ctx, queued: bool) -> Uuid {
    let mut d = json!({"title": "Terms", "document": t.upload(sender, "terms.docx", &docx()).await,
        "signers": [{"role": "Client", "name": "Cleo", "email": "cleo@client.test"}]});
    if queued {
        d["send_on_create"] = json!(true);
    } else {
        d["fields"] = json!([field("Client", "Signature", "C", 1, 72, 600, 200, 50)]);
    }
    uid(&t.k.insert(sender, "SignRequest", obj(d)).await.expect("a request of an Office file"))
}

#[test]
fn an_office_source_is_converted_outside_the_transaction() {
    run(office_converted());
}

/// S11-G3-office: a request made to be sent with a Word file waits as a draft; upkeep has the PDF service make it a PDF
/// with no transaction of the suite's open meanwhile, puts it in place (what it was made from kept) and sends it.
async fn office_converted() {
    let url = std::env::var("FERRUM_SIGN_TEST_DATABASE_URL").unwrap_or_else(|_| "postgres://ferrum:ferrum@localhost:5432/ferrum_sign_test".into());
    let pool = sqlx::PgPool::connect(&url).await.expect("the stand-in's connection");
    let (base, seen) = pdf_service(pool).await;
    let t = boot(KernelSettings { pdf_url: Some(base), ..Default::default() }).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let id = office_request(&t, &asha, true).await;
    let r = t.get(&asha, "SignRequest", id).await;
    assert_eq!((r["status"].clone(), r["converting"].clone(), r["page_count"].clone()), (json!("Draft"), json!(true), Value::Null), "{r:?}");
    t.maintenance(&acme).await;
    let r = t.get(&asha, "SignRequest", id).await;
    assert_eq!(r["status"], json!("Sent"), "made a PDF, then sent: {r:?}");
    assert_eq!(r["converted_from"], json!(format!("terms.docx {}", sha(&docx()))));
    assert!(r["page_count"].as_i64().is_some_and(|n| n > 0) && r["converting"] != json!(true), "{r:?}");
    let file: Uuid = r["document"].as_str().unwrap()[7..].parse().unwrap();
    let (name, kind, bytes) = t.k.read_file(&asha, file).await.unwrap();
    assert!(name.ends_with(".pdf") && kind == "application/pdf" && bytes.starts_with(b"%PDF-"), "{name} {kind}");
    let seen = seen.lock().unwrap();
    assert!(seen.paths.len() == 1 && seen.paths[0].ends_with("/forms/libreoffice/convert"), "{:?}", seen.paths);
    assert_eq!(seen.idle_in_transaction, vec![0], "no transaction was held open while the service worked");
}

#[test]
fn a_draft_changed_during_conversion_is_not_overwritten() {
    run(office_changed_meanwhile());
}

/// S11-G3-office: while the service works, the person puts a PDF on the draft (by another connection): the PDF made is
/// not put over it, and is deleted.
async fn office_changed_meanwhile() {
    let url = std::env::var("FERRUM_SIGN_TEST_DATABASE_URL").unwrap_or_else(|_| "postgres://ferrum:ferrum@localhost:5432/ferrum_sign_test".into());
    let pool = sqlx::PgPool::connect(&url).await.expect("the stand-in's connection");
    let (base, seen) = pdf_service(pool).await;
    let t = boot(KernelSettings { pdf_url: Some(base), ..Default::default() }).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let id = office_request(&t, &asha, false).await;
    let mine = contract_pdf("The person's own");
    let path = t.upload(&asha, "own.pdf", &mine).await;
    // As the workspace (its rows are walled by tenant): the person's own PDF lands while the Office file is converted.
    seen.lock().unwrap().then = Some(format!(
        "begin; select set_config('ferrum.tenant_id', '{}', true); update e_sign_request set document = '{path}', page_count = null where id = '{id}'; commit;",
        acme.id
    ));
    t.maintenance(&acme).await;
    let r = t.get(&asha, "SignRequest", id).await;
    assert_eq!(r["document_sha256"], json!(sha(&mine)), "the person's PDF stays: {r:?}");
    assert_eq!(r["converted_from"], Value::Null);
    let made: i64 = t.scalar(&acme, "select count(*) from file_object where tenant_id = $1 and file_name = 'terms.pdf' and $2::uuid is not null", id).await;
    assert_eq!(made, 0, "the PDF made from the Office file is deleted");
}

#[test]
fn no_pdf_service_leaves_a_draft_and_says_why() {
    run(office_without_a_service());
}

/// S11-G3-office: on a server with no PDF service, a request made to be sent with a Word file stays a draft, no longer
/// sent by itself; its sender is told why, and the outbox says it failed.
async fn office_without_a_service() {
    let t = boot(KernelSettings::default()).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let id = office_request(&t, &asha, true).await;
    t.maintenance(&acme).await;
    let r = t.get(&asha, "SignRequest", id).await;
    assert_eq!((r["status"].clone(), r["converting"].clone(), r["send_on_create"].clone()), (json!("Draft"), json!(false), json!(false)), "{r:?}");
    let told = t.notifications(&acme, &asha).await;
    assert!(told.iter().any(|(_, body)| body.as_deref().is_some_and(|b| b.contains("Office files need the PDF service"))), "{told:?}");
    let failed: i64 = t.scalar(&acme, "select count(*) from outbox where tenant_id = $1 and topic = 'sign.request_failed' and record_id = $2", id).await;
    assert_eq!(failed, 1);
}

#[test]
fn a_file_named_docx_that_is_not_one_is_refused_as_any_bad_pdf() {
    run(not_really_office());
}

/// S11-G3-office: the name alone does not make an Office file: a `.docx` that is not one is refused as any file that is
/// not a PDF.
async fn not_really_office() {
    let t = boot(KernelSettings::default()).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let junk: Vec<u8> = (0..512u32).map(|i| (i * 13 % 241) as u8 + 1).collect();
    let d = json!({"title": "Junk", "document": t.upload(&asha, "junk.docx", &junk).await,
        "signers": [{"role": "Client", "name": "Cleo", "email": "cleo@client.test"}]});
    let m = refused(t.k.insert(&asha, "SignRequest", obj(d)).await, "invalid");
    assert!(m.contains("the file is not a PDF"), "{m}");
}

#[test]
fn send_is_refused_while_converting() {
    run(send_while_converting());
}

/// S11-G3-office: a draft whose Word file is not yet a PDF cannot be sent.
async fn send_while_converting() {
    let t = boot(KernelSettings::default()).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let id = office_request(&t, &asha, false).await;
    assert_eq!(t.get(&asha, "SignRequest", id).await["converting"], json!(true));
    let m = refused(t.k.run_action(&asha, "SignRequest", id, "send", json!({})).await, "invalid");
    assert!(m.contains("a document is still being made a PDF: try again in a minute"), "{m}");
}

#[test]
fn the_address_brand_reaches_the_signing_page() {
    run(address_brand());
}

/// S4-S1-lang: with no brand in Sign Settings, the fallback signing page wears the brand of the address it was reached at
/// (the platform's `x-ferrum-brand`).
async fn address_brand() {
    let t = boot(KernelSettings::default()).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    t.k.insert(&acme.admin, "Brand", obj(json!({"brand_name": "Acme", "primary_color": "#112233"}))).await.unwrap();
    let second = uid(&t.k.insert(&acme.admin, "Brand", obj(json!({"brand_name": "Acme Legal", "primary_color": "#aa3300"}))).await.unwrap());
    let (_, token) = t.one_signer_request(&asha, "Branded", &contract_pdf("Branded")).await;
    let page = t.site_with(&acme, "GET", &format!("/s/{token}"), &[("x-ferrum-brand", &second.to_string())], vec![]).await.expect("the page");
    let html = String::from_utf8(page.body).unwrap();
    assert!(html.contains(&format!("/_brand/acme/{second}.css")), "the address's brand: {html}");
}

// ───────────────────────────── sign-font ─────────────────────────────

/// sign-font's setting: a PDF service stand-in (none when `service` is false) that prints a value as a one-page PDF, and a
/// request for Cleo with a Signature and a Text field "Greeting" of 200 × 20 points. Answers the request, Cleo's link, the
/// Greeting field's id and what the service saw.
async fn greeting(service: bool) -> (T, Tenant, Ctx, Uuid, String, String, Arc<Mutex<Converted>>) {
    let url = std::env::var("FERRUM_SIGN_TEST_DATABASE_URL").unwrap_or_else(|_| "postgres://ferrum:ferrum@localhost:5432/ferrum_sign_test".into());
    let (base, seen) = pdf_service(sqlx::PgPool::connect(&url).await.expect("the stand-in's connection")).await;
    seen.lock().unwrap().answer = Some(page_pdf(200, 20));
    let t = boot(KernelSettings { pdf_url: service.then_some(base), ..Default::default() }).await;
    let acme = t.tenant("acme", &["sign"], "UTC").await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User"]).await;
    let d = json!({"title": "Greeting", "document": t.upload(&asha, "g.pdf", &contract_pdf("Greeting")).await,
        "signers": [{"role": "Client", "name": "Cleo", "email": "cleo@client.test"}],
        "fields": [field("Client", "Signature", "S", 1, 72, 600, 200, 50),
                   json!({"role": "Client", "field_type": "Text", "label": "Greeting", "page": 1, "x": 72, "y": 700, "width": 200, "height": 20, "required": false})]});
    let id = uid(&t.k.insert(&asha, "SignRequest", obj(d)).await.unwrap());
    let sent = t.action(&asha, id, "send", json!({})).await;
    let token = token_of(sent["signers"][0]["url"].as_str().unwrap());
    let field = field_id(&t.get(&asha, "SignRequest", id).await, "Greeting");
    (t, acme, asha, id, token, field, seen)
}

/// The Greeting field's row of the request.
async fn greeting_row(t: &T, asha: &Ctx, id: Uuid) -> Value {
    t.get(asha, "SignRequest", id).await["fields"].as_array().unwrap().iter().find(|f| f["label"] == json!("Greeting")).unwrap().clone()
}

#[test]
fn a_typed_devanagari_value_is_printed_by_the_pdf_service() {
    run(devanagari_value());
}

/// sign-font: a value in a script the standard fonts cannot show is printed by the PDF service in a page the size of its
/// box, kept beside the value, and placed in the box on the sealed page instead of `?` marks.
async fn devanagari_value() {
    let (t, acme, asha, id, token, greeting, seen) = greeting(true).await;
    let body = json!({"consent": true, "signature": {"text": "Cleo"}, "values": {greeting: "राम कुमार"}});
    t.sign(&acme, &token, None, body).await.unwrap();
    let row = greeting_row(&t, &asha, id).await;
    assert!(row["value"] == json!("राम कुमार") && row["value_file"].is_string(), "{row}");
    let html = seen.lock().unwrap().bodies.join("\n");
    assert!(html.contains("राम कुमार") && html.contains("size:200pt 20pt"), "{html}");
    let r = t.get(&asha, "SignRequest", id).await;
    assert_eq!(r["status"], json!("Completed"), "{}", r["seal_error"]);
    let file: Uuid = r["sealed_document"].as_str().unwrap()[7..].parse().unwrap();
    let sealed = lopdf::Document::load_mem(&t.k.read_file(&asha, file).await.unwrap().2).unwrap();
    let page = String::from_utf8_lossy(&sealed.get_page_content(sealed.get_pages()[&1])).to_string();
    assert!(page.contains("/Fv0 Do") && !page.contains("3f3f3f"), "the printed value, no question marks: {page}");
}

#[test]
fn a_value_the_fonts_cannot_show_is_refused_without_a_pdf_service() {
    run(no_service_for_a_value());
}

/// sign-font: with no PDF service the value is refused, with the words, and nothing of the submission is kept.
async fn no_service_for_a_value() {
    let (t, acme, asha, id, token, greeting, _) = greeting(false).await;
    let body = json!({"consent": true, "signature": {"text": "Cleo"}, "values": {greeting: "नमस्ते"}});
    let m = refused(t.sign(&acme, &token, None, body).await, "invalid");
    assert!(m.contains("this value has characters the document's fonts cannot show, and this server has no PDF service to print them"), "{m}");
    let r = t.get(&asha, "SignRequest", id).await;
    assert_ne!(signer_row(&r, "Client")["status"], json!("Signed"));
    assert!(greeting_row(&t, &asha, id).await["value"].is_null(), "nothing stored");
}

#[test]
fn a_hostile_value_is_escaped_in_the_html() {
    run(hostile_value());
}

/// sign-font: a value goes into the page the service prints only escaped.
async fn hostile_value() {
    let (t, acme, _, _, token, greeting, seen) = greeting(true).await;
    let body = json!({"consent": true, "signature": {"text": "Cleo"}, "values": {greeting: "<script>x</script>ک"}});
    t.sign(&acme, &token, None, body).await.unwrap();
    let html = seen.lock().unwrap().bodies.join("\n");
    assert!(html.contains("&lt;script&gt;x&lt;/script&gt;ک") && !html.contains("<script>x"), "{html}");
}

#[test]
fn a_latin_value_is_stamped_as_before() {
    run(latin_value());
}

/// sign-font: a value the standard fonts show never reaches the PDF service.
async fn latin_value() {
    let (t, acme, asha, id, token, greeting, seen) = greeting(true).await;
    let body = json!({"consent": true, "signature": {"text": "Cleo"}, "values": {greeting: "Hello"}});
    t.sign(&acme, &token, None, body).await.unwrap();
    assert!(seen.lock().unwrap().paths.is_empty(), "no call to the PDF service");
    let row = greeting_row(&t, &asha, id).await;
    assert!(row["value"] == json!("Hello") && row["value_file"].is_null(), "{row}");
}

// ───────────────────────────── S11-G8: payment at signing ─────────────────────────────

/// A person's context as a request at a screen makes it, the step-up just taken (Payments' tests' `request_for`).
async fn at_screen(t: &T, of: &Ctx) -> Ctx {
    use ferrum_kernel::zones::{Credential, Entry, Placed, Zones};
    let entry = Arc::new(Entry { zones: Arc::new(Zones::default()), placed: Placed::Nowhere, address: "10.1.2.3".into(), credential: Credential::Token });
    let c = t.k.request_ctx_as(of.tenant, of.user, None, "it".into(), &entry, true).await.expect("a request's context");
    Ctx { proof: ferrum_kernel::controls::Proof::Person { at: Some(chrono::Utc::now()), staff: true }, ..c }
}

/// The stand-in provider's description (Payments' tests' `description`), its address filled in.
fn fakepay_description(fake: &fakepay::Fake) -> Value {
    let text = include_str!("common/fakepay.yaml");
    let files: std::collections::BTreeMap<String, String> =
        [("package.yaml".to_string(), format!("package: fakepay\nversion: 0.1.0\n{text}"))].into_iter().collect();
    let pkg = ferrum_meta::catalog::load_package_files(&files).expect("fakepay.yaml");
    serde_json::from_str(&pkg.manifest.connections[0]["description"].to_string().replace("BASE", &fake.base())).unwrap()
}

/// The provider's id of a payment's attempt (Payments' tests' `chosen`).
fn chosen(pi: Uuid, attempt: i32) -> String {
    let a = |n: i32| b"0123456789abcdefghijklmnopqrstuvwxyz"[n as usize] as char;
    let mut out = format!("fp{}{}", a(attempt / 36), a(attempt % 36));
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in pi.as_bytes() {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(b"abcdefghijklmnopqrstuvwxyz234567"[((buf >> bits) & 31) as usize] as char);
        }
    }
    out.push(b"abcdefghijklmnopqrstuvwxyz234567"[((buf << (5 - bits)) & 31) as usize] as char);
    out
}

/// Payment at signing's world: a workspace with ERP, Payments and Sign's connector; its company, a stand-in provider, an
/// account that holds a payment until it is captured (`holding`) and a manual one (`manual`); Asha sends, Mira manages
/// payments.
struct Shop {
    acme: Tenant,
    asha: Ctx,
    mira: Ctx,
    fake: fakepay::Fake,
    holding: Uuid,
    manual: Uuid,
}

impl T {
    /// Runs the queued jobs until none is left.
    async fn jobs(&self) {
        for _ in 0..50 {
            if self.k.run_jobs_once(8).await.expect("jobs") == 0 {
                return;
            }
        }
        panic!("jobs did not settle");
    }

    /// Hands every pending event to its sinks.
    async fn dispatch(&self) {
        while self.k.dispatch_outbox_once().await.unwrap_or(0) > 0 {}
    }

    /// A request for Pat (who pays `amount` through `account`) and Oli, both at once, sent: its id and both links.
    async fn paid_request(&self, w: &Shop, title: &str, amount: &str, account: Uuid) -> Result<(Uuid, String, String), Error> {
        let d = json!({"title": title, "document": self.upload(&w.asha, "p.pdf", &contract_pdf(title)).await, "signing_mode": "Parallel",
            "payment_amount": amount, "payment_role": "Payer", "spay_account": account.to_string(),
            "signers": [{"role": "Payer", "name": "Pat", "email": "pat@payer.test"}, {"role": "Other", "name": "Oli", "email": "oli@other.test"}],
            "fields": [field("Payer", "Signature", "P", 1, 72, 600, 200, 50), field("Other", "Signature", "O", 1, 320, 600, 200, 50)]});
        let id = uid(&self.k.insert(&w.asha, "SignRequest", obj(d)).await.unwrap());
        let sent = self.k.run_action(&w.asha, "SignRequest", id, "send", json!({})).await?;
        let link = |role: &str| token_of(sent["signers"].as_array().unwrap().iter().find(|l| l["role"] == json!(role)).unwrap()["url"].as_str().unwrap());
        Ok((id, link("Payer"), link("Other")))
    }

    /// The payer asks for their payment page: `(status, answer)`.
    async fn pay(&self, w: &Shop, token: &str) -> Result<(u16, Value), Error> {
        self.json(&w.acme, "POST", &format!("/signing/{token}/payment"), None, Some(json!({}))).await
    }

    /// The payer pays on the stand-in's page; Payments reads it back and its events reach Sign.
    async fn authorise(&self, w: &Shop, pi: Uuid, attempt: i32) {
        self.jobs().await;
        w.fake.pay(&chosen(pi, attempt));
        self.k.run_action(&w.mira, "PaymentIntent", pi, "sync", Value::Null).await.expect("sync");
        self.jobs().await;
        self.dispatch().await;
    }

    /// The request's payment status and payment.
    async fn payment_of(&self, w: &Shop, id: Uuid) -> (Value, Option<Uuid>) {
        let r = self.get(&w.asha, "SignRequest", id).await;
        (r["payment_status"].clone(), r["payment_ref"].as_str().and_then(|v| v.parse().ok()))
    }
}

#[test]
fn payment_at_signing() {
    run(paying());
}

/// S11-G8 (CLOSE REVIEW: money): the signer who pays authorises the payment before signing; it is taken when everyone has
/// signed, released when the request ends without that, and asked again when the authorisation lapses. Every movement is
/// read back from Payments, each event taken once, another payment's event changing nothing.
async fn paying() {
    let fake = fakepay::Fake::start(&["USD"]).await;
    let settings = KernelSettings {
        public_url: Some("https://sign.acme.test".into()),
        connection_hosts: vec!["127.0.0.1".into()],
        webhooks_allow_private: true,
        ..Default::default()
    };
    let t = boot_full(settings, vec![], None, true).await;
    let acme = t.tenant("acme", &["sign", "payments", "sign_payments"], "UTC").await;
    let admin = at_screen(&t, &acme.admin).await;
    let asha = t.user(&acme, "asha@acme.test", "Asha Rao", &["Sign User", "Payments User"]).await;
    let mira = at_screen(&t, &t.user(&acme, "mira@acme.test", "Mira Chen", &["Payments Manager"]).await).await;
    let sam = t.user(&acme, "sam@acme.test", "Sam Sign", &["Sign User"]).await;
    let usd = uid(&t.list(&acme.admin, "Currency", json!({"code": "USD"})).await[0]);
    let company =
        uid(&t.k.insert(&acme.admin, "Company", obj(json!({"company_name": "Acme Ltd", "abbr": "ACME", "default_currency": usd}))).await.expect("company"));
    let bank = uid(&t.list(&acme.admin, "Account", json!({"account_name": "Primary Bank", "company": company})).await[0]);
    let customer = uid(&t.k.insert(&acme.admin, "Customer", obj(json!({"customer_name": "Globex"}))).await.expect("customer"));
    let input: ferrum_kernel::connections::ConnectionInput = serde_json::from_value(json!({"name": "fakepay", "label": "fakepay",
        "description": fakepay_description(&fake), "secrets": {"api_key": "sk_test_1", "webhook_secret": "whsec"}, "enabled": true}))
    .unwrap();
    let conn = ferrum_app_payments::save_connection(&t.k, acme.id, None, &input).await.expect("the stand-in provider");
    let account = |name: &str, conn: Option<Uuid>, capture: &str| {
        let v = json!({"account_name": name, "company": company, "connection_id": conn.map(|c| c.to_string()), "currency": usd, "capture": capture,
                       "clearing_account": bank, "default_customer": customer, "instructions": "Pay to account 12345"});
        let (t, admin) = (&t, &admin);
        async move { uid(&t.k.insert(admin, "PaymentAccount", obj(v)).await.unwrap_or_else(|e| panic!("account: {e:?}"))) }
    };
    let holding = account("Held cards", Some(conn), "Manual").await;
    let manual = account("Bank transfer", None, "Automatic").await;
    t.jobs().await;
    assert_eq!(t.k.get(&acme.admin, "PaymentAccount", holding, false).await.unwrap()["holds_money"], json!(true), "the stand-in's account holds money");
    let w = Shop { acme, asha, mira, fake, holding, manual };
    {
        // review L-i: a maker who may not see the payment account cannot send money's way through it.
        let d = json!({"title": "Not mine", "document": t.upload(&sam, "s.pdf", &contract_pdf("Not mine")).await, "payment_amount": "5.00", "payment_role": "Payer",
            "spay_account": holding.to_string(), "signers": [{"role": "Payer", "name": "Pat", "email": "pat@payer.test"}],
            "fields": [field("Payer", "Signature", "P", 1, 72, 600, 200, 50)]});
        // The platform may already refuse the link to a record Sam cannot see; else Sign refuses it at send.
        match t.k.insert(&sam, "SignRequest", obj(d)).await {
            Ok(made) => {
                let m = refused(t.k.run_action(&sam, "SignRequest", uid(&made), "send", json!({})).await, "invalid");
                assert!(m.contains("you may not use this payment account"), "{m}");
            }
            Err(e) => panic!("the draft is kept, the account refused at send: {e:?}"),
        }
    }
    let notices = || {
        let (t, w) = (&t, &w);
        async move {
            t.notifications(&w.acme, &w.asha)
                .await
                .into_iter()
                .map(|(title, body)| format!("{title} {}", body.unwrap_or_default()))
                .collect::<Vec<_>>()
                .join(" | ")
        }
    };

    // an_account_that_cannot_hold_money_is_refused_at_send
    let m = refused(t.paid_request(&w, "Manual", "500.00", w.manual).await, "invalid");
    assert!(m.contains("this payment account cannot hold a payment until signing completes"), "{m}");
    // review L-a: never rounded silently: an amount finer than the currency is refused at send.
    let m = refused(t.paid_request(&w, "Fine", "500.005", w.holding).await, "invalid");
    assert!(m.contains("500.005 is finer than USD allows (2 decimal places)"), "{m}");

    // the_payer_cannot_sign_before_authorisation
    let (r1, pat, oli) = t.paid_request(&w, "Lease", "500.00", w.holding).await.expect("sent");
    let body = json!({"consent": true, "signature": {"text": "Pat"}});
    let m = refused(t.sign(&w.acme, &pat, None, body.clone()).await, "invalid");
    assert!(m.contains("pay before you sign"), "{m}");

    // only_the_payer_on_their_own_step_starts_one_payment_on_the_makers_terms (the lead's question 1: Payments is called
    // with Sign's rights, so what a signer can make it do is everything this route lets them do).
    let payments_of = |r: Uuid| {
        let (t, w) = (&t, &w);
        async move { t.scalar::<i64>(&w.acme, "select count(*) from e_payment_intent where tenant_id = $1 and source_id = $2::text", r).await }
    };
    let m = refused(t.pay(&w, &oli).await, "forbidden");
    assert!(m.contains("another signer pays"), "{m}");
    assert_eq!(payments_of(r1).await, 0, "a signer who does not pay starts nothing");
    t.sign(&w.acme, &oli, None, json!({"consent": true, "signature": {"text": "Oli"}})).await.expect("the other signer is not held by the payment");
    {
        // A Sequential request where the payer signs second: before their turn they start nothing.
        let d = json!({"title": "Turn", "document": t.upload(&w.asha, "q.pdf", &contract_pdf("Turn")).await, "signing_mode": "Sequential",
            "payment_amount": "75.00", "payment_role": "Payer", "spay_account": w.holding.to_string(),
            "signers": [{"role": "Other", "name": "Oli", "email": "oli@other.test", "signing_order": 1}, {"role": "Payer", "name": "Pat", "email": "pat@payer.test", "signing_order": 2}],
            "fields": [field("Payer", "Signature", "P", 1, 72, 600, 200, 50), field("Other", "Signature", "O", 1, 320, 600, 200, 50)]});
        let seq = uid(&t.k.insert(&w.asha, "SignRequest", obj(d)).await.unwrap());
        t.k.run_action(&w.asha, "SignRequest", seq, "send", json!({})).await.expect("sent");
        let row = signer_row(&t.get(&w.asha, "SignRequest", seq).await, "Payer");
        let early = token_for(&t.key(&w.acme).await, w.acme.id, seq, uid(&row), "pat@payer.test");
        let m = refused(t.pay(&w, &early).await, "forbidden");
        assert!(m.contains("not your turn"), "{m}");
        assert_eq!(payments_of(seq).await, 0, "no payment before the payer's own step");
    }
    {
        // review L-e: with a code asked, the payment page opens only once the code is confirmed.
        let d = json!({"title": "Coded", "document": t.upload(&w.asha, "c.pdf", &contract_pdf("Coded")).await, "verify_identity": "Text Code",
            "payment_amount": "10.00", "payment_role": "Payer", "spay_account": w.holding.to_string(),
            "signers": [{"role": "Payer", "name": "Pat", "email": "pat@payer.test", "phone": "+15550001111"}],
            "fields": [field("Payer", "Signature", "P", 1, 72, 600, 200, 50)]});
        let coded = uid(&t.k.insert(&w.asha, "SignRequest", obj(d)).await.unwrap());
        let sent = t.action(&w.asha, coded, "send", json!({})).await;
        let link = token_of(sent["signers"][0]["url"].as_str().unwrap());
        let m = refused(t.pay(&w, &link).await, "forbidden");
        assert!(m.contains("confirm who you are before paying"), "{m}");
        assert_eq!(payments_of(coded).await, 0, "a forwarded link opens no payment page");
    }
    // Whatever the payer posts, the payment is the maker's: the amount, the account, this request.
    let (_, first) = t
        .json(
            &w.acme,
            "POST",
            &format!("/signing/{pat}/payment"),
            None,
            Some(json!({"amount": "1.00", "account": w.manual.to_string(), "id": Uuid::now_v7().to_string(), "refund": true})),
        )
        .await
        .expect("a payment page");
    assert_eq!(first.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()), Some(vec!["pay_url".to_string()]), "the answer is the page only: {first}");
    let url = first["pay_url"].as_str().expect("pay_url").to_string();
    let (status, pi) = t.payment_of(&w, r1).await;
    assert_eq!(status, json!("Awaiting"));
    let pi = pi.expect("the payment");
    let p = t.k.get(&acme_admin(&w), "PaymentIntent", pi, false).await.unwrap();
    assert_eq!(
        (p["capture"].clone(), p["source_entity"].clone(), p["purpose"].clone(), p["amount"].as_str().and_then(|a| a.parse::<rust_decimal::Decimal>().ok())),
        (json!("Manual"), json!("SignRequest"), json!("signing"), Some(rust_decimal::Decimal::from(500))),
        "{p:?}"
    );
    assert_eq!(
        (p["account"].clone(), p["source_id"].clone()),
        (json!(w.holding.to_string()), json!(r1.to_string())),
        "the maker's account, this request: {p:?}"
    );
    // The signer's page shows their own request's payment and nothing of the payment itself (no id, no page of another).
    let (_, page) = t.view(&w.acme, &pat, None).await.expect("the page");
    let mut keys: Vec<String> = page["payment"].as_object().expect("payment").keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, ["amount", "currency", "mine", "status"], "{page}");
    assert!(!page.to_string().contains(&pi.to_string()), "the payment's id is not shown: {page}");
    // review H2: nothing of a signer's link reaches Payments: not its record, not the receipts of the calls Sign made.
    assert!(p["return_url"].is_null(), "{p:?}");
    for needle in [pat.clone(), "/sign/s/".to_string()] {
        let mut tx = t.k.db.tenant_tx(w.acme.id).await.unwrap();
        let leaked: i64 = sqlx::query_scalar(
            "select (select count(*) from e_payment_intent p where p.tenant_id = $1 and to_jsonb(p)::text like $2) \
             + (select count(*) from logic_effect l where l.tenant_id = $1 and l.capability like 'payments.%' and l.result::text like $2)",
        )
        .bind(w.acme.id)
        .bind(format!("%{needle}%"))
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(leaked, 0, "{needle} reached Payments");
    }
    let (_, again) = t.pay(&w, &pat).await.expect("the same page");
    assert_eq!(again["pay_url"], json!(url), "a payable payment is answered again");
    let made: i64 = t.scalar(&w.acme, "select count(*) from e_payment_intent where tenant_id = $1 and source_id = $2::text", r1).await;
    assert_eq!(made, 1, "one payment");

    // an_authorisation_event_repeated_is_harmless
    t.authorise(&w, pi, 1).await;
    assert_eq!(t.payment_of(&w, r1).await.0, json!("Authorized"));
    assert_eq!(t.count(&w.acme, r1, "Payment Authorized").await, 1);
    {
        let mut tx = t.k.db.tenant_tx(w.acme.id).await.unwrap();
        let (topic, entity, record, payload): (String, Option<String>, Option<Uuid>, Value) = sqlx::query_as(
            "select topic, entity, record_id, payload from outbox where tenant_id = $1 and topic = 'payments.intent_authorized' and record_id = $2 limit 1",
        )
        .bind(w.acme.id)
        .bind(pi)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        ferrum_kernel::outbox::enqueue(&mut tx, w.acme.id, &topic, entity.as_deref(), record, payload).await.unwrap();
        sqlx::query("update outbox set processed_at = null where tenant_id = $1 and topic = 'payments.intent_authorized' and record_id = $2")
            .bind(w.acme.id)
            .bind(pi)
            .execute(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }
    t.dispatch().await;
    t.dispatch().await;
    assert_eq!(t.count(&w.acme, r1, "Payment Authorized").await, 1, "the same authorisation, told again, is recorded once");
    // A second press once authorised starts nothing.
    let m = refused(t.pay(&w, &pat).await, "invalid");
    assert!(m.contains("your payment is already made"), "{m}");
    assert_eq!(payments_of(r1).await, 1);

    // completion_asks_the_capture_and_the_event_marks_it_captured
    let (_, done) = t.sign(&w.acme, &pat, None, body.clone()).await.expect("the payer signs");
    assert_eq!(done["request_status"], json!("Completed"));
    let both: (String, Option<String>) = {
        let mut tx = t.k.db.tenant_tx(w.acme.id).await.unwrap();
        let v = sqlx::query_as("select status, payment_status from e_sign_request where tenant_id = $1 and id = $2")
            .bind(w.acme.id)
            .bind(r1)
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        v
    };
    assert_eq!(both, ("Completed".to_string(), Some("Capturing".to_string())), "completed and the capture asked in one commit");
    t.jobs().await;
    t.dispatch().await;
    t.maintenance(&w.acme).await;
    t.jobs().await;
    t.dispatch().await;
    assert_eq!(t.payment_of(&w, r1).await.0, json!("Captured"));
    let p = t.k.get(&acme_admin(&w), "PaymentIntent", pi, false).await.unwrap();
    assert!(p["captured_amount"].as_str().is_some_and(|a| a.starts_with("500")), "{p:?}");
    assert_eq!(w.fake.calls(&format!("POST /payments/{}/capture", chosen(pi, 1))), 1, "one capture at the provider");

    // capture_once (the lead's question 3): a second press, a replay of the signing link, and retried jobs and events each
    // leave one payment and one capture.
    let _ = t.pay(&w, &pat).await;
    let _ = t.sign(&w.acme, &pat, None, body.clone()).await;
    let _ = t.sign(&w.acme, &oli, None, json!({"consent": true, "signature": {"text": "Oli"}})).await;
    {
        // Every event of this payment delivered again, as a retried dispatch would.
        let mut tx = t.k.db.tenant_tx(w.acme.id).await.unwrap();
        sqlx::query("update outbox set processed_at = null where tenant_id = $1 and record_id = $2").bind(w.acme.id).bind(pi).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
    }
    for _ in 0..2 {
        t.maintenance(&w.acme).await;
        t.jobs().await;
        t.dispatch().await;
    }
    t.sql(&w.acme, "update e_sign_request set updated_at = now() - interval '1 hour' where tenant_id = $1 and id = $2", r1).await.unwrap();
    t.maintenance(&w.acme).await;
    t.jobs().await;
    assert_eq!(payments_of(r1).await, 1, "one payment");
    assert_eq!(w.fake.calls(&format!("POST /payments/{}/capture", chosen(pi, 1))), 1, "one capture at the provider");
    assert_eq!(t.count(&w.acme, r1, "Payment Captured").await, 1, "the capture is recorded once on the request");
    // The capture Sign asked, under its key: one receipt at the gate.
    let keyed: i64 = {
        let mut tx = t.k.db.tenant_tx(w.acme.id).await.unwrap();
        let n = sqlx::query_scalar(
            "select count(*) from logic_effect where tenant_id = $1 and capability = 'payments.payment_intent.capture' and effect_key like $2",
        )
        .bind(w.acme.id)
        .bind(format!("%sign-capture:{r1}%"))
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        n
    };
    assert_eq!(keyed, 1, "one capture under the request's key");
    assert_eq!(t.payment_of(&w, r1).await.0, json!("Captured"));
    let refunds: i64 = t.scalar(&w.acme, "select count(*) from e_payment_refund where tenant_id = $1 and intent = $2", pi).await;
    assert_eq!(refunds, 0, "nothing a signer does refunds");

    // review L-d: a refund after the capture shows on the request, never "taken". Payments' refund at the provider is its
    // own suite's: here the payment reads refunded (as Payments records a succeeded refund) and its event reaches Sign.
    t.sql(&w.acme, "update e_payment_intent set refunded_amount = captured_amount where tenant_id = $1 and id = $2", pi).await.unwrap();
    {
        let mut tx = t.k.db.tenant_tx(w.acme.id).await.unwrap();
        let payload = json!({"refund": Uuid::now_v7().to_string(), "intent": pi.to_string(), "source_entity": "SignRequest", "source_id": r1.to_string(),
            "amount": "500", "status": "Succeeded"});
        ferrum_kernel::outbox::enqueue(&mut tx, w.acme.id, "payments.refund_succeeded", Some("PaymentRefund"), None, payload).await.unwrap();
        tx.commit().await.unwrap();
    }
    t.dispatch().await;
    assert_eq!(t.payment_of(&w, r1).await.0, json!("Refunded"), "given back, not taken");

    // a_refused_capture_leaves_the_request_completed_and_says_so
    let (r2, pat2, oli2) = t.paid_request(&w, "Refused", "500.00", w.holding).await.expect("sent");
    t.sign(&w.acme, &oli2, None, json!({"consent": true, "signature": {"text": "Oli"}})).await.unwrap();
    t.pay(&w, &pat2).await.expect("a payment page");
    let pi2 = t.payment_of(&w, r2).await.1.unwrap();
    t.authorise(&w, pi2, 1).await;
    w.fake.fault(&format!("POST /payments/{}/capture", chosen(pi2, 1)), fakepay::Fault::Answer(400, json!({"error": {"code": "IR_14", "message": "refused"}})));
    t.sign(&w.acme, &pat2, None, body.clone()).await.unwrap();
    t.jobs().await;
    t.dispatch().await;
    let r = t.get(&w.asha, "SignRequest", r2).await;
    assert!(r["status"] == json!("Completed") && r["sealed_document"].is_string(), "the document is completed whatever the payment: {r:?}");
    assert_eq!(r["payment_status"], json!("Capture Failed"));
    assert!(notices().await.contains("could not be taken"), "{}", notices().await);
    // review Low-3: a refused capture can be asked again, once the payment it refused has ended.
    let m = refused(t.k.run_action(&w.asha, "SignRequest", r2, "ask_payment", json!({})).await, "invalid");
    assert!(m.contains("the earlier payment has not ended yet"), "{m}");
    w.fake.set(&chosen(pi2, 1), "cancelled");
    t.k.run_action(&w.mira, "PaymentIntent", pi2, "sync", Value::Null).await.expect("sync");
    t.jobs().await;
    t.dispatch().await;
    let asked = t.action(&w.asha, r2, "ask_payment", json!({})).await;
    assert_eq!(asked["payment_status"], json!("Awaiting"), "{asked}");
    assert_ne!(t.payment_of(&w, r2).await.1, Some(pi2), "a new payment");
    let made: i64 = t.scalar(&w.acme, "select count(*) from e_payment_intent where tenant_id = $1 and source_id = $2::text", r2).await;
    assert_eq!(made, 2);

    // decline_voids_the_authorisation
    let (r3, pat3, oli3) = t.paid_request(&w, "Declined", "500.00", w.holding).await.expect("sent");
    t.pay(&w, &pat3).await.expect("a payment page");
    let pi3 = t.payment_of(&w, r3).await.1.unwrap();
    t.authorise(&w, pi3, 1).await;
    t.json(&w.acme, "POST", &format!("/signing/{oli3}/decline"), None, Some(json!({"reason": "Not for me"}))).await.expect("declined");
    assert_eq!(t.payment_of(&w, r3).await.0, json!("Voiding"));
    t.jobs().await;
    t.dispatch().await;
    assert_eq!(t.payment_of(&w, r3).await.0, json!("Voided"));
    assert_eq!(t.k.get(&acme_admin(&w), "PaymentIntent", pi3, false).await.unwrap()["status"], json!("Voided"));

    // money_after_a_decline_is_returned_by_payments
    let trail = t.trail(&w.acme, r3).await.len();
    {
        let mut tx = t.k.db.tenant_tx(w.acme.id).await.unwrap();
        let payload =
            json!({"intent": pi3.to_string(), "source_entity": "SignRequest", "source_id": r3.to_string(), "purpose": "signing", "status": "Captured"});
        ferrum_kernel::outbox::enqueue(&mut tx, w.acme.id, "payments.intent_late", Some("PaymentIntent"), Some(pi3), payload).await.unwrap();
        tx.commit().await.unwrap();
    }
    t.dispatch().await;
    assert_eq!(t.payment_of(&w, r3).await.0, json!("Voided"), "money after a decline is Payments' to give back");
    assert_eq!(t.trail(&w.acme, r3).await.len(), trail);

    // a_lapsed_authorisation_asks_again
    let (r4, pat4, _) = t.paid_request(&w, "Lapsed", "500.00", w.holding).await.expect("sent");
    t.pay(&w, &pat4).await.expect("a payment page");
    let pi4 = t.payment_of(&w, r4).await.1.unwrap();
    t.authorise(&w, pi4, 1).await;
    w.fake.set(&chosen(pi4, 1), "cancelled");
    t.k.run_action(&w.mira, "PaymentIntent", pi4, "sync", Value::Null).await.expect("sync");
    t.jobs().await;
    t.dispatch().await;
    let r = t.get(&w.asha, "SignRequest", r4).await;
    assert_eq!((r["payment_status"].clone(), r["payment_attempt"].clone()), (json!("Lapsed"), json!(1)), "{r:?}");
    refused(t.sign(&w.acme, &pat4, None, body.clone()).await, "invalid");
    let (_, again) = t.pay(&w, &pat4).await.expect("a new payment page");
    let pi4b = t.payment_of(&w, r4).await.1.unwrap();
    assert!(pi4b != pi4 && again["pay_url"].is_string(), "a new payment, under the attempt's key");
    let made: i64 = t.scalar(&w.acme, "select count(*) from e_payment_intent where tenant_id = $1 and source_id = $2::text", r4).await;
    assert_eq!(made, 2);

    // a_payment_of_another_request_changes_nothing
    let (r5, pat5, _) = t.paid_request(&w, "Foreign", "500.00", w.holding).await.expect("sent");
    t.pay(&w, &pat5).await.expect("a payment page");
    let pi5 = t.payment_of(&w, r5).await.1.unwrap();
    t.jobs().await;
    w.fake.pay(&chosen(pi5, 1));
    t.k.run_action(&w.mira, "PaymentIntent", pi5, "sync", Value::Null).await.expect("sync");
    t.jobs().await;
    {
        // Its own events are held back: only another payment's event reaches Sign.
        let mut tx = t.k.db.tenant_tx(w.acme.id).await.unwrap();
        sqlx::query("update outbox set processed_at = now() where tenant_id = $1 and record_id = $2 and processed_at is null")
            .bind(w.acme.id)
            .bind(pi5)
            .execute(&mut *tx)
            .await
            .unwrap();
        let payload = json!({"intent": Uuid::now_v7().to_string(), "source_entity": "SignRequest", "source_id": r5.to_string(), "purpose": "signing", "status": "Authorized"});
        ferrum_kernel::outbox::enqueue(&mut tx, w.acme.id, "payments.intent_authorized", Some("PaymentIntent"), None, payload).await.unwrap();
        tx.commit().await.unwrap();
    }
    t.dispatch().await;
    assert_eq!(t.payment_of(&w, r5).await.0, json!("Awaiting"), "another payment's event moves nothing");

    // review M2: guards each caught by its own assertion.
    let closing = |intent: Uuid| {
        let (t, w) = (&t, &w);
        async move {
            let mut tx = t.k.db.tenant_tx(w.acme.id).await.unwrap();
            let payload = json!({"intent": intent.to_string(), "source_entity": "SignRequest", "source_id": r5.to_string(), "purpose": "signing",
                "status": "Open", "payable_until": "tomorrow noon"});
            ferrum_kernel::outbox::enqueue(&mut tx, w.acme.id, "payments.intent_closing", Some("PaymentIntent"), Some(intent), payload).await.unwrap();
            tx.commit().await.unwrap();
        }
    };
    let told = || {
        let n = &notices;
        async move { n().await.matches("may still take money").count() }
    };
    // Another payment's event names this request: it is not this request's payment, so the sender hears nothing.
    closing(Uuid::now_v7()).await;
    t.dispatch().await;
    assert_eq!(told().await, 0, "another payment's closing is not this request's");
    // The request's own payment's event, delivered twice (the same event): claimed once, told once.
    closing(pi5).await;
    t.dispatch().await;
    assert_eq!(told().await, 1, "its own payment's closing is told");
    t.sql(&w.acme, "update outbox set processed_at = null where tenant_id = $1 and topic = 'payments.intent_closing' and record_id = $2", pi5).await.unwrap();
    t.dispatch().await;
    assert_eq!(told().await, 1, "the same event delivered again is taken once");
    // The terms of a sent request do not change, even by a system edit (which a person's corrections check lets through).
    let system = ferrum_domain::util::sys(&w.asha);
    let m = refused(t.k.update(&system, "SignRequest", r5, obj(json!({"payment_amount": "1.00"})), None).await, "invalid");
    assert!(m.contains("the payment of a sent request does not change"), "{m}");
    let m = refused(t.k.update(&system, "SignRequest", r5, obj(json!({"spay_account": w.manual.to_string()})), None).await, "invalid");
    assert!(m.contains("the payment of a sent request does not change"), "{m}");
    assert_eq!(t.get(&w.asha, "SignRequest", r5).await["spay_account"], json!(w.holding.to_string()));

    // a_hold_that_lapses_after_the_payer_signed_is_not_collected_and_asked_again (review M1, the lead's decision): the
    // signing completes, the payment reads Not Collected (never Taken), the sender is told at once, and Ask for Payment
    // Again makes one new payment, once per press.
    let (r6, pat6, oli6) = t.paid_request(&w, "Lapsed hold", "120.00", w.holding).await.expect("sent");
    t.pay(&w, &pat6).await.expect("a payment page");
    let pi6 = t.payment_of(&w, r6).await.1.unwrap();
    t.authorise(&w, pi6, 1).await;
    t.sign(&w.acme, &pat6, None, body.clone()).await.expect("the payer signs");
    w.fake.set(&chosen(pi6, 1), "cancelled");
    t.k.run_action(&w.mira, "PaymentIntent", pi6, "sync", Value::Null).await.expect("sync");
    t.jobs().await;
    t.dispatch().await;
    assert_eq!(t.payment_of(&w, r6).await.0, json!("Lapsed"), "the stand-in reports the hold lapsed");
    assert!(notices().await.contains("lapsed after the payer signed"), "{}", notices().await);
    let (_, done) = t.sign(&w.acme, &oli6, None, json!({"consent": true, "signature": {"text": "Oli"}})).await.expect("the last signer signs");
    assert_eq!(done["request_status"], json!("Completed"), "every party signed");
    let r = t.get(&w.asha, "SignRequest", r6).await;
    assert!(r["payment_status"] == json!("Not Collected") && r["sealed_document"].is_string(), "{r:?}");
    assert_eq!(w.fake.calls(&format!("POST /payments/{}/capture", chosen(pi6, 1))), 0, "nothing is taken");
    assert!(event_details(&t, &w.acme, r6, "Payment Failed").await.contains("Not collected: the hold lapsed"));
    assert!(notices().await.contains("was not collected: the hold lapsed"), "{}", notices().await);
    let asked = t.action(&w.asha, r6, "ask_payment", json!({})).await;
    assert_eq!((asked["payment_status"].clone(), asked["emailed"].clone()), (json!("Awaiting"), json!(false)), "{asked}");
    assert!(asked["pay_url"].is_string(), "no mail here: the page is answered to the sender: {asked}");
    let pi6b = t.payment_of(&w, r6).await.1.unwrap();
    assert_ne!(pi6b, pi6);
    let again = t.k.run_action(&w.asha, "SignRequest", r6, "ask_payment", json!({})).await;
    assert!(again.is_err(), "a second press while it is asked makes nothing: {again:?}");
    assert_eq!(payments_of(r6).await, 2, "one new payment for the press");
    let p = t.k.get(&acme_admin(&w), "PaymentIntent", pi6b, false).await.unwrap();
    assert_eq!((p["account"].clone(), p["capture"].clone()), (json!(w.holding.to_string()), json!("Automatic")), "{p:?}");
    assert!(p["amount"].as_str().is_some_and(|a| a.starts_with("120")), "{p:?}");
    // review N1: a mailed payment is a link that stays open for days, not a page's hour.
    let until = chrono::DateTime::parse_from_rfc3339(p["expires_at"].as_str().expect("expires_at")).expect("a time");
    let left = until.with_timezone(&chrono::Utc) - chrono::Utc::now();
    assert!(left > chrono::Duration::days(6) && left <= chrono::Duration::days(90), "open for the account's link days: {left}");
    t.authorise(&w, pi6b, 1).await;
    t.jobs().await;
    t.dispatch().await;
    assert_eq!(t.payment_of(&w, r6).await.0, json!("Captured"), "taken once paid");

    // a_digital_payer_signs_only_after_paying (review H1): the provider path holds the same rule as the page's.
    {
        let (seen, authority, _) = providers(&t, &w.acme).await;
        let d = json!({"title": "Digital", "document": t.upload(&w.asha, "dg.pdf", &contract_pdf("Digital")).await, "signature_level": "Qualified",
            "signing_provider": "qtsp", "payment_amount": "20.00", "payment_role": "Payer", "spay_account": w.holding.to_string(),
            "signers": [{"role": "Payer", "name": "Ana Alves", "email": "ana@client.test", "signing_order": 1}],
            "fields": [field("Payer", "Signature", "A", 1, 72, 600, 200, 50)]});
        let dg = uid(&t.k.insert(&w.asha, "SignRequest", obj(d)).await.unwrap());
        let sent = t.action(&w.asha, dg, "send", json!({})).await;
        let ana = token_of(sent["signers"][0]["url"].as_str().unwrap());
        acting_for(&seen, &authority, "Ana Alves", "ana@client.test");
        assert!(provider_round(&t, &w.acme, &ana).await.ends_with("provider=done"), "phase 1: who they are");
        let m = refused(t.json(&w.acme, "POST", &format!("/signing/{ana}/provider/start"), None, Some(json!({}))).await, "invalid");
        assert!(m.contains("pay before you sign"), "{m}");
        assert_eq!(seen.lock().unwrap().signed, 0, "no signature at the trust service");
        assert_ne!(signer_row(&t.get(&w.asha, "SignRequest", dg).await, "Payer")["status"], json!("Signed"), "no payment, no signature");

        // review Low-1: a hold that lapses between the phase-2 start and the service's answer stops the signature, both
        // before the service is asked and under the request's lock; neither counts towards the signer's lockout.
        t.pay(&w, &ana).await.expect("a payment page");
        let pid = t.payment_of(&w, dg).await.1.unwrap();
        t.authorise(&w, pid, 1).await;
        assert_eq!(t.payment_of(&w, dg).await.0, json!("Authorized"));
        let begin = || {
            let (t, w, path) = (&t, &w, format!("/signing/{ana}/provider/start"));
            async move {
                let (_, step) = t.json(&w.acme, "POST", &path, None, Some(json!({}))).await.expect("phase 2");
                param(step["redirect"].as_str().unwrap(), "state")
            }
        };
        let back = |state: String| {
            let (t, w) = (&t, &w);
            async move {
                let r = t.site(&w.acme, "GET", &format!("/provider/return?state={state}&code=c-2"), None, vec![]).await.unwrap();
                r.headers.iter().find(|(k, _)| k == "location").unwrap().1.clone()
            }
        };
        let failed = || {
            let (t, w) = (&t, &w);
            async move { signer_row(&t.get(&w.asha, "SignRequest", dg).await, "Payer")["failed_attempts"].as_i64().unwrap_or(0) }
        };
        let before = failed().await;
        let state = begin().await;
        t.sql(&w.acme, "update e_sign_request set payment_status = 'Lapsed' where tenant_id = $1 and id = $2", dg).await.unwrap();
        assert!(back(state).await.ends_with("provider=expired"), "lapsed before the answer");
        assert_eq!(seen.lock().unwrap().signed, 0, "the service is not asked to sign");
        t.sql(&w.acme, "update e_sign_request set payment_status = 'Authorized' where tenant_id = $1 and id = $2", dg).await.unwrap();
        let state = begin().await;
        let url = std::env::var("FERRUM_SIGN_TEST_DATABASE_URL").unwrap_or_else(|_| "postgres://ferrum:ferrum@localhost:5432/ferrum_sign_test".into());
        let pool = sqlx::PgPool::connect(&url).await.expect("the stand-in's connection");
        seen.lock().unwrap().then = Some((
            format!(
                "begin; select set_config('ferrum.tenant_id', '{}', true); update e_sign_request set payment_status = 'Lapsed' where id = '{dg}'; commit;",
                w.acme.id
            ),
            pool,
        ));
        assert!(back(state).await.ends_with("provider=expired"), "lapsed while the service signed");
        assert_eq!(seen.lock().unwrap().signed, 1, "asked once, while it still read authorised");
        assert_ne!(signer_row(&t.get(&w.asha, "SignRequest", dg).await, "Payer")["status"], json!("Signed"), "not applied under the lock");
        assert_eq!(failed().await, before, "not the signer's failure");
    }

    // without_the_connector_a_payment_request_is_refused_at_send
    let globex = t.tenant("globex", &["sign"], "UTC").await;
    let gina = t.user(&globex, "gina@globex.test", "Gina", &["Sign User"]).await;
    let d = json!({"title": "No connector", "document": t.upload(&gina, "n.pdf", &contract_pdf("No connector")).await, "payment_amount": "10", "payment_role": "Payer",
        "signers": [{"role": "Payer", "name": "Pat", "email": "pat@payer.test"}], "fields": [field("Payer", "Signature", "P", 1, 72, 600, 200, 50)]});
    let id = uid(&t.k.insert(&gina, "SignRequest", obj(d)).await.unwrap());
    let m = refused(t.k.run_action(&gina, "SignRequest", id, "send", json!({})).await, "invalid");
    assert!(m.contains("collecting a payment needs the Payments app and Sign's Payments connector (sign_payments)"), "{m}");

    // review Low-5: the connector taken out after a request was sent: the payer is held and told plainly, and the sender is
    // told when they ask to pay (the remedy is the sender's: void and send without the payment, or install it again).
    let (r8, pat8, oli8) = t.paid_request(&w, "Switched off", "40.00", w.holding).await.expect("sent");
    t.k.disable_packages(&w.acme.admin, &["sign_payments".to_string()]).await.expect("the connector taken out");
    let (_, page) = t.view(&w.acme, &pat8, None).await.expect("the page");
    assert_eq!((page["payment"]["status"].clone(), page["payment"]["mine"].clone()), (json!("Unavailable"), json!(true)), "{page}");
    let m = refused(t.sign(&w.acme, &pat8, None, body.clone()).await, "invalid");
    assert!(m.contains("cannot be taken now"), "{m}");
    let paid = t.pay(&w, &pat8).await;
    assert!(matches!(&paid, Err(Error::Unavailable(m)) if m.contains("the sender has been told")), "{paid:?}");
    assert!(notices().await.contains("can no longer take"), "{}", notices().await);
    t.sign(&w.acme, &oli8, None, json!({"consent": true, "signature": {"text": "Oli"}})).await.expect("another signer is not held");
    assert_eq!(t.get(&w.asha, "SignRequest", r8).await["status"], json!("In Progress"));
}

/// The workspace's administrator (reads any payment).
fn acme_admin(w: &Shop) -> Ctx {
    w.acme.admin.clone()
}
