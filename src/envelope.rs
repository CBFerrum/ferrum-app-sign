//! Signature from any record (DC-47): "send this file to these people for signature, about this record".
//!
//! A Sign Request made with `send_on_create` is sent as soon as it is made: from Ferrum's records API, from the
//! `sign.sign_request.create` capability (a configured button's or transition's `invoke`, after a `generate` that
//! made the file, or another app's `call_tx` through its `uses`). Its document is a stored file; `source_sha256`, when
//! given, must be that file's digest (a generated document's `sha256`), so what is signed is what was generated.
//! Without fields of its own, a signature page is added after the document's last page with a box for each signer
//! (the original's bytes stay its prefix), and the fields are placed there. A file generated in the same transaction
//! (a configured button's `generate`, then its `invoke`) cannot be read until that transaction commits: the request
//! is made then as a draft, and upkeep adds the page and sends it within the minute. The request ends by its record's own
//! update (Completed, Declined, Expired), which automations on Sign Request take, and by the package's events
//! `sign.request_completed`, `sign.request_declined`, `sign.request_expired` and `sign.request_voided`, which carry the
//! record it is about.

use crate::document::{self, page_sizes};
use crate::{doc_id, pdf, rows, s};
use ferrum_kernel::{Ctx, Doc, Error, HookCtx, Kernel, Result, Tx};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Checks the file against `source_sha256`, takes the document as any draft does, and adds the signature page and
/// its fields when the request has none.
pub(crate) async fn prepare(hc: &mut HookCtx<'_>, doc: &mut Doc) -> Result<()> {
    let path = s(doc, "document").ok_or_else(|| Error::field("document", "name the file to sign"))?.to_string();
    let file = document::file_id(&path).ok_or_else(|| Error::field("document", "is a /files/<id> path"))?;
    if let Some(want) = s(doc, "source_sha256").map(|v| v.trim().to_lowercase()) {
        let have: Option<Option<String>> = sqlx::query_scalar("select sha256 from file_object where tenant_id = $1 and id = $2")
            .bind(hc.ctx.tenant)
            .bind(file)
            .fetch_optional(&mut **hc.tx)
            .await?;
        if have.flatten().map(|h| h.to_lowercase()) != Some(want) {
            return Err(Error::field("source_sha256", "the file is not the one generated: its SHA-256 differs"));
        }
    }
    // Not readable yet: made in this very transaction. Upkeep finishes it once it has committed. A page document
    // (what a server without a PDF service generates) is refused now, in the caller's transaction, so what asked
    // (a button that also changed a record's status) is undone with it instead of leaving a request that cannot go.
    let made: Option<(String, String)> = sqlx::query_as("select file_name, content_type from file_object where tenant_id = $1 and id = $2")
        .bind(hc.ctx.tenant)
        .bind(file)
        .fetch_optional(&mut **hc.tx)
        .await?;
    if made.is_some_and(|(name, kind)| {
        let name = name.to_lowercase();
        kind.starts_with("text/html") || name.ends_with(".html") || name.ends_with(".htm")
    }) {
        return Err(Error::field("document", pdf::NOT_A_PDF));
    }
    if document::bytes(hc.kernel, hc.ctx.tenant, file).await.is_err() && !doc.contains_key("created_at") {
        return Ok(());
    }
    document::derive(hc, doc).await?;
    // An Office file waits to be made a PDF (upkeep): the signature page is added to the PDF then.
    if !rows(doc, "fields").is_empty() || crate::b(doc, "converting") {
        return Ok(());
    }
    let signing: Vec<Doc> = rows(doc, "signers").into_iter().filter(|r| !crate::request::copy_only(r)).collect();
    if signing.len() > pdf::SIGNATURE_PAGE_HOLDS {
        return Err(Error::field("signers", format!("a signature page holds {} signers", pdf::SIGNATURE_PAGE_HOLDS)));
    }
    let size = page_sizes(doc).and_then(|p| p.last().copied()).ok_or_else(|| Error::field("document", "attach the PDF to sign"))?;
    let owned = s(doc, "document").and_then(document::file_id).ok_or_else(|| Error::internal("a document without a file"))?;
    let original = document::bytes(hc.kernel, hc.ctx.tenant, owned).await?;
    let labels: Vec<String> = signing.iter().map(|r| format!("{}: {}", s(r, "role").unwrap_or_default(), s(r, "name").unwrap_or_default())).collect();
    let bytes = tokio::task::spawn_blocking(move || pdf::with_signature_page(original, &labels, size))
        .await
        .map_err(|_| Error::field("document", "the signature page could not be added"))?
        .map_err(|m| Error::field("document", m))?;
    let name = s(doc, "document_name").unwrap_or("document.pdf").to_string();
    let stored = hc.kernel.store_file(hc.ctx, None, &name, "application/pdf", &bytes).await?;
    let new_file: Uuid = stored.get("id").and_then(Value::as_str).and_then(|v| v.parse().ok()).ok_or_else(|| Error::internal("stored file without id"))?;
    document::attach(hc.tx, hc.ctx.tenant, new_file, "SignRequest", doc_id(doc)?).await?;
    doc.insert("document".into(), json!(format!("/files/{new_file}")));
    doc.insert("page_count".into(), Value::Null);
    document::derive(hc, doc).await?;
    let page = doc.get("page_count").and_then(Value::as_i64).unwrap_or(1);
    let fields: Vec<Value> = signing
        .iter()
        .enumerate()
        .map(|(n, r)| {
            let (x, y) = pdf::signature_box(n, size.width);
            json!({"id": Uuid::now_v7().to_string(), "role": s(r, "role"), "field_type": "Signature", "label": format!("{} signature", s(r, "role").unwrap_or_default()),
                   "required": true, "page": page, "x": x, "y": y, "width": 200, "height": 50})
        })
        .collect();
    doc.insert("fields".into(), Value::Array(fields));
    doc.insert("signature_page".into(), json!(page));
    Ok(())
}

/// Requests made to be sent whose document was not readable when they were made: their signature page added and
/// sent now. One that cannot be sent stays a draft for its sender, told why once.
pub(crate) async fn send_pending(k: &ferrum_kernel::Kernel, ctx: &Ctx) -> Result<usize> {
    let mut tx = k.db.tenant_tx(ctx.tenant).await?;
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "select id from e_sign_request where tenant_id = $1 and status = 'Draft' and coalesce(send_on_create, false) and not coalesce(converting, false) \
         order by created_at limit 100",
    )
    .bind(ctx.tenant)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let mut sent = 0;
    for id in ids {
        let mut tx = k.db.tenant_tx(ctx.tenant).await?;
        match k.update_tx(ctx, &mut tx, "SignRequest", id, Doc::new(), None).await {
            Ok(_) => {
                tx.commit().await?;
                sent += 1;
            }
            Err(e) => {
                tx.rollback().await?;
                let mut tx = k.db.tenant_tx(ctx.tenant).await?;
                let doc = k.get_tx(ctx, &mut tx, "SignRequest", id, false).await?;
                k.set_values_tx(ctx, &mut tx, "SignRequest", id, crate::request::obj(json!({"send_on_create": false}))).await?;
                let title = format!("{} could not be sent", s(&doc, "number").unwrap_or_default());
                crate::notice::notify_sender(&mut tx, ctx.tenant, &doc, &title, Some(&e.to_string())).await?;
                request_failed(&mut tx, ctx, &doc, id, &e.to_string()).await?;
                tx.commit().await?;
            }
        }
    }
    Ok(sent)
}

/// For a process or automation waiting on a request that could not go, as for one that ended.
async fn request_failed(tx: &mut Tx, ctx: &Ctx, doc: &Doc, id: Uuid, reason: &str) -> Result<()> {
    let payload = json!({"request": s(doc, "id"), "number": s(doc, "number"), "reason": reason,
                         "reference_entity": s(doc, "reference_entity"), "reference_id": s(doc, "reference_id")});
    ferrum_kernel::outbox::enqueue(tx, ctx.tenant, &format!("{}.request_failed", crate::PACKAGE), Some("SignRequest"), Some(id), payload).await
}

/// An Office file converted: the request's row of it (none: the main document), the Office file's path, the PDF made, and
/// what it was made from (`<name> <sha256>`).
struct Made {
    row: Option<Uuid>,
    path: String,
    pdf: Uuid,
    from: String,
}

/// Drafts whose documents include an Office file (`converting`): each file is made a PDF by the server's PDF service
/// outside any transaction, then put in place under the request's lock only where the draft still holds that Office file;
/// the request's own update then measures the PDF and, for one made to be sent, sends it. With no PDF service (or a file
/// it cannot convert) the draft stays, no longer sent by itself, and its sender is told why.
pub(crate) async fn convert_pending(k: &Kernel, ctx: &Ctx) -> Result<usize> {
    let mut tx = k.db.tenant_tx(ctx.tenant).await?;
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "select id from e_sign_request where tenant_id = $1 and status = 'Draft' and coalesce(converting, false) order by created_at limit 20",
    )
    .bind(ctx.tenant)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let mut done = 0;
    for id in ids {
        match convert_one(k, ctx, id).await {
            Ok(true) => done += 1,
            Ok(false) => {}
            // Left for the next run, a few times: then the draft says why, as for a file that cannot be converted.
            Err(e) => {
                tracing::warn!(tenant = %ctx.tenant, request = %id, "making a PDF of an Office document failed: {e}");
                if tried_enough(k, ctx, id).await.unwrap_or(false) {
                    let why = format!("it could not be made a PDF after {CONVERT_TRIES} tries: {}", crate::clean(&e.to_string(), 300));
                    if let Err(e) = not_converted(k, ctx, id, &why).await {
                        tracing::warn!(tenant = %ctx.tenant, request = %id, "recording a failed conversion failed: {e}");
                    }
                }
            }
        }
    }
    Ok(done)
}

/// How many runs may fail to make a draft's PDF for a passing reason before the draft says why.
const CONVERT_TRIES: i64 = 5;

/// One more failed run for the draft (under its lock): whether that was the last allowed.
async fn tried_enough(k: &Kernel, ctx: &Ctx, id: Uuid) -> Result<bool> {
    let mut tx = k.db.tenant_tx(ctx.tenant).await?;
    let doc = crate::lock_request(k, ctx, &mut tx, id).await?;
    let n = crate::int(&doc, "convert_tries") + 1;
    k.set_values_tx(ctx, &mut tx, "SignRequest", id, crate::request::obj(json!({"convert_tries": n}))).await?;
    tx.commit().await?;
    Ok(n >= CONVERT_TRIES)
}

async fn forget(k: &Kernel, ctx: &Ctx, files: Vec<Uuid>) {
    for f in files {
        let _ = k.delete_file(ctx, f).await;
    }
}

async fn convert_one(k: &Kernel, ctx: &Ctx, id: Uuid) -> Result<bool> {
    let mut tx = k.db.tenant_tx(ctx.tenant).await?;
    let doc = k.get_tx(ctx, &mut tx, "SignRequest", id, false).await?;
    tx.commit().await?;
    let mut sources: Vec<(Option<Uuid>, Option<String>)> = vec![(None, s(&doc, "document").map(str::to_string))];
    sources.extend(rows(&doc, "more_documents").iter().map(|r| (crate::id(r, "id"), s(r, "document").map(str::to_string))));
    let mut made: Vec<Made> = Vec::new();
    let mut failure: Option<String> = None;
    // Outside any transaction: the PDF service may take a while.
    for (row, path) in sources {
        let Some((path, file)) = path.and_then(|p| document::file_id(&p).map(|f| (p, f))) else { continue };
        let read = k.read_file(ctx, file).await;
        let (name, _, bytes) = match read {
            Ok(v) => v,
            Err(e) => {
                forget(k, ctx, made.iter().map(|m| m.pdf).collect()).await;
                return Err(e);
            }
        };
        if !document::office(&name, &bytes) {
            continue;
        }
        let sha = hex::encode(Sha256::digest(&bytes));
        let pdf = match k.convert_to_pdf(&name, &bytes).await {
            Ok(pdf) => pdf,
            Err(Error::Unavailable(_)) => {
                failure = Some("Office files need the PDF service on this server".into());
                break;
            }
            Err(Error::Invalid(m)) => {
                failure = Some(m);
                break;
            }
            Err(e) => {
                forget(k, ctx, made.iter().map(|m| m.pdf).collect()).await;
                return Err(e);
            }
        };
        let stem = name.rsplit_once('.').map_or(name.as_str(), |(stem, _)| stem);
        let stored = match k.store_file(ctx, None, &format!("{stem}.pdf"), "application/pdf", &pdf).await {
            Ok(v) => v,
            Err(e) => {
                forget(k, ctx, made.iter().map(|m| m.pdf).collect()).await;
                return Err(e);
            }
        };
        let Some(pdf) = stored.get("id").and_then(Value::as_str).and_then(|v| v.parse::<Uuid>().ok()) else {
            forget(k, ctx, made.iter().map(|m| m.pdf).collect()).await;
            return Err(Error::internal("stored file without id"));
        };
        made.push(Made { row, path, pdf, from: crate::clean(&format!("{name} {sha}"), 255) });
    }
    if let Some(why) = failure {
        forget(k, ctx, made.iter().map(|m| m.pdf).collect()).await;
        not_converted(k, ctx, id, &why).await?;
        return Ok(false);
    }
    // Under the request's lock: each PDF replaces its Office file only where the draft still holds that file.
    let mut tx = k.db.tenant_tx(ctx.tenant).await?;
    let doc = crate::lock_request(k, ctx, &mut tx, id).await?;
    if s(&doc, "status") != Some("Draft") {
        tx.rollback().await?;
        forget(k, ctx, made.iter().map(|m| m.pdf).collect()).await;
        return Ok(false);
    }
    let mut patch = json!({"converting": false});
    let mut more = rows(&doc, "more_documents");
    let (mut used, mut unused) = (Vec::new(), Vec::new());
    for m in &made {
        let current = match m.row {
            None => s(&doc, "document").map(str::to_string),
            Some(r) => more.iter().find(|x| crate::id(x, "id") == Some(r)).and_then(|x| s(x, "document")).map(str::to_string),
        };
        if current.as_deref() != Some(m.path.as_str()) {
            unused.push(m.pdf);
            continue;
        }
        document::attach(&mut tx, ctx.tenant, m.pdf, "SignRequest", id).await?;
        used.push(m.pdf);
        let path = format!("/files/{}", m.pdf);
        match m.row {
            None => {
                patch["document"] = json!(path);
                patch["converted_from"] = json!(m.from);
            }
            Some(r) => {
                if let Some(x) = more.iter_mut().find(|x| crate::id(x, "id") == Some(r)) {
                    x.insert("document".into(), json!(path));
                    x.insert("converted_from".into(), json!(m.from));
                }
            }
        }
    }
    if made.iter().any(|m| m.row.is_some()) {
        patch["more_documents"] = json!(more);
    }
    // The request's own update measures the PDFs and checks the fields as for any PDF (and sends one made to be sent).
    match k.update_tx(ctx, &mut tx, "SignRequest", id, crate::request::obj(patch), None).await {
        Ok(_) => {
            tx.commit().await?;
            forget(k, ctx, unused).await;
            Ok(!used.is_empty())
        }
        Err(e @ (Error::Invalid(_) | Error::Validation(_))) => {
            tx.rollback().await?;
            forget(k, ctx, made.iter().map(|m| m.pdf).collect()).await;
            not_converted(k, ctx, id, &e.to_string()).await?;
            Ok(false)
        }
        Err(e) => {
            tx.rollback().await?;
            forget(k, ctx, made.iter().map(|m| m.pdf).collect()).await;
            Err(e)
        }
    }
}

/// The draft's Office file could not be made a PDF (or the draft then not taken): it stays a draft, no longer sent by
/// itself, and its sender is told why; one made to be sent says so on the outbox, as one that could not be sent does.
async fn not_converted(k: &Kernel, ctx: &Ctx, id: Uuid, why: &str) -> Result<()> {
    let mut tx = k.db.tenant_tx(ctx.tenant).await?;
    let doc = crate::lock_request(k, ctx, &mut tx, id).await?;
    if s(&doc, "status") != Some("Draft") {
        tx.rollback().await?;
        return Ok(());
    }
    let queued = crate::b(&doc, "send_on_create");
    k.set_values_tx(ctx, &mut tx, "SignRequest", id, crate::request::obj(json!({"converting": false, "send_on_create": false}))).await?;
    let title = format!("{} could not be made a PDF", s(&doc, "number").unwrap_or_default());
    crate::notice::notify_sender(&mut tx, ctx.tenant, &doc, &title, Some(why)).await?;
    if queued {
        request_failed(&mut tx, ctx, &doc, id, why).await?;
    }
    tx.commit().await?;
    Ok(())
}

/// Says on the outbox that a request about a record ended, for processes waiting on it; one that ended without completing
/// releases a payment collected at signing (S11-G8: decline, void and expiry all pass here).
pub(crate) async fn ended(k: &Kernel, tx: &mut Tx, ctx: &Ctx, request: &Doc, status: &str) -> Result<()> {
    if matches!(status, "Declined" | "Voided" | "Expired") {
        crate::payments::release(k, ctx, tx, request, status).await?;
    }
    let name = match status {
        "Completed" => "request_completed",
        "Declined" => "request_declined",
        "Expired" => "request_expired",
        "Voided" => "request_voided",
        _ => return Ok(()),
    };
    let mut payload = json!({"request": s(request, "id"), "number": s(request, "number"), "status": status,
                         "reference_entity": s(request, "reference_entity"), "reference_id": s(request, "reference_id"),
                         "sealed_document": s(request, "sealed_document"),
                         "documents": document::documents(request).iter().map(|d| json!({"name": d.name, "sealed_document": d.sealed_document, "sealed_sha256": d.sealed_sha256})).collect::<Vec<_>>()});
    if status == "Voided" {
        payload["reason"] = json!(s(request, "void_reason"));
    }
    ferrum_kernel::outbox::enqueue(tx, ctx.tenant, &format!("{}.{name}", crate::PACKAGE), Some("SignRequest"), Some(doc_id(request)?), payload).await
}
