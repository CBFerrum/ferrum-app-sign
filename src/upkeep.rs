//! Maintenance, every minute: expire overdue requests, send due reminders, retry sealing that
//! failed. Each item is re-checked under its request's row lock and changed in one transaction
//! with its audit event and its email, so it happens exactly once however often this runs. A
//! failing item is logged and does not stop the others; the first error is returned.

use crate::event::{self, Entry};
use crate::notice::{self, Outbox};
use crate::request::{OPEN, obj, set_signer};
use crate::{child_table, human, int, now, rows, s, seal, settings, time, ts};
use chrono::Duration;
use ferrum_kernel::{Ctx, Error, Kernel, Result, with_retry};
use serde_json::json;
use uuid::Uuid;

/// Items handled per tenant and step in one round.
const BATCH: i64 = 100;
/// Sealing is retried this long after the request last changed (the last signature seals at once). Which requests wait
/// for it is `seal::ready` in SQL: in progress, unsealed, signed by everyone who signs (`request::signed_by_all`). Old
/// Completed requests without a seal are tried at once (`seal::legacy`).
const SEAL_RETRY_MINUTES: i64 = 2;

pub async fn run(k: &Kernel, tenant: Uuid) -> Result<()> {
    let ctx = Ctx::system(tenant, k.registry.schema(tenant).await?);
    let mut first_error = None;
    let steps = [
        // Office files are made PDFs before the drafts waiting for them are sent.
        ("converting", crate::envelope::convert_pending(k, &ctx).await),
        ("sending", crate::envelope::send_pending(k, &ctx).await),
        ("expiry", expire(k, &ctx).await),
        ("reminders", remind(k, &ctx).await),
        ("bulk sending", crate::bulk::send_due(k, &ctx).await),
        ("sealing", reseal(k, &ctx).await),
        ("seal check", check_seals(k, &ctx).await),
        ("provider steps", crate::provider::forget_stale(k, &ctx).await),
        ("payments", crate::payments::recheck(k, &ctx).await),
    ];
    for (step, outcome) in steps {
        match outcome {
            Ok(0) => {}
            Ok(n) => tracing::info!(%tenant, step, n, "sign maintenance"),
            Err(e) => {
                tracing::warn!(%tenant, step, "sign maintenance failed: {e}");
                first_error.get_or_insert(e);
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}

/// Runs `item` for each id; failures are logged and the first is returned after the rest ran.
async fn each<F, Fut>(ids: Vec<Uuid>, step: &str, item: F) -> Result<usize>
where
    F: Fn(Uuid) -> Fut,
    Fut: std::future::Future<Output = Result<bool>>,
{
    let (mut done, mut first) = (0, None);
    for id in ids {
        match item(id).await {
            Ok(true) => done += 1,
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(%id, step, "sign maintenance item failed: {e}");
                first.get_or_insert(e);
            }
        }
    }
    first.map_or(Ok(done), Err)
}

async fn expire(k: &Kernel, ctx: &Ctx) -> Result<usize> {
    let signers = child_table(ctx, "SignRequest", "signers")?;
    let mut tx = k.db.tenant_tx(ctx.tenant).await?;
    let ids: Vec<Uuid> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "select r.id from e_sign_request r where r.tenant_id = $1 and r.status in ('Sent', 'In Progress') and r.expires_at <= now() \
         and exists (select 1 from {signers} s where s.tenant_id = r.tenant_id and s.parent_id = r.id and s.status is distinct from 'Signed' \
           and s.status is distinct from 'Not Needed' and s.action is distinct from 'Receive a Copy') \
         order by r.expires_at limit {BATCH}"
    )))
    .bind(ctx.tenant)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    each(ids, "expiry", |id| {
        with_retry(move || async move {
            let mut tx = k.db.tenant_tx(ctx.tenant).await?;
            let doc = crate::lock_request(k, ctx, &mut tx, id).await?;
            let open = OPEN.contains(&s(&doc, "status").unwrap_or_default());
            let all_signed = crate::request::signed_by_all(&doc);
            let Some(at) = time(&doc, "expires_at").filter(|t| *t <= now() && open && !all_signed) else {
                tx.rollback().await?;
                return Ok(false);
            };
            let done = k.update_tx(ctx, &mut tx, "SignRequest", id, obj(json!({"status": "Expired"})), None).await?;
            crate::envelope::ended(k, &mut tx, ctx, &done, "Expired").await?;
            event::record(k, ctx, &mut tx, &done, Entry::new("Expired", "system").details(format!("Signing links stopped working at {}", human(at)))).await?;
            let title = format!("{} expired before everyone signed", s(&done, "number").unwrap_or_default());
            notice::notify_sender(&mut tx, ctx.tenant, &done, &title, s(&done, "title")).await?;
            tx.commit().await?;
            Ok(true)
        })
    })
    .await
}

async fn remind(k: &Kernel, ctx: &Ctx) -> Result<usize> {
    let mut tx = k.db.tenant_tx(ctx.tenant).await?;
    let settings = settings::load(k, ctx, &mut tx).await?;
    let signers = child_table(ctx, "SignRequest", "signers")?;
    let due: Vec<(Uuid, Uuid)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "select s.parent_id, s.id from {signers} s join e_sign_request r on r.tenant_id = s.tenant_id and r.id = s.parent_id \
         where s.tenant_id = $1 and r.status in ('Sent', 'In Progress') and r.expires_at > now() and s.status in ('Sent', 'Viewed') \
         and coalesce(s.delivery, 'Email') = 'Email' \
         and coalesce(s.reminders_sent, 0) < coalesce(r.max_reminders, $2) and coalesce(r.reminder_every_days, $3) > 0 \
         and greatest(s.sent_at, s.last_reminded_at) <= now() - make_interval(days => coalesce(r.reminder_every_days, $3)::int) \
         order by greatest(s.sent_at, s.last_reminded_at) limit {BATCH}"
    )))
    .bind(ctx.tenant)
    .bind(settings.max_reminders)
    .bind(settings.reminder_every_days as i32)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let (every_default, max_default) = (settings.reminder_every_days, settings.max_reminders);
    let pairs: Vec<Uuid> = due.iter().map(|(_, sid)| *sid).collect();
    each(pairs, "reminders", |sid| {
        let rid = due.iter().find(|(_, x)| *x == sid).map(|(r, _)| *r).unwrap_or_default();
        with_retry(move || async move {
            let mut tx = k.db.tenant_tx(ctx.tenant).await?;
            let doc = crate::lock_request(k, ctx, &mut tx, rid).await?;
            let at = now();
            // The request's own cadence and maximum, else the workspace's.
            let every = doc.get("reminder_every_days").and_then(serde_json::Value::as_i64).unwrap_or(every_default);
            let max = doc.get("max_reminders").and_then(serde_json::Value::as_i64).unwrap_or(max_default);
            let sg = rows(&doc, "signers").into_iter().find(|r| crate::id(r, "id") == Some(sid));
            let since = sg.as_ref().and_then(|r| time(r, "sent_at").into_iter().chain(time(r, "last_reminded_at")).max());
            let due_now = sg.as_ref().is_some_and(|r| matches!(s(r, "status"), Some("Sent" | "Viewed")) && int(r, "reminders_sent") < max)
                && OPEN.contains(&s(&doc, "status").unwrap_or_default())
                && time(&doc, "expires_at").is_some_and(|t| t > at)
                && every > 0
                && since.is_some_and(|t| t + Duration::days(every) <= at);
            let (Some(sg), true) = (sg, due_now) else {
                tx.rollback().await?;
                return Ok(false);
            };
            let count = int(&sg, "reminders_sent") + 1;
            set_signer(k, ctx, &mut tx, sid, json!({"reminders_sent": count, "last_reminded_at": ts(at)})).await?;
            let out = Outbox::load(k, ctx, &mut tx).await?;
            let emailed = out.invite(k, ctx, &mut tx, &doc, &sg, true).await?;
            if !emailed {
                let title = format!("{} has not signed {} yet", s(&sg, "name").unwrap_or("A signer"), s(&doc, "number").unwrap_or_default());
                notice::notify_sender(&mut tx, ctx.tenant, &doc, &title, Some(&format!("Remind them with their link: {}", out.link(&doc, &sg)?))).await?;
            }
            let detail = format!("Automatic reminder {count} of {max}{}", if emailed { ", emailed" } else { ", sender notified" });
            event::record(k, ctx, &mut tx, &doc, Entry::new("Reminded", "system").signer(&sg).details(detail)).await?;
            tx.commit().await?;
            Ok(true)
        })
    })
    .await
}

async fn reseal(k: &Kernel, ctx: &Ctx) -> Result<usize> {
    let signers = child_table(ctx, "SignRequest", "signers")?;
    let mut tx = k.db.tenant_tx(ctx.tenant).await?;
    // Fully signed requests still in progress (the retry of a seal that failed), and old Completed ones an earlier release
    // left without their seal, whatever their signers say: they are sealed, or a person is told.
    let ids: Vec<Uuid> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "select r.id from e_sign_request r where r.tenant_id = $1 and r.sealed_document is null and ( \
           (r.status = 'In Progress' and r.updated_at < now() - make_interval(mins => {SEAL_RETRY_MINUTES}) \
            and exists (select 1 from {signers} s where s.tenant_id = r.tenant_id and s.parent_id = r.id and s.status = 'Signed') \
            and not exists (select 1 from {signers} s where s.tenant_id = r.tenant_id and s.parent_id = r.id and s.status is distinct from 'Signed' \
              and s.status is distinct from 'Not Needed' and s.action is distinct from 'Receive a Copy')) \
           or r.status = 'Completed') \
         order by r.updated_at limit 20"
    )))
    .bind(ctx.tenant)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    each(ids, "sealing", |id| seal::seal(k, ctx.tenant, id)).await.map_err(|e| match e {
        Error::Invalid(m) => Error::Invalid(format!("sealing failed: {m}")),
        other => other,
    })
}

/// Once no Completed request lacks its seal, has the database check `sign_completed_is_sealed` over the rows that were
/// there before it was added (`not valid`, `sql/002`). The check only reads (it holds no write), a second run finds nothing
/// to do, and while one such request is left it waits.
pub(crate) async fn check_seals(k: &Kernel, ctx: &Ctx) -> Result<usize> {
    let mut tx = k.db.tenant_tx(ctx.tenant).await?;
    let unchecked: bool = sqlx::query_scalar(
        "select exists (select 1 from pg_constraint where conname = 'sign_completed_is_sealed' and conrelid = 'e_sign_request'::regclass and not convalidated)",
    )
    .fetch_one(&mut *tx)
    .await?;
    let left: bool = unchecked
        && sqlx::query_scalar("select exists (select 1 from e_sign_request where status = 'Completed' and (sealed_document is null or sealed_sha256 is null))")
            .fetch_one(&mut *tx)
            .await?;
    if !unchecked || left {
        tx.rollback().await?;
        return Ok(0);
    }
    sqlx::query("alter table e_sign_request validate constraint sign_completed_is_sealed").execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(1)
}
