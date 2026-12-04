//! Payment at signing (S11-G8, the `sign_payments` package, with Payments). A request may collect `payment_amount` from the
//! signer whose role is `payment_role`, through the payment account `spay_account`: they authorise it on Payments' page
//! before they sign (`POST /signing/{token}/payment`), it is taken when the last signer has signed (`seal::complete`), and
//! released when the request ends without that (decline, void, expiry: `envelope::ended`).
//!
//! Payments' operations are called through the platform's gate as Sign (the `uses` of `packages/sign_payments/package.yaml`),
//! each once per key, in the request's transaction under its lock. Payments' events are hints: each is claimed once, then
//! the payment is read and the request moved by what it says now; upkeep reads the payments it waits for, so a lost event
//! changes nothing. Money that lands on a payment after it was closed is Payments' to give back.

use crate::event::{self, Entry};
use crate::notice::{self, Outbox};
use crate::{id, int, now, rows, s, ts};
use async_trait::async_trait;
use ferrum_domain::util::{d, money, sys};
use ferrum_kernel::capability::Invocation;
use ferrum_kernel::outbox::{self, Event};
use ferrum_kernel::{Ctx, Doc, DocHook, Error, EventSink, FieldError, HookCtx, Kernel, Result, Tx, with_retry};
use rust_decimal::{Decimal, RoundingStrategy};
use serde_json::{Value, json};
use uuid::Uuid;

pub(crate) const PACKAGE: &str = "sign_payments";

/// Payments' operations Sign's payment at signing uses: each declared in its package with the versions it was built for.
pub(crate) const CREATE: &str = "payments.payment_intent.create";
pub(crate) const READ: &str = "payments.payment_intent.read";
pub(crate) const CAPTURE: &str = "payments.payment_intent.capture";
pub(crate) const VOID: &str = "payments.payment_intent.void";
pub(crate) const ACCOUNT: &str = "payments.payment_account.read";

/// Who claims Payments' events here (`outbox::first_time`).
const CONSUMER: &str = "sign.payments";
/// The payment statuses upkeep follows by reading the payment.
const FOLLOWED: [&str; 3] = ["Awaiting", "Capturing", "Voiding"];

/// Whether the workspace has Sign's Payments connector.
pub(crate) fn installed(ctx: &Ctx) -> bool {
    ctx.schema.packages.iter().any(|p| p == PACKAGE)
}

/// Payments' operation `capability` on `input`, as Sign (with the system's rights: what it does is Sign's consequence, not
/// the person's), in `tx`, once per `key` when one is given: its result.
async fn call(k: &Kernel, ctx: &Ctx, tx: &mut Tx, capability: &str, input: Value, key: Option<String>) -> Result<Value> {
    let mut inv = Invocation::new(capability, input);
    if let Some(key) = key {
        inv = inv.key(key);
    }
    Ok(k.call_tx(&crate::keys::handle(k)?, &sys(ctx), tx, &inv).await?.result)
}

/// The request's payment, read from Payments.
async fn read(k: &Kernel, ctx: &Ctx, tx: &mut Tx, payment: &str) -> Result<Value> {
    call(k, ctx, tx, READ, json!({"id": payment}), None).await
}

/// Whether `signer` is the one who pays (the request's `payment_role`).
fn payer(request: &Doc, signer: &Doc) -> bool {
    let role = |v: Option<&str>| crate::document::role_key(v.unwrap_or_default());
    s(request, "payment_role").is_some() && role(s(request, "payment_role")) == role(s(signer, "role"))
}

/// The signer row that pays, if any.
fn payer_row(request: &Doc) -> Option<Doc> {
    rows(request, "signers").into_iter().find(|r| payer(request, r) && !crate::request::copy_only(r))
}

/// Whether the request collects a payment.
fn asks(request: &Doc) -> bool {
    d(request, "payment_amount") > Decimal::ZERO
}

/// Send: a request that collects a payment needs the connector, its account (one that can hold a payment until signing
/// completes) and the role of a signer who signs. Each refusal on its field.
pub(crate) async fn check_send(k: &Kernel, ctx: &Ctx, tx: &mut Tx, doc: &Doc, errors: &mut Vec<FieldError>) -> Result<()> {
    if !asks(doc) {
        return Ok(());
    }
    if !installed(ctx) {
        errors.push(FieldError::new("payment_amount", "collecting a payment needs the Payments app and Sign's Payments connector (sign_payments)"));
        return Ok(());
    }
    if payer_row(doc).is_none() {
        errors.push(FieldError::new("payment_role", "name the signer role that pays"));
    }
    let Some(account) = id(doc, "spay_account") else {
        errors.push(FieldError::new("spay_account", "choose the payment account"));
        return Ok(());
    };
    // The maker sends money's way through an account only where they may see it themselves (read as them, not as Sign).
    if !ctx.is_system {
        let theirs = k.call_tx(&crate::keys::handle(k)?, ctx, tx, &Invocation::new(ACCOUNT, json!({"id": account}))).await;
        match theirs {
            Ok(_) => {}
            Err(e @ (Error::Retryable(_) | Error::Unavailable(_))) => return Err(e),
            Err(_) => {
                errors.push(FieldError::new("spay_account", "you may not use this payment account"));
                return Ok(());
            }
        }
    }
    match currency(k, ctx, tx, account).await {
        Ok((code, places, a)) => {
            if a.get("holds_money") != Some(&Value::Bool(true)) {
                errors.push(FieldError::new("spay_account", "this payment account cannot hold a payment until signing completes"));
            }
            // Never rounded on the way: an amount finer than the account's currency is refused here.
            let amount = d(doc, "payment_amount");
            if amount.round_dp(places) != amount {
                let code = code.unwrap_or_else(|| "the account's currency".into());
                errors.push(FieldError::new("payment_amount", format!("{} is finer than {code} allows ({places} decimal places)", amount.normalize())));
            }
        }
        Err(e @ (Error::Retryable(_) | Error::Unavailable(_))) => return Err(e),
        Err(e) => errors.push(FieldError::new("spay_account", e.to_string())),
    }
    Ok(())
}

/// On a sent request, the payment's terms no longer change.
pub struct PaymentHook;

#[async_trait]
impl DocHook for PaymentHook {
    async fn before_validate(&self, hc: &mut HookCtx<'_>, doc: &mut Doc) -> Result<()> {
        let Some(rid) = id(doc, "id").filter(|_| doc.contains_key("created_at")) else { return Ok(()) };
        let stored: Option<(String, Option<Decimal>, Option<String>, Option<Uuid>)> =
            sqlx::query_as("select status, payment_amount, payment_role, spay_account from e_sign_request where tenant_id = $1 and id = $2")
                .bind(hc.ctx.tenant)
                .bind(rid)
                .fetch_optional(&mut **hc.tx)
                .await?;
        let Some((status, amount, role, account)) = stored else { return Ok(()) };
        if status == "Draft" {
            return Ok(());
        }
        // Only what the write carries is compared (a write of other fields leaves these out).
        let changed = (doc.contains_key("payment_amount") && d(doc, "payment_amount") != amount.unwrap_or_default())
            || (doc.contains_key("payment_role") && s(doc, "payment_role").map(str::to_string) != role)
            || (doc.contains_key("spay_account") && id(doc, "spay_account") != account);
        if changed {
            return Err(Error::field("payment_amount", "the payment of a sent request does not change"));
        }
        Ok(())
    }
}

/// Sign: the paying signer signs only once their payment is authorised. Other signers are not held by it.
///
/// Without the connector (removed after the request was sent) the payer is still held, and told plainly: the request asks a
/// payment that cannot be taken now. The sender, told when the payer asks to pay, voids it and sends one without the payment
/// (or has the connector installed again); a sent request's terms never change.
pub(crate) fn gate(ctx: &Ctx, request: &Doc, signer: &Doc) -> Result<()> {
    if asks(request) && payer(request, signer) && s(request, "payment_status") != Some("Authorized") {
        if !installed(ctx) {
            return Err(Error::invalid("this request asks for a payment that cannot be taken now: use Pay to sign to tell the sender"));
        }
        return Err(Error::invalid("pay before you sign: use Pay to sign on this page"));
    }
    Ok(())
}

/// What the payer is told when the workspace can no longer take the payment the request asks.
pub(crate) const UNAVAILABLE: &str = "this request asks for a payment that cannot be taken now: the sender has been told";

/// What the signer's page shows of the payment: how much, in which currency, where it stands, and whether this signer pays.
pub(crate) async fn view(k: &Kernel, ctx: &Ctx, tx: &mut Tx, request: &Doc, signer: &Doc) -> Result<Value> {
    if !asks(request) {
        return Ok(Value::Null);
    }
    if !installed(ctx) {
        return Ok(json!({"amount": money(d(request, "payment_amount")), "currency": null, "status": "Unavailable", "mine": payer(request, signer)}));
    }
    let currency = match id(request, "spay_account") {
        Some(a) => currency(k, ctx, tx, a).await?.0,
        None => None,
    };
    Ok(json!({"amount": money(d(request, "payment_amount")), "currency": currency, "status": s(request, "payment_status"), "mine": payer(request, signer)}))
}

/// The account's currency: its code and its places, and the account as read (Payments' declared read). The currency is the
/// platform's own core record (package `core`), not another app's.
async fn currency(k: &Kernel, ctx: &Ctx, tx: &mut Tx, account: Uuid) -> Result<(Option<String>, u32, Value)> {
    let acct = call(k, ctx, tx, ACCOUNT, json!({"id": account}), None).await?;
    let cur = match acct.get("currency").and_then(Value::as_str).and_then(|c| c.parse::<Uuid>().ok()) {
        Some(c) => Some(k.get_tx(&sys(ctx), tx, "Currency", c, false).await?),
        None => None,
    };
    let code = cur.as_ref().and_then(|c| s(c, "code")).map(str::to_string);
    let places = cur.as_ref().and_then(|c| c.get("precision")).and_then(Value::as_i64).unwrap_or(2).clamp(0, 6) as u32;
    Ok((code, places, acct))
}

/// `POST /signing/{token}/payment` (under the request's lock, the link opened): the paying signer's payment page. One payment
/// per attempt (`sign-pay:{request}`, then `:{n}` after a lapse); a payment still payable is answered again. Nothing of the
/// signer's link goes to Payments (no return address: the signing page opens the payment page beside itself and reads its
/// own state until the payment is confirmed), so no reader of payments can open the signer's page.
/// Without the connector the sender is told (in this transaction, which the caller commits) and the payer answered plainly.
pub(crate) async fn start(k: &Kernel, ctx: &Ctx, tx: &mut Tx, request: &Doc, signer: &Doc) -> Result<Value> {
    if !asks(request) {
        return Err(Error::invalid("no payment is asked on this request"));
    }
    if !payer(request, signer) {
        return Err(Error::Forbidden("another signer pays for this request".into()));
    }
    if !installed(ctx) {
        let title = format!(
            "{} asks for a payment this workspace can no longer take (Sign's Payments connector is not installed): void it and send it without the payment, or install the connector again",
            s(request, "number").unwrap_or_default()
        );
        notice::notify_sender(tx, ctx.tenant, request, &title, None).await?;
        return Err(Error::Unavailable(UNAVAILABLE.into()));
    }
    if !matches!(s(request, "status"), Some("Sent" | "In Progress")) {
        return Err(Error::Conflict("the request changed meanwhile: open your link again".into()));
    }
    let status = s(request, "payment_status");
    if !matches!(status, None | Some("Lapsed" | "Awaiting")) {
        return Err(Error::invalid("your payment is already made"));
    }
    let rid = crate::doc_id(request)?;
    if status == Some("Awaiting")
        && let Some(pi) = s(request, "payment_ref")
    {
        let p = read(k, ctx, tx, pi).await?;
        let payable = matches!(p.get("status").and_then(Value::as_str), Some("Open" | "Awaiting Payer")) && p.get("closing").is_none_or(Value::is_null);
        if payable && let Some(url) = p.get("pay_url").and_then(Value::as_str) {
            return Ok(json!({"pay_url": url}));
        }
    }
    let n = int(request, "payment_attempt");
    let account = id(request, "spay_account").ok_or_else(|| Error::invalid("the request names no payment account"))?;
    let (_, places, acct) = currency(k, ctx, tx, account).await?;
    // Exact in the currency (checked at send); rounded only as a last guard.
    let amount = d(request, "payment_amount").round_dp_with_strategy(places, RoundingStrategy::MidpointAwayFromZero);
    let min = acct.get("min_page_minutes").and_then(Value::as_i64).unwrap_or(0);
    let mut expires = now() + chrono::Duration::minutes(min.max(30));
    if let Some(end) = crate::time(request, "expires_at") {
        expires = expires.min(end);
    }
    let description: String = format!("{} {}", s(request, "number").unwrap_or_default(), s(request, "title").unwrap_or_default()).chars().take(200).collect();
    let values = json!({
        "account": account.to_string(), "amount": money(amount), "capture": "Manual", "payer_email": s(signer, "email"), "payer_name": s(signer, "name"),
        "description": description, "source_entity": "SignRequest", "source_id": rid.to_string(), "purpose": "signing",
        "expires_at": ts(expires),
    });
    let key = if n == 0 { format!("sign-pay:{rid}") } else { format!("sign-pay:{rid}:{n}") };
    let made = match call(k, ctx, tx, CREATE, json!({"values": values}), Some(key)).await {
        Ok(m) => m,
        Err(e @ Error::Retryable(_)) => return Err(e),
        Err(e) => {
            tracing::warn!(tenant = %ctx.tenant, request = %rid, "a payment at signing could not be started: {e}");
            return Err(Error::Unavailable("the payment cannot be started right now: try again in a little while".into()));
        }
    };
    let payment = made.get("id").and_then(Value::as_str).ok_or_else(|| Error::internal("Payments answered without its payment"))?.to_string();
    let url = made.get("pay_url").and_then(Value::as_str).ok_or_else(|| Error::internal("Payments answered without its payment page"))?.to_string();
    k.set_values_tx(&sys(ctx), tx, "SignRequest", rid, crate::request::obj(json!({"payment_status": "Awaiting", "payment_ref": payment}))).await?;
    Ok(json!({"pay_url": url}))
}

/// Completion (in `seal::complete`'s transaction, the request marked Completed): an authorised payment is taken, once
/// (`sign-capture:{request}`). Refused for good, the document stays completed and the sender is told; a retryable error is
/// returned (the seal is tried again, and the key makes the capture once).
///
/// The signing completes whatever the payment (everyone has signed): a hold that lapsed before the last signature is
/// recorded "Not Collected", never taken, and the sender is told at once (in the app and by mail) and may ask again.
pub(crate) async fn capture(k: &Kernel, ctx: &Ctx, tx: &mut Tx, request: &Doc) -> Result<()> {
    if !asks(request) || !installed(ctx) {
        return Ok(());
    }
    match s(request, "payment_status") {
        Some("Authorized") => {}
        None | Some("Awaiting" | "Lapsed") => return not_collected(k, ctx, tx, request).await,
        _ => return Ok(()),
    }
    let Some(pi) = s(request, "payment_ref").map(str::to_string) else { return Ok(()) };
    let rid = crate::doc_id(request)?;
    match call(k, ctx, tx, CAPTURE, json!({"id": pi}), Some(format!("sign-capture:{rid}"))).await {
        Ok(_) => set(k, ctx, tx, rid, json!({"payment_status": "Capturing"})).await,
        Err(e @ (Error::Retryable(_) | Error::Unavailable(_))) => Err(e),
        Err(e) => {
            set(k, ctx, tx, rid, json!({"payment_status": "Capture Failed"})).await?;
            event::record(k, &sys(ctx), tx, request, Entry::new("Payment Failed", "system").details(crate::clean(&e.to_string(), 500))).await?;
            not_taken(tx, ctx, request).await
        }
    }
}

/// Ending without completion (decline, void, expiry, in each one's transaction): a payment not yet taken is released, once
/// (`sign-void:{request}`). A refusal that is not retryable is logged and the request ends all the same.
pub(crate) async fn release(k: &Kernel, ctx: &Ctx, tx: &mut Tx, request: &Doc, ending: &str) -> Result<()> {
    if !matches!(s(request, "payment_status"), Some("Awaiting" | "Authorized")) || !installed(ctx) {
        return Ok(());
    }
    let Some(pi) = s(request, "payment_ref").map(str::to_string) else { return Ok(()) };
    let rid = crate::doc_id(request)?;
    match call(k, ctx, tx, VOID, json!({"id": pi, "params": {"reason": ending}}), Some(format!("sign-void:{rid}"))).await {
        Ok(_) => set(k, ctx, tx, rid, json!({"payment_status": "Voiding"})).await,
        Err(e @ Error::Retryable(_)) => Err(e),
        Err(e) => {
            tracing::warn!(tenant = %ctx.tenant, request = %rid, "releasing a payment at signing was refused: {e}");
            Ok(())
        }
    }
}

async fn set(k: &Kernel, ctx: &Ctx, tx: &mut Tx, rid: Uuid, values: Value) -> Result<()> {
    k.set_values_tx(&sys(ctx), tx, "SignRequest", rid, crate::request::obj(values)).await
}

/// The request completed and its payment was not collected (the hold lapsed): said on the request and its trail, and the
/// sender told at once. A payment still under way is not asked again with its key: the next attempt's key is used.
async fn not_collected(k: &Kernel, ctx: &Ctx, tx: &mut Tx, request: &Doc) -> Result<()> {
    let rid = crate::doc_id(request)?;
    // A payment still live is released first (once, `sign-void:{rid}`): a hold paid later must not stay on the card.
    if s(request, "payment_status") == Some("Awaiting") {
        release(k, ctx, tx, request, "Not collected").await?;
    }
    let n = int(request, "payment_attempt") + i64::from(s(request, "payment_status") == Some("Awaiting"));
    set(k, ctx, tx, rid, json!({"payment_status": "Not Collected", "payment_attempt": n})).await?;
    event::record(k, &sys(ctx), tx, request, Entry::new("Payment Failed", "system").details("Not collected: the hold lapsed")).await?;
    let title =
        format!("The payment of {} was not collected: the hold lapsed. Ask for payment again from the request", s(request, "number").unwrap_or_default());
    notice::notify_sender(tx, ctx.tenant, request, &title, None).await?;
    Outbox::load(k, ctx, tx).await?.payment_not_collected(k, ctx, tx, request).await
}

/// The sender's "Ask for Payment Again" on a completed request whose payment was not collected: one new payment of the
/// request's amount through its account, for the signer who pays, outside the signing (taken as soon as it is paid);
/// once per press, keyed by the request and the attempt. Mailed to the payer, else its page is answered to the sender.
pub(crate) async fn ask(k: &Kernel, ctx: &Ctx, tx: &mut Tx, request: &Doc) -> Result<Value> {
    if !asks(request) || !installed(ctx) {
        return Err(Error::invalid("no payment is asked on this request"));
    }
    let was = s(request, "payment_status");
    if s(request, "status") != Some("Completed") || !matches!(was, Some("Not Collected" | "Capture Failed")) {
        return Err(Error::invalid("a payment is asked again only when it was not collected"));
    }
    // A capture refused for good: only once that payment has ended (no hold left on the payer's card).
    if was == Some("Capture Failed")
        && let Some(pi) = s(request, "payment_ref")
    {
        let p = read(k, ctx, tx, pi).await?;
        if !matches!(p.get("status").and_then(Value::as_str), Some("Voided" | "Expired" | "Failed")) {
            return Err(Error::invalid("the earlier payment has not ended yet: ask again once it is released"));
        }
    }
    let payer = payer_row(request).ok_or_else(|| Error::invalid("no signer of the request pays"))?;
    let rid = crate::doc_id(request)?;
    // The payer's own payment used the stored attempt's key: after a refused capture, the next one.
    let n = int(request, "payment_attempt") + i64::from(was == Some("Capture Failed"));
    let account = id(request, "spay_account").ok_or_else(|| Error::invalid("the request names no payment account"))?;
    // Mailed, so it is a payment link: open for the account's link days (default 7), not a page's 60 minutes.
    let (_, _, acct) = currency(k, ctx, tx, account).await?;
    let days = acct.get("link_days").and_then(Value::as_i64).filter(|d| (1..=90).contains(d)).unwrap_or(7);
    let expires = ts(now() + chrono::Duration::days(days));
    let description: String = format!("{} {}", s(request, "number").unwrap_or_default(), s(request, "title").unwrap_or_default()).chars().take(200).collect();
    let values = json!({
        "account": account.to_string(), "amount": money(d(request, "payment_amount")), "capture": "Automatic", "payer_email": s(&payer, "email"),
        "payer_name": s(&payer, "name"), "description": description, "source_entity": "SignRequest", "source_id": rid.to_string(), "purpose": "signing",
        "expires_at": expires,
    });
    let made = call(k, ctx, tx, CREATE, json!({"values": values}), Some(format!("sign-pay:{rid}:{n}"))).await?;
    let payment = made.get("id").and_then(Value::as_str).ok_or_else(|| Error::internal("Payments answered without its payment"))?.to_string();
    let url = made.get("pay_url").and_then(Value::as_str).unwrap_or_default().to_string();
    set(k, ctx, tx, rid, json!({"payment_status": "Awaiting", "payment_ref": payment, "payment_attempt": n + 1})).await?;
    event::record(k, &sys(ctx), tx, request, Entry::new("Payment Asked", &ctx.email).details(format!("payment {payment}"))).await?;
    let emailed = !url.is_empty() && Outbox::load(k, ctx, tx).await?.payment_request(k, ctx, tx, request, &payer, &url).await?;
    Ok(json!({"payment_status": "Awaiting", "emailed": emailed, "pay_url": (!emailed).then_some(url)}))
}

async fn not_taken(tx: &mut Tx, ctx: &Ctx, request: &Doc) -> Result<()> {
    let title = format!("The payment of {} could not be taken: the document stays completed", s(request, "number").unwrap_or_default());
    notice::notify_sender(tx, ctx.tenant, request, &title, None).await
}

/// Brings the request (locked, in `tx`) in step with its payment as it reads now; `topic`, the event that asked (none from
/// upkeep). `true` when something changed.
async fn follow(k: &Kernel, ctx: &Ctx, tx: &mut Tx, request: &Doc, topic: Option<&str>) -> Result<bool> {
    let Some(pi) = s(request, "payment_ref").map(str::to_string) else { return Ok(false) };
    let p = read(k, ctx, tx, &pi).await?;
    let reads = p.get("status").and_then(Value::as_str).unwrap_or_default();
    let open = matches!(s(request, "status"), Some("Sent" | "In Progress"));
    let rid = crate::doc_id(request)?;
    let number = s(request, "number").unwrap_or_default().to_string();
    let payer = payer_row(request);
    let actor = payer.as_ref().and_then(|r| s(r, "email")).unwrap_or("system").to_string();
    match (s(request, "payment_status").unwrap_or_default(), reads) {
        // Asked again after the signing completed: taken as it is paid, or not collected again.
        ("Awaiting", "Captured") if !open => {
            set(k, ctx, tx, rid, json!({"payment_status": "Captured"})).await?;
            event::record(k, &sys(ctx), tx, request, Entry::new("Payment Captured", "system").details(pi)).await?;
        }
        // Asked again with an automatic capture: Payments takes it; nothing to do until it reads Captured.
        ("Awaiting", "Authorized") if !open => return Ok(false),
        ("Awaiting", "Voided" | "Expired" | "Failed") if !open => {
            set(k, ctx, tx, rid, json!({"payment_status": "Not Collected"})).await?;
            let title = format!("The payment asked again for {number} was not made");
            notice::notify_sender(tx, ctx.tenant, request, &title, None).await?;
        }
        ("Awaiting", "Authorized") => {
            set(k, ctx, tx, rid, json!({"payment_status": "Authorized"})).await?;
            let entry = Entry::new("Payment Authorized", &actor).details(format!("{} through payment {pi}", d(request, "payment_amount").normalize()));
            event::record(
                k,
                &sys(ctx),
                tx,
                request,
                match &payer {
                    Some(r) => entry.signer(r),
                    None => entry,
                },
            )
            .await?;
        }
        ("Awaiting", "Voided" | "Expired" | "Failed") if open => lapse(k, ctx, tx, request, rid).await?,
        ("Authorized", "Voided" | "Expired") if open => {
            lapse(k, ctx, tx, request, rid).await?;
            event::record(k, &sys(ctx), tx, request, Entry::new("Payment Voided", "system").details("the authorisation lapsed")).await?;
            // The payer already signed: they cannot pay again on the page; the sender hears it now.
            if payer.as_ref().is_some_and(|r| s(r, "status") == Some("Signed")) {
                let title = format!("The payment hold of {number} lapsed after the payer signed: it will not be collected with the signing");
                notice::notify_sender(tx, ctx.tenant, request, &title, None).await?;
            }
        }
        ("Capturing", "Captured") => {
            set(k, ctx, tx, rid, json!({"payment_status": "Captured"})).await?;
            event::record(k, &sys(ctx), tx, request, Entry::new("Payment Captured", "system").details(pi)).await?;
        }
        ("Capturing", "Authorized") if topic == Some("intent_capture_failed") => capture_failed(k, ctx, tx, request, rid).await?,
        ("Capturing", "Failed") => capture_failed(k, ctx, tx, request, rid).await?,
        ("Captured", "Processing") => {
            set(k, ctx, tx, rid, json!({"payment_status": "Capturing"})).await?;
            let title = format!("The payment of {number} was taken back by the provider and is being taken again");
            notice::notify_sender(tx, ctx.tenant, request, &title, None).await?;
        }
        // After the capture: money given back or disputed shows on the request, never "taken" (read from the payment).
        (was @ ("Captured" | "Refunded" | "Disputed"), _) => {
            let amount = |f: &str| {
                p.get(f)
                    .and_then(|v| v.as_str().map(str::to_string).or_else(|| v.as_f64().map(|x| x.to_string())))
                    .and_then(|v| v.parse::<Decimal>().ok())
                    .unwrap_or_default()
            };
            let now = if amount("disputed_amount") > Decimal::ZERO {
                "Disputed"
            } else if amount("refunded_amount") > Decimal::ZERO {
                "Refunded"
            } else {
                "Captured"
            };
            if now == was {
                return Ok(false);
            }
            set(k, ctx, tx, rid, json!({"payment_status": now})).await?;
            if now != "Captured" {
                notice::notify_sender(tx, ctx.tenant, request, &format!("The payment of {number} is now {}", now.to_lowercase()), None).await?;
            }
        }
        ("Voiding", "Voided") => {
            set(k, ctx, tx, rid, json!({"payment_status": "Voided"})).await?;
            event::record(k, &sys(ctx), tx, request, Entry::new("Payment Voided", "system").details(pi)).await?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// The payment ended unpaid while the request is open: the payer must pay again (a new attempt, a new key).
async fn lapse(k: &Kernel, ctx: &Ctx, tx: &mut Tx, request: &Doc, rid: Uuid) -> Result<()> {
    set(k, ctx, tx, rid, json!({"payment_status": "Lapsed", "payment_attempt": int(request, "payment_attempt") + 1})).await
}

async fn capture_failed(k: &Kernel, ctx: &Ctx, tx: &mut Tx, request: &Doc, rid: Uuid) -> Result<()> {
    set(k, ctx, tx, rid, json!({"payment_status": "Capture Failed"})).await?;
    event::record(k, &sys(ctx), tx, request, Entry::new("Payment Failed", "system").details("the provider did not take the payment")).await?;
    not_taken(tx, ctx, request).await
}

/// The topics of Payments' events this follows.
const TOPICS: [&str; 12] = [
    "refund_succeeded",
    "refund_reversed",
    "dispute_opened",
    "dispute_closed",
    "intent_authorized",
    "intent_captured",
    "intent_capture_failed",
    "intent_capture_reversed",
    "intent_voided",
    "intent_expired",
    "intent_failed",
    "intent_closing",
];

/// Payments' events about payments at signing: claimed once each, then, for the request's own payment only, the payment read
/// and the request followed (never by the event's own status: it is a hint).
pub struct PaymentEvents;

#[async_trait]
impl EventSink for PaymentEvents {
    async fn on_event(&self, k: &Kernel, ev: &Event) -> Result<()> {
        let topic = ev.topic.strip_prefix("payments.").unwrap_or_default();
        let p = &ev.payload;
        // A refund's and a dispute's events carry no purpose: the payment's id below is what makes it this request's.
        let ours =
            p.get("source_entity").and_then(Value::as_str) == Some("SignRequest") && p.get("purpose").and_then(Value::as_str).is_none_or(|v| v == "signing");
        if !ours || !TOPICS.contains(&topic) {
            return Ok(());
        }
        let schema = k.registry.schema(ev.tenant_id).await?;
        if !schema.packages.iter().any(|p| p == PACKAGE) {
            return Ok(());
        }
        let Some(rid) = p.get("source_id").and_then(Value::as_str).and_then(|v| v.parse::<Uuid>().ok()) else { return Ok(()) };
        let intent = p.get("intent").and_then(Value::as_str).unwrap_or_default().to_string();
        let ctx = Ctx::system(ev.tenant_id, schema);
        with_retry(|| async {
            let mut tx = k.db.tenant_tx(ev.tenant_id).await?;
            if !outbox::first_time(&mut tx, ev.tenant_id, CONSUMER, ev.id).await? {
                tx.commit().await?;
                return Ok(());
            }
            let request = match crate::lock_request(k, &ctx, &mut tx, rid).await {
                Ok(r) => r,
                Err(Error::NotFound(_)) => {
                    tx.commit().await?;
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            // Another payment's event (an earlier attempt's) moves nothing.
            if s(&request, "payment_ref") != Some(intent.as_str()) {
                tx.commit().await?;
                return Ok(());
            }
            if topic == "intent_closing" {
                let until = p.get("payable_until").and_then(Value::as_str).unwrap_or("its page closes");
                let title = format!("The payment page of {} may still take money until {until}", s(&request, "number").unwrap_or_default());
                notice::notify_sender(&mut tx, ctx.tenant, &request, &title, None).await?;
            } else {
                follow(k, &ctx, &mut tx, &request, Some(topic)).await?;
            }
            tx.commit().await?;
            Ok(())
        })
        .await
    }
}

/// Upkeep (a lost event changes nothing): requests waiting on their payment, unchanged for ten minutes, are followed by
/// reading it, each under its lock.
pub(crate) async fn recheck(k: &Kernel, ctx: &Ctx) -> Result<usize> {
    if !installed(ctx) {
        return Ok(0);
    }
    let mut tx = k.db.tenant_tx(ctx.tenant).await?;
    let ids: Vec<Uuid> = sqlx::query_scalar(
        "select id from e_sign_request where tenant_id = $1 and payment_status = any($2) and payment_ref is not null \
         and updated_at < now() - interval '10 minutes' order by updated_at limit 100",
    )
    .bind(ctx.tenant)
    .bind(FOLLOWED.iter().map(|v| v.to_string()).collect::<Vec<_>>())
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let mut done = 0;
    for rid in ids {
        let changed = with_retry(|| async {
            let mut tx = k.db.tenant_tx(ctx.tenant).await?;
            let request = crate::lock_request(k, ctx, &mut tx, rid).await?;
            if !FOLLOWED.contains(&s(&request, "payment_status").unwrap_or_default()) {
                tx.rollback().await?;
                return Ok(false);
            }
            let changed = follow(k, ctx, &mut tx, &request, None).await?;
            tx.commit().await?;
            Ok(changed)
        })
        .await;
        match changed {
            Ok(true) => done += 1,
            Ok(false) => {}
            Err(e) => tracing::warn!(tenant = %ctx.tenant, request = %rid, "following a payment at signing failed: {e}"),
        }
    }
    Ok(done)
}
