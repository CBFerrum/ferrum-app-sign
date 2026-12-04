//! Public endpoints at `/api/site/{tenant}/sign/...` — signers have no account; their link's
//! token authenticates them:
//!
//! * `GET /s/{token}` — the signing page (self-contained HTML; it calls the endpoints below, or
//!   hands over to the interface's own page at `/sign/s/{workspace}/{token}` where it is served)
//! * `GET /signing/{token}` — the request with this signer's fields only
//! * `GET /signing/{token}/document` — the original PDF
//! * `POST /signing/{token}/sign` — `{consent, signature, initials?, values?}`
//! * `POST /signing/{token}/decline` — `{reason}`
//! * `POST /signing/{token}/attachments/{field}` — the file as the body (`X-File-Name` names it), for an Attachment field
//! * `POST /signing/{token}/provider/start` — the address of the signer's next step with their provider (S11-G6)
//! * `POST /signing/{token}/payment` — the paying signer's payment page (S11-G8)
//! * `GET /provider/return?state=&code=` — where the provider sends the signer back (the state is the right)
//! * `POST /verify` — a PDF as the body: is it a document sealed here, unchanged?
//!
//! The access code, when the signer has one, goes in the `X-Access-Code` header; the session of a signer whose link is
//! not mailed (`signing_link`), in `X-Sign-Session`. The link's token is the only right on these routes: a caller who also
//! carries a site session (a customer signed in on the workspace's site) is served exactly as anyone, and that person's
//! context is never read. Signed-in staff work through the records API and the requests' actions.

use crate::signing::{self, Client, Gate, Reply};
use crate::{clean, pdf, token};
use async_trait::async_trait;
use base64::Engine as _;
use ferrum_kernel::{Error, Kernel, Result, Site, SiteRequest, SiteResponse};

pub struct SignSite;

fn header<'a>(req: &'a SiteRequest, name: &str) -> Option<&'a str> {
    req.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).and_then(|(_, v)| v.as_str()).map(str::trim).filter(|v| !v.is_empty())
}

/// The visitor's language as the platform says it (`x-ferrum-language`, set by the platform for site pages; a caller's
/// own is dropped): a language tag of the form `ab`, `abc` or `ab-XYZ12`, else `en`; and its direction.
fn language(tag: Option<&str>) -> (String, &'static str) {
    let ok = |t: &str| {
        let (primary, rest) = t.split_once('-').map_or((t, None), |(p, r)| (p, Some(r)));
        (2..=3).contains(&primary.len())
            && primary.chars().all(|c| c.is_ascii_alphabetic())
            && rest.is_none_or(|r| (2..=8).contains(&r.len()) && r.chars().all(|c| c.is_ascii_alphanumeric()))
    };
    let lang = tag.filter(|t| ok(t)).unwrap_or("en").to_string();
    let primary = lang.split('-').next().unwrap_or_default().to_ascii_lowercase();
    let dir = if ["ar", "he", "fa", "ur"].contains(&primary.as_str()) { "rtl" } else { "ltr" };
    (lang, dir)
}

#[async_trait]
impl Site for SignSite {
    /// The signing endpoints take small JSON; the largest is a signature, which `signing::sign`
    /// holds to the same limit.
    fn max_body(&self) -> usize {
        signing::MAX_SIGN_BODY
    }

    /// `POST /verify` takes a whole PDF, the only route here that does.
    fn max_body_for(&self, method: &str, path: &str) -> usize {
        let parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
        match (method, parts.as_slice()) {
            ("POST", ["verify"]) => pdf::MAX_BYTES + 64 * 1024,
            ("POST", ["signing", _, "attachments", _]) => signing::MAX_ATTACHMENT + 64 * 1024,
            _ => self.max_body(),
        }
    }

    async fn handle(&self, k: &Kernel, req: SiteRequest) -> Result<SiteResponse> {
        let path: Vec<&str> = req.path.split('/').filter(|p| !p.is_empty()).collect();
        let client = Client {
            ip: req.client_ip.clone(),
            user_agent: header(&req, "user-agent").map(|u| clean(u, 500)),
            access_code: header(&req, "x-access-code").map(|c| clean(c, 64)),
            session: header(&req, "x-sign-session").map(|c| clean(c, 64)),
            host_brand: header(&req, "x-ferrum-brand").and_then(|b| b.parse().ok()),
        };
        let tenant = req.tenant;
        let mut resp = match (req.method.as_str(), path.as_slice()) {
            ("GET", ["s", t]) => branded_page(k, tenant, t, client.host_brand, language(header(&req, "x-ferrum-language"))).await?,
            ("GET", ["signing", t]) => signing::view(k, tenant, t, &client).await?.into_response(),
            ("GET", ["signing", t, "document"]) => match signing::document(k, tenant, t, &client, document_number(&req)).await? {
                Gate::Open((name, bytes)) => pdf_response(&name, bytes),
                Gate::Gone(m, state) => Reply::Gone(m, state).into_response(),
            },
            ("POST", ["signing", t, "sign"]) => signing::sign(k, tenant, t, &client, &req.body).await?.into_response(),
            ("POST", ["signing", t, "attachments", field]) => {
                let name = header(&req, "x-file-name").unwrap_or_default();
                signing::attach(k, tenant, t, &client, field, name, &req.body).await?.into_response()
            }
            ("POST", ["signing", t, "provider", "start"]) => crate::provider::start(k, tenant, t, &client).await?.into_response(),
            ("GET", ["provider", "return"]) => crate::provider::back(k, tenant, &req.query, &client).await?,
            ("POST", ["signing", t, "payment"]) => signing::pay(k, tenant, t, &client).await?.into_response(),
            ("POST", ["signing", t, "decline"]) => signing::decline(k, tenant, t, &client, &req.body).await?.into_response(),
            ("POST", ["signing", t, "code"]) => signing::send_code(k, tenant, t, &client).await?.into_response(),
            ("POST", ["signing", t, "verify"]) => signing::confirm_code(k, tenant, t, &client, &req.body).await?.into_response(),
            ("POST", ["signing", t, "reassign"]) => signing::reassign(k, tenant, t, &client, &req.body).await?.into_response(),
            ("POST", ["verify"]) => SiteResponse::json(200, &signing::verify_presented(k, tenant, &req.body).await?),
            _ => return Err(Error::NotFound("endpoint".into())),
        };
        for (k, v) in [("cache-control", "no-store"), ("referrer-policy", "no-referrer"), ("x-content-type-options", "nosniff"), ("x-robots-tag", "noindex")] {
            resp.headers.push((k.into(), v.into()));
        }
        Ok(resp)
    }
}

/// `?n=` of a document request: which document of the request, 1 when absent or not a number.
fn document_number(req: &SiteRequest) -> usize {
    req.query
        .get("n")
        .and_then(|v| v.as_str().map(str::to_string).or_else(|| v.as_u64().map(|n| n.to_string())))
        .and_then(|n| n.parse().ok())
        .filter(|n| (1..=20).contains(n))
        .unwrap_or(1)
}

fn pdf_response(name: &str, bytes: Vec<u8>) -> SiteResponse {
    let ascii: String = name.chars().map(|c| if c.is_ascii_graphic() && c != '"' && c != '\\' || c == ' ' { c } else { '_' }).collect();
    SiteResponse {
        status: 200,
        content_type: "application/pdf".into(),
        headers: vec![("content-disposition".into(), format!("inline; filename=\"{ascii}\""))],
        body: bytes,
    }
}

/// The signing page of last resort. Any well-formed token gets the same static page (its script
/// asks the API); it loads nothing from elsewhere and runs only its own script. Where the
/// workspace serves Sign's own interface (`ui/`, at `/sign/s/{workspace}/{token}`) the script hands
/// over to it; links already sent keep working either way.
async fn branded_page(k: &Kernel, tenant: uuid::Uuid, token_str: &str, host_brand: Option<uuid::Uuid>, lang: (String, &str)) -> Result<SiteResponse> {
    if token::parse(token_str).is_none() {
        return Err(Error::NotFound("signing link".into()));
    }
    page_with(token_str, &brand_head(k, tenant, host_brand).await, &lang)
}

#[cfg(test)]
fn page(token_str: &str) -> Result<SiteResponse> {
    page_with(token_str, "", &("en".into(), "ltr"))
}

/// The page with `brand` (the stylesheet link of the workspace's brand, or nothing) in its head, in the language `lang`
/// (its tag and direction; the page's own few sentences stay English: the interface proper is `ui/`).
fn page_with(token_str: &str, brand: &str, lang: &(String, &str)) -> Result<SiteResponse> {
    if token::parse(token_str).is_none() {
        return Err(Error::NotFound("signing link".into()));
    }
    let nonce = base64::engine::general_purpose::STANDARD.encode(rand::random::<[u8; 16]>());
    let html = PAGE.replace("__NONCE__", &nonce).replace("__BRAND__", brand).replace("__LANG__", &lang.0).replace("__DIR__", lang.1);
    let mut resp = SiteResponse::text(200, "text/html; charset=utf-8", html);
    resp.headers.push((
        "content-security-policy".into(),
        format!(
            "default-src 'none'; script-src 'nonce-{nonce}'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; \
             frame-src blob:; object-src blob:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        ),
    ));
    resp.headers.push(("x-frame-options".into(), "DENY".into()));
    Ok(resp)
}

/// The brand stylesheet (and favicon) for the page's head: Sign Settings' brand, else the address's (`host_brand`), else the
/// workspace's default; nothing when there is none or it cannot be read (the page then looks as it always did).
async fn brand_head(k: &Kernel, tenant: uuid::Uuid, host_brand: Option<uuid::Uuid>) -> String {
    let found = async {
        let sys = signing::system(k, tenant).await?;
        let mut tx = k.db.tenant_tx(tenant).await?;
        let settings = crate::settings::load(k, &sys, &mut tx).await?;
        let slug = crate::settings::slug(&mut tx, tenant).await?;
        tx.commit().await?;
        Ok::<_, Error>(k.public_brand(tenant, settings.brand, host_brand).await?.map(|b| b.head(&slug)))
    }
    .await;
    found.ok().flatten().unwrap_or_default()
}

const PAGE: &str = r#"<!doctype html>
<html lang="__LANG__" dir="__DIR__"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>Sign a document</title>__BRAND__
<style>
:root{--fg:#1f2328;--muted:#57606a;--line:#d0d7de;--bg:#f6f8fa;--card:#fff;--accent:#1f6feb;--danger:#cf222e}
@media (prefers-color-scheme:dark){:root{--fg:#e6edf3;--muted:#8d96a0;--line:#30363d;--bg:#0d1117;--card:#161b22;--accent:#4493f8;--danger:#f85149}}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--fg);background:var(--bg)}
main{max-width:860px;margin:0 auto;padding:24px 16px 64px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:20px;margin-bottom:16px}
h1{font-size:20px;margin:0 0 4px}h2{font-size:16px;margin:0 0 12px}.muted{color:var(--muted);font-size:13px;overflow-wrap:anywhere}
iframe{width:100%;height:70vh;border:1px solid var(--line);border-radius:6px;background:#fff}
label{display:block;margin:14px 0 4px;font-weight:600}
input[type=text],textarea{width:100%;padding:8px;border:1px solid var(--line);border-radius:6px;font:inherit;background:var(--card);color:var(--fg)}
canvas{display:block;width:100%;height:180px;border:1px dashed var(--line);border-radius:6px;background:#fff;touch-action:none}
button{font:inherit;padding:9px 18px;border-radius:6px;border:1px solid var(--line);background:var(--card);color:var(--fg);cursor:pointer}
button:disabled{opacity:.6;cursor:wait}button.primary{background:var(--accent);border-color:var(--accent);color:#fff}button.danger{color:var(--danger)}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:12px}.error{color:var(--danger)}
.tabs button[aria-pressed=true]{border-color:var(--accent);color:var(--accent)}
label.check{display:flex;gap:8px;align-items:flex-start;font-weight:400}ul{padding-left:20px;margin:0}
</style></head>
<body><main id="app"><div class="card"><p>Loading…</p></div></main>
<script nonce="__NONCE__">
(() => {
  const token = location.pathname.split('/').pop();
  const api = location.pathname.replace(/\/s\/[^/]+$/, '/signing/' + token);
  const app = document.getElementById('app');
  let code = '';
  const h = (tag, attrs, ...kids) => {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (k === 'text') e.textContent = v; else if (k.startsWith('on')) e[k] = v; else e.setAttribute(k, v);
    }
    for (const c of kids) if (c !== null && c !== undefined) e.append(c);
    return e;
  };
  const card = (...kids) => h('div', {class: 'card'}, ...kids);
  const show = (...cards) => app.replaceChildren(...cards);
  const say = (title, text) => show(card(h('h1', {text: title}), h('p', {text: text || ''})));
  const call = (path, opts) => {
    const o = Object.assign({cache: 'no-store'}, opts || {});
    o.headers = Object.assign({}, o.headers || {});
    if (code) o.headers['X-Access-Code'] = code;
    return fetch(api + path, o);
  };
  const failure = async (r) => {
    let m = 'Something went wrong (' + r.status + ').';
    try { const j = await r.json(); m = j.message || m; if (j.fields) m = j.fields.map(f => f.message).join(' '); } catch (_) {}
    return m;
  };
  const initialsOf = (n) => (n || '').split(/\s+/).filter(Boolean).map(w => w[0].toUpperCase()).slice(0, 4).join('');

  // Where the workspace serves Sign's own interface, its page takes over: the same link, the same
  // endpoints. The answer has to be that very page (a sign-in or an error page may also answer), and
  // if it is slow or not there this page does the job itself.
  async function forward() {
    const m = location.pathname.match(/^(.*)\/api\/site\/([^/]+)\/sign\/s\/([^/]+)$/);
    if (!m) return false;
    const to = m[1] + '/sign/s/' + m[2] + '/' + m[3];
    const stop = new AbortController();
    const timer = setTimeout(() => stop.abort(), 2500);
    try {
      const r = await fetch(to, {cache: 'no-store', credentials: 'omit', redirect: 'manual', signal: stop.signal});
      const html = r.ok ? await r.text() : '';
      if (!html.includes('"kind":"public"') || !html.includes('"public":"sign/s"')) return false;
      location.replace(to);
      return true;
    } catch (_) { return false; } finally { clearTimeout(timer); }
  }

  async function start() {
    const r = await call('');
    if (r.status === 401) return askCode('');
    if (r.status === 403 && code) return askCode(await failure(r));
    if (r.status === 404) return say('This link is not valid', 'Use the most recent link the sender gave you.');
    if (r.status === 410) return say('Nothing to sign', (await r.json()).message);
    if (!r.ok) return say('Not available', await failure(r));
    render(await r.json());
  }

  function askCode(error) {
    const input = h('input', {type: 'text', autocomplete: 'one-time-code', 'aria-label': 'Access code'});
    const go = h('button', {class: 'primary', text: 'Continue', onclick: () => { code = input.value.trim(); start(); }});
    show(card(h('h1', {text: 'Access code'}), h('p', {text: 'Enter the access code the sender gave you.'}), input,
      error ? h('p', {class: 'error', text: error}) : null, h('div', {class: 'row'}, go)));
    input.focus();
  }

  function pad(name) {
    const canvas = h('canvas', {'aria-label': 'Draw your signature here'});
    const typed = h('input', {type: 'text', maxlength: '100', value: name || '', 'aria-label': 'Typed signature'});
    const g = canvas.getContext('2d');
    let mode = 'draw', drawn = false, last = null;
    const size = () => {
      const r = canvas.getBoundingClientRect(), dpr = Math.min(window.devicePixelRatio || 1, 3);
      canvas.width = Math.max(1, Math.round(r.width * dpr)); canvas.height = Math.max(1, Math.round(r.height * dpr));
      g.setTransform(dpr, 0, 0, dpr, 0, 0); g.lineWidth = 2.2; g.lineCap = 'round'; g.lineJoin = 'round'; g.strokeStyle = '#111';
      drawn = false;
    };
    const at = (e) => { const r = canvas.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
    canvas.addEventListener('pointerdown', (e) => { canvas.setPointerCapture(e.pointerId); last = at(e); });
    canvas.addEventListener('pointermove', (e) => {
      if (!last) return;
      const p = at(e); g.beginPath(); g.moveTo(last[0], last[1]); g.lineTo(p[0], p[1]); g.stroke(); last = p; drawn = true;
    });
    for (const ev of ['pointerup', 'pointercancel']) canvas.addEventListener(ev, () => { last = null; });
    const drawBox = h('div', {}, canvas, h('div', {class: 'row'}, h('button', {text: 'Clear', onclick: size})));
    const typeBox = h('div', {hidden: ''}, typed);
    const drawBtn = h('button', {text: 'Draw', 'aria-pressed': 'true'}), typeBtn = h('button', {text: 'Type', 'aria-pressed': 'false'});
    const pick = (m) => {
      mode = m; drawBtn.setAttribute('aria-pressed', String(m === 'draw')); typeBtn.setAttribute('aria-pressed', String(m === 'type'));
      drawBox.hidden = m !== 'draw'; typeBox.hidden = m !== 'type';
    };
    drawBtn.onclick = () => pick('draw'); typeBtn.onclick = () => pick('type');
    requestAnimationFrame(size);
    window.addEventListener('resize', () => { if (!drawn) size(); });
    return {
      el: h('div', {}, h('label', {text: 'Your signature'}), h('div', {class: 'row tabs'}, drawBtn, typeBtn), drawBox, typeBox),
      value: () => mode === 'draw' ? (drawn ? {image: canvas.toDataURL('image/png')} : null) : (typed.value.trim() ? {text: typed.value.trim()} : null),
    };
  }

  function render(d) {
    const req = d.request;
    const from = [req.sender.name, req.sender.organization].filter(Boolean).join(', ');
    const frame = h('iframe', {title: 'The document to sign'});
    const download = h('a', {text: 'Download the PDF'});
    call('/document').then(async (r) => {
      if (!r.ok) { frame.replaceWith(h('p', {class: 'error', text: await failure(r)})); return; }
      const url = URL.createObjectURL(await r.blob());
      frame.src = url; download.href = url; download.download = req.document_name || 'document.pdf';
    });
    const list = h('ul');
    for (const f of d.fields) list.append(h('li', {text: 'Page ' + f.page + ': ' + (f.label || f.field_type) + (f.required ? '' : ' (optional)')}));
    const inputs = {}, form = h('div');
    for (const f of d.fields) {
      const what = (f.label || f.field_type) + ' (page ' + f.page + (f.required ? ')' : ', optional)');
      if (f.field_type === 'Text') {
        const i = h('input', {type: 'text', maxlength: '500'}); inputs[f.id] = () => i.value.trim() || null;
        form.append(h('label', {text: what}), i);
      } else if (f.field_type === 'Checkbox') {
        const i = h('input', {type: 'checkbox'}); inputs[f.id] = () => i.checked;
        form.append(h('label', {class: 'check'}, i, h('span', {text: what})));
      }
    }
    const signature = d.needs.signature ? pad(d.signer.name) : null;
    const initials = d.needs.initials ? h('input', {type: 'text', maxlength: '10', value: initialsOf(d.signer.name), 'aria-label': 'Initials'}) : null;
    const consent = h('input', {type: 'checkbox'});
    const error = h('p', {class: 'error', role: 'alert'});
    const signBtn = h('button', {class: 'primary', text: 'Sign'});
    const declineBtn = h('button', {class: 'danger', text: 'Decline', onclick: () => decline()});
    const until = req.expires_at ? ' · sign before ' + new Date(req.expires_at).toLocaleString() : '';
    show(
      card(h('h1', {text: req.title}), h('p', {class: 'muted', text: 'From ' + from + ' · ' + req.number + until}), req.message ? h('p', {text: req.message}) : null),
      card(h('h2', {text: 'Document'}), frame, h('p', {class: 'muted'}, download, ' · SHA-256 ' + req.document_sha256)),
      card(h('h2', {text: 'What you fill in'}), list, form, signature ? signature.el : null,
        initials ? h('label', {text: 'Your initials'}) : null, initials,
        h('label', {class: 'check'}, consent, h('span', {text: d.consent || 'I agree to sign this document electronically and that my electronic signature is as valid as my handwritten one.'})), error, h('div', {class: 'row'}, signBtn, declineBtn)));
    signBtn.onclick = async () => {
      error.textContent = '';
      if (!consent.checked) { error.textContent = 'Tick the box to agree to sign electronically.'; return; }
      const body = {consent: true, values: {}};
      for (const [id, get] of Object.entries(inputs)) { const v = get(); if (v !== null) body.values[id] = v; }
      if (signature) { const v = signature.value(); if (!v) { error.textContent = 'Draw or type your signature.'; return; } body.signature = v; }
      if (initials && initials.value.trim()) body.initials = {text: initials.value.trim()};
      signBtn.disabled = true;
      try {
        const r = await call('/sign', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
        if (r.ok) {
          const j = await r.json();
          return say('Signed', j.request_status === 'Completed' ? 'Thank you. Everyone has signed; the sender has the completed document.' : 'Thank you. Your signature is recorded.');
        }
        if (r.status === 410) return say('Nothing to sign', (await r.json()).message);
        error.textContent = await failure(r);
      } finally { signBtn.disabled = false; }
    };
  }

  function decline() {
    const reason = h('textarea', {rows: '3', maxlength: '1000', 'aria-label': 'Reason'});
    const error = h('p', {class: 'error', role: 'alert'});
    const send = async () => {
      const r = await call('/decline', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({reason: reason.value})});
      if (r.ok) return say('Declined', 'The sender has been told.');
      error.textContent = await failure(r);
    };
    show(card(h('h1', {text: 'Decline to sign'}), h('p', {text: 'Tell the sender why. This ends the request for everyone.'}), reason, error,
      h('div', {class: 'row'}, h('button', {class: 'danger', text: 'Decline', onclick: send}), h('button', {text: 'Back', onclick: () => start()}))));
  }

  forward().then((gone) => gone || start()).catch((e) => say('Not available', 'The page could not load: ' + e.message));
})();
</script></body></html>
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_verify_takes_a_whole_pdf() {
        for (method, path) in
            [("POST", "signing/abc/sign"), ("POST", "/signing/abc/decline"), ("POST", "signing/abc/code"), ("GET", "verify"), ("POST", "verify/x")]
        {
            assert_eq!(SignSite.max_body_for(method, path), signing::MAX_SIGN_BODY, "{method} {path}");
        }
        for path in ["verify", "/verify"] {
            assert!(SignSite.max_body_for("POST", path) >= pdf::MAX_BYTES, "POST {path} takes a PDF");
        }
    }

    /// S4-S1: the page links the workspace's brand stylesheet (from the page's own origin) when it has one, nothing else.
    #[test]
    fn the_fallback_page_links_the_brand() {
        let token = "A".repeat(token::TOKEN_LEN);
        let plain = String::from_utf8(page(&token).unwrap().body).unwrap();
        assert!(!plain.contains("/_brand/") && !plain.contains("__BRAND__"));
        let resp = page_with(&token, r#"<link rel="stylesheet" href="/_brand/acme/1.css?v=abc">"#, &("en".into(), "ltr")).unwrap();
        let csp = resp.headers.iter().find(|(k, _)| k == "content-security-policy").map(|(_, v)| v.clone()).unwrap();
        assert!(String::from_utf8(resp.body).unwrap().contains(r#"<link rel="stylesheet" href="/_brand/acme/1.css?v=abc">"#));
        assert!(csp.contains("style-src 'self'") && csp.contains("default-src 'none'"), "{csp}");
    }

    /// S4-S1-lang: the page takes the platform's language (its direction with it); anything that is not a language tag
    /// gives English.
    #[test]
    fn the_fallback_page_takes_the_platforms_language() {
        let token = "A".repeat(token::TOKEN_LEN);
        let html = |tag: &str| String::from_utf8(page_with(&token, "", &language(Some(tag))).unwrap().body).unwrap();
        assert!(html("hi").contains(r#"<html lang="hi" dir="ltr">"#));
        assert!(html("ar").contains(r#"<html lang="ar" dir="rtl">"#));
        assert!(html("pt-BR").contains(r#"<html lang="pt-BR" dir="ltr">"#));
        let hostile = html(r#""><script>"#);
        assert!(hostile.contains(r#"<html lang="en" dir="ltr">"#) && !hostile.contains(r#""><script>""#), "not a tag: English");
        assert_eq!(language(None), ("en".to_string(), "ltr"));
    }

    #[test]
    fn the_page_runs_only_its_own_script() {
        assert!(page("short").is_err());
        let resp = page(&"A".repeat(token::TOKEN_LEN)).unwrap();
        let html = String::from_utf8(resp.body).unwrap();
        let csp = resp.headers.iter().find(|(k, _)| k == "content-security-policy").map(|(_, v)| v.clone()).unwrap();
        let nonce = csp.split("'nonce-").nth(1).and_then(|r| r.split('\'').next()).unwrap();
        assert!(html.contains(&format!("<script nonce=\"{nonce}\">")) && !html.contains("__NONCE__"));
        assert!(!html.contains("src=\"http") && !html.contains("href=\"http"), "nothing from elsewhere");
        assert!(csp.contains("default-src 'none'") && csp.contains("frame-ancestors 'none'"));
        // Handing over to the interface is a request to the page's own origin, which `connect-src 'self'` allows.
        assert!(csp.contains("connect-src 'self'") && html.contains("'/sign/s/' + m[2] + '/' + m[3]"));
    }
}
