// Getting a request ready: who signs and in what order, where each of them signs, and a last look
// before it goes. The draft is the server's, saved against the version on screen; leaving with
// changes asks first. What stops a request being sent is said in words about people, and the server
// has the last word when it is sent.

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { type CSSProperties, useCallback, useEffect, useRef, useState } from "react";
import { Link, Navigate, useNavigate, useParams } from "react-router";
import { ArrowDown, ArrowUp, Check, Info, Plus, Send, Trash } from "lucide-react";
import { api, ApiError, docPath, download, errorMessage, type FieldError, todayIso, t, isolate } from "@ferrum/client";
import { LinkInput } from "@ferrum/records";
import { Alert, Badge, Button, confirmDialog, Field, FormSkeleton, Spinner, StatePanel, toast, useLiveEntity, useShellTitle, useUnsavedGuard, placed } from "@ferrum/kit";
import { refresh, requestQuery, sendRequest } from "./data";
import { type Boxes, Editor, useBoxes } from "./Editor";
import { pageSizes, type SignRequest } from "./model";
import { colourOf } from "./placement";
import { addSigner, bodyOf, boxCounts, changed, type Draft, draftOf, editSigner, isOffice, looksLikeEmail, moveSigner, type Problem, removeSigner, sendProblems, type SignerDraft, turns } from "./send";
import { short } from "./track";

type StepId = "signers" | "fields" | "review";
const STEPS: { id: StepId; label: string }[] = [
  { id: "signers", get label() { return t("Signers"); } },
  { id: "fields", get label() { return t("Where to sign"); } },
  { id: "review", get label() { return t("Review"); } },
];

export function PrepareRoute() {
  const { id = "", step = "signers" } = useParams();
  const q = useQuery(requestQuery(id));
  useShellTitle(q.data ? t("{title}: prepare", { title: q.data.title }) : t("Prepare a request"));
  if (q.error) return <StatePanel kind="failed" error={q.error} onRetry={() => void q.refetch()} />;
  if (!q.data) return <FormSkeleton fields={5} />;
  // Only a draft can be prepared: a sent request is followed, not edited.
  if (q.data.status !== "Draft") return <Navigate to={`/request/${id}`} replace />;
  // An Office file is made a PDF by the server first: wait for it (or say it could not be).
  if (q.data.converting) return <Converting refetch={() => void q.refetch()} />;
  if (!q.data.page_count && isOffice(q.data.document_name ?? "")) {
    return (
      <div className="sg-app">
        <Alert tone="error">
          {t("{name} could not be made a PDF. Office files need the PDF service on this server; your notifications say why.", { name: q.data.document_name ?? "" })}
        </Alert>
      </div>
    );
  }
  const at = STEPS.some((s) => s.id === step) ? (step as StepId) : "signers";
  return <Prepare key={id} request={q.data} step={at} />;
}

/** While the server makes a PDF of an Office file: the request is read again every 3 s, for at most 2 minutes. */
function Converting({ refetch }: { refetch: () => void }) {
  const [waited, setWaited] = useState(0);
  useEffect(() => {
    if (waited >= 40) return;
    const timer = setTimeout(() => {
      refetch();
      setWaited((n) => n + 1);
    }, 3000);
    return () => clearTimeout(timer);
  }, [waited, refetch]);
  return (
    <div className="sg-app sg-notice" role="status">
      <Spinner />
      <p className="muted">{waited >= 40 ? t("Still working: this page can be closed, you will be told") : t("Making a PDF of your document…")}</p>
    </div>
  );
}

function Prepare({ request, step }: { request: SignRequest; step: StepId }) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const id = request.id;
  const base = useRef(request);
  const ed = useBoxes(draftOf(request).boxes);
  const [docNo, setDocNo] = useState(1);
  const [form, setForm] = useState(() => {
    const { boxes: _boxes, ...rest } = draftOf(request);
    return rest;
  });
  const draft: Draft = { ...form, boxes: ed.boxes };
  const dirty = changed(draft, draftOf(base.current));
  const [saving, setSaving] = useState(false);
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [rows, setRows] = useState<FieldError[]>([]);
  const [stale, setStale] = useState(false);
  const { allowLeave, dialog } = useUnsavedGuard(dirty);
  const today = todayIso();

  /** Edits the draft: its form, and its boxes with their undo. */
  const apply = (change: (d: Draft) => Draft) => {
    const next = change(draft);
    const { boxes, ...rest } = next;
    setForm(rest);
    if (boxes !== ed.boxes) ed.set(boxes);
  };

  // A change made somewhere else (or by this very save) is read again.
  useLiveEntity("SignRequest", useCallback((e) => void (e.id === id && qc.invalidateQueries({ queryKey: requestQuery(id).queryKey })), [qc, id]));

  // Someone else saved this request meanwhile: take it if nothing here is unsaved, else say so.
  useEffect(() => {
    if (request.version === base.current.version) return;
    if (dirty) return setStale(true);
    adopt(request, draft);
  }, [request.version]); // only a new version of the record is news

  /** Takes what the server holds as the draft, keeping the keys the screen already uses. */
  function adopt(saved: SignRequest, from: Draft) {
    const fresh = draftOf(saved);
    const { boxes: _boxes, ...rest } = fresh;
    setForm({ ...rest, signers: fresh.signers.map((s, i) => ({ ...s, key: from.signers[i]?.key ?? s.key })) });
    const ids = new Map<string, string>();
    saved.fields.forEach((f, i) => from.boxes[i] && f.id && ids.set(from.boxes[i].key, f.id));
    if (saved.fields.length === from.boxes.length) ed.adopt(ids);
    else ed.reset(fresh.boxes);
    base.current = saved;
    setStale(false);
  }

  const save = async (): Promise<boolean> => {
    if (!dirty) return true;
    setSaving(true);
    setError(null);
    setRows([]);
    try {
      const saved = await api.patch<SignRequest>(docPath("SignRequest", id), bodyOf(draft), { ifMatch: base.current.version });
      adopt(saved, draft);
      qc.setQueryData(requestQuery(id).queryKey, saved);
      refresh(qc);
      return true;
    } catch (e) {
      setError(errorMessage(e, false));
      setRows(e instanceof ApiError ? e.fields : []);
      if (e instanceof ApiError && e.status === 409) setStale(true);
      return false;
    } finally {
      setSaving(false);
    }
  };

  const go = async (to: StepId) => {
    if (!(await save())) return;
    allowLeave();
    navigate(`/request/${id}/prepare/${to}`);
  };
  const reload = async () => {
    const fresh = await qc.fetchQuery({ ...requestQuery(id), staleTime: 0 });
    adopt(fresh, draft);
    setError(null);
  };
  const send = async () => {
    if (!(await save())) return;
    setSending(true);
    try {
      const out = await sendRequest(id);
      refresh(qc, id);
      allowLeave();
      navigate(`/request/${id}`, { replace: true, state: { sent: out.signers } });
    } catch (e) {
      setError(errorMessage(e));
      setRows(e instanceof ApiError ? e.fields : []);
      setSending(false);
    }
  };

  const problems = sendProblems(draft, today);
  const pages = pageSizes(request);
  // The request's documents: the main one, then the further ones. The editor shows one at a time, with that document's boxes.
  const docs = [
    { n: 1, name: request.document_name ?? "document.pdf", path: request.document ?? null, pages },
    ...(request.more_documents ?? []).map((d, i) => ({ n: i + 2, name: d.document_name ?? `document ${i + 2}.pdf`, path: d.document ?? null, pages: pageSizes(d) })),
  ];
  const inDoc = (b: { document_no?: number }) => (b.document_no ?? 1) === docNo;
  const onDoc: Boxes = {
    ...ed,
    boxes: ed.boxes.filter(inDoc),
    set: (next) =>
      ed.set((prev) => {
        const mine = typeof next === "function" ? next(prev.filter(inDoc)) : next;
        return [...prev.filter((b) => !inDoc(b)), ...mine.map((b) => (docNo > 1 ? { ...b, document_no: docNo } : b))];
      }),
  };
  const at = STEPS.findIndex((s) => s.id === step);
  const roles = draft.signers.filter((s) => s.role.trim()).map((s) => ({ role: s.role, label: s.name.trim() || s.role }));

  return (
    <div className="sg-app sg-prepare">
      <div className="crumbs">
        <Link to="/">{t("Signatures")}</Link>
      </div>
      <header className="sg-prep-head">
        <div>
          <h1 className="page-title">{draft.title.trim() || t("Untitled request")}</h1>
          <p className="page-sub">
            {isolate([request.document_name, request.page_count ? `${request.page_count} ${request.page_count === 1 ? "page" : "pages"}` : null].filter(Boolean).join(" · "))}
            {isolate(" · ")}
            <span aria-live="polite">{saving ? t("Saving…") : dirty ? t("Unsaved changes") : t("Saved")}</span>
          </p>
        </div>
        <nav aria-label={t("Steps")} className="sg-steps-nav">
          <ol>
            <li data-state="done">
              <span className="sg-step-dot" aria-hidden="true">
                <Check size={12} />
              </span>
              {t("Document")}
            </li>
            {STEPS.map((s, i) => (
              <li key={s.id} data-state={i < at ? "done" : i === at ? "now" : undefined}>
                <button type="button" aria-current={i === at ? "step" : undefined} disabled={saving || sending} onClick={() => void go(s.id)}>
                  <span className="sg-step-dot" aria-hidden="true">
                    {i < at ? <Check size={12} /> : i + 2}
                  </span>
                  {isolate(s.label)}
                </button>
              </li>
            ))}
          </ol>
        </nav>
      </header>

      {stale && (
        <Alert
          tone="warning"
          action={
            <Button size="sm" onClick={() => void reload()}>
              {t("Load their version")}
            </Button>
          }
        >
          {(dirty ? t("This request was changed somewhere else. Your unsaved changes would be lost by loading it; saving now is refused.") : t("This request was changed somewhere else."))}
        </Alert>
      )}
      {error && <Alert tone="error">{isolate(error)}</Alert>}

      {step === "signers" && (
        <SignersStep draft={draft} apply={apply} rows={rows} problems={problems} digital={request.signature_level === "Advanced" || request.signature_level === "Qualified"} />
      )}
      {step === "fields" && docs.length > 1 && (
        <div role="tablist" aria-label={t("Documents")} className="row" style={{ marginBottom: 8 }}>
          {docs.map((d) => (
            <Button key={d.n} size="sm" role="tab" aria-selected={d.n === docNo} variant={d.n === docNo ? "primary" : undefined} onClick={() => setDocNo(d.n)}>
              {isolate(`${d.n}. ${d.name}`)}
            </Button>
          ))}
        </div>
      )}
      {step === "fields" && (
        <Editor
          key={docNo}
          ed={onDoc}
          all={ed.boxes}
          roles={roles}
          pages={docs.find((d) => d.n === docNo)?.pages ?? pages}
          document={docs.find((d) => d.n === docNo)?.path ?? request.document}
          onPdf={() => download(docs.find((d) => d.n === docNo)?.path ?? request.document ?? "", docs.find((d) => d.n === docNo)?.name ?? "document.pdf").catch((e) => toast(errorMessage(e), "error"))}
        />
      )}
      {step === "review" && <Review request={request} draft={draft} problems={problems} go={(s) => void go(s)} />}

      <footer className="sg-prep-foot">
        <Button disabled={at <= 0 || saving || sending} onClick={() => void go(STEPS[at - 1].id)}>
          {t("Back")}
        </Button>
        <span className="spacer" />
        <Button loading={saving && !sending} disabled={!dirty || sending} onClick={() => void save()}>
          {t("Save draft")}
        </Button>
        {step !== "review" ? (
          <Button variant="primary" disabled={saving} onClick={() => void go(STEPS[at + 1].id)}>
            {t("Continue")}
          </Button>
        ) : (
          <Button variant="primary" loading={sending} disabled={problems.length > 0 || saving} onClick={() => void send()}>
            <Send size={15} aria-hidden="true" /> {t("Send for signature")}
          </Button>
        )}
      </footer>
      {dialog}
    </div>
  );
}

// ───────────────────────── who signs ─────────────────────────

const rowMessage = (rows: FieldError[], table: string, i: number, field: string) => rows.find((r) => r.row?.[0] === table && r.row[1] === i && r.field === field)?.message;
const fieldMessage = (rows: FieldError[], field: string) => rows.find((r) => !r.row && r.field === field)?.message;

export function SignersStep({
  draft,
  apply,
  rows,
  problems,
  digital = false,
}: {
  draft: Draft;
  apply: (c: (d: Draft) => Draft) => void;
  rows: FieldError[];
  problems: Problem[];
  /** Advanced or Qualified: each signer may carry the identity number on their certificate. */
  digital?: boolean;
}) {
  const inTurn = draft.signing_mode === "Sequential";
  const remove = async (s: SignerDraft) => {
    const boxes = draft.boxes.filter((b) => b.role.trim().toLowerCase() === s.role.trim().toLowerCase()).length;
    if (boxes && !(await confirmDialog({ title: t("Remove {value}?", { value: s.name || s.role }), message: t("Their {boxes} {value} with them.", { boxes, value: boxes === 1 ? t("box goes") : t("boxes go") }), confirmLabel: t("Remove"), danger: true }))) return;
    apply((d) => removeSigner(d, s.key));
  };
  const shown = (step: "signers" | "details") => problems.filter((p) => p.step === step);
  return (
    <div className="sg-prep-grid">
      <section className="stack" aria-labelledby="who-head">
        <h2 id="who-head" className="sg-h2">
          {t("Who signs")}
        </h2>
        <div className="sg-segmented" role="group" aria-label={t("Signing order")}>
          {(["Sequential", "Parallel"] as const).map((m) => (
            <button key={m} type="button" aria-pressed={draft.signing_mode === m} onClick={() => apply((d) => ({ ...d, signing_mode: m }))}>
              {m === "Sequential" ? t("One after another") : t("All at once")}
            </button>
          ))}
        </div>
        <p className="faint" style={{ fontSize: "var(--text-xs)" }}>
          {inTurn ? t("Each person gets their link when the one before has signed. Give two people the same number to let them sign together.") : t("Everyone gets their link now and signs when they like.")}
        </p>
        {draft.signers.length === 0 && (
          <Alert tone="info">
            {t("Add the people who sign. Each gets a personal link by email, with no account needed; you place where they sign on the next step.")}
          </Alert>
        )}
        <ol className="sg-signers">
          {draft.signers.map((s, i) => (
            <li key={s.key} className="sg-signer">
              <div className="sg-signer-head">
                <span className={`sg-dot sg-c${colourOf(s.role, draft.signers.map((x) => x.role))}`} aria-hidden="true" />
                <strong>{s.name.trim() || s.role.trim() || t("Signer {value}", { value: i + 1 })}</strong>
                {inTurn && <Badge tone="neutral">{t("Turn {signing_order}", { signing_order: s.signing_order })}</Badge>}
                <span className="spacer" />
                <button type="button" className="icon-btn" aria-label={t("Move {value} up", { value: s.name || s.role })} disabled={i === 0} onClick={() => apply((d) => moveSigner(d, s.key, -1))}>
                  <ArrowUp size={15} aria-hidden="true" />
                </button>
                <button type="button" className="icon-btn" aria-label={t("Move {value} down", { value: s.name || s.role })} disabled={i === draft.signers.length - 1} onClick={() => apply((d) => moveSigner(d, s.key, 1))}>
                  <ArrowDown size={15} aria-hidden="true" />
                </button>
                <button type="button" className="icon-btn" aria-label={t("Remove {value}", { value: s.name || s.role })} onClick={() => void remove(s)}>
                  <Trash size={15} aria-hidden="true" />
                </button>
              </div>
              <div className="form-grid" style={{ "--cols": inTurn ? 3 : 2 } as CSSProperties}>
                <Field label={t("Name")} htmlFor={`s-name-${i}`} required error={rowMessage(rows, "signers", i, "name")}>
                  <input id={`s-name-${i}`} className="input" value={s.name} autoComplete="off" onChange={(e) => apply((d) => editSigner(d, s.key, { name: e.target.value }))} />
                </Field>
                <Field label={t("Email")} htmlFor={`s-email-${i}`} required error={rowMessage(rows, "signers", i, "email") ?? (s.email.trim() && !looksLikeEmail(s.email) ? t("This doesn't look like an email address.") : undefined)}>
                  <input id={`s-email-${i}`} className="input" type="email" value={s.email} autoComplete="off" onChange={(e) => apply((d) => editSigner(d, s.key, { email: e.target.value }))} />
                </Field>
                {inTurn && (
                  <Field label={t("Turn")} htmlFor={`s-turn-${i}`} hint={t("Same number: together.")}>
                    <input
                      id={`s-turn-${i}`}
                      className="input num"
                      type="number"
                      min={1}
                      max={50}
                      value={s.signing_order}
                      onChange={(e) => apply((d) => editSigner(d, s.key, { signing_order: Math.min(50, Math.max(1, Math.round(Number(e.target.value)) || 1)) }))}
                    />
                  </Field>
                )}
                <Field label={t("Role")} htmlFor={`s-role-${i}`} required hint={t("What they are in this document, such as Client. Their boxes go with it.")} error={rowMessage(rows, "signers", i, "role")}>
                  <input id={`s-role-${i}`} className="input" value={s.role} maxLength={60} autoComplete="off" onChange={(e) => apply((d) => editSigner(d, s.key, { role: e.target.value }))} />
                </Field>
                <Field
                  label={t("Access code")}
                  htmlFor={`s-code-${i}`}
                  hint={s.hasCode ? t("A code is set. Type a new one to replace it.") : t("Optional. Tell them separately; it is never emailed.")}
                  error={rowMessage(rows, "signers", i, "access_code")}
                >
                  <input id={`s-code-${i}`} className="input" value={s.accessCode} autoComplete="off" minLength={4} maxLength={64} onChange={(e) => apply((d) => editSigner(d, s.key, { accessCode: e.target.value }))} />
                </Field>
                {digital && (
                  <Field
                    label={t("Identity number on their certificate (optional)")}
                    htmlFor={`s-idno-${i}`}
                    hint={t("For signers whose certificate names no e-mail address")}
                    error={rowMessage(rows, "signers", i, "identity_number")}
                  >
                    <input id={`s-idno-${i}`} className="input" value={s.identityNumber ?? ""} maxLength={64} autoComplete="off" onChange={(e) => apply((d) => editSigner(d, s.key, { identityNumber: e.target.value }))} />
                  </Field>
                )}
                {s.delivery !== "Link" && (
                  <Field label={t("How they sign")} htmlFor={`s-delivery-${i}`} hint={s.delivery === "In Person" ? t("You open their page here when they are with you, after checking who they are.") : t("Their link is emailed to them.")}>
                    <select id={`s-delivery-${i}`} className="input" value={s.delivery} onChange={(e) => apply((d) => editSigner(d, s.key, { delivery: e.target.value as "Email" | "In Person" }))}>
                      <option value="Email">{t("By email")}</option>
                      <option value="In Person">{t("In person, here")}</option>
                    </select>
                  </Field>
                )}
              </div>
              {shown("signers")
                .filter((p) => p.signer === s.key)
                .map((p) => (
                  <p key={p.text} className="sg-hint-warn">
                    {isolate(p.text)}
                  </p>
                ))}
            </li>
          ))}
        </ol>
        <div>
          <Button onClick={() => apply((d) => addSigner(d))}>
            <Plus size={15} aria-hidden="true" /> {t("Add a signer")}
          </Button>
        </div>
        {draft.payment && (
          <section className="stack" aria-labelledby="pay-head">
            <h3 id="pay-head" className="sg-h2">
              {t("Collect a payment")}
            </h3>
            <p className="faint" style={{ fontSize: "var(--text-xs)" }}>
              {t("The signer who pays authorises it before they sign; it is taken when everyone has signed, and released if the request ends otherwise.")}
            </p>
            <div className="form-grid" style={{ "--cols": 3 } as CSSProperties}>
              <Field label={t("Amount")} htmlFor="p-amount" error={fieldMessage(rows, "payment_amount")}>
                <input
                  id="p-amount"
                  className="input num"
                  inputMode="decimal"
                  value={draft.payment.amount}
                  onChange={(e) => apply((d) => ({ ...d, payment: { ...(d.payment as NonNullable<Draft["payment"]>), amount: e.target.value } }))}
                />
              </Field>
              <Field label={t("Who pays")} htmlFor="p-role" error={fieldMessage(rows, "payment_role")}>
                <select
                  id="p-role"
                  className="input"
                  value={draft.payment.role}
                  onChange={(e) => apply((d) => ({ ...d, payment: { ...(d.payment as NonNullable<Draft["payment"]>), role: e.target.value } }))}
                >
                  <option value="">{t("Nobody")}</option>
                  {draft.signers
                    .filter((s) => s.role.trim())
                    .map((s) => (
                      <option key={s.key} value={s.role.trim()}>
                        {s.role.trim()}
                      </option>
                    ))}
                </select>
              </Field>
              <Field label={t("Payment account")} htmlFor="p-account" error={fieldMessage(rows, "spay_account")}>
                <LinkInput
                  to="PaymentAccount"
                  id="p-account"
                  value={draft.payment.account}
                  onChange={(v) => apply((d) => ({ ...d, payment: { ...(d.payment as NonNullable<Draft["payment"]>), account: v ?? "" } }))}
                />
              </Field>
            </div>
          </section>
        )}
      </section>

      <section className="stack" aria-labelledby="about-head">
        <h2 id="about-head" className="sg-h2">
          {t("About this request")}
        </h2>
        <Field label={t("Title")} htmlFor="d-title" required hint={t("Signers see this in their email and on their page.")}>
          <input id="d-title" className="input" value={draft.title} maxLength={200} onChange={(e) => apply((d) => ({ ...d, title: e.target.value }))} />
        </Field>
        <Field label={t("Message to the signers")} htmlFor="d-message" hint={t("Optional.")}>
          <textarea id="d-message" className="textarea" rows={4} maxLength={5000} value={draft.message} onChange={(e) => apply((d) => ({ ...d, message: e.target.value }))} />
        </Field>
        <Field label={t("Last day to sign")} htmlFor="d-expires" hint={t("Empty: the workspace's usual time after sending. Links stop working at the end of that day.")}>
          <input id="d-expires" className="input" type="date" min={todayIso()} value={draft.expires_on} onChange={(e) => apply((d) => ({ ...d, expires_on: e.target.value }))} />
        </Field>
        {shown("details").map((p) => (
          <p key={p.text} className="sg-hint-warn">
            {isolate(p.text)}
          </p>
        ))}
      </section>
    </div>
  );
}

// ───────────────────────── the last look ─────────────────────────

export function Review({ request, draft, problems, go }: { request: SignRequest; draft: Draft; problems: Problem[]; go: (s: StepId) => void }) {
  const groups = turns(draft.signers);
  const parallel = draft.signing_mode === "Parallel";
  const first = parallel ? draft.signers : (groups[0] ?? []);
  const names = (list: SignerDraft[]) => list.map((s) => s.name.trim() || s.role).join(" and ");
  return (
    <div className="sg-prep-grid">
      <section className="stack" aria-labelledby="rev-head">
        <h2 id="rev-head" className="sg-h2">
          {problems.length ? t("Before it can go") : t("Ready to send")}
        </h2>
        {problems.length > 0 && (
          <Alert tone="warning">
            <ul className="sg-problems">
              {problems.map((p) => (
                <li key={p.text}>
                  {isolate(p.text)}{isolate(" ")}
                  <button type="button" className="link-btn" onClick={() => go(p.step === "fields" ? "fields" : "signers")}>
                    {t("Fix it")}
                  </button>
                </li>
              ))}
            </ul>
          </Alert>
        )}
        <dl className="sg-summary">
          <dt>{t("Document")}</dt>
          <dd>
            {isolate(request.document_name ?? "")}
            <span className="faint">
              {isolate(" ")}
              · {placed(request.page_count === 1 ? t("1 page · fingerprint {sha}") : t("{n} pages · fingerprint {sha}", { n: request.page_count ?? 0 }), { sha: <span className="mono" title={request.document_sha256 ?? ""}>{isolate(short(request.document_sha256))}</span> })}
            </span>
          </dd>
          <dt>{t("Title")}</dt>
          <dd>{draft.title || <span className="faint">{t("None")}</span>}</dd>
          <dt>{t("Last day")}</dt>
          <dd>{draft.expires_on || <span className="faint">{t("The workspace's usual time after sending")}</span>}</dd>
          {draft.message.trim() && (
            <>
              <dt>{t("Message")}</dt>
              <dd className="sg-pre">{isolate(draft.message)}</dd>
            </>
          )}
        </dl>
        <h3 className="sg-h3">{t("Signers")}</h3>
        <ol className="sg-sum-signers">
          {draft.signers.map((s) => (
            <li key={s.key}>
              <span className={`sg-dot sg-c${colourOf(s.role, draft.signers.map((x) => x.role))}`} aria-hidden="true" />
              <div>
                <strong>{s.name || s.role}</strong> <span className="faint">{isolate(s.email)}</span>
                <div className="faint" style={{ fontSize: "var(--text-xs)" }}>
                  {isolate(s.role)} · {isolate(boxCounts(draft.boxes, s.role))}
                  {!parallel && t(" · turn {signing_order}", { signing_order: s.signing_order })}
                  {(s.hasCode || s.accessCode) && t(" · access code")}
                </div>
              </div>
            </li>
          ))}
        </ol>
      </section>

      <section className="stack" aria-labelledby="next-head">
        <h2 id="next-head" className="sg-h2">
          {t("What happens next")}
        </h2>
        <ul className="sg-next">
          <li>{first.length ? first.length > 1
              ? parallel ? t("{first} get a personal link to sign.", { first: names(first) }) : t("{first} get a personal link to sign first.", { first: names(first) })
              : parallel ? t("{first} gets a personal link to sign.", { first: names(first) }) : t("{first} gets a personal link to sign first.", { first: names(first) }) : t("Nobody has been added yet.")}</li>
          {!parallel && groups.length > 1 && <li>{placed(t("The next {p1} when the ones before have signed."), { p1: groups.length > 2 ? t("people follow") : t("person follows") })}</li>}
          <li>{t("If your workspace can't send email, you are given each link to pass on.")}</li>
          <li>{t("You see who has opened and signed, can send reminders, and download the sealed copy when everyone has signed.")}</li>
        </ul>
        <Alert tone="info">
          <div className="sg-kind-note">
            <Info size={16} aria-hidden="true" />
            <div>
              <strong>{t("What kind of signature this is.")}</strong> {t("Sign makes an electronic signature with an audit trail: it records who agreed, when and from which browser, and seals the PDF with a page that lists those steps and fingerprints. It does not add a PAdES, advanced or qualified signature, and signers are identified by their personal link (and access code), not by an identity check. If you need a qualified signature, use a trust service provider.")}
            </div>
          </div>
        </Alert>
      </section>
    </div>
  );
}
