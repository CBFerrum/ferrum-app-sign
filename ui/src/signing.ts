import { t as tr } from "@ferrum/client";
// What a signer's page decides, apart from drawing it: how the server's answers to a link are read,
// which things the signer has to do and in what order, and the body that signs. Pure, so the rules
// are tested without a browser. The server holds the rules (what a field accepts, who may sign now);
// this only shows what it says.

export type FieldType = "Signature" | "Initials" | "Date Signed" | "Name" | "Text" | "Checkbox" | "Dropdown" | "Radio" | "Number" | "Attachment";

export interface PageSize {
  page: number;
  width: number;
  height: number;
}

/** One of the signer's own boxes, in points from the top left of the page as displayed. */
export interface SigningField {
  id: string;
  field_type: FieldType;
  label?: string | null;
  page: number;
  x: number;
  y: number;
  width: number;
  height: number;
  required: boolean;
  /** Dropdown, Radio: the choices (a Radio's boxes are on the document, the page shows one place to answer). */
  options?: string[];
  /** Number: the bounds as text, and the places allowed. */
  min_value?: string | null;
  max_value?: string | null;
  decimals?: number;
  /** Attachment: the kinds of file allowed, and what this signer has uploaded so far. */
  accept?: string[];
  uploaded?: { name?: string | null; size?: number | null; file?: string | null } | null;
  /** Which document of the request the box is on (1, the main one, when absent). */
  document_no?: number;
}

export interface SigningView {
  request: {
    number?: string | null;
    title: string;
    message?: string | null;
    status: string;
    signing_mode?: string | null;
    expires_at?: string | null;
    document_name?: string | null;
    document_sha256?: string | null;
    pages: PageSize[];
    /** Every document of the request, the main one first; each with its pages. */
    documents?: { n: number; name: string; sha256?: string | null; pages: PageSize[] }[];
    sender: { organization?: string | null; name?: string | null; email?: string | null };
  };
  signer: { role?: string | null; name?: string | null; email?: string | null; status?: string | null };
  fields: SigningField[];
  needs: { signature: boolean; initials: boolean };
  /** The workspace's own sentence, or null: the page words Sign's own. */
  consent: string | null;
  /** A step with a provider: who the signer is (next 1), then, for a digital signature, the signature itself (next 2). */
  provider?: { name?: string | null; digital: boolean; level?: string | null; next: number } | null;
  /** The brand the signing page carries (`Kernel::public_brand`), when the workspace chose one. */
  brand?: { name?: string | null; logo?: string | null } | null;
  /** Where the page sends the signer once they signed or declined: given by the app that opened the page. */
  return_url?: string | null;
  /** A payment collected at signing: how much, in what, where it stands, and whether this signer pays. */
  payment?: { amount: string; currency?: string | null; status?: string | null; mine: boolean } | null;
}

/** After the page's own sign or decline: back to the address the app that opened it gave, once the done state has shown
 * for `wait` ms. Not when the page is framed (the framing site hears its message). Answers how to cancel the wait. */
export function sendBack(returnUrl: string | null | undefined, embedded: boolean, assign: (url: string) => void, wait = 1500): (() => void) | undefined {
  if (!returnUrl || embedded) return undefined;
  const timer = setTimeout(() => assign(returnUrl), wait);
  return () => clearTimeout(timer);
}

// ───────────────────────── what a link answers ─────────────────────────

/** The workspace and the token in the address of a signer's page (`/sign/s/{workspace}/{token}`). */
export function locate(path: string): { tenant: string; token: string } | null {
  const m = /\/s\/([^/]+)\/([^/]+)\/?$/.exec(path);
  if (!m) return null;
  try {
    return { tenant: decodeURIComponent(m[1]), token: decodeURIComponent(m[2]) };
  } catch {
    return null;
  }
}

/** Why a link can no longer be used (the server's 410). */
export type Why = "signed" | "declined" | "completed" | "request_declined" | "voided" | "expired";

export type Reached =
  | { kind: "ready"; view: SigningView }
  | { kind: "code"; problem?: string }
  | { kind: "locked"; message: string }
  | { kind: "waiting"; message: string }
  | { kind: "invalid" }
  | { kind: "closed"; why: Why; requestStatus: string | null }
  | { kind: "failed"; message: string };

const asText = (v: unknown): string | null => (typeof v === "string" && v ? v : null);

/** The server's lower-case complaints, as sentences. */
export const sentence = (m: string) => (m ? m.charAt(0).toUpperCase() + m.slice(1) : m);

/** Reads the answer to opening a link. `sentCode`: whether an access code went with the request
 *  (a refusal then means the code was wrong, not that none was given). */
export function classify(status: number, body: unknown, sentCode: boolean): Reached {
  const b = body && typeof body === "object" ? (body as Record<string, unknown>) : {};
  const message = asText(b.message) ?? "";
  if (status === 200) return { kind: "ready", view: body as SigningView };
  if (status === 401) return { kind: "code" };
  if (status === 403) {
    if (/not your turn/i.test(message)) return { kind: "waiting", message: sentence(message) };
    return sentCode ? { kind: "code", problem: tr("That code isn't right. Check it and try again.") } : { kind: "failed", message: sentence(message) || tr("You can't open this link.") };
  }
  if (status === 404) return { kind: "invalid" };
  if (status === 410) {
    const signer = asText(b.signer_status);
    const request = asText(b.request_status);
    let why: Why;
    if (signer === "Signed") why = "signed";
    else if (signer === "Declined") why = "declined";
    else if (request === "Completed") why = "completed";
    else if (request === "Declined") why = "request_declined";
    else if (request === "Voided") why = "voided";
    else why = "expired";
    return { kind: "closed", why, requestStatus: request };
  }
  if (status === 429) return { kind: "locked", message: sentence(message) || tr("Too many wrong codes. Try again in a few minutes.") };
  return { kind: "failed", message: sentence(message) || tr("Something went wrong ({status}).", { status }) };
}

/** The words for a link that can no longer be used. */
export function closedCopy(why: Why, requestStatus: string | null): { title: string; text: string } {
  switch (why) {
    case "signed":
      return {
        title: tr("You've already signed"),
        text:
          requestStatus === "Completed"
            ? tr("Everyone has now signed. The sender has the sealed copy.")
            : tr("Thank you. The others still have to sign; the sender is told when everyone has."),
      };
    case "declined":
      return { title: tr("You declined to sign"), text: tr("The sender was told and this request is closed. If you changed your mind, ask them to send a new one.") };
    case "completed":
      return { title: tr("Everyone has signed"), text: tr("This request is finished, so the link no longer works.") };
    case "request_declined":
      return { title: tr("This request was declined"), text: tr("Someone declined to sign, so it can't be signed any more. Contact the sender if you have questions.") };
    case "voided":
      return { title: tr("The sender withdrew this request"), text: tr("There is nothing to sign any more. Contact the sender if you think this is a mistake.") };
    case "expired":
      return { title: tr("This request has expired"), text: tr("The deadline has passed. Ask the sender to send a new request.") };
  }
}

// ───────────────────────── what the signer has to do ─────────────────────────

/** A drawn mark (a PNG data URL) or a typed one. */
export type Mark = { image: string } | { text: string };

export interface Entry {
  signature: Mark | null;
  initials: Mark | null;
  /** By field id: text for a Text, Dropdown, Radio or Number field, the uploaded file's id for an Attachment, true or false for a Checkbox. */
  values: Record<string, string | boolean>;
}

export const emptyEntry = (): Entry => ({ signature: null, initials: null, values: {} });

export type TaskKind = "signature" | "initials" | "text" | "checkbox" | "choice" | "number" | "file";

/** One thing to do. All Signature boxes are one task (one signature fills them all), likewise
 *  Initials; each Text and Checkbox box is its own. Name and Date Signed fill themselves. */
export interface Task {
  key: string;
  kind: TaskKind;
  label: string;
  required: boolean;
  /** The boxes it fills, first in reading order first. */
  fields: SigningField[];
}

/** Reading order: page by page, top to bottom (boxes within a few points of each other count as
 *  one line), then left to right. */
export function readingOrder(a: SigningField, b: SigningField): number {
  return a.page - b.page || Math.round(a.y / 8) - Math.round(b.y / 8) || a.x - b.x;
}

export function tasksOf(fields: SigningField[]): Task[] {
  const sorted = [...fields].sort(readingOrder);
  const out: Task[] = [];
  const shared = (kind: "signature" | "initials", type: FieldType, label: string) => {
    const mine = sorted.filter((f) => f.field_type === type);
    if (mine.length) out.push({ key: kind, kind, label, required: mine.some((f) => f.required), fields: mine });
  };
  shared("signature", "Signature", tr("Your signature"));
  shared("initials", "Initials", tr("Your initials"));
  for (const f of sorted) {
    if (f.field_type === "Text") out.push({ key: f.id, kind: "text", label: f.label || tr("Text"), required: f.required, fields: [f] });
    if (f.field_type === "Checkbox") out.push({ key: f.id, kind: "checkbox", label: f.label || tr("Checkbox"), required: f.required, fields: [f] });
    if (f.field_type === "Dropdown" || f.field_type === "Radio") out.push({ key: f.id, kind: "choice", label: f.label || tr("Choice"), required: f.required, fields: [f] });
    if (f.field_type === "Number") out.push({ key: f.id, kind: "number", label: f.label || tr("Number"), required: f.required, fields: [f] });
    if (f.field_type === "Attachment") out.push({ key: f.id, kind: "file", label: f.label || tr("Attachment"), required: f.required, fields: [f] });
  }
  return out.sort((a, b) => readingOrder(a.fields[0], b.fields[0]) || a.key.localeCompare(b.key));
}

export function isDone(t: Task, e: Entry): boolean {
  switch (t.kind) {
    case "signature":
      return e.signature !== null;
    case "initials":
      return e.initials !== null;
    case "text":
    case "choice":
    case "number":
    case "file":
      return typeof e.values[t.key] === "string" && (e.values[t.key] as string).trim() !== "";
    case "checkbox":
      return e.values[t.key] === true;
  }
}

/** The tasks that have to be done before signing. */
export const requiredTasks = (tasks: Task[]) => tasks.filter((t) => t.required);

export function progress(tasks: Task[], e: Entry): { done: number; total: number } {
  const need = requiredTasks(tasks);
  return { done: need.filter((t) => isDone(t, e)).length, total: need.length };
}

export const complete = (tasks: Task[], e: Entry) => requiredTasks(tasks).every((t) => isDone(t, e));

/** The next required task still to do: the one after `from` if there is one, else the first. */
export function nextTask(tasks: Task[], e: Entry, from?: string): Task | null {
  const open = tasks.filter((t) => t.required && !isDone(t, e));
  if (!open.length) return null;
  const at = from ? tasks.findIndex((t) => t.key === from) : -1;
  return open.find((t) => tasks.indexOf(t) > at) ?? open[0];
}

/** What the primary button says it will do next. */
export function actionLabel(next: Task | null): string {
  if (!next) return tr("Review and sign");
  switch (next.kind) {
    case "signature":
      return tr("Add your signature");
    case "initials":
      return tr("Add your initials");
    case "text":
      return tr("Fill in “{label}”", { label: next.label });
    case "checkbox":
      return tr("Tick “{label}”", { label: next.label });
    case "choice":
      return tr("Choose “{label}”", { label: next.label });
    case "number":
      return tr("Enter “{label}”", { label: next.label });
    case "file":
      return tr("Attach “{label}”", { label: next.label });
  }
}

/** The pages that have something for this signer, in order. */
export function pagesWithFields(fields: SigningField[]): number[] {
  return [...new Set(fields.map((f) => f.page))].sort((a, b) => a - b);
}

/** "pages 2 and 4", "page 3", "pages 1, 2 and 5". */
export function pagesText(pages: number[]): string {
  if (pages.length === 0) return "";
  if (pages.length === 1) return tr("page {value}", { value: pages[0] });
  return tr("pages {value} and {value2}", { value: pages.slice(0, -1).join(", "), value2: pages[pages.length - 1] });
}

/** Initials from a name, as the server makes them: a letter of each word, at most four. */
export function initialsOf(name: string): string {
  const letters = name.split(/\s+/).map((w) => w.match(/\p{L}/u)?.[0] ?? "");
  return Array.from(letters.join("").toUpperCase()).slice(0, 4).join("");
}

// ───────────────────────── signing ─────────────────────────

export interface SignBody {
  consent: true;
  signature?: Mark | { text: string; image: string };
  initials?: Mark | { text: string; image: string };
  values: Record<string, string | boolean>;
}

const WIN_ANSI_EXTRA = "€‚ƒ„…†‡ˆ‰Š‹ŒŽ‘’“”•–—˜™š›œžŸȘșȚț";

/** Whether the PDF's standard fonts show every character of `text` (WinAnsi; Latin Extended-A as its base letters), as the
 *  server decides it (`pdf::shows`). A typed mark in other scripts is drawn by the browser and stamped as an image. */
export function fontShows(text: string): boolean {
  for (const ch of text) {
    const c = ch.codePointAt(0) ?? 0;
    if (c < 0x20 || (c >= 0x7f && c <= 0x9f)) continue;
    if (c <= 0x7e || (c >= 0xa0 && c <= 0x17f) || WIN_ANSI_EXTRA.includes(ch)) continue;
    return false;
  }
  return true;
}

/** Draws text as a PNG data URL (typed marks in italic ink); null when it cannot. */
export type Draw = (text: string, typed: boolean) => string | null;

/** The body that signs. Checkboxes always go (true or false), text only when written. With `draw`, a typed mark the fonts
 *  cannot show also goes as the browser draws it (the signer's own mark only: a field's value is stamped as typed). */
export function signBody(fields: SigningField[], e: Entry, also: { name?: string | null; draw?: Draw } = {}): SignBody {
  const values: Record<string, string | boolean> = {};
  const picture = (text: string, typed: boolean) => (also.draw && text && !fontShows(text) ? also.draw(text, typed) : null);
  for (const f of fields) {
    const v = e.values[f.id];
    if (f.field_type === "Checkbox") values[f.id] = v === true;
    if (typeof v === "string" && v.trim() && ["Text", "Dropdown", "Radio", "Number", "Attachment"].includes(f.field_type)) values[f.id] = v.trim();
  }
  const mark = (m: Mark) => {
    const p = "text" in m ? picture(m.text, true) : null;
    return p && "text" in m ? { text: m.text, image: p } : m;
  };
  const body: SignBody = { consent: true, values };
  if (fields.some((f) => f.field_type === "Signature") && e.signature) body.signature = mark(e.signature);
  if (fields.some((f) => f.field_type === "Initials") && e.initials) body.initials = mark(e.initials);
  return body;
}

/** Where a server complaint belongs: a task's key, `consent`, or `""` for the whole form. */
export function problemKey(field: string, fields: SigningField[]): string {
  if (field === "signature" || field === "initials" || field === "consent") return field;
  const id = field.startsWith("values.") ? field.slice(7) : "";
  const f = fields.find((x) => x.id === id);
  if (!f) return "";
  return f.field_type === "Signature" ? "signature" : f.field_type === "Initials" ? "initials" : f.id;
}

/** The server's complaints about a submission, by where they belong. */
export function problemsOf(errors: { field: string; message: string }[], fields: SigningField[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const e of errors) {
    const key = problemKey(e.field, fields);
    out[key] = out[key] ? `${out[key]} ${sentence(e.message)}` : sentence(e.message);
  }
  return out;
}

/** What a field shows as its own state: waiting for the signer, being done, done, or filled by itself. */
export type BoxState = "todo" | "current" | "done" | "auto" | "optional";

export function boxState(f: SigningField, tasks: Task[], e: Entry, current: string | null): BoxState {
  if (f.field_type === "Name" || f.field_type === "Date Signed") return "auto";
  const t = tasks.find((x) => x.fields.some((y) => y.id === f.id));
  if (!t) return "auto";
  if (isDone(t, e)) return "done";
  if (t.key === current) return "current";
  return t.required ? "todo" : "optional";
}
