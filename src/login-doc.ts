/**
 * The one document that holds every login, and the pure rules that change it: merge an edit,
 * land a list of edits, guard the result. No I/O here, so a random model can test all of it.
 * How the parts fit: how-it-works/optimistic-concurrency-control.md.
 */
import { isDeepStrictEqual as eq } from "node:util";
import { gunzipSync, gzipSync } from "node:zlib";
import { type Credential, type CredentialInput, credentialSchema } from "./credentials.js";

export const FORMAT = 1;
/** Kept states per site; the oldest goes first. */
export const HISTORY_CAP = 100;
/** One more than the highest limit of the alert, so a count can pass it. */
export const SAVES_CAP = 1_001;
const HOUR_MS = 3_600_000;

/** A login as JSON. Fields this version does not know stay on it. */
export type Raw = Record<string, unknown>;
export interface Held {
  cred: Raw;
  /** The edit that last touched it. */
  edit: string;
}
export interface HistoryEntry {
  v: number;
  at: string | null;
  edit: string;
  /** Null: the login was removed. */
  cred: Raw | null;
}
export interface LoginDoc {
  /** A client that sees a higher one reads, and refuses to write. */
  format: number;
  /** One more on every save, a rollback too. */
  version: number;
  savedAt: string;
  savedBy: string;
  logins: Record<string, Held>;
  /** Oldest first. The last entry is the login as it is. */
  history: Record<string, HistoryEntry[]>;
  /** Times of the saves in the last hour: what the alert counts. */
  saves: string[];
  alertedAt?: string;
}

/** What an edit does to one site. */
export interface Part {
  site: string;
  /** The username it was made on; null: there was no login. */
  account: string | null;
  /** The edit that had last touched that login; null: the site was never seen. Still in the history, or nobody can tell what landed since. */
  on: string | null;
  /** Only what the caller changed. */
  fields: Record<string, { was?: unknown; now?: unknown }>;
  remove?: true;
  /** The whole login it was made on, when it removes the login or changes its username. */
  base?: Raw;
  /** The whole login as its caller sees it: what this machine reads while the edit clashes. */
  after: Raw | null;
}
/** One change, of one site or several. All of it lands or none of it. */
export interface Edit {
  /** Random, made once, before the first try. In the history it says the edit landed. */
  id: string;
  at: string;
  by: string;
  sites: Part[];
  /** The edit this one takes back. When the login moved on since, this one is dropped. */
  undo?: string;
  /** Given up (`take`, or undone while it clashed): only the history gets it. */
  withdrawn?: true;
}

export const EMPTY: LoginDoc = {
  format: FORMAT,
  version: 0,
  savedAt: "",
  savedBy: "",
  logins: {},
  history: {},
  saves: [],
};

/** The document in the bucket is not one to use. Nothing was written. */
export class DocumentRefused extends Error {
  constructor(readonly reason: "missing" | "unreadable" | "older" | "newer") {
    super(
      {
        missing: "the login file is not in the bucket: roll back to a version of it, or init",
        unreadable: "the login file in the bucket cannot be read: roll back to a version of it",
        older: "the login file in the bucket is older than the copy here: roll back to bring it up",
        newer: "the login file is of a newer credvault: update this one to change logins",
      }[reason],
    );
    this.name = "DocumentRefused";
  }
}

/** A save that would harm a login it does not name. Nothing was written. */
export class GuardRefused extends Error {
  constructor(why: string) {
    super(`login save refused: ${why}`);
    this.name = "GuardRefused";
  }
}

/** A name like `constructor` is not a login. */
export const own = <T>(o: Record<string, T> | undefined, k: string): T | undefined =>
  o && Object.hasOwn(o, k) ? o[k] : undefined;
const isObject = (v: unknown): v is Raw => typeof v === "object" && v !== null && !Array.isArray(v);

// ---- a login ----

const KNOWN = new Set(Object.keys(credentialSchema.shape));
/** Merged item by item. The key of an item: a passkey's id, a role itself, a detail's name. */
const ITEM_FIELDS = new Set(["passkeys", "roles", "details"]);
const LIST_FIELDS = new Set([...ITEM_FIELDS, "recoveryCodes"]);

/** An empty list and no list are the same login. */
const bare = (field: string, v: unknown) =>
  LIST_FIELDS.has(field) && typeof v === "object" && !Object.keys(v ?? {}).length ? undefined : v;
export const tidy = (raw: Raw): Raw =>
  Object.fromEntries(Object.entries(raw).filter(([f, v]) => bare(f, v) !== undefined));

/** The login as it is stored, unknown fields kept; null when it is no login this version can read. */
export function normal(raw: Raw): Raw | null {
  const r = credentialSchema.safeParse(raw);
  if (!r.success) return null;
  // Passkeys as given: the schema would drop an unknown field inside one.
  return tidy({ ...raw, ...r.data, ...(raw.passkeys ? { passkeys: raw.passkeys } : {}) });
}

/** The login as callers read it. The error names fields, never values. */
export function readable(site: string, raw: Raw): Credential {
  const r = credentialSchema.safeParse(raw);
  if (r.success) return structuredClone({ ...raw, ...r.data, ...passkeysOf(raw) });
  const why = r.error.issues.map((i) => i.path.join(".") || "no password and no via").join(", ");
  throw new Error(`credentials for ${site}: this version cannot read it (${why})`);
}
const passkeysOf = (raw: Raw) =>
  raw.passkeys ? { passkeys: raw.passkeys as Credential["passkeys"] } : {};

/** The fields that differ. An unknown field that `to` lacks was not removed, its caller never saw it (`all`: it was). */
export function diff(from: Raw | null, to: Raw, all = false): Part["fields"] {
  const names = [...new Set([...Object.keys(from ?? {}), ...Object.keys(to)])];
  return Object.fromEntries(
    names
      .map((f) => [f, { was: own(from ?? {}, f), now: own(to, f) }] as const)
      .filter(([f, c]) => !eq(c.was, c.now) && (all || KNOWN.has(f) || c.now !== undefined)),
  );
}

// ---- one field ----

const CLASH = Symbol("clash");

/** What a field comes to: `now` over `was`, on what is there by then. `win`: `now` instead of a clash. */
export function mergeField(
  field: string,
  there: unknown,
  c: { was?: unknown; now?: unknown },
  win = false,
): unknown {
  if (eq(there, c.now)) return there;
  if (ITEM_FIELDS.has(field)) return mergeItems(there, c.was, c.now, win);
  const v =
    field === "recoveryCodes"
      ? mergeCodes(there as string[], c.was as string[], c.now as string[])
      : eq(there, c.was)
        ? c.now
        : CLASH;
  return win && v === CLASH ? c.now : v;
}

/** One value: a new set ends the old one, and two new sets clash. Used codes are gone wherever they are. */
function mergeCodes(there: string[] = [], was: string[] = [], now: string[] = []) {
  const without = (from: string[], codes: string[]) => from.filter((c) => !codes.includes(c));
  if (!without(now, was).length) return without(there, without(was, now));
  return without(there, was).length ? CLASH : without(now, without(was, there));
}

/** Two copies of one passkey that differ in `signCount` alone: the higher, a site refuses one that goes back. */
function sameKey(a: unknown, b: unknown): Raw | null {
  if (!isObject(a) || !isObject(b)) return null;
  const count = (x: Raw) => (typeof x.signCount === "number" ? x.signCount : 0);
  if (!eq({ ...a, signCount: 0 }, { ...b, signCount: 0 })) return null;
  return count(a) > count(b) ? a : b;
}

function mergeItems(there: unknown, was: unknown, now: unknown, win: boolean) {
  const list = Array.isArray(there ?? now ?? was);
  const items = (v: unknown) =>
    new Map<string, unknown>(
      Array.isArray(v)
        ? v.map((x) => [typeof x === "string" ? x : x.credentialId, x])
        : Object.entries(v ?? {}),
    );
  const [out, had, want] = [items(there), items(was), items(now)];
  for (const k of new Set([...had.keys(), ...want.keys()])) {
    const [w, n, t] = [had.get(k), want.get(k), out.get(k)];
    if (eq(w, n) || eq(t, n)) continue;
    const used = sameKey(t, n);
    if (!used && !eq(t, w) && !win) return CLASH;
    if (n === undefined) out.delete(k);
    else out.set(k, used ?? n);
  }
  return list ? [...out.values()] : Object.fromEntries(out);
}

/** Does this change bring back what the field `once` was, or an item of it: a used code, a role taken away? */
export function goesBack(c: { was?: unknown; now?: unknown }, once: unknown): boolean {
  if (eq(once, c.now)) return true;
  const items = (v: unknown): unknown[] =>
    Array.isArray(v) ? v : isObject(v) ? Object.entries(v) : [];
  const has = (list: unknown[], x: unknown) => list.some((y) => eq(x, y));
  const [was, then] = [items(c.was), items(once)];
  return items(c.now).some((x) => !has(was, x) && has(then, x));
}

// ---- one site ----

type Applied = { cred: Raw | null; clash?: undefined } | { cred?: undefined; clash: string[] };

/** Is the login still the one that a removal or a new username was made on? */
const isBase = (there: Raw, { base }: Part): boolean =>
  base !== undefined && eq(normal(there) ?? there, normal(base) ?? base);
/**
 * A part that says itself how to sign in brings no old password along: it sets the password, or it
 * sets `via` on a login that has none. With a new `via` beside a password, that password was only read.
 */
const setsSignIn = (part: Part): boolean =>
  own(part.fields, "password") !== undefined ||
  (own(part.fields, "via") !== undefined && part.after?.password === undefined);

/** The part laid onto the login that is there; or the names of the fields it clashes on. */
export function apply(there: Held | undefined, part: Part): Applied {
  const have = there ? normal(there.cred) : null;
  const changes = Object.entries(part.fields);
  const renames = own(part.fields, "username") !== undefined;
  const sameAccount = (have?.username ?? null) === part.account;
  const already = have && changes.every(([f, c]) => eq(own(have, f), c.now));
  // A removal takes every field, so not from a login that changed at all since.
  if (part.remove)
    return !there || isBase(there.cred, part) ? { cred: null } : { clash: ["removed login"] };
  if (there && already && (sameAccount || renames)) return { cred: there.cred };
  if (there && !have) return { clash: ["unreadable login"] };
  if (!sameAccount) return { clash: ["username"] };
  // Another username is another account: not onto a login that changed at all since. The fields of
  // two accounts never mix.
  if (have && renames && !isBase(have, part)) return { clash: ["username"] };
  const out = changes.map(([f, c]) => [f, mergeField(f, own(have ?? {}, f), c)] as const);
  const clash = out.filter(([, v]) => v === CLASH).map(([f]) => f);
  if (clash.length) return { clash };
  const cred = normal({ ...have, ...Object.fromEntries(out) });
  return cred ? { cred } : { clash: out.map(([f]) => f) }; // the two together make no login
}

/** Only the part's fields over a login of the same account; null: another account, or the two make no login. */
function fieldsOver(have: Raw, part: Part): Raw | null {
  if (have.username !== part.account) return null;
  const over = Object.entries(part.fields).map(([f, c]) => [
    f,
    mergeField(f, own(have, f), c, true),
  ]);
  return normal({ ...have, ...Object.fromEntries(over) });
}

/**
 * The login with this part over it, where the two clash and this machine's side counts: only the
 * fields the part changed. The whole `after` stands in when it removes the login or makes it another
 * account (username and password), or when what is there is another account, nothing, or cannot be read.
 */
export function overlay(there: Raw | null, part: Part): Raw | null {
  const have = there && normal(there);
  const whole = part.remove || (own(part.fields, "username") && setsSignIn(part));
  const cred = have && !whole ? fieldsOver(have, part) : null;
  if (cred) return cred;
  const unknown = Object.entries(there ?? {}).filter(([f]) => !KNOWN.has(f));
  return part.after && { ...Object.fromEntries(unknown), ...part.after };
}

/**
 * May this part not win a clash, also when a person says so? It would drop a login that its maker
 * never saw, or its whole `after` would make current a password that it only read.
 */
function outdated(there: Raw | null, part: Part): boolean {
  if (part.remove) return there !== null && !isBase(there, part);
  const have = there && normal(there);
  if (setsSignIn(part) || (there && !have)) return false;
  return !have || !fieldsOver(have, part);
}

/**
 * What a caller asks for a site, as a part: `base` is the login it was made on, `whole` the login it
 * wants. Fields that are so already on the login here (`have`) fall away. Null: it changes nothing.
 */
export function partOf(
  have: Raw | null,
  p: { site: string; on: string | null; base: Raw | null; fields: Part["fields"] },
  whole: Raw | null,
): Part | null {
  const account = (p.base?.username as string | undefined) ?? null;
  const mine = have && have.username === account;
  const fields = Object.fromEntries(
    Object.entries(p.fields).filter(([f, c]) => {
      const v = own(have ?? {}, f);
      const next = mine ? mergeField(f, v, c) : CLASH;
      return !eq(bare(f, next), v);
    }),
  );
  if (whole ? have && !Object.keys(fields).length : !have) return null;
  const strict = p.base && (!whole || own(fields, "username"));
  const part: Part = {
    site: p.site,
    account,
    on: p.on,
    fields: whole ? fields : {},
    ...(whole ? {} : { remove: true }),
    ...(strict ? { base: p.base as Raw } : {}),
    after: null,
  };
  if (!whole) return part;
  const now = Object.fromEntries(Object.entries(fields).map(([f, c]) => [f, c.now]));
  const r = apply(have ? { cred: have, edit: "" } : undefined, part);
  return { ...part, after: r.cred ?? (mine ? normal({ ...have, ...now }) : null) ?? whole };
}

// ---- a list of edits ----

export interface Stuck {
  edit: Edit;
  /** What it clashes on; empty: it waits behind another edit of the same site. */
  fields: string[];
  /** Not even `force` lands it, or the one it waits behind: only to be given up, and made again. */
  outdated: boolean;
}
export interface Landing {
  /** The document with the edits in it; the same object when none changed it. */
  doc: LoginDoc;
  /** Landed now, withdrawn ones too. */
  landed: Edit[];
  stuck: Stuck[];
  /** Undos that found the login changed again since. */
  movedOn: Edit[];
  /** Ids to forget: landed, moved on, or an undo of an edit that never landed. */
  done: Set<string>;
}

/** Has this edit landed? An id in the history is the answer to a lost reply. */
export const hasLanded = (doc: LoginDoc | null, e: Edit): boolean =>
  landedIn((site) => own(doc?.history, site), e);
const landedIn = (history: (site: string) => HistoryEntry[] | undefined, e: Edit) =>
  e.sites.some((p) => history(p.site)?.some((h) => h.edit === e.id));

/** The edit a login stands on: what the next one is made `on`. */
export const editAt = (doc: LoginDoc, site: string): string | null =>
  own(doc.logins, site)?.edit ?? own(doc.history, site)?.at(-1)?.edit ?? null;

/**
 * Every edit that can land, in order, each whole or not at all. One that clashes stays out, and so
 * do later edits of its sites; other sites go on. `force`: on these sites this machine's login wins,
 * unless the edit is `outdated`.
 */
export function land(
  doc: LoginDoc,
  edits: Edit[],
  force: (site: string) => boolean = () => false,
): Landing {
  const logins = new Map(Object.entries(doc.logins));
  const history = new Map(Object.entries(doc.history));
  const out: Landing = { doc, landed: [], stuck: [], movedOn: [], done: new Set() };
  /** Sites with an edit that is stuck, and whether that one is outdated. */
  const blocked = new Map<string, boolean>();

  const keep = (e: Edit, site: string, cred: Raw | null) => {
    const had = history.get(site) ?? [];
    const entry = { v: (had.at(-1)?.v ?? 0) + 1, at: e.at, edit: e.id, cred };
    history.set(site, [...had, entry].slice(-HISTORY_CAP));
  };
  /** Only the history gets it: the login that lost, then again the one that stands. */
  const lose = (e: Edit) => {
    for (const p of e.sites) {
      keep(e, p.site, p.after);
      keep(e, p.site, logins.get(p.site)?.cred ?? null);
    }
    out.landed.push(e);
    out.done.add(e.id);
  };
  /** So many changes since that its own id could have left the history. */
  const trimmed = (p: Part) => {
    const had = history.get(p.site) ?? [];
    return had.length >= HISTORY_CAP && !had.some((h) => h.edit === p.on);
  };
  const applyTo = (p: Part): Applied =>
    trimmed(p) ? { clash: ["too many changes since"] } : apply(logins.get(p.site), p);

  // Edits of one site land in the order of the log. So when a later one is in the history, the ones
  // before it had their turn, also when a long log pushed their ids out.
  const turn = new Map<string, number>();
  edits.forEach((e, i) => {
    if (!e.withdrawn && hasLanded(doc, e)) for (const p of e.sites) turn.set(p.site, i);
  });

  for (const [i, e] of edits.entries()) {
    if (landedIn((site) => history.get(site), e)) out.done.add(e.id);
    if (out.done.has(e.id)) continue;
    if (e.sites.some((p) => (turn.get(p.site) ?? -1) > i)) {
      out.done.add(e.id);
      // An undo whose id would still be there did not land: the login had moved on.
      if (e.undo && !e.sites.some(trimmed)) out.movedOn.push(e);
      continue;
    }
    if (e.withdrawn) {
      lose(e);
      continue;
    }
    const parts = e.sites.map((p) => ({ p, r: applyTo(p) }));
    const behind = parts.some(({ p }) => blocked.has(p.site));
    const clash = parts.flatMap(({ r }) => r.clash ?? []);
    if (clash.length && !behind && e.undo) {
      out.movedOn.push(e);
      out.done.add(e.id);
      continue;
    }
    const undo = clash.length && !behind ? edits.find((u) => u.undo === e.id) : undefined;
    if (undo) {
      out.done.add(undo.id); // it never landed and is not wanted: no question for a person
      lose(e);
      continue;
    }
    const tooOld = parts.some(({ p, r }) =>
      behind ? blocked.get(p.site) : r.clash && outdated(logins.get(p.site)?.cred ?? null, p),
    );
    if (behind || tooOld || (clash.length && !parts.some(({ p }) => force(p.site)))) {
      out.stuck.push({ edit: e, fields: behind ? [] : clash, outdated: tooOld });
      for (const { p } of parts) blocked.set(p.site, tooOld || blocked.get(p.site) === true);
      continue;
    }
    for (const { p, r } of parts) {
      const there = logins.get(p.site);
      const cred = r.clash ? overlay(there?.cred ?? null, p) : r.cred;
      if (cred) logins.set(p.site, { ...there, cred, edit: e.id });
      else logins.delete(p.site);
      keep(e, p.site, cred);
    }
    out.landed.push(e);
    out.done.add(e.id);
  }
  if (out.landed.length)
    out.doc = {
      ...doc,
      logins: Object.fromEntries(logins),
      history: Object.fromEntries(history),
    };
  return out;
}

// ---- a save ----

/** The document as the next version. `busy`: the count of saves in the last hour, once an hour, when it is over the limit. */
export function stamp(
  doc: LoginDoc,
  before: LoginDoc,
  o: { by: string; now: number; busyAbove: number },
): { doc: LoginDoc; busy?: number } {
  const at = new Date(o.now).toISOString();
  // Either side of now: a clock that once ran ahead must not count for ever.
  const lately = (t: string) => Math.abs(o.now - Date.parse(t)) < HOUR_MS;
  const saves = [...before.saves.filter(lately), at].slice(-SAVES_CAP);
  const busy = saves.length > o.busyAbove && !(before.alertedAt && lately(before.alertedAt));
  return {
    doc: {
      ...doc,
      version: before.version + 1,
      savedAt: at,
      savedBy: o.by,
      saves,
      ...(busy ? { alertedAt: at } : {}),
    },
    ...(busy ? { busy: saves.length } : {}),
  };
}

/**
 * The last look before a PUT. It shares no code with the merge: it finds what a bug there would do.
 * `force`: the sites where this machine's login wins, as given to `land`.
 */
export function guard(
  before: LoginDoc,
  after: LoginDoc,
  edits: Edit[],
  packed: Uint8Array,
  force: (site: string) => boolean = () => false,
): void {
  const named = new Set(edits.flatMap((e) => e.sites.map((p) => p.site)));
  const live = edits
    .filter((e) => !e.withdrawn)
    .flatMap((e) => {
      const forced = e.sites.some((p) => force(p.site));
      return e.sites.map((p) => {
        const there = own(before.logins, p.site);
        // The whole login stands in only when the edit says how to sign in: else its password is old.
        const old = p.after?.password !== undefined && !own(p.fields, "password");
        const signIn = !old && (own(p.fields, "password") || own(p.fields, "via"));
        const whole = p.after === null || (forced && (signIn || (there && !normal(there.cred))));
        return { ...p, whole };
      });
    });
  const changed = new Set(live.map((p) => p.site));
  const removed = new Set(live.filter((p) => p.after === null).map((p) => p.site));
  const refuse = (why: string): never => {
    throw new GuardRefused(why);
  };
  if (after.version !== before.version + 1) refuse("the version is not the next one");
  if (after.format !== before.format) refuse("the format changed");
  const meta = new Set("version savedAt savedBy logins history saves alertedAt".split(" "));
  for (const [k, v] of Object.entries(before))
    if (!meta.has(k) && !eq(v, (after as unknown as Raw)[k])) refuse(`${k} changed`);
  for (const [site, was] of Object.entries(before.logins)) {
    const is = own(after.logins, site);
    if (!is && !removed.has(site)) refuse(`${site} is gone, and no edit removes it`);
    if (!changed.has(site) && !eq(was, is)) refuse(`${site} changed, and no edit names it`);
    const first = live.find((p) => p.site === site);
    const same = (a: Raw, b: Raw) => eq(normal(a) ?? a, normal(b) ?? b);
    if (!is && first?.after === null && !(first.base && same(first.base, was.cred)))
      refuse(`${site} changed since the login that is to be removed`);
  }
  for (const [site, is] of Object.entries(after.logins)) {
    if (!changed.has(site) && !own(before.logins, site)) refuse(`${site} came from no edit`);
    if (changed.has(site) && (!normal(is.cred) || is.cred.canary))
      refuse(`${site} is no login to share`);
  }
  for (const site of named) {
    const is = own(after.logins, site)?.cred ?? null;
    if (!eq(own(after.history, site)?.at(-1)?.cred ?? null, is))
      refuse(`${site} is not the last state in its history`);
    if (!is || !changed.has(site)) continue;
    const was = own(before.logins, site)?.cred ?? {};
    // Made from the login that was there, or from the whole one an edit put in its place. From
    // there on only the fields that the edits name may differ.
    const parts = live.filter((p) => p.site === site);
    const from = parts.flatMap((p, i) =>
      p.whole ? [{ base: p.after ?? {}, later: parts.slice(i + 1) }] : [],
    );
    const other = [{ base: was, later: parts }, ...from].map(({ base, later }) => {
      const [a, b] = [normal(base) ?? base, normal(is) ?? is];
      return [...new Set([...Object.keys(a), ...Object.keys(b)])].filter(
        (f) =>
          !eq(a[f], b[f]) &&
          !later.some((p) => own(p.fields, f)) &&
          (KNOWN.has(f) || !eq(b[f], was[f])),
      );
    });
    if (other.every((fields) => fields.length))
      refuse(`${site}: ${other[0]?.join(", ")} changed, and no edit names it`);
  }
  for (const site of new Set([...Object.keys(before.history), ...Object.keys(after.history)])) {
    const [was, is] = [own(before.history, site) ?? [], own(after.history, site) ?? []];
    const more = (is.at(-1)?.v ?? 0) - (was.at(-1)?.v ?? 0);
    const kept = is.slice(0, Math.max(is.length - more, 0));
    const lost = was.length - kept.length;
    if (more < 0 || (more > 0 && !named.has(site)) || (lost > 0 && is.length !== HISTORY_CAP))
      refuse(`the history of ${site} shrank or came from no edit`);
    if (!eq(kept, was.slice(Math.max(lost, 0)))) refuse(`the history of ${site} changed`);
  }
  if (!eq(unpack(packed), after)) refuse("the packed file does not unpack to the same document");
}

export const pack = (doc: LoginDoc): Uint8Array => gzipSync(JSON.stringify(doc));

/** The document in `bytes`. A parse error would quote the text, so the error says only that it failed. */
export function unpack(bytes: Uint8Array): LoginDoc {
  let doc: unknown;
  try {
    doc = JSON.parse(gunzipSync(bytes).toString("utf8"));
  } catch {
    throw new DocumentRefused("unreadable");
  }
  const d = doc as LoginDoc;
  const ok =
    isObject(doc) &&
    Number.isInteger(d.format) &&
    Number.isInteger(d.version) &&
    isObject(d.logins) &&
    Object.values(d.logins).every((h) => isObject(h?.cred) && typeof h.edit === "string") &&
    isObject(d.history) &&
    Object.values(d.history).every(
      (list) =>
        Array.isArray(list) &&
        list.every(
          (h) =>
            Number.isInteger(h?.v) &&
            typeof h.edit === "string" &&
            (h.cred === null || isObject(h.cred)),
        ),
    ) &&
    Array.isArray(d.saves);
  if (!ok) throw new DocumentRefused(isObject(doc) && d.format > FORMAT ? "newer" : "unreadable");
  return d;
}

/** Logins and their kept states, to start a file from. */
export interface FirstLogins {
  logins: Record<string, CredentialInput>;
  /** Oldest first, numbers kept. A state that is not the login's last one gets the login after it. */
  history?: Record<string, { v: number; at: string | null; cred: CredentialInput | null }[]>;
}

/** The first document. Every login must be one, and none a canary. */
export function firstDoc(from: FirstLogins, o: { id: string; by: string; at: string }): LoginDoc {
  const rawOf = (site: string, cred: CredentialInput): Raw => {
    const raw = normal(cred as Raw) ?? (readable(site, cred as Raw) as Raw);
    if (raw.canary) throw new Error(`${site} is a canary: it stays on its machine`);
    return JSON.parse(JSON.stringify(raw)) as Raw;
  };
  const logins = Object.entries(from.logins).map(
    ([site, cred]) => [site, { cred: rawOf(site, cred), edit: o.id }] as const,
  );
  const now = new Map(logins.map(([site, h]) => [site, h.cred]));
  const sites = new Set([...now.keys(), ...Object.keys(from.history ?? {})]);
  const history = [...sites].map((site) => {
    const list = (own(from.history, site) ?? []).map((h) => ({
      ...h,
      edit: o.id,
      cred: h.cred && rawOf(site, h.cred),
    }));
    if (list.some((h, i) => !Number.isInteger(h.v) || h.v <= (list[i - 1]?.v ?? 0)))
      throw new Error(`the history of ${site} is not in order`);
    const last = list.at(-1);
    const cred = now.get(site) ?? null;
    if (!last || !eq(last.cred, cred))
      list.push({ v: (last?.v ?? 0) + 1, at: o.at, edit: o.id, cred });
    return [site, list.slice(-HISTORY_CAP)] as const;
  });
  return {
    ...EMPTY,
    savedAt: o.at,
    savedBy: o.by,
    logins: Object.fromEntries(logins),
    history: Object.fromEntries(history),
  };
}
