/**
 * Every login of an owner in one S3 object (`login-doc.ts`), with a copy and a write-ahead log in
 * one sealed file here. A change is safe once it is in the log; a compare-and-swap loop then lands
 * it in S3. No lock is held over the network, and a process may die on any line.
 * Step by step: how-it-works/optimistic-concurrency-control.md.
 */
import { randomUUID } from "node:crypto";
import { hostname } from "node:os";
import { isDeepStrictEqual as eq } from "node:util";
import type { Cipher } from "./cipher.js";
import {
  type Credential,
  type CredentialInput,
  type CredentialStore,
  credentialSchema,
} from "./credentials.js";
import { type CredentialVersion, summarize } from "./history.js";
import {
  DocumentRefused,
  diff,
  type Edit,
  EMPTY,
  editAt,
  type FirstLogins,
  FORMAT,
  firstDoc,
  guard,
  hasLanded,
  type Landing,
  type LoginDoc,
  land,
  mergeField,
  normal,
  own,
  type Part,
  pack,
  partOf,
  type Raw,
  readable,
  stamp,
  tidy,
  unpack,
} from "./login-doc.js";
import { type LocalLogins, type LoginFile, loginFile } from "./login-file.js";
import { type FileVersion, type LoginRemote, Moved } from "./login-remote.js";

/** A read answers from the copy here after this long. */
const READ_MS = 3_000;
/** A save gives up after this long, and the edit waits. */
const SAVE_MS = 10_000;
const TRIES = 8;
/** One answer is good for every read of the process for this long. */
const SHARE_MS = 2_000;
/** After a failed or slow check, reads ask nothing for this long. */
const QUIET_MS = 30_000;
/** Old files a rollback opens to find the newest good one. */
const LOOK_BACK = 20;
const BACKOFF_MS = 100;
const BACKOFF_CAP_MS = 2_000;

/** The same fields changed here and on another machine. Both logins stay until a person picks. */
export class LoginClash extends Error {
  constructor(
    readonly sites: string[],
    /** Names, never values. */
    readonly fields: string[],
  ) {
    super(
      `${sites.join(", ")}: another change got there first (${fields.join(", ") || "an earlier change of it waits"}); share this machine's login, or take the other`,
    );
    this.name = "LoginClash";
  }
}

/** An undo of a login that changed again since. It was left as it is now. */
export class MovedOn extends Error {
  constructor(readonly sites: string[]) {
    super(`${sites.join(", ")}: changed again since, so nothing was put back`);
    this.name = "MovedOn";
  }
}

/** `now` for people and the alert's hour; `elapsed` for waits, so a clock that jumps changes none. */
export interface Clock {
  now(): number;
  elapsed(): number;
  /** Runs `fn` after `ms`; answers how to cancel it. */
  after(ms: number, fn: () => void): () => void;
}
const realClock: Clock = {
  now: Date.now,
  elapsed: () => performance.now(),
  after(ms, fn) {
    const t = setTimeout(fn, ms);
    return () => clearTimeout(t);
  },
};

export interface VaultOptions {
  /** The file of this machine: a path, or a `LoginFile`. Never the path of a `fileCredentials`. */
  file: string | LoginFile;
  cipher?: Cipher;
  remote: LoginRemote;
  /** Who saves, for a person to read. Default: the host name. */
  machine?: string;
  /** More saves than this in an hour, on all machines together, calls `onBusy`. Default 100; the document keeps 1,000 times. */
  busyAbove?: number;
  onBusy?: (saves: number) => void;
  /**
   * A check or save that failed (`*`: no one site), a clash, an undo that came too late. The edit is
   * safe here all the same. Default: a process warning for a write, nothing for a read.
   */
  onSharedError?: (site: string, err: unknown, during: "read" | "write") => void;
  clock?: Clock;
  random?: () => number;
}

/** What `change` did: its edit, and each login before it (null: none). */
export interface Receipt {
  edit: string;
  before: Record<string, Credential | null>;
}

export interface VaultStatus {
  /** The document's version; null: none was ever seen here. */
  version: number | null;
  bytes: number;
  logins: number;
  /** Edits not known to be in S3. `clash`: a person has to pick first. */
  waiting: { sites: string[]; at: string; clash: boolean }[];
}

export interface VaultCredentials extends CredentialStore {
  /** Forget a login; true when there was one. */
  remove(site: string): Promise<boolean>;
  /** One edit of one or more sites (`cred` null: forget it): all of it lands or none. */
  change(edits: { site: string; cred: CredentialInput | null }[]): Promise<Receipt>;
  /** Put back what a `change` replaced. Throws `MovedOn` when a login changed again since. */
  undo(receipt: Receipt): Promise<void>;
  /**
   * Send every waiting edit. On the named sites this machine's login wins a clash. Answers the sites
   * that are in S3 now; failures go to `onSharedError`.
   */
  share(o?: { sites?: string[] }): Promise<string[]>;
  /**
   * S3's login of the named sites (default: all). A site with a waiting edit is `kept`, unless
   * `overwrite`: then the edit is given up and what it held goes to the history. A canary always stays.
   */
  take(o?: {
    sites?: string[];
    overwrite?: boolean;
  }): Promise<{ written: string[]; kept: string[] }>;
  /** Kept states of a login, oldest first; field names, no values. */
  versions(site: string): Promise<CredentialVersion[]>;
  version(site: string, v: number): Promise<Credential | null>;
  /** A kept state as a new edit. */
  restore(site: string, v: number): Promise<void>;
  /** From this machine alone, no request. */
  status(): VaultStatus;
  /** Old versions of the whole file, newest first. */
  fileVersions(): Promise<FileVersion[]>;
  /** The logins of an old file as a new save; the history stays. Without `yes` it only answers what would change. */
  rollback(
    versionId: string,
    o?: { yes?: boolean },
  ): Promise<{ changes: { site: string; fields: string[] }[]; written: boolean }>;
  /** Create the file in the bucket. Refused when there is one. */
  init(first?: FirstLogins): Promise<void>;
}

/**
 * On each login read here: what was read, so the put that follows knows what its caller changed.
 * A symbol: `{ ...login, password }` carries it, JSON does not. A function: a log prints no value.
 */
const READ = Symbol("the login as read");
interface Read {
  site: string;
  login: Raw;
  on: string | null;
  /** What the puts from this read set, and their edits: they count as read, and an undo takes them back. */
  set: Raw;
  edits: string[];
  /** The logins those puts gave: the same one again asks for nothing. */
  puts: Raw[];
}

export function vaultCredentials(o: VaultOptions): VaultCredentials {
  const { remote, clock = realClock, random = Math.random, busyAbove = 100 } = o;
  const machine = o.machine ?? hostname();
  const file = typeof o.file === "string" ? loginFile(o.file, o.cipher) : o.file;
  const report =
    o.onSharedError ??
    ((site: string, err: unknown, during: string) => {
      if (during === "write") process.emitWarning(`${site}: ${(err as Error).message}`);
    });

  const few = (sites: string[]) =>
    sites.length > 5 ? `${sites.length} logins` : sites.join(", ") || "*";

  // ---- what is here ----

  type At = { doc: LoginDoc; etag: string };
  /** The newest document this process saw, also when the file here could not be written. */
  let seen: At | null = null;
  const withSeen = (l: LocalLogins): LocalLogins =>
    seen && seen.doc.version > (l.doc?.version ?? 0) ? { ...l, ...seen } : l;

  let last: { doc: LoginDoc | null; log: Edit[]; view: Landing } | undefined;
  /** The document with this machine's waiting edits in it. */
  const viewOf = (l: LocalLogins): Landing => {
    if (last?.doc !== l.doc || last.log !== l.log)
      last = { doc: l.doc, log: l.log, view: land(l.doc ?? EMPTY, l.log) };
    return last.view;
  };
  const here = () => withSeen(file.load());

  /** A site as this machine sees it: after a clash, as its last caller here left it. */
  const look = (v: Landing, site: string): { cred: Raw | null; on: string | null } => {
    const edit = v.stuck.findLast((s) => s.edit.sites.some((p) => p.site === site))?.edit;
    if (edit) return { cred: partIn(edit, site)?.after ?? null, on: edit.id };
    return { cred: own(v.doc.logins, site)?.cred ?? null, on: editAt(v.doc, site) };
  };
  const partIn = (e: Edit, site: string) => e.sites.find((p) => p.site === site);
  const waits = (l: LocalLogins, site: string) => l.log.some((e) => partIn(e, site));

  // ---- time ----

  /** `fn` with a signal that ends its requests after `ms`; the wait ends then too. */
  const within = async <T>(ms: number, fn: (signal: AbortSignal) => Promise<T>): Promise<T> => {
    const stop = new AbortController();
    const late = new Promise<never>((_, no) => {
      stop.signal.addEventListener("abort", () => no(stop.signal.reason), { once: true });
    });
    const cancel = clock.after(ms, () => stop.abort(new Error(`no answer from S3 in ${ms} ms`)));
    try {
      return await Promise.race([fn(stop.signal), late]);
    } finally {
      cancel();
    }
  };
  const sleep = (ms: number) => new Promise<void>((r) => void clock.after(ms, r));

  // ---- the document in S3 ----

  /** The document as it is in S3 now. One that is missing, unreadable or older than the copy here is refused. */
  const newest = async (signal: AbortSignal): Promise<At> => {
    const l = here();
    const got = await within(READ_MS, (s) =>
      remote.read(l.etag ?? undefined, AbortSignal.any([s, signal])),
    );
    if (got === "missing") throw new DocumentRefused("missing");
    if (got === "same") return { doc: l.doc as LoginDoc, etag: l.etag as string };
    const doc = unpack(got.body);
    if (doc.version < (l.doc?.version ?? 0)) throw new DocumentRefused("older");
    return note({ doc, etag: got.etag });
  };
  const note = (at: At): At => {
    if (at.doc.version >= (seen?.doc.version ?? 0)) seen = at;
    return at;
  };
  /** Keep the document here if it is newer, and drop the edits that are done. One write. */
  const settle = (at: At, done: ReadonlySet<string> = new Set()) =>
    file.change((l) => {
      const held = l.doc?.version ?? 0;
      const newer = at.doc.version > held || (at.doc.version === held && at.etag !== l.etag);
      const log = l.log.filter((e) => !done.has(e.id) && !hasLanded(at.doc, e));
      if (!newer && log.length === l.log.length) return l;
      return { ...l, ...(newer ? at : {}), log: log.length === l.log.length ? l.log : log };
    });

  /**
   * Compare-and-swap: read, land the edits, look once more, write only over what was read. When
   * another save won, again. A PUT with no answer may have landed: the next read finds its id.
   */
  const save = (
    edits: (doc: LoginDoc) => Edit[],
    p: { force?: (site: string) => boolean; base?: (s: AbortSignal) => Promise<At | Orphan> } = {},
  ): Promise<Landing> =>
    within(SAVE_MS, async (signal) => {
      for (let n = 1; ; n++) {
        const at = await (p.base ?? newest)(signal);
        const got = land(at.doc, edits(at.doc), p.force);
        if (!got.landed.length && at.etag !== null && !("damaged" in at)) {
          await settle({ doc: at.doc, etag: at.etag }, got.done);
          tellMoved(got.movedOn);
          return got;
        }
        if (at.doc.format > FORMAT) throw new DocumentRefused("newer");
        const next = stamp(got.doc, at.doc, { by: machine, now: clock.now(), busyAbove });
        const body = pack(next.doc);
        guard(at.doc, next.doc, got.landed, body);
        try {
          const when = at.etag === null ? { create: true as const } : { ifMatch: at.etag };
          const etag = await remote.write(body, when, signal);
          quietUntil = 0;
          // Landed. When the file here cannot be written, the next save finds the ids in the history.
          await settle(note({ doc: next.doc, etag }), got.done).catch((err) =>
            report("*", err, "write"),
          );
          tellMoved(got.movedOn);
          if (next.busy !== undefined) busy(next.busy);
          return got;
        } catch (err) {
          if (!(err instanceof Moved) || n >= TRIES) throw err;
        }
        const wait = Math.min(BACKOFF_CAP_MS, BACKOFF_MS * 2 ** n);
        await sleep(wait / 2 + (random() * wait) / 2);
        signal.throwIfAborted();
      }
    });
  const told = new Set<string>();
  /** An undo that waited, and found the login changed again. It is dropped, so somebody has to hear it. */
  const tellMoved = (undos: Edit[]) => {
    for (const e of undos.filter((u) => !told.has(u.id))) {
      told.add(e.id);
      const sites = e.sites.map((p) => p.site);
      report(few(sites), new MovedOn(sites), "write");
    }
  };
  const busy = (saves: number) => {
    try {
      o.onBusy?.(saves);
    } catch (err) {
      report("*", err, "write"); // an alert that breaks does not unsave the login
    }
  };
  /** A base to write over that is not the object as it is: none there (etag null), or one not to use. */
  type Orphan = { doc: LoginDoc; etag: string | null; damaged: true };

  /** One save at a time in this process. */
  let tail: Promise<unknown> = Promise.resolve();
  const inTurn = <T>(fn: () => Promise<T>): Promise<T> => {
    const run = tail.then(fn);
    tail = run.catch(() => undefined);
    return run;
  };
  let queued: Promise<unknown> | null = null;
  /** Send the whole log. Calls that come while a save runs share the next one. */
  const push = (): Promise<unknown> => {
    queued ??= inTurn<unknown>(async () => {
      queued = null; // from here on the log is read: a later edit needs a later save
      if (here().log.length) await save(() => here().log); // else another process sent it
    });
    const run = queued;
    return within(SAVE_MS, () => run);
  };

  // ---- reads ----

  let quietUntil = 0;
  let check: { run: Promise<void>; at?: number } | null = null;
  /** The document checked against S3, once for all reads of a moment. Never throws: the copy here answers. */
  const fresh = (): Promise<void> => {
    if (clock.elapsed() < quietUntil) return Promise.resolve();
    if (check && (check.at === undefined || clock.elapsed() - check.at < SHARE_MS))
      return check.run;
    const mine: NonNullable<typeof check> = { run: Promise.resolve() };
    mine.run = within(READ_MS, async (signal) => void (await settle(await newest(signal))))
      .catch((err) => {
        quietUntil = clock.elapsed() + QUIET_MS;
        report("*", err, "read");
      })
      .finally(() => {
        mine.at = clock.elapsed();
      });
    check = mine;
    return mine.run;
  };

  // ---- edits ----

  const newEdit = (sites: Part[], undo?: string): Edit => ({
    id: randomUUID(),
    at: new Date(clock.now()).toISOString(),
    by: machine,
    sites,
    ...(undo ? { undo } : {}),
  });
  /** Under the file's lock: `next` on what is here. After this the edits in it are safe. */
  const write = (next: (l: LocalLogins, v: Landing) => LocalLogins) =>
    file.change((now) => {
      const l = withSeen(now);
      const then = next(l, viewOf(l));
      return then === l ? now : then;
    });

  /** The whole login (null: none) in place of the one here: `was` is what is here. */
  const wholePart = (v: Landing, site: string, cred: Raw | null): Part | null => {
    const { cred: base, on } = look(v, site);
    return partOf(base, { site, on, base, fields: cred ? diff(base, cred) : {} }, cred);
  };
  /** What the caller changed in the login it read. */
  const readPart = (v: Landing, site: string, cred: Raw, read: Read): Part | null => {
    const base = tidy({ ...read.login, ...read.set });
    const asked = Object.entries(diff(read.login, cred, true));
    const fields = asked
      // On top of what its last put set: a second new role joins the first, a used code goes from
      // the new set.
      .map(
        ([f, c]) => [f, { was: own(base, f), now: mergeField(f, own(base, f), c, true) }] as const,
      )
      .filter(([, c]) => !eq(c.was, c.now));
    // Every field as it was read or as its puts gave it, and no such put: it takes a part of them
    // back. With something new in it, a field as it was read is only old, and the newer value stays.
    const back =
      asked.every(([f, c]) => Object.hasOwn(read.set, f) && eq(read.set[f], c.now)) &&
      !read.puts.some((p) => eq(p, cred));
    const part = {
      site,
      on: read.on,
      base,
      fields: back ? diff(base, cred, true) : Object.fromEntries(fields),
    };
    return Object.keys(part.fields).length ? partOf(look(v, site).cred, part, cred) : null;
  };
  /** The put landed in the log: from now on what it set counts as read. */
  const remember = (read: Read, part: Part, id: string, cred: Raw) => {
    read.puts.push(cred);
    for (const [f, c] of Object.entries(part.fields)) read.set = { ...read.set, [f]: c.now };
    read.edits.push(id);
  };
  /** Is this put the login exactly as it was read? Fields that are so here without this caller do not count: a wrapper added them. */
  const isAsRead = (v: Landing, site: string, cred: Raw, read: Read): boolean => {
    const now = look(v, site).cred ?? {};
    return Object.keys(diff(read.login, cred, true)).every(
      (f) => !Object.hasOwn(read.set, f) && eq(own(now, f), own(cred, f)),
    );
  };

  /** The log with edit `id` taken back, by a new edit or, when it clashes, by giving it up. Null: a login moved on. */
  const takenBack = (l: LocalLogins, id: string, sites: string[]): LocalLogins | null => {
    const v = viewOf(l);
    if (v.stuck.some((s) => s.edit.id === id))
      return { ...l, log: l.log.map((e) => (e.id === id ? { ...e, withdrawn: true } : e)) };
    const parts: Part[] = [];
    for (const site of sites) {
      const kept = own(v.doc.history, site) ?? [];
      const i = kept.findIndex((h) => h.edit === id);
      const [is, was] = [kept[i], kept[i - 1]];
      if (!is || (!was && is.v !== 1)) return null;
      const [base, before] = [is.cred && normal(is.cred), was?.cred ? normal(was.cred) : null];
      const fields = before ? diff(base, before, true) : {};
      const part = partOf(look(v, site).cred, { site, on: id, base, fields }, before);
      if (part) parts.push(part);
    }
    if (!parts.length) return l;
    const undo = newEdit(parts, id);
    const next = { ...l, log: [...l.log, undo] };
    return viewOf(next).movedOn.includes(undo) ? null : next;
  };

  /** Send what waits, then say what became of these edits. What did not land is safe in the log. */
  const send = async (ids: Edit[]): Promise<void> => {
    const sites = [...new Set(ids.flatMap((e) => e.sites.map((p) => p.site)))];
    try {
      await push();
    } catch (err) {
      return report(few(sites), err, "write");
    }
    tell(new Set(ids.map((e) => e.id)));
  };
  /** Every clash once per process, and again for the edits just made or asked for. */
  const tell = (asked: ReadonlySet<string>) => {
    for (const { edit, fields } of viewOf(here()).stuck) {
      if (told.has(edit.id) && !asked.has(edit.id)) continue;
      told.add(edit.id);
      const sites = edit.sites.map((p) => p.site);
      report(sites[0] ?? "*", new LoginClash(sites, fields), "write");
    }
  };
  /** An undo that S3 did not take because the login had moved on there. */
  const cameTooLate = (e: Edit): boolean => {
    const l = here();
    return !hasLanded(l.doc, e) && !l.log.some((x) => x.id === e.id);
  };

  /** What a caller hands over. Only a login read here can hold fields this version does not know; else they are dropped. */
  const given = (site: string, input: CredentialInput): { cred: Raw; read?: Read } => {
    const read = (input as { [READ]?: () => Read })[READ]?.();
    const parsed = credentialSchema.parse(input) as Raw;
    const cred = normal(read ? (input as Raw) : parsed) ?? parsed;
    return {
      cred: JSON.parse(JSON.stringify(cred)) as Raw,
      ...(read?.site === site ? { read } : {}),
    };
  };

  const put = async (site: string, input: CredentialInput): Promise<void> => {
    const { cred, read } = given(site, input);
    if (cred.canary) {
      await write((l) => ({ ...l, localOnly: { ...l.localOnly, [site]: cred } }));
      return;
    }
    let made: Edit[] = [];
    let tooLate = false;
    let undone = false;
    const l = await write((now, view) => {
      made = [];
      const { [site]: canary, ...localOnly } = now.localOnly;
      const l = canary ? { ...now, localOnly } : now;
      undone = Boolean(read?.edits.length) && isAsRead(view, site, cred, read as Read);
      if (undone) {
        let next: LocalLogins | null = l;
        for (const id of [...(read as Read).edits].reverse())
          next = next && takenBack(next, id, [site]);
        tooLate = !next;
        made = (next ?? l).log.filter((e) => !now.log.includes(e));
        return next ?? l;
      }
      const part = read ? readPart(view, site, cred, read) : wholePart(view, site, cred);
      if (!part) return l;
      const edit = newEdit([part]);
      made = [edit];
      return { ...l, log: [...l.log, edit] };
    });
    if (read && undone && !tooLate) Object.assign(read, { set: {}, edits: [], puts: [] });
    else if (read && made[0]?.sites[0]) remember(read, made[0].sites[0], made[0].id, cred);
    if (tooLate) report(site, new MovedOn([site]), "write");
    const mine = made.length ? made : l.log.filter((e) => partIn(e, site));
    if (!mine.length) return;
    await send(mine);
    tellMoved(made.filter((e) => e.undo && cameTooLate(e))); // another process may have sent it
  };

  /** One edit of several sites. */
  const commit = async (
    all: { site: string; cred: Raw | null; read?: Read }[],
  ): Promise<Receipt> => {
    if (new Set(all.map((e) => e.site)).size < all.length)
      throw new Error("a change names each site once");
    if (all.some((e) => e.cred?.canary))
      throw new Error("a canary is put alone: it stays on its machine");
    let edit = newEdit([]);
    let before: Receipt["before"] = {};
    await write((l, v) => {
      const sites = all
        .map(({ site, cred, read }) =>
          read && cred ? readPart(v, site, cred, read) : wholePart(v, site, cred),
        )
        .filter((p) => p !== null);
      edit = { ...edit, sites };
      const was = (site: string) => look(v, site).cred;
      before = Object.fromEntries(
        sites.map(({ site }) => [site, was(site) && readable(site, was(site) as Raw)]),
      );
      const localOnly = Object.fromEntries(
        Object.entries(l.localOnly).filter(([site]) => !all.some((e) => e.site === site)),
      );
      return sites.length ? { ...l, localOnly, log: [...l.log, edit] } : l;
    });
    for (const { site, cred, read } of all) {
      const part = partIn(edit, site);
      if (read && cred && part) remember(read, part, edit.id, cred);
    }
    if (edit.sites.length) await send([edit]);
    return { edit: edit.id, before };
  };

  const rollback: VaultCredentials["rollback"] = async (versionId, p = {}) => {
    const old = unpack(await within(SAVE_MS, (s) => remote.readVersion(versionId, s)));
    /** Null: it cannot be read. A newer format is no damage: refused. */
    const open = (body: Uint8Array): LoginDoc | null => {
      try {
        return unpack(body);
      } catch (err) {
        if (err instanceof DocumentRefused && err.reason === "unreadable") return null;
        throw err;
      }
    };
    let damaged = false;
    /** The object as it is; or, when that is not one to use, the newest document known, to write over it. */
    const base = async (signal: AbortSignal): Promise<At | Orphan> => {
      const held = here().doc;
      const got = await remote.read(undefined, signal);
      const [etag, doc] = typeof got === "object" ? [got.etag, open(got.body)] : [null, null];
      if (doc && etag && doc.version >= (held?.version ?? 0)) return { doc, etag };
      damaged = true;
      const known = [old, held, doc].filter((d) => d !== null);
      for (const v of (await remote.versions(signal)).slice(0, LOOK_BACK)) {
        const d = open(await remote.readVersion(v.id, signal));
        if (d) known.push(d);
        if (d && d.version >= (held?.version ?? 0) && d.version > (doc?.version ?? 0)) break;
      }
      return { doc: known.reduce((a, b) => (b.version > a.version ? b : a)), etag, damaged: true };
    };
    let edit = newEdit([]);
    const editFor = (doc: LoginDoc): Edit => {
      const sites = [...new Set([...Object.keys(doc.logins), ...Object.keys(old.logins)])];
      const parts = sites.map((site) => {
        const [is, was] = [doc, old].map((d) => own(d.logins, site)?.cred ?? null) as [Raw, Raw];
        const p = { site, on: editAt(doc, site), base: is, fields: was ? diff(is, was, true) : {} };
        return partOf(is, p, was);
      });
      return { ...edit, sites: parts.filter((p) => p !== null) };
    };
    const answer = (written: boolean) => ({
      changes: edit.sites.map((p) => ({
        site: p.site,
        fields: p.remove ? ["removed"] : Object.keys(p.fields),
      })),
      written,
    });
    if (!p.yes) {
      edit = editFor((await within(SAVE_MS, base)).doc);
      return answer(false);
    }
    const edits = (doc: LoginDoc) => {
      // Landed on a try whose answer was lost: the same edit again finds its id.
      if (!hasLanded(doc, edit)) edit = editFor(doc);
      return edit.sites.length ? [edit] : [];
    };
    await inTurn(() => save(edits, { base, force: () => true }));
    return answer(edit.sites.length > 0 || damaged);
  };

  return {
    async get(site) {
      await fresh();
      const l = here();
      const canary = own(l.localOnly, site);
      if (canary) return readable(site, canary);
      const { cred, on } = look(viewOf(l), site);
      if (!cred) return null;
      const read: Read = { site, login: normal(cred) ?? cred, on, set: {}, edits: [], puts: [] };
      return { ...readable(site, cred), [READ]: () => read };
    },
    async list() {
      await fresh();
      const l = here();
      const v = viewOf(l);
      const names = new Set([
        ...Object.keys(v.doc.logins),
        ...v.stuck.flatMap((s) => s.edit.sites.map((p) => p.site)),
      ]);
      const canaries = Object.keys(l.localOnly);
      return [...new Set([...canaries, ...[...names].filter((s) => look(v, s).cred)])];
    },
    put,
    change: (edits) =>
      commit(edits.map(({ site, cred }) => ({ site, ...(cred ? given(site, cred) : { cred }) }))),
    async remove(site) {
      if (own(here().localOnly, site)) {
        await write((l) => {
          const { [site]: _canary, ...localOnly } = l.localOnly;
          return { ...l, localOnly };
        });
        return true;
      }
      return Object.hasOwn((await commit([{ site, cred: null }])).before, site);
    },
    async undo(receipt) {
      const sites = Object.keys(receipt.before);
      if (!sites.length) return;
      let made: Edit[] = [];
      await write((l) => {
        const next = takenBack(l, receipt.edit, sites);
        if (!next) throw new MovedOn(sites);
        made = next.log.filter((e) => !l.log.includes(e));
        return next;
      });
      if (!made.length) return;
      for (const e of made) told.add(e.id); // its caller hears it from the throw
      await send(made);
      if (made.some((e) => e.undo && cameTooLate(e))) throw new MovedOn(sites);
    },
    async share(p = {}) {
      const before = here();
      const waited = new Set(before.log.flatMap((e) => e.sites.map((s) => s.site)));
      const asked = p.sites ?? [...waited];
      if (!asked.length) return [];
      const force = (site: string) => Boolean(p.sites?.includes(site));
      try {
        await inTurn(() => save(() => here().log, { force }));
      } catch (err) {
        report(few(asked), err, "write");
        return [];
      }
      const l = here();
      tell(new Set(l.log.map((e) => e.id)));
      const inS3 = (s: string) => waited.has(s) || own(l.doc?.logins, s);
      return asked.filter((s) => !own(l.localOnly, s) && !waits(l, s) && inS3(s));
    },
    async take(p = {}) {
      await settle(await within(SAVE_MS, newest));
      const written: string[] = [];
      const kept: string[] = [];
      const l = await write((l) => {
        written.length = 0;
        kept.length = 0;
        for (const site of p.sites ?? Object.keys(l.doc?.logins ?? {})) {
          if (own(l.localOnly, site) || (waits(l, site) && !p.overwrite)) kept.push(site);
          else if (waits(l, site) || own(l.doc?.history, site)) written.push(site);
          else throw new Error(`no credential in the shared store for ${site}: push it first`);
        }
        if (!written.some((site) => waits(l, site))) return l;
        const give = (e: Edit) => written.some((site) => partIn(e, site));
        return { ...l, log: l.log.map((e) => (give(e) ? { ...e, withdrawn: true as const } : e)) };
      });
      const given = l.log.filter((e) => e.withdrawn);
      if (given.length) await send(given);
      return { written, kept };
    },
    async versions(site) {
      await fresh();
      const kept = own(here().doc?.history, site) ?? [];
      return summarize(
        kept.map((h) => ({ version: h.v, at: h.at, cred: h.cred as Credential | null })),
      );
    },
    async version(site, v) {
      await fresh();
      const cred = own(here().doc?.history, site)?.find((h) => h.v === v)?.cred;
      return cred ? readable(site, cred) : null;
    },
    async restore(site, v) {
      await fresh();
      const kept = own(here().doc?.history, site)?.find((h) => h.v === v);
      if (!kept) throw new Error(`${site} has no version ${v}`);
      await commit([{ site, cred: kept.cred && (normal(kept.cred) ?? kept.cred) }]);
    },
    status() {
      const l = here();
      const v = viewOf(l);
      return {
        version: l.doc?.version ?? null,
        bytes: l.doc ? pack(l.doc).length : 0,
        logins: Object.keys(l.doc?.logins ?? {}).length,
        waiting: l.log.map((e) => ({
          sites: e.sites.map((p) => p.site),
          at: e.at,
          clash: v.stuck.some((s) => s.edit === e),
        })),
      };
    },
    fileVersions: () => within(SAVE_MS, (s) => remote.versions(s)),
    rollback,
    async init(first = { logins: {} }) {
      const at = new Date(clock.now()).toISOString();
      const made = firstDoc(first, { id: randomUUID(), by: machine, at });
      const doc = { ...made, version: (here().doc?.version ?? 0) + 1 };
      const body = pack(doc);
      const etag = await within(SAVE_MS, (s) => remote.write(body, { create: true }, s)).catch(
        async (err) => {
          // The answer may be lost, not the write.
          const got = await within(READ_MS, (s) => remote.read(undefined, s)).catch(() => null);
          if (got && typeof got === "object" && eq(unpack(got.body), doc)) return got.etag;
          throw err instanceof Moved
            ? new Error("there is a login file in the bucket already")
            : err;
        },
      );
      await settle(note({ doc, etag }));
    },
  };
}
