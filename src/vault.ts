/**
 * Every login of an owner in one S3 object (`login-doc.ts`), with a copy and a write-ahead log in
 * a sealed folder here (`login-file.ts`). A change is safe once it is in the log; a compare-and-swap loop then lands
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
  type LoginPutOptions,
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
  GuardRefused,
  goesBack,
  guard,
  hasLanded,
  type Landing,
  type LoginDoc,
  land,
  mergeField,
  normal,
  overlay,
  own,
  type Part,
  pack,
  partOf,
  type Raw,
  readable,
  SAVES_CAP,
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
    /** Made on a login that is not there any more: `share` refuses it. */
    readonly outdated = false,
  ) {
    super(
      `${sites.join(", ")}: another change got there first (${fields.join(", ") || "an earlier change of it waits"}); ${
        outdated
          ? "sharing this one could bring an old password back: take the other, then make the change (a rename, a removal) again"
          : "share this machine's login, or take the other"
      }`,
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

/** The put was made from no login read here, and could bring an old password back. Nothing was kept. */
export class ReadFirst extends Error {
  constructor(
    readonly site: string,
    /** This process put it, and it was renamed or removed elsewhere since. */
    readonly gone = false,
  ) {
    super(
      gone
        ? `${site}: the login that was put here is gone, renamed or removed since; put with { replace: true } to make it again`
        : `${site}: there is a login already; get it and put that with your change, or put with { replace: true } to replace the whole login`,
    );
    this.name = "ReadFirst";
  }
}

/** The logins were never read on this machine and S3 does not give them now: "none" would be a guess. */
export class NeverRead extends Error {
  constructor(why: unknown) {
    super(
      `the logins were never read on this machine, and S3 does not give them (${(why as Error)?.message ?? why})`,
    );
    this.name = "NeverRead";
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
  /** The folder of this machine's copy and log: its path, made when it is not there, or a `LoginFile`. */
  file: string | LoginFile;
  cipher?: Cipher;
  remote: LoginRemote;
  /** Who saves, for a person to read. Default: the host name. */
  machine?: string;
  /** More saves than this in an hour, on all machines together, calls `onBusy`. Default 100, at most 1,000. */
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

export interface Change extends LoginPutOptions {
  site: string;
  cred: CredentialInput | null;
  /** For `cred: null`: the login as its caller read it. Another one there by now is a clash, not removed. */
  was?: CredentialInput;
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
  /**
   * Only what the caller changed: in the login it read here (`{ ...login, password }`), else in the
   * one it put here before. `ReadFirst`, unless `replace`: a login from nowhere over one that is
   * there, or the login of before again when that one changed or went since.
   */
  put(site: string, cred: CredentialInput, o?: LoginPutOptions): Promise<void>;
  /**
   * Forget the login that is there now; true when there was one. After a put of that login, as read
   * here, on another site: only when it is still the login that was read. Another read or put of it
   * does not change that, for it can be another caller's; a second `remove` is of what is there.
   */
  remove(site: string): Promise<boolean>;
  /**
   * One edit of one or more sites (`cred` null: forget it): all of it lands or none. The way to
   * rename: `[{ site: to, cred }, { site: from, cred: null }]`, `cred` as read from `from`, is a
   * clash when `from` changed since. `was` says the same of any removal, as in a merge of two logins.
   */
  change(edits: Change[]): Promise<Receipt>;
  /** Put back what a `change` replaced. Throws `MovedOn` when a login changed again since. */
  undo(receipt: Receipt): Promise<void>;
  /**
   * Send every waiting edit. On the named sites this machine's login wins a clash, but for an edit
   * that would remove a newer login or bring an old password back: that one stays until `take` gives
   * it up. Answers the sites that are in S3 now; failures go to `onSharedError`.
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
  /**
   * Create the file in the bucket; refused when there is one. With nothing given: from the copy here, history
   * and all, so call it on the machine with the highest `status().version`. Logins given must name every one held here.
   */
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
  /** What the puts from this read set, and their edits: they count as read, and an undo takes them back. */
  set: Raw;
  edits: string[];
}

export function vaultCredentials(o: VaultOptions): VaultCredentials {
  const { remote, clock = realClock, random = Math.random, busyAbove = 100 } = o;
  if (busyAbove >= SAVES_CAP) throw new Error(`busyAbove is at most ${SAVES_CAP - 1}`);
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

  /** A site as this machine sees it: the fields of edits that clash lie over the login as it is now. */
  const look = (v: Landing, site: string): { cred: Raw | null; on: string | null } => {
    let cred = own(v.doc.logins, site)?.cred ?? null;
    let on = editAt(v.doc, site);
    for (const { edit } of v.stuck) {
      const part = partIn(edit, site);
      if (!part) continue;
      cred = overlay(cred, part);
      if (!edit.undo) on = edit.id; // an undo can still be dropped, and then is in no history
    }
    return { cred, on };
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
  /** The alert of a save that is on its way. */
  let owed: { at: string; saves: number } | null = null;
  const note = (at: At): At => {
    if (at.doc.version >= (seen?.doc.version ?? 0)) seen = at;
    // The save that owes an alert is there, whether or not its answer came.
    if (owed && at.doc.alertedAt === owed.at) {
      const { saves } = owed;
      owed = null;
      busy(saves);
    }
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
        guard(at.doc, next.doc, got.landed, body, p.force);
        try {
          const when = at.etag === null ? { create: true as const } : { ifMatch: at.etag };
          if (next.busy !== undefined) owed = { at: next.doc.savedAt, saves: next.busy };
          const etag = await remote.write(body, when, signal);
          quietUntil = 0;
          // Landed. When the file here cannot be written, the next save finds the ids in the history.
          await settle(note({ doc: next.doc, etag }), got.done).catch((err) =>
            report("*", err, "write"),
          );
          tellMoved(got.movedOn);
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
  /** Why the last check failed. */
  let failed: unknown;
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
        failed = err;
        report("*", err, "read");
      })
      .finally(() => {
        mine.at = clock.elapsed();
      });
    check = mine;
    return mine.run;
  };

  /** What is here, checked. Throws when no document was ever here: then an empty answer says nothing. */
  const known = async (): Promise<LocalLogins & { doc: LoginDoc }> => {
    await fresh();
    const { doc, ...l } = here();
    if (!doc) throw new NeverRead(failed);
    return { ...l, doc };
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
  /** What a read comes to by now: with what the puts from it set. */
  const asLeft = (read: Read): Raw => tidy({ ...read.login, ...read.set });
  /** What the caller changed in the login it read. A field as it was read is only old: a newer value stays. */
  const readPart = (v: Landing, site: string, cred: Raw, read: Read): Part | null => {
    const base = asLeft(read);
    // On top of what its last put set: a second new role joins the first, a used code goes from the
    // new set.
    const fields = Object.entries(diff(read.login, cred, true))
      .map(
        ([f, c]) => [f, { was: own(base, f), now: mergeField(f, own(base, f), c, true) }] as const,
      )
      .filter(([, c]) => !eq(c.was, c.now));
    if (!fields.length) return null;
    const now = look(v, site);
    return partOf(now.cred, { site, on: now.on, base, fields: Object.fromEntries(fields) }, cred);
  };
  /** The login this process last put on a site: what a put of a login that was not read here is compared with. */
  const lastPut = new Map<string, Raw>();
  /** Sites with a last put where a read here found no login since. */
  const foundNone = new Set<string>();
  /**
   * Logins read here and put on another site, by old site and then new one: what a removal of the
   * old site that follows is of. All of them, for each can be of another caller.
   */
  const movedOff = new Map<string, Map<string, Raw>>();
  /**
   * The login that `cred`, on its way to another site, was read as. What the puts from that read set
   * counts only where `cred` has it too: a password saved from the same read is newer than this copy.
   */
  const movedBase = (cred: Raw, read: Read): Raw =>
    tidy({
      ...read.login,
      ...Object.fromEntries(Object.entries(read.set).filter(([f, v]) => eq(own(cred, f), v))),
    });
  /** Worked out when a call starts: what others do here while it waits says nothing about it. */
  const noteMoved = (all: Given[]) => {
    for (const { site, cred, read } of all)
      if (cred && read && read.site !== site) {
        const to = movedOff.get(read.site) ?? new Map<string, Raw>();
        movedOff.set(read.site, to.set(site, movedBase(cred, read)));
      }
  };
  const partFor = (v: Landing, g: Given): Part | null => {
    const { site, cred, read, replace, moved } = g;
    // Kept from the first try: another read or put here before the next try says nothing about this one.
    g.last ??= { put: lastPut.get(site), gone: foundNone.has(site) };
    if (!cred) {
      if (!moved?.length || replace) return wholePart(v, site, null);
      const { cred: have, on } = look(v, site);
      const is = have && (normal(have) ?? have);
      // One that differs from the login there makes it a clash.
      const base = moved.find((m) => !eq(normal(m) ?? m, is)) ?? (moved[0] as Raw);
      return partOf(have, { site, on, base, fields: {} }, null);
    }
    if (read?.site === site && !replace) return readPart(v, site, cred, read);
    const { cred: have, on } = look(v, site);
    const base = g.last.put;
    const once = [
      base,
      ...(own(v.doc.history, site) ?? []).map((h) => h.cred),
      ...v.stuck.map((s) => partIn(s.edit, site)?.after),
    ];
    if (base && !have && !replace) {
      // The login went. Only a new one may come: read as gone, and with a password it never had. The
      // reader can be another part of this process, so the read alone does not make an old copy good.
      const isNew =
        cred.password !== undefined && once.every((state) => state?.password !== cred.password);
      if (!g.last.gone || !isNew) throw new ReadFirst(site, true);
    }
    if (have && base && !replace) {
      const part = partOf(have, { site, on, base, fields: diff(base, cred) }, cred);
      // A field that goes back to what it once was: a copy from before that put, not made from it.
      const old = ([f, c]: [string, Part["fields"][string]]) =>
        once.some((state) => state && goesBack(c, own(state, f)));
      if (Object.entries(part?.fields ?? {}).some(old)) throw new ReadFirst(site);
      // Nothing new in it, but another login there: "ok" would say that this one was kept.
      if (!part && Object.keys(diff(normal(have) ?? have, cred)).length) throw new ReadFirst(site);
      return part;
    }
    const part = wholePart(v, site, cred);
    if (part && have && !replace) throw new ReadFirst(site);
    return part;
  };
  /** Taken back here, and no login is left: the next put makes a new one. Else an old copy stays out. */
  const forgetGone = (sites: string[]) => {
    const v = viewOf(here());
    for (const site of sites) if (!look(v, site).cred) lastPut.delete(site);
  };
  /** The put is in the log: what it leaves for the next ones of this process. */
  const keep = ({ site, cred, read }: Given, edit?: Edit) => {
    const part = edit && partIn(edit, site);
    if (read?.site === site && part) remember(read, part, edit.id);
    if (cred) lastPut.set(site, cred);
    else lastPut.delete(site);
    foundNone.delete(site);
    if (!cred) movedOff.delete(site); // only a removal ends it: a read or a put can be another caller's
  };
  /** The put landed in the log: from now on what it set counts as read. */
  const remember = (read: Read, part: Part, id: string) => {
    for (const [f, c] of Object.entries(part.fields)) read.set = { ...read.set, [f]: c.now };
    read.edits.push(id);
  };
  /**
   * Is this put the login as it was read? Roles that the login here has by now do not count: a
   * wrapper gives them to every put. Any other field does, also when it is so here already: "this
   * code is used", said by two processes, must not take back the password one of them saved.
   */
  const isAsRead = (v: Landing, site: string, cred: Raw, read: Read): boolean =>
    Object.keys(diff(read.login, cred, true)).every(
      (f) => f === "roles" && eq(own(look(v, site).cred ?? {}, f), cred.roles),
    );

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
      const now = look(v, site);
      const part = partOf(now.cred, { site, on: now.on, base, fields }, before);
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
    for (const { edit, fields, outdated } of viewOf(here()).stuck) {
      if (told.has(edit.id) && !asked.has(edit.id)) continue;
      told.add(edit.id);
      const sites = edit.sites.map((p) => p.site);
      report(sites[0] ?? "*", new LoginClash(sites, fields, outdated), "write");
    }
  };
  /** An undo that S3 did not take because the login had moved on there. */
  const cameTooLate = (e: Edit): boolean => {
    const l = here();
    return !hasLanded(l.doc, e) && !l.log.some((x) => x.id === e.id);
  };

  /** What a caller hands over for one site. `read`: the read here it was made from, of any site. */
  interface Given extends LoginPutOptions {
    site: string;
    cred: Raw | null;
    read?: Read;
    /** A removal: the login it is of, as each says that knows it; none: the one that is there. */
    moved?: Raw[] | undefined;
    /** What this process had last put on the site when this change was first tried. */
    last?: { put: Raw | undefined; gone: boolean };
  }
  /** Only a login read here can hold fields this version does not know; else they are dropped. */
  const given = ({ site, cred: input, was, replace = false }: Change): Given => {
    if (!input) {
      if (!was) return { site, cred: null };
      return { site, cred: null, moved: [given({ site, cred: was }).cred as Raw] };
    }
    const read = (input as { [READ]?: () => Read })[READ]?.();
    const parsed = credentialSchema.parse(input) as Raw;
    const cred = normal(read ? (input as Raw) : parsed) ?? parsed;
    const raw = JSON.parse(JSON.stringify(cred)) as Raw;
    return { site, cred: raw, replace, ...(read ? { read } : {}) };
  };
  const isRead = (g: Given) => g.read?.site === g.site && !g.replace;

  const put = async (
    site: string,
    input: CredentialInput,
    how?: LoginPutOptions,
  ): Promise<void> => {
    const g = given({ site, cred: input, ...how });
    const cred = g.cred as Raw;
    if (cred.canary) {
      await write((l) => ({ ...l, localOnly: { ...l.localOnly, [site]: cred } }));
      return;
    }
    const read = isRead(g) ? g.read : undefined;
    noteMoved([g]);
    // Is there one already? And an edit made on a login of 100 saves ago would clash.
    await fresh();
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
      const part = partFor(view, g);
      if (!part) return l;
      const edit = newEdit([part]);
      made = [edit];
      return { ...l, log: [...l.log, edit] };
    });
    if (read && undone && !tooLate) Object.assign(read, { set: {}, edits: [] });
    if (tooLate) lastPut.delete(site);
    else keep(g, undone ? undefined : made[0]);
    if (tooLate) report(site, new MovedOn([site]), "write");
    const mine = made.length ? made : l.log.filter((e) => partIn(e, site));
    if (!mine.length) return;
    await send(mine);
    tellMoved(made.filter((e) => e.undo && cameTooLate(e))); // another process may have sent it
  };

  /** One edit of several sites. */
  const commit = async (all: Given[]): Promise<Receipt> => {
    if (new Set(all.map((e) => e.site)).size < all.length)
      throw new Error("a change names each site once");
    if (all.some((e) => e.cred?.canary))
      throw new Error("a canary is put alone: it stays on its machine");
    noteMoved(all);
    const asked = all.map((g) => {
      if (g.cred) return g;
      // What this change says itself counts before what other calls here moved.
      const mine = all.flatMap((m) =>
        m.cred && m.read?.site === g.site ? [movedBase(m.cred, m.read)] : [],
      );
      const said = [...(g.moved ?? []), ...mine];
      return { ...g, moved: said.length ? said : [...(movedOff.get(g.site)?.values() ?? [])] };
    });
    if (all.some((e) => !e.cred)) await known();
    else await fresh();
    let edit = newEdit([]);
    let before: Receipt["before"] = {};
    await write((l, v) => {
      const sites = asked.map((g) => partFor(v, g)).filter((p) => p !== null);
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
    for (const g of all) keep(g, edit);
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
      const { cred } = look(viewOf(l), site);
      if (!cred && !l.doc) throw new NeverRead(failed);
      if (!cred) {
        foundNone.add(site); // a new login may come from here on
        return null;
      }
      const read: Read = { site, login: normal(cred) ?? cred, set: {}, edits: [] };
      return { ...readable(site, cred), [READ]: () => read };
    },
    async list() {
      const l = await known();
      const v = viewOf(l);
      const names = new Set([
        ...Object.keys(v.doc.logins),
        ...v.stuck.flatMap((s) => s.edit.sites.map((p) => p.site)),
      ]);
      const canaries = Object.keys(l.localOnly);
      return [...new Set([...canaries, ...[...names].filter((s) => look(v, s).cred)])];
    },
    put,
    change: (edits) => commit(edits.map(given)),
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
      forgetGone(sites);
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
      const over = l.log.filter((e) => e.withdrawn);
      // Also the other sites of what was given up: a rename made again puts its new name again.
      forgetGone(over.flatMap((e) => e.sites.map((p) => p.site)));
      if (over.length) await send(over);
      return { written, kept };
    },
    async versions(site) {
      const kept = own((await known()).doc.history, site) ?? [];
      return summarize(
        kept.map((h) => ({ version: h.v, at: h.at, cred: h.cred as Credential | null })),
      );
    },
    async version(site, v) {
      const cred = own((await known()).doc.history, site)?.find((h) => h.v === v)?.cred;
      return cred ? readable(site, cred) : null;
    },
    async restore(site, v) {
      const kept = own((await known()).doc.history, site)?.find((h) => h.v === v);
      if (!kept) throw new Error(`${site} has no version ${v}`);
      const cred = kept.cred && (normal(kept.cred) ?? kept.cred);
      await commit([{ site, cred, replace: true }]);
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
    async init(first) {
      const at = new Date(clock.now()).toISOString();
      const held = here().doc;
      const version = (held?.version ?? 0) + 1;
      // The new file has a higher version, so every machine takes it over its full copy.
      const lost = Object.keys(held?.logins ?? {}).filter(
        (site) => first && !own(first.logins, site),
      );
      if (lost.length)
        throw new GuardRefused(
          `this machine holds ${lost.length} logins that the new file would not have (${lost.slice(0, 5).join(", ")}${lost.length > 5 ? ", …" : ""}). init() with nothing given starts from the copy here`,
        );
      const doc =
        held && !first
          ? { ...held, version, savedAt: at, savedBy: machine }
          : {
              ...firstDoc(first ?? { logins: {} }, { id: randomUUID(), by: machine, at }),
              version,
            };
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
