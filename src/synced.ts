/**
 * One machine's credentials in front of the shared store. Many processes use the same local file,
 * any of them can be killed or stopped between two lines, and other machines write the shared store
 * too. The rules that keep a newer login from being replaced by an older one:
 *
 * 1. A put is the fields its caller changed in the login it read, never the whole login. They go
 *    onto the login that is here by then, and only they go to the shared store: an edit made from
 *    an old copy cannot bring its old password back. Putting the login back as it was read takes the
 *    caller's own put back, no more.
 * 2. A write is marked as waiting before it lands here: which fields, and the shared version of the
 *    login they went onto. The mark goes away only once the shared store was read back and holds it.
 * 3. A field that another machine changed since that version is not written over: nothing is sent,
 *    both logins stay, and it is reported. No clock takes part.
 * 4. One process at a time sends a site, and one that lost its turn (it was stopped) sends no more.
 * 5. A read, pull or remove replaces the copy here only if that is still the login it looked at,
 *    and no write waits. What it replaces is in the history first.
 */
import { randomUUID } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import { z } from "zod";
import {
  CREDENTIAL_ENV_FIELDS,
  CREDENTIAL_LIST_FIELDS,
  type Credential,
  type CredentialInput,
  type CredentialStore,
  credentialEnv,
  credentialEnvName,
  credentialSchema,
  DEFAULT_PREFIX,
  type EnvNaming,
  envCredentials,
  envSiteName,
  type LocalCredentialStore,
  type PushOptions,
  siteFromEnvName,
} from "./credentials.js";
import { type EnvListing, type EnvRow, type VersionedEnvStore, WouldReplace } from "./env-store.js";
import { LockBusy, withFileLock, writeAtomic } from "./file-write.js";

/** What a synced store needs of the shared one; `ssmEnvStore` and `memoryEnvStore` fit. */
export type SharedCredentialStore = Pick<
  VersionedEnvStore,
  "list" | "listNames" | "getRows" | "put" | "remove"
>;

/**
 * Which shared version of each site the local copy is (or was made from, while a write waits), so
 * another process on this machine trusts the copy and does not read the shared store again.
 */
export interface SeenVersions {
  get(site: string): string | null;
  set(site: string, version: string | null): void | Promise<void>;
}

/** `SeenVersions` in a small JSON file (names and change times only, no values). */
export function versionsFile(path: string): SeenVersions {
  const read = (): Record<string, string> => {
    try {
      return JSON.parse(readFileSync(path, "utf8")) as Record<string, string>;
    } catch {
      return {};
    }
  };
  return {
    get: (site) => read()[site] ?? null,
    // Locked: two processes that each rewrite the file would undo each other, and a site whose
    // copy moved on would again claim the version it no longer is.
    set: (site, version) =>
      withFileLock(
        path,
        () => {
          const all = read();
          if (version === null) delete all[site];
          else all[site] = version;
          writeAtomic(path, JSON.stringify(all));
        },
        BOOKKEEPING_MS,
      ),
  };
}

function memoryVersions(): SeenVersions {
  const m = new Map<string, string>();
  return {
    get: (site) => m.get(site) ?? null,
    set(site, v) {
      if (v === null) m.delete(site);
      else m.set(site, v);
    },
  };
}

/** One write that is only on this machine so far. */
export interface WaitingWrite {
  /** This write's own id: whoever sent an earlier one cannot unmark a later one. */
  id: string;
  /** When it landed here (ISO), for a person to read. */
  at: string;
  /** The shared rows (names) it changed. */
  fields: string[];
  /** The shared version of the login it went onto (`versionOf`). A row not in it is one nobody here saw. */
  base: string;
}

/** The sites whose last write is only here, and the lock each site is sent under. Names, never values. */
export interface WaitingWrites {
  all(): Record<string, WaitingWrite>;
  /**
   * Joins the write that waits already, if any: the fields of both, over that one's base. Else over
   * `base()`, asked with the marks locked, so no send can end between the asking and the mark.
   */
  add(site: string, w: Omit<WaitingWrite, "base">, base: () => string): void | Promise<void>;
  /** That write is settled: unmark it. A later write of the site goes on waiting, over `base` now. */
  settle(site: string, id: string, base: string): void | Promise<void>;
  /** Part of a send landed: the write that waits is over `base` now. */
  rebase(site: string, base: string): void | Promise<void>;
  /**
   * Run `fn` with the site to itself; `held` turns false when another process took over meanwhile.
   * Throws `LockBusy`, `fn` not run, when the wait is longer than `waitMs`.
   */
  hold<T>(site: string, fn: (held: () => boolean) => Promise<T>, waitMs: number): Promise<T>;
}

type Marks = Record<string, WaitingWrite>;
const added = (
  rows: Marks,
  site: string,
  w: Omit<WaitingWrite, "base">,
  base: () => string,
): Marks => {
  const had = rows[site];
  const fields = [...new Set([...(had?.fields ?? []), ...w.fields])];
  return { ...rows, [site]: { ...w, fields, base: had?.base ?? base() } };
};
const rebased = (rows: Marks, site: string, base: string): Marks => {
  const w = rows[site];
  return w ? { ...rows, [site]: { ...w, base } } : rows;
};
const settled = (rows: Marks, site: string, id: string, base: string): Marks => {
  if (rows[site]?.id !== id) return rebased(rows, site, base);
  const { [site]: _done, ...rest } = rows;
  return rest;
};

export function memoryWaiting(): WaitingWrites {
  let rows: Marks = {};
  const tails = new Map<string, Promise<unknown>>();
  return {
    all: () => rows,
    add(site, w, base) {
      rows = added(rows, site, w, base);
    },
    settle(site, id, base) {
      rows = settled(rows, site, id, base);
    },
    rebase(site, base) {
      rows = rebased(rows, site, base);
    },
    hold(site, fn) {
      const run = (tails.get(site) ?? Promise.resolve()).then(() => fn(() => true));
      tails.set(
        site,
        run.catch(() => undefined),
      );
      return run;
    },
  };
}

const waitingSchema = z.record(
  z.string(),
  z.object({ id: z.string(), at: z.string(), fields: z.array(z.string()), base: z.string() }),
);

/** `WaitingWrites` in a small JSON file, so a write outlives the process that could not send it. */
export function waitingFile(path: string): WaitingWrites {
  // Only a missing file is empty: one that cannot be read, taken as empty, would lose its marks at the next add.
  const all = (): Marks =>
    existsSync(path) ? waitingSchema.parse(JSON.parse(readFileSync(path, "utf8"))) : {};
  const change = (next: (rows: Marks) => Marks) =>
    withFileLock(path, () => writeAtomic(path, JSON.stringify(next(all()))), BOOKKEEPING_MS);
  return {
    all,
    add: (site, w, base) => change((rows) => added(rows, site, w, base)),
    async settle(site, id, base) {
      if (all()[site]) await change((rows) => settled(rows, site, id, base));
    },
    rebase: (site, base) => change((rows) => rebased(rows, site, base)),
    hold: (site, fn, waitMs) => withFileLock(`${path}.${envSiteName(site)}`, fn, waitMs),
  };
}

/** Another machine changed the same fields as the write that waits here. Both copies stay. */
export class SharedMoved extends Error {
  constructor(readonly site: string) {
    super(
      `${site}: another machine changed it too; send this machine's by name, or take the shared one`,
    );
    this.name = "SharedMoved";
  }
}

export interface SyncOptions extends PushOptions {
  /** A shared read slower than this falls back to the local copy. Default 3s. */
  timeoutMs?: number;
  /** A failed shared read or copy: the local copy carried on. Default: reads fall back silently, copies throw. */
  onSharedError?: (site: string, err: unknown, during: "read" | "write") => void;
  /** The version the local copy holds, shared across processes; default this process only. */
  versions?: SeenVersions;
  /** Writes only here so far, and the per-site lock (`waitingFile`); default this process only. */
  waiting?: WaitingWrites;
}

/** A synced store, and the two calls that settle what waits here. */
export interface SyncedCredentialStore extends CredentialStore {
  /**
   * Send every waiting write; or the named sites, waiting or not, and then the copy here, whole, wins
   * over the one there (kept in the history). Answers the sites sent; failures go to `onSharedError`.
   */
  share(o?: { sites?: string[] }): Promise<string[]>;
  /**
   * The shared copy of the named sites (default: all) in place of the one here, waiting or not. A site
   * here is kept unless `overwrite`; a canary, and a site written here meanwhile, always is.
   */
  take(o?: {
    sites?: string[];
    overwrite?: boolean;
  }): Promise<{ written: string[]; kept: string[] }>;
  remove(site: string): Promise<boolean>;
}

/** Longer than a dead process's lock stays (10 s), so a mark is never skipped for one. */
const BOOKKEEPING_MS = 12_000;
/** A put that cannot have the site for this long lands here, marked, and is sent later. */
const HOLD_MS = 3_000;
/** A person waits for these: a remove, a pull. */
const HOLD_LONG_MS = 15_000;
/** A read answers after this long; keeping the copy here goes on behind it. */
const REFRESH_MS = 1_000;
/** A value just written can be read back old for a moment. */
const READ_BACK_AGAIN_MS = 300;
/** Waiting writes one put sends besides its own: a long queue does not stop the caller. */
const SEND_PER_PUT = 5;
const SEND_PER_PUT_MS = 10_000;

const stamp = (r: Pick<EnvListing, "name" | "version" | "updatedAt">) =>
  `${r.name}@${r.version ?? ""}@${r.updatedAt ?? ""}`;
/** Which version each row of a site is, as one string; `""`: no rows. */
const versionOf = (rows: Pick<EnvListing, "name" | "version" | "updatedAt">[]): string =>
  rows.map(stamp).sort().join(",");
const stampsIn = (version: string) => version.split(",").filter(Boolean);
const nameIn = (stamped: string) => stamped.split("@")[0] ?? "";

/** `base`, but each row that holds what this machine sent is in it as it is now. */
function foldIn(base: string, rows: EnvRow[], sent: Fields): string {
  const landed = rows.filter((r) => sent.get(r.name) === r.value);
  const names = new Set(landed.map((r) => r.name));
  const rest = stampsIn(base).filter((s) => !names.has(nameIn(s)));
  return [...rest, ...landed.map(stamp)].sort().join(",");
}

/** A login as its shared rows: name to value. */
type Fields = Map<string, string>;
const changed = (a: Fields, b: Fields) =>
  [...new Set([...a.keys(), ...b.keys()])].filter((n) => a.get(n) !== b.get(n));
/** `onto`, with the named rows as `from` has them. */
const patched = (onto: Fields, from: Fields, names: Iterable<string>): Fields => {
  const out = new Map(onto);
  for (const name of names) {
    const value = from.get(name);
    if (value === undefined) out.delete(name);
    else out.set(name, value);
  }
  return out;
};

/** A list field two callers changed: `here`, less what `want` dropped from `read`, plus what it added or changed. */
function joinedList(read?: string, want?: string, here?: string): string | undefined {
  const parse = (row?: string) => (row ? JSON.parse(row) : null);
  const [r, w, h] = [parse(read), parse(want), parse(here)];
  const list = Array.isArray(w ?? h ?? r);
  // A passkey is its id, a code or a role is itself, a detail is its name.
  const items = (v: unknown) =>
    new Map<string, unknown>(
      list
        ? ((v ?? []) as (string | { credentialId: string })[]).map((x) => [
            typeof x === "string" ? x : x.credentialId,
            x,
          ])
        : Object.entries(v ?? {}),
    );
  const [had, wants, out] = [items(r), items(w), items(h)];
  for (const k of had.keys()) if (!wants.has(k)) out.delete(k);
  for (const [k, v] of wants) if (!isDeepStrictEqual(had.get(k), v)) out.set(k, v);
  if (!out.size) return undefined;
  return JSON.stringify(list ? [...out.values()] : Object.fromEntries(out));
}

/**
 * On each login a synced store answers, and copied by `{ ...login, password }`: the login as it was
 * read, so the put that follows knows what its caller changed. A symbol: not in JSON, not a field. A
 * function: a log of the login prints no value of it.
 */
const READ = Symbol("the login as read");
type Read = { site: string; login: Credential };
/** What the puts from one read did to each row: what was there, and what they set. */
type Wrote = Map<string, { was?: string | undefined; set?: string | undefined }>;

/** An edit that cannot be laid onto the login that is here by now. */
class ReadAgain extends Error {
  constructor(site: string, kept: boolean) {
    super(
      `${site}: its account changed since it was read; read it again, then change it (what was not stored is ${kept ? "in the history" : "nowhere: the history did not take it"})`,
    );
    this.name = "ReadAgain";
  }
}

/**
 * The shared store is the truth; `local` is the offline copy. A read asks
 * the shared store when the site's rows last changed (those rows only, no
 * value read) and reads the values only when that moved since the copy
 * was taken: each version is read once, not once per use. Every value
 * read from SSM costs a KMS decrypt, so this is the budget. When the
 * shared store is slow or down, or lacks the site, `local` answers. A
 * write lands in `local`, then in the shared store; until it is there it
 * waits (rules above), and later writes send it. Canaries never leave
 * `local`. No pull chore: a new machine's first read of a site fills its
 * copy.
 */
export function syncedCredentials(
  local: LocalCredentialStore,
  shared: SharedCredentialStore,
  o: SyncOptions = {},
): SyncedCredentialStore {
  const naming: EnvNaming = o.prefix ? { prefix: o.prefix } : {};
  const timeout = o.timeoutMs ?? 3_000;
  const versions = o.versions ?? memoryVersions();
  const waiting = o.waiting ?? memoryWaiting();
  /** `cred` null: the rows make no login (`broken`: why, when it is more than a missing row). */
  type There = { version: string; rows: EnvRow[]; cred: Credential | null; broken?: unknown };
  /** The puts made from each login read here: what taking them back undoes. */
  const wrote = new WeakMap<Read, Wrote>();

  const within = <T>(p: Promise<T>, ms = timeout): Promise<T> => {
    let timer: NodeJS.Timeout;
    const late = new Promise<never>((_, no) => {
      timer = setTimeout(() => no(new Error(`shared store: no answer in ${ms}ms`)), ms);
    });
    return Promise.race([p, late]).finally(() => clearTimeout(timer));
  };
  const rowNames = (site: string) =>
    CREDENTIAL_ENV_FIELDS.map((f) => credentialEnvName(site, f, naming));
  const fieldsOf = (site: string, cred: Credential): Fields =>
    new Map(credentialEnv(site, cred, naming).map((e) => [e.name, e.value]));
  const loginOf = (site: string, fields: Fields) =>
    envCredentials(Object.fromEntries(fields), naming).get(site);
  /** The same login, as the shared store holds it (an empty list there is no row). */
  const same = (site: string, a: Credential | null, b: Credential | null) =>
    a && b ? isDeepStrictEqual(fieldsOf(site, a), fieldsOf(site, b)) : a === b;
  const newMark = (fields: string[]) => ({
    id: randomUUID(),
    at: new Date().toISOString(),
    fields,
  });
  /** The versions file is a cache: when it cannot be written the next read asks the shared store again. */
  const note = async (site: string, version: string | null) => {
    try {
      if (versions.get(site) !== version) await versions.set(site, version);
    } catch {}
  };
  /** The copy here is that version, if it still is that login. */
  const noteIf = async (site: string, cred: Credential, version: string) => {
    if (same(site, await local.get(site), cred)) await note(site, version);
  };
  const readShared = async (site: string): Promise<There> => {
    const rows = await shared.getRows(rowNames(site));
    const at = { rows, version: versionOf(rows) };
    try {
      return { ...at, cred: await loginOf(site, new Map(rows.map((r) => [r.name, r.value]))) };
    } catch (broken) {
      return { ...at, cred: null, broken };
    }
  };
  /** The shared copy in place of `here`, unless this machine wrote the site meanwhile (then: false). */
  const adopt = async (site: string, here: Credential | null, there: There): Promise<boolean> => {
    // A write no push ever carried (an older version of this code, a lost mark) exists only here.
    if (here) await o.history?.keep(site, here);
    if (!(await local.swap(site, here, there.cred, () => !waiting.all()[site]))) return false;
    if (there.cred) await noteIf(site, there.cred, there.version);
    // The newest state in the history is the one in use again.
    if (here && there.cred) await o.history?.keep(site, there.cred);
    return true;
  };

  /**
   * What the shared rows are to be: the waiting fields of `ours`, and the rest as it is there.
   * Throws `SharedMoved` when another machine changed one of those fields since the write's base.
   */
  const joined = (
    site: string,
    ours: Fields,
    there: Fields,
    rows: EnvRow[],
    p: { mark: WaitingWrite | undefined; before: Fields | null },
  ): Fields => {
    const mine = new Set(p.mark?.fields ?? []);
    const base = stampsIn(p.mark?.base ?? "");
    const stamps = new Map(rows.map((r) => [r.name, stamp(r)]));
    const theirs = [...new Set([...there.keys(), ...base.map(nameIn)])].filter((name) => {
      const at = stamps.get(name);
      if ((at && base.includes(at)) || there.get(name) === ours.get(name)) return false;
      // What this put went onto is no surprise: an earlier send of this machine left it.
      return !p.before || there.get(name) !== p.before.get(name);
    });
    // Another username is another account: the fields of two accounts do not mix.
    const username = credentialEnvName(site, "USERNAME", naming);
    if (
      theirs.some((name) => mine.has(name) || name === username) ||
      (theirs.length && mine.has(username))
    )
      throw new SharedMoved(site);
    return patched(there, ours, mine);
  };

  /**
   * With the site held: the write that waits goes to the shared store, what other machines changed
   * beside it comes here, and it stops waiting. `over`: the login here, whole, over anything there.
   * `before`: the login this put went onto.
   */
  const send = async (
    site: string,
    held: () => boolean,
    p: { over?: boolean; before?: Credential | null } = {},
  ): Promise<void> => {
    // The mark before the login: a write that lands in between has a later mark, which stays.
    const mark = waiting.all()[site];
    const ours = await local.get(site);
    // Gone from this machine since, or a tripwire: nothing to send.
    if (!ours || ours.canary) {
      if (mark) await waiting.settle(site, mark.id, mark.base);
      return;
    }
    let now = await readShared(site);
    // Rows this version of the code cannot read may be a newer login.
    if (now.broken && !p.over) throw now.broken;
    const there: Fields = new Map(now.rows.map((r) => [r.name, r.value]));
    const mine = fieldsOf(site, ours);
    const before = p.before ? fieldsOf(site, p.before) : null;
    const target =
      p.over || !now.cred ? mine : joined(site, mine, there, now.rows, { mark, before });
    let next = await loginOf(site, target);
    if (!next) throw new SharedMoved(site); // the two together make no login
    const todo = changed(there, target);
    if (todo.length) {
      if (now.cred) await o.history?.keep(site, now.cred);
      const version = new Map(now.rows.map((r) => [r.name, r.version ?? 0]));
      try {
        for (const name of todo) {
          if (!held()) throw new Error(`${site}: this process was stopped while it sent the login`);
          const value = target.get(name);
          if (value === undefined) await shared.remove(name);
          else await shared.put(name, value, { replace: true, over: version.get(name) ?? 0 });
        }
        // What was sent is what is read back; another machine may have changed the rest just now.
        const there = () =>
          now.cred?.username === next?.username &&
          todo.every((n) => now.rows.find((r) => r.name === n)?.value === target.get(n));
        now = await readShared(site);
        if (!there()) {
          await new Promise((r) => setTimeout(r, READ_BACK_AGAIN_MS));
          now = await readShared(site);
        }
        if (!there() || !now.cred) throw new SharedMoved(site);
        next = now.cred;
      } catch (err) {
        await landed(site, mine, todo, held()).catch(() => undefined);
        throw err instanceof WouldReplace ? new SharedMoved(site) : err;
      }
    }
    // It is there. Said before the history is asked, which can fail.
    if (mark) await waiting.rebase(site, foldIn(mark.base, now.rows, mine));
    if (!same(site, ours, next)) {
      await o.history?.keep(site, ours);
      // Unless a later write is on its way: its own send joins the two.
      const still = () => (waiting.all()[site]?.id ?? mark?.id) === mark?.id;
      await local.swap(site, ours, next, still);
    }
    await o.history?.keep(site, next);
    await noteIf(site, next, now.version);
    // A write that landed here since goes on waiting, whichever mark it has by now.
    if (mark && same(site, await local.get(site), next))
      await waiting.settle(site, mark.id, now.version);
    if (!held()) await landed(site, mine, todo, false);
  };
  /**
   * A send broke off, or lost its turn. The rows of it that landed are this machine's, so the write
   * that waits is over them. After a lost turn it can be that nothing waits though a later login of
   * this machine was written over: then those fields wait again.
   */
  const landed = async (site: string, ours: Fields, sent: string[], held: boolean) => {
    const { rows } = await readShared(site);
    const mark = waiting.all()[site];
    if (mark) return void (await waiting.rebase(site, foldIn(mark.base, rows, ours)));
    const here = held ? null : await local.get(site);
    if (!here || here.canary) return;
    const mine = fieldsOf(site, here);
    const over = rows.filter(
      (r) => sent.includes(r.name) && ours.get(r.name) === r.value && mine.get(r.name) !== r.value,
    );
    if (over.length)
      await waiting.add(site, newMark(over.map((r) => r.name)), () =>
        foldIn(versions.get(site) ?? "", rows, ours),
      );
  };

  const share = async (
    p: { sites?: string[] | undefined; limit?: number; skip?: string } = {},
  ): Promise<string[]> => {
    const sites = p.sites ?? Object.keys(waiting.all()).filter((site) => site !== p.skip);
    // A few of many: any of them, so one that always fails does not keep the rest waiting.
    if (p.limit !== undefined && sites.length > p.limit) sites.sort(() => Math.random() - 0.5);
    const done: string[] = [];
    const end = p.limit === undefined ? Number.POSITIVE_INFINITY : Date.now() + SEND_PER_PUT_MS;
    for (const site of sites.slice(0, p.limit)) {
      if (Date.now() > end) break;
      try {
        await waiting.hold(
          site,
          async (held) => {
            if (!p.sites && !waiting.all()[site]) return; // sent by another process
            await send(site, held, { over: Boolean(p.sites) });
            done.push(site);
          },
          p.sites ? HOLD_LONG_MS : HOLD_MS,
        );
      } catch (err) {
        // Being sent by another process right now is no failure, unless it was asked for by name.
        if (p.sites || !(err instanceof LockBusy)) o.onSharedError?.(site, err, "write");
      }
    }
    return done;
  };

  /**
   * The login a put makes: what its caller changed in the login it read, on the login that is here by
   * now. A login that was not read here (typed in, restored, copied) is taken whole.
   */
  const merged = async (
    site: string,
    here: Credential | null,
    given: Credential,
    read: Read | undefined,
  ): Promise<{ next: Credential; fields: string[] }> => {
    const wants = fieldsOf(site, given);
    const mine: Fields = here ? fieldsOf(site, here) : new Map();
    if (!here || !read || here.canary || given.canary)
      return { next: given, fields: changed(mine, wants) };
    const had = fieldsOf(site, read.login);
    const own = wrote.get(read);
    // The very login it read, after a put of its own: that put is taken back, where it still stands.
    if (own && isDeepStrictEqual(had, wants)) {
      const fields = [...own].filter(([n, v]) => mine.get(n) === v.set).map(([n]) => n);
      const was: Fields = new Map();
      for (const [n, v] of own) if (v.was !== undefined) was.set(n, v.was);
      return laid(site, here, given, mine, was, fields);
    }
    // A value its last put already set is not a change: it may have been changed again since.
    const fields = changed(had, wants).filter(
      (n) => !own?.has(n) || own.get(n)?.set !== wants.get(n),
    );
    const username = credentialEnvName(site, "USERNAME", naming);
    const others = changed(had, mine).filter(
      (n) => !own?.has(n) || own.get(n)?.set !== mine.get(n),
    );
    // Another username is another account: an edit of the one does not go onto the other.
    if (others.includes(username) || (others.length && fields.includes(username)))
      return refused(site, here, given);
    for (const f of CREDENTIAL_LIST_FIELDS) {
      const n = credentialEnvName(site, f, naming);
      if (!fields.includes(n) || had.get(n) === mine.get(n)) continue;
      const list = joinedList(had.get(n), wants.get(n), mine.get(n));
      if (list === undefined) wants.delete(n);
      else wants.set(n, list);
    }
    return laid(site, here, given, mine, wants, fields);
  };
  /** `fields` of `from` on the login here; `given` itself when that is what it comes to. */
  const laid = async (
    site: string,
    here: Credential,
    given: Credential,
    mine: Fields,
    from: Fields,
    fields: string[],
  ) => {
    const all = patched(mine, from, fields);
    if (isDeepStrictEqual(all, fieldsOf(site, given))) return { next: given, fields };
    const next = await loginOf(site, all).catch(() => null);
    return next ? { next, fields } : refused(site, here, given);
  };
  const refused = async (site: string, here: Credential, given: Credential): Promise<never> => {
    // It can hold a password a site already took.
    const kept = await o.history?.keep(site, given).then(
      () => true,
      () => false,
    );
    if (kept) await o.history?.keep(site, here).catch(() => undefined);
    throw new ReadAgain(site, Boolean(kept));
  };
  /** For the put that takes this one back: what it changed, and what was there. */
  const remember = (read: Read, before: Fields, next: Fields) => {
    const rows: Wrote = wrote.get(read) ?? new Map();
    for (const n of changed(before, next)) {
      const own = rows.get(n);
      const was = own && own.set === before.get(n) ? own.was : before.get(n);
      rows.set(n, { was, set: next.get(n) });
    }
    wrote.set(read, rows);
  };
  /** Mark the write, then land it here. Answers the login it went onto, and what broke the mark. */
  const save = async (site: string, cred: Credential, read: Read | undefined) => {
    const base = () => versions.get(site) ?? "";
    let first: boolean | undefined;
    for (;;) {
      const before = await local.get(site);
      const { next, fields } = await merged(site, before, cred, read);
      const mark = newMark(fields);
      let unmarked: unknown;
      try {
        first ??= !waiting.all()[site];
        await waiting.add(site, mark, base);
      } catch (err) {
        unmarked = err; // the login itself still lands
      }
      const done = await local.swap(site, before, next).catch(async (err) => {
        // Nothing landed, so nothing new waits.
        if (!unmarked && first) await waiting.settle(site, mark.id, base());
        throw err;
      });
      if (!done) continue; // another process wrote it since: now onto that one
      if (read) remember(read, before ? fieldsOf(site, before) : new Map(), fieldsOf(site, next));
      // Again, as another mark: without the lock, a send that read the login before this one can hold
      // the first mark for its own, and settle it.
      if (!unmarked) await waiting.add(site, newMark(fields), base);
      return { unmarked, before };
    }
  };

  const answer = async (site: string): Promise<Credential | null> => {
    const here = await local.get(site);
    if (here?.canary) return here;
    try {
      if (here && waiting.all()[site]) return here;
      const version = versionOf(await within(shared.listNames(rowNames(site))));
      if (version === "") return here;
      // Read again: another process can have put that version here since.
      if (here && versions.get(site) === version) return await local.get(site);
      const there = await within(readShared(site));
      if (there.broken) throw there.broken;
      if (!there.cred) return here;
      if (same(site, here, there.cred)) {
        await within(noteIf(site, there.cred, there.version), REFRESH_MS).catch(() => undefined);
        return here;
      }
      const adopting = adopt(site, here, there);
      const took = await within(adopting, REFRESH_MS).catch((err) => {
        // The shared copy is right; only keeping it here failed or is slow. The next read tries again.
        adopting.catch(() => undefined);
        o.onSharedError?.(site, err, "read");
        return true;
      });
      // Not taken: this machine wrote it meanwhile, and that one is newer.
      return took ? there.cred : await local.get(site);
    } catch (err) {
      o.onSharedError?.(site, err, "read");
      return here;
    }
  };

  return {
    share: (p) => share({ sites: p?.sites }),
    async take(p = {}) {
      const written: string[] = [];
      const kept: string[] = [];
      for (const site of p.sites ?? (await sharedSites()))
        await waiting.hold(
          site,
          async () => {
            const mark = waiting.all()[site];
            const here = await local.get(site);
            if (here && (here.canary || !p.overwrite)) return void kept.push(site);
            const there = await readShared(site);
            if (!there.cred)
              throw (
                there.broken ??
                new Error(`no credential in the shared store for ${site}: push it first`)
              );
            if (here) await o.history?.keep(site, here);
            // A passkey only this machine has is never dropped: it joins the shared ones.
            const shares = new Set(there.cred.passkeys.map((k) => k.credentialId));
            const extra = (here?.passkeys ?? []).filter((k) => !shares.has(k.credentialId));
            const next = { ...there.cred, passkeys: [...there.cred.passkeys, ...extra] };
            const still = () => waiting.all()[site]?.id === mark?.id;
            if (!(await local.swap(site, here, next, still))) return void kept.push(site);
            written.push(site);
            await noteIf(site, next, there.version);
            if (mark) await waiting.settle(site, mark.id, there.version);
            if (extra.length)
              await waiting.add(
                site,
                newMark([credentialEnvName(site, "PASSKEYS", naming)]),
                () => there.version,
              );
            if (here) await o.history?.keep(site, next);
          },
          HOLD_LONG_MS,
        );
      return { written, kept };
    },
    async get(site) {
      const login = await answer(site);
      if (!login || login.canary) return login;
      const read: Read = { site, login };
      // A copy: a list its caller changes in place is a change too.
      return { ...structuredClone(login), [READ]: () => read };
    },
    async put(site, given: CredentialInput) {
      // Refused before anything is marked: a mark says the copy here is newer.
      const cred = credentialSchema.parse(given);
      const from = (given as { [READ]?: () => Read })[READ]?.();
      const read = from?.site === site ? from : undefined;
      let saved: Awaited<ReturnType<typeof save>> | undefined;
      try {
        await waiting.hold(
          site,
          async (held) => {
            saved = await save(site, cred, read);
            // Not marked, a send cannot tell it from the login before it.
            if (saved.unmarked) throw saved.unmarked;
            await send(site, held, { before: saved.before });
          },
          HOLD_MS,
        );
      } catch (err) {
        if (err instanceof ReadAgain) throw err;
        // Not even the lock: the write lands here all the same, marked, and a later put sends it.
        saved ??= await save(site, cred, read);
        const why =
          saved.unmarked && saved.unmarked !== err
            ? new AggregateError([err, saved.unmarked], String(err))
            : err;
        if (!o.onSharedError) throw why;
        o.onSharedError(site, why, "write");
        return;
      }
      // The shared store answers: what earlier writes left here goes too.
      await share({ limit: SEND_PER_PUT, skip: site }).catch((err) =>
        o.onSharedError?.("*", err, "write"),
      );
    },
    async list() {
      const here = await local.list();
      let there: string[] = [];
      try {
        there = await within(sharedSites());
      } catch (err) {
        o.onSharedError?.("*", err, "read");
      }
      return [...new Set([...here, ...there])];
    },
    // The shared rows first: with the copy here gone and those left, the next read brings the login back.
    remove: (site) =>
      waiting.hold(
        site,
        async () => {
          const mark = waiting.all()[site];
          const here = await local.get(site);
          if (here && !here.canary) await o.history?.keep(site, here);
          const rows = await shared.listNames(rowNames(site));
          for (const r of rows) await shared.remove(r.name);
          await note(site, null);
          // A write that landed here meanwhile is a new login: it stays, and goes on waiting.
          const still = () => waiting.all()[site]?.id === mark?.id;
          const gone = await local.swap(site, here, null, still);
          if (gone && mark) await waiting.settle(site, mark.id, "");
          return Boolean(here) || rows.length > 0;
        },
        HOLD_LONG_MS,
      ),
  };

  async function sharedSites(): Promise<string[]> {
    const prefix = naming.prefix ?? DEFAULT_PREFIX;
    const suffix = "_USERNAME";
    return (await shared.list())
      .map((e) => e.name)
      .filter((n) => n.startsWith(prefix) && n.endsWith(suffix))
      .map((n) => siteFromEnvName(n.slice(prefix.length, -suffix.length)));
  }
}
