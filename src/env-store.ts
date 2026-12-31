/**
 * The one place a secret lives across machines: SSM Parameter Store, one
 * SecureString per name under the app's path (`/myapp/config/NAME`). KMS
 * at rest, IAM at the door, every read in CloudTrail. Values never enter
 * argv, logs or errors.
 */

import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import {
  DeleteParameterCommand,
  DescribeParametersCommand,
  GetParametersCommand,
  type Parameter,
  ParameterAlreadyExists,
  ParameterNotFound,
  PutParameterCommand,
  type SSMClient,
} from "@aws-sdk/client-ssm";
import { withFileLock, writeAtomic } from "./file-write.js";

/** SSM throttles writes at a few a second; a push of thirty keys backs off and goes on rather than dying. */
async function patient<T>(
  call: () => Promise<T>,
  sleep = (ms: number) => new Promise((r) => setTimeout(r, ms)),
): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await call();
    } catch (err) {
      const throttled =
        err instanceof Error &&
        (err.name === "ThrottlingException" || /Rate exceeded/i.test(err.message));
      if (!throttled || attempt >= 8) throw err;
      await sleep(200 * 2 ** attempt);
    }
  }
}

export const ENV_KEY = /^[A-Z][A-Z0-9_]*$/;

export interface EnvEntry {
  name: string;
  value: string;
}

/** What the store knows about an entry besides its value. */
export interface EnvListing {
  name: string;
  /** When the value last changed. */
  updatedAt: string | null;
  /** The store's own count of changes (SSM's parameter version), when it keeps one. */
  version?: number;
  /** When the value stops working (a token's expiry), if whoever stored it knew. */
  expiresAt: string | null;
}

/** A value and the version it was read at, from one answer: no write fits between the two. */
export type EnvRow = Omit<EnvListing, "expiresAt"> & { value: string };

export interface PutOptions {
  /** ISO time the value stops working; absent = it does not, or nobody knows. */
  expiresAt?: string | undefined;
  /**
   * The name may hold another value, and this put replaces it. Without it such a put
   * throws `WouldReplace` and writes nothing. Code that owns the name (a token refresh,
   * a projection) sets it; a surface sets it after a person or an agent confirmed.
   */
  replace?: boolean | undefined;
  /** `replace` only the version the caller read (0: there was none); over a later one it is not confirmed. */
  over?: number | undefined;
}

/**
 * A put met another value under its name and did not write. Holds no value.
 * 2026-11-05: an agent's write replaced a live token twice with no question asked.
 */
export class WouldReplace extends Error {
  constructor(
    /** The env name. */
    readonly key: string,
    /** Length of the held value: enough to tell a token from an id. */
    readonly heldLength: number,
    /** Where it is held, in words: "the shared store", "this machine". */
    readonly where = "the store",
  ) {
    super(`${key} already holds another value in ${where}; nothing was written`);
    this.name = "WouldReplace";
  }
}

/**
 * The put landed, but another write landed between its read and its write (SSM has no update-if-version).
 * The other value is not lost: it is version `expected` to `got - 1` in the name's history. Holds no value.
 */
export class WriteRaced extends Error {
  constructor(
    readonly key: string,
    /** The version this put expected to make: the read version + 1. */
    readonly expected: number,
    /** The version SSM gave it. */
    readonly got: number,
  ) {
    super(
      `${key}: another write landed between read and write; this put is version ${got}, not ${expected}; the other is in its history`,
    );
    this.name = "WriteRaced";
  }
}

/** Throws `WouldReplace` when `held` is another value and the put did not say `replace`. */
function guard(
  name: string,
  value: string,
  held: string | null | undefined,
  o: PutOptions | undefined,
  where?: string,
): void {
  if (o?.replace || held === null || held === undefined || held === value) return;
  throw new WouldReplace(name, held.length, where);
}

export interface EnvStore {
  /** Names, change and expiry times; never values. */
  list(): Promise<EnvListing[]>;
  /** The listing's rows for these names only; one that does not exist has no row. Never values. */
  listNames?(names: string[]): Promise<EnvListing[]>;
  /** The named entries that exist, each value with the version it was read at. */
  getRows?(names: string[]): Promise<EnvRow[]>;
  /** The version of the name this process last saw (0: none was there). Asks nothing. */
  seen?(name: string): number | undefined;
  get(name: string): Promise<string | null>;
  /** The named entries that exist, in as few round trips as the store allows (SSM: ten a call). */
  getMany(names: string[]): Promise<Record<string, string>>;
  /** Every entry, decrypted: what a pull or a deploy reads. */
  all(): Promise<EnvEntry[]>;
  put(name: string, value: string, o?: PutOptions): Promise<void>;
  remove(name: string): Promise<boolean>;
}

/**
 * Entries that stop working within `withinMs` of `now` (already expired
 * included), soonest first: what a watcher re-mints.
 */
export function expiring(
  entries: readonly EnvListing[],
  withinMs: number,
  now = Date.now(),
): EnvListing[] {
  return entries
    .filter((e) => e.expiresAt !== null && Date.parse(e.expiresAt) - now <= withinMs)
    .sort((a, b) => (a.expiresAt ?? "").localeCompare(b.expiresAt ?? ""));
}

/** SSM keeps expiry in the parameter's description, which reads without decrypting. */
const EXPIRES = "expires ";
const describe = (o: PutOptions = {}) =>
  o.expiresAt ? `${EXPIRES}${new Date(o.expiresAt).toISOString()}` : "no expiry";
const expiryOf = (description: string | undefined): string | null =>
  description?.startsWith(EXPIRES) ? description.slice(EXPIRES.length) : null;

/** A store that knows the version of each entry: it lists and reads rows by name. */
export type VersionedEnvStore = EnvStore & Required<Pick<EnvStore, "listNames" | "getRows">>;

/** SSM under `prefix`: `/prefix/NAME`. The client comes in so tests pass a fake. */
export function ssmEnvStore(ssm: SSMClient, prefix: string): VersionedEnvStore {
  const path = (name: string) => {
    if (!ENV_KEY.test(name)) throw new Error(`env store: bad name ${name}`);
    return `${prefix}/${name}`;
  };
  const nameOf = (p: string | undefined) => p?.slice(prefix.length + 1) ?? "";
  const byName = <T extends { name: string }>(rows: T[]) =>
    rows.sort((a, b) => a.name.localeCompare(b.name));
  type Row = Omit<EnvRow, "value">;
  const seen = new Map<string, number>();
  const rowOf = (p: Pick<Parameter, "Name" | "LastModifiedDate" | "Version">): Row => {
    const name = nameOf(p.Name);
    if (p.Version) seen.set(name, p.Version);
    return {
      name,
      updatedAt: p.LastModifiedDate?.toISOString() ?? null,
      ...(p.Version ? { version: p.Version } : {}),
    };
  };
  // One command lists several times (credentials, env, needs): one listing a
  // few seconds serves them all; a write here drops it. The seconds count from its end:
  // thousands of names take half a minute, and a caller meanwhile joins the one under way.
  let listed: { rows: Promise<EnvListing[]>; doneAt: number | null } | null = null;
  const LIST_REUSE_MS = 5_000;
  const listNow = async () => {
    const out: EnvListing[] = [];
    let next: string | undefined;
    do {
      const r = await patient(() =>
        ssm.send(
          new DescribeParametersCommand({
            ParameterFilters: [{ Key: "Path", Option: "OneLevel", Values: [prefix] }],
            // The default page is 10; 50 is the most SSM gives.
            MaxResults: 50,
            NextToken: next,
          }),
        ),
      );
      for (const p of r.Parameters ?? [])
        out.push({ ...rowOf(p), expiresAt: expiryOf(p.Description) });
      next = r.NextToken;
    } while (next);
    return byName(out);
  };
  const list = async () => {
    if (!listed || (listed.doneAt !== null && Date.now() - listed.doneAt > LIST_REUSE_MS)) {
      const mine: NonNullable<typeof listed> = { rows: listNow(), doneAt: null };
      listed = mine;
      mine.rows.then(
        () => {
          mine.doneAt = Date.now();
        },
        () => {
          if (listed === mine) listed = null;
        },
      );
    }
    return (await listed.rows).map((r) => ({ ...r }));
  };
  const TEN = 10; // the most names one GetParameters takes
  const tens = (names: string[]) =>
    Array.from({ length: Math.ceil(names.length / TEN) }, (_, i) =>
      names.slice(i * TEN, (i + 1) * TEN),
    );
  // By name, so its cost follows what is asked, not how much the store holds.
  // No decrypt. GetParameters gives no description, so the expiry is not known here.
  const stampsOf = async (names: string[]) => {
    const got = await Promise.all(
      tens(names).map((ten) =>
        patient(() =>
          ssm.send(new GetParametersCommand({ Names: ten.map(path), WithDecryption: false })),
        ),
      ),
    );
    return got.flatMap((r) => r.Parameters ?? []).map(rowOf);
  };
  // Every SecureString read is a KMS decrypt, and KMS is billed per request.
  // So each value read is kept with the version it was read at, and read
  // again only once its row (which holds no value) shows it changed.
  const known = new Map<string, { stamp: string; value: string }>();
  const stampOf = (e: Row) => `${e.version ?? ""}@${e.updatedAt ?? ""}`;
  /** 0 when absent. No KMS decrypt. */
  const versionOf = async (name: string) => {
    const row = (await stampsOf([name]))[0];
    if (!row) seen.set(name, 0);
    return row?.version ?? 0;
  };
  /**
   * Whether versions `from` to `to - 1` all hold `value`: the AWS client sent one write again after
   * a lost answer. The newest version always holds it, so only the ones before it tell.
   */
  const resent = async (name: string, value: string, from: number, to: number) => {
    for (let v = from; v < to; v++) {
      const r = await patient(() =>
        ssm.send(new GetParametersCommand({ Names: [`${path(name)}:${v}`], WithDecryption: true })),
      );
      if (r.Parameters?.[0]?.Value !== value) return false;
    }
    return from < to;
  };
  /** Decrypts, and keeps each value with the version it came with. */
  const readNow = async (names: string[]) => {
    const out: Record<string, EnvRow> = {};
    for (const ten of tens(names)) {
      const r = await patient(() =>
        ssm.send(new GetParametersCommand({ Names: ten.map(path), WithDecryption: true })),
      );
      for (const p of r.Parameters ?? [])
        if (p.Name && p.Value !== undefined) {
          const row = rowOf(p);
          out[row.name] = { ...row, value: p.Value };
          known.set(row.name, { stamp: stampOf(row), value: p.Value });
        }
    }
    return out;
  };
  /** The names' values; a known one is decrypted again only when `rows` shows it changed. */
  const read = async (names: string[], rows: Row[]) => {
    const stamps = new Map(rows.map((e) => [e.name, stampOf(e)]));
    const out: Record<string, string> = {};
    const need: string[] = [];
    for (const n of names) {
      const k = known.get(n);
      if (k && k.stamp === stamps.get(n)) out[n] = k.value;
      else need.push(n);
    }
    for (const [n, v] of Object.entries(await readNow(need))) out[n] = v.value;
    return out;
  };
  const getMany = async (names: string[]) => {
    const had = names.filter((n) => known.has(n));
    return read(names, had.length ? await stampsOf(had).catch(() => []) : []);
  };
  return {
    list,
    seen: (name) => seen.get(name),
    listNames: async (names) => (await stampsOf(names)).map((r) => ({ ...r, expiresAt: null })),
    getRows: async (names) => Object.values(await readNow(names)),
    async all() {
      // Fresh, not the reused listing: everything means everything there now.
      const rows = await listNow();
      listed = { rows: Promise.resolve(rows), doneAt: Date.now() };
      const values = await read(
        rows.map((e) => e.name),
        rows,
      );
      return byName(Object.entries(values).map(([name, value]) => ({ name, value })));
    },
    getMany,
    get: async (name) => (await getMany([name]))[name] ?? null,
    async put(name, value, o) {
      if (!value) throw new Error(`env store: ${name} is empty`);
      // Optimistic check (AQ-6): SSM has no update-if-version. A new name is created with Overwrite false,
      // SSM's one atomic condition; an update compares the version SSM returns with the read version + 1.
      for (;;) {
        // version without a decrypt; the value only when the guard needs it and the cached one is older
        let read = await versionOf(name);
        const sure = o?.replace && (o.over === undefined || o.over === read);
        if (!sure && read) {
          const k = known.get(name);
          let held = k && k.stamp.split("@")[0] === String(read) ? k.value : undefined;
          if (held === undefined) {
            const now = (await readNow([name]))[name];
            held = now?.value;
            read = now ? now.version || read : 0;
          }
          guard(name, value, held, undefined);
        }
        listed = null;
        known.delete(name);
        const write = async (overwrite: boolean) => {
          const r = await patient(() =>
            ssm.send(
              new PutParameterCommand({
                Name: path(name),
                Value: value,
                // Always said, so a re-mint without an expiry clears the old one.
                Description: describe(o),
                Type: "SecureString",
                // Past 4 KB (a service-account JSON) SSM needs the advanced tier; this picks it only then.
                Tier: "Intelligent-Tiering",
                Overwrite: overwrite,
              }),
            ),
          );
          if (r.Version) seen.set(name, r.Version);
          return r;
        };
        if (read === 0) {
          try {
            await write(false);
            return;
          } catch (err) {
            if (!(err instanceof ParameterAlreadyExists)) throw err;
            // created by another writer since the read: judge again against its value
            continue;
          }
        }
        const r = await write(true);
        if (
          r.Version !== undefined &&
          r.Version !== read + 1 &&
          !(await resent(name, value, read + 1, r.Version).catch(() => false))
        )
          throw new WriteRaced(name, read + 1, r.Version);
        return;
      }
    },
    async remove(name) {
      // SSM's delete takes every version. The last value goes to `removed/NAME` first;
      // a copy that fails stops the remove.
      const held = (await readNow([name]))[name]?.value;
      if (held === undefined) return false;
      await patient(() =>
        ssm.send(
          new PutParameterCommand({
            Name: `${prefix}/${REMOVED}/${name}`,
            Value: held,
            Description: `removed ${new Date().toISOString()}`,
            Type: "SecureString",
            Tier: "Intelligent-Tiering",
            Overwrite: true,
          }),
        ),
      );
      listed = null;
      known.delete(name);
      try {
        await ssm.send(new DeleteParameterCommand({ Name: path(name) }));
        seen.set(name, 0);
        return true;
      } catch (err) {
        if (err instanceof ParameterNotFound) return false;
        throw err;
      }
    },
  };
}

/** The level under a store's prefix that keeps the last value of each removed name. */
export const REMOVED = "removed";

export function memoryEnvStore(initial: Record<string, string> = {}): VersionedEnvStore & {
  values: Record<string, string>;
} {
  const values = { ...initial };
  const expires = new Map<string, string>();
  // One count for the whole store, so a name removed and made again never gets an old version.
  let writes = 0;
  const version = new Map(Object.keys(values).map((n) => [n, 0]));
  const row = (name: string) => ({
    name,
    updatedAt: null,
    version: version.get(name) ?? 0,
    expiresAt: expiryOf(expires.get(name)),
  });
  return {
    values,
    list: async () => Object.keys(values).sort().map(row),
    seen: (name) => version.get(name) ?? 0,
    listNames: async (names) => names.filter((n) => n in values).map(row),
    getRows: async (names) =>
      names
        .filter((n) => n in values)
        .map(row)
        .map(({ expiresAt: _, ...r }) => ({ ...r, value: values[r.name] as string })),
    all: async () =>
      Object.entries(values)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([name, value]) => ({ name, value })),
    get: async (name) => values[name] ?? null,
    getMany: async (names) =>
      Object.fromEntries(names.flatMap((n) => (n in values ? [[n, values[n] as string]] : []))),
    async put(name, value, o) {
      if (!ENV_KEY.test(name)) throw new Error(`env store: bad name ${name}`);
      const sure = o?.over === undefined || o.over === (version.get(name) ?? 0);
      guard(name, value, values[name], sure ? o : undefined);
      values[name] = value;
      writes += 1;
      version.set(name, writes);
      expires.set(name, describe(o));
    },
    async remove(name) {
      const had = name in values;
      delete values[name];
      version.delete(name);
      expires.delete(name);
      return had;
    },
  };
}

/**
 * A machine's own copy in front of the shared store: every put lands in
 * both, so a token minted on a laptop is on every machine and the box too,
 * and survives the laptop. The local copy is written first, so a mint is
 * never lost to a dropped network; the shared write failing is an error
 * all the same (the value is not durable yet). Reads prefer the local copy
 * and fall through to the shared store for what it lacks.
 */
export function syncedEnvStore(
  local: EnvStore,
  shared: EnvStore,
  o: { unshared?: Unshared } = {},
): SyncedEnvStore {
  const unshared = o.unshared ?? memoryUnshared();
  /** `put` with the `replace` its waiting value was given, while the shared store has not changed since. */
  async function withWord(
    name: string,
    put: PutOptions,
    word: ReplaceWord | undefined,
  ): Promise<PutOptions> {
    if (!word) return put;
    const rows = await (shared.listNames?.([name]) ?? shared.list());
    const row = rows.find((r) => r.name === name);
    const version = row ? row.version : 0;
    const same =
      word.over !== undefined && version !== undefined
        ? version === word.over
        : !row?.updatedAt || Date.parse(row.updatedAt) <= Date.parse(word.at);
    return same ? { ...put, replace: true, over: version } : put;
  }
  /**
   * Each name whose last put stayed here: its local value, with its expiry, into the shared store.
   * A put that said `replace` still says it, over the version it was said over. A name whose shared
   * value changed meanwhile stays unshared and the call throws `WouldReplace`, unless `replace`
   * says this machine's value wins.
   */
  async function share(so: { replace?: boolean } = {}): Promise<string[]> {
    const names = unshared.names();
    if (!names.length) return [];
    const [values, listed] = await Promise.all([local.getMany(names), local.list()]);
    const expiry = new Map(listed.map((e) => [e.name, e.expiresAt]));
    const sent: string[] = [];
    let refused: WouldReplace | null = null;
    for (const name of names) {
      const value = values[name];
      // Gone from this machine since: nothing is left to share.
      if (value !== undefined) {
        const put = { expiresAt: expiry.get(name) ?? undefined };
        try {
          await shared.put(
            name,
            value,
            so.replace
              ? { ...put, replace: true }
              : await withWord(name, put, unshared.word?.(name)),
          );
        } catch (err) {
          if (!(err instanceof WouldReplace)) throw err;
          // Stays unshared; the rest still go.
          refused ??= new WouldReplace(name, err.heldLength, "the shared store");
          continue;
        }
        sent.push(name);
      }
      await unshared.drop(name);
    }
    if (refused) throw refused;
    return sent;
  }
  return {
    share,
    async list() {
      const [mine, theirs] = await Promise.all([local.list(), shared.list()]);
      const byName = new Map(theirs.map((e) => [e.name, e]));
      for (const e of mine) {
        const s = byName.get(e.name);
        byName.set(e.name, s ? { ...s, expiresAt: s.expiresAt ?? e.expiresAt } : e);
      }
      return [...byName.values()].sort((a, b) => a.name.localeCompare(b.name));
    },
    get: async (name) => (await local.get(name)) ?? (await shared.get(name)),
    async getMany(names) {
      const mine = await local.getMany(names);
      const rest = names.filter((n) => !(n in mine));
      return { ...(rest.length ? await shared.getMany(rest) : {}), ...mine };
    },
    async all() {
      const byName = new Map((await shared.all()).map((e) => [e.name, e]));
      for (const e of await local.all()) byName.set(e.name, e);
      return [...byName.values()].sort((a, b) => a.name.localeCompare(b.name));
    },
    async put(name, value, o) {
      // Both sides are asked before either is written: a refusal leaves both as they were.
      // One that does not answer is judged by its own put, or by `share()` later.
      const at = new Date().toISOString();
      let sent: PutOptions = { ...o };
      let word: ReplaceWord | undefined;
      if (!sent.replace) {
        const mine = await local.get(name);
        guard(name, value, mine, o, "this machine");
        // The same value again while it waits: the word it was given still holds.
        if (mine === value) word = unshared.word?.(name);
        sent = await withWord(name, sent, word).catch(() => sent);
        if (!sent.replace)
          guard(name, value, await shared.get(name).catch(() => null), o, "the shared store");
      }
      const wait = () =>
        unshared.add(name, o?.replace ? { over: o.over ?? shared.seen?.(name), at } : word);
      await local.put(name, value, { ...o, replace: true });
      // Remembered before the shared write: a crash in between still shares it later.
      await wait();
      try {
        await shared.put(name, value, sent);
        await unshared.drop(name);
      } catch (err) {
        // This put did land there, over another one: both sides hold it, and nothing waits.
        if (err instanceof WriteRaced) {
          await unshared.drop(name);
          throw err;
        }
        if (err instanceof WouldReplace)
          throw new Error(
            `${name} kept on this machine only; the shared store holds another value, which was not replaced: share({ replace: true }) sends this one`,
          );
        // The try may have shown a newer version: the word is over that one.
        await wait();
        throw new Error(
          `${name} kept on this machine only; the shared store refused it (${err instanceof Error ? err.message : String(err)}): the next put or share() sends it, unless ${o?.replace ? "the value there changes first" : "another value is there"}`,
        );
      }
      // The shared store answers again: what an earlier put left here goes too.
      await share().catch(() => undefined);
    },
    async remove(name) {
      const [a, b] = await Promise.all([local.remove(name), shared.remove(name)]);
      await unshared.drop(name);
      return a || b;
    },
  };
}

/** A synced store, and the one call that sends what a refused shared write left on this machine. */
export interface SyncedEnvStore extends EnvStore {
  /** Put every unshared name's local value into the shared store; answers the names sent. */
  share(o?: { replace?: boolean }): Promise<string[]>;
}

/** A waiting put said `replace`: over which shared version, when one was known, and when. */
export interface ReplaceWord {
  over?: number | undefined;
  at: string;
}

/** Env names whose last put reached only this machine. Never values. */
export interface Unshared {
  names(): string[];
  /** The word the waiting put gave, if it said `replace`. */
  word?(name: string): ReplaceWord | undefined;
  /** The name waits, with this word or with none. */
  add(name: string, word?: ReplaceWord): void | Promise<void>;
  drop(name: string): void | Promise<void>;
}

export function memoryUnshared(): Unshared {
  const waiting = new Map<string, ReplaceWord | undefined>();
  return {
    names: () => [...waiting.keys()].sort(),
    word: (n) => waiting.get(n),
    add: (n, word) => void waiting.set(n, word),
    drop: (n) => void waiting.delete(n),
  };
}

/**
 * Unshared names in a file (a JSON array, 0600), so they outlive the process: a token minted while
 * the shared store refused writes is sent by the next process that reaches it. Changed under a
 * lock: a name another process dropped by accident would never be sent.
 * A `replace` word is an object beside its name: an older version skips it and keeps the name.
 */
export function unsharedFile(path: string): Unshared {
  type Item = string | (ReplaceWord & { name: string });
  const nameOf = (i: Item) => (typeof i === "string" ? i : i.name);
  const isItem = (i: unknown): i is Item =>
    typeof i === "string" ||
    (typeof (i as Partial<ReplaceWord & { name: string }> | null)?.name === "string" &&
      typeof (i as Partial<ReplaceWord>).at === "string");
  const read = (): Item[] => {
    if (!existsSync(path)) return [];
    try {
      const v: unknown = JSON.parse(readFileSync(path, "utf8"));
      return Array.isArray(v) ? v.filter(isItem) : [];
    } catch {
      return [];
    }
  };
  const names = () => read().filter((i) => typeof i === "string");
  const without = (n: string) => read().filter((i) => nameOf(i) !== n);
  const write = (items: Item[]) => {
    items.sort((a, b) => (nameOf(a) < nameOf(b) ? -1 : 1));
    writeAtomic(path, `${JSON.stringify(items)}\n`);
  };
  return {
    names,
    word: (n) =>
      read().find((i) => typeof i !== "string" && i.name === n) as ReplaceWord | undefined,
    add: (n, word) =>
      withFileLock(path, () =>
        write([...without(n), n, ...(word ? [{ name: n, over: word.over, at: word.at }] : [])]),
      ),
    async drop(n) {
      if (!names().includes(n)) return;
      await withFileLock(path, () => write(without(n)));
    },
  };
}

/** The comment above a line that says when its value stops working: `# NAME expires <ISO>`. */
const EXPIRY_LINE = /^# ([A-Z][A-Z0-9_]*) expires (\S+)$/;

/** Whether `line` sets `name`, by the same rule `parseDotenv` reads it (`export` or not). */
const sets = (line: string, name: string): boolean =>
  line.includes("=") &&
  line
    .slice(0, line.indexOf("="))
    .trim()
    .replace(/^export\s+/, "") === name;
const exported = (line: string): string => (/^\s*export\s/.test(line) ? "export " : "");

/** `NAME=value`, quoted when it must be, so that `parseDotenv` reads the same value back. */
function envLine(name: string, value: string): string {
  const quoted = [`'${value}'`, `"${value}"`, value, `'${value.replaceAll("'", "'\\''")}'`];
  const line = (/[\s#$\\`'"]/.test(value) ? quoted : [value])
    .map((v) => `${name}=${v}`)
    .find((l) => !value || parseDotenv(l)[0]?.value === value);
  if (line === undefined) throw new Error(`env file: ${name} cannot be written unchanged`);
  return line;
}

/**
 * A local `.env` as a store: 0600, one line per name, other lines untouched.
 * Expiry is a comment directly above the line, so a person reading the file
 * sees it too. A put also sets `env[name]`, so this process sees the value.
 */
export function envFileStore(path: string, env: NodeJS.ProcessEnv = process.env): EnvStore {
  const file = path.startsWith("~/") ? `${homedir()}${path.slice(1)}` : path;
  const text = () => (existsSync(file) ? readFileSync(file, "utf8") : "");
  const lines = () => {
    const out = text().split("\n");
    if (out.at(-1) === "") out.pop();
    return out;
  };
  const write = (out: string[]) => {
    writeAtomic(file, out.length ? `${out.join("\n")}\n` : "");
  };
  /** The file without `name`'s line and expiry comment; where the line was, or -1. */
  const without = (name: string) => {
    const out: string[] = [];
    let at = -1;
    let word = "";
    for (const l of lines()) {
      if (EXPIRY_LINE.exec(l)?.[1] === name) continue;
      if (sets(l, name)) {
        at = out.length;
        word = exported(l);
        continue;
      }
      out.push(l);
    }
    return { out, at, word };
  };
  return {
    async list() {
      const expires = new Map<string, string>();
      for (const l of lines()) {
        const m = EXPIRY_LINE.exec(l);
        if (m?.[1] && m[2]) expires.set(m[1], m[2]);
      }
      return parseDotenv(text()).map(({ name }) => ({
        name,
        updatedAt: null,
        expiresAt: expires.get(name) ?? null,
      }));
    },
    all: async () => parseDotenv(text()),
    get: async (name) => parseDotenv(text()).find((e) => e.name === name)?.value ?? null,
    getMany: async (names) =>
      Object.fromEntries(
        parseDotenv(text())
          .filter((e) => names.includes(e.name))
          .map((e) => [e.name, e.value]),
      ),
    async put(name, value, o) {
      if (!ENV_KEY.test(name)) throw new Error(`env file: bad name ${name}`);
      if (/[\r\n]/.test(value)) throw new Error(`env file: ${name} spans lines`);
      guard(name, value, parseDotenv(text()).find((e) => e.name === name)?.value, o, file);
      const { out, at, word } = without(name);
      const add = [
        ...(o?.expiresAt ? [`# ${name} ${describe(o)}`] : []),
        `${word}${envLine(name, value)}`,
      ];
      out.splice(at < 0 ? out.length : at, 0, ...add);
      write(out);
      env[name] = value;
    },
    async remove(name) {
      const { out, at } = without(name);
      if (at < 0) return false;
      write(out);
      delete env[name];
      return true;
    },
  };
}

/**
 * `KEY=VALUE` lines → entries. Comments, blanks and quotes as a shell would
 * read them; a value naming a readable file whose content is JSON (a
 * service account) is inlined so the store holds the secret, not a path.
 */
export function parseDotenv(text: string, readFile?: (path: string) => string | null): EnvEntry[] {
  const out: EnvEntry[] = [];
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || !line.includes("=")) continue;
    const i = line.indexOf("=");
    const name = line
      .slice(0, i)
      .trim()
      .replace(/^export\s+/, "");
    let value = line.slice(i + 1).trim();
    const q = value[0];
    // `'it'\''s'`: a single quote inside single quotes, as a shell writes it
    const single = /^'([^']*(?:'\\''[^']*)*)'/.exec(value)?.[1];
    if (single !== undefined) value = single.replaceAll("'\\''", "'");
    else if (q === '"' || q === "'") {
      const end = value.indexOf(q, 1);
      value = end > 0 ? value.slice(1, end) : value.slice(1);
    } else value = value.replace(/\s+#.*$/, "");
    if (!ENV_KEY.test(name) || !value) continue;
    if (readFile && !value.trimStart().startsWith("{") && /\.json$/.test(value)) {
      const inlined = readFile(value);
      if (inlined?.trimStart().startsWith("{")) value = inlined;
    }
    out.push({ name, value });
  }
  return out;
}

/** Entries → `KEY=VALUE` lines. A multi-line value cannot live in one line: `files` takes it and the line names the path. */
export function toDotenv(
  entries: EnvEntry[],
  files?: (name: string, value: string) => string,
): string {
  return `${entries
    .map(({ name, value }) => {
      if (!/[\r\n]/.test(value)) return `${name}=${value}`;
      if (!files) throw new Error(`${name} spans lines; give it a file`);
      return `${name}=${files(name, value)}`;
    })
    .join("\n")}\n`;
}

/** Entries → `export KEY='…'` lines for `eval "$(…)"`; single quotes are the one thing escaped. */
export function toExports(entries: EnvEntry[]): string {
  return `${entries
    .map(({ name, value }) => `export ${name}='${value.replace(/'/g, `'\\''`)}'`)
    .join("\n")}\n`;
}

/** Upsert `entries` into an env file's text; other lines untouched. */
export function upsertDotenv(text: string, entries: EnvEntry[]): string {
  const lines = text.split("\n");
  if (lines.at(-1) === "") lines.pop();
  for (const { name, value } of entries) {
    const line = `${name}=${value}`;
    const i = lines.findIndex((l) => sets(l, name));
    if (i >= 0) lines[i] = `${exported(lines[i] as string)}${line}`;
    else lines.push(line);
  }
  return `${lines.join("\n")}\n`;
}
