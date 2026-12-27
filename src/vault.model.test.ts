/**
 * A random model of the vault: machines with several processes each, one S3 that answers late, loses
 * answers after the write, says 412 or 409 and goes down, and processes killed between any two waits.
 * Time is virtual, so a run takes milliseconds. Every document that reaches S3 is checked with rules
 * that share no code with the merge.
 *
 *   MODEL_SEEDS=2000 MODEL_FROM=1 pnpm vitest run src/vault.model.test.ts
 */
import { writeSync } from "node:fs";
import { isDeepStrictEqual as eq } from "node:util";
import { expect, it } from "vitest";
import type { Credential } from "./credentials.js";
import { type Edit, firstDoc, type LoginDoc, pack, type Raw, unpack } from "./login-doc.js";
import type { LocalLogins, LoginFile } from "./login-file.js";
import { type LoginRemote, Moved, memoryLoginRemote } from "./login-remote.js";
import {
  type Clock,
  LoginClash,
  type Receipt,
  type VaultCredentials,
  vaultCredentials,
} from "./vault.js";

const SEEDS = Number(process.env.MODEL_SEEDS ?? 150);
const FROM = Number(process.env.MODEL_FROM ?? 1);
const SITES = ["a", "b", "c", "d"];
const SCALARS = ["username", "password", "previousPassword", "tryingPassword", "codesInbox"];
/**
 * What a process is at. In an `edit` no older value is asked for; a `copy` is the same with a login
 * that lost its mark (JSON), which may make a login that is gone again. `retype`: the login this
 * process put there last, once more. `move`: put on another site.
 */
type Op =
  | "edit"
  | "copy"
  | "retype"
  | "move"
  | "replace"
  | "undo"
  | "restore"
  | "share"
  | "take"
  | "rollback";

const never = <T>() => new Promise<T>(() => {});
const mulberry = (seed: number) => {
  let a = seed * 2_654_435_761;
  return () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
  };
};

const total = { events: 0, saves: 0, edits: 0, kills: 0, lostAnswers: 0, clashes: 0, undos: 0 };

async function run(seed: number) {
  const rnd = mulberry(seed);
  const int = (n: number) => Math.floor(rnd() * n);
  const pick = <T>(list: readonly T[]): T => list[int(list.length)] as T;
  const chance = (p: number) => rnd() < p;
  let bug: unknown;
  const fail = (why: string): never => {
    bug ??= new Error(`seed ${seed}: ${why}`); // the vault may catch the throw
    throw bug;
  };

  // ---- time ----
  let now = Date.UTC(2026, 0, 1);
  let skew = 0;
  let order = 0;
  const queue: { at: number; n: number; fn: () => void }[] = [];
  const at = (ms: number, fn: () => void) => {
    const e = { at: now + ms, n: order++, fn };
    queue.push(e);
    return () => {
      const i = queue.indexOf(e);
      if (i >= 0) queue.splice(i, 1);
    };
  };
  const wait = (ms: number) => new Promise<void>((r) => void at(ms, r));

  // ---- S3 ----
  const s3 = memoryLoginRemote();
  let doc!: LoginDoc;
  let healed = false;
  let downUntil = 0;
  /** Every edit that was ever in a log, by id. */
  const edits = new Map<string, { edit: Edit; op: Op; saw: Raw | null | undefined }>();
  const usedCodes = new Set<string>();
  const seenEdits = new Set<string>();

  /** The document that just became the newest. */
  const check = (next: LoginDoc, op: Op) => {
    total.saves++;
    const prev = doc;
    if (next.version !== prev.version + 1)
      fail(`version ${prev.version} to ${next.version} in ${op}`);
    const added = new Map<string, string[]>();
    for (const site of Object.keys(next.history)) {
      const kept = prev.history[site] ?? [];
      const list = next.history[site] ?? [];
      if (!eq(list.slice(0, kept.length), kept)) fail(`the history of ${site} changed`);
      const login = next.logins[site];
      const last = list.at(-1);
      if (!eq(last?.cred ?? null, login?.cred ?? null))
        fail(`${site} is not its last history entry`);
      for (let i = kept.length; i < list.length; i++) {
        const [was, is] = [list[i - 1], list[i]];
        if (!is) continue;
        if (is.v !== (was?.v ?? 0) + 1) fail(`${site}: the history numbers skip`);
        added.set(is.edit, [...(added.get(is.edit) ?? []), site]);
        // An edit that was given up leaves two entries: what it held, and what stands all the same.
        if (list[i + 1]?.edit === is.edit) {
          if (!eq(list[++i]?.cred, was?.cred ?? null)) fail(`${site}: a given up edit changed it`);
          added.get(is.edit)?.push(site);
          continue;
        }
        // What the login was, without the states that an edit held and never brought here.
        const stood = list.slice(0, i).filter((h, j) => list[j + 1]?.edit !== h.edit);
        step(
          site,
          stood.map((h) => h.cred),
          is.cred,
          is.edit,
          op,
        );
      }
    }
    for (const site of Object.keys(prev.history))
      if (!next.history[site]) fail(`the history of ${site} is gone`);
    for (const site of Object.keys(prev.logins))
      if (!next.logins[site] && prev.history[site]?.length === next.history[site]?.length)
        fail(`${site} is gone`);
    for (const [id, sites] of added) {
      if (seenEdits.has(id)) fail("an edit landed twice");
      seenEdits.add(id);
      const known = edits.get(id);
      if (!known) {
        if (op !== "rollback") fail("an edit from no log");
        continue;
      }
      const want = known.edit.sites.map((p) => p.site);
      const once = [...sites].sort().join();
      if (once !== [...want].sort().join() && once !== [...want, ...want].sort().join())
        fail(`edit of ${want} landed on ${sites}`);
    }
    doc = next;
  };

  /** The first edit that gave a field this value. */
  const firstWith = (site: string, f: string, v: unknown) =>
    [...edits.values()].find(({ edit }) =>
      edit.sites.some((p) => p.site === site && eq(p.fields[f]?.now, v)),
    );
  /** One entry of one login's history, against the rules a person would write down. */
  const step = (site: string, before: (Raw | null)[], is: Raw | null, id: string, op: Op) => {
    const known = edits.get(id);
    const part = known?.edit.sites.find((p) => p.site === site);
    const was = before.at(-1) ?? null;
    const codes = (c: Raw | null) => (c?.recoveryCodes as string[] | undefined) ?? [];
    // Somebody asked for an older value.
    const asked = !["edit", "copy", "retype"].includes(known?.op ?? "");
    if (asked || op === "share" || !was)
      for (const c of codes(is)) usedCodes.delete(`${site}:${c}`);
    if (is) for (const c of codes(was)) if (!codes(is).includes(c)) usedCodes.add(`${site}:${c}`);
    if (!part) return;
    // A set of recovery codes is of one making: two sets mixed hold dead codes.
    if (new Set(codes(is).map((c) => c.split("-")[0])).size > 1)
      fail(`${site}: mixed recovery codes`);
    // A rename takes away the login that its maker read and put elsewhere, not a newer one.
    if (part.remove && was && known?.saw && op !== "share" && !eq(was, known.saw))
      fail(`${site}: a rename dropped a login its maker never saw`);
    // Also when a person says that this machine's side wins.
    if (part.remove && was && !eq(was, part.base))
      fail(`${site}: removed, though it changed since`);
    if (op === "share" && is && !part.fields.password && !eq(is.password, was?.password))
      fail(`${site}: a share brought a password along that its edit did not set`);
    // `previousPassword` is an older password by design: after an undo the same one is right again.
    // Nor is a value old when this edit made it, and somebody restored it from the history of a
    // machine where the edit still waited (seed 8244).
    const isOld = (f: string) =>
      is?.[f] &&
      f !== "previousPassword" &&
      firstWith(site, f, is[f]) !== known &&
      before.some((c) => eq(c?.[f], is[f]));
    if (!was) {
      // Made new, from nothing old; a rename there and back brings the login of the other site.
      if (known?.op === "retype") fail(`${site}: put again, though it went since`);
      const renamed = known?.saw !== undefined; // also when the other site is gone by then
      if (known?.op === "edit" && op !== "share" && !renamed)
        for (const f of SCALARS) if (isOld(f)) fail(`${site}.${f}: made with an older value`);
      return;
    }
    if (asked || eq(is, was)) return;
    if (op === "share") {
      // This machine's side wins: with the fields it changed, or as a whole login when it removes it,
      // or sets a password for another account than the one there.
      const another = part.fields.username || was.username !== part.account;
      if (part.remove || (another && part.fields.password)) return;
      for (const f of SCALARS.filter((f) => !eq(is?.[f], was[f]))) {
        if (!part.fields[f]) fail(`${site}.${f}: a share changed more than its edit`);
        if (isOld(f)) fail(`${site}.${f} went back to an older value in a share`);
      }
      return;
    }
    // A person would lay an edit only on the login its maker saw: that account, those old values.
    if (was.username !== part.account) fail(`${site}: laid on another account`);
    if ((!is || is.username !== was.username) && !eq(was, part.base))
      fail(`${site}: removed or renamed, though it changed since`);
    for (const f of SCALARS) {
      const [v, w] = [is?.[f], was?.[f]];
      if (eq(v, w) || !is) continue;
      const c = part.fields[f];
      if (!c || !eq(c.now, v)) fail(`${site}.${f} was set by no edit`);
      if (!eq(c?.was, w)) fail(`${site}.${f}: laid over a value its maker never saw`);
      if (isOld(f)) fail(`${site}.${f} went back to an older value`);
    }
    if (is && !part.remove)
      for (const [f, c] of Object.entries(part.fields))
        if (SCALARS.includes(f) && !eq(is[f], c.now)) fail(`${site}.${f}: the edit did not land`);
    // The edit that made a set may bring it here late, as below.
    const made = firstWith(site, "recoveryCodes", codes(is)) === known;
    for (const c of codes(is).filter((c) => !codes(was).includes(c)))
      if (!made && usedCodes.has(`${site}:${c}`)) fail(`${site}: a used code is back`);
  };

  // ---- machines and processes ----
  interface Proc {
    alive: boolean;
    op: Op;
    /** The login as read just now, while it is moved to another site; null: read earlier. */
    saw?: Raw | null | undefined;
    /** Logins it read earlier and still holds. */
    held: Map<string, Credential>;
    /** What it put on a site last, as typed. */
    last: Map<string, string>;
    /** The login it puts again now, and whether this machine held that one meanwhile. */
    again?: { site: string; cred: Credential; held: boolean } | undefined;
    died: Promise<void>;
    end: () => void;
  }
  const newProc = (): Proc => {
    let end = () => {};
    const died = new Promise<void>((r) => {
      end = r;
    });
    return { alive: true, op: "edit", held: new Map(), last: new Map(), died, end };
  };
  const machines = Array.from({ length: 1 + int(3) }, (_, i) => ({
    name: `m${i + 1}`,
    local: { format: 1, etag: null, doc: null, log: [], localOnly: {} } as LocalLogins,
    lock: Promise.resolve() as Promise<void>,
    diskFull: false,
  }));
  type Machine = (typeof machines)[number];
  /** Nothing leaves a log unless S3 has it, or it is an undo that has nothing left to take back. */
  const checkLog = (m: Machine, next: LocalLogins, { op, saw }: Proc) => {
    for (const e of next.log)
      if (!edits.has(e.id)) {
        edits.set(e.id, { edit: e, op, saw });
      }
    for (const e of m.local.log) {
      if (next.log.some((x) => x.id === e.id)) continue;
      const landed = e.sites.map((p) => doc.history[p.site]?.some((h) => h.edit === e.id));
      if (landed.every(Boolean)) continue;
      if (landed.some(Boolean)) fail("half an edit left the log");
      if (!e.undo)
        fail(`${m.name} dropped an edit of ${e.sites.map((p) => p.site)} that is nowhere`);
    }
  };
  const fileOf = (m: Machine, p: Proc): LoginFile => ({
    load: () => m.local,
    async change(next) {
      const turn = m.lock;
      let free = () => {};
      m.lock = new Promise((r) => {
        free = r;
      });
      await turn;
      await wait(int(4));
      // Killed with the lock held: it goes stale, and another process takes it.
      if (!p.alive) free();
      if (!p.alive) return never();
      try {
        const was = m.local;
        const then = next(was);
        if (p.again) {
          const { site, cred } = p.again;
          const has = (c?: Raw | null) =>
            c?.username === cred.username && c?.password === cred.password;
          p.again.held ||=
            has(then.doc?.logins[site]?.cred) ||
            has(doc.logins[site]?.cred) || // read from S3 by now, not yet in the file here
            then.log.some((e) => e.sites.some((x) => x.site === site && has(x.after)));
        }
        if (then !== was && m.diskFull && chance(0.5)) throw new Error("ENOSPC");
        if (then !== was) {
          const stored = JSON.parse(JSON.stringify(then)) as LocalLogins;
          checkLog(m, stored, p);
          m.local = stored;
        }
      } finally {
        free();
      }
      if (!healed && chance(0.02)) kill(p);
      await wait(int(3));
      return p.alive ? m.local : never();
    },
  });
  const kill = (p: Proc) => {
    if (p.alive) total.kills++;
    p.alive = false;
    p.end();
  };
  /** The network between one process and S3. */
  const remoteOf = (p: Proc): LoginRemote => {
    const call = async <T>(signal: AbortSignal | undefined, fn: () => Promise<T>): Promise<T> => {
      if (signal?.aborted) throw signal.reason;
      const gaveUp = new Promise<never>((_, no) =>
        signal?.addEventListener("abort", () => p.alive && no(signal.reason), { once: true }),
      );
      const answer = (async () => {
        const slow = !healed && chance(0.05);
        await wait(slow ? 2_000 + int(12_000) : 10 + int(60)); // late: S3 may act after its caller gave up
        if (!healed && now < downUntil) {
          if (chance(0.5)) return never<T>();
          throw new Error("ECONNREFUSED");
        }
        if (!healed && chance(0.02)) throw new Error("ECONNRESET");
        const got = await fn().then(
          (v) => ({ v }),
          (err) => ({ err }),
        );
        if (!healed && chance(0.06)) {
          total.lostAnswers++;
          if (chance(0.5)) return never<T>();
          throw new Error("socket hang up");
        }
        if (!healed && chance(0.02)) kill(p);
        await wait(slow ? int(4_000) : 5 + int(30));
        if (!p.alive) return never<T>();
        if ("err" in got) throw got.err;
        return got.v;
      })();
      return Promise.race([answer, gaveUp]);
    };
    return {
      read: (etag, signal) => call(signal, () => s3.read(etag)),
      write: (body, when, signal) => {
        const op = p.op;
        return call(signal, async () => {
          if (!healed && chance(0.03)) throw new Moved(); // 409: a race S3 saw
          const etag = await s3.write(body, when);
          check(unpack(body), op);
          return etag;
        });
      },
      versions: (signal) => call(signal, () => s3.versions()),
      readVersion: (id, signal) => call(signal, () => s3.readVersion(id)),
    };
  };
  const clockOf = (p: Proc): Clock => ({
    now: () => now + skew,
    elapsed: () => now,
    after: (ms, fn) => at(ms, () => p.alive && fn()),
  });
  const open = (m: Machine, p: Proc): VaultCredentials =>
    vaultCredentials({
      file: fileOf(m, p),
      remote: remoteOf(p),
      machine: m.name,
      clock: clockOf(p),
      random: rnd,
      onSharedError: (_site, err, during) => {
        if (err instanceof LoginClash) total.clashes++;
        else if (/Refused|TypeError|RangeError/.test((err as Error).name))
          fail(`${during}: ${(err as Error).message}`);
      },
    });

  // ---- what people do ----
  let n = 0;
  const fresh = (kind: string) => `${kind}${++n}`;
  const codes = () => {
    const g = fresh("g");
    return [1, 2, 3].map((i) => `${g}-${i}`);
  };
  const login = () => ({ username: fresh("u"), password: fresh("p"), recoveryCodes: codes() });
  const without = (cred: Credential, f: keyof Credential) => {
    const { [f]: _gone, ...rest } = cred;
    return rest as Credential;
  };
  const changed = (c: Credential): Credential => {
    switch (int(9)) {
      case 0:
      case 1:
        return { ...c, password: fresh("p"), previousPassword: c.password };
      case 2:
        return { ...c, tryingPassword: fresh("t") };
      case 3:
        return { ...without(c, "tryingPassword"), password: fresh("p") };
      case 4:
        // With none left this would give the login as it was read, which asks for an undo.
        return { ...c, recoveryCodes: c.recoveryCodes.length ? c.recoveryCodes.slice(1) : codes() };
      case 5:
        return { ...c, recoveryCodes: codes() };
      case 6:
        return { ...c, roles: [...(c.roles ?? []), fresh("r")] };
      case 7:
        return { ...c, details: { ...c.details, [fresh("d")]: fresh("x") } };
      default:
        return { ...c, username: fresh("u"), codesInbox: `${fresh("i")}@x.io` };
    }
  };
  const act = async (store: VaultCredentials, p: Proc) => {
    const site = pick(SITES);
    const as = async <T>(op: Op, fn: () => Promise<T>, saw?: Raw | null) => {
      p.op = op;
      p.saw = saw;
      try {
        return await fn();
      } finally {
        p.op = "edit";
        p.saw = undefined;
      }
    };
    /** Old bugs hid behind logins that were read long ago, so some are. */
    const old = chance(0.15) ? p.held.get(site) : undefined;
    const cred = old ?? (await store.get(site));
    if (cred) p.held.set(site, cred);
    /** As S3 has it, had it not changed since. */
    const saw = () => {
      const { recoveryCodes, passkeys: _none, ...rest } = JSON.parse(JSON.stringify(cred)) as Raw;
      return { ...rest, ...((recoveryCodes as string[]).length ? { recoveryCodes } : {}) };
    };
    if (chance(0.3)) await wait(int(chance(0.2) ? 60_000 : 500)); // others write meanwhile
    const what = rnd();
    /** A put that says ok left its values in an edit. */
    const put = async (next: ReturnType<typeof login> | Credential, replace = false) => {
      await store.put(site, next, { replace });
      p.last.set(site, JSON.stringify(next));
      for (const f of ["username", "password", "tryingPassword"] as const) {
        const v = (next as Credential)[f];
        const kept = (e: Edit) => e.sites.some((x) => x.site === site && x.fields[f]?.now === v);
        if (v && v !== cred?.[f] && ![...edits.values()].some(({ edit }) => kept(edit)))
          fail(`a put of ${site}.${f} said ok and kept nothing`);
      }
    };
    const typed = p.last.get(site);
    if (typed && chance(0.08)) {
      const again = JSON.parse(typed) as Credential;
      const more = chance(0.3);
      if (more) again.details = { ...again.details, [fresh("d")]: fresh("x") };
      const mine = { site, cred: again, held: false };
      p.again = mine;
      await as("retype", () => store.put(site, again)).finally(() => {
        p.again = undefined;
      });
      if (!more && !mine.held) fail(`${site}: put again, said ok, and another login is there`);
      return;
    }
    // What this process takes away or back itself is no login that went.
    if (what >= 0.42) for (const s of SITES) p.last.delete(s);
    if (!cred) return put(login());
    if (what < 0.35) return put(changed(cred));
    if (what < 0.42) {
      const one = { ...cred, password: fresh("p") };
      await put(one);
      return put({ ...one, recoveryCodes: codes() });
    }
    if (what < 0.46)
      return void (await Promise.all(
        [changed(cred), changed(cred)].map((c) => store.put(site, c)),
      ));
    if (what < 0.48) return put(login(), chance(0.5)); // refused when it is over one nobody read
    if (what < 0.5) {
      const copy = JSON.parse(JSON.stringify(changed(cred))) as Credential;
      if (chance(0.3)) return as("replace", () => put(copy, true));
      return as("copy", () => put(copy));
    }
    if (what < 0.54) return void (await store.remove(site));
    if (what < 0.68) {
      // Tried on the site, refused there, taken back. A wrapper may add a role in between.
      total.undos++;
      const next = changed(cred);
      await store.put(site, next);
      if (chance(0.4)) await act(store, p);
      const role = (await store.get(site))?.roles;
      return as("undo", () =>
        store.put(site, role && chance(0.5) ? { ...cred, roles: role } : cred),
      );
    }
    if (what < 0.86) {
      const other = pick(SITES.filter((s) => s !== site));
      const there = await store.get(other);
      const move = chance(0.5) && !there;
      // One read, used twice: the password it saves here is newer than the copy that moves.
      const rotate = () => store.put(site, { ...cred, password: fresh("p") });
      const beside = move && !old && chance(0.1) ? rotate().catch(() => undefined) : undefined;
      if (move && !old && !beside && chance(0.2)) await rotate();
      if (move && !old && chance(0.4)) {
        const put = as("move", () => store.put(other, cred));
        // Another caller in this process reads the site beside the put, or before the removal.
        if (chance(0.3)) void store.get(site).catch(() => undefined);
        await put;
        if (chance(0.3)) await store.get(site);
        await as("edit", () => store.remove(site), saw());
        return void (await beside);
      }
      if (move && !old && chance(0.2)) {
        // A merge of two logins: the new one is typed, so only `was` says what was read.
        const { username, password, recoveryCodes } = cred;
        const merged = { username, password, recoveryCodes };
        const edit = [
          { site: other, cred: merged },
          { site, cred: null, was: cred },
        ];
        await as("edit", () => store.change(edit), saw());
        return void (await beside);
      }
      const done: Receipt = move
        ? await as(
            "edit",
            () =>
              store.change([
                { site: other, cred },
                { site, cred: null },
              ]),
            old ? null : saw(),
          )
        : await store.change([
            { site, cred: changed(cred) },
            { site: other, cred: there ? changed(there) : login() },
          ]);
      if (!chance(0.4)) return;
      total.undos++;
      return as("undo", () => store.undo(done));
    }
    if (what < 0.9) {
      const kept = await store.versions(site);
      const v = pick(kept)?.version;
      return v && as("restore", () => store.restore(site, v));
    }
    if (what < 0.93) return void (await as("share", () => store.share({ sites: [site] })));
    if (what < 0.96)
      return void (await as("take", () => store.take({ sites: [site], overwrite: chance(0.5) })));
    if (what < 0.98) {
      const old = pick(await store.fileVersions());
      return void (await as("rollback", () => store.rollback(old.id, { yes: true })));
    }
    downUntil = now + int(40_000);
    if (chance(0.3)) skew = (int(5) - 2) * 86_400_000;
  };

  const isOurs = (err: unknown) =>
    /^seed |TypeError|RangeError|Refused/.test(
      `${(err as Error)?.message} ${(err as Error)?.name}`,
    );
  const life = async (m: Machine, steps: number) => {
    let p = newProc();
    let store = open(m, p);
    for (let i = 0; i < steps; i++) {
      const did = act(store, p).catch((err) => {
        if (isOurs(err)) bug ??= err;
      });
      await Promise.race([did, p.died]);
      if (!healed && chance(0.03)) kill(p);
      if (!p.alive) {
        p = newProc();
        store = open(m, p);
      }
      if (chance(0.05)) m.diskFull = !m.diskFull;
      await wait(int(chance(0.1) ? 90_000 : 300));
    }
  };

  const drain = async (until: Promise<unknown>) => {
    let done = false;
    let broke: unknown;
    until.then(
      () => {
        done = true;
      },
      (err) => {
        broke = err;
      },
    );
    for (;;) {
      await new Promise<void>((r) => setImmediate(r));
      if (bug) throw bug;
      if (broke) throw broke;
      if (done) return;
      if (!queue.length) fail("stuck: nothing left to wait for");
      let next = 0;
      for (let i = 1; i < queue.length; i++) {
        const [a, b] = [queue[i], queue[next]];
        if (a && b && (a.at < b.at || (a.at === b.at && a.n < b.n))) next = i;
      }
      const [e] = queue.splice(next, 1);
      if (!e) continue;
      now = Math.max(now, e.at);
      total.events++;
      e.fn();
    }
  };

  const start = { id: "init", by: "init", at: new Date(now).toISOString() };
  const logins = Object.fromEntries(SITES.slice(0, 3).map((site) => [site, login()]));
  doc = firstDoc({ logins }, start);
  await s3.write(pack(doc), { create: true });
  await drain(
    Promise.all(
      machines.flatMap((m) => Array.from({ length: 1 + int(3) }, () => life(m, 4 + int(8)))),
    ),
  );

  // The network is back; every clash is settled by a person. Then nothing may wait or be missing.
  healed = true;
  await drain(
    (async () => {
      await wait(60_000); // what S3 still had in hand lands or fails
      for (const m of machines) {
        m.diskFull = false;
        const p = newProc();
        const store = open(m, p);
        for (let i = 0; m.local.log.length; i++) {
          if (i > 60) fail(`${m.name}: ${m.local.log.length} edits never land`);
          await store.share();
          const stuck = store.status().waiting.find((w) => w.clash);
          if (!stuck) continue;
          const sites = [pick(stuck.sites)];
          p.op = chance(0.5) ? "share" : "take";
          if (p.op === "share") await store.share({ sites });
          else await store.take({ sites, overwrite: true });
          p.op = "edit";
        }
      }
      for (const m of machines) {
        const p = newProc();
        const store = open(m, p);
        const names = await store.list();
        if (!eq(names.sort(), Object.keys(doc.logins).sort())) fail(`${m.name} lists other logins`);
        for (const site of names) {
          const mine = JSON.parse(JSON.stringify(await store.get(site)));
          const there = { recoveryCodes: [], passkeys: [], ...doc.logins[site]?.cred };
          if (!eq(mine, there)) fail(`${m.name} reads another ${site}`);
        }
      }
    })(),
  );
  for (const [id, { edit }] of edits)
    if (!seenEdits.has(id) && !edit.undo)
      fail(`an edit of ${edit.sites.map((p) => p.site)} is lost`);
  total.edits += edits.size;
}

it(`${SEEDS} random runs`, async () => {
  for (let seed = FROM; seed < FROM + SEEDS; seed++) await run(seed);
  if (process.env.MODEL_SEEDS)
    writeSync(1, `model: seeds ${FROM} to ${FROM + SEEDS - 1} ${JSON.stringify(total)}\n`);
  expect(total.saves).toBeGreaterThan(SEEDS);
}, 3_600_000);
