import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inspect } from "node:util";
import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { owned } from "../scripts/test-temp.js";
import { aesGcmCipher } from "./cipher.js";
import type { Credential, CredentialInput, CredentialStore } from "./credentials.js";
import { type DocumentRefused, type LoginDoc, pack, stamp, unpack } from "./login-doc.js";
import { type LocalLogins, type LoginFile, loginFile } from "./login-file.js";
import { type LoginRemote, memoryLoginRemote } from "./login-remote.js";
import {
  LoginClash,
  MovedOn,
  NeverRead,
  ReadFirst,
  type VaultOptions,
  vaultCredentials,
} from "./vault.js";

const pw = (password: string, more: Partial<CredentialInput> = {}): CredentialInput => ({
  username: "u",
  password,
  ...more,
});

/** One S3 with a network that can break, a clock that only moves when all wait, and machines on them. */
async function world(logins: Record<string, CredentialInput> = { x: pw("old") }) {
  const s3 = memoryLoginRemote();
  const w = {
    s3,
    /** `lost`: the write lands, its answer does not come. */
    net: "ok" as "ok" | "down" | "hang" | "lost",
    calls: 0,
    now: Date.UTC(2026, 0, 1),
    elapsed: 0,
  };
  const timers = new Set<{ at: number; fn: () => void }>();
  const clock = {
    now: () => w.now,
    elapsed: () => w.elapsed,
    after(ms: number, fn: () => void) {
      const t = { at: w.elapsed + ms, fn };
      timers.add(t);
      return () => void timers.delete(t);
    },
  };
  const pass = async <T>(signal: AbortSignal | undefined, fn: () => Promise<T>, write = false) => {
    w.calls++;
    if (w.net === "down") throw new Error("ECONNREFUSED");
    if (w.net === "hang")
      return new Promise<T>((_, no) => signal?.addEventListener("abort", () => no(signal.reason)));
    const v = await fn();
    if (write && w.net === "lost") throw new Error("socket hang up");
    return v;
  };
  const remote: LoginRemote = {
    read: (etag, s) => pass(s, () => s3.read(etag)),
    write: (body, when, s) => pass(s, () => s3.write(body, when), true),
    versions: (s) => pass(s, () => s3.versions()),
    readVersion: (id, s) => pass(s, () => s3.readVersion(id)),
  };
  /** Waits for `p`; time goes to the next timer whenever nothing else can happen. */
  const run = async <T>(p: Promise<T>): Promise<T> => {
    let done = false;
    const end = () => {
      done = true;
    };
    p.then(end, end);
    for (;;) {
      await new Promise((r) => setImmediate(r));
      if (done) return p;
      const next = [...timers].sort((a, b) => a.at - b.at)[0];
      if (!next) throw new Error("nothing left to wait for");
      timers.delete(next);
      w.elapsed = Math.max(w.elapsed, next.at);
      next.fn();
    }
  };
  const machine = (name: string, more: Partial<VaultOptions> = {}, file = memoryFile()) => {
    const errors: { site: string; err: Error; during: string }[] = [];
    const open = () =>
      vaultCredentials({
        file,
        remote,
        machine: name,
        clock,
        random: () => 0,
        onSharedError: (site, err, during) => errors.push({ site, err: err as Error, during }),
        ...more,
      });
    return { ...open(), file, errors, open };
  };
  const doc = async (): Promise<LoginDoc> => {
    const got = await s3.read();
    if (typeof got === "string") throw new Error(got);
    return unpack(got.body);
  };
  const password = async (site = "x") => (await doc()).logins[site]?.cred.password;
  /** Another tick of the shared read. */
  const later = (ms = 2_001) => {
    w.elapsed += ms;
  };
  const m1 = machine("m1");
  await m1.init({ logins });
  return Object.assign(w, { remote, machine, m1, m2: machine("m2"), run, doc, password, later });
}

/** The local file in memory; `full`: no write lands. */
function memoryFile(): LoginFile & { now: LocalLogins; full: boolean } {
  const f = {
    now: { format: 1, etag: null, doc: null, log: [], localOnly: {} } as LocalLogins,
    full: false,
    load: () => f.now,
    async change(next: (l: LocalLogins) => LocalLogins) {
      const then = next(f.now);
      if (then !== f.now && f.full) throw new Error("ENOSPC");
      f.now = then;
      return then;
    },
  };
  return f;
}
const read = async (s: CredentialStore, site = "x") => (await s.get(site)) as Credential;

describe("the four cases that were open on SSM", () => {
  it("1. an undo is seen when a wrapper added a role to the login", async () => {
    const { m1, m2, password, doc, later } = await world();
    const before = await read(m1);
    await m1.put("x", { ...before, password: "new" });
    const other = await read(m2);
    await m2.put("x", { ...other, roles: ["main"] });
    // The wrapper gives every put the roles the account has by now.
    later();
    const { roles } = await read(m1);
    await m1.put("x", { ...before, ...(roles ? { roles } : {}) });
    expect(await password()).toBe("old");
    expect((await doc()).logins.x?.cred.roles).toEqual(["main"]);
    expect(m1.errors).toEqual([]);
  });

  it("1b. also when the first put gave the role", async () => {
    const { m1, doc } = await world();
    const before = await read(m1);
    await m1.put("x", { ...before, password: "new", roles: ["main"] });
    await m1.put("x", { ...before, roles: ["main"] });
    expect((await doc()).logins.x?.cred).toEqual(pw("old"));
  });

  it("1c. what another process did too is no undo: the new password stays", async () => {
    const { m1, m2, doc, later } = await world({ x: pw("old", { recoveryCodes: ["1", "2"] }) });
    const before = await read(m1);
    await m1.put("x", { ...before, password: "new" });
    await m2.put("x", { ...(await read(m2)), recoveryCodes: ["2"] });
    later();
    await m1.get("x");
    await m1.put("x", { ...before, recoveryCodes: ["2"] });
    expect((await doc()).logins.x?.cred).toEqual(pw("new", { recoveryCodes: ["2"] }));
  });

  it("2. an undo of a username change never mixes two accounts", async () => {
    const { m1, m2, doc } = await world();
    const before = await read(m1);
    await m1.put("x", { ...before, username: "second", password: "2" });
    await m2.put("x", { ...(await read(m2)), tryingPassword: "for-second" });
    await m1.put("x", before);
    expect((await doc()).logins.x?.cred).toEqual({
      username: "second",
      password: "2",
      tryingPassword: "for-second",
    });
    expect(m1.errors.map((e) => e.err)).toEqual([expect.any(MovedOn)]);
  });

  it("3. a put that could not be kept throws, and repeated it lands", async () => {
    const { m1, password } = await world();
    const cred = await read(m1);
    m1.file.full = true;
    await expect(m1.put("x", { ...cred, password: "new" })).rejects.toThrow("ENOSPC");
    expect(await password()).toBe("old");
    m1.file.full = false;
    await m1.put("x", { ...cred, password: "new" });
    expect(await password()).toBe("new");
    expect((await read(m1)).password).toBe("new");
  });

  it("4. two machines that make new recovery codes: no list holds both, a person picks", async () => {
    const { m1, m2, doc } = await world({ x: pw("p", { recoveryCodes: ["1", "2"] }) });
    const [a, b] = [await read(m1), await read(m2)];
    await m1.put("x", { ...a, recoveryCodes: ["a1", "a2"] });
    await m2.put("x", { ...b, recoveryCodes: ["b1", "b2"] });
    expect((await doc()).logins.x?.cred.recoveryCodes).toEqual(["a1", "a2"]);
    expect((await read(m2)).recoveryCodes).toEqual(["b1", "b2"]);
    expect(m2.errors.at(-1)?.err).toBeInstanceOf(LoginClash);
    expect(m2.status().waiting).toMatchObject([{ sites: ["x"], clash: true }]);
  });

  it("4b. used up here, made new there: the new set stays whole", async () => {
    const { m1, m2, doc } = await world({ x: pw("p", { recoveryCodes: ["1", "2"] }) });
    const [a, b] = [await read(m1), await read(m2)];
    await m1.put("x", { ...a, recoveryCodes: ["a1", "a2"] });
    await m2.put("x", { ...b, recoveryCodes: ["2"] });
    expect((await doc()).logins.x?.cred.recoveryCodes).toEqual(["a1", "a2"]);
    expect(m2.errors).toEqual([]);
  });
});

describe("failures by hand", () => {
  it("killed after the log write: the next save sends it", async () => {
    const w = await world({ x: pw("old"), y: pw("y") });
    w.net = "down";
    await w.m1.put("x", { ...(await read(w.m1)), password: "new" });
    w.net = "ok";
    const next = w.m1.open(); // another process
    await next.put("y", { ...(await read(next, "y")), password: "y2" });
    expect(await w.password()).toBe("new");
    expect(next.status().waiting).toEqual([]);
  });

  it("killed after the PUT, or its answer lost: the id in the history settles it", async () => {
    const w = await world();
    const cred = await read(w.m1);
    w.net = "lost";
    await w.m1.put("x", { ...cred, password: "new" });
    expect(await w.password()).toBe("new");
    expect(w.m1.status().waiting).toHaveLength(1); // unknown is not failed
    w.net = "ok";
    const other = await read(w.m2);
    expect(other.password).toBe("new");
    await w.m2.put("x", { ...other, password: "newer" });
    expect(await w.run(w.m1.share())).toEqual(["x"]);
    expect(w.m1.status().waiting).toEqual([]);
    expect(await w.password()).toBe("newer");
    expect((await w.doc()).history.x).toHaveLength(3);
  });

  it("the same put twice changes it once", async () => {
    const { m1, doc } = await world();
    const cred = await read(m1);
    await m1.put("x", { ...cred, password: "new" });
    await m1.put("x", { ...cred, password: "new" });
    expect((await doc()).history.x).toHaveLength(2);
  });

  it("S3 down for an hour: reads here, writes wait", async () => {
    const w = await world();
    await w.m1.get("x");
    w.net = "down";
    w.later();
    const cred = await read(w.m1);
    await w.m1.put("x", { ...cred, password: "new" });
    expect((await read(w.m1)).password).toBe("new");
    expect(w.m1.status().waiting).toEqual([
      { sites: ["x"], at: "2026-01-01T00:00:00.000Z", clash: false },
    ]);
    const asked = w.calls;
    await Promise.all(Array.from({ length: 50 }, () => w.m1.get("x")));
    expect(w.calls).toBe(asked); // 30 s of quiet
    w.net = "ok";
    expect(await w.m1.share()).toEqual(["x"]);
    expect(await w.password()).toBe("new");
  });

  it("S3 never answers: a read waits 3 s once, a save 10 s at most", async () => {
    const w = await world();
    w.later();
    w.net = "hang";
    let t = w.elapsed;
    const cred = await w.run(read(w.m1));
    expect(w.elapsed - t).toBe(3_000);
    t = w.elapsed;
    await w.run(read(w.m1));
    expect(w.elapsed - t).toBe(0);
    await w.run(w.m1.put("x", { ...cred, password: "new" }));
    expect(w.elapsed - t).toBeLessThanOrEqual(10_000);
    expect(w.m1.errors.at(-1)?.err.message).toMatch(/no answer from S3/);
    expect(w.m1.status().waiting).toHaveLength(1);
  });

  it("two machines, one login, different fields: both land", async () => {
    const { m1, m2, doc } = await world();
    const [a, b] = [await read(m1), await read(m2)];
    await m1.put("x", { ...a, password: "new" });
    await m2.put("x", { ...b, codesInbox: "in@x.io" });
    expect((await doc()).logins.x?.cred).toMatchObject({ password: "new", codesInbox: "in@x.io" });
  });

  it("two machines, one field: a clash, then `share` or `take`", async () => {
    for (const pick of ["share", "take"] as const) {
      const { m1, m2, password, doc } = await world({ x: pw("old"), y: pw("y") });
      const [a, b] = [await read(m1), await read(m2)];
      await m1.put("x", { ...a, password: "one" });
      await m2.put("x", { ...b, password: "two" });
      expect(await password()).toBe("one");
      expect((await read(m2)).password).toBe("two");
      expect(await m2.share()).toEqual([]); // sharing all does not pick for a person
      expect(await m2.take()).toEqual({ written: ["y"], kept: ["x"] });
      await m2.put("y", { ...(await read(m2, "y")), password: "y2" }); // other sites go on
      expect(await password("y")).toBe("y2");
      if (pick === "share") expect(await m2.share({ sites: ["x"] })).toEqual(["x"]);
      else
        expect(await m2.take({ sites: ["x"], overwrite: true })).toEqual({
          written: ["x"],
          kept: [],
        });
      const [won, lost] = pick === "share" ? ["two", "one"] : ["one", "two"];
      expect(await password()).toBe(won);
      expect((await read(m2)).password).toBe(won);
      expect((await doc()).history.x?.map((h) => h.cred?.password)).toContain(lost);
      expect(m2.status().waiting).toEqual([]);
    }
  });

  it("a Mac wakes after a week: its old password never lands over a newer one", async () => {
    const w = await world();
    const cred = await read(w.m1);
    w.net = "down";
    await w.m1.put("x", { ...cred, password: "a week old" });
    w.net = "ok";
    for (const p of ["2", "3"]) await w.m2.put("x", { ...(await read(w.m2)), password: p });
    await w.m1.open().share();
    expect(await w.password()).toBe("3");
    expect(w.m1.status().waiting).toMatchObject([{ clash: true }]);
  });

  it("a clock that jumps changes no login", async () => {
    const w = await world();
    w.now -= 400 * 86_400_000;
    await w.m1.put("x", { ...(await read(w.m1)), password: "new" });
    w.now += 900 * 86_400_000;
    await w.m2.put("x", { ...(await read(w.m2)), password: "newer" });
    expect((await w.doc()).history.x?.map((h) => h.cred?.password)).toEqual([
      "old",
      "new",
      "newer",
    ]);
  });

  it("the object is deleted: refused, reads go on, a rollback brings it back", async () => {
    const w = await world();
    await w.m1.put("x", { ...(await read(w.m1)), password: "new" });
    w.s3.drop();
    w.later();
    expect((await read(w.m1)).password).toBe("new");
    expect(w.m1.errors.at(-1)?.err).toMatchObject({ reason: "missing" });
    await w.m1.put("x", { ...(await read(w.m1)), password: "newer" });
    expect(await w.s3.read()).toBe("missing"); // never made again by a put
    const [last] = await w.m1.fileVersions();
    expect(await w.m1.rollback(last?.id ?? "")).toEqual({ changes: [], written: false });
    expect((await w.m1.rollback(last?.id ?? "", { yes: true })).written).toBe(true);
    expect((await w.doc()).version).toBe(3);
    await w.m1.share();
    expect(await w.password()).toBe("newer");
  });

  it.each([
    [
      "cannot be read",
      (w: { s3: LoginRemote }, etag: string) => w.s3.write(gzipSync("{"), { ifMatch: etag }),
      "unreadable",
    ],
    [
      "is older",
      async (w: { s3: LoginRemote }, etag: string) => {
        const first = (await w.s3.versions()).at(-1);
        return w.s3.write(await w.s3.readVersion(first?.id ?? ""), { ifMatch: etag });
      },
      "older",
    ],
  ])("the object %s: refused, never written over by a put", async (_n, damage, reason) => {
    const w = await world();
    await w.m1.put("x", { ...(await read(w.m1)), password: "new" });
    const got = await w.s3.read();
    if (typeof got === "string") throw new Error();
    const bad = await damage(w, got.etag);
    w.later();
    const cred = await read(w.m1);
    expect(cred.password).toBe("new");
    await w.m1.put("x", { ...cred, password: "newer" });
    expect(await w.s3.read(bad)).toBe("same");
    expect(w.m1.errors.map((e) => (e.err as DocumentRefused).reason)).toEqual([reason, reason]);
    const good = (await w.s3.versions())[1];
    await w.m1.rollback(good?.id ?? "", { yes: true });
    await w.m1.share();
    expect((await w.doc()).version).toBeGreaterThan(2);
    expect(await w.password()).toBe("newer");
  });

  it("a newer format: read, never written", async () => {
    const w = await world();
    const doc = { ...(await w.doc()), format: 2, version: 9, extra: 1 };
    const got = await w.s3.read();
    if (typeof got === "string") throw new Error();
    const etag = await w.s3.write(pack(doc), { ifMatch: got.etag });
    w.later();
    const cred = await read(w.m1);
    expect(w.m1.status().version).toBe(9);
    await w.m1.put("x", { ...cred, password: "new" });
    expect(await w.s3.read(etag)).toBe("same");
    expect(w.m1.errors.at(-1)?.err).toMatchObject({ reason: "newer" });
    expect(w.m1.status().waiting).toHaveLength(1);
  });

  it("the local file is damaged: reported, never written over, and no value in the message", async () => {
    const w = await world();
    const path = join(mkdtempSync(join(tmpdir(), "cv-vault-")), "v.json");
    const cipher = aesGcmCipher(Buffer.alloc(32, 7));
    const m = w.machine("m3", { cipher }, loginFile(path, cipher) as never);
    await m.get("x");
    const [one] = readdirSync(path);
    expect(readFileSync(join(path, one ?? ""), "utf8")).not.toContain("old");
    expect(statSync(path).mode & 0o777).toBe(0o700);
    expect(statSync(join(path, one ?? "")).mode & 0o777).toBe(0o600);
    const bad = join(path, "000000000002");
    writeFileSync(bad, "hunter2");
    await expect(m.open().get("x")).rejects.toThrow(/cannot be read/);
    const err = await m
      .open()
      .put("x", pw("new"))
      .catch((e) => e);
    expect(inspect(err)).not.toContain("hunter2");
    expect(readFileSync(bad, "utf8")).toBe("hunter2");
    expect(readdirSync(path)).toHaveLength(2);
  });
});

describe("a change of several logins", () => {
  it("a rename lands whole, or waits whole", async () => {
    const { m1, m2, doc } = await world({ x: pw("old", { roles: ["main"] }), y: pw("y") });
    const cred = await read(m1);
    await m1.change([
      { site: "z", cred },
      { site: "x", cred: null },
    ]);
    let now = await doc();
    expect(Object.keys(now.logins)).toEqual(["y", "z"]);
    expect(now.version).toBe(2);
    const [y, z] = [await read(m2, "y"), await read(m2, "z")];
    await m1.put("y", { ...(await read(m1, "y")), password: "y2" });
    await m2.change([
      { site: "z", cred: { ...z, password: "z2" } },
      { site: "y", cred: { ...y, password: "y3" } },
    ]);
    now = await doc();
    expect([now.logins.y?.cred.password, now.logins.z?.cred.password]).toEqual(["y2", "old"]);
    expect(m2.status().waiting).toMatchObject([{ sites: ["z", "y"], clash: true }]);
    await m2.share({ sites: ["y"] });
    now = await doc();
    expect([now.logins.y?.cred.password, now.logins.z?.cred.password]).toEqual(["y3", "z2"]);
  });

  it("undo puts all of them back, or none when one moved on", async () => {
    const { m1, m2, doc } = await world({ x: pw("x1"), y: pw("y1") });
    const change = async () =>
      m1.change([
        { site: "x", cred: { ...(await read(m1, "x")), password: "x2" } },
        { site: "y", cred: null },
        { site: "z", cred: pw("z") },
      ]);
    const first = await change();
    expect(first.before).toMatchObject({ x: { password: "x1" }, y: { password: "y1" }, z: null });
    await m1.undo(first);
    const back = await doc();
    expect(Object.fromEntries(Object.entries(back.logins).map(([s, h]) => [s, h.cred]))).toEqual({
      x: pw("x1"),
      y: pw("y1"),
    });
    const second = await change();
    await m2.put("x", { ...(await read(m2)), password: "x3" });
    await expect(m1.undo(second)).rejects.toThrow(MovedOn);
    expect(Object.keys((await doc()).logins).sort()).toEqual(["x", "z"]);
    expect(m1.status().waiting).toEqual([]);
  });

  it("undo of an edit that waits or clashes takes it out", async () => {
    const w = await world();
    const cred = await read(w.m1);
    await w.m2.put("x", { ...(await read(w.m2)), password: "theirs" });
    await w.m1.put("x", { ...cred, password: "mine" });
    expect(w.m1.status().waiting).toMatchObject([{ clash: true }]);
    await w.m1.put("x", cred);
    expect(w.m1.status().waiting).toEqual([]);
    expect((await read(w.m1)).password).toBe("theirs");
    expect((await w.doc()).history.x?.map((h) => h.cred?.password)).toEqual([
      "old",
      "theirs",
      "mine",
      "theirs",
    ]);
  });
});

describe("what a put changes", () => {
  it("only what its caller changed, whatever landed since the read", async () => {
    const { m1, m2, doc } = await world();
    const stale = await read(m1);
    await m2.put("x", { ...(await read(m2)), password: "new" });
    await m1.put("x", { ...stale, codesInbox: "in@x.io" });
    expect((await doc()).logins.x?.cred).toMatchObject({ password: "new", codesInbox: "in@x.io" });
  });

  it("several puts from one read raise no clash, and a repeat brings nothing back", async () => {
    const { m1, doc } = await world({ x: pw("1", { recoveryCodes: ["a", "b"] }) });
    const cred = await read(m1);
    await m1.put("x", { ...cred, password: "2" });
    await m1.put("x", { ...cred, password: "3" });
    await m1.put("x", { ...cred, roles: ["main"] });
    await m1.put("x", { ...cred, roles: ["alt"] });
    await m1.put("x", { ...cred, roles: ["alt"] });
    await m1.put("x", { ...cred, recoveryCodes: ["c", "d"] });
    await m1.put("x", { ...cred, recoveryCodes: ["b"] }); // the old `a` was used: no code of the new set
    expect((await doc()).logins.x?.cred).toEqual(
      pw("3", { roles: ["main", "alt"], recoveryCodes: ["c", "d"] }),
    );
    expect(m1.errors).toEqual([]);
  });

  it("typed in, or read from another site: `replace` says the whole login", async () => {
    const { m1, doc } = await world({
      x: pw("x", { roles: ["main"] }),
      y: pw("y", { url: "https://y.io" }),
    });
    const fromX = { ...(await read(m1)), roles: [] };
    await expect(m1.put("y", fromX)).rejects.toThrow(ReadFirst);
    await expect(m1.change([{ site: "y", cred: fromX }])).rejects.toThrow(ReadFirst);
    expect((await doc()).logins.y?.cred.password).toBe("y");
    await m1.put("y", fromX, { replace: true });
    expect((await doc()).logins.y?.cred).toEqual(pw("x"));
    await m1.put("x", pw("x", { roles: ["main"] })); // as it is there: nothing to lose
    await m1.put("x", pw("typed"), { replace: true });
    expect((await doc()).logins.x?.cred).toEqual(pw("typed"));
  });

  it("fields a newer version added stay, also when an older one writes", async () => {
    const w = await world();
    const doc = await w.doc();
    const got = await w.s3.read();
    if (typeof got === "string") throw new Error();
    const cred = { ...pw("old"), laterField: [1] };
    const next = { ...doc, version: 2, laterKey: "k", logins: { x: { cred, edit: "z", more: 1 } } };
    await w.s3.write(pack(next as never), { ifMatch: got.etag });
    w.later();
    await w.m1.put("x", { ...(await read(w.m1)), password: "new" });
    await w.m1.put("x", pw("typed"));
    expect(await w.doc()).toMatchObject({
      laterKey: "k",
      logins: { x: { cred: { password: "typed", laterField: [1] }, more: 1 } },
    });
  });

  it("a login prints no more than its fields", async () => {
    const { m1 } = await world();
    const cred = await read(m1);
    await m1.put("x", { ...cred, password: "new" });
    expect(JSON.parse(JSON.stringify(cred))).toEqual(
      pw("old", { recoveryCodes: [], passkeys: [] }),
    );
    expect(inspect(cred, { depth: 9 })).not.toContain("new");
  });
});

describe("an old login never comes back over a newer one", () => {
  const newPassword = async (
    w: Awaited<ReturnType<typeof world>>,
    password: string,
    site = "x",
  ) => {
    w.later();
    await w.m2.put(site, { ...(await read(w.m2, site)), password });
    w.later();
  };

  it("a clash on one field holds back only that field, and `share` sends only that field", async () => {
    const w = await world();
    const [a, b] = [await read(w.m1), await read(w.m2)];
    await w.m2.put("x", { ...b, codesInbox: "b@x.io" });
    await w.m1.put("x", { ...a, codesInbox: "a@x.io" });
    await newPassword(w, "new");
    expect(await read(w.m1)).toMatchObject({ password: "new", codesInbox: "a@x.io" });
    expect(await w.m1.share({ sites: ["x"] })).toEqual(["x"]);
    expect((await w.doc()).logins.x?.cred).toEqual(pw("new", { codesInbox: "a@x.io" }));
  });

  it("a rename with a login read before the newer password: a clash, the newer one stays", async () => {
    for (const how of ["change", "put and remove"]) {
      const w = await world({ x: pw("old"), y: pw("y") });
      const cred = await read(w.m1);
      await newPassword(w, "new");
      await w.m1.get("y"); // the copy here is of now
      if (how === "change")
        await w.m1.change([
          { site: "z", cred },
          { site: "x", cred: null },
        ]);
      else {
        await w.m1.put("z", cred);
        await w.m1.remove("x");
      }
      expect(await w.password()).toBe("new");
      expect(w.m1.errors.map((e) => e.err)).toEqual([expect.any(LoginClash)]);
      expect(await w.password("z")).toBe(how === "change" ? undefined : "old");
    }
  });

  it("a read by this process between two tries of a change does not change what it was made on", async () => {
    const w = await world({ x: pw("old"), y: pw("y") });
    const file = memoryFile();
    const { change } = file;
    let between: (() => Promise<unknown>) | undefined;
    // As the file on disk: when another process wins, the change is worked out again.
    file.change = async (next) => {
      const hook = between;
      between = undefined;
      if (hook) {
        next(file.now);
        await hook();
      }
      return change(next);
    };
    const m = w.machine("m3", {}, file);

    const cred = await read(m);
    await newPassword(w, "new");
    await m.get("y"); // the copy here is of now
    between = () => m.get("x");
    await m.change([
      { site: "z", cred },
      { site: "x", cred: null },
    ]);
    expect(await w.password()).toBe("new");
    expect(m.errors.map((e) => e.err)).toEqual([expect.any(LoginClash)]);

    await m.put("n", pw("one"));
    w.later();
    await w.m2.remove("n");
    w.later();
    await m.list();
    between = async () => {
      await m.get("n");
    };
    await expect(m.put("n", pw("one", { via: "google" }))).rejects.toThrow(ReadFirst);
    expect(await w.password("n")).toBeUndefined();
  });

  it("a removal is of the copy its caller holds: beside the put, or after a rotation from the same read", async () => {
    const ways: Record<
      string,
      (
        m: CredentialStore & Pick<Awaited<ReturnType<typeof world>>["m1"], "change" | "remove">,
      ) => Promise<() => Promise<unknown>>
    > = {
      "side by side": async (m) => {
        const cred = await read(m);
        return () => Promise.all([m.put("z", cred), m.remove("x")]);
      },
      "a read of the old site beside the put": async (m) => {
        const cred = await read(m);
        return async () => {
          await Promise.all([m.put("z", cred), m.get("x")]);
          await m.get("x"); // also after it
          await m.remove("x");
        };
      },
      "a merge that says what it read": async (m) => {
        const cred = await read(m);
        return () =>
          m.change([
            { site: "z", cred: pw(cred.password ?? "") },
            { site: "x", cred: null, was: cred },
          ]);
      },
    };
    for (const [name, way] of Object.entries(ways)) {
      const w = await world();
      const go = await way(w.m1);
      await newPassword(w, "new");
      w.later();
      await w.m1.list();
      await go();
      expect(await w.password(), name).toBe("new");
      expect(w.m1.errors[0]?.err, name).toBeInstanceOf(LoginClash);
    }
    for (const how of ["change", "put and remove", "side by side"]) {
      const w = await world();
      const cred = await read(w.m1);
      const rename = () =>
        w.m1.change([
          { site: "z", cred },
          { site: "x", cred: null },
        ]);
      const rotate = w.m1.put("x", { ...cred, password: "new" });
      if (how !== "side by side") await rotate;
      if (how === "put and remove") {
        await w.m1.put("z", cred);
        await w.m1.remove("x");
      } else await rename();
      await rotate;
      expect(await w.password(), how).toBe("new");
      expect(w.m1.errors[0]?.err, how).toBeInstanceOf(LoginClash);
    }
    // The copy with the new password in it may go.
    const w = await world();
    const cred = { ...(await read(w.m1)), password: "new" };
    await w.m1.put("x", cred);
    await w.m1.change([
      { site: "z", cred },
      { site: "x", cred: null },
    ]);
    expect(await w.password()).toBeUndefined();
    expect(await w.password("z")).toBe("new");
  });

  it("another caller's copy of the same login does not vouch for an older one", async () => {
    const w = await world({ x: pw("old"), taken: pw("t") });
    const cred = await read(w.m1);
    await newPassword(w, "new");
    w.later();
    await w.m1.put("z", cred);
    const newer = await read(w.m1);
    await expect(w.m1.put("taken", newer)).rejects.toThrow(ReadFirst);
    await w.m1.put("w", newer);
    await w.m1.remove("x");
    expect(w.m1.errors[0]?.err).toBeInstanceOf(LoginClash);
    expect(await w.password()).toBe("new");
  });

  it("`was` counts as it is given, and so does the copy that the same change moves", async () => {
    for (const how of ["edited", "typed", "moved"]) {
      const w = await world();
      const cred = await read(w.m1);
      await newPassword(w, "new");
      w.later();
      const newer = await read(w.m1);
      const was = { edited: { ...newer, password: "old" }, typed: pw("old"), moved: newer }[how];
      await w.m1.change([
        ...(how === "moved" ? [{ site: "z", cred }] : []),
        { site: "x", cred: null, was: was as CredentialInput },
      ]);
      expect(w.m1.errors[0]?.err, how).toBeInstanceOf(LoginClash);
      expect(await w.password(), how).toBe("new");
    }
  });

  it("`take` and `undo` do not make an old copy good: renamed elsewhere, it stays out", async () => {
    for (const how of ["take", "undo"]) {
      const w = await world({ y: pw("y") });
      await w.m1.put("x", pw("old"));
      if (how === "take") await w.m1.take();
      else
        await w.m1.undo(
          await w.m1.change([{ site: "x", cred: { ...(await read(w.m1)), url: "https://y.io" } }]),
        );
      w.later();
      const theirs = await read(w.m2);
      await w.m2.change([
        { site: "z", cred: { ...theirs, password: "new" } },
        { site: "x", cred: null, was: theirs },
      ]);
      w.later();
      await w.m1.list();
      await expect(w.m1.put("x", pw("old", { url: "https://x.io" })), how).rejects.toThrow(
        ReadFirst,
      );
      expect(await w.password(), how).toBeUndefined();
    }
  });

  it("two fields dropped that together leave no login: `share` refuses that one, others go", async () => {
    const w = await world({ x: pw("p", { via: "google" }), k: pw("1") });
    const [x, k] = [await read(w.m1), await read(w.m1, "k")];
    const { password: _p, ...noPassword } = await read(w.m2);
    await w.m2.put("x", noPassword);
    await w.m2.put("k", { ...(await read(w.m2, "k")), password: "2" });
    const { via: _v, ...noVia } = x;
    await w.m1.put("x", noVia);
    await w.m1.put("k", { ...k, password: "3" });
    expect(await w.m1.share({ sites: ["x", "k"] })).toEqual(["k"]);
    expect(await w.password("k")).toBe("3");
    expect(await w.password()).toBeUndefined();
  });

  it("a new `via` beside a password: `share` brings no old password back", async () => {
    const w = await world();
    const cred = await read(w.m1);
    await w.m2.put("x", { ...(await read(w.m2)), username: "u2", password: "new" });
    await w.m1.put("x", { ...cred, via: "google" });
    expect(await w.m1.share({ sites: ["x"] })).toEqual([]);
    expect(await w.password()).toBe("new");
  });

  it("a login that a read found gone: only a new one may come, not the one this process once put", async () => {
    const w = await world({ y: pw("y") });
    await w.m1.put("x", pw("one"));
    await w.m2.remove("x");
    w.later();
    expect(await w.m1.get("x")).toBeNull();
    // The read may be another caller's: the copy that was put before stays out.
    await expect(w.m1.put("x", pw("one"))).rejects.toThrow(ReadFirst);
    await expect(w.m1.put("x", pw("one", { url: "https://x.io" }))).rejects.toThrow(ReadFirst);
    await w.m1.put("x", pw("two"));
    expect(await w.password()).toBe("two");
  });

  it("a new username alone: `share` sends no password along", async () => {
    const w = await world();
    const cred = await read(w.m1);
    await w.m2.put("x", { ...(await read(w.m2)), password: "new" }); // m1 checked a moment ago
    await w.m1.put("x", { ...cred, username: "u2" });
    expect(w.m1.errors.map((e) => e.err)).toEqual([expect.any(LoginClash)]);
    expect(await read(w.m1)).toMatchObject({ username: "u2", password: "new" });
    expect(await w.m1.share({ sites: ["x"] })).toEqual(["x"]);
    expect((await w.doc()).logins.x?.cred).toEqual(pw("new", { username: "u2" }));
  });

  it("`share` never removes a newer login: refused until `take` gives the rename up", async () => {
    for (const site of ["x", "z"]) {
      const w = await world();
      const cred = await read(w.m1);
      await newPassword(w, "new");
      await w.m1.change([
        { site: "z", cred },
        { site: "x", cred: null },
      ]);
      w.m1.errors.length = 0;
      expect(await w.m1.share({ sites: [site] })).toEqual([]);
      expect(w.m1.errors.map((e) => e.err)).toMatchObject([{ outdated: true, sites: ["z", "x"] }]);
      expect(w.m1.errors[0]?.err.message).toMatch(/take the other, then make the change .* again/);
      expect(w.m1.status().waiting).toMatchObject([{ clash: true }]);
      expect([await w.password(), await w.password("z")]).toEqual(["new", undefined]);
      await w.m1.take({ sites: [site], overwrite: true });
      expect(w.m1.status().waiting).toEqual([]);
      await w.m1.change([
        { site: "z", cred: await read(w.m1) },
        { site: "x", cred: null },
      ]);
      expect([await w.password(), await w.password("z")]).toEqual([undefined, "new"]);
    }
  });

  it("`share` of another field makes no old password current when the account changed or went", async () => {
    for (const gone of [false, true]) {
      const w = await world();
      const cred = await read(w.m1);
      if (gone) await w.m2.remove("x");
      else await w.m2.put("x", { ...(await read(w.m2)), username: "u2", password: "new" });
      w.later();
      await w.m1.put("x", { ...cred, codesInbox: "in@x.io" });
      expect(await w.m1.share({ sites: ["x"] })).toEqual([]);
      expect(w.m1.errors.at(-1)?.err).toMatchObject({ outdated: true });
      expect(await w.password()).toBe(gone ? undefined : "new");
      await w.m1.take({ sites: ["x"], overwrite: true });
      expect(w.m1.status().waiting).toEqual([]);
    }
  });

  it("the login of before put again, over a newer one or one that is gone: `ReadFirst`", async () => {
    const w = await world({});
    const typed = pw("typed");
    await w.m1.put("x", typed);
    await w.m1.put("x", typed); // still so: nothing to say
    await newPassword(w, "new");
    await expect(w.m1.put("x", typed)).rejects.toThrow(ReadFirst);
    expect(await w.password()).toBe("new");
    await w.m2.change([
      { site: "z", cred: await read(w.m2) },
      { site: "x", cred: null },
    ]);
    w.later();
    const madeAt = "2026-01-01T00:00:00.000Z";
    for (const cred of [typed, { ...typed, madeAt }])
      await expect(w.m1.put("x", cred)).rejects.toMatchObject({ name: "ReadFirst", gone: true });
    expect([await w.password(), await w.password("z")]).toEqual([undefined, "new"]);
    await w.m1.put("x", typed, { replace: true });
    expect(await w.password()).toBe("typed");
    // Removed here, it is not one that went.
    await w.m1.remove("x");
    await w.m1.put("x", typed);
    expect(await w.password()).toBe("typed");
  });

  it("a login put on another site too, then read again: a removal of a newer one asks first", async () => {
    const w = await world();
    await w.m1.put("fork", await read(w.m1));
    await newPassword(w, "new");
    await w.m1.get("x");
    // That read can be another caller's, so it does not say that this removal is of the newer one.
    await w.m1.remove("x");
    expect(w.m1.errors.map((e) => e.err)).toEqual([expect.any(LoginClash)]);
    expect(await w.password()).toBe("new");
    await w.m1.take({ sites: ["x"], overwrite: true });
    await w.m1.change([{ site: "x", cred: null, was: await read(w.m1) }]);
    expect(await w.password()).toBeUndefined();
  });

  it("a removal alone is of the login that is there now", async () => {
    const w = await world();
    await w.m1.get("x");
    await newPassword(w, "new");
    expect(await w.m1.remove("x")).toBe(true);
    expect(w.m1.errors).toEqual([]);
    expect((await w.doc()).logins).toEqual({});
  });

  it("a sign-up that puts its login again changes only what is new in it", async () => {
    const w = await world({});
    const made = pw("minted");
    await w.m1.put("x", made);
    await newPassword(w, "new");
    const madeAt = "2026-01-01T00:00:00.000Z";
    await w.m1.put("x", { ...made, madeAt });
    expect((await w.doc()).logins.x?.cred).toEqual(pw("new", { madeAt }));
    // A copy through JSON holds a password that is old by now.
    const copy = JSON.parse(JSON.stringify(await read(w.m1)));
    await newPassword(w, "newer");
    await w.m1.get("x");
    await expect(w.m1.put("x", { ...copy, codesInbox: "in@x.io" })).rejects.toThrow(ReadFirst);
    expect(await w.password()).toBe("newer");
    expect(w.m1.status().waiting).toEqual([]);
  });

  it("a login read by nobody here is not put over one that is there", async () => {
    const w = await world();
    const copy = JSON.parse(JSON.stringify(await read(w.m1)));
    await newPassword(w, "new");
    await expect(w.m1.put("x", { ...copy, codesInbox: "in@x.io" })).rejects.toThrow(ReadFirst);
    expect(await w.password()).toBe("new");
    expect(w.m1.status().waiting).toEqual([]);
    // Also when this machine never saw it before.
    await w.m2.put("y", pw("y"));
    w.later();
    await expect(w.m1.put("y", pw("other"))).rejects.toThrow(ReadFirst);
    // Nor an older copy over what this process put itself.
    const before = JSON.parse(JSON.stringify(await read(w.m2)));
    await w.m2.put("x", { ...(await read(w.m2)), password: "newer" });
    await expect(w.m2.put("x", { ...before, codesInbox: "in@x.io" })).rejects.toThrow(ReadFirst);
    expect(await w.password()).toBe("newer");
    // Also a code of a set that is gone, from a copy that used one of them since.
    const codes = async (recoveryCodes: string[]) =>
      w.m2.put("x", { ...(await read(w.m2)), recoveryCodes });
    await codes(["a1", "a2"]);
    const { password: _p, ...late } = JSON.parse(JSON.stringify(await read(w.m2)));
    await codes(["b1", "b2"]);
    await expect(
      w.m2.put("x", { ...late, password: "newer", recoveryCodes: ["a2"] }),
    ).rejects.toThrow(ReadFirst);
    // An undone put is no put to go on from.
    const done = await w.m1.change([{ site: "z", cred: pw("z") }]);
    await w.m1.undo(done);
    await w.m1.put("z", pw("z"));
    expect(await w.password("z")).toBe("z");
  });

  it("two processes that used one passkey: the higher count, no clash", async () => {
    const key = (signCount: number) => [
      { rpId: "x", credentialId: "k", privateKey: "s", signCount, isResidentCredential: true },
    ];
    const w = await world({ x: pw("p", { passkeys: key(5) }) });
    const other = w.m1.open();
    const [a, b] = [await read(w.m1), await read(other)];
    await w.m1.put("x", { ...a, passkeys: key(7) });
    await other.put("x", { ...b, passkeys: key(6) });
    expect((await w.doc()).logins.x?.cred.passkeys).toEqual(key(7));
    expect(w.m1.errors).toEqual([]);
  });
});

describe("more saves of one login than its history keeps", () => {
  it("130 puts from one read, and one from a read 100 saves ago", async () => {
    const { m1, m2, machine, password, later } = await world();
    const m3 = machine("m3");
    const [cred, old, held] = [await read(m1), await read(m2), await read(m3)];
    for (let i = 1; i <= 130; i++) await m1.put("x", { ...cred, tryingPassword: `t${i}` });
    later();
    await m2.get("x"); // the copy there is of now, the login in hand is not
    await m2.put("x", { ...old, password: "new" });
    expect(await password()).toBe("new");
    await m3.put("x", { ...held, codesInbox: "in@x.io" }); // and nothing read there since
    expect([...m1.errors, ...m2.errors, ...m3.errors]).toEqual([]);
    expect(await password()).toBe("new");
  });

  it("150 offline, then the answer to the save is lost: all landed", async () => {
    const w = await world();
    await w.m1.get("x");
    w.net = "down";
    for (let i = 1; i <= 150; i++)
      await w.m1.put("x", { ...(await read(w.m1)), password: `p${i}` });
    w.net = "lost";
    await w.m1.share();
    w.net = "ok";
    expect(await w.m1.share({ sites: ["x"] })).toEqual(["x"]);
    expect(w.m1.status().waiting).toEqual([]);
    expect(await w.password()).toBe("p150");
    expect((await w.doc()).version).toBe(2); // sent once
  });
});

describe("history, canaries, the alert", () => {
  it("never read here and S3 gives nothing: an error, not `no login`", async () => {
    const w = await world();
    w.net = "down";
    const m = w.machine("new");
    for (const ask of [
      () => m.get("x"),
      () => m.list(),
      () => m.remove("x"),
      () => m.versions("x"),
    ])
      await expect(ask()).rejects.toThrow(NeverRead);
    await m.put("y", pw("y")); // safe here all the same
    expect((await read(m, "y")).password).toBe("y");
    w.net = "ok";
    w.later(30_001);
    expect((await m.list()).sort()).toEqual(["x", "y"]);
  });

  it("restores a kept state, a removed login too", async () => {
    const { m1, password } = await world();
    await m1.put("x", { ...(await read(m1)), password: "new" });
    expect(await m1.remove("x")).toBe(true);
    expect(await m1.remove("x")).toBe(false);
    expect(await m1.get("x")).toBeNull();
    expect(await m1.versions("x")).toMatchObject([
      { version: 1, changed: ["username", "password"] },
      { version: 2, changed: ["password"] },
      { version: 3, removed: true },
    ]);
    await m1.restore("x", 1);
    expect(await password()).toBe("old");
    expect((await m1.version("x", 2))?.password).toBe("new");
    await expect(m1.restore("x", 77)).rejects.toThrow("no version 77");
  });

  it("rolls the whole file back as a new save", async () => {
    const { m1, doc } = await world({ x: pw("old"), y: pw("y") });
    const [first] = await m1.fileVersions();
    await m1.put("x", { ...(await read(m1)), password: "new" });
    await m1.remove("y");
    await m1.put("z", pw("z"));
    const plan = {
      changes: [
        { site: "x", fields: ["password"] },
        { site: "z", fields: ["removed"] },
        { site: "y", fields: ["username", "password"] },
      ],
    };
    expect(await m1.rollback(first?.id ?? "")).toEqual({ ...plan, written: false });
    expect((await doc()).version).toBe(4);
    expect(await m1.rollback(first?.id ?? "", { yes: true })).toEqual({ ...plan, written: true });
    const now = await doc();
    expect(now.version).toBe(5);
    expect(now.logins.x?.cred.password).toBe("old");
    expect(Object.keys(now.logins).sort()).toEqual(["x", "y"]);
    expect(now.history.x?.map((h) => h.cred?.password)).toEqual(["old", "new", "old"]);
  });

  it("a canary never leaves this machine", async () => {
    const { m1, m2, doc } = await world();
    const cred = { username: "bait", password: "tripwire", canary: true };
    await m1.put("admin", cred);
    await expect(m1.change([{ site: "admin", cred }])).rejects.toThrow(/canary/);
    await m1.share({ sites: ["admin"] });
    expect(await m1.take({ sites: ["admin"], overwrite: true })).toEqual({
      written: [],
      kept: ["admin"],
    });
    expect(await m1.get("admin")).toMatchObject(cred);
    expect((await m1.list()).sort()).toEqual(["admin", "x"]);
    expect(await m2.list()).toEqual(["x"]);
    expect(JSON.stringify(await doc())).not.toContain("tripwire");
    expect(await m1.remove("admin")).toBe(true);
    expect(await m1.list()).toEqual(["x"]);
  });

  it("over the limit it calls once an hour, on all machines together", async () => {
    const w = await world();
    const calls: number[] = [];
    const o = { busyAbove: 3, onBusy: (n: number) => void calls.push(n) };
    const ms = [w.machine("a", o), w.machine("b", o)] as const;
    const save = async (i: number) => {
      const m = ms[i % 2] as (typeof ms)[0];
      w.later();
      await m.put("x", { ...(await read(m)), password: `p${i}` });
    };
    for (let i = 0; i < 8; i++) await save(i);
    expect(calls).toEqual([4]);
    w.now += 3_600_001;
    for (let i = 10; i < 14; i++) await save(i);
    expect(calls).toEqual([4, 4]);
  });

  it("the alert comes also when the answer to its save is lost, and at the highest limit", async () => {
    const w = await world();
    const calls: number[] = [];
    const m = w.machine("a", { busyAbove: 3, onBusy: (n) => void calls.push(n) });
    for (let i = 0; i < 6; i++) {
      w.later(30_001);
      const cred = await read(m);
      w.net = i === 3 ? "lost" : "ok";
      await m.put("x", { ...cred, password: `p${i}` });
      w.net = "ok";
    }
    expect(calls).toEqual([4]);
    const o = { by: "m", now: w.now, busyAbove: 1_000 };
    let doc = await w.doc();
    let alerts = 0;
    for (let i = 0; i < 1_100; i++) {
      const next = stamp(doc, { ...doc, alertedAt: undefined } as never, o);
      if (next.busy) alerts++;
      doc = next.doc;
    }
    expect(alerts).toBeGreaterThan(0);
    expect(() => w.machine("b", { busyAbove: 1_001 })).toThrow(/at most 1000/);
  });

  it("reads of a moment share one check", async () => {
    const w = await world();
    w.later();
    const asked = w.calls;
    await Promise.all(["x", "x", "y"].map((s) => w.m1.get(s)));
    expect(w.calls).toBe(asked + 1);
    w.later();
    await w.m1.get("x");
    expect(w.calls).toBe(asked + 2);
  });

  it("init never replaces a file", async () => {
    const w = await world();
    await expect(w.m2.init({ logins: {} })).rejects.toThrow(/already/);
    const e = await world({});
    e.s3.drop();
    e.net = "lost";
    const m = e.machine("n");
    e.net = "lost";
    await expect(m.init({ logins: { x: pw("1") } })).resolves.toBeUndefined();
  });

  it("the bucket is gone: init starts from the copy here, and never with fewer logins", async () => {
    const w = await world({ x: pw("1"), y: pw("2") });
    const had = await read(w.m2);
    w.net = "down";
    await w.m2.put("x", { ...had, password: "9" });
    w.net = "ok";
    w.s3.drop();
    await expect(w.m1.init({ logins: {} })).rejects.toThrow(/2 logins/);
    await expect(w.m1.init({ logins: { x: pw("1") } })).rejects.toThrow(/\(y\)/);
    expect(await w.s3.read()).toBe("missing");
    await w.m1.init();
    w.later();
    expect((await read(w.m1, "y")).password).toBe("2");
    // another machine's change that waited lands on it, with the history kept
    await w.m2.share();
    expect(await w.password()).toBe("9");
    expect((await w.doc()).history.x).toHaveLength(2);
    expect(w.m2.status().waiting).toEqual([]);
  });
});

describe("processes that share one local file", () => {
  it("5 of them write at once: every edit is kept, then S3 has each once", async () => {
    const dir = mkdtempSync(join(tmpdir(), "cv-vault-"));
    const file = join(dir, "logins");
    const at = (f: string) => JSON.stringify(new URL(f, import.meta.url).pathname);
    const script = `import { vaultCredentials } from ${at("./vault.ts")};
const down = async () => { throw new Error("down"); };
const me = process.argv.at(-1);
const v = vaultCredentials({ file: ${JSON.stringify(file)}, onSharedError() {},
  remote: { read: down, write: down, versions: down, readVersion: down } });
for (let i = 0; i < 12; i++) {
  await v.put(\`own\${me}-\${i}\`, { username: "u", password: "p".repeat(300) });
  const both = (await v.get("both")) ?? { username: "u", password: "p" };
  await v.put("both", { ...both, details: { ...both.details, [\`d\${me}x\${i}\`]: "1" } });
}`;
    const run = (n: number) =>
      new Promise<void>((ok, bad) => {
        const args = ["--import", "tsx", "--input-type=module", "-e", script, String(n)];
        const c = owned(spawn(process.execPath, args, { stdio: "inherit" }));
        c.on("exit", (code) => (code === 0 ? ok() : bad(new Error(`writer ${n} exit ${code}`))));
      });
    const remote = memoryLoginRemote();
    const v = vaultCredentials({ file, remote, onSharedError: (_s, err) => errors.push(err) });
    const errors: unknown[] = [];
    await v.init({ logins: { both: pw("p") } });
    await Promise.all([1, 2, 3, 4, 5].map(run));
    expect(v.status().waiting).toHaveLength(120);
    expect(await v.share()).toHaveLength(61);
    expect(errors).toEqual([]);
    const got = await remote.read();
    const doc = typeof got === "string" ? null : unpack(got.body);
    expect(Object.keys(doc?.logins.both?.cred.details ?? {})).toHaveLength(60);
    expect(doc?.history.both).toHaveLength(61);
    expect(Object.keys(doc?.logins ?? {})).toHaveLength(61);
  }, 60_000);
});
