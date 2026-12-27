import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inspect } from "node:util";
import { beforeEach, describe, expect, it } from "vitest";
import { fileCredentials, type LocalCredentialStore } from "./credentials.js";
import { type EnvListing, type PutOptions, WouldReplace } from "./env-store.js";
import { type CredentialHistory, memoryCredentialHistory } from "./history.js";
import {
  SharedMoved,
  type SyncOptions,
  syncedCredentials,
  versionsFile,
  type WaitingWrites,
  waitingFile,
} from "./synced.js";

const gate = () => {
  let open = () => {};
  const p = new Promise<void>((r) => {
    open = r;
  });
  return { p, open };
};
const pw = (password: string) => ({ username: "u", password });

/** A shared store that keeps versions and times, as SSM does; `on` runs before each write. */
function sharedStore() {
  const rows = new Map<string, { value: string; version: number; at: number }>();
  let clock = Date.now();
  const s = {
    rows,
    on: async (
      _op: "put" | "land" | "remove" | "read",
      _name: string,
      _value?: string,
    ): Promise<void> => {},
    password: (site: string) => rows.get(`CRED_${site.toUpperCase()}_PASSWORD`)?.value,
  };
  const listing = (name: string): EnvListing => {
    const r = rows.get(name);
    return {
      name,
      updatedAt: new Date(r?.at ?? 0).toISOString(),
      version: r?.version ?? 0,
      expiresAt: null,
    };
  };
  const have = (names: string[]) => names.filter((n) => rows.has(n));
  const store = {
    list: async () => [...rows.keys()].map(listing),
    listNames: async (names: string[]) => {
      await s.on("read", names[0] ?? "");
      return have(names).map(listing);
    },
    getRows: async (names: string[]) =>
      have(names).map((n) => ({ ...listing(n), value: rows.get(n)?.value ?? "" })),
    put: async (name: string, value: string, o: PutOptions = {}) => {
      await s.on("put", name, value);
      if (o.over !== undefined && o.over !== (rows.get(name)?.version ?? 0))
        throw new WouldReplace(name, 0);
      await s.on("land", name, value);
      clock = Math.max(clock + 1, Date.now() + 1);
      rows.set(name, { value, version: (rows.get(name)?.version ?? 0) + 1, at: clock });
    },
    remove: async (name: string) => {
      await s.on("remove", name);
      return rows.delete(name);
    },
  };
  return Object.assign(s, { store });
}

let shared: ReturnType<typeof sharedStore>;
let history: ReturnType<typeof memoryCredentialHistory>;
beforeEach(() => {
  shared = sharedStore();
  history = memoryCredentialHistory();
});

/** One machine; each `open` is another process on its files. */
function machine() {
  const dir = mkdtempSync(join(tmpdir(), "cv-sync-"));
  const paths = {
    creds: join(dir, "c.json"),
    versions: join(dir, "v.json"),
    waiting: join(dir, "w.json"),
  };
  const errors: string[] = [];
  const open = (
    wrap: (l: LocalCredentialStore) => LocalCredentialStore = (l) => l,
    over: Partial<SyncOptions> = {},
  ) =>
    syncedCredentials(wrap(fileCredentials(paths.creds)), shared.store, {
      history,
      versions: versionsFile(paths.versions),
      waiting: waitingFile(paths.waiting),
      onSharedError: (site, err, during) =>
        errors.push(`${site}:${during}:${err instanceof SharedMoved ? "moved" : "failed"}`),
      ...over,
    });
  return {
    dir,
    paths,
    errors,
    open,
    local: async (site: string) => (await fileCredentials(paths.creds).get(site))?.password,
    waits: () => Object.keys(waitingFile(paths.waiting).all()),
  };
}
const refuse = (what: "put" | "remove", when = () => true) => {
  shared.on = async (op) => {
    if (op === what && when()) throw new Error("expired session");
  };
};
const answer = () => {
  shared.on = async () => {};
};

describe("synced credentials", () => {
  /** Two machines that both hold P1; the shared store then goes on as each test says. */
  const pair = async () => {
    const [m, other] = [machine(), machine()];
    await m.open().put("x", pw("P1"));
    await other.open().get("x");
    return [m, other] as const;
  };
  const kept = async (site = "x") =>
    (
      await Promise.all((await history.versions(site)).map((v) => history.get(site, v.version)))
    ).map((c) => c?.password);

  it("a write the shared store refused is not replaced by a read, and goes with the next one", async () => {
    const m = machine();
    await m.open().put("a", pw("old"));
    expect(m.waits()).toEqual([]);
    refuse("put");
    await m.open().put("a", pw("new"));
    expect(m.waits()).toEqual(["a"]);
    expect(readFileSync(m.paths.waiting, "utf8")).not.toContain("new");
    answer();
    expect((await m.open().get("a"))?.password).toBe("new");
    await m.open().put("b", pw("b"));
    expect([shared.password("a"), shared.password("b")]).toEqual(["new", "b"]);
    expect(m.waits()).toEqual([]);
  });

  it("a resend that stalls does not land an old password over a newer write", async () => {
    const m = machine();
    await m.open().put("x", pw("P1"));
    refuse("put");
    await m.open().put("x", pw("P2"));
    const stalled = gate();
    const go = gate();
    shared.on = async (op, _n, value) => {
      if (op === "put" && value === "P2") {
        stalled.open();
        await go.p;
      }
    };
    const resend = m.open().put("y", pw("Y"));
    await stalled.p;
    const newer = m.open().put("x", pw("P3"));
    setTimeout(go.open, 200);
    await Promise.all([resend, newer]);
    expect(shared.password("x")).toBe("P3");
    expect(await m.local("x")).toBe("P3");
    expect((await m.open().get("x"))?.password).toBe("P3");
  });

  it("a write that cannot wait out a stalled send still lands here and stays marked", async () => {
    const m = machine();
    const stalled = gate();
    const go = gate();
    shared.on = async (op, _n, value) => {
      if (op === "put" && value === "P1") {
        stalled.open();
        await go.p;
      }
    };
    const first = m.open().put("x", pw("P1"));
    await stalled.p;
    await m.open().put("x", pw("P2"));
    expect(await m.local("x")).toBe("P2");
    go.open();
    await first;
    // The first one's end does not unmark the second.
    expect(m.waits()).toEqual(["x"]);
    expect((await m.open().get("x"))?.password).toBe("P2");
    expect(await m.open().share()).toEqual(["x"]);
    expect(shared.password("x")).toBe("P2");
  }, 15_000);

  it("a read that is replacing the copy never lands on a write made meanwhile", async () => {
    const [m, other] = await pair();
    await other.open().put("x", pw("P2"));
    const at = gate();
    const go = gate();
    const slow = m.open((l) => ({
      ...l,
      swap: async (...a) => {
        at.open();
        await go.p;
        return l.swap(...a);
      },
    }));
    const read = slow.get("x");
    await at.p;
    const write = m.open().put("x", pw("P3"));
    setTimeout(go.open, 200);
    await Promise.all([read, write]);
    // Written without a look at the other machine's P2: both stay, and it is reported.
    expect([await m.local("x"), m.waits()]).toEqual(["P3", ["x"]]);
    expect([shared.password("x"), m.errors]).toEqual(["P2", ["x:write:moved"]]);
  });

  it("a refused value marks nothing, so another machine's rotation still arrives", async () => {
    const [m, other] = await pair();
    await expect(m.open().put("x", { ...pw("P1"), totpSecret: "123456" })).rejects.toThrow();
    expect(m.waits()).toEqual([]);
    const full = m.open((l) => ({
      ...l,
      swap: async () => Promise.reject(new Error("disk full")),
    }));
    await expect(full.put("x", pw("P9"))).rejects.toThrow(/disk full/);
    expect(m.waits()).toEqual([]);
    await other.open().put("x", pw("P2"));
    expect((await m.open().get("x"))?.password).toBe("P2");
  });

  it("a waiting write another machine wrote over is reported, not sent; both stay", async () => {
    const [m, other] = [machine(), machine()];
    refuse("put");
    await m.open().put("x", pw("mine"));
    answer();
    await other.open().put("x", pw("theirs"));
    const versions = (await history.versions("x")).length;
    for (let i = 0; i < 3; i++) await m.open().put("y", pw(`Y${i}`));
    expect(m.errors.filter((e) => e === "x:write:moved")).toHaveLength(3);
    expect(shared.password("x")).toBe("theirs");
    expect(await m.local("x")).toBe("mine");
    expect(m.waits()).toEqual(["x"]);
    // Asked again and again, it does not fill the history (SSM keeps 100 versions).
    expect(await history.versions("x")).toHaveLength(versions);
    // Asked for by name, this machine's wins, and the other one is still in the history.
    expect(await m.open().share({ sites: ["x"] })).toEqual(["x"]);
    expect(shared.password("x")).toBe("mine");
    expect(m.waits()).toEqual([]);
    const kept = (await history.versions("x")).map((v) => history.get("x", v.version));
    expect((await Promise.all(kept)).map((c) => c?.password)).toContain("theirs");
  });

  it("a push cut off between two fields is finished by the next write, not taken for another machine's", async () => {
    const m = machine();
    await m.open().put("x", { username: "old", password: "P1" });
    shared.on = async (op, name) => {
      if (op === "put" && name.endsWith("_PASSWORD")) throw new Error("killed");
    };
    await m.open().put("x", { username: "new", password: "P2" });
    expect(shared.rows.get("CRED_X_USERNAME")?.value).toBe("new");
    expect(shared.password("x")).toBe("P1");
    answer();
    await m.open().put("y", pw("Y"));
    expect(shared.password("x")).toBe("P2");
    expect(m.waits()).toEqual([]);
  });

  it("a process killed after its push, before the unmark: nothing is sent twice", async () => {
    const m = machine();
    const never: WaitingWrites = { ...waitingFile(m.paths.waiting), settle: async () => {} };
    await m.open(undefined, { waiting: never }).put("x", pw("P1"));
    expect(m.waits()).toEqual(["x"]);
    await m.open().put("y", pw("Y"));
    expect(m.waits()).toEqual([]);
    expect(m.errors).toEqual([]);
  });

  it("another machine that writes right after a push is seen by the next read", async () => {
    const [m, other] = [machine(), machine()];
    const files = waitingFile(m.paths.waiting);
    let once = true;
    const racing: WaitingWrites = {
      ...files,
      settle: async (site, id, base) => {
        await files.settle(site, id, base);
        if (once) {
          once = false;
          await other.open().get("x");
          await other.open().put("x", pw("P2"));
        }
      },
    };
    await m.open(undefined, { waiting: racing }).put("x", pw("P1"));
    expect((await m.open().get("x"))?.password).toBe("P2");
  });

  it("what a read replaces is in the history, even a write no push ever carried", async () => {
    const m = machine();
    await m.open().put("x", pw("P1"));
    // An older version of this code: the write landed here, its push failed, nothing marked it.
    await fileCredentials(m.paths.creds).put("x", pw("P2"));
    await versionsFile(m.paths.versions).set("x", null);
    expect((await m.open().get("x"))?.password).toBe("P1");
    const kept = await Promise.all(
      (await history.versions("x")).map((v) => history.get("x", v.version)),
    );
    expect(kept.map((c) => c?.password)).toEqual(["P1", "P2", "P1"]);
    // The history cannot take it: the read answers the shared copy, the one here stays.
    await fileCredentials(m.paths.creds).put("x", pw("P3"));
    await versionsFile(m.paths.versions).set("x", null);
    const down = { ...history, keep: async () => Promise.reject(new Error("history down")) };
    expect((await m.open(undefined, { history: down }).get("x"))?.password).toBe("P1");
    expect(await m.local("x")).toBe("P3");
  });

  it("one site that always fails does not hold the others back", async () => {
    const m = machine();
    refuse("put");
    for (const s of ["abad", "good", "fine"]) await m.open().put(s, pw(s));
    shared.on = async (op, name) => {
      if (op === "put" && name.startsWith("CRED_ABAD")) throw new Error("ValidationException");
    };
    await m.open().put("other", pw("O"));
    expect([shared.password("good"), shared.password("fine")]).toEqual(["good", "fine"]);
    expect(m.waits()).toEqual(["abad"]);
  });

  it("one write sends only a few of a long queue", async () => {
    const m = machine();
    refuse("put");
    for (let i = 0; i < 12; i++) await m.open().put(`s${i}`, pw("p"));
    answer();
    await m.open().put("other", pw("O"));
    expect(m.waits()).toHaveLength(7);
    expect(await m.open().share()).toHaveLength(7);
  });

  it("a remove the shared store refused leaves the login in both, so it never comes back alone", async () => {
    const m = machine();
    await m.open().put("x", pw("P1"));
    refuse("remove");
    await expect(m.open().remove?.("x")).rejects.toThrow(/expired/);
    expect(await m.local("x")).toBe("P1");
    answer();
    expect(await m.open().remove?.("x")).toBe(true);
    expect(await m.open().get("x")).toBeNull();
    expect([...shared.rows.keys()]).toEqual([]);
  });

  it("files that cannot be written: the login still lands, a read still answers, at once", async () => {
    const m = machine();
    await m.open().put("x", pw("P1"));
    const ro = join(m.dir, "ro");
    mkdirSync(ro);
    chmodSync(ro, 0o500);
    const t = Date.now();
    await m.open(undefined, { waiting: waitingFile(join(ro, "w.json")) }).put("x", pw("P2"));
    expect(await m.local("x")).toBe("P2");
    expect(m.errors).toEqual(["x:write:failed"]);
    const s = m.open(undefined, { versions: versionsFile(join(ro, "v.json")) });
    expect(await s.get("x")).not.toBeNull();
    expect(Date.now() - t).toBeLessThan(2_000);
    chmodSync(ro, 0o700);
  });

  it("marks that cannot be read are not taken for none", async () => {
    const m = machine();
    refuse("put");
    await m.open().put("x", pw("P2"));
    answer();
    writeFileSync(m.paths.waiting, "{ torn");
    await m.open().put("y", pw("Y"));
    expect(readFileSync(m.paths.waiting, "utf8")).toBe("{ torn");
    expect((await m.open().get("x"))?.password).toBe("P2");
    expect(existsSync(m.paths.creds)).toBe(true);
  });

  it("a slow history does not hold a read, and what it was replacing stays when a write lands", async () => {
    const [m, other] = await pair();
    await other.open().put("x", pw("P2"));
    const go = gate();
    const slow = {
      ...history,
      keep: async (...a: Parameters<typeof history.keep>) => {
        await go.p;
        await history.keep(...a);
      },
    };
    const t = Date.now();
    expect((await m.open(undefined, { history: slow }).get("x"))?.password).toBe("P2");
    expect(Date.now() - t).toBeLessThan(2_000);
    refuse("put");
    await m.open().put("x", pw("P3"));
    go.open();
    await new Promise((r) => setTimeout(r, 200));
    expect([await m.local("x"), m.waits()]).toEqual(["P3", ["x"]]);
  });

  it("a write that lands while the site is removed stays, and is sent", async () => {
    const [m] = await pair();
    const at = gate();
    const go = gate();
    shared.on = async (op) => {
      if (op !== "remove") return;
      at.open();
      await go.p;
    };
    const rm = m.open().remove("x");
    await at.p;
    await m.open().put("x", pw("P3")); // gives up on the lock, lands here
    go.open();
    await rm;
    expect([await m.local("x"), m.waits()]).toEqual(["P3", ["x"]]);
    await m.open().put("y", pw("Y"));
    expect(shared.password("x")).toBe("P3");
    // A login that only waited is in the history when it is removed.
    refuse("put");
    await m.open().put("z", pw("Z"));
    answer();
    await m.open().remove("z");
    expect(await kept("z")).toEqual(["Z"]);
  }, 15_000);

  it("an edit of a login that waits, or that a failed read answered, never sends an old password", async () => {
    const [m, other] = await pair();
    refuse("put");
    await m.open().put("x", pw("P1b"));
    answer();
    await other.open().put("x", pw("P2"));
    const s = m.open();
    const cred = await s.get("x");
    if (!cred) throw new Error("no login");
    await s.put("x", { ...cred, roles: ["main"] });
    expect(shared.password("x")).toBe("P2");
    expect(m.errors.at(-1)).toBe("x:write:moved");

    // Not waiting, only stale: the read timed out and answered the copy here.
    const n = machine();
    await n.open().get("x");
    await other.open().put("x", pw("P4"));
    const p = n.open();
    shared.on = async (op) => {
      if (op === "read") throw new Error("slow");
    };
    const stale = await p.get("x");
    answer();
    expect(stale?.password).toBe("P2");
    if (!stale) throw new Error("no login");
    await p.put("x", { ...stale, roles: ["main"] });
    // Only the role was edited: it joins the other machine's new password, on both sides.
    expect([shared.password("x"), await n.local("x")]).toEqual(["P4", "P4"]);
    expect(shared.rows.get("CRED_X_ROLES")?.value).toBe('["main"]');
    expect([n.waits(), n.errors]).toEqual([[], ["x:read:failed"]]);
  });

  it("edits of one machine follow each other, waiting or half sent, with no false alarm", async () => {
    const m = machine();
    await m.open().put("x", { username: "old", password: "P1" });
    shared.on = async (op, name) => {
      if (op === "put" && name.endsWith("_PASSWORD")) throw new Error("throttled");
    };
    await m.open().put("x", { username: "new", password: "P2" }); // only the username landed
    answer();
    await m.open().put("x", { username: "newer", password: "P3" });
    expect(shared.rows.get("CRED_X_USERNAME")?.value).toBe("newer");
    expect([shared.password("x"), m.waits()]).toEqual(["P3", []]);
    expect(m.errors).toEqual(["x:write:failed"]);
    // An empty list has no row there: still the same login.
    await m.open().put("x", { ...pw("P4"), roles: [] });
    expect(m.waits()).toEqual([]);
  });

  it("an edit is what its caller changed: two processes, two fields, and an undo", async () => {
    const m = machine();
    await m.open().put("x", pw("P1"));
    const [hub, cli] = [m.open(), m.open()];
    const old = await hub.get("x");
    if (!old) throw new Error("no login");
    refuse("put");
    await cli.put("x", { ...(await cli.get("x")), ...pw("P2") }); // waits: nowhere but here
    await hub.put("x", { ...old, roles: ["main"] });
    expect(await m.local("x")).toBe("P2");
    answer();
    await m.open().put("y", pw("Y"));
    expect([shared.password("x"), m.waits()]).toEqual(["P2", []]);
    expect(shared.rows.get("CRED_X_ROLES")?.value).toBe('["main"]');

    // A site that refused the new password: the login as it was read goes back.
    const was = await hub.get("x");
    if (!was) throw new Error("no login");
    await hub.put("x", { ...was, password: "P9", previousPassword: "P2" });
    await hub.get("x");
    await hub.put("x", was);
    expect([shared.password("x"), await m.local("x")]).toEqual(["P2", "P2"]);
    expect(shared.rows.has("CRED_X_PREVIOUS_PASSWORD")).toBe(false);
    expect(m.errors.filter((e) => e.endsWith("moved"))).toEqual([]);
  });

  it("puts of one machine that overlap raise no alarm, and none waits after", async () => {
    const m = machine();
    await m.open().put("x", pw("P0"));
    for (let i = 0; i < 10; i++) {
      const [a, b] = [m.open(), m.open()];
      const edit = async (s: typeof a, field: object) => {
        const c = await s.get("x");
        if (c) await s.put("x", { ...c, ...field });
      };
      await Promise.all([
        edit(a, { password: `P${i}` }),
        edit(b, { madeAt: new Date(i).toISOString() }),
      ]);
      expect([shared.password("x"), await m.local("x"), m.waits()]).toEqual([`P${i}`, `P${i}`, []]);
    }
    expect(m.errors).toEqual([]);
  });

  it("a send whose history write failed raises no alarm later", async () => {
    const m = machine();
    await m.open().put("x", pw("P1"));
    const history = {
      keep: async (_site: string, c: { password?: string }) => {
        if (c.password === "P2") throw new Error("throttled");
      },
    } as unknown as CredentialHistory;
    await m.open(undefined, { history }).put("x", pw("P2")); // landed there, still marked here
    expect([shared.password("x"), m.waits()]).toEqual(["P2", ["x"]]);
    refuse("put");
    await m.open().put("x", pw("P3"));
    answer();
    expect(await m.open().share()).toEqual(["x"]);
    expect([shared.password("x"), m.waits()]).toEqual(["P3", []]);
    expect(m.errors.filter((e) => e.endsWith("moved"))).toEqual([]);
  });

  it("an undo restores what its put replaced, never the older login it was read as", async () => {
    const [m, other] = await pair();
    const here = m.open();
    const old = await here.get("x"); // read before the other machine's change
    if (!old) throw new Error("no login");
    const o = other.open();
    await o.put("x", { ...(await o.get("x")), ...pw("P2") });
    await here.get("x"); // the real caller reads again just before it writes
    await here.put("x", { ...old, password: "P3", previousPassword: "P1" });
    await here.put("x", old);
    expect([shared.password("x"), await m.local("x")]).toEqual(["P2", "P2"]);

    // Changed again by the other machine since: nothing to take back.
    const now = await here.get("x");
    if (!now) throw new Error("no login");
    await here.put("x", { ...now, password: "P4" });
    await o.put("x", { ...(await o.get("x")), ...pw("P5") });
    await here.get("x");
    await here.put("x", now);
    expect(shared.password("x")).toBe("P5");
    // Nor does the same object, put twice, set its password again.
    await here.put("x", { ...now, password: "P4", url: "https://x.co/" });
    expect(shared.password("x")).toBe("P5");
    expect([...m.errors, ...other.errors]).toEqual([]);
  });

  it("two edits of one list both stay, also with the shared store down", async () => {
    const key = (credentialId: string) => ({
      rpId: "x",
      credentialId,
      privateKey: "k",
      signCount: 0,
      isResidentCredential: true,
    });
    const m = machine();
    await m.open().put("x", { ...pw("P1"), recoveryCodes: ["a", "b"], details: { one: "1" } });
    const [s, t] = [m.open(), m.open()];
    const [c, d] = [await s.get("x"), await t.get("x")];
    if (!c || !d) throw new Error("no login");
    refuse("put");
    await s.put("x", { ...c, passkeys: [key("s")], recoveryCodes: ["b"], details: { one: "2" } });
    d.recoveryCodes.pop(); // in place
    await t.put("x", { ...d, passkeys: [key("t")], details: { one: "1", two: "2" } });
    answer();
    await m.open().share();
    const got = await m.open().get("x");
    expect(got?.passkeys.map((k) => k.credentialId)).toEqual(["s", "t"]);
    expect([got?.recoveryCodes, got?.details]).toEqual([[], { one: "2", two: "2" }]);
    expect(shared.rows.has("CRED_X_RECOVERY_CODES")).toBe(false);

    // A second put from the same read keeps what the first one joined.
    await s.put("x", { ...c, passkeys: [key("s"), key("u")], details: { one: "2" } });
    const again = await m.open().get("x");
    expect(again?.passkeys.map((k) => k.credentialId)).toEqual(["s", "t", "u"]);
    expect(again?.details).toEqual({ one: "2", two: "2" });
  });

  it("an edit of an account that is another one by now is refused, and kept in the history", async () => {
    const [m, other] = await pair();
    const here = m.open();
    const c = await here.get("x");
    if (!c) throw new Error("no login");
    const o = other.open();
    await o.put("x", { ...(await o.get("x")), username: "v", password: "PV" });
    await here.get("x");
    await expect(here.put("x", { ...c, password: "P9" })).rejects.toThrow("read it again");
    expect([shared.password("x"), await m.local("x"), m.waits()]).toEqual(["PV", "PV", []]);
    const kept = await Promise.all([1, 2, 3, 4, 5].map((n) => history.get("x", n)));
    expect(kept.some((k) => k?.password === "P9")).toBe(true);
  });

  it("two machines, two fields, the same moment: both land, no alarm", async () => {
    const [m, other] = await pair();
    const [a, b] = [m.open(), other.open()];
    const [ca, cb] = [await a.get("x"), await b.get("x")];
    if (!ca || !cb) throw new Error("no login");
    let once = true;
    shared.on = async (op, name) => {
      if (op !== "land" || !once || !name.endsWith("URL")) return;
      once = false;
      await b.put("x", { ...cb, password: "P2" });
    };
    await a.put("x", { ...ca, url: "https://x.co/" });
    expect([shared.password("x"), await m.local("x")]).toEqual(["P2", "P2"]);
    expect(shared.rows.get("CRED_X_URL")?.value).toBe("https://x.co/");
    expect([...m.errors, ...other.errors, ...m.waits()]).toEqual([]);
  });

  it("a write that cannot be marked is not sent, stays here, and is reported", async () => {
    const m = machine();
    await m.open().put("x", pw("P1"));
    const marks = waitingFile(m.paths.waiting);
    const s = m.open(undefined, {
      waiting: { ...marks, add: () => Promise.reject(new Error("disk full")) },
    });
    await s.put("x", { ...(await s.get("x")), ...pw("P2") });
    expect([shared.password("x"), await m.local("x"), m.errors]).toEqual([
      "P1",
      "P2",
      ["x:write:failed"],
    ]);
  });

  it("a login printed whole shows nothing of the login as it was read", async () => {
    const m = machine();
    await m.open().put("x", pw("SECRET"));
    expect(inspect({ ...(await m.open().get("x")), password: "***" })).not.toContain("SECRET");
  });

  it("fields of two accounts under one name do not mix", async () => {
    const [m, other] = await pair();
    const old = await m.open().get("x");
    if (!old) throw new Error("no login");
    refuse("put");
    await m.open().put("x", { ...old, totpSecret: "A".repeat(16) });
    answer();
    const s = other.open();
    await s.put("x", { ...(await s.get("x")), username: "v", password: "PV" });
    expect(await m.open().share()).toEqual([]);
    expect(m.errors.at(-1)).toBe("x:write:moved");
    expect(shared.rows.has("CRED_X_TOTP_SECRET")).toBe(false);
  });

  it("a machine that never saw the login does not write over it blind", async () => {
    await pair();
    const fresh = machine();
    await fresh.open().put("x", pw("P9"));
    expect([shared.password("x"), fresh.errors]).toEqual(["P1", ["x:write:moved"]]);
    expect(await fresh.open().share({ sites: ["x"] })).toEqual(["x"]);
    expect(shared.password("x")).toBe("P9");
  });

  it("a push another machine wrote into is not called done", async () => {
    const [m, other] = await pair();
    let once = true;
    shared.on = async (op, name, value) => {
      if (op === "put" && name.endsWith("TOTP_SECRET") && value?.startsWith("A") && once) {
        once = false;
        // The other machine looked before this push began, so it writes over both rows.
        await shared.store.put("CRED_X_PASSWORD", "PB");
        await shared.store.put("CRED_X_TOTP_SECRET", "B".repeat(16));
        await history.keep("x", { ...pw("PB"), recoveryCodes: [], passkeys: [] });
      }
    };
    await m.open().put("x", { ...pw("PA"), totpSecret: "A".repeat(16) });
    expect(m.errors).toEqual(["x:write:moved"]);
    expect(m.waits()).toEqual(["x"]);
    expect(await m.open().share({ sites: ["x"] })).toEqual(["x"]);
    expect((await other.open().get("x"))?.password).toBe("PA");
    expect(await kept()).toContain("PB");
  });

  it("a sender that lost its turn marks the later login it wrote over", async () => {
    const [m] = await pair();
    let stopped = false;
    const files = waitingFile(m.paths.waiting);
    const lost: WaitingWrites = { ...files, hold: (_s, fn) => fn(() => !stopped) };
    shared.on = async (op, _n, value) => {
      if (op !== "land" || value !== "P2" || stopped) return;
      stopped = true; // this process stops here; another takes the site and sends P3
      await m.open().put("x", pw("P3"));
      expect(shared.password("x")).toBe("P3");
    };
    await m.open(undefined, { waiting: lost }).put("x", pw("P2"));
    expect(shared.password("x")).toBe("P2");
    expect(m.waits()).toEqual(["x"]);
    await m.open().put("y", pw("Y"));
    expect(shared.password("x")).toBe("P3");
  });

  it("take replaces the login here, keeps it in the history, and lets no write made meanwhile go", async () => {
    const [m, other] = await pair();
    refuse("put");
    await m.open().put("x", pw("mine"));
    answer();
    await other.open().put("x", pw("theirs"));
    expect(await m.open().take({ sites: ["x"] })).toEqual({ written: [], kept: ["x"] });
    expect(await m.open().take({ sites: ["x"], overwrite: true })).toEqual({
      written: ["x"],
      kept: [],
    });
    expect([await m.local("x"), m.waits()]).toEqual(["theirs", []]);
    expect(await kept()).toContain("mine");

    let once = true;
    const busy = {
      ...history,
      keep: async (...a: Parameters<typeof history.keep>) => {
        await history.keep(...a);
        if (!once) return;
        once = false;
        await fileCredentials(m.paths.creds).put("x", pw("P3"));
      },
    };
    const r = await m.open(undefined, { history: busy }).take({ sites: ["x"], overwrite: true });
    expect(r).toEqual({ written: [], kept: ["x"] });
    expect(await m.local("x")).toBe("P3");
    await expect(m.open().take({ sites: ["nope"] })).rejects.toThrow(/push it first/);
    // A new machine: everything the shared store has.
    expect((await machine().open().take()).written).toEqual(["x"]);
  });
});
