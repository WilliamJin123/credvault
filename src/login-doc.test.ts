import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import {
  apply,
  DocumentRefused,
  type Edit,
  firstDoc,
  GuardRefused,
  guard,
  HISTORY_CAP,
  type LoginDoc,
  land,
  mergeField,
  type Part,
  pack,
  type Raw,
  stamp,
  unpack,
} from "./login-doc.js";

const u = (more: Raw = {}): Raw => ({ username: "u", password: "p", ...more });
const start = (logins: Record<string, Raw>): LoginDoc =>
  firstDoc({ logins: logins as never }, { id: "e0", by: "m", at: "2026-01-01T00:00:00.000Z" });
const part = (site: string, fields: Part["fields"], more: Partial<Part> = {}): Part => ({
  site,
  account: "u",
  on: "e0",
  fields,
  after: u(Object.fromEntries(Object.entries(fields).map(([f, c]) => [f, c.now]))),
  ...more,
});
let n = 0;
const edit = (sites: Part[], more: Partial<Edit> = {}): Edit => ({
  id: `e${++n}`,
  at: "2026-01-02T00:00:00.000Z",
  by: "m",
  sites,
  ...more,
});
const clash = (v: unknown) => typeof v === "symbol";

describe("one field", () => {
  it("sets what is still as it was, leaves what is so already, clashes on the rest", () => {
    expect(mergeField("password", "a", { was: "a", now: "b" })).toBe("b");
    expect(mergeField("password", "b", { was: "a", now: "b" })).toBe("b");
    expect(clash(mergeField("password", "c", { was: "a", now: "b" }))).toBe(true);
    expect(mergeField("password", "a", { was: "a" })).toBeUndefined();
  });

  it("joins roles, passkeys and details item by item", () => {
    expect(mergeField("roles", ["main", "x"], { was: ["main"], now: ["main", "y"] })).toEqual([
      "main",
      "x",
      "y",
    ]);
    expect(mergeField("roles", ["main", "x"], { was: ["main"], now: [] })).toEqual(["x"]);
    expect(mergeField("details", { a: "1", b: "2" }, { was: { a: "1" }, now: { a: "3" } })).toEqual(
      {
        a: "3",
        b: "2",
      },
    );
    expect(clash(mergeField("details", { a: "2" }, { was: { a: "1" }, now: { a: "3" } }))).toBe(
      true,
    );
    const key = (credentialId: string, signCount = 0) => ({ credentialId, signCount });
    expect(
      mergeField("passkeys", [key("a"), key("b")], {
        was: [key("a")],
        now: [key("a", 5), key("c")],
      }),
    ).toEqual([key("a", 5), key("b"), key("c")]);
  });

  it("recovery codes: used ones go from any set, a new set ends the old, two new sets clash", () => {
    const codes = (there: string[], was: string[], now: string[]) =>
      mergeField("recoveryCodes", there, { was, now });
    expect(codes(["2", "3"], ["1", "2", "3"], ["1", "3"])).toEqual(["3"]); // one used on each machine
    expect(codes(["2", "3"], ["1", "2", "3"], ["7", "8"])).toEqual(["7", "8"]); // used there, new here
    expect(codes(["7", "8"], ["1", "2"], ["2"])).toEqual(["7", "8"]); // new there, used here
    expect(clash(codes(["7", "8"], ["1", "2"], ["5", "6"]))).toBe(true);
  });
});

describe("one login", () => {
  const held = (cred: Raw) => ({ cred, edit: "e0" });

  it("never puts the fields of one account on another", () => {
    expect(
      apply(held(u({ username: "v" })), part("a", { password: { was: "p", now: "q" } })),
    ).toEqual({ clash: ["username"] });
    expect(apply(undefined, part("a", { password: { was: "p", now: "q" } }))).toEqual({
      clash: ["username"],
    });
    const made = part("a", { username: { now: "u" }, password: { now: "p" } }, { account: null });
    expect(apply(held(u({ password: "x" })), made)).toEqual({ clash: ["username"] });
  });

  it("removes or renames only the login it was made on", () => {
    const gone = part("a", {}, { remove: true, base: u(), after: null });
    expect(apply(held(u()), gone)).toEqual({ cred: null });
    expect(apply(held(u({ tryingPassword: "t" })), gone)).toEqual({ clash: ["removed login"] });
    const rename = part("a", { username: { was: "u", now: "w" } }, { base: u() });
    expect(apply(held(u()), rename).cred).toMatchObject({ username: "w" });
    expect(apply(held(u({ password: "x" })), rename)).toEqual({ clash: ["username"] });
  });

  it("keeps fields it does not know", () => {
    const there = held(u({ laterField: { a: 1 } }));
    expect(apply(there, part("a", { password: { was: "p", now: "q" } })).cred).toEqual(
      u({ password: "q", laterField: { a: 1 } }),
    );
  });
});

describe("a list of edits", () => {
  it("lands an edit of two logins whole or not at all, and blocks only its own sites", () => {
    const doc = start({ a: u(), b: u({ password: "other" }), c: u() });
    const both = edit([
      part("a", { password: { was: "p", now: "q" } }),
      part("b", { password: { was: "p", now: "q" } }),
    ]);
    const later = edit([part("a", { tryingPassword: { now: "t" } })]);
    const free = edit([part("c", { password: { was: "p", now: "q" } })]);
    const got = land(doc, [both, later, free]);
    expect(got.landed).toEqual([free]);
    expect(got.stuck.map((s) => s.fields)).toEqual([["password"], []]);
    expect(got.doc.logins.a).toEqual(doc.logins.a);
    expect(got.doc.logins.c?.cred.password).toBe("q");
  });

  it("knows an edit that landed by its id, and does it once", () => {
    const e = edit([part("a", { password: { was: "p", now: "q" } })]);
    const once = land(start({ a: u() }), [e]).doc;
    const again = land(once, [e]);
    expect(again.doc).toBe(once);
    expect(again.done.has(e.id)).toBe(true);
  });

  it("when its id could have left the history, asks a person", () => {
    let doc = start({ a: u() });
    for (let i = 0; i < HISTORY_CAP; i++)
      doc = land(doc, [
        edit([part("a", { url: { was: doc.logins.a?.cred.url, now: `https://x.io/${i}` } })]),
      ]).doc;
    expect(doc.history.a).toHaveLength(HISTORY_CAP);
    const old = edit([part("a", { password: { was: "p", now: "q" } })]);
    expect(land(doc, [old]).stuck[0]?.fields).toEqual(["too many changes since"]);
  });

  it("forced, keeps the login that loses in the history", () => {
    const doc = start({ a: u({ password: "theirs" }) });
    const e = edit([part("a", { password: { was: "p", now: "mine" } })]);
    const got = land(doc, [e], () => true).doc;
    expect(got.logins.a?.cred.password).toBe("mine");
    expect(got.history.a?.map((h) => h.cred?.password)).toEqual(["theirs", "mine"]);
  });
});

describe("the guard", () => {
  const before = start({ a: u(), b: u() });
  const e = edit([part("a", { password: { was: "p", now: "q" } })]);
  const save = (change: (d: LoginDoc) => void) => {
    const doc = structuredClone(
      stamp(land(before, [e]).doc, before, { by: "m", now: 0, busyAbove: 100 }).doc,
    );
    change(doc);
    return () => guard(before, doc, [e], pack(doc));
  };

  it("lets an honest save through", () => {
    expect(save(() => {})).not.toThrow();
  });

  it.each<[string, (d: LoginDoc) => void]>([
    ["another login changed", (d) => void Object.assign(d.logins.b?.cred ?? {}, { password: "x" })],
    ["another login is gone", (d) => void delete d.logins.b],
    ["the login itself is gone", (d) => void delete d.logins.a],
    ["a login from nowhere", (d) => void Object.assign(d.logins, { z: { cred: u(), edit: "x" } })],
    ["the history is gone", (d) => void delete d.history.b],
    ["the history shrank", (d) => void d.history.a?.shift()],
    ["an old state changed", (d) => void Object.assign(d.history.b?.[0] ?? {}, { cred: null })],
    ["the version jumps", (d) => void d.version++],
    ["the version stays", (d) => void d.version--],
    ["the login does not parse", (d) => void delete d.logins.a?.cred.username],
    [
      "a field that no edit names changed",
      (d) => {
        for (const c of [d.logins.a?.cred, d.history.a?.at(-1)?.cred])
          Object.assign(c ?? {}, { username: "somebody" });
      },
    ],
    [
      "the login is not the last state in its history",
      (d) => void Object.assign(d.logins.a ?? {}, { cred: u({ password: "other" }) }),
    ],
    ["a key it does not know changed", (d) => void Object.assign(d, { format: 2 })],
  ])("refuses: %s", (_why, change) => {
    expect(save(change)).toThrow(GuardRefused);
  });

  it("a forced edit is its fields over the login there, or the whole login it holds", () => {
    const there = start({ a: u({ username: "v", password: "theirs", url: "https://v.io" }) });
    const saved = (more: Partial<Raw>, force: boolean) => {
      const doc = stamp(land(there, [e], () => true).doc, there, {
        by: "m",
        now: 0,
        busyAbove: 9,
      }).doc;
      for (const c of [doc.logins.a?.cred, doc.history.a?.at(-1)?.cred])
        Object.assign(c ?? {}, more);
      return () => guard(there, doc, [e], pack(doc), () => force);
    };
    expect(saved({}, true)).not.toThrow();
    expect(saved({}, false)).toThrow(GuardRefused);
    expect(saved({ tryingPassword: "x" }, true)).toThrow(/tryingPassword/);
  });

  it("refuses: a forced edit brings an old password along, or removes a login that changed", () => {
    const there = start({ a: u({ password: "new" }) });
    const refused = (p: Part, cred: Raw | null) => {
      const by = edit([p]);
      const doc = structuredClone(there);
      if (cred) doc.logins.a = { cred, edit: by.id };
      else delete doc.logins.a;
      doc.history.a?.push({ v: 2, at: by.at, edit: by.id, cred });
      const next = stamp(doc, there, { by: "m", now: 0, busyAbove: 9 }).doc;
      return () => guard(there, next, [by], pack(next), () => true);
    };
    const name = part("a", { username: { was: "u", now: "v" } }, { base: u() });
    expect(refused(name, u({ username: "v", password: "new" }))).not.toThrow();
    expect(refused(name, u({ username: "v" }))).toThrow(/a: password changed/);
    const gone = { remove: true as const, after: null };
    expect(refused(part("a", {}, { ...gone, base: u({ password: "new" }) }), null)).not.toThrow();
    expect(refused(part("a", {}, { ...gone, base: u() }), null)).toThrow(/a changed since/);
  });

  it("refuses bytes that are another document", () => {
    const next = stamp(land(before, [e]).doc, before, { by: "m", now: 0, busyAbove: 100 }).doc;
    expect(() => guard(before, next, [e], pack(before))).toThrow(GuardRefused);
  });
});

describe("the file", () => {
  it("unreadable and newer files are refused, and no error quotes them", () => {
    const refusal = (bytes: Uint8Array) => {
      try {
        unpack(bytes);
      } catch (err) {
        return err as DocumentRefused;
      }
      return undefined;
    };
    for (const bad of [Buffer.from("hunter2"), gzipSync("{hunter2"), gzipSync('{"format":1}')]) {
      const err = refusal(bad);
      expect(err).toBeInstanceOf(DocumentRefused);
      expect(err?.reason).toBe("unreadable");
      expect(`${err?.stack}`).not.toContain("hunter2");
    }
    expect(refusal(gzipSync('{"format":2}'))?.reason).toBe("newer");
  });

  it("starts from logins and their history, numbers kept", () => {
    const doc = firstDoc(
      {
        logins: { a: { username: "u", password: "p3" } },
        history: {
          a: [
            { v: 4, at: null, cred: { username: "u", password: "p1" } },
            { v: 9, at: null, cred: { username: "u", password: "p2" } },
          ],
          gone: [{ v: 1, at: null, cred: { username: "g", password: "x" } }],
        },
      },
      { id: "i", by: "m", at: "2026-01-01T00:00:00.000Z" },
    );
    expect(doc.history.a?.map((h) => [h.v, h.cred?.password])).toEqual([
      [4, "p1"],
      [9, "p2"],
      [10, "p3"],
    ]);
    expect(doc.history.gone?.map((h) => [h.v, h.cred === null])).toEqual([
      [1, false],
      [2, true],
    ]);
    expect(() => start({ a: u({ canary: true }) })).toThrow(/canary/);
  });
});
