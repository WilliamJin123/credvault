import { mkdtempSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { canaryStore } from "./canary.js";
import {
  credentialEnv,
  credentialSchema,
  envCredentials,
  fileCredentials,
  layeredCredentials,
  memoryCredentials,
} from "./credentials.js";
import { changedFields } from "./history.js";

const RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

describe("credentials", () => {
  it("file store writes 0600, round-trips, and lists names only", async () => {
    const dir = mkdtempSync(join(tmpdir(), "credvault-"));
    const store = fileCredentials(join(dir, "c.json"));
    await store.put("cloudflare", { username: "u", password: "p", totpSecret: RFC_SECRET });
    expect(statSync(join(dir, "c.json")).mode & 0o777).toBe(0o600);
    expect(await store.list()).toEqual(["cloudflare"]);
    expect((await store.get("cloudflare"))?.totpSecret).toBe(RFC_SECRET);
    expect(await store.get("nope")).toBeNull();
  });
  it("env store reads CRED_* and is read-only", async () => {
    const env = {
      CRED_GOOGLE_ADMIN_USERNAME: "a@b.co",
      CRED_GOOGLE_ADMIN_PASSWORD: "pw",
    };
    const store = envCredentials(env);
    expect(await store.list()).toEqual(["google-admin"]);
    expect((await store.get("google-admin"))?.username).toBe("a@b.co");
    await expect(store.put("x", { username: "u", password: "p" })).rejects.toThrow(/read-only/);
  });
  it("every field round-trips through env, lists as JSON", async () => {
    const cred = {
      username: "u",
      password: "p",
      previousPassword: "old",
      tryingPassword: "next",
      totpSecret: RFC_SECRET,
      recoveryCodes: ["r1"],
      codesInbox: "c@x.co",
      passkeys: [
        { rpId: "x", credentialId: "k", privateKey: "d", signCount: 3, isResidentCredential: true },
      ],
      via: "google",
      url: "https://x.co/login",
      madeAt: "2026-09-22T00:00:00.000Z",
    };
    const env = Object.fromEntries(credentialEnv("x", cred).map((e) => [e.name, e.value]));
    expect(await envCredentials(env).get("x")).toEqual(cred);
    await expect(envCredentials({ ...env, CRED_X_PASSKEYS: "{" }).get("x")).rejects.toThrow(
      /CRED_X_PASSKEYS is not JSON/,
    );
  });
  it("a credential round-trips through env entries, via-only included", async () => {
    const entries = credentialEnv("my-site", {
      username: "w@wren.co",
      via: "google",
      codesInbox: "codes@wren.co",
      recoveryCodes: [],
      passkeys: [],
    });
    expect(entries.map((e) => e.name)).toEqual([
      "CRED_MY_SITE_USERNAME",
      "CRED_MY_SITE_VIA",
      "CRED_MY_SITE_CODES_INBOX",
    ]);
    const env = Object.fromEntries(entries.map((e) => [e.name, e.value]));
    const back = await envCredentials(env).get("my-site");
    expect(back?.via).toBe("google");
    expect(back?.codesInbox).toBe("codes@wren.co");
    expect(back?.password).toBeUndefined();
  });
  it("an account keeps its own mark in the env name and comes back as itself", async () => {
    const entries = credentialEnv("google@ops", {
      username: "o@x.co",
      password: "p",
      recoveryCodes: [],
      passkeys: [],
    });
    expect(entries[0]?.name).toBe("CRED_GOOGLE__OPS_USERNAME");
    const env = Object.fromEntries(entries.map((e) => [e.name, e.value]));
    expect(await envCredentials(env).list()).toEqual(["google@ops"]);
    expect((await envCredentials(env).get("google@ops"))?.username).toBe("o@x.co");
  });
  it("an account named by its address comes back with its dots, not dashes", async () => {
    const site = "google@will@wren-automation.com";
    const entries = credentialEnv(site, {
      username: "w",
      password: "p",
      recoveryCodes: [],
      passkeys: [],
    });
    expect(entries[0]?.name).toBe("CRED_GOOGLE__WILL__WREN_AUTOMATION___COM_USERNAME");
    const env = Object.fromEntries(entries.map((e) => [e.name, e.value]));
    expect(await envCredentials(env).list()).toEqual([site]);
  });
  it("names what changed, never how", () => {
    const a = { username: "u", password: "p", recoveryCodes: ["1"], passkeys: [] };
    expect(changedFields(a, { ...a, tryingPassword: "t", recoveryCodes: [] })).toEqual([
      "tryingPassword",
      "recoveryCodes",
    ]);
    expect(changedFields(null, a)).toEqual(["username", "password", "recoveryCodes"]);
  });
  it("layered: first hit wins, writes go to the first store", async () => {
    const a = memoryCredentials({ s: { username: "a", password: "1" } });
    const b = memoryCredentials({
      s: { username: "b", password: "2" },
      t: { username: "t", password: "3" },
    });
    const l = layeredCredentials([a, b], a);
    expect((await l.get("s"))?.username).toBe("a");
    expect((await l.get("t"))?.username).toBe("t");
    await l.put("n", { username: "n", password: "4" });
    expect(await a.list()).toContain("n");
  });
  it("wrappers hand the options of a put on", async () => {
    const seen: unknown[] = [];
    const inner = {
      ...memoryCredentials(),
      put: async (...args: unknown[]) => void seen.push(args),
    };
    const cred = { username: "u", password: "p" };
    await layeredCredentials([canaryStore(inner)]).put("s", cred, { replace: true });
    expect(seen).toEqual([["s", cred, { replace: true }]]);
  });
});

describe("credential schema", () => {
  it("takes a via credential without a password, and nothing without either", async () => {
    const store = memoryCredentials();
    await store.put("s", { username: "u", via: "google", url: "https://s.test/login" });
    expect((await store.get("s"))?.password).toBeUndefined();
    await expect(store.put("t", { username: "u" })).rejects.toThrow(/password or a via/);
  });
  it("normalizes a spaced seed and rejects a 6-digit code", async () => {
    const store = memoryCredentials();
    await store.put("s", { username: "u", password: "p", totpSecret: "jbsw y3dp-ehpk 3pxp" });
    expect((await store.get("s"))?.totpSecret).toBe("JBSWY3DPEHPK3PXP");
    await expect(
      store.put("s", { username: "u", password: "p", totpSecret: "123456" }),
    ).rejects.toThrow(/base32 seed/);
  });
});

describe("sealed credential file", () => {
  it("writes ciphertext, reads it back, and upgrades a plain file on the next write", async () => {
    const { aesGcmCipher, isSealed } = await import("./cipher.js");
    const { readFileSync, writeFileSync } = await import("node:fs");
    const dir = mkdtempSync(join(tmpdir(), "credvault-sealed-"));
    const file = join(dir, "c.json");
    const key = Buffer.alloc(32, 7);
    writeFileSync(
      file,
      JSON.stringify({ sites: { old: { username: "o", password: "p", recoveryCodes: [] } } }),
    );
    const store = fileCredentials(file, aesGcmCipher(key));
    expect((await store.get("old"))?.username).toBe("o");
    await store.put("new", { username: "n", password: "q" });
    const raw = readFileSync(file, "utf8");
    expect(isSealed(raw)).toBe(true);
    expect(raw).not.toContain("password");
    expect((await store.get("old"))?.username).toBe("o");
    expect((await store.get("new"))?.password).toBe("q");
    await expect(
      fileCredentials(file, aesGcmCipher(Buffer.alloc(32, 8))).get("new"),
    ).rejects.toThrow();
  });

  it("read as plain text, it names the setting instead of a parse error", async () => {
    const { aesGcmCipher } = await import("./cipher.js");
    const dir = mkdtempSync(join(tmpdir(), "credvault-sealed-"));
    const file = join(dir, "c.json");
    await fileCredentials(file, aesGcmCipher(Buffer.alloc(32, 7))).put("s", {
      username: "u",
      password: "p",
    });
    await expect(fileCredentials(file).get("s")).rejects.toThrow(/opened with no cipher key/);
  });
});

describe("credentials under an app's own prefix", () => {
  it("names env entries with the prefix and reads only its own back", async () => {
    const o = { prefix: "MYAPP_CRED_" };
    const entries = credentialEnv(
      "s",
      { username: "u", password: "p", recoveryCodes: [], passkeys: [] },
      o,
    );
    expect(entries.map((e) => e.name)).toEqual(["MYAPP_CRED_S_USERNAME", "MYAPP_CRED_S_PASSWORD"]);
    const env = {
      ...Object.fromEntries(entries.map((e) => [e.name, e.value])),
      CRED_OTHER_USERNAME: "x",
      CRED_OTHER_PASSWORD: "y",
    };
    expect(await envCredentials(env, o).list()).toEqual(["s"]);
    expect(await envCredentials(env).list()).toEqual(["other"]);
  });
});

describe("a file sealed before a rename", () => {
  it.each(["autobrowse-sealed-v1", "credkeep-sealed-v1"])(
    "opens under %s and reseals under the new magic",
    async (old) => {
      const { aesGcmCipher, isSealed } = await import("./cipher.js");
      const { readFileSync, writeFileSync } = await import("node:fs");
      const file = join(mkdtempSync(join(tmpdir(), "credvault-legacy-")), "c.json");
      const cipher = aesGcmCipher(Buffer.alloc(32, 3));
      const plain = JSON.stringify({ sites: { a: { username: "a", password: "p" } } });
      const legacy = cipher.seal(plain).replace("credvault-sealed-v1", old);
      writeFileSync(file, legacy);
      expect(isSealed(legacy)).toBe(true);
      const store = fileCredentials(file, cipher);
      expect((await store.get("a"))?.password).toBe("p");
      await store.put("b", { username: "b", password: "q" });
      expect(readFileSync(file, "utf8")).toContain("credvault-sealed-v1");
    },
  );
});

describe("details", () => {
  it("holds camelCase names, never a login field's", () => {
    const base = { username: "u", password: "p" };
    expect(credentialSchema.parse({ ...base, details: { deliveryPostal: "M5T" } }).details).toEqual(
      {
        deliveryPostal: "M5T",
      },
    );
    for (const bad of [
      { password: "x" },
      { "member-number": "1" },
      { Member: "1" },
      { warehouse: "" },
    ])
      expect(() => credentialSchema.parse({ ...base, details: bad })).toThrow();
  });
});
