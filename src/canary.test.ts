import { describe, expect, it } from "vitest";
import { memoryAudit } from "./audit.js";
import { CanaryTripped, canaryCredential, canaryStore } from "./canary.js";
import { memoryCredentials } from "./credentials.js";

describe("canary", () => {
  it("reading it is the alarm: recorded, told, refused; the value never lands in the ledger", async () => {
    const audit = memoryAudit();
    const told: string[] = [];
    const inner = memoryCredentials({ google: { username: "g", password: "real" } });
    const canary = canaryCredential("billing@example.com");
    await inner.put("stripe", canary);
    const store = canaryStore(inner, {
      audit,
      by: "login",
      notify: async (title) => {
        told.push(title);
      },
    });
    expect((await store.get("google"))?.username).toBe("g");
    expect((await store.list()).sort()).toEqual(["google", "stripe"]);
    await expect(store.get("stripe")).rejects.toBeInstanceOf(CanaryTripped);
    expect(told).toEqual(["canary tripped: stripe"]);
    expect(audit.uses.map((u) => `${u.credential} ${u.by} ${u.allowed}`)).toEqual([
      "stripe login (canary) false",
    ]);
    expect(JSON.stringify(audit.uses)).not.toContain(canary.password as string);
  });

  it("tells a person and refuses, also when the audit line cannot be written", async () => {
    const told: string[] = [];
    const inner = memoryCredentials({});
    await inner.put("stripe", canaryCredential("billing@example.com"));
    const full = new Error("no space left on device");
    const store = canaryStore(inner, {
      audit: { ...memoryAudit(), record: () => Promise.reject(full) },
      notify: async (title, body) => told.push(`${title}: ${body}`),
    });
    const err = await store.get("stripe").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(CanaryTripped);
    expect(err).toMatchObject({ cause: full });
    expect(told).toHaveLength(1);
    expect(told[0]).toMatch(/audit line could NOT be written/);
  });
});
