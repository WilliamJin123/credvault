import { expect, it, vi } from "vitest";
import type { Edit, Landing, LoginDoc } from "./login-doc.js";
import type { LocalLogins } from "./login-file.js";
import { memoryLoginRemote } from "./login-remote.js";
import { vaultCredentials } from "./vault.js";

let bug = false;
/** The merge with a bug in it: one login falls out of the document. */
vi.mock("./login-doc.js", async (original) => {
  const real = await original<typeof import("./login-doc.js")>();
  const land = (doc: LoginDoc, edits: Edit[], force?: (site: string) => boolean): Landing => {
    const got = real.land(doc, edits, force);
    if (!bug || !got.landed.length) return got;
    const { y: _dropped, ...logins } = got.doc.logins;
    return { ...got, doc: { ...got.doc, logins } };
  };
  return { ...real, land };
});

it("a bug that drops a login never reaches S3: refused, and the edit waits", async () => {
  let now: LocalLogins = { format: 1, etag: null, doc: null, log: [], localOnly: {} };
  const remote = memoryLoginRemote();
  const errors: unknown[] = [];
  const v = vaultCredentials({
    file: {
      load: () => now,
      change: async (next) => {
        now = next(now);
        return now;
      },
    },
    remote,
    onSharedError: (_site, err) => errors.push(err),
  });
  const pw = (password: string) => ({ username: "u", password });
  await v.init({ logins: { x: pw("x"), y: pw("y") } });
  const before = await remote.versions();
  bug = true;
  await v.put("x", pw("new"), { replace: true });
  expect(errors).toEqual([expect.objectContaining({ name: "GuardRefused" })]);
  expect(await remote.versions()).toEqual(before);
  bug = false;
  expect(await v.share()).toEqual(["x"]);
  expect((await v.get("y"))?.password).toBe("y");
});
