import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { keychainKey } from "./cipher.js";

/** `security` as a script: the item is a file, `find-fails` makes the next read fail with that exit code. */
function fakeKeychain(key?: string) {
  const dir = mkdtempSync(join(tmpdir(), "cv-keychain-"));
  const item = join(dir, "item");
  if (key) writeFileSync(item, key);
  const script = `#!/bin/sh
read -r line
case "$line" in
find*)
  if [ -f ${dir}/find-fails ]; then code=$(cat ${dir}/find-fails); rm ${dir}/find-fails; exit $code; fi
  if [ -f ${item} ]; then cat ${item}; else exit 44; fi ;;
add*)
  case "$line" in *" -U "*) ;; *) if [ -f ${item} ]; then exit 45; fi ;; esac
  echo "$line" | grep -oE '[0-9a-f]{64}' > ${item} ;;
esac
`;
  writeFileSync(join(dir, "security"), script);
  chmodSync(join(dir, "security"), 0o755);
  vi.stubEnv("PATH", `${dir}:/usr/bin:/bin`);
  return {
    item: () => readFileSync(item, "utf8").trim(),
    failNext: (code: number) => writeFileSync(join(dir, "find-fails"), String(code)),
  };
}
afterEach(() => vi.unstubAllEnvs());

describe.runIf(process.platform === "darwin")("the key in the Keychain", () => {
  const key = "ab".repeat(32);

  it("is made once, when there is none", () => {
    const k = fakeKeychain();
    expect(keychainKey({ service: "none-yet" }).toString("hex")).toBe(k.item());
  });

  it("a read that fails makes no new key: the files of the old one would be lost", () => {
    const k = fakeKeychain(key);
    k.failNext(36);
    expect(() => keychainKey({ service: "locked" })).toThrow(/exit 36/);
    expect(k.item()).toBe(key);
    expect(keychainKey({ service: "locked" }).toString("hex")).toBe(key);
  });

  it("an item that holds no key is left as it is", () => {
    const k = fakeKeychain("hunter2");
    const err = (() => {
      try {
        return keychainKey({ service: "other" });
      } catch (e) {
        return e as Error;
      }
    })();
    expect(`${err}`).toMatch(/holds no key/);
    expect(`${err}`).not.toContain("hunter2");
    expect(k.item()).toBe("hunter2");
  });

  it("another process made it in between: its key is taken", () => {
    const k = fakeKeychain(key);
    k.failNext(44); // not there at the first look
    expect(keychainKey({ service: "two-at-once" }).toString("hex")).toBe(key);
    expect(k.item()).toBe(key);
  });
});
