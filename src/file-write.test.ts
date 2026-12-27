import { spawn } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { owned } from "../scripts/test-temp.js";
import { writeAtomic } from "./file-write.js";

// 12-07: two writers shared `credentials.json.tmp`; the vault ended with 4 stray bytes and every login failed
describe("vault file writes", () => {
  it("keeps every put from 4 processes writing at once", async () => {
    const dir = mkdtempSync(join(tmpdir(), "cv-race-"));
    const file = join(dir, "credentials.json");
    const src = new URL("./credentials.ts", import.meta.url).pathname;
    const script = `import { fileCredentials } from ${JSON.stringify(src)};
const s = fileCredentials(${JSON.stringify(file)});
for (let i = 0; i < 15; i++) await s.put(\`p\${process.argv.at(-1)}-\${i}\`, { username: "u", password: "p".repeat(400) });`;
    const run = (n: number) =>
      new Promise<void>((ok, bad) => {
        const args = ["--import", "tsx", "--input-type=module", "-e", script, String(n)];
        const c = owned(spawn(process.execPath, args, { stdio: "inherit" }));
        c.on("exit", (code) => (code === 0 ? ok() : bad(new Error(`writer ${n} exit ${code}`))));
      });
    await Promise.all([0, 1, 2, 3].map(run));
    const sites = Object.keys(JSON.parse(readFileSync(file, "utf8")).sites);
    expect(sites).toHaveLength(60);
    expect(readdirSync(dir).filter((f) => f.endsWith(".tmp") || f.endsWith(".lock"))).toEqual([]);
  }, 60_000);

  it("a write that failed leaves no temp file, and one of a killed writer goes after a day", () => {
    const dir = mkdtempSync(join(tmpdir(), "cv-temp-"));
    const file = join(dir, "a.json");
    mkdirSync(join(file, "in-the-way"), { recursive: true });
    expect(() => writeAtomic(file, "text")).toThrow();
    expect(readdirSync(dir)).toEqual(["a.json"]);
    const [old, fresh, other] = ["a.json.1.00000000.tmp", "a.json.2.00000000.tmp", "mine.tmp"];
    for (const f of [old, fresh, other]) writeFileSync(join(dir, f), "");
    for (const f of [old, other]) utimesSync(join(dir, f), 1, 1);
    rmSync(file, { recursive: true });
    writeAtomic(file, "text");
    expect(readdirSync(dir).sort()).toEqual(["a.json", fresh, other]);
  });
});
