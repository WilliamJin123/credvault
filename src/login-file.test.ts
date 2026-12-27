/**
 * The local folder. Every race of a slow process is played on purpose, then many real processes
 * write at one instant and are killed at random. Long: RACE_ROUNDS=4000 KILL_MS=60000.
 */
import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { owned } from "../scripts/test-temp.js";
import type { Edit } from "./login-doc.js";
import { type LocalLogins, loginFile } from "./login-file.js";

/** Runs right before and right after the next `link`: what other processes do while this one sleeps. */
const at: { before?: (() => void) | undefined; after?: (() => void) | undefined } = {};
vi.mock("node:fs", async (original) => {
  const fs = await original<typeof import("node:fs")>();
  const once = (when: "before" | "after") => {
    const fn = at[when];
    at[when] = undefined;
    fn?.();
  };
  return {
    ...fs,
    linkSync(from: string, to: string) {
      once("before");
      fs.linkSync(from, to);
      once("after");
    },
  };
});
afterEach(() => Object.assign(at, { before: undefined, after: undefined }));

const folder = () => join(mkdtempSync(join(tmpdir(), "cv-folder-")), "logins");
const adds = (id: string) => (l: LocalLogins) => ({ ...l, log: [...l.log, { id } as Edit] });
const ids = (dir: string) =>
  loginFile(dir)
    .load()
    .log.map((e) => e.id);
/** `n` changes of another process, all done when this returns: a change waits only when it lost. */
const others = (dir: string, n: number) => {
  const f = loginFile(dir);
  for (let i = 0; i < n; i++) void f.change(adds(`other${i}`));
};

describe("a process that sleeps while others write", () => {
  // 3: its number is taken. 30: its number was cleaned, so the name is free again.
  it.each([3, 30])("before its write, for %i writes: all are kept", async (n) => {
    const dir = folder();
    await loginFile(dir).change(adds("first"));
    at.before = () => others(dir, n);
    await loginFile(dir).change(adds("slow"));
    const got = ids(dir);
    expect(got).toHaveLength(n + 2);
    expect(got.at(-1)).toBe("slow");
  });

  it.each([3, 30])("after its write, for %i writes: it is kept once", async (n) => {
    const dir = folder();
    await loginFile(dir).change(adds("first"));
    at.after = () => others(dir, n);
    await loginFile(dir).change(adds("slow"));
    expect(ids(dir).filter((id) => id === "slow")).toHaveLength(1);
    expect(ids(dir)).toHaveLength(n + 2);
  });

  it("so long that nobody can tell: it says so", async () => {
    const dir = folder();
    at.after = () => others(dir, 250);
    await expect(loginFile(dir).change(adds("slow"))).rejects.toThrow(/cannot tell/);
  }, 60_000); // 250 synced writes: over 5 s on a busy disk
});

describe("the folder", () => {
  it("keeps a few states, and reads the highest", async () => {
    const dir = folder();
    others(dir, 20);
    expect(readdirSync(dir)).toHaveLength(8);
    expect(ids(dir)).toHaveLength(20);
  });

  it("a newest state that cannot be read is refused, not skipped for the one before", async () => {
    const dir = folder();
    others(dir, 3);
    const bad = join(dir, "000000000004");
    writeFileSync(bad, "hunter2");
    const f = loginFile(dir);
    expect(() => f.load()).toThrow(/000000000004: cannot be read/);
    await expect(f.change(adds("x"))).rejects.toThrow(/cannot be read/);
    expect(readFileSync(bad, "utf8")).toBe("hunter2");
    expect(readdirSync(dir)).toHaveLength(4);
  });

  it("a path that is a file is refused", async () => {
    const dir = folder();
    writeFileSync(dir, "{}");
    expect(() => loginFile(dir).load()).toThrow(/need a folder/);
  });

  it("a full disk keeps nothing and leaves no temp file; one of a killed writer goes after a day", async () => {
    const dir = folder();
    others(dir, 1);
    at.before = () => {
      throw Object.assign(new Error("full"), { code: "ENOSPC" });
    };
    await expect(loginFile(dir).change(adds("x"))).rejects.toThrow("full");
    expect(readdirSync(dir)).toEqual(["000000000001"]);
    const [old, fresh] = ["1.0123456789ab.tmp", "2.0123456789ab.tmp"];
    for (const f of [old, fresh]) writeFileSync(join(dir, f), "");
    utimesSync(join(dir, old), 1, 1);
    others(dir, 1);
    expect(readdirSync(dir).filter((f) => f.endsWith(".tmp"))).toEqual([fresh]);
  });
});

describe("many processes", () => {
  const src = JSON.stringify(new URL("./login-file.ts", import.meta.url).pathname);
  const start = (script: string, args: (string | number)[]) =>
    owned(
      spawn(
        process.execPath,
        ["--import", "tsx", "--input-type=module", "-e", script, ...args.map(String)],
        { stdio: ["ignore", "pipe", "inherit"] },
      ),
    );
  const output = (c: ReturnType<typeof start>) => {
    let text = "";
    c.stdout?.on("data", (d) => {
      text += d;
    });
    return new Promise<string>((ok) => c.on("close", () => ok(text)));
  };

  it("6 at one instant, round after round: every change that returned is there once", async () => {
    const rounds = Number(process.env.RACE_ROUNDS ?? 60);
    const dir = folder();
    const script = `import { loginFile } from ${src};
const [dir, me, from, rounds] = process.argv.slice(1);
for (let k = 0; k < Number(rounds); k++) {
  const f = loginFile(dir + "/" + k);
  while (Number(from) + k * 40 - Date.now() > 3) await new Promise((r) => setTimeout(r, 1));
  while (Date.now() < Number(from) + k * 40);
  await f.change((l) => ({ ...l, log: [...l.log, { id: me, pad: "p".repeat(100_000) }] }));
  console.log(me + " " + k);
}`;
    // at most 100 rounds on the disk: 4,000 at once took 8 GB
    for (let done = 0; done < rounds; done += 100) {
      const now = Math.min(100, rounds - done);
      const from = Date.now() + 1_500;
      const said = await Promise.all(
        [1, 2, 3, 4, 5, 6].map((me) => output(start(script, [dir, me, from, now]))),
      );
      expect(said.flatMap((s) => s.trim().split("\n"))).toHaveLength(6 * now);
      for (let k = 0; k < now; k++)
        expect(ids(join(dir, String(k))).sort()).toEqual(["1", "2", "3", "4", "5", "6"]);
      rmSync(dir, { recursive: true });
    }
  }, 3_600_000);

  it("killed at random: no change that returned is lost, and the folder still reads", async () => {
    const dir = folder();
    const end = Date.now() + Number(process.env.KILL_MS ?? 4_000);
    const script = `import { loginFile } from ${src};
const f = loginFile(process.argv[1]);
for (let i = 0; ; i++) {
  const id = process.pid + "-" + i;
  await f.change((l) => ({ ...l, log: [...l.log, { id, pad: "p".repeat(2_000) }] }));
  console.log(id);
}`;
    const acked: string[] = [];
    await Promise.all(
      [1, 2, 3, 4].map(async () => {
        while (Date.now() < end || acked.length <= 20) {
          const c = start(script, [dir]);
          const said = output(c);
          // from its first kept change on: a slow start is not a kill in the middle of a write
          await new Promise((r) => c.stdout?.once("data", r));
          await new Promise((r) => setTimeout(r, Math.random() * 1_000));
          c.kill("SIGKILL");
          acked.push(...(await said).split("\n").slice(0, -1));
        }
      }),
    );
    const have = ids(dir);
    expect(acked.length).toBeGreaterThan(20);
    expect(acked.filter((id) => !have.includes(id))).toEqual([]);
    expect(new Set(have).size).toBe(have.length);
  }, 3_600_000);
});
