/**
 * The temp files and child processes of the tests, gone when they end (12-26: 22,000 folders, 23 GB, were left).
 * One folder per run, `<tmp>/credvault-tests/<pid>`; a run that was killed is cleaned by the next one.
 */
import type { ChildProcess } from "node:child_process";
import { mkdirSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const remove = (dir: string) => rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
const alive = (pid: number) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
};

/** Vitest's global setup: every worker and child inherits TMPDIR, so no test can write outside the folder. */
export default function setup() {
  const before = process.env.TMPDIR;
  const all = join(tmpdir(), "credvault-tests");
  mkdirSync(all, { recursive: true });
  for (const pid of readdirSync(all)) if (!alive(Number(pid))) remove(join(all, pid));
  const mine = join(all, String(process.pid));
  mkdirSync(mine, { recursive: true });
  process.env.TMPDIR = mine;
  const clean = () => remove(mine);
  process.once("exit", clean); // Ctrl-C can skip the teardown
  return () => {
    clean();
    process.off("exit", clean);
    if (before === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = before;
  };
}

const children = new Set<ChildProcess>();
const stopAll = () => {
  for (const c of children) c.kill("SIGKILL");
};
process.once("exit", stopAll);

/** A child that cannot outlive its test: `endChildren` runs after each one. */
export const owned = <T extends ChildProcess>(c: T): T => {
  children.add(c);
  c.once("close", () => children.delete(c));
  return c;
};
export const endChildren = async () => {
  const closed = [...children].map((c) => new Promise((ok) => c.once("close", ok)));
  stopAll();
  await Promise.all(closed);
};
