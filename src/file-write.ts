// Vault files are shared by every process on the Mac (agents, the hub, the CLI).
import { randomBytes } from "node:crypto";
import { mkdirSync, renameSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import lockfile from "proper-lockfile";

/** Write via a tmp file only this call owns, then rename: a shared `.tmp` let two writers mix bytes (12-07 vault). */
export function writeAtomic(file: string, text: string, mode = 0o600): void {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  writeFileSync(tmp, text, { mode });
  renameSync(tmp, file);
}

/** Read-modify-write under a cross-process lock (`<file>.lock`), so a write never drops another's change. */
export async function withFileLock<T>(file: string, fn: () => T | Promise<T>): Promise<T> {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  const release = await lockfile.lock(file, {
    realpath: false, // the file may not exist yet
    stale: 10_000,
    retries: { retries: 100, minTimeout: 10, maxTimeout: 200 },
  });
  try {
    return await fn();
  } finally {
    await release();
  }
}
