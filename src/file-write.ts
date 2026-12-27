// Vault files are shared by every process on the Mac (agents, the hub, the CLI).
import { randomBytes } from "node:crypto";
import {
  closeSync,
  fsyncSync,
  mkdirSync,
  openSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { dirname } from "node:path";
import lockfile from "proper-lockfile";

/**
 * Write via a tmp file only this call owns, then rename: a shared `.tmp` let two writers mix bytes (12-07 vault).
 * `still` is asked last, right before the rename: false writes nothing. Answers whether it was written.
 */
export function writeAtomic(file: string, text: string, mode = 0o600, still = () => true): boolean {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  const fd = openSync(tmp, "wx", mode);
  try {
    writeFileSync(fd, text);
    fsyncSync(fd); // else a power cut can leave the new name on an empty file
  } finally {
    closeSync(fd);
  }
  if (!still()) {
    rmSync(tmp, { force: true });
    return false;
  }
  renameSync(tmp, file);
  syncFolder(dirname(file));
  return true;
}

/** The new name on disk too: a power cut after this keeps the write. Not every file system can; then as before. */
function syncFolder(dir: string): void {
  let fd: number | undefined;
  try {
    fd = openSync(dir, "r");
    fsyncSync(fd);
  } catch {
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/** Another process held the lock for all of the wait; `fn` did not run. */
export class LockBusy extends Error {
  constructor(file: string, waitMs: number) {
    super(`${file}: still locked after ${waitMs} ms`);
    this.name = "LockBusy";
  }
}

const LOCK_WAIT_MS = 20_000;

/**
 * Read-modify-write under a cross-process lock (`<file>.lock`), so a write never drops another's
 * change. Only a held lock is waited for; a folder that cannot be written fails at once. A process
 * that was stopped for 10 s can lose the lock while `fn` runs: `held` says whether it is still ours.
 */
export async function withFileLock<T>(
  file: string,
  fn: (held: () => boolean) => T | Promise<T>,
  waitMs = LOCK_WAIT_MS,
): Promise<T> {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  const end = Date.now() + waitMs;
  let release: () => Promise<void>;
  let held = () => true;
  for (let pause = 10; ; pause = Math.min(pause * 2, 80)) {
    try {
      release = await lockfile.lock(file, {
        realpath: false, // the file may not exist yet
        stale: 10_000,
        // A Mac that slept while `fn` ran: the default throws outside any caller and ends the process.
        onCompromised: () => {},
      });
      break;
    } catch (err) {
      if ((err as { code?: string }).code !== "ELOCKED") throw err;
      if (Date.now() >= end) throw new LockBusy(file, waitMs);
      await new Promise((r) => setTimeout(r, pause * (0.5 + Math.random())));
    }
  }
  try {
    const inode = () => {
      try {
        return statSync(`${file}.lock`).ino;
      } catch {
        return null; // taken over, and let go again
      }
    };
    const mine = inode();
    held = () => mine !== null && inode() === mine;
    return await fn(held);
  } finally {
    // Another process has it now: its lock is not ours to end.
    if (held()) await release().catch(() => undefined);
  }
}
