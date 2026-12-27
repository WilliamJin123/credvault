// Vault files are shared by every process on the Mac (agents, the hub, the CLI).
import { randomBytes } from "node:crypto";
import {
  closeSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readdirSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";
import lockfile from "proper-lockfile";

const DAY_MS = 86_400_000;

/**
 * `text` in a new file that only this call owns, on disk, then `place` gives it its name. The temp
 * file is gone afterwards, also when a step failed (a full disk). One that a killed writer left goes
 * with `sweepTemps`.
 */
export function writeVia(
  tmp: string,
  text: string,
  place: (tmp: string) => void,
  mode = 0o600,
): void {
  const fd = openSync(tmp, "wx", mode);
  try {
    try {
      writeFileSync(fd, text);
      fsyncSync(fd); // else a power cut can leave the new name on an empty file
    } finally {
      closeSync(fd);
    }
    place(tmp);
  } finally {
    rmSync(tmp, { force: true });
  }
}

/** Remove temp files older than a day: their writers were killed. Never fails a write that is done. */
export function sweepTemps(dir: string, isTemp: (name: string) => boolean): void {
  for (const name of readdirSync(dir).filter(isTemp)) {
    try {
      const file = join(dir, name);
      if (Date.now() - statSync(file).mtimeMs > DAY_MS) rmSync(file, { force: true });
    } catch {} // gone already, or not ours to remove
  }
}

/** Write via a tmp file only this call owns, then rename: a shared `.tmp` let two writers mix bytes (12-07 vault). */
export function writeAtomic(file: string, text: string, mode = 0o600): void {
  const dir = dirname(file);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`;
  writeVia(tmp, text, () => renameSync(tmp, file), mode);
  syncFolder(dir);
  sweepTemps(dir, (n) => n.startsWith(`${basename(file)}.`) && /\.\d+\.[0-9a-f]{8}\.tmp$/.test(n));
}

/** The new name on disk too: a power cut after this keeps the write. Not every file system can; then as before. */
export function syncFolder(dir: string): void {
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
 * change. Only a held lock is waited for; a folder that cannot be written fails at once.
 */
export async function withFileLock<T>(
  file: string,
  fn: () => T | Promise<T>,
  waitMs = LOCK_WAIT_MS,
): Promise<T> {
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  const end = Date.now() + waitMs;
  let release: () => Promise<void>;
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
  const inode = () => {
    try {
      return statSync(`${file}.lock`).ino;
    } catch {
      return null; // taken over, and let go again
    }
  };
  const mine = inode();
  try {
    return await fn();
  } finally {
    // Another process has it now: its lock is not ours to end.
    if (mine !== null && inode() === mine) await release().catch(() => undefined);
  }
}
