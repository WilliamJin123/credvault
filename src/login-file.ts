/**
 * This machine's half of the logins: the last document seen, the write-ahead log and the canaries.
 *
 * A folder of sealed files, one per state: `000000000042`, the highest number is the state. A change
 * reads number n and makes n+1 with `link`, which fails when the name is taken: a compare-and-swap,
 * so no lock can go stale and no two processes write over each other. Why a slow process loses
 * nothing: how-it-works/local-login-folder.md.
 */
import { randomBytes } from "node:crypto";
import {
  closeSync,
  fstatSync,
  linkSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  rmSync,
} from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { type Cipher, isSealed, plainCipher } from "./cipher.js";
import { sweepTemps, syncFolder, writeVia } from "./file-write.js";
import { type Edit, FORMAT, type LoginDoc, type Raw } from "./login-doc.js";

/** What this machine holds. */
export interface LocalLogins {
  format: number;
  /** The last document seen in S3, and its etag. */
  etag: string | null;
  doc: LoginDoc | null;
  /** The write-ahead log: edits not known to be in S3, in order. */
  log: Edit[];
  /** Canaries. They never travel. */
  localOnly: Record<string, Raw>;
}

/**
 * Where `LocalLogins` is kept. `change` lands on exactly the state `next` was given, else `next` is
 * asked again; the same object back writes nothing.
 */
export interface LoginFile {
  load(): LocalLogins;
  change(next: (now: LocalLogins) => LocalLogins): Promise<LocalLogins>;
}

/** Too many processes write at once: nothing of this change was kept. */
export class LocalBusy extends Error {
  constructor(dir: string) {
    super(`${dir}: ${TRIES} times another process wrote first`);
    this.name = "LocalBusy";
  }
}

const NOTHING: LocalLogins = { format: FORMAT, etag: null, doc: null, log: [], localOnly: {} };

/** States kept on disk. One is enough for the rule; more leave a slow reader its file, and a person a way back. */
const KEEP = 8;
/** Ids of the last writes in each state: which write made which number. */
const WRITES = 200;
const TRIES = 300;
const PAUSE_MS = 50;

interface State {
  n: number;
  local: LocalLogins;
  /** The write that made state n is the last, the one of n-1 stands before it. */
  writes: string[];
}

/** 0600 files in a 0700 folder. A newest state that cannot be read is reported, never skipped for the one before it: its log is nowhere else. */
export function loginFile(path: string, cipher: Cipher = plainCipher): LoginFile {
  const dir = path.startsWith("~/") ? `${homedir()}${path.slice(1)}` : path;
  const nameOf = (n: number) => join(dir, String(n).padStart(12, "0"));
  let cached: { stamp: string; state: State } | null = null;

  /** The numbers there are. */
  const numbers = (): number[] => {
    try {
      return readdirSync(dir)
        .filter((f) => /^\d{12}$/.test(f))
        .map(Number);
    } catch (err) {
      const { code } = err as NodeJS.ErrnoException;
      if (code === "ENOENT") return [];
      if (code === "ENOTDIR") throw new Error(`${dir}: is a file; the logins need a folder`);
      throw err;
    }
  };
  const highest = () => Math.max(0, ...numbers());
  const open = (n: number): number | null => {
    try {
      return openSync(nameOf(n), "r");
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return null; // cleaned: there are newer ones
      throw err;
    }
  };
  const newest = (): State => {
    for (let i = 0; i < TRIES; i++) {
      const n = highest();
      if (!n) return { n, local: NOTHING, writes: [] };
      const fd = open(n);
      if (fd === null) continue;
      try {
        const st = fstatSync(fd, { bigint: true });
        const stamp = `${n}:${st.ino}:${st.mtimeNs}`;
        if (cached?.stamp === stamp) return cached.state;
        // Still the highest, so never cleaned: this is n, not what a slow process put at a free old number.
        if (highest() !== n) continue;
        cached = { stamp, state: parse(n, () => readFileSync(fd, "utf8")) };
        return cached.state;
      } finally {
        closeSync(fd);
      }
    }
    throw new LocalBusy(dir);
  };
  const parse = (n: number, read: () => string): State => {
    let got: LocalLogins & { writes: string[] };
    try {
      const raw = read();
      got = JSON.parse(isSealed(raw) ? cipher.open(raw) : raw);
      if (!Array.isArray(got.log) || !got.localOnly || !Array.isArray(got.writes))
        throw new Error();
    } catch {
      // Not the cause: a parse error quotes the text.
      throw new Error(
        `${nameOf(n)}: cannot be read (another key, or damaged). It was left as it is`,
      );
    }
    if (got.format > FORMAT) throw new Error(`${nameOf(n)}: written by a newer credvault`);
    const { writes, ...local } = got;
    return { n, local, writes };
  };

  /** `then` as the state after `had`. False: another process was first, and nothing was kept. */
  const add = (had: State, then: LocalLogins): boolean => {
    const id = randomBytes(6).toString("hex");
    const n = had.n + 1;
    const writes = [...had.writes, id].slice(-WRITES);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    try {
      writeVia(
        join(dir, `${process.pid}.${id}.tmp`),
        cipher.seal(JSON.stringify({ ...then, writes })),
        (tmp) => linkSync(tmp, nameOf(n)),
      );
    } catch (err) {
      const { code } = err as NodeJS.ErrnoException;
      if (code === "EEXIST" || code === "ENOENT") return false;
      throw err;
    }
    syncFolder(dir);
    // The name was free. Because nobody had made n yet, or because n was made and cleaned while this
    // process slept? The newest state knows which write made n.
    const now = newest();
    if (now.n < n) return false;
    const made = now.writes.at(-1 - (now.n - n));
    if (made === undefined)
      throw new Error(`${dir}: ${now.n - n} writes since; cannot tell if this one was kept`);
    if (made !== id) return false;
    clean(now.n);
    return true;
  };
  /** The change is safe already: what cannot be removed stays for the next one. */
  const clean = (top: number) => {
    try {
      for (const n of numbers()) if (n <= top - KEEP) rmSync(nameOf(n), { force: true });
      sweepTemps(dir, (f) => /^\d+\.[0-9a-f]{12}\.tmp$/.test(f));
    } catch {}
  };

  return {
    load: () => newest().local,
    async change(next) {
      for (let i = 0; i < TRIES; i++) {
        const had = newest();
        const then = next(had.local);
        if (then === had.local || add(had, then)) return then;
        await new Promise((r) => setTimeout(r, Math.random() * PAUSE_MS));
      }
      throw new LocalBusy(dir);
    },
  };
}
