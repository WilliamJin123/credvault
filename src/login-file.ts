/** This machine's half of the logins: the last document seen, the write-ahead log and the canaries, in one sealed file. */
import { existsSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { type Cipher, isSealed, plainCipher } from "./cipher.js";
import { withFileLock, writeAtomic } from "./file-write.js";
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

/** Where `LocalLogins` is kept. `change` runs with no other process in between; the same object back writes nothing. */
export interface LoginFile {
  load(): LocalLogins;
  change(next: (now: LocalLogins) => LocalLogins): Promise<LocalLogins>;
}

const NOTHING: LocalLogins = { format: FORMAT, etag: null, doc: null, log: [], localOnly: {} };

/** One sealed 0600 file. A file that cannot be read is reported and never written over: its log is nowhere else. */
export function loginFile(path: string, cipher: Cipher = plainCipher): LoginFile {
  const file = path.startsWith("~/") ? `${homedir()}${path.slice(1)}` : path;
  let cached: { stamp: string; local: LocalLogins } | null = null;
  const load = (): LocalLogins => {
    if (!existsSync(file)) return NOTHING;
    const st = statSync(file, { bigint: true });
    const stamp = `${st.ino}:${st.mtimeNs}:${st.size}`;
    if (cached?.stamp === stamp) return cached.local;
    let local: LocalLogins;
    try {
      const raw = readFileSync(file, "utf8");
      local = JSON.parse(isSealed(raw) ? cipher.open(raw) : raw) as LocalLogins;
      if (!Array.isArray(local.log) || !local.localOnly) throw new Error("no log");
    } catch {
      // Not the cause: a parse error quotes the text.
      throw new Error(`${file}: cannot be read (another key, or damaged). It was left as it is`);
    }
    if (local.format > FORMAT) throw new Error(`${file}: written by a newer credvault`);
    cached = { stamp, local };
    return local;
  };
  return {
    load,
    async change(next) {
      for (;;) {
        const done = await withFileLock(file, (held) => {
          const now = load();
          const then = next(now);
          if (then === now) return now;
          // A process that slept can have lost the lock: then another one's edit is in the file.
          return writeAtomic(file, cipher.seal(JSON.stringify(then)), 0o600, held) ? then : null;
        });
        if (done) return done;
      }
    },
  };
}
