/**
 * An append-only JSONL file whose rows are hash-chained: each row carries
 * `prev` (the hash of the row before it, "" for the first) and `hash`
 * (SHA-256 over prev + the row's own fields). Editing, dropping or
 * reordering any row breaks every hash after it, so `verify` finds
 * tampering; nothing here stops it. The audit ledger is built on it, and
 * any other ledger an app keeps can be.
 */
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { appendFile, chmod, mkdir, open } from "node:fs/promises";
import { dirname } from "node:path";
import { createInterface } from "node:readline";
import { withFileLock } from "./file-write.js";
import { tailJson } from "./tail.js";

export interface Chained {
  prev: string;
  hash: string;
}

/** Hash of one row: `prev`, then the row's fields in key order, so the value is stable however it was built. */
export function rowHash(prev: string, row: object): string {
  const fields = row as Record<string, unknown>;
  // An undefined field is not in the JSON line, so it is not in the hash either.
  const keys = Object.keys(fields)
    .filter((k) => k !== "prev" && k !== "hash" && fields[k] !== undefined)
    .sort();
  const h = createHash("sha256").update(prev);
  for (const k of keys) h.update("\0").update(k).update("=").update(JSON.stringify(fields[k]));
  return h.digest("hex");
}

export interface ChainedFile<T extends object> {
  /** Appends the row with its chain fields. Several processes may append to one file: each append takes its lock. */
  append(row: T): Promise<T & Chained>;
  /** Newest last; the chain fields come along. */
  recent(n?: number): Promise<(T & Chained)[]>;
}

/**
 * The whole file checked: `brokenAt` is the first row (0-based) whose hash
 * or prev does not fit. Rows written before chaining (no `hash`) may only
 * lead the file; they are counted in `unchained`, never verified.
 * `breaks` counts the places that do not fit, and from row `soundFrom` to the
 * end the chain holds: one old break does not hide a new one.
 */
export interface Verification {
  rows: number;
  unchained: number;
  ok: boolean;
  brokenAt: number | null;
  breaks: number;
  soundFrom: number;
}

export function chainedFile<T extends object>(path: string): ChainedFile<T> {
  let ready: Promise<void> | null = null;
  /** The last hash, and the size of the file when it was last: another size, and somebody else wrote. */
  let tip = "";
  let size = -1;
  let queue: Promise<unknown> = Promise.resolve();
  const ensure = () =>
    (ready ??= (async () => {
      await mkdir(dirname(path), { recursive: true, mode: 0o700 });
      await appendFile(path, "", { mode: 0o600 });
      await chmod(path, 0o600);
    })());
  return {
    append(row) {
      const next = queue.then(async () => {
        await ensure();
        return withFileLock(path, async () => {
          const end = await endOf(path);
          if (end.size !== size) tip = await lastHash(path);
          const chained = { ...row, prev: tip, hash: rowHash(tip, row) };
          // A line cut off by a crash stays as it is, a break of its own: this row starts on a new line.
          const line = `${end.torn ? "\n" : ""}${JSON.stringify(chained)}\n`;
          size = -1; // a failed write leaves the size unknown
          await appendFile(path, line, { mode: 0o600 });
          tip = chained.hash;
          size = end.size + Buffer.byteLength(line);
          return chained;
        });
      });
      queue = next.catch(() => undefined);
      return next;
    },
    async recent(n = 50) {
      return tailJson<T & Chained>(path, n);
    },
  };
}

async function endOf(path: string): Promise<{ size: number; torn: boolean }> {
  const fh = await open(path, "r");
  try {
    const { size } = await fh.stat();
    const last = Buffer.alloc(1);
    if (size) await fh.read(last, 0, 1, size - 1);
    return { size, torn: size > 0 && last[0] !== 10 };
  } finally {
    await fh.close();
  }
}

/** The hash the next row carries as `prev`. */
async function lastHash(path: string): Promise<string> {
  // Two lines: the last may be cut off by a crash.
  const last = (await tailJson<Partial<Chained>>(path, 2)).at(-1);
  if (typeof last?.hash === "string") return last.hash;
  // A file from before chaining: the first chained row binds every old line, so nothing
  // can be slipped in front of the chain later. Read whole once, here only.
  return last ? prefixHash(path) : "";
}

async function openLines(path: string): Promise<AsyncIterable<string> | null> {
  try {
    const stream = createReadStream(path, { encoding: "utf8" });
    await new Promise<void>((ok, no) => stream.once("open", () => ok()).once("error", no));
    return createInterface({ input: stream, crlfDelay: Infinity });
  } catch {
    return null;
  }
}

/** SHA-256 over the file's unchained lines, in order: what the first chained row's `prev` carries. */
async function prefixHash(path: string): Promise<string> {
  const lines = await openLines(path);
  const h = createHash("sha256");
  if (lines) for await (const line of lines) if (line) h.update(line).update("\n");
  return h.digest("hex");
}

/** Walk every row from the start. */
export async function verifyChain(path: string): Promise<Verification> {
  const lines = await openLines(path);
  if (!lines) return { rows: 0, unchained: 0, ok: true, brokenAt: null, breaks: 0, soundFrom: 0 };
  let prev = "";
  let rows = 0;
  let unchained = 0;
  let brokenAt: number | null = null;
  let breaks = 0;
  let soundFrom = 0;
  /** Row `i` does not fit; the chain holds again from row `from`. */
  const broken = (i: number, from: number) => {
    brokenAt ??= i;
    breaks++;
    soundFrom = from;
  };
  const prefix = createHash("sha256");
  // Streamed line by line: a ledger is read from the end everywhere else, whole only here.
  for await (const line of lines) {
    if (!line) continue;
    const i = rows++;
    let row: Record<string, unknown>;
    try {
      row = JSON.parse(line) as Record<string, unknown>;
    } catch {
      broken(i, i + 1);
      continue;
    }
    if (!("hash" in row) && unchained === i) {
      unchained++;
      prefix.update(line).update("\n");
      continue;
    }
    if (i === unchained && unchained > 0) prev = prefix.digest("hex");
    if (row.hash !== rowHash(String(row.prev), row)) broken(i, i + 1);
    else if (row.prev !== prev) broken(i, i);
    if (typeof row.hash === "string") prev = row.hash;
  }
  return { rows, unchained, ok: brokenAt === null, brokenAt, breaks, soundFrom };
}
