#!/usr/bin/env node
// Secrets without printing them. A source is an env file (KEY=VALUE lines) or an SSM parameter
// (/app/..., KEY=VALUE lines or one JSON object). Moved here from wren/scripts (2026-12-21, WA-1838.4).
//   node scripts/secrets.mjs keys <source>             names and value lengths, never values
//   node scripts/secrets.mjs run <source> -- <command>  the command with every key in its env;
//                                                       any value in its output is masked. One
//                                                       argument: a shell string ($KEY expands);
//                                                       several: argv as given, no shell
//   node scripts/secrets.mjs set KEY=VAR KEY==text -KEY only inside `run <env file>`: rewrites
//                                                       that file (KEY from $VAR or the literal
//                                                       text; -KEY drops it). The old line stays
//                                                       commented, dated: the way back. !KEY
//                                                       deletes the line, no comment (a revoked value)
// The agent's Bash guard (~/.claude/hooks/no-secret-print.py) sends raw reads here.
import { execFileSync, spawn } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { parseEnv } from "node:util";

/** The source's keys and values, whatever its shape. */
export function parse(text) {
  const t = text.trim();
  if (t.startsWith("{")) {
    const o = JSON.parse(t);
    return Object.fromEntries(
      Object.entries(o).map(([k, v]) => [k, typeof v === "string" ? v : JSON.stringify(v)]),
    );
  }
  // Node's own rules, the ones `process.loadEnvFile` reads with at runtime: a bare value keeps
  // its inner spaces and ends at an inline `# note`.
  const values = { ...parseEnv(t) };
  // One bare secret (a password, a private key, a JSON list) has no name of its own: VALUE.
  return t && !Object.keys(values).length ? { VALUE: t } : values;
}

/** `text` with every value of 6+ characters replaced by its key's name, longest first. */
export function mask(text, values) {
  const pairs = Object.entries(values)
    .filter(([, v]) => v.length >= 6)
    .sort((a, b) => b[1].length - a[1].length);
  for (const [k, v] of pairs) text = text.split(v).join(`[${k}]`);
  return text;
}

/** An SSM parameter name, not a file path. */
const isSsm = (source) => /^\/[\w/-]+$/.test(source) && !source.startsWith("/Users");

function load(source) {
  const text = isSsm(source)
    ? execFileSync(
        "aws",
        [
          "ssm",
          "get-parameter",
          "--name",
          source,
          "--with-decryption",
          "--query",
          "Parameter.Value",
          "--output",
          "text",
        ],
        { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
      )
    : readFileSync(source, "utf8");
  return parse(text);
}

/** `text` with each change applied; the line it replaces kept as a dated comment (`!KEY`: not kept). */
export function setLines(text, changes, env, day = new Date().toISOString().slice(0, 10)) {
  let out = text;
  for (const c of changes) {
    if (c.startsWith("!")) {
      out = out.replace(new RegExp(`^(?:export +)?${c.slice(1)}=.*\\n?`, "m"), "");
      continue;
    }
    const drop = c.startsWith("-");
    const m = drop ? [null, c.slice(1)] : c.match(/^([A-Za-z_]\w*)==?(.*)$/);
    if (!m) throw new Error(`not KEY=VAR, KEY==text or -KEY: ${c}`);
    const key = m[1];
    const given = drop ? null : c.includes("==") ? m[2] : env[m[2]];
    // A value with a space or a `#` is quoted, or `parse` would read it as a note.
    const value =
      given !== null && given !== undefined && /[\s#]/.test(given) ? JSON.stringify(given) : given;
    if (value === undefined) throw new Error(`$${m[2]} is not set`);
    const line = new RegExp(`^(export +)?${key}=.*$`, "m");
    const kept = (old, word = "") =>
      `# before ${day}: ${old}${value === null ? "" : `\n${word}${key}=${value}`}`;
    if (line.test(out)) out = out.replace(line, kept);
    else if (value !== null) out = `${out.replace(/\n*$/, "\n")}${key}=${value}\n`;
  }
  return out;
}

const [cmd, source, ...rest] = process.argv.slice(2);
if (import.meta.url === `file://${process.argv[1]}` && cmd === "set") {
  const file = process.env.SECRETS_SOURCE;
  if (!file || isSsm(file)) {
    console.error("set runs inside `secrets.mjs run <env file> -- ...` only");
    process.exit(2);
  }
  const changes = process.argv.slice(3);
  writeFileSync(file, setLines(readFileSync(file, "utf8"), changes, process.env));
  console.log(`set ${changes.map((c) => c.split("=")[0]).join(", ")}`);
} else if (import.meta.url === `file://${process.argv[1]}`) {
  if (!source || !["keys", "run"].includes(cmd)) {
    console.error("usage: secrets.mjs keys <file|/ssm/name> | run <file|/ssm/name> -- <command>");
    process.exit(2);
  }
  const values = load(source);
  if (cmd === "keys") {
    for (const [k, v] of Object.entries(values)) console.log(`${k}  (${v.length} chars)`);
  } else {
    const argv = rest[0] === "--" ? rest.slice(1) : rest;
    // one argument: a shell string; several: each stays whole (a quoted ask, `sh -c '<script>'`)
    const [file, ...args] = argv.length === 1 ? ["sh", "-c", argv[0]] : argv;
    const child = spawn(file, args, {
      // A shell startup file sets PATH in shell words; taken as text it would hide every program.
      env: { ...process.env, ...values, PATH: process.env.PATH, SECRETS_SOURCE: source },
      stdio: ["inherit", "pipe", "pipe"],
    });
    // Whole lines only, so a value split across two reads is still masked.
    const pipe = (from, to) => {
      let held = "";
      from.on("data", (d) => {
        held += d;
        const cut = held.lastIndexOf("\n") + 1;
        to.write(mask(held.slice(0, cut), values));
        held = held.slice(cut);
      });
      return new Promise((done) => from.on("end", () => done(to.write(mask(held, values)))));
    };
    const ends = [pipe(child.stdout, process.stdout), pipe(child.stderr, process.stderr)];
    // reader gone (`| head`): stop quietly, like a shell pipe
    process.stdout.on("error", (err) => {
      if (err.code !== "EPIPE") throw err;
      child.kill();
      process.exit(0);
    });
    // no shell to say "not found": a missing program is an error event
    child.on("error", (err) => {
      console.error(`secrets.mjs: ${file}: ${err.message}`);
      process.exit(127);
    });
    child.on("close", async (code) => {
      await Promise.all(ends);
      process.exit(code ?? 1);
    });
  }
}
