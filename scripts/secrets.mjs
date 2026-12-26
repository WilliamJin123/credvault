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

/** A private key, padded base64 or `word==`: read as lines, `parseEnv` would list the secret as a name. */
const isBare = (t) =>
  t.startsWith("-----BEGIN ") ||
  /^[^=\s]+==$/.test(t) ||
  (t.length >= 8 && t.length % 4 === 0 && /^[A-Za-z0-9+/]+={1,2}$/.test(t));

/** The source's keys and values, whatever its shape. */
export function parse(text) {
  const t = text.trim();
  if (isBare(t)) return { VALUE: t };
  if (t.startsWith("{")) {
    let o;
    try {
      o = JSON.parse(t);
    } catch {
      // The parser's own message quotes the text, which is the secret.
      throw new Error("the source starts with { but is not valid JSON");
    }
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
  // A command may print one line of a multiline value (head, grep), so each line counts too.
  const pairs = Object.entries(values)
    .flatMap(([k, v]) => [v, ...v.split("\n").map((l) => l.trim())].map((part) => [k, part]))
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

/** `value` as one line that `parse` reads back unchanged. */
function written(value) {
  const double = `"${value.replace(/\n/g, "\\n")}"`;
  const quoted = [double, `'${value}'`, `\`${value}\``];
  const found = (/[\s#]/.test(value) ? quoted : [value, ...quoted]).find(
    (c) => !/[\r\n]/.test(c) && parseEnv(`K=${c}`).K === value,
  );
  if (found === undefined) throw new Error("that value cannot be written to an env file unchanged");
  return found;
}

/** Every entry of `key`; a quoted value may run over several lines. */
const entries = (key) =>
  new RegExp(
    `^[ \\t]*(export +)?${key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}[ \\t]*=(?:[ \\t]*(?:"[^"]*"|'[^']*'|\`[^\`]*\`))?.*(\\n?)`,
    "gm",
  );

/** `text` with each change applied; the lines it replaces kept as dated comments (`!KEY`: not kept). */
export function setLines(text, changes, env, day = new Date().toISOString().slice(0, 10)) {
  const body = text.replace(/^\s*#.*$/gm, "").trim();
  // Adding a line to JSON or to a bare secret would leave neither readable.
  if (body && (body.startsWith("{") || isBare(body) || !Object.keys(parseEnv(body)).length))
    throw new Error("not an env file (JSON or one bare secret): edit it where it was made");
  let out = text;
  for (const [i, c] of changes.entries()) {
    const erase = c.startsWith("!");
    const drop = erase || c.startsWith("-");
    const m = drop ? [null, c.slice(1)] : c.match(/^([A-Za-z_]\w*)==?([\s\S]*)$/);
    // Never echo the argument: it may be a secret typed in the wrong form.
    if (!m) throw new Error(`change ${i + 1} is not KEY=VAR, KEY==text, -KEY or !KEY`);
    const key = m[1];
    const given = drop ? null : c.includes("==") ? m[2] : env[m[2]];
    if (given === undefined)
      throw new Error(`${key}: that variable is not set (KEY==text writes literal text)`);
    const line = entries(key);
    if (drop && out.search(line) < 0)
      throw new Error(`change ${i + 1}: the file has no such key (\`keys\` lists them)`);
    if (erase) {
      out = out.replace(line, "");
      continue;
    }
    const value = given === null ? null : written(given);
    let added = value === null;
    if (out.search(line) >= 0)
      out = out.replace(line, (old, word = "", end = "") => {
        const note = old.slice(0, old.length - end.length).replace(/^/gm, `# before ${day}: `);
        const next = added ? "" : `\n${word}${key}=${value}`;
        added = true;
        return `${note}${next}${end}`;
      });
    else if (value !== null) out = `${out.replace(/\n*$/, "\n")}${key}=${value}\n`;
  }
  return out;
}

const [cmd, source, ...rest] = process.argv.slice(2);
const isMain = import.meta.url === `file://${process.argv[1]}`;
// One line, no stack: Node's own report prints source lines and error objects.
if (isMain)
  process.on("uncaughtException", (err) => {
    console.error(`secrets.mjs: ${err.message}`);
    process.exit(1);
  });
if (isMain && cmd === "set") {
  const file = process.env.SECRETS_SOURCE;
  if (!file || isSsm(file)) {
    console.error("set runs inside `secrets.mjs run <env file> -- ...` only");
    process.exit(2);
  }
  const changes = process.argv.slice(3);
  writeFileSync(file, setLines(readFileSync(file, "utf8"), changes, process.env));
  console.log(`set ${changes.map((c) => c.split("=")[0]).join(", ")}`);
} else if (isMain) {
  const argv = rest[0] === "--" ? rest.slice(1) : rest;
  if (!source || !["keys", "run"].includes(cmd) || (cmd === "run" && !argv.length)) {
    console.error("usage: secrets.mjs keys <file|/ssm/name> | run <file|/ssm/name> -- <command>");
    process.exit(2);
  }
  const values = load(source);
  if (cmd === "keys") {
    for (const [k, v] of Object.entries(values)) console.log(`${k}  (${v.length} chars)`);
  } else {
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
