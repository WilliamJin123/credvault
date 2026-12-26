import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "vitest";
import { mask, parse, setLines } from "./secrets.mjs";

test("set keeps the old line as a dated comment", () => {
  const t = "A=1\nB=2\n";
  assert.equal(setLines(t, ["A==x"], {}, "D"), "# before D: A=1\nA=x\nB=2\n");
  assert.equal(setLines(t, ["B=V"], { V: "y" }, "D"), "A=1\n# before D: B=2\nB=y\n");
  assert.equal(setLines(t, ["-A", "C==z"], {}, "D"), "# before D: A=1\nB=2\nC=z\n");
  assert.throws(() => setLines(t, ["A=NOPE"], {}, "D"));
  assert.equal(setLines(t, ["!A"], {}, "D"), "B=2\n");
});

test("parse drops an inline note after a bare value and keeps a quoted one whole", () => {
  const t =
    'A=abc-1 #me@x.example (note)\nB="two words # kept"\nC=plain\nD=x=y\nE=a b, c\nF={"k":"v w"}\n';
  assert.deepEqual(parse(t), {
    A: "abc-1",
    B: "two words # kept",
    C: "plain",
    D: "x=y",
    E: "a b, c",
    F: '{"k":"v w"}',
  });
});

test("set quotes a value with a space or a hash", () => {
  assert.equal(setLines("A=1\n", ["A==two words"], {}, "D"), '# before D: A=1\nA="two words"\n');
  assert.deepEqual(parse(setLines("", ["A==k #note"], {}, "D")), { A: "k #note" });
});

test("parse names a bare secret VALUE", () => {
  assert.deepEqual(parse("hunter2-long\n"), { VALUE: "hunter2-long" });
  assert.deepEqual(parse("-----BEGIN KEY-----\nabc\n-----END KEY-----"), {
    VALUE: "-----BEGIN KEY-----\nabc\n-----END KEY-----",
  });
  assert.deepEqual(parse(""), {});
});

test("set changes and deletes an exported line, and it stays exported", () => {
  const text = "export A=old\nexport B=gone\nC=1\n";
  assert.equal(
    setLines(text, ["A==new", "!B"], {}, "D"),
    "# before D: export A=old\nexport A=new\nC=1\n",
  );
});

test("run keeps its own PATH when the source sets one", () => {
  const file = join(mkdtempSync(join(tmpdir(), "secrets-")), "profile.txt");
  writeFileSync(file, 'export KEY=longsecret\nexport PATH="$HOME/none:$PATH"\n');
  const tool = fileURLToPath(new URL("./secrets.mjs", import.meta.url));
  const out = execFileSync("node", [tool, "run", file, "--", 'echo "got $KEY"'], {
    encoding: "utf8",
  });
  assert.equal(out, "got [KEY]\n");
});

const tool = fileURLToPath(new URL("./secrets.mjs", import.meta.url));
const source = (text) => {
  const file = join(mkdtempSync(join(tmpdir(), "secrets-")), "s.env");
  writeFileSync(file, text);
  return file;
};
const cli = (...args) => spawnSync("node", [tool, ...args], { encoding: "utf8" });

test("a bare secret holding `=` is never listed as a name", () => {
  for (const s of [
    "c2VjcmV0c2VjcmV0cw==",
    "hunter2supersecretpw==",
    "-----BEGIN KEY-----\nMIIsecret\nMIIlast==\n-----END KEY-----",
  ])
    assert.deepEqual(parse(`${s}\n`), { VALUE: s });
});

test("errors never quote the source or the text to set", () => {
  const bad = cli("keys", source('{"K": sk-fake-secret}\n'));
  assert.equal(bad.status, 1);
  assert.match(bad.stderr, /not valid JSON/);
  assert.doesNotMatch(bad.stderr, /sk-fake/);
  for (const change of ["A=sk-fake-secret", "my-key==sk-fake-secret", "sk-fake-secret"])
    assert.throws(
      () => setLines("A=1\n", [change], {}),
      (err) => !err.message.includes("sk-fake"),
    );
});

test("a missing file or command is one line, not a stack", () => {
  const gone = cli("keys", "no-such-file.env");
  assert.match(gone.stderr, /^secrets\.mjs: ENOENT.*\n$/);
  const bare = cli("run", source("A=1\n"));
  assert.equal(bare.status, 2);
  assert.match(bare.stderr, /^usage:/);
});

test("set and delete take a whole multiline value and every copy of a key", () => {
  const text = 'K="line-one\nline-two"\nB=2\nK=again\n';
  assert.equal(setLines(text, ["!K"], {}, "D"), "B=2\n");
  assert.deepEqual(parse(setLines(text, ["-K"], {}, "D")), { B: "2" });
  assert.deepEqual(parse(setLines(text, ["K==new"], {}, "D")), { K: "new", B: "2" });
});

test("delete of a key the file lacks fails", () => {
  for (const c of ["-NOPE", "!NOPE"])
    assert.throws(() => setLines("A=1\n", [c], {}), /no such key/);
});

test("a value set from a variable reads back as it was", () => {
  for (const v of ['{"a": "b c"}', 'say "hi" there', "a\\b c", "two\nlines", '"quoted"'])
    assert.equal(parse(setLines("A=1\n", ["A=V"], { V: v })).A, v);
});

test("set leaves a JSON or bare-secret source alone", () => {
  for (const t of ['{"A":"1"}\n', "hunter2-long\n", "c2VjcmV0c2VjcmV0cw==\n"])
    assert.throws(() => setLines(t, ["B==2"], {}), /not an env file/);
  assert.equal(setLines("# note\n", ["B==2"], {}), "# note\nB=2\n");
});

test("mask hides each line of a multiline value", () => {
  const values = { K: "-----BEGIN-----\nsecret-line-one\nsecret-line-two" };
  assert.equal(mask("head: secret-line-one\n", values), "head: [K]\n");
});
