import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "vitest";
import { parse, setLines } from "./secrets.mjs";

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
