/** Runs in each test file: after a test its children are stopped, then its temp files go. */
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach } from "vitest";
import { endChildren } from "./test-temp.js";

const run = process.env.TMPDIR;
const mine = mkdtempSync(join(tmpdir(), "file-"));
process.env.TMPDIR = mine;
const empty = async () => {
  await endChildren();
  rmSync(mine, { recursive: true, force: true, maxRetries: 5 });
};
afterEach(async () => {
  await empty();
  mkdirSync(mine);
});
afterAll(async () => {
  await empty();
  if (run === undefined) delete process.env.TMPDIR;
  else process.env.TMPDIR = run;
});
