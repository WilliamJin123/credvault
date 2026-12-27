import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { S3Client } from "@aws-sdk/client-s3";
import { afterEach, describe, expect, it } from "vitest";
import { Missing, Moved, memoryLoginRemote, s3LoginRemote } from "./login-remote.js";

const closers: (() => void)[] = [];
afterEach(() => {
  for (const close of closers.splice(0)) close();
});

/** The real SDK against a server on this machine: what is asked, and how each answer is read. */
async function s3(answer: (req: IncomingMessage, res: ServerResponse, body: Buffer) => void) {
  const asked: { method: string; url: string; ifMatch: unknown; ifNone: unknown }[] = [];
  const server = createServer(async (req, res) => {
    const { method = "", url = "", headers } = req;
    asked.push({ method, url, ifMatch: headers["if-match"], ifNone: headers["if-none-match"] });
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    answer(req, res, Buffer.concat(chunks));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  closers.push(() => {
    server.closeAllConnections();
    server.close();
  });
  let made = 0;
  const remote = s3LoginRemote({
    client: async () => {
      made++;
      return new S3Client({
        region: "us-east-1",
        endpoint: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
        forcePathStyle: true,
        maxAttempts: 1,
        credentials: { accessKeyId: "a", secretAccessKey: "b" },
      });
    },
    bucket: "b",
    key: "logins/v1.json.gz",
  });
  return { remote, asked, made: () => made };
}
const says =
  (status: number, code = "") =>
  (_q: IncomingMessage, res: ServerResponse) =>
    void res.writeHead(status, { etag: '"e2"' }).end(code && `<Error><Code>${code}</Code></Error>`);

describe("the file in S3", () => {
  it("reads only what is new, and makes its client at the first request", async () => {
    const { remote, asked, made } = await s3((req, res) => {
      if (req.headers["if-none-match"] === '"e1"') res.writeHead(304).end();
      else res.writeHead(200, { etag: '"e1"' }).end("body");
    });
    expect(made()).toBe(0);
    const got = await remote.read();
    expect(got).toMatchObject({ etag: '"e1"' });
    expect(Buffer.from((got as { body: Uint8Array }).body).toString()).toBe("body");
    expect(await remote.read('"e1"')).toBe("same");
    expect(asked[1]).toMatchObject({ method: "GET", ifNone: '"e1"' });
    expect(made()).toBe(1);
  });

  it("writes only over the file it read, or where there is none", async () => {
    const { remote, asked } = await s3(says(200));
    expect(await remote.write(Buffer.from("x"), { ifMatch: '"e1"' })).toBe('"e2"');
    await remote.write(Buffer.from("x"), { create: true });
    expect(asked.map((a) => [a.method, a.ifMatch, a.ifNone])).toEqual([
      ["PUT", '"e1"', undefined],
      ["PUT", undefined, "*"],
    ]);
  });

  it.each([
    [412, "PreconditionFailed", Moved],
    [409, "ConditionalRequestConflict", Moved],
    [404, "NoSuchKey", Missing],
  ])("a write answered %i %s", async (status, code, err) => {
    const { remote } = await s3(says(status, code));
    await expect(remote.write(Buffer.from("x"), { ifMatch: '"e"' })).rejects.toThrow(err);
  });

  it("no object is `missing`; no bucket, or no right to it, is an error", async () => {
    expect(await (await s3(says(404, "NoSuchKey"))).remote.read()).toBe("missing");
    await expect((await s3(says(404, "NoSuchBucket"))).remote.read()).rejects.toThrow();
    await expect((await s3(says(403, "AccessDenied"))).remote.read()).rejects.toThrow();
  });

  it("an abort ends the request itself", async () => {
    let closed = () => {};
    const gone = new Promise<void>((r) => {
      closed = r;
    });
    const { remote } = await s3((req) => void req.socket.on("close", closed)); // never answers
    const stop = new AbortController();
    const read = remote.read(undefined, stop.signal);
    setTimeout(() => stop.abort(), 100);
    await expect(read).rejects.toThrow();
    await gone;
  });
});

it("the one in memory keeps the same rules", async () => {
  const r = memoryLoginRemote();
  expect(await r.read()).toBe("missing");
  await expect(r.write(Buffer.from("a"), { ifMatch: "v1" })).rejects.toThrow(Missing);
  const one = await r.write(Buffer.from("a"), { create: true });
  await expect(r.write(Buffer.from("b"), { create: true })).rejects.toThrow(Moved);
  const two = await r.write(Buffer.from("b"), { ifMatch: one });
  await expect(r.write(Buffer.from("c"), { ifMatch: one })).rejects.toThrow(Moved);
  expect(await r.read(two)).toBe("same");
  expect((await r.versions()).map((v) => v.id)).toEqual([two, one]);
  expect(Buffer.from(await r.readVersion(one)).toString()).toBe("a");
});
