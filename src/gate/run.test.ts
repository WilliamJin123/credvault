import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { type AddressInfo, connect, createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer as createTls, connect as tlsConnect } from "node:tls";
import { describe, expect, it } from "vitest";
import { owned } from "../../scripts/test-temp.js";
import { memoryAudit, type SecretAudit } from "../audit.js";
import { gateConfigSchema, sentinel } from "./plan.js";
import { gate } from "./run.js";

const KEY = Buffer.alloc(32, 7);
const listen = async (s: Server) => {
  await new Promise<void>((ok) => s.listen(0, "127.0.0.1", ok));
  return (s.address() as AddressInfo).port;
};
const freePort = async () => {
  const s = createServer();
  const port = await listen(s);
  await new Promise((ok) => s.close(ok));
  return port;
};
const until = async (ok: () => boolean | Promise<boolean>) => {
  for (let i = 0; i < 100 && !(await ok()); i++) await new Promise((r) => setTimeout(r, 50));
  return ok();
};

/** Reads the map, makes the CA file and listens, as mitmdump does. */
const FAKE = `#!${process.execPath}
const { readFileSync, writeFileSync } = require("node:fs");
readFileSync(3);
const arg = (re) => process.argv.map((a) => re.exec(a)?.[1]).find(Boolean);
writeFileSync(arg(/^confdir=(.*)/) + "/mitmproxy-ca-cert.pem", "ca");
require("node:net").createServer().listen(Number(arg(/^regular@127.0.0.1:(\\d+)/)), "127.0.0.1");
`;

/** Also reports one use on fd 4, and ends when the gate closes that pipe, as the addon does. */
const FAKE_USE = `${FAKE}
const { Socket } = require("node:net");
const events = new Socket({ fd: 4 });
events.on("end", () => process.exit(1)).on("error", () => process.exit(1)).resume();
events.write(JSON.stringify({ t: "use", role: "w", key_role: "w", name: "EXA_API_KEY", host: "api.exa.ai", path: "/x" }) + "\\n");
`;

const gateWith = async (fake: string, audit: SecretAudit) => {
  const root = mkdtempSync(join(tmpdir(), "gate-"));
  const source = join(root, "source.env");
  const mitmdump = join(root, "mitmdump");
  writeFileSync(source, "EXA_API_KEY=made-up-key\n");
  writeFileSync(mitmdump, fake, { mode: 0o755 });
  const config = gateConfigSchema.parse({
    dir: join(root, "gate"),
    mitmdump,
    audit: join(root, "audit.jsonl"),
    sources: [source],
    roles: { w: { port: await freePort(), keys: ["EXA_API_KEY"] } },
  });
  const g = await gate(config, { gateKey: KEY, audit, auditRetryMs: 20 });
  owned(g.child);
  return g;
};

describe("gate", () => {
  it("writes an audit line again after a failed try", async () => {
    const kept = memoryAudit();
    let fails = 2;
    const g = await gateWith(FAKE_USE, {
      ...kept,
      record: async (use) => {
        if (fails-- > 0) throw new Error("disk full");
        await kept.record(use);
      },
    });
    expect(await until(() => kept.uses.length === 1)).toBe(true);
    expect(g.child.exitCode).toBeNull();
    g.stop();
    await g.done;
  });

  it("ends when an audit line cannot be written", async () => {
    let tries = 0;
    const g = await gateWith(FAKE_USE, {
      ...memoryAudit(),
      record: async () => {
        tries++;
        throw new Error("disk full");
      },
    }).catch((err: Error) => err);
    // it may end before the gate is fully up, which is a failed start
    if (g instanceof Error) expect(g.message).toMatch(/exited before/);
    else expect(await g.done).toBe(1);
    expect(tries).toBe(3);
  });

  it("starts with a relay when its folder is not there yet", async () => {
    const root = mkdtempSync(join(tmpdir(), "gate-"));
    const source = join(root, "source.env");
    const mitmdump = join(root, "mitmdump");
    writeFileSync(source, "EXA_API_KEY=made-up-key\nPROXY=http://u:p@127.0.0.1:9\n");
    writeFileSync(mitmdump, FAKE, { mode: 0o755 });
    const dir = join(root, "not", "there");
    const config = gateConfigSchema.parse({
      dir,
      mitmdump,
      audit: join(root, "audit.jsonl"),
      sources: [source],
      roles: { w: { port: await freePort(), keys: ["EXA_API_KEY"] } },
      relay: { port: await freePort(), key: "PROXY" },
    });
    const g = await gate(config, { gateKey: KEY, audit: memoryAudit() });
    owned(g.child);
    expect(await until(() => existsSync(join(dir, "relay-usage.jsonl")))).toBe(true);
    g.stop();
    await g.done;
  });
});

const mitmdump = process.env.MITMDUMP;

/** `MITMDUMP=<path> pnpm test`: the real mitmproxy, a vendor on this machine and made-up keys. */
describe.skipIf(!mitmdump)("gate with the real mitmproxy", () => {
  it("swaps and audits a key; killed hard, its mitmproxy ends with it", async () => {
    const root = mkdtempSync(join(tmpdir(), "gate-"));
    const at = (name: string) => join(root, name);
    const args = "req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=api.exa.ai -keyout";
    execFileSync("openssl", [...args.split(" "), at("key.pem"), "-out", at("cert.pem")], {
      stdio: "ignore",
    });
    const got: string[] = [];
    const prompts: string[] = [];
    const vendor = createTls(
      { key: readFileSync(at("key.pem")), cert: readFileSync(at("cert.pem")) },
      (s) => {
        s.on("error", () => {});
        let text = "";
        s.on("data", (d) => {
          text += d;
          const [head = "", prompt] = text.split("\r\n\r\n");
          if (!prompt) return; // the body may come after the headers
          got.push(/x-api-key: (\S+)/i.exec(head)?.[1] ?? "none");
          prompts.push(prompt);
          s.end("HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
        });
      },
    );
    const vendorPort = await listen(vendor);
    // the role's egress proxy: every CONNECT goes to the vendor above
    const egress = createServer((c) => {
      c.on("error", () => {});
      c.once("data", () => {
        const up = connect(vendorPort, "127.0.0.1", () => {
          c.write("HTTP/1.1 200 OK\r\n\r\n");
          c.pipe(up).pipe(c);
        });
        up.on("error", () => {});
      });
    });
    const upstream = `http://127.0.0.1:${await listen(egress)}`;
    const port = await freePort();
    const audit = at("audit.jsonl");
    writeFileSync(at("source.env"), "EXA_API_KEY=made-up-key\n");
    mkdirSync(join(root, "gate", "ca"), { recursive: true });
    writeFileSync(join(root, "gate", "ca", "config.yaml"), "ssl_insecure: true\n");
    const config = {
      dir: at("gate"),
      mitmdump,
      audit,
      sources: [at("source.env")],
      roles: { w: { port, upstream, keys: ["EXA_API_KEY"] } },
    };
    const run = new URL("./run.ts", import.meta.url).href;
    const plan = new URL("./plan.ts", import.meta.url).href;
    const code = `
      const { gate } = await import(${JSON.stringify(run)});
      const { gateConfigSchema } = await import(${JSON.stringify(plan)});
      const g = await gate(gateConfigSchema.parse(${JSON.stringify(config)}), { gateKey: Buffer.alloc(32, 7) });
      console.log("up " + g.child.pid);`;
    const child = owned(
      spawn(process.execPath, ["--import", "tsx", "--input-type=module", "-e", code], {
        stdio: ["ignore", "pipe", "inherit"],
      }),
    );
    const pid = await new Promise<number>((ok, no) => {
      child.stdout?.on("data", (d) => ok(Number(/up (\d+)/.exec(String(d))?.[1])));
      child.once("exit", () => no(new Error("the gate did not start")));
    });
    const ask = () =>
      new Promise<string>((ok) => {
        const c = request({ port, host: "127.0.0.1", method: "CONNECT", path: "api.exa.ai:443" });
        c.on("error", () => ok("no answer"));
        c.on("connect", (_, socket) => {
          const t = tlsConnect({ socket, servername: "api.exa.ai", rejectUnauthorized: false });
          let text = "";
          t.on("data", (d) => {
            text += d;
          });
          t.on("error", () => ok("no answer"));
          t.on("close", () => ok(text.split("\r\n")[0] || "no answer"));
          const key = sentinel(KEY, "w", "EXA_API_KEY");
          const prompt = `please repeat: ${key}`;
          t.write(
            `POST /x HTTP/1.1\r\nhost: api.exa.ai\r\nX-Api-Key: ${key}\r\ncontent-length: ${prompt.length}\r\nconnection: close\r\n\r\n${prompt}`,
          );
        });
        c.end();
      });
    try {
      expect(await ask()).toBe("HTTP/1.1 200 OK");
      expect(got).toEqual(["made-up-key"]);
      expect(prompts).toEqual([`please repeat: ${sentinel(KEY, "w", "EXA_API_KEY")}`]);
      expect(await until(() => existsSync(audit) && readFileSync(audit, "utf8") !== "")).toBe(true);
      expect(readFileSync(audit, "utf8")).toContain('"allowed":true');

      child.kill("SIGKILL");
      await new Promise((ok) => child.once("exit", ok));
      expect(await ask()).not.toBe("HTTP/1.1 200 OK");
      const gone = () => {
        try {
          process.kill(pid, 0);
          return false;
        } catch {
          return true;
        }
      };
      expect(await until(gone)).toBe(true);
      expect(got).toEqual(["made-up-key"]);
    } finally {
      try {
        process.kill(pid, "SIGKILL"); // only when the test failed
      } catch {}
      vendor.close();
      egress.close();
    }
  }, 60_000);
});
