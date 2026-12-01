import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { spawn, type ChildProcess } from "node:child_process";
import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

// Exercises the built entry (npm run build first, as CI does) against synthetic
// logs on loopback only. Upstream TheHive/MISP/pcap services are never reached.
const entry = path.resolve("dist/http.js");
const TOKEN = "t".repeat(40);
const root = fs.mkdtempSync(path.join(os.tmpdir(), "zeek-http-"));

const freePort = (): Promise<number> =>
  new Promise((resolve, reject) => {
    const probe = net.createServer();
    probe.once("error", reject);
    probe.listen(0, "127.0.0.1", () => {
      const { port } = probe.address() as net.AddressInfo;
      probe.close(() => resolve(port));
    });
  });

const baseEnv = (extra: Record<string, string> = {}): NodeJS.ProcessEnv => ({
  PATH: process.env.PATH ?? "",
  ZEEK_LOG_DIR: root,
  ZEEK_LOG_ARCHIVE: root,
  ZEEK_MAX_RESULTS: "10000",
  PCAP_DIR: root,
  PCAP_OUTPUT_DIR: root,
  THEHIVE_URL: "http://127.0.0.1:1",
  MISP_URL: "http://127.0.0.1:1",
  ...extra,
});

function runToExit(env: NodeJS.ProcessEnv): Promise<{ code: number | null; stderr: string }> {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [entry], { env, stdio: ["ignore", "ignore", "pipe"] });
    let stderr = "";
    child.stderr!.on("data", (chunk) => (stderr += chunk));
    const timer = setTimeout(() => child.kill("SIGKILL"), 10000);
    child.on("exit", (code) => {
      clearTimeout(timer);
      resolve({ code, stderr });
    });
  });
}

let child: ChildProcess;
let url: string;
let port: number;

beforeAll(async () => {
  const lines: string[] = [];
  for (let i = 0; i < 4000; i++) {
    lines.push(JSON.stringify({
      ts: 1700000000 + i, uid: `C${i}`, "id.orig_h": "192.0.2.10", "id.orig_p": 40000 + (i % 1000),
      "id.resp_h": "198.51.100.7", "id.resp_p": 443, proto: "tcp", service: "ssl", duration: 1.5,
      orig_bytes: 100, resp_bytes: 200, conn_state: "SF", history: "ShADadFf".repeat(8),
    }));
  }
  fs.writeFileSync(path.join(root, "conn.log"), lines.join("\n") + "\n");

  port = await freePort();
  child = spawn(process.execPath, [entry], {
    env: baseEnv({ ZEEK_MCP_HTTP_TOKEN: TOKEN, ZEEK_MCP_HTTP_PORT: String(port) }),
    stdio: ["ignore", "ignore", "pipe"],
  });
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("server did not start")), 10000);
    child.once("exit", (code) => reject(new Error(`server exited early: ${code}`)));
    child.stderr!.on("data", (chunk: Buffer) => {
      const match = /listening on (\S+)/.exec(chunk.toString());
      if (match) {
        clearTimeout(timer);
        url = match[1];
        resolve();
      }
    });
  });
}, 15000);

afterAll(() => {
  child?.kill("SIGTERM");
  fs.rmSync(root, { recursive: true, force: true });
});

const connect = async (token = TOKEN): Promise<Client> => {
  const client = new Client({ name: "example", version: "1.0.0" });
  await client.connect(new StreamableHTTPClientTransport(new URL(url), {
    requestInit: { headers: { authorization: `Bearer ${token}` } },
  }), { timeout: 10000 } as never);
  return client;
};

describe("startup refusals", () => {
  it("requires a token", async () => {
    const result = await runToExit(baseEnv({ ZEEK_MCP_HTTP_PORT: "0" }));
    expect(result.code).not.toBe(0);
    expect(result.stderr).toContain("ZEEK_MCP_HTTP_TOKEN");
  }, 15000);

  it("refuses a blank configured token", async () => {
    const result = await runToExit(baseEnv({ ZEEK_MCP_HTTP_TOKEN: "   ", ZEEK_MCP_HTTP_PORT: "0" }));
    expect(result.code).toBe(1);
    expect(result.stderr).toContain("ZEEK_MCP_HTTP_TOKEN is required");
  }, 15000);

  it("rejects a token shorter than 32 characters", async () => {
    const result = await runToExit(baseEnv({ ZEEK_MCP_HTTP_TOKEN: "short-token", ZEEK_MCP_HTTP_PORT: "0" }));
    expect(result.code).not.toBe(0);
  }, 15000);

  it.each(["0.0.0.0", "::", "[::]"])("refuses the wildcard bind %s", async (host) => {
    const result = await runToExit(baseEnv({ ZEEK_MCP_HTTP_TOKEN: TOKEN, ZEEK_MCP_HTTP_HOST: host, ZEEK_MCP_HTTP_PORT: "0" }));
    expect(result.code).not.toBe(0);
    expect(result.stderr).not.toContain(TOKEN);
  }, 15000);

  it("refuses a token equal to an upstream credential", async () => {
    const result = await runToExit(baseEnv({ ZEEK_MCP_HTTP_TOKEN: TOKEN, ZEEK_MCP_HTTP_PORT: "0", THEHIVE_API_KEY: TOKEN }));
    expect(result.code).not.toBe(0);
    expect(result.stderr).not.toContain(TOKEN);
  }, 15000);
});

describe("authentication", () => {
  const initialize = {
    jsonrpc: "2.0", id: 1, method: "initialize",
    params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "example", version: "1.0.0" } },
  };
  const post = (headers: Record<string, string>) => fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...headers },
    body: JSON.stringify(initialize),
  });

  it("binds loopback by default", () => {
    expect(new URL(url).hostname).toMatch(/^(127\.0\.0\.1|localhost|\[::1\])$/);
  });

  it("answers 401 without a bearer token", async () => {
    expect((await post({})).status).toBe(401);
  });

  it("answers 401 for a wrong or malformed token", async () => {
    expect((await post({ authorization: `Bearer ${"x".repeat(40)}` })).status).toBe(401);
    expect((await post({ authorization: TOKEN })).status).toBe(401);
  });

  it("accepts the correct token", async () => {
    expect((await post({ authorization: `Bearer ${TOKEN}` })).status).toBe(200);
  });
});

describe("tools over HTTP", () => {
  it("keeps the declared annotations and read-only behavior", async () => {
    const client = await connect();
    try {
      const { tools } = await client.listTools();
      const writes: Record<string, boolean> = {
        thehive_create_alert: true, thehive_create_case: true, misp_add_event: true, pcap_analyze: false,
      };
      for (const tool of tools) {
        expect(tool.description).toContain("untrusted");
        expect(JSON.stringify(tool.inputSchema)).not.toContain("$schema");
        if (tool.name in writes) {
          expect(tool.annotations).toEqual({ readOnlyHint: false, destructiveHint: false, openWorldHint: writes[tool.name] });
        } else {
          expect(tool.annotations?.readOnlyHint, tool.name).toBe(true);
          expect(tool.annotations?.idempotentHint, tool.name).toBe(true);
        }
      }
      expect(tools.map((t) => t.name)).toEqual(expect.arrayContaining(Object.keys(writes)));
    } finally {
      await client.close();
    }
  });

  it("bounds a large stored-log query under the Executor result limit", async () => {
    const client = await connect();
    try {
      const result = await client.callTool({ name: "zeek_query_connections", arguments: { limit: 10000 } });
      expect(result.isError).not.toBe(true);
      expect(JSON.stringify(result)).toContain("UNTRUSTED EXTERNAL TELEMETRY");
      expect(Buffer.byteLength(JSON.stringify(result))).toBeLessThanOrEqual(90000);
    } finally {
      await client.close();
    }
  }, 30000);

  it.each([
    ["thehive_create_alert", { title: "example", description: "example" }],
    ["thehive_create_case", { title: "example", description: "example" }],
    ["misp_add_event", { info: "example" }],
    ["pcap_analyze", { filename: "example.pcap" }],
  ])("still refuses %s without the server-side mutation opt-in", async (name, args) => {
    const client = await connect();
    try {
      const result = await client.callTool({ name, arguments: { ...args, confirm: true } });
      expect(result.isError).toBe(true);
      expect(JSON.stringify(result)).toContain("ZEEK_ALLOW_MUTATION=1");
    } finally {
      await client.close();
    }
  });
});
