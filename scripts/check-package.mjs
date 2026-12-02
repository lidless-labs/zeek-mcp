import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const manifest = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
const expectedBins = {
  "zeek-mcp": "dist/mcp-bin.js",
  "zeek-mcp-http": "dist/http.js",
};
const root = mkdtempSync(join(tmpdir(), "zeek-package-"));
const env = {
  PATH: [dirname(process.execPath), process.env.PATH].filter(Boolean).join(delimiter),
  ZEEK_LOG_DIR: root,
  ZEEK_LOG_ARCHIVE: root,
};
const requestOptions = { timeout: 10_000 };

async function inspectServer(transport) {
  const client = new Client({ name: "package-check", version: "1.0.0" });
  try {
    await client.connect(transport, requestOptions);
    const info = client.getServerVersion();
    assert.equal(info?.name, manifest.name);
    assert.equal(info.version, manifest.version);

    const tools = [];
    let cursor;
    do {
      const page = await client.listTools({ cursor }, requestOptions);
      tools.push(...page.tools);
      cursor = page.nextCursor;
    } while (cursor);
    return tools.sort((a, b) => a.name.localeCompare(b.name));
  } finally {
    await transport.close();
  }
}

async function inspectHttp(command) {
  const token = randomBytes(32).toString("hex");
  const child = spawn(command, [], {
    cwd: root,
    env: { ...env, ZEEK_MCP_HTTP_PORT: "0", ZEEK_MCP_HTTP_TOKEN: token },
    stdio: ["ignore", "ignore", "pipe"],
  });
  const closed = once(child, "close");
  const startupTimeout = setTimeout(() => child.kill("SIGKILL"), 10_000);
  const transportForUrl = async () => {
    const lines = createInterface({ input: child.stderr });
    try {
      for await (const line of lines) {
        const url = /HTTP listening on (\S+)$/.exec(line)?.[1];
        if (url) {
          return new StreamableHTTPClientTransport(new URL(url), {
            requestInit: { headers: { authorization: `Bearer ${token}` } },
          });
        }
      }
      throw new Error("Installed zeek-mcp-http did not start");
    } finally {
      lines.close();
    }
  };

  try {
    const transport = await Promise.race([
      transportForUrl(),
      closed.then(() => { throw new Error("Installed zeek-mcp-http exited before startup"); }),
    ]);
    clearTimeout(startupTimeout);
    return await inspectServer(transport);
  } finally {
    clearTimeout(startupTimeout);
    child.kill("SIGKILL");
    await closed;
  }
}

try {
  const [pack] = JSON.parse(execFileSync("npm", ["pack", "--json", "--pack-destination", root], {
    encoding: "utf8",
  }));
  assert.equal(pack.version, manifest.version);
  execFileSync("npm", ["install", "--no-audit", "--no-fund", "--ignore-scripts", join(root, pack.filename)], {
    cwd: root,
    stdio: "inherit",
  });

  const modules = join(root, "node_modules");
  const installed = join(modules, manifest.name);
  const installedManifest = JSON.parse(readFileSync(join(installed, "package.json"), "utf8"));
  assert.equal(installedManifest.version, manifest.version);
  assert.deepEqual(installedManifest.bin, expectedBins);
  const commands = {};
  for (const [name, target] of Object.entries(expectedBins)) {
    const command = join(modules, ".bin", name);
    assert.equal(realpathSync(command), realpathSync(join(installed, target)), name);
    commands[name] = command;
  }

  const expectedTools = await inspectServer(new StdioClientTransport({
    command: process.execPath, args: [resolve("dist/index.js")], cwd: root, env, stderr: "pipe",
  }));
  assert.ok(expectedTools.length > 0);
  const stdioTools = await inspectServer(new StdioClientTransport({
    command: commands["zeek-mcp"], cwd: root, env, stderr: "pipe",
  }));
  assert.deepEqual(stdioTools, expectedTools, "installed stdio tool catalog");
  assert.deepEqual(await inspectHttp(commands["zeek-mcp-http"]), expectedTools, "installed HTTP tool catalog");
  console.log(`Installed ${manifest.name} ${manifest.version}: ${expectedTools.length} tools via stdio and HTTP; bin paths verified.`);
} finally {
  rmSync(root, { recursive: true, force: true });
}
