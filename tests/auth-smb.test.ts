import { describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { registerAuthTools } from "../src/tools/auth.js";
import { registerSmbTools } from "../src/tools/smb.js";
import { registerDceRpcTools } from "../src/tools/dce-rpc.js";
import { registerInvestigationTools } from "../src/tools/investigation.js";
import path from "node:path";
import type { ZeekConfig } from "../src/config.js";
import { executeQuery } from "../src/query/engine.js";

const config: ZeekConfig = { logDir: path.join(process.cwd(), "test-data"), logArchive: path.join(process.cwd(), "test-data"), logFormat: "json", maxResults: 100 };
const tsvConfig: ZeekConfig = { ...config, logDir: path.join(process.cwd(), "test-data", "tsv"), logArchive: path.join(process.cwd(), "test-data", "tsv"), logFormat: "tsv" };

describe("Windows protocol log queries", () => {
  it.each([
    ["kerberos", "client", "alice@EXAMPLE.COM"], ["ntlm", "username", "alice"],
    ["smb_mapping", "path", "\\\\files.example.com\\shared"], ["smb_files", "name", "report.txt"],
    ["rdp", "client_name", "WS01"], ["dce_rpc", "operation", "ept_map"],
  ] as const)("filters %s by host, time and %s", async (logType, field, value) => {
    const rows = await executeQuery(config, { logType, filters: [
      { field: "id.orig_h", op: "cidr", value: "192.0.2.0/24" },
      { field, op: "eq", value },
    ], timeFrom: "2025-01-01T00:00:00Z", timeTo: "2025-01-01T00:01:00Z", limit: 10 });
    expect(rows).toHaveLength(1);
    expect(rows[0][field]).toBe(value);
  });

  it.each([
    ["kerberos", "client", "alice@EXAMPLE.COM"], ["ntlm", "username", "alice"],
    ["smb_mapping", "path", "\\\\files.example.com\\shared"], ["smb_files", "name", "report.txt"],
    ["rdp", "client_name", "WS01"], ["dce_rpc", "operation", "ept_map"],
  ] as const)("parses %s TSV fixture", async (logType, field, value) => {
    const rows = await executeQuery(tsvConfig, { logType, filters: [{ field, op: "eq", value }], limit: 10 });
    expect(rows).toHaveLength(1);
    expect(rows[0][field]).toBe(value);
  });

  it("filters Kerberos client through the MCP tool", async () => {
    await withMcpTools(async (client) => {
      const result = await client.callTool({ name: "zeek_query_kerberos", arguments: { client: "alice@EXAMPLE.COM" } });
      const payload = parseResult(result);
      expect(payload.count).toBe(1);
      expect(payload.records[0].client).toBe("alice@EXAMPLE.COM");
    });
  });

  it("filters SMB file paths through the MCP tool", async () => {
    await withMcpTools(async (client) => {
      const result = await client.callTool({ name: "zeek_query_smb", arguments: { path: "\\\\files.example.com\\shared" } });
      const payload = parseResult(result);
      expect(payload.smb_mapping_count).toBe(1);
      expect(payload.smb_files_count).toBe(1);
      expect(payload.smb_files[0].name).toBe("report.txt");
    });
  });

  it("returns smb_files rows when investigating a UID through MCP", async () => {
    await withMcpTools(async (client) => {
      const result = await client.callTool({ name: "zeek_investigate_uid", arguments: { uid: "Csmb1" } });
      const payload = parseResult(result);
      expect(payload.smb_files).toHaveLength(1);
      expect(payload.smb_files[0].name).toBe("report.txt");
    });
  });

  it("exposes all new protocol sections in host investigation through MCP", async () => {
    await withMcpTools(async (client) => {
      const result = await client.callTool({ name: "zeek_investigate_host", arguments: { ip: "192.0.2.10" } });
      const payload = parseResult(result);
      for (const key of ["kerberos", "ntlm", "smb_mapping", "smb_files", "rdp", "dce_rpc"]) {
        expect(payload[key].count, key).toBeGreaterThan(0);
      }
      expect(payload.smb_files.records[0].name).toBe("report.txt");
    });
  });

  it("accepts a boolean NTLM filter through the MCP tool", async () => {
    await withMcpTools(async (client) => {
      const succeeded = parseResult(await client.callTool({ name: "zeek_query_ntlm", arguments: { success: true } }));
      expect(succeeded.count).toBe(1);
      expect(succeeded.records[0].username).toBe("alice");
      const failed = parseResult(await client.callTool({ name: "zeek_query_ntlm", arguments: { success: false } }));
      expect(failed.count).toBe(1);
      expect(failed.records[0].username).toBe("bob");
    });
  });

  it.each([[true, "alice"], [false, "bob"]] as const)("filters TSV NTLM success=%s from T/F values", async (success, username) => {
    const rows = await executeQuery(tsvConfig, { logType: "ntlm", filters: [{ field: "success", op: "eq", value: success }], limit: 10 });
    expect(rows.map((row) => row.username)).toEqual([username]);
  });

  it("finds smb_files by connection UID", async () => {
    const rows = await executeQuery(config, { logType: "smb_files", filters: [{ field: "uid", op: "eq", value: "Csmb1" }], limit: 10 });
    expect(rows).toHaveLength(1);
    expect(rows[0].name).toBe("report.txt");
  });
});


async function withMcpTools(run: (client: Client) => Promise<void>): Promise<void> {
  const server = new McpServer({ name: "zeek-mcp-test", version: "1.0.0" });
  registerAuthTools(server, config);
  registerSmbTools(server, config);
  registerDceRpcTools(server, config);
  registerInvestigationTools(server, config);
  const client = new Client({ name: "test-client", version: "1.0.0" });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  try {
    await run(client);
  } finally {
    await client.close();
    await server.close();
  }
}

function parseResult(result: Awaited<ReturnType<Client["callTool"]>>) {
  return JSON.parse((result.content as Array<{ text: string }>)[0].text);
}
