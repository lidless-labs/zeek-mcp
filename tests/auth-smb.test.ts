import { describe, expect, it } from "vitest";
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

  it("finds smb_files by connection UID", async () => {
    const rows = await executeQuery(config, { logType: "smb_files", filters: [{ field: "uid", op: "eq", value: "Csmb1" }], limit: 10 });
    expect(rows).toHaveLength(1);
    expect(rows[0].name).toBe("report.txt");
  });
});
