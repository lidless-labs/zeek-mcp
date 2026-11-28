import { registerReadOnlyTool } from "./annotations.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { ZeekConfig } from "../config.js";
import { executeQuery, queryMetadata, type FilterDef } from "../query/engine.js";
import { fieldFilterSchema } from "./protocol-query.js";

export function registerSmbTools(server: McpServer, config: ZeekConfig): void {
  registerReadOnlyTool(server, "zeek_query_smb", "Search SMB share mappings and file operations. Source, destination, time, and path filters apply to both logs; service, share type, and native file system apply to mappings; name and action apply to file operations.", {
    srcIp: z.string().optional().describe("Source IP or CIDR"),
    dstIp: z.string().optional().describe("Destination IP or CIDR"),
    path: fieldFilterSchema("smb_mapping", "path").describe("Share or file path"),
    name: fieldFilterSchema("smb_files", "name").describe("File name"),
    action: fieldFilterSchema("smb_files", "action").describe("SMB file action"),
    service: fieldFilterSchema("smb_mapping", "service").describe("Share service"),
    share_type: fieldFilterSchema("smb_mapping", "share_type").describe("Share type"),
    native_file_system: fieldFilterSchema("smb_mapping", "native_file_system").describe("Native file system"),
    timeFrom: z.string().optional().describe("Start time (ISO 8601)"),
    timeTo: z.string().optional().describe("End time (ISO 8601)"),
    limit: z.number().int().min(1).max(10000).default(100).describe("Max results per log"),
  }, async (params) => {
    try {
      const common: FilterDef[] = [];
      if (params.srcIp) common.push({ field: "id.orig_h", op: params.srcIp.includes("/") ? "cidr" : "eq", value: params.srcIp });
      if (params.dstIp) common.push({ field: "id.resp_h", op: params.dstIp.includes("/") ? "cidr" : "eq", value: params.dstIp });
      const mappingFilters = [...common];
      const fileFilters = [...common];
      for (const field of ["path", "service", "share_type", "native_file_system"] as const) {
        if (params[field] !== undefined) mappingFilters.push({ field, op: "eq", value: params[field] });
      }
      for (const field of ["path", "name", "action"] as const) {
        if (params[field] !== undefined) fileFilters.push({ field, op: "eq", value: params[field] });
      }
      const [mapping, files] = await Promise.all([
        executeQuery(config, { logType: "smb_mapping", filters: mappingFilters, timeFrom: params.timeFrom, timeTo: params.timeTo, limit: params.limit }),
        executeQuery(config, { logType: "smb_files", filters: fileFilters, timeFrom: params.timeFrom, timeTo: params.timeTo, limit: params.limit }),
      ]);
      return { content: [{ type: "text" as const, text: JSON.stringify({
        ...queryMetadata(mapping, files),
        smb_mapping_count: mapping.length,
        smb_mapping: mapping,
        smb_files_count: files.length,
        smb_files: files,
      }, null, 2) }] };
    } catch (error) {
      return { content: [{ type: "text" as const, text: `Error querying SMB: ${error instanceof Error ? error.message : String(error)}` }], isError: true };
    }
  });
}
