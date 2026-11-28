import { registerReadOnlyTool } from "./annotations.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { ZeekConfig } from "../config.js";
import type { LogType } from "../types.js";
import { LOG_FIELD_DEFINITIONS } from "../types.js";
import { executeQuery, queryMetadata, type FilterDef } from "../query/engine.js";

export function fieldFilterSchema(logType: LogType, field: string) {
  const definition = LOG_FIELD_DEFINITIONS[logType].find((item) => item.name === field);
  if (!definition) throw new Error(`No field definition for ${logType}.${field}`);
  const valueSchema = definition.type === "bool"
    ? z.boolean()
    : definition.type === "count"
      ? z.number().int()
      : definition.type === "interval"
        ? z.number()
        : z.string();
  return valueSchema.optional().describe(`Filter by ${field}`);
}

export function registerProtocolQuery(
  server: McpServer,
  config: ZeekConfig,
  logType: LogType,
  label: string,
  fields: string[],
): void {
  const fieldOptions = Object.fromEntries(fields.map((field) => [field, fieldFilterSchema(logType, field)]));
  registerReadOnlyTool(server, `zeek_query_${logType}`, `Search Zeek ${label} logs by source/destination IP, time window, and protocol fields.`, {
    srcIp: z.string().optional().describe("Source IP or CIDR"),
    dstIp: z.string().optional().describe("Destination IP or CIDR"),
    timeFrom: z.string().optional().describe("Start time (ISO 8601)"),
    timeTo: z.string().optional().describe("End time (ISO 8601)"),
    ...fieldOptions,
    limit: z.number().int().min(1).max(10000).default(100).describe("Max results"),
  }, async (params) => {
    try {
      const filters: FilterDef[] = [];
      if (params.srcIp) filters.push({ field: "id.orig_h", op: params.srcIp.includes("/") ? "cidr" : "eq", value: params.srcIp });
      if (params.dstIp) filters.push({ field: "id.resp_h", op: params.dstIp.includes("/") ? "cidr" : "eq", value: params.dstIp });
      for (const field of fields) {
        const value = (params as Record<string, unknown>)[field];
        if (value !== undefined) filters.push({ field, op: "eq", value });
      }
      const records = await executeQuery(config, { logType, filters, timeFrom: params.timeFrom, timeTo: params.timeTo, limit: params.limit });
      return { content: [{ type: "text" as const, text: JSON.stringify({ ...queryMetadata(records), count: records.length, records }, null, 2) }] };
    } catch (error) {
      return { content: [{ type: "text" as const, text: `Error querying ${label}: ${error instanceof Error ? error.message : String(error)}` }], isError: true };
    }
  });
}
