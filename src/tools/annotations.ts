import type { McpServer, RegisteredTool, ToolCallback } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { ZodRawShapeCompat } from "@modelcontextprotocol/sdk/server/zod-compat.js";
import type { ToolAnnotations } from "@modelcontextprotocol/sdk/types.js";

export interface ToolAnnotationOptions {
  openWorldHint?: boolean;
}

export function registerReadOnlyTool<Args extends ZodRawShapeCompat>(
  server: McpServer,
  name: string,
  description: string,
  inputSchema: Args,
  callback: ToolCallback<Args>,
  options: ToolAnnotationOptions = {},
): RegisteredTool {
  const annotations: ToolAnnotations = {
    readOnlyHint: true,
    openWorldHint: options.openWorldHint ?? false,
  };
  return server.registerTool(name, { description, inputSchema, annotations }, callback);
}

export function registerWriteTool<Args extends ZodRawShapeCompat>(
  server: McpServer,
  name: string,
  description: string,
  inputSchema: Args,
  callback: ToolCallback<Args>,
  options: ToolAnnotationOptions = {},
): RegisteredTool {
  const annotations: ToolAnnotations = {
    readOnlyHint: false,
    destructiveHint: false,
    openWorldHint: options.openWorldHint ?? false,
  };
  return server.registerTool(name, { description, inputSchema, annotations }, callback);
}
