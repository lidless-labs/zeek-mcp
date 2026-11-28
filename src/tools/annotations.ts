import type { McpServer, RegisteredTool, ToolCallback } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { ZodRawShapeCompat } from "@modelcontextprotocol/sdk/server/zod-compat.js";
import type { ToolAnnotations } from "@modelcontextprotocol/sdk/types.js";

export interface ToolAnnotationOptions {
  openWorldHint?: boolean;
  destructiveHint?: boolean;
}

// Tools default to the closed-world assumption. Pass openWorldHint: true when
// the tool reads from or writes to a remote service.
function readOnly(openWorldHint: boolean): ToolAnnotations {
  return {
    readOnlyHint: true,
    idempotentHint: true,
    openWorldHint,
  };
}

export function registerReadOnlyTool<Args extends ZodRawShapeCompat>(
  server: McpServer,
  name: string,
  description: string,
  inputSchema: Args,
  callback: ToolCallback<Args>,
  options: ToolAnnotationOptions = {},
): RegisteredTool {
  const annotations = readOnly(options.openWorldHint ?? false);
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
    destructiveHint: options.destructiveHint ?? false,
    openWorldHint: options.openWorldHint ?? false,
  };
  return server.registerTool(name, { description, inputSchema, annotations }, callback);
}
