import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { ZeekConfig } from "../config.js";
import { registerProtocolQuery } from "./protocol-query.js";

export function registerDceRpcTools(server: McpServer, config: ZeekConfig): void {
  registerProtocolQuery(server, config, "dce_rpc", "DCE-RPC", ["endpoint", "operation", "named_pipe"]);
}
