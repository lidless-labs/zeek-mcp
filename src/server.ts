import packageJson from "../package.json";
import { protectTelemetryMessage } from "./telemetry.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { getConfig } from "./config.js";
import { registerTools } from "./tools/register.js";
import { registerResources } from "./resources.js";
import { registerPrompts } from "./prompts.js";

export function createZeekServer(): McpServer {
  const server = new McpServer({
    name: "zeek-mcp",
    version: packageJson.version,
    description:
      "MCP server for Zeek + Suricata NIDS with TheHive/MISP integration - query, analyze, hunt, and respond via AI",
  });
  registerTools(server, getConfig());
  registerResources(server);
  registerPrompts(server);
  return server;
}

// Every transport gets the same outbound policy.
//
// Strip the draft-07 `$schema` the MCP SDK stamps on tool schemas; Anthropic
// rejects it ("must match JSON Schema draft 2020-12") when the full tool set
// is sent, e.g. on subagent spawns. Intercept tools/list output here. Then
// label and bound untrusted telemetry.
export function hardenTransport<T extends Transport>(transport: T): T {
  const send = transport.send.bind(transport);
  transport.send = (message, options) => {
    const tools = (message as any)?.result?.tools;
    if (Array.isArray(tools)) {
      for (const t of tools) {
        if (t?.inputSchema) delete t.inputSchema.$schema;
        if (t?.outputSchema) delete t.outputSchema.$schema;
      }
    }
    return send(protectTelemetryMessage(message), options);
  };
  return transport;
}
