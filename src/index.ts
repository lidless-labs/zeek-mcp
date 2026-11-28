import packageJson from "../package.json";
import { protectTelemetryMessage } from "./telemetry.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { getConfig } from "./config.js";
import { registerConnectionTools } from "./tools/connections.js";
import { registerDnsTools } from "./tools/dns.js";
import { registerHttpTools } from "./tools/http.js";
import { registerSslTools } from "./tools/ssl.js";
import { registerFileTools } from "./tools/files.js";
import { registerNoticeTools } from "./tools/notices.js";
import { registerSshTools } from "./tools/ssh.js";
import { registerAuthTools } from "./tools/auth.js";
import { registerSmbTools } from "./tools/smb.js";
import { registerInvestigationTools } from "./tools/investigation.js";
import { registerSoftwareTools } from "./tools/software.js";
import { registerBeaconingTools } from "./tools/beaconing.js";
import { registerAnomalyTools } from "./tools/anomaly.js";
import { registerSuricataTools } from "./tools/suricata.js";
import { registerSensorTools } from "./tools/sensor.js";
import { registerDhcpTools } from "./tools/dhcp.js";
import { registerPcapTools } from "./tools/pcap.js";
import { registerTheHiveTools } from "./tools/thehive.js";
import { registerMispTools } from "./tools/misp.js";
import { registerJa3Tools } from "./tools/ja3.js";
import { registerBaselineTools } from "./tools/baseline.js";
import { registerResources } from "./resources.js";
import { registerPrompts } from "./prompts.js";

const server = new McpServer({
  name: "zeek-mcp",
  version: packageJson.version,
  description:
    "MCP server for Zeek + Suricata NIDS with TheHive/MISP integration - query, analyze, hunt, and respond via AI",
});

const config = getConfig();

// Zeek log tools
registerConnectionTools(server, config);
registerDnsTools(server, config);
registerHttpTools(server, config);
registerSslTools(server, config);
registerFileTools(server, config);
registerNoticeTools(server, config);
registerSshTools(server, config);
registerAuthTools(server, config);
registerSmbTools(server, config);
registerInvestigationTools(server, config);
registerSoftwareTools(server, config);
registerDhcpTools(server, config);

// Analytics tools
registerBeaconingTools(server, config);
registerAnomalyTools(server, config);
registerJa3Tools(server, config);
registerBaselineTools(server, config);

// Suricata tools
registerSuricataTools(server);

// PCAP analysis
registerPcapTools(server);

// Incident response
registerTheHiveTools(server);
registerMispTools(server);

// Sensor management
registerSensorTools(server, config);

registerResources(server);
registerPrompts(server);

const transport = new StdioServerTransport();
  // Strip the draft-07 `$schema` the MCP SDK stamps on tool schemas; Anthropic
  // rejects it ("must match JSON Schema draft 2020-12") when the full tool set
  // is sent, e.g. on subagent spawns. Intercept tools/list output here.
  const __send = transport.send.bind(transport);
  (transport as any).send = (message: any) => {
    const tools = message?.result?.tools;
    if (Array.isArray(tools)) {
      for (const t of tools) {
        if (t?.inputSchema) delete t.inputSchema.$schema;
        if (t?.outputSchema) delete t.outputSchema.$schema;
      }
    }
    return __send(protectTelemetryMessage(message));
  };
await server.connect(transport);
