import { describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { getConfig } from "../src/config.js";
import { registerWriteTool } from "../src/tools/annotations.js";
import { registerTools } from "../src/tools/register.js";

const expectedAnnotations: Record<string, Record<string, boolean>> = {
  zeek_detect_anomalies: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_network_baseline: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_detect_outliers: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_detect_beaconing: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_query_connections: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_connection_summary: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_long_connections: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_query_dhcp: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_dhcp_asset_map: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_query_dns: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_dns_summary: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_dns_tunneling_check: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_query_files: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_executable_downloads: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_query_http: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_suspicious_http: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_investigate_host: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_investigate_uid: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_ja3_fingerprints: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_ja3_hunt: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  misp_search_iocs: { readOnlyHint: true, idempotentHint: true, openWorldHint: true },
  misp_bulk_lookup: { readOnlyHint: true, idempotentHint: true, openWorldHint: true },
  misp_add_event: { readOnlyHint: false, destructiveHint: false, openWorldHint: true },
  zeek_query_notices: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  pcap_list: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  pcap_analyze: { readOnlyHint: false, destructiveHint: false, openWorldHint: false },
  nids_sensor_status: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_software_inventory: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_query_ssh: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_ssh_bruteforce: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_query_kerberos: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_query_ntlm: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_query_rdp: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_query_smb: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_query_dce_rpc: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_query_ssl: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  zeek_expired_certs: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  suricata_query_alerts: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  suricata_alert_summary: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  suricata_correlate_zeek: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  suricata_eve_stats: { readOnlyHint: true, idempotentHint: true, openWorldHint: false },
  thehive_create_alert: { readOnlyHint: false, destructiveHint: false, openWorldHint: true },
  thehive_create_case: { readOnlyHint: false, destructiveHint: false, openWorldHint: true },
  thehive_search_cases: { readOnlyHint: true, idempotentHint: true, openWorldHint: true },
};

it("allows write tools to opt into a destructive hint", async () => {
  const server = new McpServer({ name: "example", version: "1.0.0" });
  registerWriteTool(
    server,
    "example_write",
    "Example write tool",
    {},
    async () => ({ content: [{ type: "text", text: "ok" }] }),
    { destructiveHint: true },
  );
  const client = new Client({ name: "example-client", version: "1.0.0" });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  try {
    const listed = await client.listTools();
    expect(listed.tools[0]?.annotations).toEqual({
      readOnlyHint: false,
      destructiveHint: true,
      openWorldHint: false,
    });
  } finally {
    await client.close();
    await server.close();
  }
});

describe("MCP tool annotations", () => {
  it("declares annotations for every registered tool", async () => {
    const server = new McpServer({ name: "example", version: "1.0.0" });
    registerTools(server, getConfig());
    const client = new Client({ name: "example-client", version: "1.0.0" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    await client.connect(clientTransport);
    try {
      const listed = await client.listTools();
      expect(Object.keys(expectedAnnotations).sort()).toEqual(
        listed.tools.map((tool) => tool.name).sort(),
      );
      for (const tool of listed.tools) {
        expect(tool.annotations, `${tool.name} annotations`).toEqual(
          expectedAnnotations[tool.name],
        );
      }
      expect(
        listed.tools.filter((tool) => tool.annotations?.readOnlyHint === false)
          .map((tool) => tool.name).sort(),
      ).toEqual([
        "misp_add_event",
        "pcap_analyze",
        "thehive_create_alert",
        "thehive_create_case",
      ]);
    } finally {
      await client.close();
      await server.close();
    }
  });
});
