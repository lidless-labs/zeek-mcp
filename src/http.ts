import { runStreamableHttpServer } from "@lidless-labs/effect-operator-kit/streamable-http";
import type { Transport } from "@modelcontextprotocol/sdk/shared/transport.js";
import { createZeekServer, hardenTransport } from "./server.js";

// Optional local Streamable HTTP transport. The kit binds loopback by default,
// refuses wildcard binds, and enforces the bearer token on every request.
// ZEEK_MCP_HTTP_TOKEN is mandatory here (at least 32 characters) and must
// differ from the upstream credentials this server can hold.
const token = process.env.ZEEK_MCP_HTTP_TOKEN?.trim();
if (!token || token.length < 32) {
  console.error("zeek-mcp-http: ZEEK_MCP_HTTP_TOKEN is required (at least 32 characters).");
  process.exit(1);
}

const upstreamSecrets = [process.env.THEHIVE_API_KEY, process.env.MISP_API_KEY]
  .filter((value): value is string => Boolean(value));

try {
  await runStreamableHttpServer({
    name: "zeek-mcp",
    envPrefix: "ZEEK_MCP_HTTP", // _TOKEN, _HOST, _PORT, _ALLOWED_HOSTS, _ALLOWED_ORIGINS
    defaultPort: 3141,
    requestMatching: "exact",
    token,
    distinctFrom: upstreamSecrets,
    createServer: () => {
      const server = createZeekServer();
      return {
        close: () => server.close(),
        connect: (transport: Transport) => server.connect(hardenTransport(transport)),
      };
    },
  });
} catch (error) {
  console.error(`zeek-mcp-http: ${error instanceof Error ? error.message : String(error)}`);
  process.exit(1);
}
