import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createZeekServer, hardenTransport } from "./server.js";

const server = createZeekServer();
await server.connect(hardenTransport(new StdioServerTransport()));
