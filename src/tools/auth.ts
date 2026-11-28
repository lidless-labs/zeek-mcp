import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { ZeekConfig } from "../config.js";
import { registerProtocolQuery } from "./protocol-query.js";

export function registerAuthTools(server: McpServer, config: ZeekConfig): void {
  registerProtocolQuery(server, config, "kerberos", "Kerberos", ["client", "service", "success", "error_code", "error_msg", "request_type", "cipher", "forwardable", "renewable"]);
  registerProtocolQuery(server, config, "ntlm", "NTLM", ["username", "hostname", "domainname", "server_nb_computer_name", "server_dns_computer_name", "server_tree_name", "success"]);
  registerProtocolQuery(server, config, "rdp", "RDP", ["cookie", "result", "security_protocol", "keyboard_layout", "client_build", "client_name", "client_dig_product_id", "desktop_width", "desktop_height", "requested_color_depth", "cert_type", "cert_count", "cert_permanent", "encryption_level", "encryption_method", "ssl"]);
}
