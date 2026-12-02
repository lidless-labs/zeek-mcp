# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [4.0.0] - 2026-12-02

### Upgrading
- This release removes the `zeekctrl` and `zeekctl` CLI aliases from v3.1.2. Use `zeek-mcp` for stdio or `zeek-mcp-http` for authenticated local HTTP.

### Changed
- Restore the dedicated `zeek-mcp` stdio entry point and the npm repository URL for provenance. CI installs the packed tarball and verifies both commands, the announced version, and the tool catalog.
- Require Node.js 22 or newer. CI tests Node 22 and 24, checks types and production dependency advisories, and pins GitHub Actions to commit SHAs.
- Refresh the MCP SDK and HTTP dependencies, and report the MCP server version from package metadata.
- Stream query filtering, bound default timestamp sorting by the result limit, and report scan-budget truncation in query and analysis responses. Add configurable scan and calendar-date budgets.
- README rewritten for adoption: leads with what/why/how-it-differs, adds a "What it does" overview, a copy-paste `npx -y zeek-mcp` MCP client config block, a "Why not something else?" comparison, and a "What zeek-mcp is not" boundaries section. Badges, clone URLs, and CI links now point at the `lidless-labs` org.
- The server registers 44 tools. The tool tables now cover JA3 fingerprinting, network baseline, PCAP replay, TheHive, and MISP tools to the tool tables.

### Added
- Optional local Streamable HTTP transport (`zeek-mcp-http`, `npm run start:http`) from the shared `effect-operator-kit` v0.3.0 (pinned by commit, bundled at build time). It requires `ZEEK_MCP_HTTP_TOKEN` (32 or more characters, distinct from `THEHIVE_API_KEY` and `MISP_API_KEY`), binds loopback by default, refuses wildcard binds, and answers 401 without the bearer token. Stdio is unchanged, and the telemetry labeling, result bounds and mutation gate apply to both transports. No new tools or write actions.
- Read-only Kerberos, NTLM, SMB mapping/file, RDP, and DCE-RPC log query tools, with cross-log host and UID investigation coverage.
- Declare MCP tool annotations for every registered tool through `registerTool`.
- Maintainer-health files: `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, GitHub issue templates (bug, feature, config with blank issues disabled and contact links), a pull request template with a no-PII content checklist, and this changelog.
- `nids_sensor_status` capture-loss and packet statistics, per-peer one-hour loss summaries, configurable loss warnings, stale and unavailable quality-log states; `zeekActive` now clears when capture loss is high.
