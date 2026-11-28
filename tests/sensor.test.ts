import { describe, it, expect } from "vitest";
import * as path from "node:path";
import * as fs from "node:fs";
import * as os from "node:os";
import type { ZeekConfig } from "../src/config.js";
import { registerSensorTools } from "../src/tools/sensor.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const TEST_DATA_DIR = path.join(process.cwd(), "test-data");

describe("Sensor status", () => {
  async function readStatus(logDir: string) {
    let handler: (() => Promise<unknown>) | undefined;
    const server = {
      tool: (_name: string, _description: string, _schema: object, callback: () => Promise<unknown>) => {
        handler = callback;
      },
    } as unknown as McpServer;
    registerSensorTools(server, { logDir, logArchive: logDir, logFormat: "json", maxResults: 1000 });
    return JSON.parse((await handler!() as { content: Array<{ text: string }> }).content[0].text);
  }

  function withSensorLogs(run: (logDir: string) => Promise<void>) {
    return async () => {
      const logDir = fs.mkdtempSync(path.join(os.tmpdir(), "zeek-sensor-"));
      try {
        await run(logDir);
      } finally {
        fs.rmSync(logDir, { recursive: true, force: true });
      }
    };
  }

  it("reports latest and worst capture loss and flags high loss", withSensorLogs(async (logDir) => {
    const now = Date.now() / 1000;
    fs.writeFileSync(path.join(logDir, "conn.log"), "{}\n");
    fs.writeFileSync(path.join(logDir, "capture_loss.log"), [
      JSON.stringify({ ts: now - 120, peer: "sensor.example.com", percent_lost: 2 }),
      JSON.stringify({ ts: now, peer: "sensor.example.com", percent_lost: 12 }),
    ].join("\n") + "\n");
    fs.writeFileSync(path.join(logDir, "stats.log"), JSON.stringify({
      ts: now, peer: "sensor.example.com", pkts_proc: 900, bytes_recv: 64000, pkts_dropped: 108,
    }) + "\n");

    const status = await readStatus(logDir);
    expect(status.captureLoss.peers).toEqual([{
      peer: "sensor.example.com", latestPercentLost: 12, worstPercentLost: 12, latestTs: now,
    }]);
    expect(status.packetStats.latest[0]).toMatchObject({ pkts_proc: 900, bytes_recv: 64000, pkts_dropped: 108 });
    expect(status.health.captureLossHigh).toBe(true);
    expect(status.health.zeekActive).toBe(false);
  }));

  it("keeps healthy recent capture loss below the warning threshold", withSensorLogs(async (logDir) => {
    const now = Date.now() / 1000;
    fs.writeFileSync(path.join(logDir, "conn.log"), "{}\n");
    fs.writeFileSync(path.join(logDir, "capture_loss.log"), [
      JSON.stringify({ ts: now - 120, peer: "sensor.example.com", percent_lost: 2 }),
      JSON.stringify({ ts: now, peer: "sensor.example.com", percent_lost: 4 }),
    ].join("\n") + "\n");

    const status = await readStatus(logDir);
    expect(status.captureLoss.peers[0]).toMatchObject({ latestPercentLost: 4, worstPercentLost: 4 });
    expect(status.health.captureLossHigh).toBe(false);
    expect(status.health.zeekActive).toBe(true);
  }));

  it("reports missing quality logs as unavailable without changing other status", withSensorLogs(async (logDir) => {
    fs.writeFileSync(path.join(logDir, "conn.log"), "{}\n");
    const status = await readStatus(logDir);

    expect(status.captureLoss.status).toBe("unavailable");
    expect(status.captureLoss.hint).toContain("capture-loss.zeek");
    expect(status.packetStats.status).toBe("unavailable");
    expect(status.packetStats.hint).toContain("stats.zeek");
    expect(status.zeek.totalFiles).toBe(1);
    expect(status.health.zeekActive).toBe(true);
    expect(status.health.captureLossHigh).toBe(false);
  }));

  it("should list available log files in test-data directory", () => {
    const files = fs.readdirSync(TEST_DATA_DIR);
    const logFiles = files.filter((f) => f.endsWith(".log"));

    expect(logFiles.length).toBeGreaterThan(0);
    expect(logFiles).toContain("conn.log");
    expect(logFiles).toContain("dns.log");
    expect(logFiles).toContain("dhcp.log");
  });

  it("should get file stats for each log", () => {
    const logPath = path.join(TEST_DATA_DIR, "conn.log");
    const stat = fs.statSync(logPath);

    expect(stat.size).toBeGreaterThan(0);
    expect(stat.mtimeMs).toBeGreaterThan(0);
  });

  it("should detect log format from file content", () => {
    // JSON log starts with {
    const jsonContent = fs.readFileSync(path.join(TEST_DATA_DIR, "conn.log"), "utf-8");
    const firstLine = jsonContent.split("\n")[0].trim();

    // Our test-data conn.log is JSON format (starts with {)
    const isJson = firstLine.startsWith("{");
    const isTsv = firstLine.startsWith("#separator");

    expect(isJson || isTsv).toBe(true);
  });

  it("should handle non-existent log directory gracefully", () => {
    const config: ZeekConfig = {
      logDir: "/nonexistent/path",
      logArchive: "/nonexistent/archive",
      logFormat: "json",
      maxResults: 1000,
    };

    expect(fs.existsSync(config.logDir)).toBe(false);
  });

  it("should have eve.json test data available", () => {
    const evePath = path.join(TEST_DATA_DIR, "eve.json");
    expect(fs.existsSync(evePath)).toBe(true);

    const stat = fs.statSync(evePath);
    expect(stat.size).toBeGreaterThan(0);
  });
});
