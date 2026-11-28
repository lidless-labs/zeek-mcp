import { describe, it, expect } from "vitest";
import * as path from "node:path";
import * as fs from "node:fs";
import * as os from "node:os";
import type { ZeekConfig } from "../src/config.js";
import { readRecentLogRecords } from "../src/parser/index.js";
import { registerSensorTools } from "../src/tools/sensor.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

const TEST_DATA_DIR = path.join(process.cwd(), "test-data");

describe("Sensor status", () => {
  async function readStatus(logDir: string, logFormat: "json" | "tsv" = "json", captureLossWarnPercent = 5) {
    let handler: (() => Promise<unknown>) | undefined;
    const server = {
      tool: (_name: string, _description: string, _schema: object, callback: () => Promise<unknown>) => {
        handler = callback;
      },
    } as unknown as McpServer;
    registerSensorTools(server, { logDir, logArchive: logDir, logFormat, maxResults: 1000, captureLossWarnPercent });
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

  it("uses each peer's latest percentage for health and keeps its one-hour worst", withSensorLogs(async (logDir) => {
    const now = Date.now() / 1000;
    fs.writeFileSync(path.join(logDir, "conn.log"), "{}\n");
    fs.writeFileSync(path.join(logDir, "capture_loss.log"), [
      JSON.stringify({ ts: now - 30 * 60, peer: "a.example.com", percent_lost: 20 }),
      JSON.stringify({ ts: now - 60, peer: "a.example.com", percent_lost: 0.4 }),
      JSON.stringify({ ts: now, peer: "b.example.com", percent_lost: 1 }),
    ].join("\n") + "\n");
    fs.writeFileSync(path.join(logDir, "stats.log"), [JSON.stringify({
      ts: now, peer: "sensor.example.com", pkts_proc: 10, bytes_recv: 640, pkts_dropped: 1,
    }), JSON.stringify({
      ts: now, peer: "sensor.example.com", pkts_proc: 900, bytes_recv: 64000,
      pkts_dropped: 108, pkts_link: 1008, mem: 4096, ignored: "not a documented counter",
    })].join("\n") + "\n");

    const status = await readStatus(logDir);
    expect(status.captureLoss.peers).toEqual([
      { peer: "a.example.com", latestPercentLost: 0.4, worstPercentLost: 20, latestTs: now - 60 },
      { peer: "b.example.com", latestPercentLost: 1, worstPercentLost: 1, latestTs: now },
    ]);
    expect(status.packetStats.latest[0]).toEqual({
      ts: now, peer: "sensor.example.com", pkts_proc: 900, bytes_recv: 64000,
      pkts_dropped: 108, pkts_link: 1008, mem: 4096,
    });
    expect(status.health.captureLossHigh).toBe(false);
    expect(status.health.zeekActive).toBe(true);
  }));

  it("flags high loss when only the second peer exceeds the threshold", withSensorLogs(async (logDir) => {
    const now = Date.now() / 1000;
    fs.writeFileSync(path.join(logDir, "conn.log"), "{}\n");
    fs.writeFileSync(path.join(logDir, "capture_loss.log"), [
      JSON.stringify({ ts: now, peer: "a.example.com", percent_lost: 1 }),
      JSON.stringify({ ts: now, peer: "b.example.com", percent_lost: 12 }),
    ].join("\n") + "\n");

    const status = await readStatus(logDir);
    expect(status.captureLoss.peers.map((peer: { latestPercentLost: number }) => peer.latestPercentLost)).toEqual([1, 12]);
    expect(status.health.captureLossHigh).toBe(true);
    expect(status.health.zeekActive).toBe(false);
  }));

  it("uses a non-default warning threshold and treats exact equality as healthy", withSensorLogs(async (logDir) => {
    const now = Date.now() / 1000;
    fs.writeFileSync(path.join(logDir, "capture_loss.log"), JSON.stringify({
      ts: now, peer: "sensor.example.com", percent_lost: 0.4,
    }) + "\n");

    const equal = await readStatus(logDir, "json", 0.4);
    const exceeded = await readStatus(logDir, "json", 0.39);
    expect(equal.health.captureLossHigh).toBe(false);
    expect(exceeded.health.captureLossHigh).toBe(true);
  }));

  it("ignores null, empty, and boolean loss values", withSensorLogs(async (logDir) => {
    const now = Date.now() / 1000;
    fs.writeFileSync(path.join(logDir, "capture_loss.log"), [
      JSON.stringify({ ts: now - 3, peer: "sensor.example.com", percent_lost: "12" }),
      JSON.stringify({ ts: now - 2, peer: "sensor.example.com", percent_lost: null }),
      JSON.stringify({ ts: now - 1, peer: "sensor.example.com", percent_lost: true }),
      JSON.stringify({ ts: now, peer: "sensor.example.com", percent_lost: "" }),
    ].join("\n") + "\n");

    const status = await readStatus(logDir);
    expect(status.captureLoss.peers[0].latestPercentLost).toBe(12);
    expect(status.health.captureLossHigh).toBe(true);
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
    expect(status.captureLoss.error).toContain("ENOENT");
    expect(status.packetStats.status).toBe("unavailable");
    expect(status.packetStats.hint).toContain("stats.zeek");
    expect(status.packetStats.error).toContain("ENOENT");
    expect(status.zeek.totalFiles).toBe(1);
    expect(status.health.zeekActive).toBe(true);
    expect(status.health.captureLossHigh).toBe(false);
  }));

  it("reports unreadable quality logs as unavailable without failing sensor status", withSensorLogs(async (logDir) => {
    fs.mkdirSync(path.join(logDir, "capture_loss.log"));
    const status = await readStatus(logDir);

    expect(status.captureLoss.status).toBe("unavailable");
    expect(status.captureLoss.hint).toContain("capture-loss.zeek");
    expect(status.captureLoss.error).toContain("EISDIR");
    expect(status.health.captureLossHigh).toBe(false);
  }));

  it("reports the last capture-loss timestamp when records are stale", withSensorLogs(async (logDir) => {
    const lastTs = Date.now() / 1000 - 3700;
    fs.writeFileSync(path.join(logDir, "capture_loss.log"), JSON.stringify({
      ts: lastTs, peer: "sensor.example.com", percent_lost: 2,
    }) + "\n");
    fs.writeFileSync(path.join(logDir, "stats.log"), JSON.stringify({
      ts: lastTs, peer: "sensor.example.com", pkts_proc: 900,
    }) + "\n");

    const status = await readStatus(logDir);
    expect(status.captureLoss).toMatchObject({ status: "stale", lastTs });
    expect(status.packetStats).toMatchObject({ status: "stale", lastTs });
    expect(status.health.captureLossHigh).toBe(false);
  }));

  it("reads both recent quality logs from Zeek TSV fixtures", withSensorLogs(async (logDir) => {
    const now = Date.now() / 1000;
    fs.writeFileSync(path.join(logDir, "capture_loss.log"), [
      "#separator \\x09",
      "#fields\tts\tts_delta\tpeer\tgaps\tacks\tpercent_lost",
      "#types\ttime\tinterval\tstring\tcount\tcount\tdouble",
      `${now}\t10\tsensor.example.com\t4\t100\t0.4`,
      "#close\t2026-11-28-00-00-00",
      "",
    ].join("\n"));
    fs.writeFileSync(path.join(logDir, "stats.log"), [
      "#separator \\x09",
      "#fields\tts\tpeer\tpkts_proc\tbytes_recv\tpkts_dropped\tpkts_link\tmem",
      "#types\ttime\tstring\tcount\tcount\tcount\tcount\tcount",
      `${now}\tsensor.example.com\t900\t64000\t108\t1008\t4096`,
      "#close\t2026-11-28-00-00-00",
      "",
    ].join("\n"));

    const sinceTs = now - 60 * 60;
    const capture = await readRecentLogRecords(path.join(logDir, "capture_loss.log"), "tsv", sinceTs);
    const stats = await readRecentLogRecords(path.join(logDir, "stats.log"), "tsv", sinceTs);
    expect(capture[0]).toMatchObject({ peer: "sensor.example.com", percent_lost: 0.4 });
    expect(stats[0]).toMatchObject({ pkts_proc: 900, bytes_recv: 64000, pkts_dropped: 108, pkts_link: 1008, mem: 4096 });

    const status = await readStatus(logDir, "tsv");
    expect(status.captureLoss.status).toBe("available");
    expect(status.packetStats.latest[0]).toEqual({
      ts: now, peer: "sensor.example.com", pkts_proc: 900, bytes_recv: 64000,
      pkts_dropped: 108, pkts_link: 1008, mem: 4096,
    });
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
