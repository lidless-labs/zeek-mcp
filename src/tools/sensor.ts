import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as fs from "node:fs";
import * as path from "node:path";
import type { ZeekConfig } from "../config.js";
import { readRecentLogRecords } from "../parser/index.js";
import type { ZeekRecord } from "../types.js";
import { getSuricataConfig } from "./suricata.js";

export function registerSensorTools(
  server: McpServer,
  config: ZeekConfig,
): void {
  server.tool(
    "nids_sensor_status",
    "Get the current status of the NIDS sensor: available Zeek log files with sizes, record counts, and freshness, recent capture loss and packet statistics, and Suricata eve.json status. Use this to understand what data is available before running queries.",
    {},
    async () => {
      try {
        const zeekLogs = getLogInventory(config.logDir);
        const suricataConfig = getSuricataConfig();
        const suricataStatus = getFileStatus(suricataConfig.eveLogPath);
        const fastLogStatus = getFileStatus(suricataConfig.fastLogPath);
        const captureLoss = await getCaptureLoss(config);
        const packetStats = await getPacketStats(config);
        const captureLossHigh = captureLoss.status === "available" &&
          captureLoss.peers.some((peer) => peer.latestPercentLost > captureLoss.warnPercent);

        const totalSize = zeekLogs.reduce((sum, l) => sum + l.sizeBytes, 0);

        return {
          content: [{
            type: "text" as const,
            text: JSON.stringify({
              zeek: {
                logDirectory: config.logDir,
                logFormat: config.logFormat,
                maxResults: config.maxResults,
                archiveDirectory: config.logArchive,
                logs: zeekLogs,
                totalSizeHuman: formatBytes(totalSize),
                totalFiles: zeekLogs.length,
              },
              suricata: {
                eveLog: suricataStatus,
                fastLog: fastLogStatus,
              },
              captureLoss,
              packetStats,
              health: {
                zeekActive: zeekLogs.some((l) => l.ageMinutes < 10) && !captureLossHigh,
                suricataActive: suricataStatus.exists && suricataStatus.ageMinutes !== undefined && suricataStatus.ageMinutes < 10,
                staleLogThresholdMinutes: 10,
                captureLossHigh,
              },
            }, null, 2),
          }],
        };
      } catch (error) {
        return {
          content: [{ type: "text" as const, text: `Error checking sensor status: ${error instanceof Error ? error.message : String(error)}` }],
          isError: true,
        };
      }
    },
  );
}

interface CaptureLossPeer {
  peer: string;
  latestPercentLost: number;
  worstPercentLost: number;
  latestTs: number;
}

async function getCaptureLoss(config: ZeekConfig): Promise<
  | { status: "unavailable"; hint: string; warnPercent: number }
  | { status: "available"; windowMinutes: number; warnPercent: number; peers: CaptureLossPeer[] }
> {
  const warnPercent = getCaptureLossWarnPercent();
  const filePath = path.join(config.logDir, "capture_loss.log");
  if (!fs.existsSync(filePath)) {
    return { status: "unavailable", hint: "Load Zeek's policy/misc/capture-loss.zeek script to produce capture_loss.log.", warnPercent };
  }

  const sinceTs = Date.now() / 1000 - 60 * 60;
  const records = await readRecentLogRecords(filePath, config.logFormat, sinceTs);
  const byPeer = new Map<string, CaptureLossPeer>();
  for (const record of records) {
    const percent = numeric(record.percent_lost);
    if (percent === undefined || !Number.isFinite(record.ts) || record.ts < sinceTs) continue;
    const peer = String(record.peer ?? "unknown");
    const aggregate = byPeer.get(peer);
    if (!aggregate) {
      byPeer.set(peer, { peer, latestPercentLost: percent, worstPercentLost: percent, latestTs: record.ts });
    } else {
      aggregate.worstPercentLost = Math.max(aggregate.worstPercentLost, percent);
      if (record.ts >= aggregate.latestTs) {
        aggregate.latestPercentLost = percent;
        aggregate.latestTs = record.ts;
      }
    }
  }
  return { status: "available", windowMinutes: 60, warnPercent, peers: [...byPeer.values()] };
}

async function getPacketStats(config: ZeekConfig): Promise<
  | { status: "unavailable"; hint: string }
  | { status: "available"; windowMinutes: number; latest: ZeekRecord[] }
> {
  const filePath = path.join(config.logDir, "stats.log");
  if (!fs.existsSync(filePath)) {
    return { status: "unavailable", hint: "Load Zeek's policy/misc/stats.zeek script to produce stats.log." };
  }
  const sinceTs = Date.now() / 1000 - 60 * 60;
  const records = await readRecentLogRecords(filePath, config.logFormat, sinceTs);
  const latestByPeer = new Map<string, ZeekRecord>();
  for (const record of records) {
    if (!Number.isFinite(record.ts) || record.ts < sinceTs) continue;
    const peer = String(record.peer ?? "unknown");
    if (!latestByPeer.has(peer) || record.ts > latestByPeer.get(peer)!.ts) latestByPeer.set(peer, record);
  }
  return { status: "available", windowMinutes: 60, latest: [...latestByPeer.values()] };
}

function numeric(value: unknown): number | undefined {
  const number = typeof value === "number" ? value : Number(value);
  return Number.isFinite(number) ? number : undefined;
}

function getCaptureLossWarnPercent(): number {
  const value = Number(process.env.ZEEK_CAPTURE_LOSS_WARN_PERCENT ?? "5");
  return Number.isFinite(value) && value >= 0 ? value : 5;
}

interface LogFileInfo {
  name: string;
  logType: string;
  sizeBytes: number;
  sizeHuman: string;
  lastModified: string;
  ageMinutes: number;
  estimatedRecords: number;
}

function getLogInventory(logDir: string): LogFileInfo[] {
  if (!fs.existsSync(logDir)) {
    return [];
  }

  const files = fs.readdirSync(logDir);
  const now = Date.now();
  const logs: LogFileInfo[] = [];

  for (const file of files) {
    if (!file.endsWith(".log") && !file.endsWith(".log.gz")) continue;

    const filePath = path.join(logDir, file);
    try {
      const stat = fs.statSync(filePath);
      const logType = file.replace(/\.log(\.gz)?$/, "");
      const ageMs = now - stat.mtimeMs;

      // Estimate records: average ~200 bytes per TSV record, ~300 for JSON
      const avgRecordSize = file.endsWith(".gz") ? 600 : 250;
      const estimatedRecords = Math.round(stat.size / avgRecordSize);

      logs.push({
        name: file,
        logType,
        sizeBytes: stat.size,
        sizeHuman: formatBytes(stat.size),
        lastModified: new Date(stat.mtimeMs).toISOString(),
        ageMinutes: Math.round(ageMs / 60000),
        estimatedRecords,
      });
    } catch {
      // skip unreadable files
    }
  }

  return logs.sort((a, b) => b.sizeBytes - a.sizeBytes);
}

interface FileStatus {
  exists: boolean;
  path: string;
  sizeHuman?: string;
  sizeBytes?: number;
  lastModified?: string;
  ageMinutes?: number;
}

function getFileStatus(filePath: string): FileStatus {
  if (!fs.existsSync(filePath)) {
    return { exists: false, path: filePath };
  }

  try {
    const stat = fs.statSync(filePath);
    return {
      exists: true,
      path: filePath,
      sizeBytes: stat.size,
      sizeHuman: formatBytes(stat.size),
      lastModified: new Date(stat.mtimeMs).toISOString(),
      ageMinutes: Math.round((Date.now() - stat.mtimeMs) / 60000),
    };
  } catch {
    return { exists: false, path: filePath };
  }
}

function formatBytes(bytes: number): string {
  if (bytes >= 1073741824) return `${(bytes / 1073741824).toFixed(1)} GB`;
  if (bytes >= 1048576) return `${(bytes / 1048576).toFixed(1)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}
