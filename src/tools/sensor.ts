import { registerReadOnlyTool } from "./annotations.js";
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
  registerReadOnlyTool(
    server,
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
  | { status: "unavailable"; hint: string; error: string; warnPercent: number }
  | { status: "stale"; hint: string; lastTs: number | null; warnPercent: number }
  | { status: "available"; windowMinutes: number; warnPercent: number; peers: CaptureLossPeer[] }
> {
  const warnPercent = config.captureLossWarnPercent ?? 5;
  const filePath = path.join(config.logDir, "capture_loss.log");
  const hint = "Load Zeek's policy/misc/capture-loss.zeek script to produce capture_loss.log.";
  const sinceTs = Date.now() / 1000 - 60 * 60;
  let records: ZeekRecord[];
  try {
    records = await readRecentLogRecords(filePath, config.logFormat, sinceTs, true);
  } catch (error) {
    return { status: "unavailable", hint, error: errorMessage(error), warnPercent };
  }

  const recentRecords = records.filter((record) => Number.isFinite(record.ts) && record.ts >= sinceTs);
  if (recentRecords.length === 0) {
    const lastRecord = records.at(-1);
    return {
      status: "stale",
      hint: "No capture-loss records were written in the last hour.",
      lastTs: lastRecord?.ts ?? null,
      warnPercent,
    };
  }
  const byPeer = new Map<string, CaptureLossPeer>();
  for (const record of recentRecords) {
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
  | { status: "unavailable"; hint: string; error: string }
  | { status: "stale"; hint: string; lastTs: number | null }
  | { status: "available"; windowMinutes: number; latest: ZeekRecord[] }
> {
  const filePath = path.join(config.logDir, "stats.log");
  const hint = "Load Zeek's policy/misc/stats.zeek script to produce stats.log.";
  const sinceTs = Date.now() / 1000 - 60 * 60;
  let records: ZeekRecord[];
  try {
    records = await readRecentLogRecords(filePath, config.logFormat, sinceTs, true);
  } catch (error) {
    return { status: "unavailable", hint, error: errorMessage(error) };
  }
  const recentRecords = records.filter((record) => Number.isFinite(record.ts) && record.ts >= sinceTs);
  if (recentRecords.length === 0) {
    return {
      status: "stale",
      hint: "No packet-stat records were written in the last hour.",
      lastTs: records.at(-1)?.ts ?? null,
    };
  }
  const latestByPeer = new Map<string, ZeekRecord>();
  for (const record of recentRecords) {
    const peer = String(record.peer ?? "unknown");
    if (!latestByPeer.has(peer) || record.ts >= latestByPeer.get(peer)!.ts) {
      const projected: ZeekRecord = { ts: record.ts, peer };
      for (const field of ["pkts_proc", "bytes_recv", "pkts_dropped", "pkts_link", "mem"]) {
        if (record[field] !== undefined) projected[field] = record[field];
      }
      latestByPeer.set(peer, projected);
    }
  }
  return { status: "available", windowMinutes: 60, latest: [...latestByPeer.values()] };
}

function numeric(value: unknown): number | undefined {
  if (typeof value === "number") return Number.isFinite(value) ? value : undefined;
  if (typeof value !== "string" || value.trim() === "") return undefined;
  const number = Number(value);
  return Number.isFinite(number) ? number : undefined;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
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
