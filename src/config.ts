export const DEFAULT_MAX_SCAN = 1000000;
export const DEFAULT_MAX_DATE_RANGE_DAYS = 31;

export interface ZeekConfig {
  logDir: string;
  logArchive: string;
  logFormat: "json" | "tsv";
  maxResults: number;
  captureLossWarnPercent?: number;
  maxScan?: number;
  maxDateRangeDays?: number;
}

export function getConfig(): ZeekConfig {
  const logDir = process.env.ZEEK_LOG_DIR ?? "/opt/zeek/logs/current";
  const logArchive = process.env.ZEEK_LOG_ARCHIVE ?? "/opt/zeek/logs";
  const logFormat = (process.env.ZEEK_LOG_FORMAT ?? "json") as "json" | "tsv";
  const maxResults = parseInt(process.env.ZEEK_MAX_RESULTS ?? "1000", 10);
  const captureLossWarnPercent = captureLossWarningPercent(process.env.ZEEK_CAPTURE_LOSS_WARN_PERCENT);

  if (logFormat !== "json" && logFormat !== "tsv") {
    throw new Error(
      `Invalid ZEEK_LOG_FORMAT: "${logFormat}". Must be "json" or "tsv".`,
    );
  }

  if (isNaN(maxResults) || maxResults < 1) {
    throw new Error(
      `Invalid ZEEK_MAX_RESULTS: "${process.env.ZEEK_MAX_RESULTS}". Must be a positive integer.`,
    );
  }

  return {
    logDir, logArchive, logFormat, maxResults, captureLossWarnPercent,
    maxScan: positiveInteger("ZEEK_MAX_SCAN", DEFAULT_MAX_SCAN),
    maxDateRangeDays: positiveInteger("ZEEK_MAX_DATE_RANGE_DAYS", DEFAULT_MAX_DATE_RANGE_DAYS),
  };
}

function captureLossWarningPercent(raw: string | undefined): number {
  if (raw === undefined || raw.trim() === "") return 5;
  const value = Number(raw.trim());
  if (!Number.isFinite(value) || value < 0 || value > 100) {
    throw new Error(`Invalid ZEEK_CAPTURE_LOSS_WARN_PERCENT: "${raw}". Must be a number from 0 to 100.`);
  }
  return value;
}

function positiveInteger(name: string, fallback: number): number {
  const raw = process.env[name];
  if (raw === undefined) return fallback;
  const value = Number(raw);
  if (!/^\d+$/.test(raw) || !Number.isSafeInteger(value) || value < 1) {
    throw new Error(`Invalid ${name}: must be a positive safe integer.`);
  }
  return value;
}

/**
 * Suricata configuration is handled by getSuricataConfig() in tools/suricata.ts.
 * Environment variables:
 * - SURICATA_EVE_LOG: Path to eve.json (default: /opt/nids/suricata/logs/eve.json)
 * - SURICATA_FAST_LOG: Path to fast.log (default: /opt/nids/suricata/logs/fast.log)
 * - SURICATA_RULES_DIR: Path to rules directory (default: /opt/nids/suricata/rules)
 */
