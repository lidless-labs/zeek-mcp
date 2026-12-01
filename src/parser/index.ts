import * as fs from "node:fs";
import * as path from "node:path";
import * as readline from "node:readline";
import * as zlib from "node:zlib";
import type { ZeekRecord, LogType } from "../types.js";
import { DEFAULT_MAX_SCAN, DEFAULT_MAX_DATE_RANGE_DAYS, type ZeekConfig } from "../config.js";
import { parseJsonLine } from "./json.js";
import { parseTsvHeader, parseTsvRecord, type TsvHeader } from "./tsv.js";

export { parseJsonLines } from "./json.js";
export { parseTsvContent, parseTsvHeader, parseTsvRecord } from "./tsv.js";

// The iterator owns both streams so an early return also stops decompression.
async function* streamLogFile(logPath: string, format: "json" | "tsv", onLine?: () => boolean): AsyncGenerator<ZeekRecord> {
  const source = fs.createReadStream(logPath);
  const input = logPath.endsWith(".gz") ? source.pipe(zlib.createGunzip()) : source;
  const forwardError = (error: Error) => input.destroy(error);
  if (input !== source) source.on("error", forwardError);
  const rl = readline.createInterface({ input, crlfDelay: Infinity });
  const directives = new Map<string, string>();
  let header: TsvHeader | null = null;
  try {
    for await (const line of rl) {
      if (onLine && !onLine()) return;
      if (format === "tsv" && line.startsWith("#")) {
        const directive = /^#(separator|set_separator|empty_field|unset_field|path|open|fields|types)\b/.exec(line)?.[1];
        if (directive) {
          directives.set(directive, line);
          header = parseTsvHeader([...directives.values()]);
        }
        continue;
      }
      const record = format === "json" ? parseJsonLine(line) : header ? parseTsvRecord(line, header) : null;
      if (record) yield record;
    }
  } finally {
    rl.close();
    input.destroy();
    source.destroy();
    source.off("error", forwardError);
  }
}

export async function readLogFile(
  logPath: string,
  format: "json" | "tsv",
  predicate: (record: ZeekRecord) => boolean = () => true,
  cap = Infinity,
): Promise<ZeekRecord[]> {
  const records: ZeekRecord[] = [];
  if (cap <= 0) return records;
  for await (const record of streamLogFile(logPath, format)) {
    if (predicate(record)) {
      records.push(record);
      if (records.length >= cap) break;
    }
  }
  return records;
}

/** Read recent records from the end of a log without loading the full file. */
export async function readRecentLogRecords(
  logPath: string,
  format: "json" | "tsv",
  sinceTs: number,
  includeLastBeforeSince = false,
): Promise<ZeekRecord[]> {
  const stat = await fs.promises.stat(logPath);
  if (!stat.size) return [];

  const fd = await fs.promises.open(logPath, "r");
  try {
    let header: TsvHeader | null = null;
    let bytesScanned = 0;
    if (format === "tsv") {
      const prefix = Buffer.alloc(Math.min(stat.size, 64 * 1024));
      const { bytesRead } = await fd.read(prefix, 0, prefix.length, 0);
      bytesScanned += bytesRead;
      const lines = prefix.toString("utf8", 0, bytesRead).split("\n");
      const directives: string[] = [];
      for (const line of lines) {
        if (!line.startsWith("#")) break;
        directives.push(line);
      }
      header = parseTsvHeader(directives);
      if (!header) return [];
    }

    const records: ZeekRecord[] = [];
    const blockSize = 64 * 1024;
    const maxBytesScanned = 16 * 1024 * 1024;
    const maxPartialLineBytes = 1_000_000;
    let position = stat.size;
    let partial = Buffer.alloc(0);
    let reachedOlderRecord = false;
    while (position > 0 && !reachedOlderRecord) {
      const remainingBudget = maxBytesScanned - bytesScanned;
      if (remainingBudget <= 0) break;
      const length = Math.min(blockSize, position, remainingBudget);
      const blockStart = position - length;
      const block = Buffer.alloc(length);
      let bytesReadTotal = 0;
      while (bytesReadTotal < length) {
        const result = await fd.read(
          block,
          bytesReadTotal,
          length - bytesReadTotal,
          blockStart + bytesReadTotal,
        );
        if (result.bytesRead === 0) {
          throw new Error("Log file changed while reading recent records.");
        }
        bytesReadTotal += result.bytesRead;
      }
      bytesScanned += bytesReadTotal;
      position = blockStart;
      const completeBlock = block.subarray(0, bytesReadTotal);
      const lastNewline = completeBlock.lastIndexOf(0x0a);
      const joinedLineBytes = completeBlock.length - lastNewline - 1 + partial.length;
      if (joinedLineBytes > maxPartialLineBytes) {
        throw new Error(`Log record exceeds ${maxPartialLineBytes} bytes while reading recent records.`);
      }

      const data = Buffer.concat([completeBlock, partial]);
      let lineEnd = data.length;
      let newline = data.lastIndexOf(0x0a);
      while (newline >= 0) {
        const line = data.subarray(newline + 1, lineEnd).toString("utf8");
        const record = format === "json"
          ? parseJsonLine(line)
          : header ? parseTsvRecord(line, header) : null;
        lineEnd = newline;
        newline = data.lastIndexOf(0x0a, newline - 1);
        if (!record) continue;
        if (!Number.isFinite(record.ts)) continue;
        if (record.ts < sinceTs) {
          if (includeLastBeforeSince) records.push(record);
          reachedOlderRecord = true;
          break;
        }
        records.push(record);
      }
      if (reachedOlderRecord) break;
      partial = Buffer.from(data.subarray(0, lineEnd));
      if (partial.length > maxPartialLineBytes) {
        throw new Error(`Log record exceeds ${maxPartialLineBytes} bytes while reading recent records.`);
      }
    }
    if (position === 0 && !reachedOlderRecord && partial.length > 0) {
      const line = partial.toString("utf8");
      const record = format === "json"
        ? parseJsonLine(line)
        : header ? parseTsvRecord(line, header) : null;
      if (record && (record.ts >= sinceTs || includeLastBeforeSince)) records.push(record);
    }
    if (position > 0 && !reachedOlderRecord && bytesScanned >= maxBytesScanned) {
      throw new Error(`Log tail exceeds ${maxBytesScanned} bytes while reading recent records.`);
    }
    return records.reverse();
  } finally {
    await fd.close();
  }
}

export function resolveLogPath(
  config: ZeekConfig,
  logType: LogType,
  date?: string,
): string[] {
  return resolveLogPaths(config, logType, date).paths;
}

function resolveLogPaths(
  config: ZeekConfig,
  logType: LogType,
  date?: string,
): { paths: string[]; incomplete: boolean } {
  const filename = `${logType}.log`;
  const paths: string[] = [];

  if (!date) {
    const currentPath = path.join(config.logDir, filename);
    if (fs.existsSync(currentPath)) {
      paths.push(currentPath);
    }
    const gzPath = currentPath + ".gz";
    if (fs.existsSync(gzPath)) {
      paths.push(gzPath);
    }
    return { paths: paths.sort(), incomplete: false };
  }

  if (!isArchiveDateDirectory(config.logArchive, date)) return { paths, incomplete: false };

  const archiveDir = path.join(config.logArchive, date);
  const archivePath = path.join(archiveDir, filename);
  if (fs.existsSync(archivePath)) {
    paths.push(archivePath);
  }

  const gzArchivePath = archivePath + ".gz";
  if (fs.existsSync(gzArchivePath)) {
    paths.push(gzArchivePath);
  }

  try {
    const files = fs.readdirSync(archiveDir);
    for (const f of files) {
      if (
        f.startsWith(`${logType}.`) &&
        f !== filename &&
        f !== filename + ".gz"
      ) {
        paths.push(path.join(archiveDir, f));
      }
    }
  } catch {
    return { paths: paths.sort(), incomplete: true };
  }

  return { paths: paths.sort(), incomplete: false };
}

function isArchiveDateDirectory(logArchive: string, date: string): boolean {
  try {
    const archiveDatePath = path.join(logArchive, date);
    if (!fs.statSync(archiveDatePath).isDirectory()) return false;
    const archiveRoot = fs.realpathSync(logArchive);
    const archiveDate = fs.realpathSync(archiveDatePath);
    const relative = path.relative(archiveRoot, archiveDate);
    return relative === "" || (relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
  } catch {
    return false;
  }
}

export type LogRecords = ZeekRecord[] & { truncated?: true };

// A callback lets query consumers retain only the records their result needs.
export async function scanLogs(
  config: ZeekConfig,
  logType: LogType,
  timeFrom: string | undefined,
  timeTo: string | undefined,
  visit: (record: ZeekRecord) => void,
  newestFirst = false,
): Promise<{ truncated: boolean }> {
  const dates = getDateRange(timeFrom, timeTo, config.maxDateRangeDays ?? DEFAULT_MAX_DATE_RANGE_DAYS, config.logArchive);
  const fromTs = timeFrom ? new Date(timeFrom).getTime() / 1000 : -Infinity;
  const toTs = timeTo ? new Date(timeTo).getTime() / 1000 : Infinity;
  const maxScan = config.maxScan ?? DEFAULT_MAX_SCAN;
  let scanned = 0;
  let incomplete = false;
  const selections: Array<string | undefined> = newestFirst ? [undefined, ...dates.slice().reverse()] : [...dates, undefined];
  const primary: string[] = [];
  const delayed: string[] = [];
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  const tomorrow = new Date(today);
  tomorrow.setDate(tomorrow.getDate() + 1);
  const currentOverlaps = toTs >= today.getTime() / 1000 && fromTs < tomorrow.getTime() / 1000;
  for (const date of selections) {
    const { paths, incomplete: resolutionIncomplete } = resolveLogPaths(config, logType, date);
    incomplete ||= resolutionIncomplete;
    if (newestFirst && date) paths.reverse();
    for (const file of paths) {
      const rotation = date ? rotationInterval(file, date) : undefined;
      if (rotation && rotation.end < fromTs) continue;
      // Read the known window before spending budget on delayed records.
      const defer = newestFirst && (rotation ? rotation.start > toTs : !date && !currentOverlaps);
      (defer ? delayed : primary).push(file);
    }
  }
  for (const file of [...primary, ...delayed]) {
    // Keep IO failures separate from exceptions raised by query consumers.
    const readable = async function* () {
      try {
        yield* streamLogFile(file, config.logFormat, () => {
          if (scanned >= maxScan) return false;
          scanned++;
          return true;
        });
      } catch {
        // Continue other files, but report incomplete telemetry.
        incomplete = true;
      }
    };
    for await (const record of readable()) {
      if ((!timeFrom || record.ts >= fromTs) && (!timeTo || record.ts <= toTs)) visit(record);
      if (scanned >= maxScan) return { truncated: true };
    }
    if (scanned >= maxScan) return { truncated: true };
  }
  return { truncated: incomplete };
}

export async function queryLog(
  config: ZeekConfig,
  logType: LogType,
  timeFrom?: string,
  timeTo?: string,
): Promise<LogRecords> {
  const records: LogRecords = [];
  const result = await scanLogs(config, logType, timeFrom, timeTo, (record) => records.push(record));
  if (result.truncated) records.truncated = true;
  return records;
}

function rotationInterval(file: string, date: string): { start: number; end: number } | undefined {
  const range = /\.(\d{2}:\d{2}:\d{2})-(\d{2}:\d{2}:\d{2})\.log(?:\.gz)?$/.exec(file);
  if (!range) return undefined;
  // Zeek's archive dates and rotation clocks use the sensor's local timezone.
  const midnight = new Date(`${date}T00:00:00`);
  const evening = new Date(`${date}T23:59:59`);
  // Repeated or missing clock hours make filename-only pruning ambiguous.
  if (midnight.getTimezoneOffset() !== evening.getTimezoneOffset()) return undefined;
  const start = new Date(`${date}T${range[1]}`);
  const end = new Date(`${date}T${range[2]}`);
  if (!Number.isFinite(start.getTime()) || !Number.isFinite(end.getTime())) return undefined;
  if (end <= start) end.setDate(end.getDate() + 1);
  // A connection can start before the rotation in which it is finally logged.
  // Only a file closed before the query starts is safe to skip.
  return { start: start.getTime() / 1000, end: end.getTime() / 1000 };
}

function getDateRange(timeFrom?: string, timeTo?: string, maxDays = DEFAULT_MAX_DATE_RANGE_DAYS, logArchive?: string): string[] {
  if (!timeFrom && !timeTo) return [];
  const end = timeTo ? new Date(timeTo) : new Date();
  const dateString = (date: Date) => `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, "0")}-${String(date.getDate()).padStart(2, "0")}`;
  const start = new Date(timeFrom ?? timeTo!);
  if (!Number.isFinite(start.getTime()) || !Number.isFinite(end.getTime())) {
    throw new Error("Invalid time range: use ISO 8601 timestamps.");
  }
  if (start.getTime() > end.getTime()) throw new Error("Invalid time range: start must not be after end.");
  let startDate = dateString(start);
  const endDate = dateString(end);
  if (!timeFrom && logArchive) {
    // An upper bound alone still needs every archived day that could contain
    // matching records, limited to the most recent configured date window.
    try {
      const archivedDates = fs.readdirSync(logArchive, { withFileTypes: true })
        .filter((entry) => {
          if (!/^\d{4}-\d{2}-\d{2}$/.test(entry.name)) return false;
          const parsed = new Date(`${entry.name}T00:00:00`);
          const formatted = `${parsed.getFullYear()}-${String(parsed.getMonth() + 1).padStart(2, "0")}-${String(parsed.getDate()).padStart(2, "0")}`;
          if (!Number.isFinite(parsed.getTime()) || formatted !== entry.name) return false;
          return isArchiveDateDirectory(logArchive, entry.name);
        })
        .map((entry) => entry.name)
        .filter((date) => date <= endDate)
        .sort();
      if (archivedDates.length > 0) {
        const latestWindowStart = new Date(`${endDate}T00:00:00Z`);
        latestWindowStart.setUTCDate(latestWindowStart.getUTCDate() - maxDays + 1);
        const latestWindowStartDate = latestWindowStart.toISOString().slice(0, 10);
        startDate = archivedDates[0] > latestWindowStartDate ? archivedDates[0] : latestWindowStartDate;
      }
    } catch {
      // A missing or unreadable archive directory has no discoverable start.
    }
  }
  const startDay = new Date(`${startDate}T00:00:00Z`);
  const endDay = new Date(`${endDate}T00:00:00Z`);
  const days = (endDay.getTime() - startDay.getTime()) / 86400000 + 1;
  if (days > maxDays) throw new Error(`Time range exceeds the limit of ${maxDays} days (ZEEK_MAX_DATE_RANGE_DAYS).`);
  const dates: string[] = [];
  const cursor = new Date(startDay);
  for (let i = 0; i < days; i++) {
    dates.push(cursor.toISOString().slice(0, 10));
    cursor.setUTCDate(cursor.getUTCDate() + 1);
  }
  return dates;
}
