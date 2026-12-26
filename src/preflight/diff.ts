import { createHash } from 'node:crypto';
import { existsSync, lstatSync, readdirSync, readFileSync, readlinkSync } from 'node:fs';
import { join, posix } from 'node:path';
import {
  ChangedRangeSchema,
  type ChangedRange,
  type LockfilePrecheck,
  type RiskCheck,
} from '../contracts/index.js';
import { truncateUtf8 } from '../publisher/sanitizer.js';
import { execGit } from './git-cache.js';
import { isSupportedLockfile } from './lockfile.js';

export interface CoverageGap {
  rangeId?: string;
  path?: string;
  reason: 'line_byte_limit_exceeded' | 'diff_line_limit_exceeded' | 'binary_file' | 'policy_excluded';
  detail: string;
}

export interface DiffHunkRecord {
  rangeId: string;
  oldPath?: string;
  newPath?: string;
  changeType: ChangedRange['changeType'];
  oldRange?: [number, number];
  newRange?: [number, number];
  header: string;
  lines: string[];
  lineTruncated: boolean;
  truncated: boolean;
  complete: boolean;
}

export interface PreloadedDiff {
  text: string;
  hunks: DiffHunkRecord[];
  totalLines: number;
  maxLines: number;
  maxLineBytes: number;
  lineTruncated: boolean;
  truncated: boolean;
  complete: boolean;
  coverageGaps: CoverageGap[];
}

export interface EmptyDiffReceipt {
  baseSha: string;
  headSha: string;
  baseTreeOid: string;
  headTreeOid: string;
  baseFileCount: number;
  headFileCount: number;
  treesIdentical: boolean;
  verifiedAt: string;
  receiptHash: string;
}

export interface RawDiffEntry {
  oldMode: string;
  newMode: string;
  oldOid: string;
  newOid: string;
  statusCode: string;
  oldPath?: string;
  newPath?: string;
  isBinary: boolean;
}

export interface ParseDiffOptions {
  bareRepoPath: string;
  baseSha: string;
  headSha: string;
  maxLines?: number;
  maxLineBytes?: number;
  policyExcluded?: (path: string) => string | undefined;
  signal?: AbortSignal;
  clock?: () => Date;
}

export interface ParsedDiffResult {
  ranges: ChangedRange[];
  preloadedDiff: PreloadedDiff;
  emptyDiffReceipt: EmptyDiffReceipt | null;
  coverageGaps: CoverageGap[];
}

function isJsonOmitted(value: unknown): boolean {
  return value === undefined || typeof value === 'function' || typeof value === 'symbol';
}

function stableJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return isJsonOmitted(value) ? 'null' : JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (isJsonOmitted(item) ? 'null' : stableJson(item))).join(',')}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record)
    .filter((k) => !isJsonOmitted(record[k]))
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableJson(record[k])}`).join(',')}}`;
}

function sha256(input: string | Buffer): string {
  return createHash('sha256').update(input).digest('hex');
}

/**
 * Truncate a single line safely to at most `maxLineBytes` UTF-8 bytes without splitting multi-byte chars.
 */
export function truncateLineUtf8Safe(
  line: string,
  maxLineBytes: number,
): { text: string; lineTruncated: boolean } {
  if (Buffer.byteLength(line, 'utf8') <= maxLineBytes) {
    return { text: line, lineTruncated: false };
  }
  const suffix = ' ...[LINE_TRUNCATED]';
  const suffixBytes = Buffer.byteLength(suffix, 'utf8');
  if (maxLineBytes <= suffixBytes) {
    return { text: truncateUtf8(line, maxLineBytes), lineTruncated: true };
  }
  const head = truncateUtf8(line, maxLineBytes - suffixBytes);
  return { text: `${head}${suffix}`, lineTruncated: true };
}

/**
 * Parse `git diff --no-ext-diff --no-textconv --raw -z -M` output.
 */
export function parseRawDiffZ(rawOutput: string, binaryPaths: ReadonlySet<string> = new Set()): RawDiffEntry[] {
  if (!rawOutput) return [];
  const tokens = rawOutput.split('\0');
  const entries: RawDiffEntry[] = [];
  let i = 0;
  while (i < tokens.length) {
    const token = tokens[i];
    if (!token) {
      i += 1;
      continue;
    }
    if (!token.startsWith(':')) {
      i += 1;
      continue;
    }
    const parts = token.slice(1).split(/\s+/);
    const [oldMode, newMode, oldOid, newOid, statusCode] = parts;
    if (!oldMode || !newMode || !oldOid || !newOid || !statusCode) {
      i += 1;
      continue;
    }
    const kind = statusCode[0];
    if (kind === 'R' || kind === 'C') {
      const oldPath = tokens[i + 1];
      const newPath = tokens[i + 2];
      i += 3;
      if (!oldPath || !newPath) continue;
      entries.push({
        oldMode,
        newMode,
        oldOid,
        newOid,
        statusCode,
        oldPath,
        newPath,
        isBinary: binaryPaths.has(newPath) || binaryPaths.has(oldPath),
      });
    } else {
      const filePath = tokens[i + 1];
      i += 2;
      if (!filePath) continue;
      entries.push({
        oldMode,
        newMode,
        oldOid,
        newOid,
        statusCode,
        oldPath: kind === 'A' ? undefined : filePath,
        newPath: kind === 'D' ? undefined : filePath,
        isBinary: binaryPaths.has(filePath),
      });
    }
  }
  return entries;
}

/**
 * Parse `git diff --no-ext-diff --no-textconv --numstat -z -M` to reliably identify binary paths.
 */
export function parseNumstatBinaryPaths(numstatOutput: string): Set<string> {
  const binaries = new Set<string>();
  if (!numstatOutput) return binaries;
  const tokens = numstatOutput.split('\0');
  let i = 0;
  while (i < tokens.length) {
    const token = tokens[i];
    if (!token) {
      i += 1;
      continue;
    }
    const tab1 = token.indexOf('\t');
    const tab2 = tab1 >= 0 ? token.indexOf('\t', tab1 + 1) : -1;
    if (tab1 < 0 || tab2 < 0) {
      i += 1;
      continue;
    }
    const added = token.slice(0, tab1);
    const deleted = token.slice(tab1 + 1, tab2);
    const rest = token.slice(tab2 + 1);
    const isBinary = added === '-' && deleted === '-';
    if (rest === '') {
      // Rename/copy format in numstat -z: `-\t-\t\0oldPath\0newPath\0`
      const oldPath = tokens[i + 1];
      const newPath = tokens[i + 2];
      i += 3;
      if (isBinary) {
        if (oldPath) binaries.add(oldPath);
        if (newPath) binaries.add(newPath);
      }
    } else {
      i += 1;
      if (isBinary) binaries.add(rest);
    }
  }
  return binaries;
}

interface ParsedUnifiedHunk {
  oldStart: number;
  oldCount: number;
  newStart: number;
  newCount: number;
  header: string;
  lines: string[];
}

interface ParsedUnifiedFile {
  oldPath?: string;
  newPath?: string;
  isBinary: boolean;
  hunks: ParsedUnifiedHunk[];
}

export function unquoteGitPath(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed.startsWith('"') || !trimmed.endsWith('"') || trimmed.length < 2) {
    return raw;
  }
  const inner = trimmed.slice(1, -1);
  const bytes: number[] = [];
  let i = 0;
  while (i < inner.length) {
    const ch = inner[i]!;
    if (ch !== '\\') {
      const cp = inner.codePointAt(i)!;
      for (const b of Buffer.from(String.fromCodePoint(cp), 'utf8')) {
        bytes.push(b);
      }
      i += cp > 0xffff ? 2 : 1;
      continue;
    }
    if (i + 1 >= inner.length) {
      bytes.push(0x5c);
      i += 1;
      continue;
    }
    const next = inner[i + 1]!;
    if (next >= '0' && next <= '7') {
      let oct = next;
      let consumed = 1;
      while (consumed < 3 && i + 1 + consumed < inner.length) {
        const digit = inner[i + 1 + consumed]!;
        if (digit >= '0' && digit <= '7') {
          oct += digit;
          consumed += 1;
        } else {
          break;
        }
      }
      bytes.push(parseInt(oct, 8) & 0xff);
      i += 1 + consumed;
      continue;
    }
    switch (next) {
      case '\\':
        bytes.push(0x5c);
        break;
      case '"':
        bytes.push(0x22);
        break;
      case 'a':
        bytes.push(0x07);
        break;
      case 'b':
        bytes.push(0x08);
        break;
      case 'f':
        bytes.push(0x0c);
        break;
      case 'n':
        bytes.push(0x0a);
        break;
      case 'r':
        bytes.push(0x0d);
        break;
      case 't':
        bytes.push(0x09);
        break;
      case 'v':
        bytes.push(0x0b);
        break;
      default: {
        const cp = inner.codePointAt(i + 1)!;
        for (const b of Buffer.from(String.fromCodePoint(cp), 'utf8')) {
          bytes.push(b);
        }
        i += 1 + (cp > 0xffff ? 2 : 1);
        continue;
      }
    }
    i += 2;
  }
  return Buffer.from(bytes).toString('utf8');
}

function scanQuotedTokenEnd(str: string, startIndex: number): number {
  if (str[startIndex] !== '"') return -1;
  let i = startIndex + 1;
  while (i < str.length) {
    if (str[i] === '\\') {
      i += 2;
      continue;
    }
    if (str[i] === '"') {
      return i + 1;
    }
    i += 1;
  }
  return -1;
}

function stripDiffSidePrefix(decodedPath: string, prefix: 'a/' | 'b/'): string {
  return decodedPath.startsWith(prefix) ? decodedPath.slice(prefix.length) : decodedPath;
}

function parseDiffGitHeaderPaths(line: string): { oldPath: string; newPath: string } | undefined {
  const rest = line.slice('diff --git '.length).replace(/\r$/, '');
  if (!rest) return undefined;

  let tok1: string | undefined;
  let tok2: string | undefined;

  if (rest.startsWith('"')) {
    const end1 = scanQuotedTokenEnd(rest, 0);
    if (end1 > 0 && rest[end1] === ' ') {
      tok1 = rest.slice(0, end1);
      const tail = rest.slice(end1 + 1);
      if (tail.startsWith('"')) {
        const end2 = scanQuotedTokenEnd(tail, 0);
        tok2 = end2 > 0 ? tail.slice(0, end2) : tail;
      } else {
        tok2 = tail;
      }
    }
  } else if (rest.endsWith('"')) {
    for (let idx = 0; idx < rest.length - 1; idx++) {
      if (rest[idx] === ' ' && rest[idx + 1] === '"') {
        if (scanQuotedTokenEnd(rest, idx + 1) === rest.length) {
          tok1 = rest.slice(0, idx);
          tok2 = rest.slice(idx + 1);
          break;
        }
      }
    }
  }

  if (tok1 === undefined || tok2 === undefined) {
    if (rest.startsWith('a/') && rest.length >= 5 && (rest.length - 1) % 2 === 0) {
      const mid = (rest.length - 1) / 2;
      if (rest[mid] === ' ' && rest.slice(mid + 1).startsWith('b/') && rest.slice(2, mid) === rest.slice(mid + 3)) {
        tok1 = rest.slice(0, mid);
        tok2 = rest.slice(mid + 1);
      }
    }
    if (tok1 === undefined || tok2 === undefined) {
      const splitIdx = rest.indexOf(' b/');
      if (splitIdx > 0) {
        tok1 = rest.slice(0, splitIdx);
        tok2 = rest.slice(splitIdx + 1);
      }
    }
  }

  if (tok1 === undefined || tok2 === undefined) return undefined;
  return {
    oldPath: stripDiffSidePrefix(unquoteGitPath(tok1), 'a/'),
    newPath: stripDiffSidePrefix(unquoteGitPath(tok2), 'b/'),
  };
}

function parseUnifiedFileHeaderTarget(rawAfterPrefix: string, prefix: 'a/' | 'b/'): string | undefined {
  const s = rawAfterPrefix.trim();
  if (!s) return undefined;
  let token: string;
  if (s.startsWith('"')) {
    const end = scanQuotedTokenEnd(s, 0);
    token = end > 0 ? s.slice(0, end) : s;
  } else {
    const tabIdx = s.indexOf('\t');
    token = tabIdx >= 0 ? s.slice(0, tabIdx) : s;
  }
  if (token === '/dev/null') return undefined;
  const decoded = unquoteGitPath(token);
  if (decoded === '/dev/null') return undefined;
  return stripDiffSidePrefix(decoded, prefix);
}

export function parseUnifiedDiff(unifiedText: string): ParsedUnifiedFile[] {
  const files: ParsedUnifiedFile[] = [];
  if (!unifiedText) return files;

  const rawLines = unifiedText.split('\n');
  let currentFile: ParsedUnifiedFile | undefined;
  let currentHunk: ParsedUnifiedHunk | undefined;

  for (const line of rawLines) {
    if (line.startsWith('diff --git ')) {
      currentFile = { isBinary: false, hunks: [] };
      files.push(currentFile);
      currentHunk = undefined;
      const parsedHeader = parseDiffGitHeaderPaths(line);
      if (parsedHeader) {
        currentFile.oldPath = parsedHeader.oldPath;
        currentFile.newPath = parsedHeader.newPath;
      }
      continue;
    }
    if (!currentFile) continue;

    if (!currentHunk && line.startsWith('rename from ')) {
      currentFile.oldPath = unquoteGitPath(line.slice('rename from '.length).replace(/\r$/, ''));
      continue;
    }
    if (!currentHunk && line.startsWith('rename to ')) {
      currentFile.newPath = unquoteGitPath(line.slice('rename to '.length).replace(/\r$/, ''));
      continue;
    }
    if (!currentHunk && line.startsWith('--- ')) {
      currentFile.oldPath = parseUnifiedFileHeaderTarget(line.slice(4), 'a/');
      continue;
    }
    if (!currentHunk && line.startsWith('+++ ')) {
      currentFile.newPath = parseUnifiedFileHeaderTarget(line.slice(4), 'b/');
      continue;
    }
    if (line.startsWith('Binary files ') || line === 'GIT binary patch') {
      currentFile.isBinary = true;
      continue;
    }
    if (line.startsWith('@@ ')) {
      const match = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(line);
      if (match) {
        currentHunk = {
          oldStart: Number(match[1]),
          oldCount: match[2] === undefined ? 1 : Number(match[2]),
          newStart: Number(match[3]),
          newCount: match[4] === undefined ? 1 : Number(match[4]),
          header: line,
          lines: [line],
        };
        currentFile.hunks.push(currentHunk);
      }
      continue;
    }
    if (currentHunk && (line.startsWith('+') || line.startsWith('-') || line.startsWith(' ') || line.startsWith('\\'))) {
      currentHunk.lines.push(line);
    }
  }

  return files;
}

function toLineRange(start: number, count: number): [number, number] | undefined {
  if (count <= 0 || start <= 0) return undefined;
  return [start, start + count - 1];
}

function classifyChangeType(entry: RawDiffEntry): ChangedRange['changeType'] {
  if (entry.isBinary) return 'binary';
  const kind = entry.statusCode[0];
  if (kind === 'A' || kind === 'C') return 'added';
  if (kind === 'D') return 'deleted';
  if (kind === 'R') return 'renamed';
  if (entry.oldOid === entry.newOid && entry.oldMode !== entry.newMode) return 'mode_only';
  return 'modified';
}

/**
 * Apply PM-516 dual truncation (maxLines + maxLineBytes UTF-8 safe) to raw hunks and ranges.
 */
export function buildPreloadedDiff(input: {
  rawEntries: readonly RawDiffEntry[];
  unifiedFiles: readonly ParsedUnifiedFile[];
  maxLines?: number;
  maxLineBytes?: number;
  policyExcluded?: (path: string) => string | undefined;
}): { ranges: ChangedRange[]; preloadedDiff: PreloadedDiff; coverageGaps: CoverageGap[] } {
  const maxLines = input.maxLines ?? 2000;
  const maxLineBytes = input.maxLineBytes ?? 4096;

  const unifiedByKey = new Map<string, ParsedUnifiedFile>();
  for (const uf of input.unifiedFiles) {
    const key = `${uf.oldPath ?? ''}->${uf.newPath ?? ''}`;
    unifiedByKey.set(key, uf);
    if (uf.newPath) unifiedByKey.set(`new:${uf.newPath}`, uf);
    if (uf.oldPath) unifiedByKey.set(`old:${uf.oldPath}`, uf);
  }

  const ranges: ChangedRange[] = [];
  const hunks: DiffHunkRecord[] = [];
  const coverageGaps: CoverageGap[] = [];
  const preloadLines: string[] = [];

  let totalLines = 0;
  let globalLineTruncated = false;
  let globalTruncated = false;
  let rangeSeq = 0;

  for (const entry of input.rawEntries) {
    const uf =
      unifiedByKey.get(`${entry.oldPath ?? ''}->${entry.newPath ?? ''}`) ??
      (entry.newPath ? unifiedByKey.get(`new:${entry.newPath}`) : undefined) ??
      (entry.oldPath ? unifiedByKey.get(`old:${entry.oldPath}`) : undefined);

    const isBinary = entry.isBinary || Boolean(uf?.isBinary);
    const effectiveEntry: RawDiffEntry = { ...entry, isBinary };
    const changeType = classifyChangeType(effectiveEntry);
    const displayPath = entry.newPath ?? entry.oldPath ?? 'unknown';

    const policyReason = input.policyExcluded?.(displayPath);
    const lockfile = isSupportedLockfile(displayPath);

    let baseDisposition: ChangedRange['disposition'] = 'required';
    let baseReason: string | undefined;
    if (isBinary) {
      baseDisposition = 'unavailable';
      baseReason = 'binary_file';
    } else if (policyReason) {
      baseDisposition = 'policy_excluded';
      baseReason = policyReason;
    } else if (lockfile) {
      baseDisposition = 'structural_only';
      baseReason = 'lockfile_structural_precheck';
    } else if (changeType === 'mode_only') {
      baseDisposition = 'structural_only';
      baseReason = 'mode_change_only';
    } else if (changeType === 'renamed' && (!uf || uf.hunks.length === 0)) {
      baseDisposition = 'structural_only';
      baseReason = 'rename_without_content_change';
    }

    const fileHunks = uf?.hunks ?? [];
    if (fileHunks.length === 0 || baseDisposition !== 'required') {
      rangeSeq += 1;
      const rangeId = `range_${rangeSeq}`;
      const firstHunk = fileHunks[0];
      const lastHunk = fileHunks[fileHunks.length - 1];
      const oldRange =
        firstHunk && lastHunk && firstHunk.oldCount > 0
          ? ([firstHunk.oldStart, Math.max(firstHunk.oldStart, lastHunk.oldStart + Math.max(lastHunk.oldCount, 1) - 1)] as [number, number])
          : undefined;
      const newRange =
        firstHunk && lastHunk && firstHunk.newCount > 0
          ? ([firstHunk.newStart, Math.max(firstHunk.newStart, lastHunk.newStart + Math.max(lastHunk.newCount, 1) - 1)] as [number, number])
          : undefined;

      const range = ChangedRangeSchema.parse({
        id: rangeId,
        oldPath: entry.oldPath,
        newPath: entry.newPath,
        changeType,
        oldRange,
        newRange,
        disposition: baseDisposition,
        reason: baseReason,
      });
      ranges.push(range);

      if (isBinary) {
        coverageGaps.push({
          rangeId,
          path: displayPath,
          reason: 'binary_file',
          detail: `Binary file ${displayPath} cannot be diffed as text`,
        });
      } else if (policyReason) {
        coverageGaps.push({
          rangeId,
          path: displayPath,
          reason: 'policy_excluded',
          detail: `Policy excluded ${displayPath}: ${policyReason}`,
        });
      }
      continue;
    }

    for (const rawHunk of fileHunks) {
      rangeSeq += 1;
      const rangeId = `range_${rangeSeq}`;
      const oldRange = toLineRange(rawHunk.oldStart, rawHunk.oldCount);
      const newRange = toLineRange(rawHunk.newStart, rawHunk.newCount);

      const range = ChangedRangeSchema.parse({
        id: rangeId,
        oldPath: entry.oldPath,
        newPath: entry.newPath,
        changeType,
        oldRange,
        newRange,
        disposition: 'required',
      });
      ranges.push(range);

      const safeLines: string[] = [];
      let hunkLineTruncated = false;
      let hunkTruncated = false;

      for (const line of rawHunk.lines) {
        if (totalLines >= maxLines) {
          hunkTruncated = true;
          globalTruncated = true;
          continue;
        }
        const { text, lineTruncated } = truncateLineUtf8Safe(line, maxLineBytes);
        if (lineTruncated) {
          hunkLineTruncated = true;
          hunkTruncated = true;
          globalLineTruncated = true;
          globalTruncated = true;
        }
        safeLines.push(text);
        preloadLines.push(text);
        totalLines += 1;
      }

      if (hunkLineTruncated) {
        coverageGaps.push({
          rangeId,
          path: displayPath,
          reason: 'line_byte_limit_exceeded',
          detail: `One or more diff lines in ${displayPath} exceeded ${maxLineBytes} UTF-8 bytes and were truncated safely`,
        });
      }
      if (hunkTruncated && !hunkLineTruncated) {
        coverageGaps.push({
          rangeId,
          path: displayPath,
          reason: 'diff_line_limit_exceeded',
          detail: `Diff output for ${displayPath} (${rangeId}) exceeded maxLines=${maxLines}`,
        });
      }

      hunks.push({
        rangeId,
        oldPath: entry.oldPath,
        newPath: entry.newPath,
        changeType,
        oldRange,
        newRange,
        header: rawHunk.header,
        lines: safeLines,
        lineTruncated: hunkLineTruncated,
        truncated: hunkTruncated,
        complete: !hunkTruncated,
      });
    }
  }

  return {
    ranges,
    coverageGaps,
    preloadedDiff: {
      text: preloadLines.join('\n'),
      hunks,
      totalLines,
      maxLines,
      maxLineBytes,
      lineTruncated: globalLineTruncated,
      truncated: globalTruncated,
      complete: !globalTruncated,
      coverageGaps,
    },
  };
}

async function buildEmptyDiffReceipt(
  bareRepoPath: string,
  baseSha: string,
  headSha: string,
  signal?: AbortSignal,
  clock: () => Date = () => new Date(),
): Promise<EmptyDiffReceipt> {
  const [baseTreeRes, headTreeRes, baseListRes, headListRes] = await Promise.all([
    execGit(['--git-dir', bareRepoPath, 'rev-parse', `${baseSha}^{tree}`], { signal }),
    execGit(['--git-dir', bareRepoPath, 'rev-parse', `${headSha}^{tree}`], { signal }),
    execGit(['--git-dir', bareRepoPath, 'ls-tree', '-r', '-z', '--name-only', baseSha], { signal }),
    execGit(['--git-dir', bareRepoPath, 'ls-tree', '-r', '-z', '--name-only', headSha], { signal }),
  ]);

  const baseTreeOid = baseTreeRes.stdout.trim();
  const headTreeOid = headTreeRes.stdout.trim();
  const baseFileCount = baseListRes.stdout ? baseListRes.stdout.split('\0').filter(Boolean).length : 0;
  const headFileCount = headListRes.stdout ? headListRes.stdout.split('\0').filter(Boolean).length : 0;
  const treesIdentical = baseTreeOid === headTreeOid && baseFileCount === headFileCount;
  const verifiedAt = clock().toISOString();
  const receiptHash = sha256(
    stableJson({
      baseSha,
      headSha,
      baseTreeOid,
      headTreeOid,
      baseFileCount,
      headFileCount,
      treesIdentical,
    }),
  );

  return {
    baseSha,
    headSha,
    baseTreeOid,
    headTreeOid,
    baseFileCount,
    headFileCount,
    treesIdentical,
    verifiedAt,
    receiptHash,
  };
}

export async function parseRepositoryDiff(options: ParseDiffOptions): Promise<ParsedDiffResult> {
  const { bareRepoPath, baseSha, headSha, signal } = options;
  const [rawRes, numstatRes, unifiedRes] = await Promise.all([
    execGit(['--git-dir', bareRepoPath, 'diff', '--no-ext-diff', '--no-textconv', '--raw', '-z', '-M', baseSha, headSha], {
      signal,
    }),
    execGit(
      ['--git-dir', bareRepoPath, 'diff', '--no-ext-diff', '--no-textconv', '--numstat', '-z', '-M', baseSha, headSha],
      { signal },
    ),
    execGit(
      [
        '--git-dir',
        bareRepoPath,
        'diff',
        '--no-ext-diff',
        '--no-textconv',
        '--unified=3',
        '--no-color',
        '-M',
        baseSha,
        headSha,
      ],
      { signal },
    ),
  ]);

  const binaryPaths = parseNumstatBinaryPaths(numstatRes.stdout);
  const rawEntries = parseRawDiffZ(rawRes.stdout, binaryPaths);
  const unifiedFiles = parseUnifiedDiff(unifiedRes.stdout);

  const built = buildPreloadedDiff({
    rawEntries,
    unifiedFiles,
    maxLines: options.maxLines,
    maxLineBytes: options.maxLineBytes,
    policyExcluded: options.policyExcluded,
  });

  const emptyDiffReceipt =
    rawEntries.length === 0
      ? await buildEmptyDiffReceipt(bareRepoPath, baseSha, headSha, signal, options.clock)
      : null;

  return {
    ranges: built.ranges,
    preloadedDiff: built.preloadedDiff,
    emptyDiffReceipt,
    coverageGaps: built.coverageGaps,
  };
}

function hashDirectoryTree(rootDir: string): Array<{ path: string; kind: 'file' | 'symlink'; digest: string }> {
  if (!existsSync(rootDir)) return [];
  const entries: Array<{ path: string; kind: 'file' | 'symlink'; digest: string }> = [];
  const walk = (absDir: string, relPrefix: string) => {
    const children = readdirSync(absDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const child of children) {
      const absPath = join(absDir, child.name);
      const relPath = relPrefix ? posix.join(relPrefix, child.name) : child.name;
      const stat = lstatSync(absPath);
      if (stat.isSymbolicLink()) {
        entries.push({ path: relPath, kind: 'symlink', digest: sha256(readlinkSync(absPath)) });
      } else if (stat.isDirectory()) {
        walk(absPath, relPath);
      } else if (stat.isFile()) {
        entries.push({ path: relPath, kind: 'file', digest: sha256(readFileSync(absPath)) });
      }
    }
  };
  walk(rootDir, '');
  return entries;
}

/**
 * Deterministic snapshotHash computed solely from immutable `readOnlySnapshotDir` (`base/` + `head/`) and SHAs.
 * Reproducible identically by both Preflight and zero-key Verifier.
 */
export function computeSnapshotHash(readOnlySnapshotDir: string, baseSha: string, headSha: string): string {
  const baseTree = hashDirectoryTree(join(readOnlySnapshotDir, 'base'));
  const headTree = hashDirectoryTree(join(readOnlySnapshotDir, 'head'));
  return sha256(stableJson({ baseSha, headSha, baseTree, headTree }));
}

/**
 * Deterministic manifestHash computed from ranges, riskChecks, lockfilePrechecks, and emptyDiffReceipt.
 */
export function computeManifestHash(input: {
  ranges: readonly ChangedRange[];
  riskChecks: readonly RiskCheck[];
  lockfilePrechecks: readonly LockfilePrecheck[];
  emptyDiffReceipt?: EmptyDiffReceipt | null;
}): string {
  return sha256(
    stableJson({
      ranges: input.ranges,
      riskChecks: input.riskChecks,
      lockfilePrechecks: input.lockfilePrechecks,
      emptyDiffReceipt: input.emptyDiffReceipt ?? null,
    }),
  );
}
