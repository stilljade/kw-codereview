import { execFile } from 'node:child_process';
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { extname, isAbsolute, join, posix, relative, resolve } from 'node:path';
import { promisify } from 'node:util';
import {
  RiskCheckSchema,
  type ChangedRange,
  type RiskCheck,
} from '../contracts/index.js';
import type { PreloadedDiff } from './diff.js';

const execFileAsync = promisify(execFile);

const MAX_SOURCE_FILES = 20;
const MAX_SOURCE_FILE_BYTES = 256 * 1024;
const MAX_SCAN_FILE_BYTES = 512 * 1024;
const MAX_FALLBACK_WALK_FILES = 2500;
const MAX_LOOKBACK_LINES = 40;
const MAX_EXTRACTED_SYMBOLS = 15;
const MAX_CALLERS_PER_SYMBOL = 8;
const MAX_PREVIEW_CHARS = 120;
const DEFAULT_MAX_CONTEXT_MAP_CHARS = 6000;
const DEFAULT_RG_TIMEOUT_MS = 5000;

const IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  'coverage',
  '.next',
  '.nuxt',
  'vendor',
  'target',
  '__pycache__',
  '.venv',
  'venv',
  'cache',
]);

const TEST_FILE_RE =
  /(?:^|\/)(?:tests?|__tests__|__mocks__|specs?|fixtures?|e2e)(?:\/|$)|\.(?:test|spec)\.[^./]+$|(?:^|\/)test_[^/]+\.py$|_test\.go$/i;

const DOC_OR_EXAMPLE_FILE_RE = /\.(?:md|markdown|mdx|rst|txt)$/i;

const PURE_CONFIG_EXAMPLE_RE = /\.(?:example|sample|template)(?:\.[^/]+)?$/i;

const CODE_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.mts',
  '.cts',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.go',
  '.java',
  '.kt',
  '.kts',
  '.swift',
]);

const IGNORED_SYMBOLS = new Set([
  'if',
  'for',
  'while',
  'switch',
  'catch',
  'return',
  'throw',
  'typeof',
  'delete',
  'await',
  'async',
  'function',
  'class',
  'interface',
  'struct',
  'protocol',
  'enum',
  'type',
  'const',
  'let',
  'var',
  'val',
  'fun',
  'func',
  'def',
  'import',
  'export',
  'default',
  'from',
  'new',
  'try',
  'else',
  'case',
  'break',
  'continue',
  'super',
  'this',
  'self',
  'cls',
  'init',
  '__init__',
  'constructor',
  'deinit',
  'main',
  'get',
  'set',
  'map',
  'filter',
  'reduce',
  'forEach',
  'then',
  'finally',
  'describe',
  'test',
  'expect',
  'assert',
  'boolean',
  'string',
  'number',
  'object',
  'void',
  'null',
  'true',
  'false',
]);

export interface SymbolCallerSite {
  path: string;
  line: number;
  preview: string;
}

export interface SymbolImpactEntry {
  symbol: string;
  kind: 'function' | 'class' | 'method' | 'type' | 'variable';
  definedIn: string;
  definedLine: number;
  rangeIds: string[];
  callers: SymbolCallerSite[];
  totalCallersFound: number;
}

export interface ContextMap {
  symbols: SymbolImpactEntry[];
  text: string;
  truncated: boolean;
  usedFallback: boolean;
  scanMs: number;
}

export interface BuildContextMapOptions {
  headDir: string;
  ranges: readonly ChangedRange[];
  preloadedDiff?: PreloadedDiff;
  signal?: AbortSignal;
  rgBinary?: string;
  forceFallback?: boolean;
  maxChars?: number;
  timeoutMs?: number;
}

export interface DetectBusinessRiskChecksOptions {
  ranges: readonly ChangedRange[];
  preloadedDiff?: PreloadedDiff;
  headDir?: string;
}

interface ExtractedSymbolMeta {
  symbol: string;
  kind: SymbolImpactEntry['kind'];
  definedIn: string;
  definedLine: number;
  rangeIds: Set<string>;
}

/**
 * 单符号严格有界调用点累加器（O(1) 常数内存防 OOM）：
 * - 扫描命中当下即跳过定义行并将预览截断至 `<= 120` 字符（绝不持有原始长行引用）；
 * - 独立维护 `totalCallersFound` 整数计数；
 * - 至多保留 `MAX_CALLERS_PER_SYMBOL`（8 条）跨文件调用点与至多 8 条同文件调用点（按 `(path, line)` 确定性有序维护）。
 */
class BoundedCallerAccumulator {
  readonly definedIn: string;
  readonly definedLine: number;
  totalCallersFound = 0;
  private readonly crossFileSites: SymbolCallerSite[] = [];
  private readonly sameFileSites: SymbolCallerSite[] = [];
  private lastRecordedKey = '';

  constructor(definedIn: string, definedLine: number) {
    this.definedIn = definedIn;
    this.definedLine = definedLine;
  }

  addMatch(path: string, line: number, rawLineText: string): void {
    if (path === this.definedIn && line === this.definedLine) {
      return;
    }
    const key = `${path}:${line}`;
    if (key === this.lastRecordedKey) {
      return;
    }
    const targetBucket = path !== this.definedIn ? this.crossFileSites : this.sameFileSites;
    if (targetBucket.some((s) => s.path === path && s.line === line)) {
      return;
    }

    this.lastRecordedKey = key;
    this.totalCallersFound += 1;

    // 扫描期即时截断至 <= 120 字符，严禁保留原始超长行内存
    const preview = formatPreview(rawLineText);
    const candidate: SymbolCallerSite = { path, line, preview };

    if (targetBucket.length < MAX_CALLERS_PER_SYMBOL) {
      insertCallerSorted(targetBucket, candidate);
      return;
    }

    const worst = targetBucket[targetBucket.length - 1]!;
    if (compareCallerOrder(candidate, worst) < 0) {
      insertCallerSorted(targetBucket, candidate);
      targetBucket.length = MAX_CALLERS_PER_SYMBOL;
    }
  }

  getTopCallers(): SymbolCallerSite[] {
    if (this.crossFileSites.length >= MAX_CALLERS_PER_SYMBOL) {
      return this.crossFileSites.slice(0, MAX_CALLERS_PER_SYMBOL);
    }
    return [...this.crossFileSites, ...this.sameFileSites].slice(0, MAX_CALLERS_PER_SYMBOL);
  }
}

function compareCallerOrder(a: SymbolCallerSite, b: SymbolCallerSite): number {
  return a.path.localeCompare(b.path) || a.line - b.line;
}

function insertCallerSorted(bucket: SymbolCallerSite[], item: SymbolCallerSite): void {
  let idx = bucket.length;
  while (idx > 0 && compareCallerOrder(item, bucket[idx - 1]!) < 0) {
    idx -= 1;
  }
  bucket.splice(idx, 0, item);
}

function normalizeRelPath(rawPath: string): string {
  return rawPath.replace(/\\/g, '/').replace(/^\.\//, '');
}

function isSafeRelativeSegmentPath(relPath: string): boolean {
  if (!relPath || relPath.startsWith('/') || relPath.startsWith('\\') || relPath.includes('\0')) {
    return false;
  }
  if (/^[A-Za-z]:/.test(relPath)) return false;
  const parts = relPath.split(/[/\\]/);
  return !parts.includes('..');
}

function isTestPath(relPath: string): boolean {
  return TEST_FILE_RE.test(normalizeRelPath(relPath));
}

function isCodeSourcePath(relPath: string): boolean {
  const norm = normalizeRelPath(relPath);
  const ext = extname(norm).toLowerCase();
  return CODE_EXTENSIONS.has(ext);
}

/**
 * 校验候选文件位于 `headRootReal` 边界之内（通过 `realpathSync` 拦截任何越界软链），
 * 且为普通文件（非目录）。
 */
function resolveInsideHeadSafe(
  headRootReal: string,
  candidateRelPath: string,
): { absRealPath: string; cleanRel: string; size: number } | undefined {
  const cleanInput = normalizeRelPath(candidateRelPath);
  if (!isSafeRelativeSegmentPath(cleanInput)) return undefined;

  const candidateAbs = resolve(headRootReal, cleanInput);
  const relFromHead = relative(headRootReal, candidateAbs);
  if (!relFromHead || relFromHead.startsWith('..') || isAbsolute(relFromHead)) {
    return undefined;
  }

  let realTarget: string;
  try {
    realTarget = realpathSync(candidateAbs);
  } catch {
    return undefined;
  }

  const realRel = relative(headRootReal, realTarget);
  if (!realRel || realRel.startsWith('..') || isAbsolute(realRel)) {
    return undefined;
  }

  let st;
  try {
    st = statSync(realTarget);
  } catch {
    return undefined;
  }
  if (!st.isFile()) return undefined;

  return {
    absRealPath: realTarget,
    cleanRel: cleanInput,
    size: st.size,
  };
}

/**
 * 即时提取单行紧凑预览（硬上限 `<= 120` 字符）。
 * 对超大行先截取头部窗口再折叠空白，避免在数十 KB 单行上运行全串正则产生瞬时内存分配。
 */
function formatPreview(rawLine: string): string {
  const windowSlice = rawLine.length > 512 ? rawLine.slice(0, 512) : rawLine;
  const compact = windowSlice.trim().replace(/\s+/g, ' ');
  if (compact.length <= MAX_PREVIEW_CHARS && rawLine.trim().length <= MAX_PREVIEW_CHARS) {
    return compact;
  }
  if (compact.length <= MAX_PREVIEW_CHARS) {
    // 原始行虽超 512 字符但前 512 字符含大量空白折叠后不足 120 字符时，再向前取一段或附省略号
    const fullCompact =
      rawLine.length <= 4096 ? rawLine.trim().replace(/\s+/g, ' ') : `${compact}...`;
    if (fullCompact.length <= MAX_PREVIEW_CHARS) return fullCompact;
    return `${fullCompact.slice(0, MAX_PREVIEW_CHARS - 3)}...`;
  }
  return `${compact.slice(0, MAX_PREVIEW_CHARS - 3)}...`;
}

interface ExtractedSymbolCandidate {
  symbol: string;
  kind: SymbolImpactEntry['kind'];
  line: number;
}

function isValidSymbolName(name: string | undefined): name is string {
  if (!name || name.length < 3 || name.length > 80) return false;
  if (IGNORED_SYMBOLS.has(name)) return false;
  return /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name);
}

function stripTrailingLineComment(line: string): string {
  const trimmed = line.trim();
  if (
    trimmed.startsWith('//') ||
    trimmed.startsWith('#') ||
    trimmed.startsWith('/*') ||
    trimmed.startsWith('*') ||
    trimmed.startsWith('*/')
  ) {
    return '';
  }
  return line;
}

/**
 * 单行多语言（TS/JS、Python、Go、Java/Kotlin/Swift）具名符号定义提取。
 */
function extractSymbolFromLine(
  rawLine: string,
  lineNo: number,
  ext: string,
): ExtractedSymbolCandidate | undefined {
  const line = stripTrailingLineComment(rawLine);
  if (!line.trim()) return undefined;

  if (ext === '.py') {
    const pyDef = /^(\s*)(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/.exec(line);
    if (pyDef && isValidSymbolName(pyDef[2])) {
      return {
        symbol: pyDef[2],
        kind: (pyDef[1]?.length ?? 0) > 0 ? 'method' : 'function',
        line: lineNo,
      };
    }
    const pyClass = /^\s*class\s+([A-Za-z_][A-Za-z0-9_]*)\s*[:(]/.exec(line);
    if (pyClass && isValidSymbolName(pyClass[1])) {
      return { symbol: pyClass[1], kind: 'class', line: lineNo };
    }
    return undefined;
  }

  if (ext === '.go') {
    const goMethod = /^\s*func\s+\([^)]+\)\s*([A-Za-z_][A-Za-z0-9_]*)\s*[([[]/.exec(line);
    if (goMethod && isValidSymbolName(goMethod[1])) {
      return { symbol: goMethod[1], kind: 'method', line: lineNo };
    }
    const goFunc = /^\s*func\s+([A-Za-z_][A-Za-z0-9_]*)\s*[([[]/.exec(line);
    if (goFunc && isValidSymbolName(goFunc[1])) {
      return { symbol: goFunc[1], kind: 'function', line: lineNo };
    }
    const goType = /^\s*type\s+([A-Za-z_][A-Za-z0-9_]*)\s+(?:struct|interface)\b/.exec(line);
    if (goType && isValidSymbolName(goType[1])) {
      return { symbol: goType[1], kind: 'type', line: lineNo };
    }
    return undefined;
  }

  if (ext === '.kt' || ext === '.kts' || ext === '.swift' || ext === '.java') {
    const ktSwiftFn =
      /\b(?:fun|func)\s+(?:<[^>]+>\s*)?(?:[A-Za-z_][A-Za-z0-9_<>?]*\.)?([A-Za-z_][A-Za-z0-9_]*)\s*[<(]/.exec(
        line,
      );
    if (ktSwiftFn && isValidSymbolName(ktSwiftFn[1])) {
      return { symbol: ktSwiftFn[1], kind: 'function', line: lineNo };
    }
    const classLike =
      /\b(?:class|interface|struct|protocol|actor|object|enum)\s+([A-Za-z_][A-Za-z0-9_]*)\b/.exec(
        line,
      );
    if (classLike && isValidSymbolName(classLike[1])) {
      return { symbol: classLike[1], kind: 'class', line: lineNo };
    }
    const javaMethod =
      /^\s*(?:(?:public|private|protected|static|final|synchronized|abstract|default|override)\s+)+(?:<[^>]+>\s+)?[A-Za-z_][A-Za-z0-9_<>[\], ?]*\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*\)\s*(?:throws\s+[\w,\s]+)?\{/.exec(
        line,
      );
    if (javaMethod && isValidSymbolName(javaMethod[1])) {
      return { symbol: javaMethod[1], kind: 'method', line: lineNo };
    }
    return undefined;
  }

  // TypeScript / JavaScript family
  const tsFn =
    /^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*[<(]/.exec(
      line,
    );
  if (tsFn && isValidSymbolName(tsFn[1])) {
    return { symbol: tsFn[1], kind: 'function', line: lineNo };
  }

  const tsClass =
    /^\s*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)\b/.exec(
      line,
    );
  if (tsClass && isValidSymbolName(tsClass[1])) {
    return { symbol: tsClass[1], kind: 'class', line: lineNo };
  }

  const tsType =
    /^\s*(?:export\s+)?(?:interface|type|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b/.exec(line);
  if (tsType && isValidSymbolName(tsType[1])) {
    return { symbol: tsType[1], kind: 'type', line: lineNo };
  }

  const tsArrowOrFnVar =
    /^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:function\b|<[^>]+>\s*\([^)]*\)\s*=>|\([^)]*\)\s*(?::[^=]+)?=>|[A-Za-z_$][A-Za-z0-9_$]*\s*=>)/.exec(
      line,
    );
  if (tsArrowOrFnVar && isValidSymbolName(tsArrowOrFnVar[1])) {
    return { symbol: tsArrowOrFnVar[1], kind: 'function', line: lineNo };
  }

  const tsExportedConst =
    /^\s*export\s+const\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=/.exec(line);
  if (tsExportedConst && isValidSymbolName(tsExportedConst[1])) {
    return { symbol: tsExportedConst[1], kind: 'variable', line: lineNo };
  }

  const tsMethod =
    /^\s*(?:(?:public|private|protected|static|readonly|async|override|abstract)\s+)*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>]+>)?\s*\([^;=]*\)\s*(?::\s*[^{=;]+)?\{/.exec(
      line,
    );
  if (tsMethod && isValidSymbolName(tsMethod[1])) {
    return { symbol: tsMethod[1], kind: 'method', line: lineNo };
  }

  return undefined;
}

function escapeRegExp(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function createAccumulators(
  symbolMap: ReadonlyMap<string, ExtractedSymbolMeta>,
): Map<string, BoundedCallerAccumulator> {
  const accMap = new Map<string, BoundedCallerAccumulator>();
  for (const [sym, meta] of symbolMap.entries()) {
    accMap.set(sym, new BoundedCallerAccumulator(meta.definedIn, meta.definedLine));
  }
  return accMap;
}

async function scanCallersWithRg(
  headRootReal: string,
  symbolMap: ReadonlyMap<string, ExtractedSymbolMeta>,
  options: { rgBinary: string; timeoutMs: number; signal?: AbortSignal },
): Promise<Map<string, BoundedCallerAccumulator>> {
  const accumulators = createAccumulators(symbolMap);
  const symbols = [...symbolMap.keys()];
  if (symbols.length === 0) return accumulators;

  const ignoreGlobs = [...IGNORED_DIRS].flatMap((dir) => [
    '--glob',
    `!${dir}/**`,
    '--glob',
    `!**/${dir}/**`,
  ]);

  const concurrency = 4;
  let index = 0;
  const worker = async () => {
    while (index < symbols.length) {
      if (options.signal?.aborted) throw new Error('context_map_aborted');
      const currentIdx = index;
      index += 1;
      const symbol = symbols[currentIdx]!;

      const rgArgs = [
        '--fixed-strings',
        '--word-regexp',
        '--line-number',
        '--no-heading',
        '--color',
        'never',
        '--no-follow',
        '--max-count',
        '20',
        '--max-columns',
        '300',
        '--max-columns-preview',
        ...ignoreGlobs,
        '--',
        symbol,
        '.',
      ];

      let stdout = '';
      try {
        const res = await execFileAsync(options.rgBinary, rgArgs, {
          cwd: headRootReal,
          signal: options.signal,
          timeout: options.timeoutMs,
          maxBuffer: 4 * 1024 * 1024,
          encoding: 'utf8',
        });
        stdout = res.stdout;
      } catch (error) {
        const err = error as { code?: number | string };
        if (err.code === 1) {
          continue;
        }
        throw error;
      }

      const acc = accumulators.get(symbol)!;
      let lineStart = 0;
      while (lineStart < stdout.length) {
        const nlIdx = stdout.indexOf('\n', lineStart);
        const rawLine = nlIdx >= 0 ? stdout.slice(lineStart, nlIdx) : stdout.slice(lineStart);
        lineStart = nlIdx >= 0 ? nlIdx + 1 : stdout.length;

        if (!rawLine.trim()) continue;
        const match = /^(?:\.\/)?(.+?):(\d+):(.*)$/.exec(rawLine);
        if (!match) continue;
        const rawPath = match[1]!;
        const lineNo = Number(match[2]);
        const lineText = match[3]!.replace(/\r$/, '');
        if (!Number.isSafeInteger(lineNo) || lineNo <= 0) continue;

        const safeTarget = resolveInsideHeadSafe(headRootReal, rawPath);
        if (!safeTarget) continue;

        acc.addMatch(safeTarget.cleanRel, lineNo, lineText);
      }
    }
  };

  await Promise.all(
    Array.from({ length: Math.min(concurrency, symbols.length) }, () => worker()),
  );

  return accumulators;
}

function scanCallersWithNodeFallback(
  headRootReal: string,
  symbolMap: ReadonlyMap<string, ExtractedSymbolMeta>,
  signal?: AbortSignal,
): Map<string, BoundedCallerAccumulator> {
  const accumulators = createAccumulators(symbolMap);
  const symbols = [...symbolMap.keys()];
  const matchers = new Map<string, RegExp>();
  for (const sym of symbols) {
    matchers.set(sym, new RegExp(`(?<![A-Za-z0-9_$])${escapeRegExp(sym)}(?![A-Za-z0-9_$])`));
  }
  if (symbols.length === 0) return accumulators;

  let visitedFiles = 0;
  const walk = (absDir: string, relPrefix: string) => {
    if (signal?.aborted) throw new Error('context_map_aborted');
    if (visitedFiles >= MAX_FALLBACK_WALK_FILES) return;

    let entries;
    try {
      entries = readdirSync(absDir, { withFileTypes: true }).sort((a, b) =>
        a.name.localeCompare(b.name),
      );
    } catch {
      return;
    }

    for (const entry of entries) {
      if (signal?.aborted) throw new Error('context_map_aborted');
      if (visitedFiles >= MAX_FALLBACK_WALK_FILES) return;
      if (IGNORED_DIRS.has(entry.name)) continue;

      const absPath = join(absDir, entry.name);
      const relPath = relPrefix ? posix.join(relPrefix, entry.name) : entry.name;

      let lstat;
      try {
        lstat = lstatSync(absPath);
      } catch {
        continue;
      }

      if (lstat.isSymbolicLink()) {
        const safeSym = resolveInsideHeadSafe(headRootReal, relPath);
        if (!safeSym || safeSym.size > MAX_SCAN_FILE_BYTES) continue;
        visitedFiles += 1;
        scanSingleFileIntoAccumulators(
          safeSym.absRealPath,
          safeSym.cleanRel,
          symbols,
          matchers,
          accumulators,
        );
        continue;
      }

      if (lstat.isDirectory()) {
        walk(absPath, relPath);
      } else if (lstat.isFile()) {
        if (lstat.size > MAX_SCAN_FILE_BYTES) continue;
        const safeFile = resolveInsideHeadSafe(headRootReal, relPath);
        if (!safeFile) continue;
        visitedFiles += 1;
        scanSingleFileIntoAccumulators(
          safeFile.absRealPath,
          safeFile.cleanRel,
          symbols,
          matchers,
          accumulators,
        );
      }
    }
  };

  walk(headRootReal, '');
  return accumulators;
}

function scanSingleFileIntoAccumulators(
  absRealPath: string,
  cleanRel: string,
  symbols: readonly string[],
  matchers: ReadonlyMap<string, RegExp>,
  accumulators: ReadonlyMap<string, BoundedCallerAccumulator>,
): void {
  let buf: Buffer;
  try {
    buf = readFileSync(absRealPath);
  } catch {
    return;
  }
  if (buf.includes(0)) return;

  const content = buf.toString('utf8');
  const perFileCounts = new Map<string, number>();

  // 流式按 '\n' 索引逐行扫描，不生成全文件 lines[] 数组，扫描后立刻截断入桶并释放单行
  let lineNo = 0;
  let offset = 0;
  while (offset <= content.length) {
    const nlIdx = content.indexOf('\n', offset);
    let lineText: string;
    if (nlIdx === -1) {
      lineText = content.slice(offset);
      offset = content.length + 1;
    } else {
      lineText = content.slice(offset, nlIdx);
      offset = nlIdx + 1;
    }
    if (lineText.endsWith('\r')) {
      lineText = lineText.slice(0, -1);
    }
    lineNo += 1;
    if (!lineText) continue;

    for (const sym of symbols) {
      const count = perFileCounts.get(sym) ?? 0;
      if (count >= 20) continue;
      const re = matchers.get(sym)!;
      if (!re.test(lineText)) continue;
      perFileCounts.set(sym, count + 1);
      accumulators.get(sym)!.addMatch(cleanRel, lineNo, lineText);
    }
  }
}

function formatContextMapText(
  entries: readonly SymbolImpactEntry[],
  maxChars: number,
): { text: string; truncated: boolean } {
  if (entries.length === 0) {
    return { text: '', truncated: false };
  }

  const lines: string[] = ['# 0-Token Context Map (Changed Symbols & Call Sites)'];
  for (const entry of entries) {
    lines.push(
      `- symbol \`${entry.symbol}\` (${entry.kind} @ ${entry.definedIn}:${entry.definedLine}, ranges=[${entry.rangeIds.join(',')}], callers=${entry.totalCallersFound}):`,
    );
    if (entry.callers.length === 0) {
      lines.push('  - (no external call sites found in head snapshot)');
    } else {
      for (const caller of entry.callers) {
        lines.push(`  - ${caller.path}:${caller.line}: ${caller.preview}`);
      }
      if (entry.totalCallersFound > entry.callers.length) {
        lines.push(
          `  - ... (${entry.totalCallersFound - entry.callers.length} more call sites omitted)`,
        );
      }
    }
  }

  const fullText = lines.join('\n');
  if (fullText.length <= maxChars) {
    return { text: fullText, truncated: false };
  }

  const suffix = `\n...[context_map truncated at ${maxChars} chars; use search_code/read_code for more]`;
  const budget = Math.max(0, maxChars - suffix.length);
  if (budget === 0) {
    return { text: fullText.slice(0, maxChars), truncated: true };
  }

  let acc = '';
  for (const line of lines) {
    const candidate = acc ? `${acc}\n${line}` : line;
    if (candidate.length > budget) break;
    acc = candidate;
  }
  const clipped = acc.length > 0 ? `${acc}${suffix}` : `${fullText.slice(0, budget)}${suffix}`;
  return {
    text: clipped.slice(0, maxChars),
    truncated: true,
  };
}

/**
 * 构建 0-Token 桌面地图（ContextMap）：
 * 仅对 `disposition === 'required'` 的非测试源码改动提取包裹/新增具名符号，
 * 并在只读快照 `headDir` 内安全检索跨文件与同文件调用点（有界内存，0 模型调用）。
 */
export async function buildContextMap(options: BuildContextMapOptions): Promise<ContextMap> {
  const startMono = performance.now();
  const maxChars = options.maxChars ?? DEFAULT_MAX_CONTEXT_MAP_CHARS;
  const rgBinary = options.rgBinary ?? 'rg';
  const timeoutMs = options.timeoutMs ?? DEFAULT_RG_TIMEOUT_MS;

  if (!options.headDir || !existsSync(options.headDir)) {
    return {
      symbols: [],
      text: '',
      truncated: false,
      usedFallback: false,
      scanMs: 0,
    };
  }

  let headRootReal: string;
  try {
    headRootReal = realpathSync(resolve(options.headDir));
  } catch {
    return {
      symbols: [],
      text: '',
      truncated: false,
      usedFallback: false,
      scanMs: 0,
    };
  }

  // 1. 聚合非测试、存在头侧文件的 required 源码改动（最多前 20 个文件，单文件 <= 256 KB）
  const rangesByPath = new Map<string, ChangedRange[]>();
  for (const range of options.ranges) {
    if (range.disposition !== 'required') continue;
    if (
      range.changeType === 'deleted' ||
      range.changeType === 'binary' ||
      range.changeType === 'mode_only'
    ) {
      continue;
    }
    const rawNewPath = range.newPath;
    if (!rawNewPath) continue;
    const cleanPath = normalizeRelPath(rawNewPath);
    if (isTestPath(cleanPath) || !isCodeSourcePath(cleanPath)) continue;

    let list = rangesByPath.get(cleanPath);
    if (!list) {
      if (rangesByPath.size >= MAX_SOURCE_FILES) continue;
      list = [];
      rangesByPath.set(cleanPath, list);
    }
    list.push(range);
  }

  // 2. 提取具名符号（向上回溯最多 40 行找包裹定义 + 改动区内新定义，去重后最多 15 个符号）
  const symbolMap = new Map<string, ExtractedSymbolMeta>();

  const recordSymbol = (
    cand: ExtractedSymbolCandidate,
    filePath: string,
    rangeId: string,
  ): void => {
    const existing = symbolMap.get(cand.symbol);
    if (existing) {
      existing.rangeIds.add(rangeId);
      return;
    }
    if (symbolMap.size >= MAX_EXTRACTED_SYMBOLS) return;
    symbolMap.set(cand.symbol, {
      symbol: cand.symbol,
      kind: cand.kind,
      definedIn: filePath,
      definedLine: cand.line,
      rangeIds: new Set([rangeId]),
    });
  };

  for (const [relPath, fileRanges] of rangesByPath.entries()) {
    if (symbolMap.size >= MAX_EXTRACTED_SYMBOLS) break;
    const safeFile = resolveInsideHeadSafe(headRootReal, relPath);
    if (!safeFile || safeFile.size > MAX_SOURCE_FILE_BYTES) continue;

    let buf: Buffer;
    try {
      buf = readFileSync(safeFile.absRealPath);
    } catch {
      continue;
    }
    if (buf.includes(0)) continue;

    const lines = buf.toString('utf8').replace(/\r\n/g, '\n').split('\n');
    const ext = extname(relPath).toLowerCase();

    for (const range of fileRanges) {
      if (symbolMap.size >= MAX_EXTRACTED_SYMBOLS) break;
      const span = range.newRange ?? range.oldRange;
      if (!span) continue;

      const startLine = Math.max(1, Math.min(lines.length, span[0]));
      const endLine = Math.max(startLine, Math.min(lines.length, span[1]));

      for (let ln = startLine; ln <= endLine; ln++) {
        if (symbolMap.size >= MAX_EXTRACTED_SYMBOLS) break;
        const extracted = extractSymbolFromLine(lines[ln - 1]!, ln, ext);
        if (extracted) {
          recordSymbol(extracted, relPath, range.id);
        }
      }

      if (symbolMap.size < MAX_EXTRACTED_SYMBOLS && startLine > 1) {
        const minLookback = Math.max(1, startLine - MAX_LOOKBACK_LINES);
        let foundEnclosingFnOrMethod = false;
        for (let ln = startLine - 1; ln >= minLookback; ln--) {
          const extracted = extractSymbolFromLine(lines[ln - 1]!, ln, ext);
          if (!extracted) continue;
          if (
            !foundEnclosingFnOrMethod &&
            (extracted.kind === 'function' || extracted.kind === 'method')
          ) {
            recordSymbol(extracted, relPath, range.id);
            foundEnclosingFnOrMethod = true;
            if (symbolMap.size >= MAX_EXTRACTED_SYMBOLS) break;
          } else if (extracted.kind === 'class') {
            recordSymbol(extracted, relPath, range.id);
            break;
          }
        }
      }
    }
  }

  if (symbolMap.size === 0) {
    return {
      symbols: [],
      text: '',
      truncated: false,
      usedFallback: Boolean(options.forceFallback),
      scanMs: Math.max(0, Math.round(performance.now() - startMono)),
    };
  }

  // 3. 在 headDir 只读快照中检索调用点（扫描期即时截断 + 有界候选集合）
  let accumulators: Map<string, BoundedCallerAccumulator>;
  let usedFallback = false;

  if (options.forceFallback) {
    usedFallback = true;
    accumulators = scanCallersWithNodeFallback(headRootReal, symbolMap, options.signal);
  } else {
    try {
      accumulators = await scanCallersWithRg(headRootReal, symbolMap, {
        rgBinary,
        timeoutMs,
        signal: options.signal,
      });
    } catch (error) {
      if (options.signal?.aborted) throw error;
      usedFallback = true;
      accumulators = scanCallersWithNodeFallback(headRootReal, symbolMap, options.signal);
    }
  }

  const entries: SymbolImpactEntry[] = [];
  for (const meta of symbolMap.values()) {
    const acc = accumulators.get(meta.symbol)!;
    entries.push({
      symbol: meta.symbol,
      kind: meta.kind,
      definedIn: meta.definedIn,
      definedLine: meta.definedLine,
      rangeIds: [...meta.rangeIds],
      callers: acc.getTopCallers(),
      totalCallersFound: acc.totalCallersFound,
    });
  }

  const { text, truncated } = formatContextMapText(entries, maxChars);

  return {
    symbols: entries,
    text,
    truncated,
    usedFallback,
    scanMs: Math.max(0, Math.round(performance.now() - startMono)),
  };
}

function isCommentOnlyLine(trimmed: string): boolean {
  if (!trimmed) return true;
  if (
    trimmed.startsWith('//') ||
    trimmed.startsWith('/*') ||
    trimmed.startsWith('*') ||
    trimmed.startsWith('*/') ||
    trimmed.startsWith('<!--') ||
    trimmed.startsWith('-- ')
  ) {
    return true;
  }
  if (trimmed.startsWith('#') && !trimmed.startsWith('#[') && !trimmed.startsWith('#![')) {
    return true;
  }
  return false;
}

function collectAddedCodeLinesForRange(
  range: ChangedRange,
  hunkLinesByRangeId: ReadonlyMap<string, readonly string[]>,
  headRootReal: string | undefined,
): string[] {
  const hunkLines = hunkLinesByRangeId.get(range.id);
  const codeLines: string[] = [];

  if (hunkLines && hunkLines.length > 0) {
    for (const raw of hunkLines) {
      if (!raw.startsWith('+') || raw.startsWith('+++')) continue;
      const body = raw.slice(1).trim();
      if (isCommentOnlyLine(body)) continue;
      codeLines.push(body);
    }
    return codeLines;
  }

  if (headRootReal && range.newPath && range.newRange) {
    const safeFile = resolveInsideHeadSafe(headRootReal, range.newPath);
    if (safeFile && safeFile.size <= MAX_SOURCE_FILE_BYTES) {
      try {
        const buf = readFileSync(safeFile.absRealPath);
        if (!buf.includes(0)) {
          const allLines = buf.toString('utf8').replace(/\r\n/g, '\n').split('\n');
          const start = Math.max(1, range.newRange[0]);
          const end = Math.min(allLines.length, range.newRange[1]);
          for (let i = start; i <= end; i++) {
            const body = (allLines[i - 1] ?? '').trim();
            if (!isCommentOnlyLine(body)) codeLines.push(body);
          }
        }
      } catch {
        // 保持纯只读无副作用
      }
    }
  }

  return codeLines;
}

type BusinessRiskCategory =
  | 'auth_security'
  | 'billing_payment'
  | 'sql_data_integrity'
  | 'concurrency_idempotency'
  | 'external_io_timeout'
  | 'secret_and_injection';

const AUTH_PATH_RE =
  /(?:^|[/_.-])(?:auth|authn|authz|permission|permissions|rbac|jwt|session|acl|tenant|owner|idor)(?:[/_.-]|\.[a-z0-9]+$|$)/i;
const AUTH_STRONG_CODE_RE =
  /\b(?:verifyJwt|signJwt|jwt\.(?:verify|sign|decode)|hasPermission|checkPermission|requirePermission|requireAuth|requireAuthMiddleware|requireRole|requireOwner|requireOrderOwnerMiddleware|isAuthorized|canAccess|checkAccess|rbac|acl|tenantId|tenant_id|ownerId|owner_id|resourceOwner|currentUserId|req\.user|ctx\.user|ctx\.state\.user|session\.userId|passport\.authenticate)\b/i;
const AUTH_CONTEXT_CODE_RE =
  /\b(?:jwt|bearer|permission|permissions|rbac|acl|role|roles|scope|scopes|claim|claims|session|cookie|user|userId|user_id|uid|owner|ownerId|owner_id|tenant|tenantId|tenant_id|authorize|authenticate|middleware|guard|headers|forbidden|unauthorized|401|403)\b/i;

const BILLING_DOMAIN_RE =
  /(?:payment|billing|wallet|balance|refund|invoice|ledger|charge|credit|debit|payout|withdraw|transferFunds|deductBalance)/i;
const BILLING_OPERATION_RE =
  /\b(?:amount|cents|price|fee|total|money|currency|balance|wallet|refund|charge|credit|debit|deduct|withdraw|payout|invoice|ledger)\b/i;

const SQL_STATEMENT_OR_CALL_RE =
  /(?:\b(?:SELECT\s+.+\s+FROM|INSERT\s+(?:OR\s+\w+\s+)?INTO|UPDATE\s+[A-Za-z0-9_`"]+\s+SET|DELETE\s+FROM|ALTER\s+TABLE|CREATE\s+(?:UNIQUE\s+)?INDEX|DROP\s+TABLE|BEGIN\s+(?:IMMEDIATE|EXCLUSIVE|TRANSACTION))\b|(?:\b(?:db|conn|pool|client|tx|knex|prisma|sequelize)\s*\.\s*(?:query|execute|prepare|transaction|raw)\s*\()|\.\s*prepare\s*\(\s*["'`]|sql`)/i;

const CONCURRENCY_STRONG_RE =
  /(?:\bFOR\s+UPDATE\b|\bON\s+CONFLICT\b|\b(?:idempotency|idempotent|idempotencyKey|idempotency_key|mutex|semaphore|acquireLock|releaseLock|withLock|distributedLock|redlock|optimisticLock|compareAndSwap|atomicUpdate|checkThenAct)\b|check-then-act)/i;
const CONCURRENCY_STATE_WORD_RE = /\b(?:balance|stock|inventory|quota|seats|remaining)\b/i;

const EXTERNAL_IO_RE =
  /\b(?:fetch\s*\(|axios(?:\.[A-Za-z_]\w*)?\s*\(|https?\.request\s*\(|got(?:\.[A-Za-z_]\w*)?\s*\(|undici(?:\.[A-Za-z_]\w*)?\s*\(|execFile(?:Sync)?\s*\(|spawn(?:Sync)?\s*\()/;

const SECRET_INJECTION_RE =
  /(?:\beval\s*\(|\bnew\s+Function\s*\(|\.innerHTML\s*=|dangerouslySetInnerHTML|\bchild_process\b|\bexec(?:Sync)?\s*\(|shell\s*:\s*true|rejectUnauthorized\s*:\s*false|PRIVATE-TOKEN|["']Authorization["']\s*:|\bBearer\s+\$\{)/;

const RISK_META: Readonly<
  Record<
    BusinessRiskCategory,
    {
      roles: readonly string[];
      question: string;
    }
  >
> = {
  auth_security: {
    roles: ['code', 'diff'],
    question:
      '请核查该鉴权/权限变更是否严格校验当前登录主体与资源属主/租户隔离边界（防 IDOR 越权），并核实上游路由中间件是否存在绕过路径。',
  },
  billing_payment: {
    roles: ['code', 'diff'],
    question:
      '请核查该计费/钱包/账务变更的金额入参可信度、整数精度、扣款原子条件与失败回滚/幂等保护，排除重放双花或半失败资金损益异常。',
  },
  sql_data_integrity: {
    roles: ['code', 'diff'],
    question:
      '请核查该 SQL/数据库变更是否全部使用参数化绑定与列名白名单（防 SQL 注入）、是否具备 LIMIT/批量查询保护（防全表拉取与 N+1）及事务一致性。',
  },
  concurrency_idempotency: {
    roles: ['code', 'diff'],
    question:
      '请核查该并发/锁/幂等敏感逻辑在并发竞争或请求重放时是否存在先查后写（check-then-act）竞态，并确认锁与资源在异常路径确定性释放。',
  },
  external_io_timeout: {
    roles: ['code', 'diff'],
    question:
      '请核查该外部网络/子进程 I/O 调用是否显式设置超时（如 AbortSignal.timeout），以及异常/超时分支是否关闭句柄并避免半失败脏状态。',
  },
  secret_and_injection: {
    roles: ['code', 'diff'],
    question:
      '请核查该变更是否存在动态代码/命令/DOM 注入风险、TLS 证书校验关闭、明文凭据硬编码或敏感 Token 泄露。',
  },
};

const CATEGORY_ORDER: readonly BusinessRiskCategory[] = [
  'auth_security',
  'billing_payment',
  'sql_data_integrity',
  'concurrency_idempotency',
  'external_io_timeout',
  'secret_and_injection',
];

/**
 * 0-Token 启发式业务风险探针打标：
 * 仅扫描 `disposition === 'required'` 且非测试/非 Markdown/非纯配置示例文件的路径与新增代码行（`+` 行，跳过注释），
 * 匹配 6 类线上盲区风险，每类合并为至多 1 条确定性 `RiskCheck`（`id: 'biz-risk-<category>'`, `risk: 'normal'`）。
 * 注：确定性供应链异常（如 lockfile）保持 `risk: 'high'` 走 Verifier 强制 closure 硬门禁；启发式业务探针使用 `risk: 'normal'` 定向引导模型查证。
 */
export function detectBusinessRiskChecks(
  options: DetectBusinessRiskChecksOptions,
): RiskCheck[] {
  const hunkLinesByRangeId = new Map<string, readonly string[]>();
  if (options.preloadedDiff) {
    for (const hunk of options.preloadedDiff.hunks) {
      hunkLinesByRangeId.set(hunk.rangeId, hunk.lines);
    }
  }

  let headRootReal: string | undefined;
  if (options.headDir && existsSync(options.headDir)) {
    try {
      headRootReal = realpathSync(resolve(options.headDir));
    } catch {
      headRootReal = undefined;
    }
  }

  const rangeIdsByCategory = new Map<BusinessRiskCategory, string[]>();
  const addHit = (category: BusinessRiskCategory, rangeId: string) => {
    let list = rangeIdsByCategory.get(category);
    if (!list) {
      list = [];
      rangeIdsByCategory.set(category, list);
    }
    if (!list.includes(rangeId)) {
      list.push(rangeId);
    }
  };

  for (const range of options.ranges) {
    if (range.disposition !== 'required') continue;
    const rawPath = range.newPath ?? range.oldPath;
    if (!rawPath) continue;
    const filePath = normalizeRelPath(rawPath);

    if (
      isTestPath(filePath) ||
      DOC_OR_EXAMPLE_FILE_RE.test(filePath) ||
      PURE_CONFIG_EXAMPLE_RE.test(filePath)
    ) {
      continue;
    }

    const addedLines = collectAddedCodeLinesForRange(range, hunkLinesByRangeId, headRootReal);
    if (addedLines.length === 0) continue;

    const joinedAdded = addedLines.join('\n');

    // 1. auth_security
    const pathIsAuth = AUTH_PATH_RE.test(filePath);
    if (
      AUTH_STRONG_CODE_RE.test(joinedAdded) ||
      (pathIsAuth && AUTH_CONTEXT_CODE_RE.test(joinedAdded))
    ) {
      addHit('auth_security', range.id);
    }

    // 2. billing_payment
    if (
      (BILLING_DOMAIN_RE.test(filePath) || BILLING_DOMAIN_RE.test(joinedAdded)) &&
      BILLING_OPERATION_RE.test(joinedAdded) &&
      /[+\-*=(]/.test(joinedAdded)
    ) {
      addHit('billing_payment', range.id);
    }

    // 3. sql_data_integrity
    if (addedLines.some((line) => SQL_STATEMENT_OR_CALL_RE.test(line))) {
      addHit('sql_data_integrity', range.id);
    }

    // 4. concurrency_idempotency
    const hasAsyncDeduction =
      /\bawait\b/.test(joinedAdded) &&
      CONCURRENCY_STATE_WORD_RE.test(joinedAdded) &&
      /(?:-\s*=|=\s*[A-Za-z0-9_$.]+\s*-\s*[A-Za-z0-9_$.]+)/.test(joinedAdded);
    if (CONCURRENCY_STRONG_RE.test(joinedAdded) || hasAsyncDeduction) {
      addHit('concurrency_idempotency', range.id);
    }

    // 5. external_io_timeout
    if (addedLines.some((line) => EXTERNAL_IO_RE.test(line))) {
      addHit('external_io_timeout', range.id);
    }

    // 6. secret_and_injection
    if (addedLines.some((line) => SECRET_INJECTION_RE.test(line))) {
      addHit('secret_and_injection', range.id);
    }
  }

  const checks: RiskCheck[] = [];
  for (const category of CATEGORY_ORDER) {
    const rangeIds = rangeIdsByCategory.get(category);
    if (!rangeIds || rangeIds.length === 0) continue;
    const meta = RISK_META[category];
    checks.push(
      RiskCheckSchema.parse({
        id: `biz-risk-${category}`,
        rangeIds,
        risk: 'normal',
        category,
        requiredEvidenceRoles: [...meta.roles],
        question: meta.question,
      }),
    );
  }

  return checks;
}
