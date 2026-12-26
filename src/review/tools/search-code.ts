import { execFile } from 'node:child_process';
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync } from 'node:fs';
import { isAbsolute, join, posix, relative, resolve } from 'node:path';
import { promisify } from 'node:util';
import { z } from 'zod';
import type { ReviewToolDef } from '../engine/runner.js';
import {
  DEFAULT_TOOL_TIMEOUT_MS,
  registerWrappedTool,
  resolveSnapshotPathSafe,
  type ToolRuntimeContext,
} from './wrapper.js';

const execFileAsync = promisify(execFile);

const SAFE_FILE_TYPE = /^[a-zA-Z0-9_-]{1,32}$/;

const SearchCodeInputSchema = z.strictObject({
  query: z.string().min(1).max(1000),
  scopeGlob: z.string().min(1).max(256).optional(),
  fileType: z.string().regex(SAFE_FILE_TYPE).optional(),
  excludeTests: z.boolean().optional(),
  mode: z.enum(['literal', 'regex']).optional(),
  side: z.enum(['old', 'new']).optional(),
  limit: z.number().int().positive().max(200).optional(),
  cursor: z.string().min(1).optional(),
});

export interface SearchCodeToolOptions {
  timeoutMs?: number;
  forceFallback?: boolean;
  rgBinary?: string;
}

interface SearchMatch {
  path: string;
  line: number;
  text: string;
  contextBefore?: string;
  contextAfter?: string;
}

const FILE_TYPE_EXTENSIONS: Readonly<Record<string, readonly string[]>> = {
  ts: ['.ts', '.tsx', '.mts', '.cts'],
  js: ['.js', '.jsx', '.mjs', '.cjs'],
  json: ['.json'],
  yaml: ['.yaml', '.yml'],
  md: ['.md', '.markdown'],
  py: ['.py'],
  go: ['.go'],
  rust: ['.rs'],
  java: ['.java'],
  sql: ['.sql'],
};

const TEST_PATH_RE = /(?:^|\/)(?:tests?|__tests__|spec|specs)(?:\/|$)|\.(?:test|spec)\.[^./]+$/i;

function validateGlobSafe(glob: string): boolean {
  if (glob.startsWith('/') || glob.startsWith('\\') || glob.includes('\0') || /^[A-Za-z]:/.test(glob)) {
    return false;
  }
  return !glob.split(/[/\\]/).includes('..');
}

function globToRegExp(glob: string): RegExp {
  const escaped = glob
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*\//g, '(?:.*/)?')
    .replace(/\*\*/g, '.*')
    .replace(/\*/g, '[^/]*')
    .replace(/\?/g, '[^/]');
  return new RegExp(`^${escaped}$`);
}

function matchesFileType(relPath: string, fileType: string): boolean {
  const exts = FILE_TYPE_EXTENSIONS[fileType.toLowerCase()];
  if (exts) return exts.some((ext) => relPath.toLowerCase().endsWith(ext));
  return relPath.toLowerCase().endsWith(`.${fileType.toLowerCase()}`);
}

function parseCursorOffset(cursor: string | undefined): number {
  if (!cursor) return 0;
  const raw = cursor.startsWith('offset:') ? cursor.slice('offset:'.length) : cursor;
  const num = Number(raw);
  return Number.isSafeInteger(num) && num >= 0 ? num : -1;
}

async function runRgSearch(
  sideRootReal: string,
  args: z.infer<typeof SearchCodeInputSchema>,
  signal: AbortSignal,
  timeoutMs: number,
  rgBinary: string,
): Promise<SearchMatch[]> {
  const rgArgs: string[] = [
    '--json',
    '--no-follow',
    '--no-heading',
    '--line-number',
    '--color',
    'never',
    '--context',
    '1',
    '--max-count',
    '50',
  ];
  if ((args.mode ?? 'literal') === 'literal') {
    rgArgs.push('--fixed-strings');
  }
  if (args.scopeGlob) {
    rgArgs.push('--glob', args.scopeGlob);
  }
  if (args.fileType) {
    rgArgs.push('--type', args.fileType);
  }
  if (args.excludeTests) {
    rgArgs.push(
      '--glob',
      '!**/*.test.*',
      '--glob',
      '!**/*.spec.*',
      '--glob',
      '!**/test/**',
      '--glob',
      '!**/tests/**',
      '--glob',
      '!**/__tests__/**',
    );
  }

  // Mandatory `--` terminator before query to prevent leading `-` flag injection.
  rgArgs.push('--', args.query, '.');

  let stdout = '';
  try {
    const res = await execFileAsync(rgBinary, rgArgs, {
      cwd: sideRootReal,
      signal,
      timeout: timeoutMs,
      maxBuffer: 16 * 1024 * 1024,
      encoding: 'utf8',
    });
    stdout = res.stdout;
  } catch (error) {
    const err = error as { code?: number | string; stdout?: string };
    // ripgrep exits with code 1 when zero matches are found.
    if (err.code === 1) {
      return [];
    }
    throw error;
  }

  const matches: SearchMatch[] = [];
  const contextLines = new Map<string, Map<number, string>>();

  for (const rawLine of stdout.split('\n')) {
    if (!rawLine.trim()) continue;
    let parsed: {
      type?: string;
      data?: {
        path?: { text?: string };
        line_number?: number;
        lines?: { text?: string };
      };
    };
    try {
      parsed = JSON.parse(rawLine);
    } catch {
      continue;
    }
    const rawPath = parsed.data?.path?.text;
    const lineNo = parsed.data?.line_number;
    const lineText = parsed.data?.lines?.text?.replace(/\r?\n$/, '') ?? '';
    if (!rawPath || !lineNo) continue;

    const cleanRel = rawPath.replace(/^\.\//, '');
    if (parsed.type === 'context') {
      let fileCtx = contextLines.get(cleanRel);
      if (!fileCtx) {
        fileCtx = new Map();
        contextLines.set(cleanRel, fileCtx);
      }
      fileCtx.set(lineNo, lineText);
    } else if (parsed.type === 'match') {
      matches.push({
        path: cleanRel,
        line: lineNo,
        text: lineText.slice(0, 300),
      });
    }
  }

  for (const match of matches) {
    const fileCtx = contextLines.get(match.path);
    if (!fileCtx) continue;
    const before = fileCtx.get(match.line - 1);
    const after = fileCtx.get(match.line + 1);
    if (before !== undefined) match.contextBefore = before.slice(0, 200);
    if (after !== undefined) match.contextAfter = after.slice(0, 200);
  }

  return matches;
}

function runFallbackSearch(
  sideRootReal: string,
  args: z.infer<typeof SearchCodeInputSchema>,
  signal: AbortSignal,
): SearchMatch[] {
  const globRe = args.scopeGlob ? globToRegExp(args.scopeGlob) : undefined;
  const matcher: (line: string) => boolean =
    (args.mode ?? 'literal') === 'regex'
      ? (() => {
          const re = new RegExp(args.query);
          return (line: string) => re.test(line);
        })()
      : (line: string) => line.includes(args.query);

  const matches: SearchMatch[] = [];
  const walk = (absDir: string, relPrefix: string) => {
    if (signal.aborted) throw new Error('search_aborted');
    const entries = readdirSync(absDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (signal.aborted) throw new Error('search_aborted');
      const absPath = join(absDir, entry.name);
      const relPath = relPrefix ? posix.join(relPrefix, entry.name) : entry.name;
      const stat = lstatSync(absPath);
      if (stat.isSymbolicLink()) continue;
      if (stat.isDirectory()) {
        if (entry.name === '.git' || entry.name === 'node_modules') continue;
        walk(absPath, relPath);
      } else if (stat.isFile()) {
        if (args.excludeTests && TEST_PATH_RE.test(relPath)) continue;
        if (globRe && !globRe.test(relPath)) continue;
        if (args.fileType && !matchesFileType(relPath, args.fileType)) continue;
        if (stat.size > 4 * 1024 * 1024) continue;
        const buf = readFileSync(absPath);
        if (buf.includes(0)) continue;
        const lines = buf.toString('utf8').replace(/\r\n/g, '\n').split('\n');
        let perFileCount = 0;
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i]!;
          if (!matcher(line)) continue;
          matches.push({
            path: relPath,
            line: i + 1,
            text: line.slice(0, 300),
            ...(i > 0 ? { contextBefore: lines[i - 1]!.slice(0, 200) } : {}),
            ...(i + 1 < lines.length ? { contextAfter: lines[i + 1]!.slice(0, 200) } : {}),
          });
          perFileCount += 1;
          if (perFileCount >= 50) break;
        }
      }
    }
  };
  walk(sideRootReal, '');
  return matches;
}

export function createSearchCodeTool(
  ctx: ToolRuntimeContext,
  options: SearchCodeToolOptions = {},
): ReviewToolDef {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TOOL_TIMEOUT_MS;
  const rgBinary = options.rgBinary ?? 'rg';

  return registerWrappedTool(
    {
      name: 'search_code',
      description:
        'Search immutable snapshot source files via read-only ripgrep (with safe fallback), aggregated by file with line numbers and short context.',
      parameters: {
        type: 'object',
        properties: {
          query: { type: 'string', description: 'Literal text or regex pattern to search for' },
          scopeGlob: { type: 'string', description: 'Optional relative glob filter' },
          fileType: { type: 'string', description: 'Optional file type (e.g. ts, js, go, py, rust)' },
          excludeTests: { type: 'boolean', description: 'Exclude test files when true' },
          mode: { type: 'string', enum: ['literal', 'regex'], description: 'Search mode (default literal)' },
          side: { type: 'string', enum: ['old', 'new'], description: 'Snapshot side to search (default new)' },
          limit: { type: 'integer', minimum: 1, maximum: 200, description: 'Max matches per page (default 50)' },
          cursor: { type: 'string', description: 'Pagination cursor (offset:<N>)' },
        },
        required: ['query'],
      },
      inputSchema: SearchCodeInputSchema,
      timeoutMs,
      handler: async (args, execCtx) => {
        if (args.scopeGlob && !validateGlobSafe(args.scopeGlob)) {
          return {
            kind: 'error',
            code: 'PATH_OUT_OF_BOUNDS',
            message: 'scopeGlob must be relative and cannot contain path traversal (..)',
            retryable: false,
          };
        }

        const offset = parseCursorOffset(args.cursor);
        if (offset < 0) {
          return {
            kind: 'error',
            code: 'INVALID_CURSOR',
            message: `Invalid search cursor: ${args.cursor}`,
            retryable: true,
          };
        }

        const side = args.side ?? 'new';
        const sideRoot = resolve(execCtx.snapshotDir, side === 'old' ? 'base' : 'head');
        if (!existsSync(sideRoot)) {
          return {
            kind: 'error',
            code: 'SNAPSHOT_MISSING',
            message: `Snapshot side directory missing for side=${side}`,
            retryable: false,
          };
        }
        const sideRootReal = realpathSync(sideRoot);

        let rawMatches: SearchMatch[];
        let engineUsed: 'rg' | 'fallback' = 'rg';
        if (options.forceFallback) {
          engineUsed = 'fallback';
          rawMatches = runFallbackSearch(sideRootReal, args, execCtx.signal);
        } else {
          try {
            rawMatches = await runRgSearch(sideRootReal, args, execCtx.signal, timeoutMs, rgBinary);
          } catch (error) {
            const err = error as NodeJS.ErrnoException;
            if (err.code === 'ENOENT') {
              engineUsed = 'fallback';
              rawMatches = runFallbackSearch(sideRootReal, args, execCtx.signal);
            } else {
              throw error;
            }
          }
        }

        // Strict realpath boundary verification on every matched file
        const safeMatches: SearchMatch[] = [];
        for (const match of rawMatches) {
          const check = resolveSnapshotPathSafe(execCtx.snapshotDir, side, match.path);
          if (!check.ok) continue;
          const rel = relative(sideRootReal, check.absPath);
          if (rel.startsWith('..') || isAbsolute(rel)) continue;
          safeMatches.push({ ...match, path: rel.split('\\').join('/') });
        }

        safeMatches.sort((a, b) => a.path.localeCompare(b.path) || a.line - b.line);
        const limit = args.limit ?? 50;
        const page = safeMatches.slice(offset, offset + limit);
        const hasMore = offset + page.length < safeMatches.length;

        // Aggregate matches by file
        const byFile = new Map<string, SearchMatch[]>();
        for (const match of page) {
          const arr = byFile.get(match.path) ?? [];
          arr.push(match);
          byFile.set(match.path, arr);
        }

        const formattedLines: string[] = [];
        for (const [filePath, items] of byFile.entries()) {
          formattedLines.push(`# ${filePath} (${items.length} matches)`);
          for (const item of items) {
            if (item.contextBefore !== undefined) {
              formattedLines.push(`  ${item.line - 1}- ${item.contextBefore}`);
            }
            formattedLines.push(`  ${item.line}: ${item.text}`);
            if (item.contextAfter !== undefined) {
              formattedLines.push(`  ${item.line + 1}- ${item.contextAfter}`);
            }
          }
        }

        const matchedFiles = [...byFile.keys()];
        const relatedRangeIds = ctx.ranges
          .filter((r) => matchedFiles.includes((side === 'old' ? r.oldPath : r.newPath) ?? ''))
          .map((r) => r.id);

        return {
          kind: 'evidence',
          source: 'search',
          revision: side === 'old' ? ctx.baseSha : ctx.headSha,
          side,
          path: matchedFiles.length === 1 ? matchedFiles[0] : undefined,
          rawContent: formattedLines.length > 0 ? formattedLines.join('\n') : '[No matches found]',
          relatedRangeIds,
          truncated: hasMore,
          complete: !hasMore,
          nextCursor: hasMore ? `offset:${offset + page.length}` : undefined,
          meta: {
            engine: engineUsed,
            totalMatches: safeMatches.length,
            returnedMatches: page.length,
            fileCount: byFile.size,
          },
        };
      },
    },
    ctx,
  );
}
