import { z } from 'zod';
import type { DiffHunkRecord, PreloadedDiff } from '../../preflight/diff.js';
import type { ReviewToolDef } from '../engine/runner.js';
import { registerWrappedTool, type ToolRuntimeContext } from './wrapper.js';

const GetDiffInputSchema = z.strictObject({
  rangeId: z.string().min(1).optional(),
  path: z.string().min(1).optional(),
  side: z.enum(['old', 'new']).optional(),
  cursor: z.string().min(1).optional(),
});

export interface GetDiffToolOptions {
  preloadedDiff: PreloadedDiff;
  maxLinesPerPage?: number;
}

function parseCursor(cursor: string | undefined): number {
  if (!cursor) return 0;
  const cleaned = cursor.startsWith('offset:') ? cursor.slice('offset:'.length) : cursor;
  const num = Number(cleaned);
  if (!Number.isSafeInteger(num) || num < 0) return -1;
  return num;
}

interface FlattenedDiffLine {
  hunk: DiffHunkRecord;
  line: string;
  isBody: boolean;
  oldLine?: number;
  newLine?: number;
}

function buildContiguousIntervals(
  rangeId: string,
  side: 'old' | 'new',
  lineNumbers: readonly number[],
): Array<{ rangeId: string; side: 'old' | 'new'; from: number; to: number }> {
  if (lineNumbers.length === 0) return [];
  const sorted = [...new Set(lineNumbers)].sort((a, b) => a - b);
  const intervals: Array<{ rangeId: string; side: 'old' | 'new'; from: number; to: number }> = [
    { rangeId, side, from: sorted[0]!, to: sorted[0]! },
  ];
  for (let i = 1; i < sorted.length; i++) {
    const lineNo = sorted[i]!;
    const last = intervals[intervals.length - 1]!;
    if (lineNo <= last.to + 1) {
      last.to = Math.max(last.to, lineNo);
    } else {
      intervals.push({ rangeId, side, from: lineNo, to: lineNo });
    }
  }
  return intervals;
}

export function createGetDiffTool(
  ctx: ToolRuntimeContext,
  options: GetDiffToolOptions,
): ReviewToolDef {
  const maxLinesPerPage = options.maxLinesPerPage ?? 200;

  return registerWrappedTool(
    {
      name: 'get_diff',
      description: 'Read exact unified diff hunks for a changed range or file path with pagination.',
      parameters: {
        type: 'object',
        properties: {
          rangeId: { type: 'string', description: 'ChangedRange identifier from the manifest' },
          path: { type: 'string', description: 'Relative file path to filter diff hunks' },
          side: { type: 'string', enum: ['old', 'new'], description: 'Target side for path matching' },
          cursor: { type: 'string', description: 'Pagination cursor returned by a previous call' },
        },
        required: [],
      },
      inputSchema: GetDiffInputSchema,
      resolvePaths: (args) => {
        if (!args.path) return [];
        const side = args.side ?? 'new';
        return [{ side, relativePath: args.path, allowMissing: true }];
      },
      handler: (args) => {
        const offset = parseCursor(args.cursor);
        if (offset < 0) {
          return {
            kind: 'error',
            code: 'INVALID_CURSOR',
            message: `Invalid pagination cursor: ${args.cursor}`,
            retryable: true,
          };
        }

        let matchedHunks: DiffHunkRecord[] = options.preloadedDiff.hunks;
        if (args.rangeId) {
          matchedHunks = matchedHunks.filter((h) => h.rangeId === args.rangeId);
        }
        if (args.path) {
          matchedHunks = matchedHunks.filter((h) => {
            if (args.side === 'old') return h.oldPath === args.path;
            if (args.side === 'new') return h.newPath === args.path;
            return h.newPath === args.path || h.oldPath === args.path;
          });
        }

        if (matchedHunks.length === 0) {
          // Check if range exists in manifest as structural/binary/policy_excluded
          const manifestRange = args.rangeId
            ? ctx.ranges.find((r) => r.id === args.rangeId)
            : args.path
              ? ctx.ranges.find((r) => r.newPath === args.path || r.oldPath === args.path)
              : undefined;
          if (manifestRange) {
            return {
              kind: 'evidence',
              source: 'diff',
              revision: `${ctx.baseSha}..${ctx.headSha}`,
              path: manifestRange.newPath ?? manifestRange.oldPath,
              side: args.side ?? (manifestRange.newPath ? 'new' : 'old'),
              rawContent: `[No text hunks for ${manifestRange.id}; changeType=${manifestRange.changeType}, disposition=${manifestRange.disposition}, reason=${manifestRange.reason ?? 'none'}]`,
              relatedRangeIds: [manifestRange.id],
              truncated: manifestRange.disposition === 'unavailable',
              complete: manifestRange.disposition !== 'unavailable',
            };
          }
          return {
            kind: 'error',
            code: 'DIFF_RANGE_NOT_FOUND',
            message: 'No matching diff hunks found for the given filter',
            retryable: false,
          };
        }

        const allLines: FlattenedDiffLine[] = [];
        const totalBodyByHunk = new Map<DiffHunkRecord, number>();

        for (const hunk of matchedHunks) {
          const headerPrefix = `--- ${hunk.oldPath ?? '/dev/null'}\n+++ ${hunk.newPath ?? '/dev/null'} [${hunk.rangeId}]`;
          allLines.push({ hunk, line: headerPrefix, isBody: false });

          const headerMatch = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(hunk.header);
          let oldCursor = headerMatch ? Number(headerMatch[1]) : (hunk.oldRange?.[0] ?? 1);
          let newCursor = headerMatch ? Number(headerMatch[3]) : (hunk.newRange?.[0] ?? 1);
          let bodyCount = 0;

          for (const line of hunk.lines) {
            if (line.startsWith('@@ ') || line.startsWith('\\')) {
              allLines.push({ hunk, line, isBody: false });
            } else if (line.startsWith(' ')) {
              allLines.push({
                hunk,
                line,
                isBody: true,
                oldLine: oldCursor >= 1 ? oldCursor : undefined,
                newLine: newCursor >= 1 ? newCursor : undefined,
              });
              oldCursor += 1;
              newCursor += 1;
              bodyCount += 1;
            } else if (line.startsWith('-')) {
              allLines.push({
                hunk,
                line,
                isBody: true,
                oldLine: oldCursor >= 1 ? oldCursor : undefined,
              });
              oldCursor += 1;
              bodyCount += 1;
            } else if (line.startsWith('+')) {
              allLines.push({
                hunk,
                line,
                isBody: true,
                newLine: newCursor >= 1 ? newCursor : undefined,
              });
              newCursor += 1;
              bodyCount += 1;
            } else {
              allLines.push({ hunk, line, isBody: false });
            }
          }
          totalBodyByHunk.set(hunk, bodyCount);
        }

        if (offset >= allLines.length) {
          return {
            kind: 'error',
            code: 'CURSOR_OUT_OF_RANGE',
            message: `Cursor offset ${offset} exceeds total diff lines (${allLines.length})`,
            retryable: false,
          };
        }

        const slice = allLines.slice(offset, offset + maxLinesPerPage);
        const hasMore = offset + slice.length < allLines.length;
        const includedHunks = [...new Set(slice.map((item) => item.hunk))];
        const includedBodyByHunk = new Map<DiffHunkRecord, number>();
        const linesByRangeAndSide = new Map<string, { rangeId: string; side: 'old' | 'new'; lines: number[] }>();

        for (const item of slice) {
          if (!item.isBody) continue;
          includedBodyByHunk.set(item.hunk, (includedBodyByHunk.get(item.hunk) ?? 0) + 1);
          if (item.newLine !== undefined) {
            const key = `${item.hunk.rangeId}::new`;
            let bucket = linesByRangeAndSide.get(key);
            if (!bucket) {
              bucket = { rangeId: item.hunk.rangeId, side: 'new', lines: [] };
              linesByRangeAndSide.set(key, bucket);
            }
            bucket.lines.push(item.newLine);
          }
          if (item.oldLine !== undefined) {
            const key = `${item.hunk.rangeId}::old`;
            let bucket = linesByRangeAndSide.get(key);
            if (!bucket) {
              bucket = { rangeId: item.hunk.rangeId, side: 'old', lines: [] };
              linesByRangeAndSide.set(key, bucket);
            }
            bucket.lines.push(item.oldLine);
          }
        }

        const anyHunkTruncated = includedHunks.some((h) => h.truncated || h.lineTruncated);
        const isPartialHunk = includedHunks.some(
          (h) => (includedBodyByHunk.get(h) ?? 0) < (totalBodyByHunk.get(h) ?? 0),
        );
        const primary = includedHunks[0]!;

        const side: 'old' | 'new' = args.side ?? (primary.newRange ? 'new' : 'old');
        let minPrimaryLine: number | undefined;
        let maxPrimaryLine: number | undefined;
        for (const item of slice) {
          if (item.hunk !== primary || !item.isBody) continue;
          const ln = side === 'old' ? item.oldLine : item.newLine;
          if (ln === undefined) continue;
          if (minPrimaryLine === undefined || ln < minPrimaryLine) minPrimaryLine = ln;
          if (maxPrimaryLine === undefined || ln > maxPrimaryLine) maxPrimaryLine = ln;
        }
        const lineRange: [number, number] | undefined =
          minPrimaryLine !== undefined && maxPrimaryLine !== undefined
            ? [minPrimaryLine, maxPrimaryLine]
            : undefined;

        const coverageIntervals: Array<{ rangeId: string; side: 'old' | 'new'; from: number; to: number }> = [];
        for (const bucket of linesByRangeAndSide.values()) {
          coverageIntervals.push(...buildContiguousIntervals(bucket.rangeId, bucket.side, bucket.lines));
        }

        const truncated = hasMore || anyHunkTruncated || isPartialHunk;
        return {
          kind: 'evidence',
          source: 'diff',
          revision: `${ctx.baseSha}..${ctx.headSha}`,
          path: primary.newPath ?? primary.oldPath,
          side,
          lineRange,
          rawContent: slice.map((item) => item.line).join('\n'),
          relatedRangeIds: includedHunks.map((h) => h.rangeId),
          coverageIntervals,
          truncated,
          complete: !truncated,
          nextCursor: hasMore ? `offset:${offset + slice.length}` : undefined,
          meta: {
            rangeIds: includedHunks.map((h) => h.rangeId),
            returnedLines: slice.length,
            totalLines: allLines.length,
          },
        };
      },
    },
    ctx,
  );
}
