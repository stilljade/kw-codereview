import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { isAbsolute, relative, resolve } from 'node:path';
import { z } from 'zod';
import type { EvidenceRef } from '../../contracts/index.js';
import { truncateUtf8 } from '../../publisher/sanitizer.js';
import type { ReviewToolDef } from '../engine/runner.js';
import {
  registerWrappedTool,
  resolveSnapshotPathSafe,
  type ToolRuntimeContext,
} from './wrapper.js';

export const DEFAULT_READ_CODE_MAX_LINES = 200;
export const DEFAULT_READ_CODE_MAX_BYTES = 32 * 1024;

const ReadCodeInputSchema = z
  .strictObject({
    path: z.string().min(1).optional(),
    side: z.enum(['old', 'new']).optional(),
    startLine: z.number().int().positive().optional(),
    endLine: z.number().int().positive().optional(),
    evidenceId: z.string().min(1).optional(),
    cursor: z.string().min(1).optional(),
  })
  .superRefine((val, issueCtx) => {
    const hasPathParams =
      val.path !== undefined ||
      val.side !== undefined ||
      val.startLine !== undefined ||
      val.endLine !== undefined;
    if (val.evidenceId !== undefined && hasPathParams) {
      issueCtx.addIssue({
        code: 'custom',
        message: 'evidenceId is strictly mutually exclusive with path/side/startLine/endLine',
      });
    }
    if (val.evidenceId === undefined && val.path === undefined) {
      issueCtx.addIssue({
        code: 'custom',
        message: 'Either path or evidenceId must be provided',
      });
    }
    if (val.startLine !== undefined && val.endLine !== undefined && val.startLine > val.endLine) {
      issueCtx.addIssue({
        code: 'custom',
        message: 'startLine must be less than or equal to endLine',
      });
    }
  });

export interface ReadCodeToolOptions {
  maxLines?: number;
  maxBytes?: number;
}

function parseLineCursor(cursor: string | undefined): number | undefined {
  if (!cursor) return undefined;
  const cleaned = cursor.startsWith('line:') ? cursor.slice('line:'.length) : cursor;
  const num = Number(cleaned);
  if (!Number.isSafeInteger(num) || num < 1) return -1;
  return num;
}

function splitLinesPreserve(content: string): string[] {
  if (content.length === 0) return [];
  const normalized = content.replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  if (lines.length > 1 && lines[lines.length - 1] === '') {
    lines.pop();
  }
  return lines;
}

export function createReadCodeTool(
  ctx: ToolRuntimeContext,
  options: ReadCodeToolOptions = {},
): ReviewToolDef {
  const maxLines = options.maxLines ?? DEFAULT_READ_CODE_MAX_LINES;
  const maxBytes = options.maxBytes ?? DEFAULT_READ_CODE_MAX_BYTES;

  return registerWrappedTool(
    {
      name: 'read_code',
      description:
        'Read immutable snapshot source lines by path+side+line range or inspect a previously archived evidenceId using whole-line UTF-8 byte pagination.',
      parameters: {
        type: 'object',
        properties: {
          path: { type: 'string', description: 'Relative file path inside snapshot' },
          side: { type: 'string', enum: ['old', 'new'], description: 'Snapshot side (default new)' },
          startLine: { type: 'integer', minimum: 1, description: '1-based inclusive start line' },
          endLine: { type: 'integer', minimum: 1, description: '1-based inclusive end line' },
          evidenceId: {
            type: 'string',
            description: 'Virtual evidenceId to inspect (strictly mutually exclusive with path/side/startLine/endLine)',
          },
          cursor: { type: 'string', description: 'Pagination cursor (line:<N>) returned by a previous call' },
        },
        required: [],
      },
      inputSchema: ReadCodeInputSchema,
      resolvePaths: (args) => {
        if (!args.path) return [];
        return [{ side: args.side ?? 'new', relativePath: args.path }];
      },
      handler: (args, execCtx) => {
        const cursorLine = parseLineCursor(args.cursor);
        if (cursorLine === -1) {
          return {
            kind: 'error',
            code: 'INVALID_CURSOR',
            message: `Invalid line cursor: ${args.cursor}`,
            retryable: true,
          };
        }

        let targetPath: string | undefined;
        let targetSide: 'old' | 'new' | undefined;
        let targetSource: EvidenceRef['source'] = 'code';
        let revision = ctx.headSha;
        let rawFileText: string;
        let backingKind: 'direct_path' | 'evidence_slice' | 'evidence_snapshot' = 'direct_path';
        let refLineRange: [number, number] | undefined;

        if (args.evidenceId) {
          const ref = execCtx.ledger.get(args.evidenceId);
          if (!ref) {
            return {
              kind: 'error',
              code: 'EVIDENCE_NOT_FOUND',
              message: `Unknown evidenceId: ${args.evidenceId}`,
              retryable: false,
            };
          }
          targetSource = ref.source;
          targetPath = ref.path;
          targetSide = ref.side;
          revision = ref.revision;
          refLineRange = ref.lineRange;

          if (ref.artifactSliceRef) {
            const slicesRoot = resolve(execCtx.ledger.outputWorkDir, 'slices');
            const candidate = resolve(execCtx.ledger.outputWorkDir, ref.artifactSliceRef);
            if (!existsSync(candidate)) {
              return {
                kind: 'error',
                code: 'EVIDENCE_SLICE_MISSING',
                message: `Archived slice not found for evidenceId: ${args.evidenceId}`,
                retryable: false,
              };
            }
            const slicesReal = realpathSync(slicesRoot);
            const candidateReal = realpathSync(candidate);
            const rel = relative(slicesReal, candidateReal);
            if (rel.startsWith('..') || isAbsolute(rel)) {
              return {
                kind: 'error',
                code: 'PATH_OUT_OF_BOUNDS',
                message: 'Archived evidence slice escapes outputWorkDir/slices',
                retryable: false,
              };
            }
            rawFileText = readFileSync(candidateReal, 'utf8');
            backingKind = 'evidence_slice';
          } else {
            const cachedRaw = execCtx.ledger.getRawContent(args.evidenceId);
            if (cachedRaw !== undefined) {
              rawFileText = cachedRaw;
              backingKind = 'evidence_slice';
            } else if (ref.path && ref.side) {
              const check = resolveSnapshotPathSafe(execCtx.snapshotDir, ref.side, ref.path);
              if (!check.ok) {
                return {
                  kind: 'error',
                  code: 'PATH_OUT_OF_BOUNDS',
                  message: check.message,
                  retryable: false,
                };
              }
              const rawBuf = readFileSync(check.absPath);
              if (rawBuf.includes(0)) {
                return {
                  kind: 'error',
                  code: 'BINARY_FILE_UNSUPPORTED',
                  message: `Binary file cannot be read as UTF-8 text: ${ref.path}`,
                  retryable: false,
                };
              }
              rawFileText = rawBuf.toString('utf8');
              backingKind = 'evidence_snapshot';
            } else {
              return {
                kind: 'error',
                code: 'EVIDENCE_CONTENT_UNAVAILABLE',
                message: `No readable backing content for evidenceId: ${args.evidenceId}`,
                retryable: false,
              };
            }
          }
        } else {
          targetSource = 'code';
          targetSide = args.side ?? 'new';
          targetPath = args.path!;
          revision = targetSide === 'old' ? ctx.baseSha : ctx.headSha;
          const check = resolveSnapshotPathSafe(execCtx.snapshotDir, targetSide, targetPath);
          if (!check.ok) {
            return {
              kind: 'error',
              code: 'PATH_OUT_OF_BOUNDS',
              message: check.message,
              retryable: false,
            };
          }
          const rawBuf = readFileSync(check.absPath);
          if (rawBuf.includes(0)) {
            return {
              kind: 'error',
              code: 'BINARY_FILE_UNSUPPORTED',
              message: `Binary file cannot be read as UTF-8 text: ${targetPath}`,
              retryable: false,
            };
          }
          rawFileText = rawBuf.toString('utf8');
          backingKind = 'direct_path';
        }

        const allLines = splitLinesPreserve(rawFileText);
        const totalLines = allLines.length;
        if (totalLines === 0) {
          return {
            kind: 'evidence',
            source: targetSource,
            revision,
            path: targetPath,
            side: targetSide,
            rawContent: '',
            relatedRangeIds: [],
            coverageIntervals: [],
            truncated: false,
            complete: true,
            meta: { totalLines: 0 },
          };
        }

        let sliceLineBase = 1;
        let requestedStart: number;
        let effectiveEnd: number;
        let hasExactAbsoluteLines = false;

        if (backingKind === 'evidence_slice') {
          const exactCodeSlice =
            targetSource === 'code' &&
            refLineRange !== undefined &&
            totalLines === refLineRange[1] - refLineRange[0] + 1;

          if (exactCodeSlice && refLineRange) {
            sliceLineBase = refLineRange[0];
            const sliceLineEnd = refLineRange[1];
            if (cursorLine !== undefined && (cursorLine < sliceLineBase || cursorLine > sliceLineEnd)) {
              return {
                kind: 'error',
                code: 'LINE_OUT_OF_RANGE',
                message: `Cursor line ${cursorLine} is outside archived slice range [${sliceLineBase}, ${sliceLineEnd}]`,
                retryable: false,
              };
            }
            requestedStart = cursorLine ?? sliceLineBase;
            effectiveEnd = sliceLineEnd;
            hasExactAbsoluteLines = true;
          } else {
            sliceLineBase = 1;
            requestedStart = cursorLine ?? 1;
            effectiveEnd = totalLines;
            if (requestedStart < 1 || requestedStart > totalLines) {
              return {
                kind: 'error',
                code: 'LINE_OUT_OF_RANGE',
                message: `Requested startLine ${requestedStart} exceeds slice line count (${totalLines})`,
                retryable: false,
              };
            }
            hasExactAbsoluteLines = false;
          }
        } else if (backingKind === 'evidence_snapshot') {
          sliceLineBase = 1;
          if (refLineRange) {
            if (cursorLine !== undefined && (cursorLine < refLineRange[0] || cursorLine > refLineRange[1])) {
              return {
                kind: 'error',
                code: 'LINE_OUT_OF_RANGE',
                message: `Cursor line ${cursorLine} is outside evidence lineRange [${refLineRange[0]}, ${refLineRange[1]}]`,
                retryable: false,
              };
            }
            requestedStart = cursorLine ?? refLineRange[0];
            effectiveEnd = Math.min(refLineRange[1], totalLines);
          } else {
            requestedStart = cursorLine ?? 1;
            effectiveEnd = totalLines;
          }
          if (requestedStart > totalLines || requestedStart > effectiveEnd) {
            return {
              kind: 'error',
              code: 'LINE_OUT_OF_RANGE',
              message: `Requested startLine ${requestedStart} exceeds available range (${effectiveEnd})`,
              retryable: false,
            };
          }
          hasExactAbsoluteLines = targetSource === 'code';
        } else {
          sliceLineBase = 1;
          requestedStart = cursorLine ?? args.startLine ?? 1;
          effectiveEnd = Math.min(args.endLine ?? totalLines, totalLines);
          if (requestedStart > totalLines || requestedStart > effectiveEnd) {
            return {
              kind: 'error',
              code: 'LINE_OUT_OF_RANGE',
              message: `Requested startLine ${requestedStart} exceeds file line count (${totalLines})`,
              retryable: false,
            };
          }
          hasExactAbsoluteLines = true;
        }

        const collected: string[] = [];
        let usedBytes = 0;
        let lastIncludedLine = requestedStart - 1;
        let hitLimit = false;

        // PM-227: Strict whole-line UTF-8 byte pagination
        for (let lineNo = requestedStart; lineNo <= effectiveEnd; lineNo++) {
          const line = allLines[lineNo - sliceLineBase]!;
          const lineBytes = Buffer.byteLength(line, 'utf8') + (collected.length > 0 ? 1 : 0);

          if (collected.length === 0 && Buffer.byteLength(line, 'utf8') > maxBytes) {
            const safePrefix = truncateUtf8(line, Math.min(maxBytes, 1024));
            return {
              kind: 'error',
              code: 'LINE_TOO_LONG',
              message: `Line ${lineNo} is ${Buffer.byteLength(line, 'utf8')} UTF-8 bytes, exceeding single-call limit (${maxBytes} bytes)`,
              retryable: false,
              truncated: true,
              complete: false,
              extra: {
                path: targetPath,
                side: targetSide,
                lineNumber: lineNo,
                lineBytes: Buffer.byteLength(line, 'utf8'),
                maxBytes,
                safePrefix,
                nextCursor: lineNo < effectiveEnd ? `line:${lineNo + 1}` : undefined,
              },
            };
          }

          if (collected.length >= maxLines || usedBytes + lineBytes > maxBytes) {
            hitLimit = true;
            break;
          }

          collected.push(line);
          usedBytes += lineBytes;
          lastIncludedLine = lineNo;
        }

        const hasMoreInWindow = hitLimit && lastIncludedLine < effectiveEnd;
        const lineRange: [number, number] | undefined = hasExactAbsoluteLines
          ? [requestedStart, lastIncludedLine]
          : undefined;
        const relatedRangeIds: string[] = [];
        const coverageIntervals: Array<{ rangeId: string; side: 'old' | 'new'; from: number; to: number }> = [];

        if (hasExactAbsoluteLines && targetSource === 'code' && lineRange && targetPath && targetSide) {
          for (const range of ctx.ranges) {
            const rangePath = targetSide === 'old' ? range.oldPath : range.newPath;
            if (rangePath !== targetPath) continue;
            const rangeSpan = targetSide === 'old' ? range.oldRange : range.newRange;
            if (!rangeSpan) {
              relatedRangeIds.push(range.id);
              continue;
            }
            const overlapStart = Math.max(lineRange[0], rangeSpan[0]);
            const overlapEnd = Math.min(lineRange[1], rangeSpan[1]);
            if (overlapStart <= overlapEnd) {
              relatedRangeIds.push(range.id);
              coverageIntervals.push({
                rangeId: range.id,
                side: targetSide,
                from: overlapStart,
                to: overlapEnd,
              });
            }
          }
        }

        return {
          kind: 'evidence',
          source: targetSource,
          revision,
          path: targetPath,
          side: targetSide,
          lineRange,
          byteRange: [0, usedBytes],
          rawContent: collected.join('\n'),
          relatedRangeIds,
          coverageIntervals,
          truncated: hasMoreInWindow,
          complete: !hasMoreInWindow,
          nextCursor: hasMoreInWindow ? `line:${lastIncludedLine + 1}` : undefined,
          meta: {
            totalLines,
            returnedLines: collected.length,
            returnedBytes: usedBytes,
          },
        };
      },
    },
    ctx,
  );
}
