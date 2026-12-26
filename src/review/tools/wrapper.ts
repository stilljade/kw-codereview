import { createHash } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, realpathSync, writeFileSync } from 'node:fs';
import { isAbsolute, join, relative, resolve } from 'node:path';
import type { z } from 'zod';
import {
  CoverageEntrySchema,
  EvidenceRefSchema,
  type ChangedRange,
  type CoverageEntry,
  type EvidenceRef,
} from '../../contracts/index.js';
import type {
  AllowedToolName,
  ReviewToolDef,
  ReviewToolExecutionContext,
  ToolStructuredError,
} from '../engine/runner.js';

const WRAPPED_SYMBOL = Symbol('kwcr.wrappedTool');
const WRAPPED_TOOLS = new WeakSet<object>();

const SECRET_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/gi,
  /\b(?:sk-|glpat-)[\w-]+/gi,
  /\bBearer[ \t]+[\w.~+/=-]+/gi,
  /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis(?:s)?|mariadb|mssql|amqp(?:s)?):\/\/[^\s<>"`]+/gi,
  /\b(?:api[_-]?key|secret|token|password)\s*[:=]\s*["']?[\w+./=-]{16,}/gi,
];

export const DEFAULT_MAX_OUTPUT_CHARS = 30_000;
export const DEFAULT_ARTIFACT_QUOTA_BYTES = 64 * 1024 * 1024;
export const DEFAULT_TOOL_TIMEOUT_MS = 15_000;

export interface EvidenceEnvelope {
  ok: true;
  evidenceId: string;
  source: EvidenceRef['source'];
  path?: string;
  side?: 'old' | 'new';
  lineRange?: [number, number];
  content: string;
  truncated: boolean;
  complete: boolean;
  nextCursor?: string;
  hasNewEvidence: boolean;
  meta?: Record<string, unknown>;
}

export interface RawEvidenceToolOutput {
  kind: 'evidence';
  source: EvidenceRef['source'];
  revision: string;
  rawContent: string;
  path?: string;
  side?: 'old' | 'new';
  lineRange?: [number, number];
  byteRange?: [number, number];
  relatedRangeIds?: string[];
  coverageIntervals?: Array<{ rangeId: string; side: 'old' | 'new'; from: number; to: number }>;
  truncated?: boolean;
  complete?: boolean;
  nextCursor?: string;
  meta?: Record<string, unknown>;
}

export interface RawClosureToolOutput {
  kind: 'closure';
  payload: Record<string, unknown>;
}

export interface RawToolErrorOutput {
  kind: 'error';
  code: string;
  message: string;
  retryable: boolean;
  truncated?: boolean;
  complete?: boolean;
  extra?: Record<string, unknown>;
}

export type RawToolHandlerOutput = RawEvidenceToolOutput | RawClosureToolOutput | RawToolErrorOutput;

export interface PathCheckTarget {
  side: 'old' | 'new';
  relativePath: string;
  allowMissing?: boolean;
}

export interface WrappedToolDefinition<TInput extends z.ZodTypeAny = z.ZodTypeAny> {
  name: AllowedToolName;
  description: string;
  parameters: Record<string, unknown>;
  strict?: boolean | null;
  inputSchema: TInput;
  timeoutMs?: number;
  resolvePaths?: (args: z.infer<TInput>) => PathCheckTarget[];
  handler: (
    args: z.infer<TInput>,
    ctx: ReviewToolExecutionContext & {
      snapshotDir: string;
      baseDir: string;
      headDir: string;
      ledger: EvidenceLedger;
      degradation: MonotonicDegradationTracker;
    },
  ) => RawToolHandlerOutput | Promise<RawToolHandlerOutput>;
}

export interface ToolRuntimeContext {
  snapshotDir: string;
  outputWorkDir: string;
  baseSha: string;
  headSha: string;
  ranges: readonly ChangedRange[];
  ledger: EvidenceLedger;
  degradation?: MonotonicDegradationTracker;
  maxOutputChars?: number;
  maxArtifactQuotaBytes?: number;
  defaultTimeoutMs?: number;
  getCurrentRequestId?: () => string | undefined;
}

export function sha256Hex(content: string | Buffer): string {
  return createHash('sha256').update(content).digest('hex');
}

export function redactSensitiveText(text: string, hostPaths: readonly string[] = []): string {
  let out = text;
  for (const pattern of SECRET_PATTERNS) {
    out = out.replace(pattern, '[REDACTED_SECRET]');
  }
  for (const hostPath of hostPaths) {
    if (!hostPath) continue;
    out = out.split(hostPath).join('[WORKSPACE_ROOT]');
  }
  return out;
}

/**
 * PM-223 head 30% + tail 70% hard-cap cropper.
 * Always guarantees returned string length <= maxChars.
 */
export function cropHeadTail(
  content: string,
  maxChars: number,
): { text: string; cropped: boolean; omittedChars: number } {
  if (content.length <= maxChars) {
    return { text: content, cropped: false, omittedChars: 0 };
  }
  const markerTemplate = '\n...[TRUNCATED]...\n';
  if (maxChars <= markerTemplate.length + 4) {
    return {
      text: content.slice(0, Math.max(0, maxChars)),
      cropped: true,
      omittedChars: Math.max(0, content.length - maxChars),
    };
  }
  const budget = maxChars - markerTemplate.length;
  const headLen = Math.floor(budget * 0.3);
  const tailLen = budget - headLen;
  const omittedChars = content.length - headLen - tailLen;
  const marker = `\n...[TRUNCATED ${omittedChars} chars]...\n`;
  if (headLen + tailLen + marker.length <= maxChars) {
    return {
      text: content.slice(0, headLen) + marker + content.slice(content.length - tailLen),
      cropped: true,
      omittedChars,
    };
  }
  const exactBudget = maxChars - marker.length;
  const adjHead = Math.floor(exactBudget * 0.3);
  const adjTail = Math.max(0, exactBudget - adjHead);
  return {
    text: content.slice(0, adjHead) + marker + content.slice(content.length - adjTail),
    cropped: true,
    omittedChars: content.length - adjHead - adjTail,
  };
}

/**
 * PM-228 Monotonic Degradation Tracker isolated by `(tool, callId)`.
 * Once a `(tool, callId)` latches degraded, `truncated` stays true and `complete` stays false forever.
 */
export class MonotonicDegradationTracker {
  private readonly degradedKeys = new Set<string>();

  private key(toolName: string, callId: string): string {
    return `${toolName}::${callId}`;
  }

  latch(toolName: string, callId: string): void {
    this.degradedKeys.add(this.key(toolName, callId));
  }

  isDegraded(toolName: string, callId: string): boolean {
    return this.degradedKeys.has(this.key(toolName, callId));
  }

  apply(
    toolName: string,
    callId: string,
    truncated: boolean,
    complete: boolean,
  ): { truncated: boolean; complete: boolean } {
    if (truncated || !complete) {
      this.latch(toolName, callId);
    }
    if (this.isDegraded(toolName, callId)) {
      return { truncated: true, complete: false };
    }
    return { truncated: false, complete: true };
  }
}

/**
 * Resolve and verify that a relative path stays strictly inside `<snapshotDir>/<base|head>` via realpath.
 */
export function resolveSnapshotPathSafe(
  snapshotDir: string,
  side: 'old' | 'new',
  relPath: string,
  options: { allowMissing?: boolean } = {},
): { ok: true; absPath: string; sideRootReal: string } | { ok: false; message: string } {
  if (!relPath || relPath.startsWith('/') || relPath.startsWith('\\') || relPath.includes('\0') || /^[A-Za-z]:/.test(relPath)) {
    return { ok: false, message: 'Path must be a clean relative path inside the snapshot' };
  }
  if (relPath.split(/[/\\]/).includes('..')) {
    return { ok: false, message: 'Path traversal segments (..) are forbidden' };
  }
  const sideRoot = resolve(snapshotDir, side === 'old' ? 'base' : 'head');
  if (!existsSync(sideRoot)) {
    return { ok: false, message: `Snapshot side root does not exist for side=${side}` };
  }
  const sideRootReal = realpathSync(sideRoot);
  const candidate = resolve(sideRootReal, relPath);
  const relToRoot = relative(sideRootReal, candidate);
  if (relToRoot.startsWith('..') || isAbsolute(relToRoot)) {
    return { ok: false, message: 'Resolved path escapes snapshot boundary' };
  }

  if (!existsSync(candidate)) {
    // Check if it is a broken symlink escaping the boundary
    try {
      const lstat = lstatSync(candidate);
      if (lstat.isSymbolicLink()) {
        return { ok: false, message: 'Broken or escaping symlink is forbidden' };
      }
    } catch {
      // Truly missing
    }
    if (options.allowMissing) {
      return { ok: true, absPath: candidate, sideRootReal };
    }
    return { ok: false, message: `File not found in ${side} snapshot: ${relPath}` };
  }

  const realTarget = realpathSync(candidate);
  const realRel = relative(sideRootReal, realTarget);
  if (realRel.startsWith('..') || isAbsolute(realRel)) {
    return { ok: false, message: 'Symlink target escapes immutable snapshot root' };
  }
  return { ok: true, absPath: realTarget, sideRootReal };
}

export class EvidenceLedger {
  private readonly evidences = new Map<string, EvidenceRef>();
  private readonly deliveredIds = new Set<string>();
  private readonly rawContents = new Map<string, string>();
  private readonly coverageByRange = new Map<
    string,
    {
      intervals: Array<{ side: 'old' | 'new'; from: number; to: number }>;
      evidenceIds: Set<string>;
      limitations: Set<string>;
    }
  >();
  private artifactBytesUsed = 0;
  private rawContentBytesUsed = 0;
  private readonly maxArtifactQuotaBytes: number;
  readonly outputWorkDir: string;

  constructor(options: { outputWorkDir: string; maxArtifactQuotaBytes?: number }) {
    this.outputWorkDir = resolve(options.outputWorkDir);
    this.maxArtifactQuotaBytes = options.maxArtifactQuotaBytes ?? DEFAULT_ARTIFACT_QUOTA_BYTES;
  }

  computeVirtualEvidenceId(input: {
    source: EvidenceRef['source'];
    revision: string;
    path?: string;
    side?: 'old' | 'new';
    lineRange?: [number, number];
    contentHash: string;
  }): string {
    const digest = sha256Hex(
      JSON.stringify([
        input.source,
        input.revision,
        input.path ?? null,
        input.side ?? null,
        input.lineRange ?? null,
        input.contentHash,
      ]),
    );
    return `ev_${digest.slice(0, 16)}`;
  }

  writeArtifactSlice(evidenceId: string, rawContent: string): string | undefined {
    const bytes = Buffer.byteLength(rawContent, 'utf8');
    if (this.artifactBytesUsed + bytes > this.maxArtifactQuotaBytes) {
      return undefined;
    }
    const relPath = `slices/${evidenceId}.txt`;
    const slicesDir = join(this.outputWorkDir, 'slices');
    mkdirSync(slicesDir, { recursive: true, mode: 0o700 });
    const targetPath = join(this.outputWorkDir, relPath);
    if (!existsSync(targetPath)) {
      writeFileSync(targetPath, rawContent, { mode: 0o600 });
      this.artifactBytesUsed += bytes;
    }
    return relPath;
  }

  recordEvidence(
    refInput: EvidenceRef,
    options: { delivered?: boolean; rawContent?: string } = {},
  ): { ref: EvidenceRef; isNew: boolean } {
    const ref = EvidenceRefSchema.parse(refInput);
    const isNew = !this.evidences.has(ref.id);
    this.evidences.set(ref.id, ref);
    if (options.delivered !== false) {
      this.deliveredIds.add(ref.id);
    }
    if (options.rawContent !== undefined) {
      const bytes = Buffer.byteLength(options.rawContent, 'utf8');
      if (ref.artifactSliceRef) {
        const prev = this.rawContents.get(ref.id);
        if (prev !== undefined) {
          this.rawContents.delete(ref.id);
          this.rawContentBytesUsed = Math.max(
            0,
            this.rawContentBytesUsed - Buffer.byteLength(prev, 'utf8'),
          );
        }
      } else if (!this.rawContents.has(ref.id)) {
        if (this.rawContentBytesUsed + bytes <= this.maxArtifactQuotaBytes) {
          this.rawContents.set(ref.id, options.rawContent);
          this.rawContentBytesUsed += bytes;
        }
      }
    }
    return { ref, isNew };
  }

  recordCoverageInterval(
    rangeId: string,
    interval: { side: 'old' | 'new'; from: number; to: number },
    evidenceId: string,
    limitation?: string,
  ): void {
    let bucket = this.coverageByRange.get(rangeId);
    if (!bucket) {
      bucket = { intervals: [], evidenceIds: new Set(), limitations: new Set() };
      this.coverageByRange.set(rangeId, bucket);
    }
    bucket.intervals.push(interval);
    bucket.evidenceIds.add(evidenceId);
    if (limitation) bucket.limitations.add(limitation);
  }

  recordRangeEvidence(rangeId: string, evidenceId: string, limitation?: string): void {
    let bucket = this.coverageByRange.get(rangeId);
    if (!bucket) {
      bucket = { intervals: [], evidenceIds: new Set(), limitations: new Set() };
      this.coverageByRange.set(rangeId, bucket);
    }
    bucket.evidenceIds.add(evidenceId);
    if (limitation) bucket.limitations.add(limitation);
  }

  bindDeliveredRequestId(evidenceIds: readonly string[], requestId: string): void {
    for (const id of evidenceIds) {
      const existing = this.evidences.get(id);
      if (existing) {
        this.evidences.set(id, { ...existing, deliveredInRequestId: requestId });
      }
    }
  }

  get(evidenceId: string): EvidenceRef | undefined {
    return this.evidences.get(evidenceId);
  }

  getRawContent(evidenceId: string): string | undefined {
    return this.rawContents.get(evidenceId);
  }

  hasDelivered(evidenceId: string): boolean {
    return this.evidences.has(evidenceId) && this.deliveredIds.has(evidenceId);
  }

  listEvidences(): EvidenceRef[] {
    return [...this.evidences.values()];
  }

  getArtifactBytesUsed(): number {
    return this.artifactBytesUsed;
  }

  getRawContentBytesUsed(): number {
    return this.rawContentBytesUsed;
  }

  isRangeCovered(rangeId: string): boolean {
    const bucket = this.coverageByRange.get(rangeId);
    if (!bucket) return false;
    return bucket.evidenceIds.size > 0 || bucket.intervals.length > 0;
  }

  buildCoverageEntries(ranges: readonly ChangedRange[]): CoverageEntry[] {
    return ranges.map((range) => {
      const bucket = this.coverageByRange.get(range.id);
      const merged = mergeIntervals(bucket?.intervals ?? []);
      const limitation = bucket?.limitations.size
        ? [...bucket.limitations].join('; ')
        : undefined;
      return CoverageEntrySchema.parse({
        rangeId: range.id,
        disposition: range.disposition,
        deliveredIntervals: merged,
        evidenceIds: bucket ? [...bucket.evidenceIds] : [],
        limitation,
      });
    });
  }
}

function mergeIntervals(
  intervals: readonly { side: 'old' | 'new'; from: number; to: number }[],
): Array<{ side: 'old' | 'new'; from: number; to: number }> {
  if (intervals.length === 0) return [];
  const sorted = [...intervals].sort((a, b) =>
    a.side !== b.side ? a.side.localeCompare(b.side) : a.from - b.from || a.to - b.to,
  );
  const merged: Array<{ side: 'old' | 'new'; from: number; to: number }> = [
    { ...sorted[0]! },
  ];
  for (let i = 1; i < sorted.length; i++) {
    const next = sorted[i]!;
    const last = merged[merged.length - 1]!;
    if (last.side === next.side && next.from <= last.to + 1) {
      last.to = Math.max(last.to, next.to);
    } else {
      merged.push({ ...next });
    }
  }
  return merged;
}

/**
 * PM-211 Single Tool Registration Wrapper Factory.
 * Executes fixed guardrails in exact order:
 *   Zod validation -> realpath boundary check -> AbortSignal & hard timeout ->
 *   read-only handler -> original contentHash -> PM-223 30%/70% cap & 64MB slice spill ->
 *   PM-228 (tool, callId) monotonic degradation -> secret/path redaction ->
 *   EvidenceLedger registration -> unified EvidenceEnvelope.
 */
export function registerWrappedTool<TInput extends z.ZodTypeAny>(
  toolDef: WrappedToolDefinition<TInput>,
  ctx: ToolRuntimeContext,
): ReviewToolDef {
  const snapshotDir = resolve(ctx.snapshotDir);
  const baseDir = join(snapshotDir, 'base');
  const headDir = join(snapshotDir, 'head');
  const outputWorkDir = resolve(ctx.outputWorkDir);
  const hostPaths = [snapshotDir, outputWorkDir];
  const maxOutputChars = ctx.maxOutputChars ?? DEFAULT_MAX_OUTPUT_CHARS;
  const degradation = ctx.degradation ?? new MonotonicDegradationTracker();

  const wrapped: ReviewToolDef & { [WRAPPED_SYMBOL]?: true } = {
    name: toolDef.name,
    description: toolDef.description,
    parameters: toolDef.parameters,
    strict: toolDef.strict,
    execute: async (rawArgs, execCtx) => {
      // 1. Zod argument validation
      const parsed = toolDef.inputSchema.safeParse(rawArgs);
      if (!parsed.success) {
        return {
          ok: false,
          error: {
            code: 'INVALID_TOOL_ARGUMENTS',
            message: redactSensitiveText(parsed.error.message, hostPaths),
            retryable: true,
          },
        } satisfies ToolStructuredError;
      }

      // 2. realpath path & symlink boundary check
      if (toolDef.resolvePaths) {
        const targets = toolDef.resolvePaths(parsed.data);
        for (const target of targets) {
          const check = resolveSnapshotPathSafe(snapshotDir, target.side, target.relativePath, {
            allowMissing: target.allowMissing,
          });
          if (!check.ok) {
            return {
              ok: false,
              error: {
                code: 'PATH_OUT_OF_BOUNDS',
                message: redactSensitiveText(check.message, hostPaths),
                retryable: false,
              },
            } satisfies ToolStructuredError;
          }
        }
      }

      // 3. AbortSignal & per-tool hard timeout
      if (execCtx.signal.aborted) {
        return {
          ok: false,
          error: {
            code: 'TOOL_ABORTED',
            message: 'Tool execution aborted by caller signal',
            retryable: false,
          },
        } satisfies ToolStructuredError;
      }

      const timeoutMs = toolDef.timeoutMs ?? ctx.defaultTimeoutMs ?? DEFAULT_TOOL_TIMEOUT_MS;
      const timeoutController = new AbortController();
      const timer = setTimeout(() => timeoutController.abort('tool_timeout'), timeoutMs);
      timer.unref?.();
      const combinedSignal = AbortSignal.any([execCtx.signal, timeoutController.signal]);

      let output: RawToolHandlerOutput;
      try {
        // 4. Actual read-only execution
        output = await toolDef.handler(parsed.data, {
          ...execCtx,
          signal: combinedSignal,
          snapshotDir,
          baseDir,
          headDir,
          ledger: ctx.ledger,
          degradation,
        });
      } catch (error) {
        if (timeoutController.signal.aborted) {
          degradation.latch(toolDef.name, execCtx.toolCallId);
          return {
            ok: false,
            error: {
              code: 'TOOL_TIMEOUT',
              message: `Tool ${toolDef.name} exceeded ${timeoutMs}ms hard timeout`,
              retryable: true,
            },
          } satisfies ToolStructuredError;
        }
        if (execCtx.signal.aborted) {
          return {
            ok: false,
            error: {
              code: 'TOOL_ABORTED',
              message: 'Tool execution aborted',
              retryable: false,
            },
          } satisfies ToolStructuredError;
        }
        return {
          ok: false,
          error: {
            code: 'TOOL_EXECUTION_ERROR',
            message: redactSensitiveText(error instanceof Error ? error.message : String(error), hostPaths),
            retryable: true,
          },
        } satisfies ToolStructuredError;
      } finally {
        clearTimeout(timer);
      }

      if (output.kind === 'error') {
        const degraded =
          output.truncated === true || output.complete === false
            ? degradation.apply(toolDef.name, execCtx.toolCallId, Boolean(output.truncated), Boolean(output.complete))
            : undefined;
        const safeExtra = output.extra
          ? (JSON.parse(redactSensitiveText(JSON.stringify(output.extra), hostPaths)) as Record<string, unknown>)
          : undefined;
        return {
          ok: false,
          error: {
            code: output.code,
            message: redactSensitiveText(output.message, hostPaths),
            retryable: output.retryable,
          },
          ...(degraded ? { truncated: degraded.truncated, complete: degraded.complete } : {}),
          ...(safeExtra ?? {}),
        };
      }

      if (output.kind === 'closure') {
        const serialized = redactSensitiveText(JSON.stringify(output.payload), hostPaths);
        return JSON.parse(serialized) as Record<string, unknown>;
      }

      // 5. Hash ORIGINAL uncropped full content BEFORE PM-223 cropping!
      const originalRawContent = output.rawContent;
      const contentHash = sha256Hex(originalRawContent);
      const evidenceId = ctx.ledger.computeVirtualEvidenceId({
        source: output.source,
        revision: output.revision,
        path: output.path,
        side: output.side,
        lineRange: output.lineRange,
        contentHash,
      });

      // 6. PM-223 hard cap cropping (head 30% + tail 70%) + 64MB quota relative artifactSliceRef spill
      const cropped = cropHeadTail(originalRawContent, maxOutputChars);
      let artifactSliceRef: string | undefined;
      if (cropped.cropped) {
        artifactSliceRef = ctx.ledger.writeArtifactSlice(evidenceId, originalRawContent);
      }

      // 7. PM-228 monotonic degradation per (tool, callId)
      const rawTruncated = Boolean(output.truncated) || cropped.cropped;
      const rawComplete = output.complete !== undefined ? output.complete && !cropped.cropped : !rawTruncated;
      const finalState = degradation.apply(toolDef.name, execCtx.toolCallId, rawTruncated, rawComplete);

      // 8. Sensitive pattern & host-path redaction on model-facing output
      const safeContent = redactSensitiveText(cropped.text, hostPaths);

      // 9. Register in EvidenceLedger (with original contentHash and relative artifactSliceRef)
      const deliveredInRequestId = ctx.getCurrentRequestId?.();
      const { isNew } = ctx.ledger.recordEvidence(
        {
          id: evidenceId,
          source: output.source,
          revision: output.revision,
          path: output.path,
          side: output.side,
          lineRange: output.lineRange,
          byteRange: output.byteRange,
          contentHash,
          truncated: finalState.truncated,
          complete: finalState.complete,
          deliveredInRequestId,
          artifactSliceRef,
          relatedRangeIds: output.relatedRangeIds ?? [],
        },
        { delivered: true, rawContent: originalRawContent },
      );

      for (const interval of output.coverageIntervals ?? []) {
        ctx.ledger.recordCoverageInterval(
          interval.rangeId,
          { side: interval.side, from: interval.from, to: interval.to },
          evidenceId,
          finalState.truncated ? 'output_truncated' : undefined,
        );
      }
      if (!output.coverageIntervals?.length && output.relatedRangeIds?.length) {
        for (const rangeId of output.relatedRangeIds) {
          ctx.ledger.recordRangeEvidence(
            rangeId,
            evidenceId,
            finalState.truncated ? 'output_truncated' : undefined,
          );
        }
      }

      // 10. Return unified EvidenceEnvelope (PM-283: ONLY virtual evidenceId, zero host paths)
      const safeMeta = output.meta
        ? (JSON.parse(redactSensitiveText(JSON.stringify(output.meta), hostPaths)) as Record<string, unknown>)
        : undefined;

      const envelope: EvidenceEnvelope = {
        ok: true,
        evidenceId,
        source: output.source,
        ...(output.path !== undefined ? { path: output.path } : {}),
        ...(output.side !== undefined ? { side: output.side } : {}),
        ...(output.lineRange !== undefined ? { lineRange: output.lineRange } : {}),
        content: safeContent,
        truncated: finalState.truncated,
        complete: finalState.complete,
        ...(output.nextCursor !== undefined ? { nextCursor: output.nextCursor } : {}),
        hasNewEvidence: isNew,
        ...(safeMeta ? { meta: safeMeta } : {}),
      };

      return envelope;
    },
  };

  Object.defineProperty(wrapped, WRAPPED_SYMBOL, {
    value: true,
    enumerable: false,
    configurable: false,
    writable: false,
  });
  WRAPPED_TOOLS.add(wrapped);
  return wrapped;
}

/**
 * Runtime assertion verifying 100% of registered tools came through `registerWrappedTool`.
 */
export function assertAllToolsWrapped(tools: readonly ReviewToolDef[]): void {
  if (!Array.isArray(tools) || tools.length === 0) {
    throw new Error('assertAllToolsWrapped requires at least one registered tool');
  }
  const unwrapped: string[] = [];
  for (const tool of tools) {
    const marked = (tool as ReviewToolDef & { [WRAPPED_SYMBOL]?: unknown })[WRAPPED_SYMBOL] === true;
    if (!WRAPPED_TOOLS.has(tool) || !marked) {
      unwrapped.push(tool?.name ?? '<unknown>');
    }
  }
  if (unwrapped.length > 0) {
    throw new Error(`Unwrapped tools detected (violates PM-211): ${unwrapped.join(', ')}`);
  }
}
