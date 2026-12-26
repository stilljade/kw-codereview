import { createHash } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import OpenAI from 'openai';
import type {
  BudgetPolicy,
  KernelExecutionStatus,
  RawUsage,
  UsageLedger,
} from '../../contracts/index.js';
import type { TOOL_NAMES } from '../../gateway/whitelist.js';
import {
  canonicalizeAndEstimateMessages,
  stripPriorTurnReasoningContent,
  type ReviewMessage,
  type ReviewTool,
  type ToolCall,
} from './messages.js';
import { loadPriceTable, priceUsage, readUpstreamUsage, type PriceTable } from './pricing.js';
import { normalizeToolSchema, ReviewSubmissionSchema, type ReviewSubmission } from './schema.js';
import { createUdsFetch } from './uds-fetch.js';

export type AllowedToolName = (typeof TOOL_NAMES)[number];

export interface ToolStructuredError {
  ok: false;
  error: {
    code: string;
    message: string;
    retryable: boolean;
  };
}

export interface RuntimeThrottleHint {
  budgetLevel: 'conserve' | 'finish_now';
  warning?: string;
}

export interface ReviewToolExecutionContext {
  toolCallId: string;
  turnIndex: number;
  signal: AbortSignal;
}

export interface ReviewToolDef {
  name: AllowedToolName;
  description?: string;
  parameters?: Record<string, unknown>;
  strict?: boolean | null;
  execute?: (args: Record<string, unknown>, ctx: ReviewToolExecutionContext) => unknown | Promise<unknown>;
}

export type SubmissionValidationResult =
  | { ok: true }
  | { ok: false; message: string; code?: string; retryable?: boolean };

export interface ReviewRunnerOptions {
  gatewaySocket: string;
  taskToken: string;
  model?: string;
  baseURL?: string;
  messages: readonly ReviewMessage[];
  tools: readonly ReviewToolDef[];
  budget: BudgetPolicy;
  priceTable?: PriceTable | string;
  reasoningEffort?: 'low' | 'medium' | 'high' | 'max';
  thinking?: { type: 'enabled' | 'disabled' };
  maxTokens?: number;
  stripPriorTurnReasoning?: boolean;
  maxSubmitRejections?: number;
  stagnationThreshold?: number;
  heartbeatIntervalMs?: number;
  retryBaseDelayMs?: number;
  largeContextNoRetryTokens?: number;
  signal?: AbortSignal;
  clock?: () => Date;
  fetch?: typeof fetch;
  onHeartbeat?: (info: {
    elapsedMs: number;
    requestCount: number;
    phase: 'waiting_first_byte' | 'streaming';
  }) => void;
  validateSubmission?: (
    submission: ReviewSubmission,
  ) => SubmissionValidationResult | Promise<SubmissionValidationResult>;
}

export interface ReviewRunnerResult {
  executionStatus: KernelExecutionStatus;
  terminationReason: string;
  submission?: ReviewSubmission;
  messages: ReviewMessage[];
  usage: UsageLedger;
  requestIds: string[];
  protocolRepairCount: number;
  toolCallCount: number;
}

class RunnerAbortError extends Error {
  constructor(
    readonly code: 'first_byte_timeout' | 'stream_idle_timeout' | 'wall_clock_timeout' | 'aborted',
  ) {
    super(code);
    this.name = 'RunnerAbortError';
  }
}

const DEFAULT_SUBMIT_PARAMETERS: Record<string, unknown> = {
  type: 'object',
  properties: {
    findings: { type: 'array' },
    riskClosures: { type: 'array' },
    unresolvedQuestions: { type: 'array', items: { type: 'string' } },
    limitations: { type: 'array', items: { type: 'string' } },
  },
  required: ['findings'],
};

const CONNECT_ERROR_CODES = new Set([
  'ECONNREFUSED',
  'ENOENT',
  'ENOTFOUND',
  'EAI_AGAIN',
  'ENETUNREACH',
  'EHOSTUNREACH',
  'UND_ERR_CONNECT_TIMEOUT',
]);

function stableStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(',')}]`;
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${stableStringify(record[key])}`).join(',')}}`;
}

function sha256Hex(text: string): string {
  return createHash('sha256').update(text).digest('hex');
}

function isConnectError(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  const code = (error as NodeJS.ErrnoException).code;
  if (code && CONNECT_ERROR_CODES.has(code)) return true;
  return error.cause !== undefined && isConnectError(error.cause);
}

function extractHeader(error: unknown, headerName: string): string | undefined {
  const headers = (error as { headers?: { get?: (name: string) => string | null } | Record<string, string> } | null)
    ?.headers;
  if (!headers) return undefined;
  if (typeof (headers as { get?: unknown }).get === 'function') {
    return (headers as { get: (name: string) => string | null }).get(headerName) ?? undefined;
  }
  const record = headers as Record<string, string>;
  const found = Object.keys(record).find((k) => k.toLowerCase() === headerName.toLowerCase());
  return found ? record[found] : undefined;
}

function extractStatus(error: unknown): number | undefined {
  const status = (error as { status?: unknown } | null)?.status;
  return typeof status === 'number' ? status : undefined;
}

function extractGatewayReason(error: unknown): string | undefined {
  const errObj = error as { error?: unknown; message?: string } | null;
  if (errObj?.error && typeof errObj.error === 'object') {
    const inner = (errObj.error as { error?: unknown; message?: unknown }).error ??
      (errObj.error as { message?: unknown }).message;
    if (typeof inner === 'string') return inner;
  }
  if (typeof errObj?.error === 'string') return errObj.error;
  if (typeof errObj?.message === 'string') {
    for (const token of [
      'first_byte_timeout',
      'stream_idle_timeout',
      'wall_clock_timeout',
      'lease_fenced',
      'lease_revoked',
      'daily_budget_blocked',
      'run_budget_blocked',
      'run_reserve_budget_protected',
      'invalid_chat_request',
    ]) {
      if (errObj.message.includes(token)) return token;
    }
  }
  return undefined;
}

function parseRetryAfterMs(headerValue: string | undefined, now: Date, fallbackMs: number): number {
  if (!headerValue) return fallbackMs;
  const seconds = Number(headerValue);
  if (Number.isFinite(seconds) && seconds >= 0) return Math.min(30_000, Math.ceil(seconds * 1_000));
  const parsedDate = Date.parse(headerValue);
  if (Number.isFinite(parsedDate)) return Math.min(30_000, Math.max(0, parsedDate - +now));
  return fallbackMs;
}

function sanitizeOutboundMessage(message: ReviewMessage): ReviewMessage {
  if (message.role === 'system' || message.role === 'user') {
    const clean: ReviewMessage = { role: message.role, content: message.content ?? '' };
    if (message.name !== undefined) clean.name = message.name;
    return clean;
  }
  if (message.role === 'tool') {
    return {
      role: 'tool',
      content: message.content ?? '',
      tool_call_id: message.tool_call_id ?? '',
    };
  }
  const clean: ReviewMessage = { role: 'assistant' };
  if (message.content !== undefined) clean.content = message.content;
  if (message.name !== undefined) clean.name = message.name;
  if (message.reasoning_content !== undefined) clean.reasoning_content = message.reasoning_content;
  if (message.tool_calls && message.tool_calls.length > 0) {
    clean.tool_calls = message.tool_calls.map((tc) => ({
      id: tc.id,
      type: 'function',
      function: { name: tc.function.name, arguments: tc.function.arguments },
    }));
  }
  return clean;
}

function serializeToolPayload(rawPayload: unknown, runtime?: RuntimeThrottleHint): {
  serialized: string;
  baseHash: string;
} {
  let baseObject: Record<string, unknown>;
  if (rawPayload !== null && typeof rawPayload === 'object' && !Array.isArray(rawPayload)) {
    baseObject = { ...(rawPayload as Record<string, unknown>) };
  } else if (typeof rawPayload === 'string') {
    try {
      const parsed = JSON.parse(rawPayload) as unknown;
      if (parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)) {
        baseObject = { ...(parsed as Record<string, unknown>) };
      } else {
        baseObject = { result: rawPayload };
      }
    } catch {
      baseObject = { result: rawPayload };
    }
  } else {
    baseObject = { result: rawPayload ?? null };
  }

  const baseHash = sha256Hex(stableStringify(baseObject));
  if (runtime) {
    baseObject = { ...baseObject, _runtime: runtime };
  }
  return { serialized: JSON.stringify(baseObject), baseHash };
}

function detectNewEvidence(rawPayload: unknown, seenEvidenceIds: Set<string>): boolean {
  if (!rawPayload || typeof rawPayload !== 'object' || Array.isArray(rawPayload)) return false;
  const record = rawPayload as Record<string, unknown>;
  if (typeof record.hasNewEvidence === 'boolean') {
    if (typeof record.evidenceId === 'string') seenEvidenceIds.add(record.evidenceId);
    if (Array.isArray(record.evidenceIds)) {
      for (const item of record.evidenceIds) if (typeof item === 'string') seenEvidenceIds.add(item);
    }
    return record.hasNewEvidence;
  }
  let added = false;
  if (typeof record.evidenceId === 'string' && !seenEvidenceIds.has(record.evidenceId)) {
    seenEvidenceIds.add(record.evidenceId);
    added = true;
  }
  if (Array.isArray(record.evidenceIds)) {
    for (const item of record.evidenceIds) {
      if (typeof item === 'string' && !seenEvidenceIds.has(item)) {
        seenEvidenceIds.add(item);
        added = true;
      }
    }
  }
  return added;
}

export async function runReviewLoop(options: ReviewRunnerOptions): Promise<ReviewRunnerResult> {
  const clock = options.clock ?? (() => new Date());
  const model = options.model ?? 'deepseek-flash';
  const table = typeof options.priceTable === 'object' && options.priceTable !== null
    ? options.priceTable
    : loadPriceTable(options.priceTable);
  const budget = options.budget;
  const stripPrior = options.stripPriorTurnReasoning !== false;
  const maxSubmitRejections = options.maxSubmitRejections ?? 2;
  const stagnationThreshold = options.stagnationThreshold ?? 3;
  const heartbeatIntervalMs = options.heartbeatIntervalMs ?? 10_000;
  const retryBaseDelayMs = options.retryBaseDelayMs ?? 200;
  const largeContextLimit = options.largeContextNoRetryTokens ?? 32_000;

  const toolMap = new Map<AllowedToolName, ReviewToolDef>();
  const normalizedTools: ReviewTool[] = [];
  for (const def of options.tools) {
    toolMap.set(def.name, def);
    const rawParams = def.parameters ?? (def.name === 'submit_review' ? DEFAULT_SUBMIT_PARAMETERS : undefined);
    const normalizedParams = rawParams !== undefined ? normalizeToolSchema(rawParams) : undefined;
    const fnSpec: ReviewTool['function'] = { name: def.name };
    if (def.description !== undefined) fnSpec.description = def.description;
    if (normalizedParams !== undefined) fnSpec.parameters = normalizedParams;
    if (def.strict !== undefined) fnSpec.strict = def.strict;
    normalizedTools.push({ type: 'function', function: fnSpec });
  }

  const client = new OpenAI({
    apiKey: options.taskToken,
    baseURL: options.baseURL ?? 'http://kwcr-gateway.local/v1',
    maxRetries: 0,
    fetch: options.fetch ?? createUdsFetch(options.gatewaySocket),
  });

  const initialPricing = priceUsage({ promptTokens: 0, cacheHitTokens: 0, cacheMissTokens: 0, completionTokens: 0 }, table, clock());
  const usage: UsageLedger = {
    lastContextTokens: 0,
    cumulativeUsage: {
      requestCount: 0,
      failedOrCanceledRequests: 0,
      unknownBillingRequests: 0,
      promptTokensTotal: 0,
      cacheHitTokensTotal: 0,
      cacheMissTokensTotal: 0,
      completionTokensTotal: 0,
      estimatedCostUsd: 0,
      hasUnreconciledCost: false,
    },
    pricingSnapshotVersion: initialPricing.version,
  };

  let conversation: ReviewMessage[] = options.messages.map(sanitizeOutboundMessage);
  const seenToolCallIds = new Set<string>();
  for (const msg of conversation) {
    for (const tc of msg.tool_calls ?? []) {
      if (tc.id) seenToolCallIds.add(tc.id);
    }
  }

  const seenEvidenceIds = new Set<string>();
  const seenToolSignatures = new Set<string>();
  let consecutiveSignatureStreaks = new Map<string, number>();
  let stagnationWarned = false;

  const submitTool = normalizedTools.find((t) => t.function.name === 'submit_review');
  const hasSubmitTool = submitTool !== undefined;
  let finalReserveMode = false;

  const requestIds: string[] = [];
  let protocolRepairCount = 0;
  let toolCallCount = 0;
  let submitRejections = 0;
  let finalizationNudgeSent = false;
  let hasAnyModelProgress = false;

  const startedMono = performance.now();
  const wallDeadlineMono = startedMono + budget.maxWallClockMs;
  const wallController = new AbortController();
  const wallTimer = setTimeout(
    () => wallController.abort(new RunnerAbortError('wall_clock_timeout')),
    budget.maxWallClockMs,
  );
  wallTimer.unref?.();

  const degradedStatus = (): KernelExecutionStatus =>
    toolCallCount > 0 || hasAnyModelProgress ? 'partial' : 'failed';

  const recordAttemptUsage = (rawUsage: RawUsage | undefined, succeeded: boolean, estimatedInput: number) => {
    const now = clock();
    const effectiveUsage: RawUsage = rawUsage ?? { unknownBilling: true };
    const priced = priceUsage(effectiveUsage, table, now);
    usage.pricingSnapshotVersion = priced.version;

    usage.cumulativeUsage.requestCount += 1;
    if (!succeeded) {
      usage.cumulativeUsage.failedOrCanceledRequests += 1;
    }
    usage.cumulativeUsage.promptTokensTotal += effectiveUsage.promptTokens ?? 0;
    usage.cumulativeUsage.cacheHitTokensTotal += effectiveUsage.cacheHitTokens ?? 0;
    usage.cumulativeUsage.cacheMissTokensTotal += effectiveUsage.cacheMissTokens ?? 0;
    usage.cumulativeUsage.completionTokensTotal += effectiveUsage.completionTokens ?? 0;
    if (priced.costUsd !== undefined) {
      usage.cumulativeUsage.estimatedCostUsd += priced.costUsd;
    }
    if (priced.unknownBilling || !succeeded) {
      usage.cumulativeUsage.unknownBillingRequests += 1;
      usage.cumulativeUsage.hasUnreconciledCost = true;
    } else if (priced.hasUnreconciledCost) {
      usage.cumulativeUsage.hasUnreconciledCost = true;
    }

    if (succeeded) {
      if (effectiveUsage.promptTokens !== undefined) {
        usage.lastContextTokens = effectiveUsage.promptTokens;
      } else if (
        effectiveUsage.cacheHitTokens !== undefined &&
        effectiveUsage.cacheMissTokens !== undefined
      ) {
        usage.lastContextTokens = effectiveUsage.cacheHitTokens + effectiveUsage.cacheMissTokens;
      } else if (usage.lastContextTokens === 0) {
        usage.lastContextTokens = estimatedInput;
      }
    }
  };

  try {
    let turnIndex = 0;
    for (;;) {
      turnIndex += 1;
      if (options.signal?.aborted) {
        return {
          executionStatus: 'canceled',
          terminationReason: 'aborted',
          messages: conversation,
          usage,
          requestIds,
          protocolRepairCount,
          toolCallCount,
        };
      }
      if (wallController.signal.aborted || performance.now() >= wallDeadlineMono) {
        return {
          executionStatus: degradedStatus(),
          terminationReason: 'wall_clock_timeout',
          messages: conversation,
          usage,
          requestIds,
          protocolRepairCount,
          toolCallCount,
        };
      }

      if (stripPrior) {
        conversation = stripPriorTurnReasoningContent(conversation).map(sanitizeOutboundMessage);
      }
      let activeTools = finalReserveMode && submitTool ? [submitTool] : normalizedTools;
      let canonical = canonicalizeAndEstimateMessages(conversation, activeTools);
      protocolRepairCount += canonical.protocolRepairCount;
      conversation = canonical.messages.map(sanitizeOutboundMessage);
      let estimatedInputTokens = canonical.estimatedTokens;

      if (conversation.length === 0) {
        return {
          executionStatus: 'failed',
          terminationReason: 'empty_chat_context',
          messages: conversation,
          usage,
          requestIds,
          protocolRepairCount,
          toolCallCount,
        };
      }

      const remainingRequests = budget.maxRequests - usage.cumulativeUsage.requestCount;
      let remainingInput = budget.maxInputTokens - (usage.cumulativeUsage.promptTokensTotal + estimatedInputTokens);
      const remainingOutputTokens = budget.maxOutputTokens - usage.cumulativeUsage.completionTokensTotal;

      // Check local run budgets prior to issuing a request.
      if (remainingRequests <= 0) {
        return {
          executionStatus: degradedStatus(),
          terminationReason: 'max_requests_exceeded',
          messages: conversation,
          usage,
          requestIds,
          protocolRepairCount,
          toolCallCount,
        };
      }
      if (remainingInput < 0) {
        return {
          executionStatus: degradedStatus(),
          terminationReason: 'max_input_tokens_exceeded',
          messages: conversation,
          usage,
          requestIds,
          protocolRepairCount,
          toolCallCount,
        };
      }
      if (remainingOutputTokens <= 0) {
        return {
          executionStatus: degradedStatus(),
          terminationReason: 'max_output_tokens_exceeded',
          messages: conversation,
          usage,
          requestIds,
          protocolRepairCount,
          toolCallCount,
        };
      }
      if (budget.maxCostUsd > 0 && usage.cumulativeUsage.estimatedCostUsd >= budget.maxCostUsd) {
        return {
          executionStatus: degradedStatus(),
          terminationReason: 'max_cost_exceeded',
          messages: conversation,
          usage,
          requestIds,
          protocolRepairCount,
          toolCallCount,
        };
      }

      if (
        !finalReserveMode &&
        hasSubmitTool &&
        (remainingRequests <= budget.reserveFinalRequests ||
          remainingInput <= budget.reserveFinalInputTokens ||
          remainingOutputTokens <= budget.reserveFinalOutputTokens)
      ) {
        finalReserveMode = true;
        activeTools = [submitTool!];
        conversation.push({
          role: 'user',
          content:
            'Exploration budget exhausted; only final reserve budget remains. Call submit_review exclusively now with your verified findings and limitations.',
        });
        if (stripPrior) {
          conversation = stripPriorTurnReasoningContent(conversation).map(sanitizeOutboundMessage);
        }
        canonical = canonicalizeAndEstimateMessages(conversation, activeTools);
        conversation = canonical.messages.map(sanitizeOutboundMessage);
        estimatedInputTokens = canonical.estimatedTokens;
        remainingInput = budget.maxInputTokens - (usage.cumulativeUsage.promptTokensTotal + estimatedInputTokens);
        if (remainingInput < 0) {
          return {
            executionStatus: degradedStatus(),
            terminationReason: 'max_input_tokens_exceeded',
            messages: conversation,
            usage,
            requestIds,
            protocolRepairCount,
            toolCallCount,
          };
        }
      }

      const activeToolNames = new Set(activeTools.map((t) => t.function.name));

      const outboundPayload: Record<string, unknown> = {
        model,
        messages: conversation,
        stream: true,
      };
      if (activeTools.length > 0) outboundPayload.tools = activeTools;
      if (options.maxTokens !== undefined) {
        outboundPayload.max_tokens = Math.min(options.maxTokens, remainingOutputTokens);
      }
      if (options.reasoningEffort !== undefined) outboundPayload.reasoning_effort = options.reasoningEffort;
      if (options.thinking !== undefined) outboundPayload.thinking = options.thinking;

      // Single turn execution with bounded retry on safe connect errors / 429.
      let retryAttempt = 0;
      let assistantContent = '';
      let hasAssistantContent = false;
      let assistantReasoning = '';
      let hasAssistantReasoning = false;
      let sortedToolCalls: ToolCall[] = [];

      for (;;) {
        const remainingWallMs = wallDeadlineMono - performance.now();
        if (remainingWallMs <= 0 || wallController.signal.aborted) {
          return {
            executionStatus: degradedStatus(),
            terminationReason: 'wall_clock_timeout',
            messages: conversation,
            usage,
            requestIds,
            protocolRepairCount,
            toolCallCount,
          };
        }
        if (options.signal?.aborted) {
          return {
            executionStatus: 'canceled',
            terminationReason: 'aborted',
            messages: conversation,
            usage,
            requestIds,
            protocolRepairCount,
            toolCallCount,
          };
        }

        const reqController = new AbortController();
        let receivedFirstByte = false;
        let chunkUsage: RawUsage | undefined;
        let finishReason: string | null = null;

        const onExternalAbort = () => reqController.abort(new RunnerAbortError('aborted'));
        const onWallAbort = () => reqController.abort(new RunnerAbortError('wall_clock_timeout'));
        options.signal?.addEventListener('abort', onExternalAbort, { once: true });
        wallController.signal.addEventListener('abort', onWallAbort, { once: true });

        let firstByteTimer: ReturnType<typeof setTimeout> | undefined = setTimeout(
          () => reqController.abort(new RunnerAbortError('first_byte_timeout')),
          budget.firstByteTimeoutMs,
        );
        firstByteTimer.unref?.();
        let streamIdleTimer: ReturnType<typeof setTimeout> | undefined;

        const refreshStreamIdle = () => {
          if (firstByteTimer !== undefined) {
            clearTimeout(firstByteTimer);
            firstByteTimer = undefined;
          }
          if (streamIdleTimer !== undefined) clearTimeout(streamIdleTimer);
          streamIdleTimer = setTimeout(
            () => reqController.abort(new RunnerAbortError('stream_idle_timeout')),
            budget.streamIdleTimeoutMs,
          );
          streamIdleTimer.unref?.();
        };

        const heartbeatTimer = options.onHeartbeat
          ? setInterval(() => {
              options.onHeartbeat?.({
                elapsedMs: Math.round(performance.now() - startedMono),
                requestCount: usage.cumulativeUsage.requestCount + 1,
                phase: receivedFirstByte ? 'streaming' : 'waiting_first_byte',
              });
            }, heartbeatIntervalMs)
          : undefined;
        heartbeatTimer?.unref?.();

        let contentBuf = '';
        let sawContent = false;
        let reasoningBuf = '';
        let sawReasoning = false;
        const callsByIndex = new Map<number, { id: string; name: string; arguments: string }>();

        try {
          const { data: stream, response } = await client.chat.completions
            .create(
              outboundPayload as unknown as OpenAI.ChatCompletionCreateParamsStreaming,
              { signal: reqController.signal },
            )
            .withResponse();

          const reqId = response.headers.get('x-kwcr-request-id');
          if (reqId) requestIds.push(reqId);

          for await (const chunk of stream) {
            receivedFirstByte = true;
            refreshStreamIdle();

            if (typeof chunk.model === 'string' && chunk.model.length > 0) {
              usage.observedModelVersion = chunk.model;
            }
            const parsedUsage = readUpstreamUsage(chunk);
            if (parsedUsage) chunkUsage = parsedUsage;

            for (const choice of chunk.choices ?? []) {
              if (choice.finish_reason) finishReason = choice.finish_reason;
              const delta = choice.delta as unknown as Record<string, unknown> | undefined;
              if (!delta) continue;

              if (typeof delta.reasoning_content === 'string') {
                sawReasoning = true;
                reasoningBuf += delta.reasoning_content;
              }
              if (typeof delta.content === 'string') {
                sawContent = true;
                contentBuf += delta.content;
              }
              if (Array.isArray(delta.tool_calls)) {
                for (const rawTc of delta.tool_calls as Record<string, unknown>[]) {
                  const idx = typeof rawTc.index === 'number' && Number.isInteger(rawTc.index) && rawTc.index >= 0
                    ? rawTc.index
                    : 0;
                  let acc = callsByIndex.get(idx);
                  if (!acc) {
                    acc = { id: '', name: '', arguments: '' };
                    callsByIndex.set(idx, acc);
                  }
                  if (typeof rawTc.id === 'string' && rawTc.id.length > 0 && !acc.id) {
                    acc.id = rawTc.id;
                  }
                  const fn = rawTc.function as Record<string, unknown> | undefined;
                  if (fn) {
                    if (typeof fn.name === 'string') acc.name += fn.name;
                    if (typeof fn.arguments === 'string') acc.arguments += fn.arguments;
                  }
                }
              }
            }
          }

          if (!finishReason) {
            throw new Error('upstream_incomplete');
          }

          recordAttemptUsage(chunkUsage, true, estimatedInputTokens);

          assistantContent = contentBuf;
          hasAssistantContent = sawContent;
          assistantReasoning = reasoningBuf;
          hasAssistantReasoning = sawReasoning;
          sortedToolCalls = [...callsByIndex.entries()]
            .sort((a, b) => a[0] - b[0])
            .map(([idx, item]) => ({
              id: item.id || `missing_id_${turnIndex}_${idx}`,
              type: 'function' as const,
              function: {
                name: item.name,
                arguments: item.arguments,
              },
            }));
          break;
        } catch (err) {
          const errReqId = extractHeader(err, 'x-kwcr-request-id');
          if (errReqId && !requestIds.includes(errReqId)) requestIds.push(errReqId);

          recordAttemptUsage(chunkUsage, false, estimatedInputTokens);

          const abortReason = reqController.signal.aborted ? reqController.signal.reason : err;
          if (options.signal?.aborted || (abortReason instanceof RunnerAbortError && abortReason.code === 'aborted')) {
            return {
              executionStatus: 'canceled',
              terminationReason: 'aborted',
              messages: conversation,
              usage,
              requestIds,
              protocolRepairCount,
              toolCallCount,
            };
          }

          const gatewayReason = extractGatewayReason(err);
          if (gatewayReason === 'lease_fenced' || gatewayReason === 'lease_revoked') {
            return {
              executionStatus: 'canceled',
              terminationReason: gatewayReason,
              messages: conversation,
              usage,
              requestIds,
              protocolRepairCount,
              toolCallCount,
            };
          }

          if (abortReason instanceof RunnerAbortError) {
            return {
              executionStatus: degradedStatus(),
              terminationReason: abortReason.code,
              messages: conversation,
              usage,
              requestIds,
              protocolRepairCount,
              toolCallCount,
            };
          }

          if (
            gatewayReason === 'first_byte_timeout' ||
            gatewayReason === 'stream_idle_timeout' ||
            gatewayReason === 'wall_clock_timeout'
          ) {
            return {
              executionStatus: degradedStatus(),
              terminationReason: gatewayReason,
              messages: conversation,
              usage,
              requestIds,
              protocolRepairCount,
              toolCallCount,
            };
          }

          const status = extractStatus(err);
          if (status === 409 || status === 400 || status === 401) {
            return {
              executionStatus: gatewayReason === 'lease_fenced' ? 'canceled' : degradedStatus(),
              terminationReason: gatewayReason ?? `gateway_http_${status}`,
              messages: conversation,
              usage,
              requestIds,
              protocolRepairCount,
              toolCallCount,
            };
          }

          const safeRetryHeader = extractHeader(err, 'x-kwcr-safe-retry');
          const retryableConnect = safeRetryHeader === 'connect' || isConnectError(err);
          const retryable429 = status === 429;
          const retryRequestCap =
            !finalReserveMode && hasSubmitTool
              ? budget.maxRequests - budget.reserveFinalRequests
              : budget.maxRequests;
          const canRetry =
            !receivedFirstByte &&
            estimatedInputTokens <= largeContextLimit &&
            retryAttempt < budget.maxApiRetries &&
            usage.cumulativeUsage.requestCount < retryRequestCap &&
            (retryableConnect || retryable429);

          if (!canRetry) {
            return {
              executionStatus: degradedStatus(),
              terminationReason:
                estimatedInputTokens > largeContextLimit && (retryableConnect || retryable429)
                  ? 'large_context_retry_forbidden'
                  : gatewayReason ?? (status ? `upstream_http_${status}` : 'upstream_request_failed'),
              messages: conversation,
              usage,
              requestIds,
              protocolRepairCount,
              toolCallCount,
            };
          }

          const expDelay = Math.min(30_000, retryBaseDelayMs * 2 ** retryAttempt);
          const waitMs = retryable429
            ? parseRetryAfterMs(extractHeader(err, 'retry-after'), clock(), expDelay)
            : expDelay;
          retryAttempt += 1;

          const leftWallMs = wallDeadlineMono - performance.now();
          if (waitMs >= leftWallMs) {
            return {
              executionStatus: degradedStatus(),
              terminationReason: 'wall_clock_timeout',
              messages: conversation,
              usage,
              requestIds,
              protocolRepairCount,
              toolCallCount,
            };
          }
          if (waitMs > 0) {
            try {
              await sleep(waitMs, undefined, { signal: AbortSignal.any([
                wallController.signal,
                ...(options.signal ? [options.signal] : []),
              ]) });
            } catch {
              return {
                executionStatus: options.signal?.aborted ? 'canceled' : degradedStatus(),
                terminationReason: options.signal?.aborted ? 'aborted' : 'wall_clock_timeout',
                messages: conversation,
                usage,
                requestIds,
                protocolRepairCount,
                toolCallCount,
              };
            }
          }
        } finally {
          if (firstByteTimer !== undefined) clearTimeout(firstByteTimer);
          if (streamIdleTimer !== undefined) clearTimeout(streamIdleTimer);
          if (heartbeatTimer !== undefined) clearInterval(heartbeatTimer);
          options.signal?.removeEventListener('abort', onExternalAbort);
          wallController.signal.removeEventListener('abort', onWallAbort);
        }
      }

      // Build and append the assistant message while preserving intra-turn reasoning_content byte-for-byte.
      if (assistantContent.trim().length > 0) hasAnyModelProgress = true;
      const assistantMessage: ReviewMessage = { role: 'assistant' };
      if (hasAssistantContent || sortedToolCalls.length > 0) {
        assistantMessage.content = hasAssistantContent ? assistantContent : '';
      }
      if (hasAssistantReasoning) {
        assistantMessage.reasoning_content = assistantReasoning;
      }
      if (sortedToolCalls.length > 0) {
        assistantMessage.tool_calls = sortedToolCalls;
      }

      // Case 1: No tool_calls returned (plain text, empty, or thinking-only turn).
      if (sortedToolCalls.length === 0) {
        if (assistantContent.trim().length > 0 || hasAssistantReasoning) {
          conversation.push(assistantMessage);
        }
        const nextRemainingRequests = budget.maxRequests - usage.cumulativeUsage.requestCount;
        const canSendFinalNudge =
          !finalizationNudgeSent &&
          nextRemainingRequests > 0 &&
          budget.maxOutputTokens - usage.cumulativeUsage.completionTokensTotal > 0 &&
          (budget.maxCostUsd === 0 || usage.cumulativeUsage.estimatedCostUsd < budget.maxCostUsd);
        if (canSendFinalNudge) {
          finalizationNudgeSent = true;
          if (hasSubmitTool) finalReserveMode = true;
          conversation.push({
            role: 'user',
            content:
              'You terminated without calling submit_review. Call submit_review exclusively now with your structured findings and limitations.',
          });
          continue;
        }
        return {
          executionStatus: degradedStatus(),
          terminationReason: 'missing_submit_review',
          messages: conversation,
          usage,
          requestIds,
          protocolRepairCount,
          toolCallCount,
        };
      }

      conversation.push(assistantMessage);

      // Determine current context throttle level (appended ONLY to tool responses, never system prefix).
      const contextWaterline = usage.lastContextTokens || estimatedInputTokens;
      const baseThrottleLevel: 'conserve' | 'finish_now' | undefined =
        contextWaterline >= budget.hardContextTokens
          ? 'finish_now'
          : contextWaterline >= budget.softContextTokens
            ? 'conserve'
            : undefined;

      // Case 2: Exclusive submit_review call.
      if (
        sortedToolCalls.length === 1 &&
        sortedToolCalls[0].function.name === 'submit_review' &&
        activeToolNames.has('submit_review')
      ) {
        const submitCall = sortedToolCalls[0];
        let rejectionPayload: ToolStructuredError | undefined;

        if (seenToolCallIds.has(submitCall.id)) {
          rejectionPayload = {
            ok: false,
            error: {
              code: 'DUPLICATE_TOOL_CALL_ID',
              message: `Duplicate tool_call_id: ${submitCall.id}`,
              retryable: true,
            },
          };
        } else {
          seenToolCallIds.add(submitCall.id);
          let parsedArgs: unknown;
          try {
            parsedArgs = JSON.parse(submitCall.function.arguments);
          } catch (err) {
            rejectionPayload = {
              ok: false,
              error: {
                code: 'INVALID_TOOL_ARGUMENTS',
                message: `Malformed JSON arguments for submit_review: ${(err as Error).message}`,
                retryable: true,
              },
            };
          }

          if (!rejectionPayload) {
            const parsedSubmission = ReviewSubmissionSchema.safeParse(parsedArgs);
            if (!parsedSubmission.success) {
              rejectionPayload = {
                ok: false,
                error: {
                  code: 'INVALID_SUBMISSION_SCHEMA',
                  message: parsedSubmission.error.message,
                  retryable: true,
                },
              };
            } else if (options.validateSubmission) {
              const externalCheck = await options.validateSubmission(parsedSubmission.data);
              if (!externalCheck.ok) {
                rejectionPayload = {
                  ok: false,
                  error: {
                    code: externalCheck.code ?? 'SUBMISSION_REJECTED',
                    message: externalCheck.message,
                    retryable: externalCheck.retryable ?? true,
                  },
                };
              } else {
                const { serialized } = serializeToolPayload(
                  { ok: true },
                  baseThrottleLevel ? { budgetLevel: baseThrottleLevel } : undefined,
                );
                conversation.push({
                  role: 'tool',
                  tool_call_id: submitCall.id,
                  content: serialized,
                });
                return {
                  executionStatus: 'completed',
                  terminationReason: 'submitted',
                  submission: parsedSubmission.data,
                  messages: conversation,
                  usage,
                  requestIds,
                  protocolRepairCount,
                  toolCallCount,
                };
              }
            } else {
              const { serialized } = serializeToolPayload(
                { ok: true },
                baseThrottleLevel ? { budgetLevel: baseThrottleLevel } : undefined,
              );
              conversation.push({
                role: 'tool',
                tool_call_id: submitCall.id,
                content: serialized,
              });
              return {
                executionStatus: 'completed',
                terminationReason: 'submitted',
                submission: parsedSubmission.data,
                messages: conversation,
                usage,
                requestIds,
                protocolRepairCount,
                toolCallCount,
              };
            }
          }
        }

        // Rejected exclusive submit_review.
        submitRejections += 1;
        const { serialized } = serializeToolPayload(
          rejectionPayload,
          baseThrottleLevel ? { budgetLevel: baseThrottleLevel } : undefined,
        );
        conversation.push({
          role: 'tool',
          tool_call_id: submitCall.id,
          content: serialized,
        });
        if (submitRejections > maxSubmitRejections) {
          return {
            executionStatus: degradedStatus(),
            terminationReason: 'submit_validation_exhausted',
            messages: conversation,
            usage,
            requestIds,
            protocolRepairCount,
            toolCallCount,
          };
        }
        continue;
      }

      // Case 3: Read-only tool calls (or mixed batch containing submit_review + other tools).
      const hasMixedSubmit =
        activeToolNames.has('submit_review') &&
        sortedToolCalls.some((c) => c.function.name === 'submit_review');
      if (hasMixedSubmit) submitRejections += 1;

      const pendingToolOutputs: { toolCallId: string; rawPayload: unknown }[] = [];
      const currentTurnSignatures = new Set<string>();
      let turnMadeProgress = false;
      let turnHasNewEvidence = false;

      for (const call of sortedToolCalls) {
        if (seenToolCallIds.has(call.id)) {
          pendingToolOutputs.push({
            toolCallId: call.id,
            rawPayload: {
              ok: false,
              error: {
                code: 'DUPLICATE_TOOL_CALL_ID',
                message: `Duplicate tool_call_id: ${call.id}`,
                retryable: true,
              },
            } satisfies ToolStructuredError,
          });
          continue;
        }
        seenToolCallIds.add(call.id);

        if (!activeToolNames.has(call.function.name as AllowedToolName)) {
          pendingToolOutputs.push({
            toolCallId: call.id,
            rawPayload: {
              ok: false,
              error: {
                code: finalReserveMode ? 'TOOL_NOT_ALLOWED_IN_FINAL_MODE' : 'TOOL_NOT_ACTIVE',
                message: finalReserveMode
                  ? `Tool "${call.function.name}" is disabled during final reserve mode; only submit_review is allowed`
                  : `Tool "${call.function.name}" is not active in this turn`,
                retryable: true,
              },
            } satisfies ToolStructuredError,
          });
          continue;
        }

        if (call.function.name === 'submit_review') {
          pendingToolOutputs.push({
            toolCallId: call.id,
            rawPayload: {
              ok: false,
              error: {
                code: 'SUBMIT_MUST_BE_EXCLUSIVE',
                message: 'submit_review must be called alone',
                retryable: true,
              },
            } satisfies ToolStructuredError,
          });
          continue;
        }

        let parsedArgs: unknown;
        try {
          parsedArgs = JSON.parse(call.function.arguments);
        } catch (err) {
          pendingToolOutputs.push({
            toolCallId: call.id,
            rawPayload: {
              ok: false,
              error: {
                code: 'INVALID_TOOL_ARGUMENTS',
                message: `Malformed JSON arguments: ${(err as Error).message}`,
                retryable: true,
              },
            } satisfies ToolStructuredError,
          });
          continue;
        }

        if (parsedArgs === null || typeof parsedArgs !== 'object' || Array.isArray(parsedArgs)) {
          pendingToolOutputs.push({
            toolCallId: call.id,
            rawPayload: {
              ok: false,
              error: {
                code: 'INVALID_TOOL_ARGUMENTS',
                message: 'Tool arguments must be a JSON object',
                retryable: true,
              },
            } satisfies ToolStructuredError,
          });
          continue;
        }

        const toolDef = toolMap.get(call.function.name as AllowedToolName);
        if (!toolDef?.execute) {
          pendingToolOutputs.push({
            toolCallId: call.id,
            rawPayload: {
              ok: false,
              error: {
                code: 'UNKNOWN_TOOL',
                message: `Tool is not executable: ${call.function.name}`,
                retryable: false,
              },
            } satisfies ToolStructuredError,
          });
          continue;
        }

        if (toolCallCount >= budget.maxToolCalls) {
          pendingToolOutputs.push({
            toolCallId: call.id,
            rawPayload: {
              ok: false,
              error: {
                code: 'TOOL_BUDGET_EXCEEDED',
                message: 'Maximum tool call budget reached; call submit_review immediately',
                retryable: false,
              },
            } satisfies ToolStructuredError,
          });
          continue;
        }

        toolCallCount += 1;
        hasAnyModelProgress = true;
        let rawResult: unknown;
        try {
          const execSignal = AbortSignal.any([
            wallController.signal,
            ...(options.signal ? [options.signal] : []),
          ]);
          rawResult = await toolDef.execute(parsedArgs as Record<string, unknown>, {
            toolCallId: call.id,
            turnIndex,
            signal: execSignal,
          });
        } catch (err) {
          if (options.signal?.aborted) {
            return {
              executionStatus: 'canceled',
              terminationReason: 'aborted',
              messages: conversation,
              usage,
              requestIds,
              protocolRepairCount,
              toolCallCount,
            };
          }
          if (wallController.signal.aborted) {
            return {
              executionStatus: degradedStatus(),
              terminationReason: 'wall_clock_timeout',
              messages: conversation,
              usage,
              requestIds,
              protocolRepairCount,
              toolCallCount,
            };
          }
          rawResult = {
            ok: false,
            error: {
              code: 'TOOL_EXECUTION_ERROR',
              message: err instanceof Error ? err.message : String(err),
              retryable: true,
            },
          } satisfies ToolStructuredError;
        }

        const newEv = detectNewEvidence(rawResult, seenEvidenceIds);
        if (newEv) turnHasNewEvidence = true;

        const { baseHash } = serializeToolPayload(rawResult);
        const signature = `${call.function.name}:${stableStringify(parsedArgs)}:${baseHash}`;
        currentTurnSignatures.add(signature);
        if (!seenToolSignatures.has(signature) || newEv) {
          turnMadeProgress = true;
        }
        seenToolSignatures.add(signature);

        pendingToolOutputs.push({ toolCallId: call.id, rawPayload: rawResult });
      }

      // Objective stagnation detection across consecutive turns.
      let stagnationWarningText: string | undefined;
      if (stagnationWarned) {
        if (!turnMadeProgress && !hasMixedSubmit) {
          // Append tool outputs cleanly and terminate as partial / stagnation_detected.
          for (const out of pendingToolOutputs) {
            const { serialized } = serializeToolPayload(
              out.rawPayload,
              baseThrottleLevel ? { budgetLevel: baseThrottleLevel } : undefined,
            );
            conversation.push({ role: 'tool', tool_call_id: out.toolCallId, content: serialized });
          }
          return {
            executionStatus: 'partial',
            terminationReason: 'stagnation_detected',
            messages: conversation,
            usage,
            requestIds,
            protocolRepairCount,
            toolCallCount,
          };
        }
        if (turnMadeProgress) {
          stagnationWarned = false;
        }
      }

      const nextStreaks = new Map<string, number>();
      if (!turnHasNewEvidence) {
        for (const sig of currentTurnSignatures) {
          const streak = (consecutiveSignatureStreaks.get(sig) ?? 0) + 1;
          nextStreaks.set(sig, streak);
          if (streak >= stagnationThreshold && !stagnationWarned) {
            stagnationWarned = true;
            stagnationWarningText =
              'Repeated identical tool calls without new evidence detected; gather distinct evidence or call submit_review immediately.';
          }
        }
      }
      consecutiveSignatureStreaks = nextStreaks;

      const effectiveRuntime: RuntimeThrottleHint | undefined =
        baseThrottleLevel || stagnationWarningText
          ? {
              budgetLevel: baseThrottleLevel ?? 'conserve',
              ...(stagnationWarningText ? { warning: stagnationWarningText } : {}),
            }
          : undefined;

      for (const out of pendingToolOutputs) {
        const { serialized } = serializeToolPayload(out.rawPayload, effectiveRuntime);
        conversation.push({
          role: 'tool',
          tool_call_id: out.toolCallId,
          content: serialized,
        });
      }

      if (hasMixedSubmit && submitRejections > maxSubmitRejections) {
        return {
          executionStatus: degradedStatus(),
          terminationReason: 'submit_validation_exhausted',
          messages: conversation,
          usage,
          requestIds,
          protocolRepairCount,
          toolCallCount,
        };
      }
    }
  } finally {
    clearTimeout(wallTimer);
  }
}
