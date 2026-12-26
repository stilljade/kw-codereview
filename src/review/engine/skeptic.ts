import OpenAI from 'openai';
import { z } from 'zod';
import type { BudgetPolicy, RawUsage, UsageLedger, VerifiedFinding } from '../../contracts/index.js';
import { loadPriceTable, priceUsage, readUpstreamUsage, type PriceTable } from './pricing.js';
import { createUdsFetch } from './uds-fetch.js';

const SkepticReplySchema = z.strictObject({
  verdict: z.enum(['confirmed', 'demoted']),
  demoteTo: z.enum(['P1', 'suspected']).optional(),
  reason: z.string(),
});

export interface P0SkepticEvidenceContext {
  locationSnippet?: string;
  supportSnippets?: string[];
}

export interface P0SkepticOptions {
  findings: readonly VerifiedFinding[];
  evidences?: Readonly<Record<string, string>> | ReadonlyMap<string, string>;
  resolveEvidence?: (finding: VerifiedFinding) => P0SkepticEvidenceContext | string | undefined;
  gatewaySocket: string;
  taskToken: string;
  usageLedger: UsageLedger;
  model?: string;
  baseURL?: string;
  priceTable?: PriceTable | string;
  maxTokens?: number;
  timeoutMs?: number;
  budget?: Pick<BudgetPolicy, 'maxRequests' | 'maxCostUsd' | 'maxOutputTokens'>;
  signal?: AbortSignal;
  clock?: () => Date;
  fetch?: typeof fetch;
}

export interface P0SkepticResult {
  findings: VerifiedFinding[];
  usageLedger: UsageLedger;
  checkedCount: number;
  demotedCount: number;
  confirmedCount: number;
  skippedCount: number;
}

function lookupEvidence(
  store: P0SkepticOptions['evidences'],
  evidenceId: string,
): string | undefined {
  if (!store) return undefined;
  if (store instanceof Map) return store.get(evidenceId);
  const record = store as Readonly<Record<string, string>>;
  return Object.hasOwn(record, evidenceId) ? record[evidenceId] : undefined;
}

function extractJsonObject(raw: string): unknown {
  const trimmed = raw.trim();
  const fenced = /^```(?:json)?\s*([\s\S]*?)\s*```$/i.exec(trimmed);
  const candidate = fenced ? fenced[1].trim() : trimmed;
  return JSON.parse(candidate);
}

function isP0SkepticCandidate(finding: VerifiedFinding): boolean {
  return (
    finding.verificationStatus === 'verified' &&
    finding.category === 'evidence_supported' &&
    finding.severity === 'P0'
  );
}

export async function runP0SkepticChecks(options: P0SkepticOptions): Promise<P0SkepticResult> {
  const clock = options.clock ?? (() => new Date());
  const model = options.model ?? 'deepseek-flash';
  const table = typeof options.priceTable === 'object' && options.priceTable !== null
    ? options.priceTable
    : loadPriceTable(options.priceTable);
  const maxTokens = options.maxTokens ?? 512;
  const timeoutMs = options.timeoutMs ?? 15_000;
  const ledger = options.usageLedger;

  const client = new OpenAI({
    apiKey: options.taskToken,
    baseURL: options.baseURL ?? 'http://kwcr-gateway.local/v1',
    maxRetries: 0,
    fetch: options.fetch ?? createUdsFetch(options.gatewaySocket),
  });

  const output: VerifiedFinding[] = [];
  let checkedCount = 0;
  let demotedCount = 0;
  let confirmedCount = 0;
  let skippedCount = 0;

  for (const finding of options.findings) {
    if (!isP0SkepticCandidate(finding)) {
      output.push(finding);
      continue;
    }

    checkedCount += 1;

    // Check remaining budget / cancellation before sending a request.
    const budgetExhausted =
      options.signal?.aborted === true ||
      (options.budget !== undefined &&
        (ledger.cumulativeUsage.requestCount >= options.budget.maxRequests ||
          (options.budget.maxCostUsd > 0 &&
            ledger.cumulativeUsage.estimatedCostUsd >= options.budget.maxCostUsd) ||
          options.budget.maxOutputTokens - ledger.cumulativeUsage.completionTokensTotal <= 0));

    if (budgetExhausted) {
      skippedCount += 1;
      output.push({ ...finding, skepticStatus: 'skeptic_check_skipped' });
      continue;
    }

    const customContext = options.resolveEvidence?.(finding);
    let locationText: string | undefined;
    let supportTexts: string[] = [];
    if (typeof customContext === 'string') {
      locationText = customContext;
    } else if (customContext) {
      locationText = customContext.locationSnippet;
      supportTexts = customContext.supportSnippets ?? [];
    } else {
      locationText = lookupEvidence(options.evidences, finding.locationEvidenceId);
      for (const supportId of finding.supportEvidenceIds ?? []) {
        const snippet = lookupEvidence(options.evidences, supportId);
        if (snippet) supportTexts.push(`[${supportId}]\n${snippet}`);
      }
    }

    const promptSections = [
      '假设此 P0 为误报，核查证据中是否存在足够防护可推翻它。仅输出 JSON：{"verdict":"confirmed"|"demoted","demoteTo":"P1"|"suspected","reason":"..."}',
      `文件路径: ${finding.path} (${finding.side}:${finding.lineRange[0]}-${finding.lineRange[1]})`,
      `问题摘要: ${finding.summary}`,
      `原反证核对: ${finding.counterCheck}`,
      `代码锚点:\n${finding.codeAnchor}`,
    ];
    if (locationText) {
      promptSections.push(`定位证据 (${finding.locationEvidenceId}):\n${locationText}`);
    }
    if (supportTexts.length > 0) {
      promptSections.push(`支持证据:\n${supportTexts.join('\n---\n')}`);
    }

    // Blank single-turn zero-tool request strictly adhering to gateway whitelist.
    const requestPayload = {
      model,
      messages: [{ role: 'user' as const, content: promptSections.join('\n\n') }],
      stream: true as const,
      max_tokens: maxTokens,
    };

    const reqSignal = options.signal
      ? AbortSignal.any([options.signal, AbortSignal.timeout(timeoutMs)])
      : AbortSignal.timeout(timeoutMs);

    let chunkUsage: RawUsage | undefined;
    let finishReason: string | null = null;
    let replyText = '';
    let succeeded = false;

    try {
      const stream = await client.chat.completions.create(requestPayload, { signal: reqSignal });
      for await (const chunk of stream) {
        if (typeof chunk.model === 'string' && chunk.model.length > 0) {
          ledger.observedModelVersion = chunk.model;
        }
        const u = readUpstreamUsage(chunk);
        if (u) chunkUsage = u;
        for (const choice of chunk.choices ?? []) {
          if (choice.finish_reason) finishReason = choice.finish_reason;
          if (typeof choice.delta?.content === 'string') {
            replyText += choice.delta.content;
          }
        }
      }
      if (!finishReason) throw new Error('skeptic_stream_incomplete');
      succeeded = true;
    } catch {
      succeeded = false;
    } finally {
      const now = clock();
      const effectiveUsage: RawUsage = chunkUsage ?? { unknownBilling: true };
      const priced = priceUsage(effectiveUsage, table, now);
      ledger.pricingSnapshotVersion = priced.version;
      ledger.cumulativeUsage.requestCount += 1;
      if (!succeeded) {
        ledger.cumulativeUsage.failedOrCanceledRequests += 1;
      }
      ledger.cumulativeUsage.promptTokensTotal += effectiveUsage.promptTokens ?? 0;
      ledger.cumulativeUsage.cacheHitTokensTotal += effectiveUsage.cacheHitTokens ?? 0;
      ledger.cumulativeUsage.cacheMissTokensTotal += effectiveUsage.cacheMissTokens ?? 0;
      ledger.cumulativeUsage.completionTokensTotal += effectiveUsage.completionTokens ?? 0;
      if (priced.costUsd !== undefined) {
        ledger.cumulativeUsage.estimatedCostUsd += priced.costUsd;
      }
      if (priced.unknownBilling || !succeeded) {
        ledger.cumulativeUsage.unknownBillingRequests += 1;
        ledger.cumulativeUsage.hasUnreconciledCost = true;
      } else if (priced.hasUnreconciledCost) {
        ledger.cumulativeUsage.hasUnreconciledCost = true;
      }
    }

    if (!succeeded) {
      skippedCount += 1;
      output.push({ ...finding, skepticStatus: 'skeptic_check_skipped' });
      continue;
    }

    try {
      const parsedJson = extractJsonObject(replyText);
      const parsed = SkepticReplySchema.safeParse(parsedJson);
      if (!parsed.success) {
        skippedCount += 1;
        output.push({ ...finding, skepticStatus: 'skeptic_check_skipped' });
        continue;
      }
      if (parsed.data.verdict === 'demoted' && parsed.data.reason.trim().length > 0) {
        demotedCount += 1;
        if (parsed.data.demoteTo === 'suspected') {
          output.push({
            ...finding,
            category: 'suspected',
            skepticStatus: 'p0_demoted_by_skeptic',
          });
        } else {
          output.push({
            ...finding,
            severity: 'P1',
            skepticStatus: 'p0_demoted_by_skeptic',
          });
        }
      } else if (parsed.data.verdict === 'confirmed') {
        confirmedCount += 1;
        output.push({ ...finding, skepticStatus: 'confirmed' });
      } else {
        skippedCount += 1;
        output.push({ ...finding, skepticStatus: 'skeptic_check_skipped' });
      }
    } catch {
      skippedCount += 1;
      output.push({ ...finding, skepticStatus: 'skeptic_check_skipped' });
    }
  }

  return {
    findings: output,
    usageLedger: ledger,
    checkedCount,
    demotedCount,
    confirmedCount,
    skippedCount,
  };
}
