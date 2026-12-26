import { existsSync, readFileSync } from 'node:fs';
import { z } from 'zod';
import {
  CoverageStatusSchema,
  ExecutionStatusSchema,
  ModelFindingInputSchema,
  RawReviewReportSchema,
  RiskClosureSchema,
  UsageLedgerSchema,
  VerifiedFindingSchema,
  type UsageLedger,
} from '../contracts/index.js';
import { openReadOnlyDb, StorageRepository } from '../storage/index.js';

const CompatibleVerifiedReportSchema = z
  .object({
    runId: z.string().min(1).optional(),
    attemptId: z.string().min(1).optional(),
    fencingToken: z.number().int().nonnegative().optional(),
    executionStatus: ExecutionStatusSchema.optional(),
    coverageStatus: CoverageStatusSchema,
    findings: z.array(z.union([VerifiedFindingSchema, ModelFindingInputSchema])).optional(),
    rawFindings: z.array(ModelFindingInputSchema).optional(),
    riskClosures: z.array(RiskClosureSchema).optional(),
    unresolvedQuestions: z.array(z.string()).optional(),
    limitations: z.array(z.string()).optional(),
    terminationReason: z.string().optional(),
    usage: UsageLedgerSchema,
  })
  .passthrough();

export type StatsOutputFormat = 'table' | 'json' | 'csv';

export interface ReportInspectionSummary {
  executionStatus: string;
  coverageStatus: string;
  terminationReason?: string;
  findingCounts: {
    total: number;
    bySeverity: { P0: number; P1: number; P2: number };
    evidenceSupported: number;
    suspected: number;
    rejected: number;
  };
  limitations: string[];
  unresolvedQuestions: string[];
  usage: UsageLedger;
}

export function parseSinceDuration(since: string, now = new Date()): Date {
  const trimmed = since.trim();
  const match = /^(\d+)(m|h|d|w)$/i.exec(trimmed);
  if (match) {
    const amount = Number(match[1]);
    const unit = match[2].toLowerCase();
    if (!Number.isSafeInteger(amount) || amount <= 0) {
      throw new Error(`Invalid --since duration: ${since}`);
    }
    const unitMs =
      unit === 'm'
        ? 60_000
        : unit === 'h'
          ? 3_600_000
          : unit === 'd'
            ? 86_400_000
            : 7 * 86_400_000;
    return new Date(+now - amount * unitMs);
  }
  const parsed = Date.parse(trimmed);
  if (!Number.isFinite(parsed)) {
    throw new Error(`Unsupported --since format "${since}" (expected e.g. 7d, 24h, 30d, or ISO timestamp)`);
  }
  return new Date(parsed);
}

/**
 * Escapes a single CSV cell per RFC 4180 while neutralizing spreadsheet formula injection.
 * Any string cell whose first character (directly or after leading whitespace) is one of
 * `=`, `+`, `-`, `@`, `\t`, `\r` is prefixed with a literal `'`.
 */
export function escapeCsvCell(value: unknown): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return '';
    const numStr = String(value);
    return value < 0 ? `'${numStr}` : numStr;
  }
  let text = String(value);
  if (/^\s*[=+\-@\t\r]/.test(text)) {
    text = `'${text}`;
  }
  if (/[",\r\n]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

export function inspectReportData(rawInput: unknown): ReportInspectionSummary {
  const strictParsed = RawReviewReportSchema.safeParse(rawInput);
  const data = strictParsed.success
    ? {
        executionStatus: strictParsed.data.executionStatus,
        coverageStatus: strictParsed.data.coverageStatus,
        terminationReason: strictParsed.data.terminationReason,
        items: strictParsed.data.rawFindings,
        limitations: strictParsed.data.limitations,
        unresolvedQuestions: strictParsed.data.unresolvedQuestions,
        usage: strictParsed.data.usage,
      }
    : (() => {
        const compat = CompatibleVerifiedReportSchema.parse(rawInput);
        return {
          executionStatus: compat.executionStatus ?? 'UNKNOWN',
          coverageStatus: compat.coverageStatus,
          terminationReason: compat.terminationReason,
          items: compat.findings ?? compat.rawFindings ?? [],
          limitations: compat.limitations ?? [],
          unresolvedQuestions: compat.unresolvedQuestions ?? [],
          usage: compat.usage,
        };
      })();

  const bySeverity = { P0: 0, P1: 0, P2: 0 };
  let evidenceSupported = 0;
  let suspected = 0;
  let rejected = 0;

  for (const item of data.items) {
    if ('verificationStatus' in item && item.verificationStatus === 'rejected') {
      rejected += 1;
      continue;
    }
    bySeverity[item.severity] += 1;
    if (
      item.category === 'suspected' ||
      ('verificationStatus' in item && item.verificationStatus === 'downgraded_suspected')
    ) {
      suspected += 1;
    } else {
      evidenceSupported += 1;
    }
  }

  return {
    executionStatus: data.executionStatus,
    coverageStatus: data.coverageStatus,
    terminationReason: data.terminationReason,
    findingCounts: {
      total: data.items.length,
      bySeverity,
      evidenceSupported,
      suspected,
      rejected,
    },
    limitations: data.limitations,
    unresolvedQuestions: data.unresolvedQuestions,
    usage: data.usage,
  };
}

export function formatReportInspection(
  summary: ReportInspectionSummary,
  options: { showUsage?: boolean } = {},
): string {
  const lines: string[] = [
    `Execution Status: ${summary.executionStatus}`,
    `Coverage Status:  ${summary.coverageStatus}`,
  ];
  if (summary.terminationReason) {
    lines.push(`Termination:      ${summary.terminationReason}`);
  }
  lines.push(
    `Findings:         total=${summary.findingCounts.total} (P0=${summary.findingCounts.bySeverity.P0}, P1=${summary.findingCounts.bySeverity.P1}, P2=${summary.findingCounts.bySeverity.P2}; confirmed=${summary.findingCounts.evidenceSupported}, suspected=${summary.findingCounts.suspected}, rejected=${summary.findingCounts.rejected})`,
  );
  lines.push(
    `Limitations:      ${summary.limitations.length > 0 ? summary.limitations.join(' | ') : 'none'}`,
  );
  if (summary.unresolvedQuestions.length > 0) {
    lines.push(`Unresolved:       ${summary.unresolvedQuestions.join(' | ')}`);
  }

  const u = summary.usage;
  const c = u.cumulativeUsage;
  lines.push(
    `Context Tokens:   lastContextTokens=${u.lastContextTokens} (cumulativeCostUsd=${c.estimatedCostUsd.toFixed(6)}, requests=${c.requestCount})`,
  );
  if (options.showUsage) {
    lines.push(`Usage Ledger (Dual-Caliber):`);
    lines.push(`  lastContextTokens:        ${u.lastContextTokens}`);
    lines.push(`  pricingSnapshotVersion:   ${u.pricingSnapshotVersion}`);
    if (u.observedModelVersion) {
      lines.push(`  observedModelVersion:     ${u.observedModelVersion}`);
    }
    lines.push(`  requestCount:             ${c.requestCount}`);
    lines.push(`  failedOrCanceledRequests: ${c.failedOrCanceledRequests}`);
    lines.push(`  unknownBillingRequests:   ${c.unknownBillingRequests}`);
    lines.push(`  promptTokensTotal:        ${c.promptTokensTotal}`);
    lines.push(`  cacheHitTokensTotal:      ${c.cacheHitTokensTotal}`);
    lines.push(`  cacheMissTokensTotal:     ${c.cacheMissTokensTotal}`);
    lines.push(`  completionTokensTotal:    ${c.completionTokensTotal}`);
    lines.push(`  estimatedCostUsd:         ${c.estimatedCostUsd.toFixed(6)}`);
    lines.push(`  hasUnreconciledCost:      ${c.hasUnreconciledCost}`);
  }
  return lines.join('\n');
}

export function inspectReportFile(
  reportPath: string,
  options: { showUsage?: boolean } = {},
): { summary: ReportInspectionSummary; formatted: string } {
  if (!existsSync(reportPath)) {
    throw new Error(`Report file not found: ${reportPath}`);
  }
  const raw = JSON.parse(readFileSync(reportPath, 'utf8')) as unknown;
  const summary = inspectReportData(raw);
  return { summary, formatted: formatReportInspection(summary, options) };
}

export type StatsSummaryResult = ReturnType<StorageRepository['getStatsSummary']>;

export function formatStatsSummary(summary: StatsSummaryResult, format: StatsOutputFormat = 'table'): string {
  if (format === 'json') {
    return JSON.stringify(summary, null, 2);
  }
  const pct = (v: number | null) => (v === null ? 'N/A' : `${(v * 100).toFixed(1)}%`);

  if (format === 'csv') {
    const headers = [
      'reviewed_mrs',
      'confirmed_p0',
      'confirmed_p1',
      'fix_adoption_rate',
      'cost_usd',
      'cache_hit_rate',
      'unknown_billing_requests',
      'latency_p95_ms',
      'anomalies',
      'top_fp_1',
      'top_fp_2',
      'top_fp_3',
      'top_fp_4',
      'top_fp_5',
    ];
    const fpCells = Array.from({ length: 5 }, (_, idx) => {
      const entry = summary.topFalsePositives[idx];
      return entry ? `${entry.fingerprint}:${entry.count}` : '';
    });
    const row = [
      summary.reviewedMrs,
      summary.confirmedP0,
      summary.confirmedP1,
      summary.fixAdoptionRate === null ? '' : summary.fixAdoptionRate.toFixed(4),
      summary.costUsd.toFixed(6),
      summary.cacheHitRate === null ? '' : summary.cacheHitRate.toFixed(4),
      summary.unknownBillingRequests,
      summary.latencyP95Ms ?? '',
      summary.anomalies,
      ...fpCells,
    ].map(escapeCsvCell);

    return `${headers.join(',')}\n${row.join(',')}`;
  }

  const fpText =
    summary.topFalsePositives.length > 0
      ? summary.topFalsePositives.map((item) => `${item.fingerprint} (${item.count})`).join(', ')
      : 'none';

  return [
    `Reviewed MRs:             ${summary.reviewedMrs}`,
    `Confirmed P0 / P1:        ${summary.confirmedP0} / ${summary.confirmedP1}`,
    `Fix Adoption Rate:        ${pct(summary.fixAdoptionRate)}`,
    `Estimated Cost (USD):     ${summary.costUsd.toFixed(6)}`,
    `Cache Hit Rate:           ${pct(summary.cacheHitRate)}`,
    `Unknown Billing Requests: ${summary.unknownBillingRequests}`,
    `Latency P95 (ms):         ${summary.latencyP95Ms ?? 'N/A'}`,
    `Delivery Anomalies:       ${summary.anomalies}`,
    `Top False Positives:      ${fpText}`,
  ].join('\n');
}

export function inspectStatsFromDb(options: {
  dbPath: string;
  since?: string;
  projectId?: string;
  format?: StatsOutputFormat;
  now?: Date;
}): { summary: StatsSummaryResult; formatted: string } {
  if (!existsSync(options.dbPath)) {
    throw new Error(`Database file not found: ${options.dbPath}`);
  }
  const now = options.now ?? new Date();
  const from = parseSinceDuration(options.since ?? '7d', now);
  const db = openReadOnlyDb(options.dbPath);
  try {
    const repo = new StorageRepository(db);
    const summary = repo.getStatsSummary({ from, to: now, projectId: options.projectId });
    return {
      summary,
      formatted: formatStatsSummary(summary, options.format ?? 'table'),
    };
  } finally {
    db.close();
  }
}
