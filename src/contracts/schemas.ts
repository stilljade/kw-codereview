import { z } from 'zod';

const id = z.string().min(1);
const count = z.number().int().nonnegative();
const positive = z.number().int().positive();
const time = z.iso.datetime({ offset: true });
const version = z.literal('1.3');
const severity = z.enum(['P0', 'P1', 'P2']);
const side = z.enum(['old', 'new']);
const lines = z.tuple([positive, positive]).refine(([start, end]) => start <= end);
const bytes = z.tuple([count, count]).refine(([start, end]) => start <= end);
const relativePath = id.refine(path =>
  !/^[/\\]|^[A-Za-z]:|\x00/.test(path) && !path.split(/[/\\]/).includes('..'));
const disposition = z.enum(['required', 'structural_only', 'policy_excluded', 'unavailable']);
const fenced = { runId: id, attemptId: id, fencingToken: count };

export const KernelExecutionStatusSchema = z.enum(['completed', 'partial', 'failed', 'canceled']);
export const JobExecutionStatusSchema = z.enum([
  'RECEIVED', 'QUEUED', 'PREFLIGHT', 'RUNNING', 'VERIFYING',
  'COMPLETED', 'PARTIAL', 'FAILED', 'CANCELED', 'SUPERSEDED', 'SKIPPED',
]);
export const ExecutionStatusSchema = z.union([KernelExecutionStatusSchema, JobExecutionStatusSchema]);
export const CoverageStatusSchema = z.enum(['full_physical_coverage', 'partial_physical_coverage', 'unknown_coverage']);
export const ReportFindingVerdictSchema = z.enum(['has_confirmed', 'suspected_only', 'none_found_in_covered', 'indeterminate']);
const findingCategory = z.enum(['evidence_supported', 'suspected']);
export const FindingVerdictSchema = z.union([ReportFindingVerdictSchema, findingCategory]);
export const DeliveryStatusSchema = z.enum([
  'PENDING', 'SENT', 'RETRY_WAIT', 'AMBIGUOUS', 'SUPERSEDED', 'FAILED_FINAL', 'SKIPPED',
]);
export const ChangedRangeSchema = z.strictObject({
  id, oldPath: relativePath.optional(), newPath: relativePath.optional(),
  changeType: z.enum(['added', 'modified', 'deleted', 'renamed', 'binary', 'mode_only']),
  oldRange: lines.optional(), newRange: lines.optional(), disposition, reason: id.optional(),
}).refine(value => value.disposition === 'required' || value.reason !== undefined, { path: ['reason'] });

export const RiskCheckSchema = z.strictObject({
  id, rangeIds: z.array(id), risk: z.enum(['high', 'normal']), category: id,
  requiredEvidenceRoles: z.array(id), question: id,
});

export const BudgetPolicySchema = z.strictObject({
  maxRequests: positive, maxToolCalls: count, maxInputTokens: positive, maxOutputTokens: positive,
  maxWallClockMs: positive, maxCostUsd: z.number().nonnegative(),
  softContextTokens: positive, hardContextTokens: positive, maxApiRetries: count,
  reserveFinalRequests: positive, reserveFinalInputTokens: count, reserveFinalOutputTokens: count,
  firstByteTimeoutMs: positive, streamIdleTimeoutMs: positive,
}).refine(value => value.softContextTokens <= value.hardContextTokens);

export const TrustedRuleSchema = z.strictObject({
  id, source: z.enum(['global', 'project']), content: id, sourceSha: id.optional(),
});
export const LockfilePrecheckSchema = z.strictObject({
  path: relativePath, status: z.enum(['passed', 'failed', 'unavailable']), summary: id,
});

export const ReviewRequestSchema = z.strictObject({
  schemaVersion: version, ...fenced, projectId: id, mrIid: positive, targetBranch: id,
  mrAuthorUsername: z.string(), headCommitAuthorUsername: id.optional(), previousSummaryNoteId: positive.optional(),
  previousUnresolvedFindings: z.array(z.strictObject({
    findingId: id, fingerprint: id, path: relativePath, severity, summary: id,
  })).optional(),
  reviewKey: id,
  snapshot: z.strictObject({
    baseSha: id, startSha: id.optional(), headSha: id, targetShaSnapshot: id.optional(),
    manifestHash: id, snapshotHash: id, readOnlySnapshotDir: id, outputWorkDir: id,
  }),
  policyVersion: id, ruleSetVersion: id, trustedRules: z.array(TrustedRuleSchema),
  ranges: z.array(ChangedRangeSchema), riskChecks: z.array(RiskCheckSchema),
  lockfilePrechecks: z.array(LockfilePrecheckSchema), reasoningEffort: z.enum(['low', 'medium', 'high']),
  budget: BudgetPolicySchema,
});

export const EvidenceRefSchema = z.strictObject({
  id, source: z.enum(['preload_diff', 'diff', 'code', 'search', 'rule', 'lockfile_precheck']),
  revision: id, path: relativePath.optional(), side: side.optional(), lineRange: lines.optional(),
  byteRange: bytes.optional(), contentHash: id, truncated: z.boolean(), complete: z.boolean(),
  deliveredInRequestId: id.optional(), artifactSliceRef: relativePath.optional(), relatedRangeIds: z.array(id),
}).refine(value => !value.truncated || !value.complete);

export const CoverageEntrySchema = z.strictObject({
  rangeId: id, disposition,
  deliveredIntervals: z.array(z.strictObject({ side, from: positive, to: positive })
    .refine(value => value.from <= value.to)),
  evidenceIds: z.array(id), limitation: id.optional(),
});

export const RawUsageSchema = z.strictObject({
  promptTokens: count.optional(), cacheHitTokens: count.optional(), cacheMissTokens: count.optional(),
  completionTokens: count.optional(), unknownBilling: z.boolean().optional(),
});

export const GatewayRequestReceiptSchema = z.strictObject({
  requestId: id, ...fenced, upstreamStatus: z.enum(['sent', 'acknowledged', 'failed', 'unknown']),
  rawUsage: RawUsageSchema, issuedAt: time,
});

export const EvidenceArtifactManifestSchema = z.strictObject({
  manifestVersion: version, ...fenced, snapshotHash: id, manifestHash: id,
  evidences: z.array(EvidenceRefSchema), coverage: z.array(CoverageEntrySchema),
  gatewayReceipts: z.array(GatewayRequestReceiptSchema), packageDigest: id,
});

export const ModelFindingInputSchema = z.strictObject({
  category: findingCategory, severity, locationEvidenceId: id,
  lineSpan: lines.optional(), supportEvidenceIds: z.array(id).optional(),
  summary: id, counterCheck: id, recommendation: id,
});

export const RiskClosureSchema = z.strictObject({
  checkId: id, status: z.enum(['addressed', 'not_applicable', 'unresolved']),
  evidenceIds: z.array(id), reason: z.string(),
});

export const VerifiedFindingSchema = ModelFindingInputSchema.extend({
  findingId: id, findingFingerprint: id, path: relativePath, side, lineRange: lines,
  codeAnchor: z.string(), ruleId: id.optional(), placement: z.enum(['inline', 'summary_only']),
  verificationStatus: z.enum(['verified', 'downgraded_suspected', 'rejected']),
  verificationNote: id.optional(),
  skepticStatus: z.enum(['confirmed', 'p0_demoted_by_skeptic', 'skeptic_check_skipped']).optional(),
});

export const UsageLedgerSchema = z.strictObject({
  lastContextTokens: count,
  cumulativeUsage: z.strictObject({
    requestCount: count, failedOrCanceledRequests: count, unknownBillingRequests: count,
    promptTokensTotal: count, cacheHitTokensTotal: count, cacheMissTokensTotal: count,
    completionTokensTotal: count, estimatedCostUsd: z.number().nonnegative(), hasUnreconciledCost: z.boolean(),
  }),
  pricingSnapshotVersion: id, observedModelVersion: id.optional(),
});

export const RawReviewReportSchema = z.strictObject({
  schemaVersion: version, ...fenced, reviewKey: id, snapshotHash: id,
  executionStatus: KernelExecutionStatusSchema, coverageStatus: CoverageStatusSchema,
  riskClosures: z.array(RiskClosureSchema), rawFindings: z.array(ModelFindingInputSchema),
  unresolvedQuestions: z.array(z.string()), limitations: z.array(z.string()), terminationReason: id,
  evidenceManifest: EvidenceArtifactManifestSchema, usage: UsageLedgerSchema,
});

export const ReviewNotificationEventSchema = z.strictObject({
  eventId: id, sourceEngine: z.enum(['dsh_legacy', 'kw_v1.3']), projectId: id,
  projectName: id, mrIid: positive, mrTitle: z.string(), mrUrl: z.url(), discussionUrl: z.url().optional(),
  authorUsername: z.string(), headCommitAuthorUsername: id.optional(), reviewerOpenIds: z.array(id).optional(),
  dependsOnDeliveryKey: id.optional(), headSha: id, targetBranch: id, targetChatGroupId: id,
  executionStatus: z.enum(['COMPLETED', 'PARTIAL', 'FAILED', 'CANCELED', 'SUPERSEDED']),
  coverageStatus: CoverageStatusSchema.optional(),
  highestSeverity: z.enum(['P0', 'P1', 'P2', 'NONE', 'UNKNOWN']),
  confirmedP0Count: count, confirmedP1Count: count, confirmedP2Count: count, suspectedCount: count,
  topFindingFingerprints: z.array(id), summaryText: z.string(), occurredAt: time,
}).refine(event => event.sourceEngine === 'dsh_legacy' || event.dependsOnDeliveryKey !== undefined,
  { path: ['dependsOnDeliveryKey'] });
