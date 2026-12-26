import { createHash } from 'node:crypto';
import type { z } from 'zod';
import type * as schemas from './schemas.js';

export * from './schemas.js';

export type KernelExecutionStatus = z.infer<typeof schemas.KernelExecutionStatusSchema>;
export type JobExecutionStatus = z.infer<typeof schemas.JobExecutionStatusSchema>;
export type ExecutionStatus = z.infer<typeof schemas.ExecutionStatusSchema>;
export type CoverageStatus = z.infer<typeof schemas.CoverageStatusSchema>;
export type ReportFindingVerdict = z.infer<typeof schemas.ReportFindingVerdictSchema>;
export type FindingVerdict = z.infer<typeof schemas.FindingVerdictSchema>;
export type DeliveryStatus = z.infer<typeof schemas.DeliveryStatusSchema>;
export type ChangedRange = z.infer<typeof schemas.ChangedRangeSchema>;
export type RiskCheck = z.infer<typeof schemas.RiskCheckSchema>;
export type BudgetPolicy = z.infer<typeof schemas.BudgetPolicySchema>;
export type TrustedRule = z.infer<typeof schemas.TrustedRuleSchema>;
export type LockfilePrecheck = z.infer<typeof schemas.LockfilePrecheckSchema>;
export type ReviewRequest = z.infer<typeof schemas.ReviewRequestSchema>;
export type EvidenceRef = z.infer<typeof schemas.EvidenceRefSchema>;
export type CoverageEntry = z.infer<typeof schemas.CoverageEntrySchema>;
export type RawUsage = z.infer<typeof schemas.RawUsageSchema>;
export type GatewayRequestReceipt = z.infer<typeof schemas.GatewayRequestReceiptSchema>;
export type EvidenceArtifactManifest = z.infer<typeof schemas.EvidenceArtifactManifestSchema>;
export type ModelFindingInput = z.infer<typeof schemas.ModelFindingInputSchema>;
export type RiskClosure = z.infer<typeof schemas.RiskClosureSchema>;
export type VerifiedFinding = z.infer<typeof schemas.VerifiedFindingSchema>;
export type UsageLedger = z.infer<typeof schemas.UsageLedgerSchema>;
export type RawReviewReport = z.infer<typeof schemas.RawReviewReportSchema>;
export type ReviewNotificationEvent = z.infer<typeof schemas.ReviewNotificationEventSchema>;

export const EXIT_CODES = { completed: 0, partial: 2, failed: 3, canceled: 4 } as const;

export function computeReviewKey(request: Pick<ReviewRequest,
  'projectId' | 'mrIid' | 'targetBranch' | 'snapshot' | 'policyVersion' | 'ruleSetVersion'>): string {
  const { projectId, mrIid, snapshot, targetBranch, policyVersion, ruleSetVersion } = request;
  return createHash('sha256').update(JSON.stringify([
    projectId, mrIid, snapshot.baseSha, snapshot.startSha ?? null, snapshot.headSha,
    targetBranch, policyVersion, ruleSetVersion,
  ])).digest('hex');
}

export function matchesGatewayReceipt(
  left: Pick<GatewayRequestReceipt, 'requestId' | 'runId' | 'attemptId' | 'fencingToken'>,
  right: GatewayRequestReceipt,
): boolean {
  return left.requestId === right.requestId && left.runId === right.runId &&
    left.attemptId === right.attemptId && left.fencingToken === right.fencingToken;
}
