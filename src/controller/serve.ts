import { randomUUID } from 'node:crypto';
import { accessSync, constants, existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import fastify, { type FastifyInstance } from 'fastify';
import type {
  BudgetPolicy,
  RawReviewReport,
  ReviewRequest,
  UsageLedger,
  VerifiedFinding,
} from '../contracts/index.js';
import {
  GitRepoCache,
  prepareReviewSnapshot,
  type PreparedReviewSnapshot,
} from '../preflight/index.js';
import type {
  DiscoveryMode,
  ProjectRoutes,
  PublishMode,
} from '../publisher/feishu-aggregator/config.js';
import {
  runP0SkepticChecks,
  type P0SkepticOptions,
  type P0SkepticResult,
} from '../review/engine/skeptic.js';
import { createUdsFetch } from '../review/engine/uds-fetch.js';
import { migrate, openDb, StorageRepository, type OutboxInput } from '../storage/index.js';
import {
  ProcessSupervisor,
  type ProcessInput,
  type ProcessResult,
  type SupervisorOptions,
} from '../supervisor/index.js';
import {
  freezeOutputWorkDir,
  verifyReviewPackage,
  type SkepticOutcomeInput,
  type VerifiedReviewResult,
  type VerifierNotificationContext,
  type VerifyReviewPackageOptions,
  type VerifyReviewPackageOutput,
} from '../verifier/index.js';
import {
  assertServeCredentialsClean,
  buildBudgetPolicyFromDefaults,
  DEFAULT_REVIEW_POLICY,
  isOutboundPublishMode,
  isP0RiskPathMatch,
  parseControlSwitches,
  resolveEffectiveAllowlist,
  resolveProjectPublishMode,
  type ControlSwitches,
  type ReviewPolicy,
} from './allowlist.js';
import {
  createWebhookServer,
  DiscoveryService,
  type EnqueuedMrJob,
  type PollOnceSummary,
} from './discovery.js';
import { loadEffectiveRules, type EffectiveRulesResult } from './rules.js';
import { FairScheduler, type FairSchedulerOptions } from './scheduler.js';
import {
  startUdsWriterServer,
  type UdsWriterClient,
  type UdsWriterHandle,
} from './uds-writer.js';

export interface LeaseRecoverySummary {
  recoveredJobRunIds: string[];
  expiredGitLabClaims: number;
  expiredFeishuClaims: number;
}

/**
 * Startup recovery: re-queues stale in-flight jobs whose leases have expired
 * and marks expired in-flight outbox sends as AMBIGUOUS.
 */
export function recoverExpiredLeases(
  repository: StorageRepository,
  now = new Date(),
): LeaseRecoverySummary {
  const nowIso = now.toISOString();
  const staleRows = repository.db
    .prepare(
      `SELECT run_id, fencing_token FROM review_jobs
       WHERE execution_status IN ('PREFLIGHT', 'RUNNING', 'VERIFYING')
         AND (lease_expires_at IS NULL OR lease_expires_at <= ?)`,
    )
    .all(nowIso) as Array<{ run_id: string; fencing_token: number }>;

  const recoveredJobRunIds: string[] = [];
  for (const row of staleRows) {
    const nextToken = repository.revokeLease(row.run_id, row.fencing_token, 'QUEUED', now);
    if (nextToken !== undefined) {
      recoveredJobRunIds.push(row.run_id);
      repository.db
        .prepare(
          `INSERT INTO usage_and_audit_log(run_id, event_type, details_json, occurred_at)
           VALUES (?, 'startup_expired_lease_recovered', ?, ?)`,
        )
        .run(row.run_id, JSON.stringify({ previousFencingToken: row.fencing_token, nextToken }), nowIso);
    }
  }

  const expiredGitLabClaims = repository.expireOutboxClaims(now, 'gitlab');
  const expiredFeishuClaims = repository.expireOutboxClaims(now, 'feishu');

  return { recoveredJobRunIds, expiredGitLabClaims, expiredFeishuClaims };
}

export interface ExecuteReviewPipelineOptions {
  job: EnqueuedMrJob;
  repository: StorageRepository;
  routes: ProjectRoutes;
  policy?: ReviewPolicy;
  switches?: ControlSwitches;
  env?: NodeJS.ProcessEnv;
  gitlabBaseUrl: string;
  gitlabReadToken: string;
  gitlabFetch?: typeof fetch;
  defaultRulesPath?: string;
  gatewaySocket: string;
  gatewayAdminSocket: string;
  gatewayAdminToken: string;
  receiptDir: string;
  snapshotDir: string;
  outputWorkDir: string;
  previewOutputPath?: string;
  bareRepoPath?: string;
  cacheRoot?: string;
  remoteUrl?: string;
  fetchRefspecs?: readonly string[];
  reviewCommand?: string;
  reviewArgs?: string[];
  supervisor?: ProcessSupervisor;
  udsWriterClient?: UdsWriterClient;
  notificationContext?: VerifierNotificationContext;
  budgetOverride?: BudgetPolicy;
  reasoningEffort?: 'low' | 'medium' | 'high';
  forceSkepticCheck?: boolean;
  clock?: () => Date;
  // Injectable hooks for deterministic testing & fault injection
  prepareSnapshot?: (job: EnqueuedMrJob) => Promise<PreparedReviewSnapshot>;
  loadRules?: (job: EnqueuedMrJob) => Promise<EffectiveRulesResult>;
  registerGatewayLease?: (input: {
    runId: string;
    attemptId: string;
    fencingToken: number;
    budget: BudgetPolicy;
    isP0RiskFile?: boolean;
  }) => Promise<{ taskToken: string }>;
  runReviewWorker?: (input: {
    request: ReviewRequest;
    taskToken: string;
    snapshot: PreparedReviewSnapshot;
  }) => Promise<ProcessResult & { rawReport?: RawReviewReport }>;
  runSkepticChecks?: (options: P0SkepticOptions) => Promise<P0SkepticResult>;
  verifyPackage?: (options: VerifyReviewPackageOptions) => VerifyReviewPackageOutput;
}

export interface ExecuteReviewPipelineResult {
  runId: string;
  attemptId: string;
  fencingToken: number;
  effectivePublishMode: PublishMode;
  verifiedResult: VerifiedReviewResult;
  skepticCheckedCount: number;
  skepticDemotedCount: number;
  skepticSkippedCount: number;
  committed: boolean;
  enqueuedDeliveries: OutboxInput[];
  previewFilePath?: string;
}

function filterDeliveriesByPublishMode(
  deliveries: readonly OutboxInput[],
  mode: PublishMode,
  repository: StorageRepository,
  runId: string,
  now: Date,
): OutboxInput[] {
  if (mode === 'off' || mode === 'preview_only') {
    return [];
  }
  if (mode === 'publish_summary') {
    return deliveries.filter(
      (d) =>
        d.channel === 'gitlab' &&
        (d.itemType === 'summary' || d.itemType === 'previous_summary'),
    );
  }
  if (mode === 'gitlab_only') {
    return deliveries.filter((d) => d.channel === 'gitlab');
  }
  if (mode === 'publish_full' || mode === 'gitlab_and_feishu') {
    return [...deliveries];
  }
  // feishu_only: kw_v1.3 Feishu review deliveries carry a foreign-key dependency on a GitLab summary row
  repository.db
    .prepare(
      `INSERT INTO usage_and_audit_log(run_id, event_type, details_json, occurred_at)
       VALUES (?, 'feishu_only_skipped_without_gitlab_summary', ?, ?)`,
    )
    .run(runId, JSON.stringify({ mode }), now.toISOString());
  return [];
}

function buildFallbackUsageLedger(rawReport?: RawReviewReport): UsageLedger {
  if (rawReport?.usage) {
    return structuredClone(rawReport.usage);
  }
  return {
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
    pricingSnapshotVersion: 'unknown',
  };
}

function toSkepticOutcomes(
  candidates: readonly VerifiedFinding[],
  updated: readonly VerifiedFinding[],
): SkepticOutcomeInput[] {
  const byId = new Map(updated.map((f) => [f.findingId, f]));
  const outcomes: SkepticOutcomeInput[] = [];
  for (const original of candidates) {
    const after = byId.get(original.findingId);
    if (!after || !after.skepticStatus) {
      outcomes.push({
        findingId: original.findingId,
        findingFingerprint: original.findingFingerprint,
        locationEvidenceId: original.locationEvidenceId,
        status: 'skeptic_check_skipped',
      });
      continue;
    }
    if (after.skepticStatus === 'p0_demoted_by_skeptic') {
      outcomes.push({
        findingId: original.findingId,
        findingFingerprint: original.findingFingerprint,
        locationEvidenceId: original.locationEvidenceId,
        status: 'p0_demoted_by_skeptic',
        demoteTo: after.category === 'suspected' ? 'suspected' : 'P1',
      });
    } else {
      outcomes.push({
        findingId: original.findingId,
        findingFingerprint: original.findingFingerprint,
        locationEvidenceId: original.locationEvidenceId,
        status: after.skepticStatus,
      });
    }
  }
  return outcomes;
}

async function defaultRegisterGatewayLease(
  adminSocket: string,
  adminToken: string,
  payload: {
    runId: string;
    attemptId: string;
    fencingToken: number;
    budget: BudgetPolicy;
    isP0RiskFile?: boolean;
  },
): Promise<{ taskToken: string }> {
  const udsFetch = createUdsFetch(adminSocket);
  const res = await udsFetch('http://kwcr-gateway.local/admin/leases/register', {
    method: 'POST',
    headers: {
      authorization: `Bearer ${adminToken}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(5_000),
  });
  if (!res.ok) {
    void res.body?.cancel().catch(() => undefined);
    throw new Error(`Gateway lease registration failed with HTTP ${res.status}`);
  }
  const data = (await res.json()) as { taskToken?: string };
  if (!data?.taskToken) {
    throw new Error('Gateway lease registration returned empty taskToken');
  }
  return { taskToken: data.taskToken };
}

/**
 * Orchestrates a single end-to-end MR review pipeline:
 * Preflight -> Dual-layer Rules -> Lease & Gateway registration -> `kwcr review` via ProcessSupervisor
 * -> Parent freezes `outputWorkDir` -> `verifyReviewPackage`
 * -> Same-lease local UDS P0 Skeptic check for strong-alert P0s (fallback `skeptic_check_skipped` keeps P0)
 * -> Publish-mode & Kill-Switch gate -> Preview write or atomic Outbox commit.
 */
export async function executeReviewPipeline(
  options: ExecuteReviewPipelineOptions,
): Promise<ExecuteReviewPipelineResult> {
  const clock = options.clock ?? (() => new Date());
  const policy = options.policy ?? DEFAULT_REVIEW_POLICY;
  const switches = options.switches ?? parseControlSwitches(options.env ?? process.env, options.routes);
  const effectivePublishMode = resolveProjectPublishMode(options.job.projectId, options.routes, switches);
  const budget = options.budgetOverride ?? buildBudgetPolicyFromDefaults(policy);

  // 1. Preflight snapshot
  const snapshot = options.prepareSnapshot
    ? await options.prepareSnapshot(options.job)
    : await prepareReviewSnapshot({
        projectId: options.job.projectId,
        baseSha: options.job.baseSha,
        headSha: options.job.headSha,
        snapshotDir: options.snapshotDir,
        bareRepoPath: options.bareRepoPath,
        cacheRoot: options.cacheRoot,
        remoteUrl: options.remoteUrl,
        fetchRefspecs: options.fetchRefspecs,
        clock,
      });

  // 2. Dual-layer trusted rules
  const rules = options.loadRules
    ? await options.loadRules(options.job)
    : await loadEffectiveRules({
        projectId: options.job.projectId,
        gitlabBaseUrl: options.gitlabBaseUrl,
        gitlabReadToken: options.gitlabReadToken,
        gitlabFetch: options.gitlabFetch,
        defaultRulesPath: options.defaultRulesPath,
        repository: options.repository,
        runId: options.job.runId,
        now: clock(),
      });

  // 3. Acquire SQLite lease & register gateway lease
  const attemptId = `attempt-${randomUUID()}`;
  const leaseMs = Math.max(60_000, policy.review_timeout_ms + policy.skeptic_timeout_ms + 30_000);
  const fencingToken = options.udsWriterClient
    ? (
        await options.udsWriterClient.acquireLease({
          runId: options.job.runId,
          attemptId,
          owner: `serve-${process.pid}`,
          leaseMs,
        })
      ).data.fencingToken
    : options.repository.acquireLease({
        runId: options.job.runId,
        attemptId,
        owner: `serve-${process.pid}`,
        leaseMs,
        now: clock(),
      });

  if (fencingToken === undefined) {
    throw new Error(`Failed to acquire lease for runId=${options.job.runId}`);
  }

  const { taskToken } = options.registerGatewayLease
    ? await options.registerGatewayLease({
        runId: options.job.runId,
        attemptId,
        fencingToken,
        budget,
      })
    : await defaultRegisterGatewayLease(
        options.gatewayAdminSocket,
        options.gatewayAdminToken,
        { runId: options.job.runId, attemptId, fencingToken, budget },
      );

  const outputWorkDir = resolve(options.outputWorkDir);
  mkdirSync(outputWorkDir, { recursive: true, mode: 0o700 });

  const request: ReviewRequest = {
    schemaVersion: '1.3',
    runId: options.job.runId,
    attemptId,
    fencingToken,
    projectId: options.job.projectId,
    mrIid: options.job.mrIid,
    targetBranch: options.job.targetBranch,
    mrAuthorUsername: options.job.mrAuthorUsername,
    headCommitAuthorUsername: options.job.headCommitAuthorUsername,
    previousSummaryNoteId: options.job.previousSummaryNoteId,
    previousUnresolvedFindings: options.job.previousUnresolvedFindings,
    reviewKey: options.job.reviewKey,
    snapshot: {
      baseSha: snapshot.baseSha,
      startSha: options.job.startSha,
      headSha: snapshot.headSha,
      targetShaSnapshot: options.job.targetShaSnapshot,
      manifestHash: snapshot.manifestHash,
      snapshotHash: snapshot.snapshotHash,
      readOnlySnapshotDir: snapshot.snapshotDir,
      outputWorkDir,
    },
    policyVersion: policy.policy_version,
    ruleSetVersion: rules.ruleSetVersion,
    trustedRules: rules.trustedRules,
    ranges: snapshot.ranges,
    riskChecks: snapshot.riskChecks,
    lockfilePrechecks: snapshot.lockfilePrechecks,
    reasoningEffort: options.reasoningEffort ?? 'medium',
    budget,
  };

  // 4. Run sandboxed `kwcr review` via ProcessSupervisor (or injected mock worker)
  let workerResult: ProcessResult & { rawReport?: RawReviewReport };
  if (options.runReviewWorker) {
    workerResult = await options.runReviewWorker({ request, taskToken, snapshot });
  } else if (options.supervisor) {
    const requestFile = join(outputWorkDir, 'review-request.json');
    writeFileSync(requestFile, JSON.stringify(request, null, 2), { mode: 0o600 });
    const procInput: ProcessInput = {
      runId: request.runId,
      attemptId: request.attemptId,
      fencingToken: request.fencingToken,
      maxWallClockMs: policy.review_timeout_ms,
      command: options.reviewCommand ?? process.execPath,
      args: options.reviewArgs ?? [
        resolve('dist/cli/index.js'),
        'review',
        '--request',
        requestFile,
      ],
      taskToken,
      snapshotDir: snapshot.snapshotDir,
      outputWorkDir,
    };
    workerResult = await options.supervisor.run(procInput);
  } else {
    throw new Error('executeReviewPipeline requires either supervisor or runReviewWorker');
  }

  // 5. Parent freezes outputWorkDir before independent verification
  freezeOutputWorkDir(outputWorkDir);

  const verifier = options.verifyPackage ?? verifyReviewPackage;
  const baseVerifyOpts: VerifyReviewPackageOptions = {
    request,
    outputWorkDir,
    readOnlySnapshotDir: snapshot.snapshotDir,
    receiptDir: options.receiptDir,
    rawReport: workerResult.rawReport,
    emptyDiffReceipt: snapshot.emptyDiffReceipt,
    requireFrozenOutputDir: true,
    notificationContext: options.notificationContext,
    now: clock(),
  };

  // 6. Initial zero-credential verification (without committing yet so P0 skeptic can run first)
  let verifyOut = verifier(baseVerifyOpts);

  // 7. P0 Skeptic Check on verified `evidence_supported` P0 findings that would trigger strong alerts
  const p0Candidates = verifyOut.verifiedResult.findings.filter(
    (f) =>
      f.verificationStatus === 'verified' &&
      f.category === 'evidence_supported' &&
      f.severity === 'P0',
  );
  const shouldRunSkeptic =
    p0Candidates.length > 0 &&
    (options.forceSkepticCheck === true || isOutboundPublishMode(effectivePublishMode));

  let skepticCheckedCount = 0;
  let skepticDemotedCount = 0;
  let skepticSkippedCount = 0;

  if (shouldRunSkeptic) {
    const skepticFn = options.runSkepticChecks ?? runP0SkepticChecks;
    let skepticOutcomes: SkepticOutcomeInput[];
    try {
      const skepticRes = await skepticFn({
        findings: p0Candidates,
        gatewaySocket: options.gatewaySocket,
        taskToken,
        usageLedger: buildFallbackUsageLedger(workerResult.rawReport),
        timeoutMs: policy.skeptic_timeout_ms,
        budget: {
          maxRequests: budget.maxRequests,
          maxCostUsd: budget.maxCostUsd,
          maxOutputTokens: budget.maxOutputTokens,
        },
        clock,
      });
      skepticCheckedCount = skepticRes.checkedCount;
      skepticDemotedCount = skepticRes.demotedCount;
      skepticSkippedCount = skepticRes.skippedCount;
      skepticOutcomes = toSkepticOutcomes(p0Candidates, skepticRes.findings);
    } catch {
      skepticCheckedCount = p0Candidates.length;
      skepticSkippedCount = p0Candidates.length;
      skepticOutcomes = p0Candidates.map((f) => ({
        findingId: f.findingId,
        findingFingerprint: f.findingFingerprint,
        locationEvidenceId: f.locationEvidenceId,
        status: 'skeptic_check_skipped' as const,
      }));
    }

    verifyOut = verifier({
      ...baseVerifyOpts,
      skepticOutcomes,
      now: clock(),
    });
  }

  // 8. Apply publish_mode & KW_KILL_SWITCH_PUBLISH gate before atomic commit
  const now = clock();
  const filteredDeliveries = filterDeliveriesByPublishMode(
    verifyOut.deliveries,
    effectivePublishMode,
    options.repository,
    request.runId,
    now,
  );

  let previewFilePath: string | undefined;
  if (effectivePublishMode === 'preview_only') {
    previewFilePath =
      options.previewOutputPath ??
      join(dirname(outputWorkDir), `${request.runId}.preview.json`);
    mkdirSync(dirname(resolve(previewFilePath)), { recursive: true, mode: 0o700 });
    writeFileSync(previewFilePath, JSON.stringify(verifyOut.verifiedResult, null, 2), {
      mode: 0o600,
    });
  }

  const prevFingerprints = new Set(
    (request.previousUnresolvedFindings ?? []).map((f) => f.fingerprint),
  );
  const findingsWithResolution = verifyOut.verifiedResult.findings.map((f) => ({
    ...f,
    resolutionStatus: (prevFingerprints.has(f.findingFingerprint) ? 'persisted' : 'new') as
      | 'new'
      | 'persisted',
  }));

  let committed = false;
  if (options.udsWriterClient) {
    const res = await options.udsWriterClient.commitVerifiedResult({
      runId: request.runId,
      attemptId: request.attemptId,
      fencingToken: request.fencingToken,
      executionStatus: verifyOut.verifiedResult.executionStatus,
      coverageStatus: verifyOut.verifiedResult.coverageStatus,
      findingVerdict: verifyOut.verifiedResult.findingVerdict,
      evidencePackageDigest: verifyOut.verifiedResult.packageDigest,
      limitations: verifyOut.verifiedResult.limitations,
      previousFindings: request.previousUnresolvedFindings ?? null,
      unresolved: verifyOut.verifiedResult.unresolvedQuestions,
      result: verifyOut.verifiedResult,
      findings: findingsWithResolution,
      deliveries: filteredDeliveries,
    });
    committed = res.data.committed;
  } else {
    committed = options.repository.commitVerifiedResultWithOutbox({
      runId: request.runId,
      attemptId: request.attemptId,
      fencingToken: request.fencingToken,
      executionStatus: verifyOut.verifiedResult.executionStatus,
      coverageStatus: verifyOut.verifiedResult.coverageStatus,
      findingVerdict: verifyOut.verifiedResult.findingVerdict,
      evidencePackageDigest: verifyOut.verifiedResult.packageDigest,
      limitations: verifyOut.verifiedResult.limitations,
      previousFindings: request.previousUnresolvedFindings ?? null,
      unresolved: verifyOut.verifiedResult.unresolvedQuestions,
      result: verifyOut.verifiedResult,
      findings: findingsWithResolution,
      deliveries: filteredDeliveries,
      now,
    });
  }

  if (options.supervisor && workerResult.leasePath && existsSync(workerResult.leasePath)) {
    try {
      options.supervisor.finishVerify(workerResult.leasePath);
    } catch {
      options.repository.recordAudit('supervisor_finish_verify_skipped', now);
    }
  }

  return {
    runId: request.runId,
    attemptId,
    fencingToken,
    effectivePublishMode,
    verifiedResult: verifyOut.verifiedResult,
    skepticCheckedCount,
    skepticDemotedCount,
    skepticSkippedCount,
    committed,
    enqueuedDeliveries: filteredDeliveries,
    previewFilePath,
  };
}

export interface ServeExecutionConfig {
  gatewaySocket: string;
  adminSocket: string;
  adminToken: string;
  receiptDir: string;
  leaseDir: string;
  cacheRoot: string;
  snapshotRoot: string;
  outputRoot: string;
  defaultRulesPath: string;
  reviewCliPath?: string;
  priceTablePath?: string;
  fetchRefs?: (input: {
    projectId: string;
    remoteUrl: string;
    refspecs: readonly string[];
    gitlabReadToken: string;
    signal?: AbortSignal;
  }) => Promise<void>;
  preflightRetryBackoffMs?: number;
  maxPreflightRetries?: number;
}

export interface PreflightRetryDetails {
  status: 'pending' | 'exhausted' | 'recovered' | 'superseded';
  runId: string;
  attempts: number;
  nextRetryAt?: string;
  lastError?: string;
}

export function validateSameOriginGitRemoteUrl(
  rawRemoteUrl: unknown,
  gitlabBaseUrl: string,
): string {
  if (typeof rawRemoteUrl !== 'string' || rawRemoteUrl.trim().length === 0) {
    throw new Error('GitLab project metadata is missing a valid http_url_to_repo');
  }
  let baseUrl: URL;
  let remoteUrl: URL;
  try {
    baseUrl = new URL(gitlabBaseUrl);
    remoteUrl = new URL(rawRemoteUrl.trim());
  } catch {
    throw new Error('Invalid GitLab base URL or http_url_to_repo');
  }

  const hostLower = remoteUrl.hostname.toLowerCase();
  const isLoopbackHttp =
    remoteUrl.protocol === 'http:' &&
    (hostLower === '127.0.0.1' || hostLower === 'localhost' || hostLower === '[::1]');
  if (remoteUrl.protocol !== 'https:' && !isLoopbackHttp) {
    throw new Error(`Rejected unsafe git remote protocol "${remoteUrl.protocol}"`);
  }
  if (remoteUrl.username || remoteUrl.password) {
    throw new Error('Rejected git remote URL containing embedded credentials');
  }
  if (remoteUrl.origin !== baseUrl.origin) {
    throw new Error(
      `Rejected cross-origin git remote URL: expected origin ${baseUrl.origin}, got ${remoteUrl.origin}`,
    );
  }
  if (remoteUrl.search || remoteUrl.hash) {
    throw new Error('Rejected git remote URL containing query parameters or hash fragments');
  }
  return remoteUrl.href;
}

export function requeueDuePreflightRetries(options: {
  repository: StorageRepository;
  routes: ProjectRoutes;
  env?: NodeJS.ProcessEnv;
  discovery?: DiscoveryService;
  scheduler: FairScheduler;
  now?: Date;
}): string[] {
  const now = options.now ?? new Date();
  const nowMs = now.getTime();
  const allowlist = resolveEffectiveAllowlist(options.routes, options.env ?? process.env);
  if (!allowlist.ok) return [];

  const rows = options.repository.db
    .prepare(
      `SELECT event_key, details_json
       FROM usage_and_audit_log
       WHERE event_type = 'preflight_retry' AND event_key IS NOT NULL
       ORDER BY log_id ASC`,
    )
    .all() as Array<{ event_key: string; details_json: string | null }>;

  const requeued: string[] = [];
  for (const row of rows) {
    let details: PreflightRetryDetails;
    try {
      details = JSON.parse(row.details_json ?? '{}') as PreflightRetryDetails;
    } catch {
      continue;
    }
    if (details.status !== 'pending' || !details.runId) continue;
    if (details.nextRetryAt) {
      const dueMs = Date.parse(details.nextRetryAt);
      if (Number.isFinite(dueMs) && dueMs > nowMs) continue;
    }

    const jobRow = options.repository.db
      .prepare(
        `SELECT run_id, project_id, mr_iid, priority, execution_status
         FROM review_jobs
         WHERE run_id = ?`,
      )
      .get(details.runId) as
      | {
          run_id: string;
          project_id: string;
          mr_iid: number;
          priority: number;
          execution_status: string;
        }
      | undefined;

    if (!jobRow || jobRow.execution_status !== 'QUEUED') {
      continue;
    }
    const pid = Number(jobRow.project_id);
    if (!Number.isSafeInteger(pid) || !allowlist.allowedProjectIds.has(pid)) {
      continue;
    }

    const hydrated = options.discovery?.reconstructJobFromDb(jobRow.run_id);
    const enqueued = options.scheduler.enqueue({
      runId: jobRow.run_id,
      projectId: jobRow.project_id,
      mrIid: jobRow.mr_iid,
      labels: jobRow.priority >= 10 ? ['hotfix'] : [],
      enqueuedAt: now,
      job: hydrated,
    });
    if (enqueued) {
      requeued.push(jobRow.run_id);
    }
  }
  return requeued;
}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

function assertLoopbackHost(host: string): string {
  const normalized = host.trim().toLowerCase();
  if (!LOOPBACK_HOSTS.has(normalized)) {
    throw new Error(
      `Dashboard server refuses to bind non-loopback host "${host}": only 127.0.0.1, localhost, or ::1 are allowed`,
    );
  }
  return normalized === '[::1]' ? '::1' : normalized;
}

function validateExecutionConfig(config: ServeExecutionConfig | undefined): ServeExecutionConfig {
  if (!config) {
    throw new Error(
      'startServe requires executionConfig (gatewaySocket, adminSocket, adminToken, receiptDir, leaseDir, cacheRoot, snapshotRoot, outputRoot, defaultRulesPath) unless custom schedulerHooks or discoverOnly=true is provided',
    );
  }
  const requiredFields = [
    'gatewaySocket',
    'adminSocket',
    'adminToken',
    'receiptDir',
    'leaseDir',
    'cacheRoot',
    'snapshotRoot',
    'outputRoot',
    'defaultRulesPath',
  ] as const;
  const missing = requiredFields.filter((key) => {
    const val = config[key];
    return typeof val !== 'string' || val.trim().length === 0;
  });
  if (missing.length > 0) {
    throw new Error(
      `startServe executionConfig is missing required field(s): ${missing.join(', ')}`,
    );
  }
  return config;
}

function summarizeSnapshotChanges(snapshot: PreparedReviewSnapshot): {
  changedLines: number;
  changedPaths: string[];
} {
  let changedLines = 0;
  const pathSet = new Set<string>();
  for (const range of snapshot.ranges) {
    if (range.newPath) pathSet.add(range.newPath);
    if (range.oldPath) pathSet.add(range.oldPath);
    if (range.newRange) {
      changedLines += Math.max(0, range.newRange[1] - range.newRange[0] + 1);
    } else if (range.oldRange) {
      changedLines += Math.max(0, range.oldRange[1] - range.oldRange[0] + 1);
    }
  }
  return { changedLines, changedPaths: [...pathSet] };
}

export interface StartServeOptions {
  routes: ProjectRoutes;
  policy?: ReviewPolicy;
  env?: NodeJS.ProcessEnv;
  dbPath?: string;
  repository?: StorageRepository;
  gitlabBaseUrl: string;
  gitlabReadToken: string;
  botUsername: string;
  gitlabFetch?: typeof fetch;
  discoveryMode?: DiscoveryMode;
  maxPages?: number;
  // Production execution pipeline configuration (required unless schedulerHooks or discoverOnly=true)
  executionConfig?: ServeExecutionConfig;
  discoverOnly?: boolean;
  // Path A UDS Writer options
  enableUdsWriter?: boolean;
  writerSocketPath?: string;
  internalAuthSecret?: string;
  // Webhook server options (only used outside pull_only mode)
  webhookSecret?: string;
  allowedHosts?: readonly string[];
  allowedOrigins?: readonly string[];
  webhookHost?: string;
  webhookPort?: number;
  // Optional route attachment hook for read-only `/dashboard` (mounted ONLY on standalone loopback server)
  attachRoutes?: (app: FastifyInstance) => Promise<void> | void;
  dashboardHttp?: { host?: string; port: number };
  // ProcessSupervisor & Scheduler options
  supervisorOptions?: Omit<SupervisorOptions, 'repository'>;
  reaperIntervalMs?: number;
  enablePollTimer?: boolean;
  schedulerTickIntervalMs?: number;
  schedulerHooks?: Partial<
    Pick<
      FairSchedulerOptions,
      'runPreflight' | 'runReview' | 'diskProbe' | 'onDiskLow' | 'onBudgetBlocked' | 'onJobError'
    >
  >;
  // Optional overrides for end-to-end execution assembly tests
  prepareSnapshot?: (job: EnqueuedMrJob, snapshotDir: string) => Promise<PreparedReviewSnapshot>;
  loadRules?: (job: EnqueuedMrJob) => Promise<EffectiveRulesResult>;
  executePipeline?: (options: ExecuteReviewPipelineOptions) => Promise<ExecuteReviewPipelineResult>;
  clock?: () => Date;
}

export interface ServeHandle {
  discoveryMode: DiscoveryMode;
  repository: StorageRepository;
  discovery: DiscoveryService;
  scheduler: FairScheduler;
  supervisor?: ProcessSupervisor;
  udsWriter?: UdsWriterHandle;
  webhookServer?: FastifyInstance;
  dashboardServer?: FastifyInstance;
  recovery: LeaseRecoverySummary;
  timers: {
    pollTimer?: NodeJS.Timeout;
    schedulerTickTimer?: NodeJS.Timeout;
  };
  pollOnce: () => Promise<PollOnceSummary>;
  close: () => Promise<void>;
}

/**
 * Starts the `kwcr serve` control plane:
 * 1. Runs `assertServeCredentialsClean` and validates `executionConfig` (fail-closed)
 * 2. Opens SQLite (WAL, busy_timeout=5000), runs expired-lease recovery, and re-enqueues QUEUED/RECEIVED jobs
 * 3. Starts Path A UDS single-writer server (when enabled)
 * 4. Starts Webhook Fastify server ONLY in `webhook` / `webhook_with_fallback` / `hybrid` modes
 *    with mandatory `onEvent` consumer (never mounts `/dashboard`)
 * 5. Starts independent loopback Dashboard Fastify server whenever `attachRoutes` is provided
 * 6. Starts ProcessSupervisor orphan Reaper (30s), keep-alive poll/recovery timer, immediate initial poll,
 *    and keep-alive `scheduler.tick()` timer (neither timer is `unref()`'d).
 */
export async function startServe(options: StartServeOptions): Promise<ServeHandle> {
  const env = options.env ?? process.env;
  // 1. Fail-closed credential isolation check
  assertServeCredentialsClean(env);

  const hasCustomSchedulerHooks = Boolean(
    options.schedulerHooks?.runPreflight && options.schedulerHooks?.runReview,
  );
  const discoverOnly = options.discoverOnly === true;
  const executionConfig =
    !hasCustomSchedulerHooks && !discoverOnly
      ? validateExecutionConfig(options.executionConfig)
      : options.executionConfig;

  const policy = options.policy ?? DEFAULT_REVIEW_POLICY;
  const clock = options.clock ?? (() => new Date());
  const switches = parseControlSwitches(env, options.routes);
  const discoveryMode: DiscoveryMode =
    options.discoveryMode ??
    ((env.KW_DISCOVERY_MODE?.trim() as DiscoveryMode | undefined) || options.routes.discovery.mode);

  // Validate dashboard configuration fail-closed before touching DB or sockets
  let validatedDashboardHttp: { host: string; port: number } | undefined;
  if (options.attachRoutes) {
    if (!options.dashboardHttp) {
      throw new Error('dashboardHttp is required when attachRoutes is provided');
    }
    validatedDashboardHttp = {
      host: assertLoopbackHost(options.dashboardHttp.host ?? '127.0.0.1'),
      port: options.dashboardHttp.port,
    };
  }

  // 2. Initialize SQLite & run startup recovery
  let ownsDb = false;
  let repository = options.repository;
  if (!repository) {
    const dbPath = options.dbPath ?? env.KW_DB_PATH?.trim() ?? './state/kwcr.sqlite';
    if (dbPath !== ':memory:') {
      mkdirSync(dirname(resolve(dbPath)), { recursive: true, mode: 0o700 });
    }
    const db = openDb(dbPath);
    migrate(db);
    repository = new StorageRepository(db);
    ownsDb = true;
  }

  const recovery = recoverExpiredLeases(repository, clock());

  // Pre-create execution directories before ProcessSupervisor & FairScheduler initialization
  // so fresh deployments never deadlock on ENOENT during FairScheduler's statfsSync diskProbe.
  if (executionConfig) {
    for (const dir of [
      executionConfig.snapshotRoot,
      executionConfig.cacheRoot,
      executionConfig.outputRoot,
      executionConfig.leaseDir,
      executionConfig.receiptDir,
    ]) {
      if (typeof dir === 'string' && dir.trim().length > 0) {
        const resolvedDir = resolve(dir);
        mkdirSync(resolvedDir, { recursive: true, mode: 0o700 });
        accessSync(resolvedDir, constants.R_OK | constants.W_OK | constants.X_OK);
      }
    }
  }

  // 3. ProcessSupervisor & orphan Reaper (30s)
  let supervisor: ProcessSupervisor | undefined;
  if (options.supervisorOptions) {
    supervisor = new ProcessSupervisor({
      ...options.supervisorOptions,
      repository,
    });
    supervisor.startReaper(options.reaperIntervalMs ?? 30_000);
  } else if (executionConfig && !hasCustomSchedulerHooks && !discoverOnly) {
    supervisor = new ProcessSupervisor({
      leaseDir: executionConfig.leaseDir,
      gatewaySocket: executionConfig.gatewaySocket,
      adminSocket: executionConfig.adminSocket,
      adminToken: executionConfig.adminToken,
      repository,
    });
    supervisor.startReaper(options.reaperIntervalMs ?? 30_000);
  }

  // Shared refs so production runPreflight/runReview can reconstruct DB jobs and interact with scheduler
  let discoveryRef: DiscoveryService | undefined;
  let schedulerRef: FairScheduler | undefined;

  // 4. Two-stage fair concurrent scheduler (real execution pipeline or explicit custom hooks)
  const gitCache = executionConfig
    ? new GitRepoCache({ cacheRoot: executionConfig.cacheRoot })
    : undefined;
  const pipelineRunner = options.executePipeline ?? executeReviewPipeline;

  const productionRunPreflight: FairSchedulerOptions['runPreflight'] = async (scheduledJob) => {
    if (!executionConfig) {
      throw new Error('Cannot run preflight without executionConfig');
    }
    const job =
      scheduledJob.job ?? discoveryRef?.reconstructJobFromDb(scheduledJob.runId);
    if (!job) {
      throw new Error(`Unable to reconstruct job metadata for runId=${scheduledJob.runId}`);
    }

    // Mark job as PREFLIGHT only if still waiting (never overwrite SUPERSEDED/CANCELED)
    const claimRes = repository.db
      .prepare(
        `UPDATE review_jobs SET execution_status = 'PREFLIGHT', updated_at = ?
         WHERE run_id = ? AND execution_status IN ('RECEIVED', 'QUEUED')`,
      )
      .run(clock().toISOString(), job.runId);

    if (claimRes.changes === 0) {
      const currentRow = repository.db
        .prepare('SELECT execution_status FROM review_jobs WHERE run_id = ?')
        .get(job.runId) as { execution_status: string } | undefined;
      if (currentRow && currentRow.execution_status !== 'PREFLIGHT') {
        schedulerRef?.cancelQueued(job.runId);
        return {};
      }
    }

    const retryKey = `pf_retry:${job.runId}`;
    try {
      const snapshotDir = resolve(executionConfig.snapshotRoot, job.runId);
      mkdirSync(resolve(executionConfig.snapshotRoot), { recursive: true, mode: 0o700 });

      const snapshot = options.prepareSnapshot
        ? await options.prepareSnapshot(job, snapshotDir)
        : await (async () => {
            const bareRepoPath = await gitCache!.ensureBareRepo(job.projectId);
            const hasBase = await gitCache!.hasCommit(job.projectId, job.baseSha);
            const hasHead = await gitCache!.hasCommit(job.projectId, job.headSha);
            if (!hasBase || !hasHead) {
              const fetchImpl = options.gitlabFetch ?? fetch;
              const baseNormalized = new URL(options.gitlabBaseUrl).href.replace(/\/+$/, '');
              const projectApiUrl = `${baseNormalized}/api/v4/projects/${encodeURIComponent(job.projectId)}`;
              const metaRes = await fetchImpl(projectApiUrl, {
                method: 'GET',
                redirect: 'error',
                signal: AbortSignal.timeout(10_000),
                headers: { 'PRIVATE-TOKEN': options.gitlabReadToken },
              });
              if (!metaRes.ok) {
                void metaRes.body?.cancel().catch(() => undefined);
                throw new Error(
                  `GitLab project metadata GET failed for ${job.projectId} with HTTP ${metaRes.status}`,
                );
              }
              const projectMeta = (await metaRes.json()) as { http_url_to_repo?: unknown } | null;
              const remoteUrl = validateSameOriginGitRemoteUrl(
                projectMeta?.http_url_to_repo,
                options.gitlabBaseUrl,
              );

              const invokeFetchRefs = async (refspecs: readonly string[]) => {
                if (executionConfig.fetchRefs) {
                  await executionConfig.fetchRefs({
                    projectId: job.projectId,
                    remoteUrl,
                    refspecs,
                    gitlabReadToken: options.gitlabReadToken,
                  });
                } else {
                  await gitCache!.fetchRefs(job.projectId, remoteUrl, refspecs, undefined, {
                    gitlabReadToken: options.gitlabReadToken,
                  });
                }
              };

              try {
                await invokeFetchRefs([job.baseSha, job.headSha]);
              } catch {
                await invokeFetchRefs([
                  `refs/merge-requests/${job.mrIid}/head`,
                  `refs/heads/${job.targetBranch}`,
                ]);
              }
            }

            return prepareReviewSnapshot({
              projectId: job.projectId,
              baseSha: job.baseSha,
              headSha: job.headSha,
              snapshotDir,
              cacheRoot: executionConfig.cacheRoot,
              bareRepoPath,
              clock,
            });
          })();

      const rules = options.loadRules
        ? await options.loadRules(job)
        : await loadEffectiveRules({
            projectId: job.projectId,
            gitlabBaseUrl: options.gitlabBaseUrl,
            gitlabReadToken: options.gitlabReadToken,
            gitlabFetch: options.gitlabFetch,
            defaultRulesPath: executionConfig.defaultRulesPath,
            repository,
            runId: job.runId,
            now: clock(),
          });

      const prevRetry = repository.getAuditCursor<PreflightRetryDetails>(
        'preflight_retry',
        retryKey,
      );
      if (prevRetry?.details?.status === 'pending') {
        repository.upsertAuditCursor(
          'preflight_retry',
          retryKey,
          {
            status: 'recovered',
            runId: job.runId,
            attempts: prevRetry.details.attempts,
          } satisfies PreflightRetryDetails,
          clock(),
          { monotonic: false },
        );
      }

      const { changedLines, changedPaths } = summarizeSnapshotChanges(snapshot);
      const isP0Risk = isP0RiskPathMatch(changedPaths, policy.p0_risk_path_patterns);

      return {
        changedLines,
        changedPaths,
        isP0Risk,
        data: { job, snapshot, rules },
      };
    } catch (error) {
      const now = clock();
      const nowIso = now.toISOString();
      const existing = repository.getAuditCursor<PreflightRetryDetails>(
        'preflight_retry',
        retryKey,
      );
      const prevAttempts =
        typeof existing?.details?.attempts === 'number' &&
        Number.isInteger(existing.details.attempts) &&
        existing.details.attempts >= 0
          ? existing.details.attempts
          : 0;
      const attempts = prevAttempts + 1;
      const maxPreflightRetries = Math.max(1, executionConfig.maxPreflightRetries ?? 3);
      const baseBackoffMs = Math.max(10, executionConfig.preflightRetryBackoffMs ?? 1_000);
      const lastError = error instanceof Error ? error.message : String(error);

      if (attempts < maxPreflightRetries) {
        const cas = repository.db
          .prepare(
            `UPDATE review_jobs
             SET execution_status = 'QUEUED', updated_at = ?
             WHERE run_id = ? AND execution_status = 'PREFLIGHT'`,
          )
          .run(nowIso, job.runId);
        if (cas.changes > 0) {
          const backoffMs = Math.min(60_000, baseBackoffMs * 2 ** Math.min(attempts - 1, 5));
          const nextRetryAt = new Date(now.getTime() + backoffMs).toISOString();
          repository.upsertAuditCursor(
            'preflight_retry',
            retryKey,
            {
              status: 'pending',
              runId: job.runId,
              attempts,
              nextRetryAt,
              lastError,
            } satisfies PreflightRetryDetails,
            now,
            { monotonic: false },
          );
        } else if (existing?.details?.status === 'pending') {
          repository.upsertAuditCursor(
            'preflight_retry',
            retryKey,
            {
              status: 'superseded',
              runId: job.runId,
              attempts,
              lastError,
            } satisfies PreflightRetryDetails,
            now,
            { monotonic: false },
          );
        }
      } else {
        repository.db
          .prepare(
            `UPDATE review_jobs
             SET execution_status = 'FAILED', updated_at = ?
             WHERE run_id = ? AND execution_status = 'PREFLIGHT'`,
          )
          .run(nowIso, job.runId);
        repository.upsertAuditCursor(
          'preflight_retry',
          retryKey,
          {
            status: 'exhausted',
            runId: job.runId,
            attempts,
            lastError,
          } satisfies PreflightRetryDetails,
          now,
          { monotonic: false },
        );
      }
      throw error;
    }
  };

  const productionRunReview: FairSchedulerOptions['runReview'] = async (
    scheduledJob,
    preflight,
  ) => {
    if (!executionConfig) {
      throw new Error('Cannot run review without executionConfig');
    }
    const preflightData = preflight.data as
      | {
          job?: EnqueuedMrJob;
          snapshot?: PreparedReviewSnapshot;
          rules?: EffectiveRulesResult;
        }
      | undefined;
    const job =
      preflightData?.job ??
      scheduledJob.job ??
      discoveryRef?.reconstructJobFromDb(scheduledJob.runId);
    if (!job) {
      throw new Error(`Unable to reconstruct job metadata for runId=${scheduledJob.runId}`);
    }

    const outputWorkDir = resolve(executionConfig.outputRoot, job.runId);
    mkdirSync(outputWorkDir, { recursive: true, mode: 0o700 });
    const requestFile = join(outputWorkDir, 'review-request.json');
    const reviewCliPath = resolve(executionConfig.reviewCliPath ?? 'dist/cli/index.js');
    const reviewArgs = [
      reviewCliPath,
      'review',
      '--request',
      requestFile,
      ...(executionConfig.priceTablePath ? ['--price-table', executionConfig.priceTablePath] : []),
    ];

    const route = options.routes.projects.find((p) => String(p.project_id) === job.projectId);
    const notificationContext: VerifierNotificationContext | undefined = route
      ? {
          projectName: `project-${job.projectId}`,
          mrTitle: job.mrTitle || `MR !${job.mrIid}`,
          mrUrl:
            job.mrUrl ??
            `${options.gitlabBaseUrl.replace(/\/+$/, '')}/projects/${encodeURIComponent(job.projectId)}/merge_requests/${job.mrIid}`,
          targetChatGroupId: route.feishu_group_id,
          reviewerOpenIds: route.reviewer_open_ids,
        }
      : undefined;

    await pipelineRunner({
      job,
      repository,
      routes: options.routes,
      policy,
      switches: parseControlSwitches(env, options.routes),
      env,
      gitlabBaseUrl: options.gitlabBaseUrl,
      gitlabReadToken: options.gitlabReadToken,
      gitlabFetch: options.gitlabFetch,
      defaultRulesPath: executionConfig.defaultRulesPath,
      gatewaySocket: executionConfig.gatewaySocket,
      gatewayAdminSocket: executionConfig.adminSocket,
      gatewayAdminToken: executionConfig.adminToken,
      receiptDir: executionConfig.receiptDir,
      snapshotDir:
        preflightData?.snapshot?.snapshotDir ??
        resolve(executionConfig.snapshotRoot, job.runId),
      outputWorkDir,
      cacheRoot: executionConfig.cacheRoot,
      reviewCommand: process.execPath,
      reviewArgs,
      supervisor,
      notificationContext,
      clock,
      ...(preflightData?.snapshot ? { prepareSnapshot: async () => preflightData.snapshot! } : {}),
      ...(preflightData?.rules ? { loadRules: async () => preflightData.rules! } : {}),
    });
  };

  const discoverOnlyGuard = async () => {
    throw new Error('Scheduler execution is disabled in discoverOnly mode');
  };

  const scheduler = new FairScheduler({
    maxWorkers: policy.max_workers,
    maxPerProject: policy.max_per_project,
    smallMrLinesThreshold: policy.small_mr_lines_threshold,
    hotfixLabels: policy.hotfix_labels,
    starvationBoostSec: policy.starvation_boost_sec,
    minFreeDiskMb: policy.min_free_disk_mb,
    minFreeInodes: policy.min_free_inodes,
    p0RiskPathPatterns: policy.p0_risk_path_patterns,
    diskPath: executionConfig?.snapshotRoot ?? process.cwd(),
    isGlobalPaused: () =>
      parseControlSwitches(env, options.routes).globalPause || switches.globalPause,
    getBudgetState: () => {
      const status = repository.getDailyBudgetStatus({
        dailyBudgetUsd: policy.budget_defaults.daily_budget_usd,
        action: policy.budget_defaults.action,
        now: clock(),
      });
      return { blocked: status.blocked, action: status.action };
    },
    clock,
    diskProbe: options.schedulerHooks?.diskProbe,
    onDiskLow: options.schedulerHooks?.onDiskLow,
    onBudgetBlocked: options.schedulerHooks?.onBudgetBlocked,
    onJobError:
      options.schedulerHooks?.onJobError ??
      ((job, stage) => {
        try {
          if (stage === 'preflight' && hasCustomSchedulerHooks) {
            repository.db
              .prepare(
                `UPDATE review_jobs
                 SET execution_status = 'QUEUED', updated_at = ?
                 WHERE run_id = ? AND execution_status = 'PREFLIGHT'`,
              )
              .run(clock().toISOString(), job.runId);
          }
          repository.recordAudit(`scheduler_${stage}_error`, clock());
        } catch {
          // Ignore if DB already closed
        }
      }),
    runPreflight: hasCustomSchedulerHooks
      ? options.schedulerHooks!.runPreflight!
      : discoverOnly
        ? discoverOnlyGuard
        : productionRunPreflight,
    runReview: hasCustomSchedulerHooks
      ? options.schedulerHooks!.runReview!
      : discoverOnly
        ? discoverOnlyGuard
        : productionRunReview,
  });
  schedulerRef = scheduler;

  // 5. Discovery service
  const discovery = new DiscoveryService({
    repository,
    routes: options.routes,
    gitlabBaseUrl: options.gitlabBaseUrl,
    gitlabReadToken: options.gitlabReadToken,
    botUsername: options.botUsername,
    policy,
    env,
    gitlabFetch: options.gitlabFetch,
    clock,
    maxPages: options.maxPages,
    onPreempt: async (runId, fencingToken) => {
      scheduler.cancelQueued(runId);
      await supervisor?.supersede(runId, fencingToken);
    },
    onJobEnqueued: (job) => {
      if (discoverOnly && !hasCustomSchedulerHooks) return;
      scheduler.enqueue({
        runId: job.runId,
        projectId: job.projectId,
        mrIid: job.mrIid,
        labels: job.labels,
        enqueuedAt: clock(),
        job,
      });
    },
  });
  discoveryRef = discovery;

  // 6. Path A UDS single-writer server, Webhook server, Dashboard server, and keep-alive timers
  let udsWriter: UdsWriterHandle | undefined;
  let webhookServer: FastifyInstance | undefined;
  let dashboardServer: FastifyInstance | undefined;
  let pollTimer: NodeJS.Timeout | undefined;
  let schedulerTickTimer: NodeJS.Timeout | undefined;

  const cleanupOnBootFailure = async () => {
    clearInterval(pollTimer);
    clearInterval(schedulerTickTimer);
    supervisor?.stopReaper();
    if (webhookServer) await webhookServer.close().catch(() => undefined);
    if (dashboardServer) await dashboardServer.close().catch(() => undefined);
    if (udsWriter) await udsWriter.close().catch(() => undefined);
    if (ownsDb) repository.db.close();
  };

  try {
    const enableUdsWriter =
      options.enableUdsWriter ?? Boolean(options.writerSocketPath || env.KW_WRITER_SOCKET);
    if (enableUdsWriter) {
      const writerSocketPath =
        options.writerSocketPath ?? env.KW_WRITER_SOCKET?.trim() ?? './state/writer.sock';
      const internalAuthSecret =
        options.internalAuthSecret ?? env.KW_INTERNAL_AUTH_SECRET?.trim() ?? '';
      udsWriter = await startUdsWriterServer({
        socketPath: writerSocketPath,
        authSecret: internalAuthSecret,
        repository,
        clock,
      });
    }

    // 7. Webhook Fastify server (STRICTLY skipped in pull_only mode; NEVER mounts /dashboard)
    if (discoveryMode !== 'pull_only') {
      const webhookSecret = options.webhookSecret ?? env.KW_WEBHOOK_SECRET?.trim() ?? '';
      if (!webhookSecret) {
        throw new Error(`KW_WEBHOOK_SECRET is required in discovery mode "${discoveryMode}"`);
      }
      const allowedHosts =
        options.allowedHosts ??
        (env.KW_ALLOWED_HOSTS ?? '')
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean);
      const allowedOrigins =
        options.allowedOrigins ??
        (env.KW_ALLOWED_ORIGINS ?? '')
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean);

      webhookServer = await createWebhookServer({
        repository,
        routes: options.routes,
        env,
        webhookSecret,
        allowedHosts,
        allowedOrigins,
        clock,
        onEvent: async (event) => {
          await discovery.consumeWebhookEvent(event);
        },
      });
      await webhookServer.listen({
        host: options.webhookHost ?? '127.0.0.1',
        port: options.webhookPort ?? 8080,
      });
    }

    // 8. Standalone loopback Dashboard server (independent of discoveryMode)
    if (options.attachRoutes && validatedDashboardHttp) {
      dashboardServer = fastify({ logger: false });
      await options.attachRoutes(dashboardServer);
      await dashboardServer.listen({
        host: validatedDashboardHttp.host,
        port: validatedDashboardHttp.port,
      });
    }

    // 9. Startup recovery: re-enqueue persisted RECEIVED / QUEUED jobs for allowlisted projects
    if (!discoverOnly || hasCustomSchedulerHooks) {
      const allowlist = resolveEffectiveAllowlist(options.routes, env);
      if (allowlist.ok) {
        const queuedRows = repository.db
          .prepare(
            `SELECT run_id, project_id, mr_iid, priority
             FROM review_jobs
             WHERE execution_status IN ('RECEIVED', 'QUEUED')
             ORDER BY priority DESC, created_at ASC`,
          )
          .all() as Array<{
          run_id: string;
          project_id: string;
          mr_iid: number;
          priority: number;
        }>;
        for (const row of queuedRows) {
          const pid = Number(row.project_id);
          if (!Number.isSafeInteger(pid) || !allowlist.allowedProjectIds.has(pid)) continue;
          const hydrated = discovery.reconstructJobFromDb(row.run_id);
          scheduler.enqueue({
            runId: row.run_id,
            projectId: row.project_id,
            mrIid: row.mr_iid,
            labels: row.priority >= 10 ? ['hotfix'] : [],
            enqueuedAt: clock(),
            job: hydrated,
          });
        }
      }
    }

    // 10. Keep-alive poll/recovery timer, immediate initial poll, and periodic scheduler.tick()
    const enablePollTimer = options.enablePollTimer ?? true;
    const runScheduledCycle = () =>
      discoveryMode === 'webhook'
        ? discovery.recoverPendingAndRecheck()
        : discovery.pollOnce();

    if (enablePollTimer) {
      const intervalMs =
        discoveryMode === 'pull_only'
          ? (options.routes.discovery.poll_interval_sec || policy.poll_interval_sec) * 1000
          : policy.fallback_poll_interval_sec * 1000;

      if (intervalMs > 0) {
        // NEVER call .unref() so daemon mode keeps the Node event loop alive
        pollTimer = setInterval(() => {
          void runScheduledCycle().catch(() => {
            try {
              repository.recordAudit('discovery_poll_timer_failed', clock());
            } catch {
              // Ignore if DB already closed
            }
          });
        }, intervalMs);
      }

      // Immediately trigger first discovery/recovery cycle asynchronously (mutex-protected)
      void runScheduledCycle().catch(() => {
        try {
          repository.recordAudit('discovery_initial_poll_failed', clock());
        } catch {
          // Ignore if DB already closed
        }
      });
    }

    if (enablePollTimer || options.schedulerTickIntervalMs !== undefined) {
      const tickMs = Math.max(10, options.schedulerTickIntervalMs ?? 1_000);
      // NEVER call .unref() so queued backlog recovery stays alive in daemon mode
      schedulerTickTimer = setInterval(() => {
        if (!discoverOnly || hasCustomSchedulerHooks) {
          try {
            requeueDuePreflightRetries({
              repository,
              routes: options.routes,
              env,
              discovery,
              scheduler,
              now: clock(),
            });
          } catch {
            // Ignore if DB already closed during shutdown
          }
        }
        scheduler.tick();
      }, tickMs);
    }
  } catch (error) {
    await cleanupOnBootFailure();
    throw error;
  }

  let closed = false;
  return {
    discoveryMode,
    repository,
    discovery,
    scheduler,
    supervisor,
    udsWriter,
    webhookServer,
    dashboardServer,
    recovery,
    timers: {
      pollTimer,
      schedulerTickTimer,
    },
    pollOnce: () => discovery.pollOnce(),
    close: async () => {
      if (closed) return;
      closed = true;
      clearInterval(pollTimer);
      clearInterval(schedulerTickTimer);
      supervisor?.stopReaper();
      if (webhookServer) await webhookServer.close();
      if (dashboardServer) await dashboardServer.close();
      if (udsWriter) await udsWriter.close();
      await discovery.waitForActivePoll();
      await scheduler.drain();
      if (ownsDb) repository.db.close();
    },
  };
}
