import { randomUUID } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import type { CoverageStatus, DeliveryStatus, RawUsage, ReportFindingVerdict, VerifiedFinding } from '../contracts/index.js';
import { inTransaction } from './db.js';

const iso = (date = new Date()) => date.toISOString();
const shanghaiDay = new Intl.DateTimeFormat('sv-SE', { timeZone: 'Asia/Shanghai', dateStyle: 'short' });
const eligible = `(d.run_id IS NULL OR EXISTS (
  SELECT 1 FROM review_jobs j WHERE j.run_id = d.run_id AND j.fencing_token = d.fencing_token
    AND j.execution_status NOT IN ('CANCELED', 'SUPERSEDED')
))`;
const pending = "d.delivery_status IN ('PENDING','RETRY_WAIT')";
const dependency = `(d.depends_on_delivery_key IS NULL OR EXISTS (
  SELECT 1 FROM publish_deliveries p WHERE p.delivery_key = d.depends_on_delivery_key
    AND p.channel = 'gitlab' AND p.item_type = 'summary' AND p.delivery_status = 'SENT'
    AND json_type(p.receipt_json, '$.discussion_url') = 'text'
    AND instr(json_extract(p.receipt_json, '$.discussion_url'), '#note_') > 0
    AND substr(json_extract(p.receipt_json, '$.discussion_url'),
      instr(json_extract(p.receipt_json, '$.discussion_url'), '#note_') + 6) NOT GLOB '*[^0-9]*'
    AND length(substr(json_extract(p.receipt_json, '$.discussion_url'),
      instr(json_extract(p.receipt_json, '$.discussion_url'), '#note_') + 6)) > 0
    AND (d.source_engine = 'dsh_legacy' OR EXISTS (
      SELECT 1 FROM review_jobs source JOIN review_jobs target
        ON source.project_id = target.project_id AND source.mr_iid = target.mr_iid
        AND source.head_sha = target.head_sha AND source.target_branch = target.target_branch
      WHERE source.run_id = p.run_id AND target.run_id = d.run_id AND p.source_engine = 'kw_v1.3'
    ))
))`;
const anchor = `(SELECT json_extract(p.receipt_json, '$.discussion_url') FROM publish_deliveries p
  WHERE p.delivery_key = d.depends_on_delivery_key)`;

export interface OutboxInput {
  deliveryKey: string;
  dependsOnDeliveryKey?: string;
  sourceEngine: 'kw_v1.3' | 'dsh_legacy';
  channel: 'gitlab' | 'feishu';
  targetId: string;
  itemType: 'summary' | 'inline' | 'previous_summary' | 'review' | 'ops' | 'weekly';
  payload: unknown;
}

export interface OutboxDelivery {
  delivery_id: number;
  delivery_key: string;
  run_id: string | null;
  fencing_token: number | null;
  target_id: string;
  source_engine: OutboxInput['sourceEngine'];
  item_type: OutboxInput['itemType'];
  delivery_status: DeliveryStatus;
  claim_id: string | null;
  retry_count: number;
  discussion_url: string | null;
  depends_on_delivery_key: string | null;
  payload_json: string;
}

export type AmbiguousResolutionStatus = 'SENT' | 'RETRY_WAIT' | 'SUPERSEDED' | 'FAILED_FINAL';

export interface ResolveAmbiguousDeliveryInput {
  deliveryKey: string;
  status: AmbiguousResolutionStatus;
  receipt?: unknown;
  nextRetryAt?: Date;
  now?: Date;
}

type Resolution = 'new' | 'persisted' | 'resolved' | 'ignored';
type OutboxAck = Exclude<DeliveryStatus, 'PENDING'>;

interface VerifiedCommit {
  runId: string;
  attemptId: string;
  fencingToken: number;
  executionStatus: 'COMPLETED' | 'PARTIAL' | 'FAILED';
  coverageStatus: CoverageStatus;
  findingVerdict: ReportFindingVerdict;
  evidencePackageDigest?: string;
  limitations?: string[];
  previousFindings?: unknown;
  unresolved?: unknown;
  result: unknown;
  findings?: (VerifiedFinding & { resolutionStatus: Resolution })[];
  deliveries?: OutboxInput[];
  now?: Date;
}

export class StorageRepository {
  constructor(readonly db: DatabaseSync) {}

  recordAudit(eventType: string, now = new Date(), key?: string): void {
    this.db.prepare(`INSERT INTO usage_and_audit_log(event_type, event_key, occurred_at)
      VALUES (?, ?, ?) ON CONFLICT DO NOTHING`).run(eventType, key ?? null, iso(now));
  }

  upsertAuditCursor(
    eventType: string, key: string, details: unknown, now = new Date(), options?: { monotonic?: boolean },
  ): boolean {
    if (!eventType || !key) throw new RangeError('Invalid audit cursor eventType or key');
    const condition = options?.monotonic === false
      ? ''
      : 'WHERE excluded.occurred_at >= usage_and_audit_log.occurred_at';
    const result = this.db.prepare(`INSERT INTO usage_and_audit_log(event_type, event_key, details_json, occurred_at)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(event_type, event_key) WHERE event_key IS NOT NULL
      DO UPDATE SET details_json = excluded.details_json, occurred_at = excluded.occurred_at
      ${condition}`)
      .run(eventType, key, JSON.stringify(details), iso(now));
    return result.changes !== 0;
  }

  getAuditCursor<T = unknown>(eventType: string, key: string): { details: T; occurredAt: string } | undefined {
    const row = this.db.prepare(`SELECT details_json, occurred_at FROM usage_and_audit_log
      WHERE event_type = ? AND event_key = ?`).get(eventType, key) as
      | { details_json: string | null; occurred_at: string }
      | undefined;
    if (!row) return undefined;
    return {
      details: (row.details_json === null ? null : JSON.parse(row.details_json)) as T,
      occurredAt: row.occurred_at,
    };
  }

  acquireLease(input: { runId: string; attemptId: string; owner: string; leaseMs: number; now?: Date }): number | undefined {
    const now = iso(input.now);
    const expiresAt = iso(new Date(Date.parse(now) + input.leaseMs));
    if (!(input.leaseMs > 0) || expiresAt <= now) throw new RangeError('Invalid lease duration');
    return inTransaction(this.db, () => {
      const row = this.db.prepare(`UPDATE review_jobs SET fencing_token = fencing_token + 1, lease_owner = ?,
        lease_expires_at = ?, execution_status = 'RUNNING', updated_at = ?
        WHERE run_id = ? AND execution_status IN ('RECEIVED','QUEUED','PREFLIGHT','RUNNING','VERIFYING')
          AND (lease_expires_at IS NULL OR lease_expires_at <= ?) RETURNING fencing_token`)
        .get(input.owner, expiresAt, now, input.runId, now);
      if (!row) return undefined;
      const token = Number(row.fencing_token);
      this.db.prepare(`INSERT INTO review_attempts(attempt_id, run_id, fencing_token, started_at)
        VALUES (?, ?, ?, ?)`).run(input.attemptId, input.runId, token, now);
      return token;
    });
  }

  revokeLease(runId: string, fencingToken: number, status: 'CANCELED' | 'SUPERSEDED' | 'QUEUED', now = new Date()): number | undefined {
    return inTransaction(this.db, () => {
      const row = this.db.prepare(`UPDATE review_jobs SET fencing_token = fencing_token + 1,
        lease_owner = NULL, lease_expires_at = NULL, execution_status = ?, updated_at = ?
        WHERE run_id = ? AND fencing_token = ? AND execution_status NOT IN ('CANCELED','SUPERSEDED')
        AND (? != 'QUEUED' OR execution_status IN ('RUNNING','VERIFYING','PREFLIGHT'))
        RETURNING fencing_token`).get(status, iso(now), runId, fencingToken, status);
      if (!row) return undefined;
      if (status !== 'QUEUED') {
        const revoked = this.db.prepare(`UPDATE publish_deliveries SET delivery_status = CASE
          WHEN send_started_at IS NOT NULL THEN 'AMBIGUOUS'
          WHEN channel = 'feishu' THEN 'SKIPPED' ELSE ? END, updated_at = ?
          WHERE run_id = ? AND delivery_status IN ('PENDING','RETRY_WAIT')
          RETURNING delivery_key, channel, item_type, delivery_status`)
          .all(status === 'SUPERSEDED' ? status : 'SKIPPED', iso(now), runId);
        for (const delivery of revoked) {
          if (delivery.channel === 'gitlab' && delivery.item_type === 'summary' &&
            delivery.delivery_status === 'SUPERSEDED') {
            this.cascadeOnGitLabSuperseded(String(delivery.delivery_key), now);
          }
        }
      }
      return Number(row.fencing_token);
    });
  }

  private insertDelivery(delivery: OutboxInput, now: string, runId?: string, fencingToken?: number): boolean {
    const result = this.db.prepare(`INSERT INTO publish_deliveries(
      delivery_key, run_id, fencing_token, depends_on_delivery_key, source_engine,
      channel, target_id, item_type, payload_json, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(delivery_key) DO NOTHING`).run(
      delivery.deliveryKey, runId ?? null, fencingToken ?? null, delivery.dependsOnDeliveryKey ?? null,
      delivery.sourceEngine, delivery.channel, delivery.targetId, delivery.itemType, JSON.stringify(delivery.payload),
      now, now,
    );
    return result.changes !== 0;
  }

  enqueueIndependentDelivery(delivery: OutboxInput, now = new Date()): boolean {
    if (delivery.channel !== 'feishu' || (delivery.itemType === 'review' && delivery.sourceEngine !== 'dsh_legacy') ||
      !['review', 'ops', 'weekly'].includes(delivery.itemType)) throw new Error('Invalid independent delivery');
    return this.insertDelivery(delivery, iso(now));
  }

  commitVerifiedResultWithOutbox(input: VerifiedCommit): boolean {
    const now = iso(input.now);
    return inTransaction(this.db, () => {
      const result = this.db.prepare(`UPDATE review_jobs SET execution_status = ?, coverage_status = ?,
        finding_verdict = ?, lease_owner = NULL, lease_expires_at = NULL, updated_at = ?
        WHERE run_id = ? AND fencing_token = ? AND execution_status IN ('RUNNING', 'VERIFYING')
        AND EXISTS (SELECT 1 FROM review_attempts a WHERE a.attempt_id = ?
          AND a.run_id = review_jobs.run_id AND a.fencing_token = review_jobs.fencing_token)`)
        .run(input.executionStatus, input.coverageStatus, input.findingVerdict, now,
          input.runId, input.fencingToken, input.attemptId);
      if (result.changes === 0) {
        this.recordAudit('verified_result_cas_miss', input.now);
        return false;
      }
      this.db.prepare(`INSERT INTO verified_results(run_id, attempt_id, fencing_token, evidence_package_digest,
        coverage_status, limitations_json, previous_findings_json, unresolved_json, result_json, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(input.runId, input.attemptId, input.fencingToken,
          input.evidencePackageDigest ?? null, input.coverageStatus, JSON.stringify(input.limitations ?? []),
          JSON.stringify(input.previousFindings ?? null), JSON.stringify(input.unresolved ?? null),
          JSON.stringify(input.result), now);

      const insertFinding = this.db.prepare(`INSERT INTO findings
        SELECT run_id, ?, ?, project_id, mr_iid, ?, ?, ?, ?, ?, ?, ? FROM review_jobs WHERE run_id = ?`);
      for (const finding of input.findings ?? []) {
        insertFinding.run(finding.findingId, finding.findingFingerprint, finding.path, finding.ruleId ?? null,
          finding.severity, finding.verificationStatus, finding.verificationNote ?? null,
          finding.skepticStatus ?? null, finding.resolutionStatus, input.runId);
      }
      for (const delivery of input.deliveries ?? []) this.insertDelivery(delivery, now, input.runId, input.fencingToken);
      return true;
    });
  }

  listOutboxDeliveries(channel: OutboxInput['channel'], now = new Date()): OutboxDelivery[] {
    return this.db.prepare(`SELECT d.*, ${anchor} AS discussion_url FROM publish_deliveries d
      WHERE d.channel = ? AND ${pending} AND ${eligible} AND ${dependency}
        AND (d.claim_id IS NULL OR (d.claim_expires_at <= ? AND d.send_started_at IS NULL))
        AND (d.next_retry_at IS NULL OR d.next_retry_at <= ?) ORDER BY d.delivery_id`)
      .all(channel, iso(now), iso(now)) as unknown as OutboxDelivery[];
  }

  expireOutboxClaims(now = new Date(), channel: OutboxInput['channel'] = 'feishu'): number {
    return Number(this.db.prepare(`UPDATE publish_deliveries AS d SET delivery_status = 'AMBIGUOUS', updated_at = ?
      WHERE ${pending} AND channel = ? AND claim_expires_at <= ? AND send_started_at IS NOT NULL`)
      .run(iso(now), channel, iso(now)).changes);
  }

  claimOutboxDeliveries(options: {
    channel: OutboxInput['channel']; deliveryIds?: number[]; limit?: number; leaseMs?: number; now?: Date;
  }): OutboxDelivery[] {
    const now = options.now ?? new Date();
    const until = iso(new Date(+now + (options.leaseMs ?? 60_000)));
    if (until <= iso(now)) throw new RangeError('Invalid claim duration');
    return inTransaction(this.db, () => {
      this.expireOutboxClaims(now, options.channel);
      const selected = options.deliveryIds && new Set(options.deliveryIds);
      const rows = this.listOutboxDeliveries(options.channel, now)
        .filter(row => !selected || selected.has(row.delivery_id)).slice(0, options.limit ?? 100);
      const claimId = randomUUID();
      const update = this.db.prepare(`UPDATE publish_deliveries SET claim_id = ?, claim_expires_at = ?, updated_at = ?
        WHERE delivery_id = ?`);
      for (const row of rows) update.run(claimId, until, iso(now), row.delivery_id);
      return rows.map(row => ({ ...row, claim_id: claimId }));
    });
  }

  startOutboxSend(rows: OutboxDelivery[], snapshot: unknown, now = new Date()): boolean {
    if (!rows.length) return false;
    return inTransaction(this.db, () => {
      const match = `d.delivery_id = ? AND d.claim_id = ? AND d.claim_expires_at > ?
        AND d.send_started_at IS NULL AND ${pending} AND ${eligible} AND ${dependency}`;
      const check = this.db.prepare(`SELECT 1 FROM publish_deliveries d WHERE ${match}`);
      if (!rows.every(row => check.get(row.delivery_id, row.claim_id, iso(now)))) return false;
      const update = this.db.prepare(`UPDATE publish_deliveries SET send_started_at = ?, send_snapshot_json = ?
        WHERE delivery_id = ?`);
      const serialized = JSON.stringify(snapshot);
      for (const row of rows) update.run(iso(now), serialized, row.delivery_id);
      return true;
    });
  }

  ackOutboxDelivery(input: {
    deliveryId: number; claimId: string; status: OutboxAck; receipt?: unknown; nextRetryAt?: Date; now?: Date;
  }): boolean {
    return this.ackOutboxBatch([input]);
  }

  ackOutboxBatch(inputs: {
    deliveryId: number; claimId: string; status: OutboxAck; receipt?: unknown; nextRetryAt?: Date; now?: Date;
  }[], audit?: { eventType: string; key: string; now: Date }): boolean {
    return inTransaction(this.db, () => {
      if (audit) this.recordAudit(audit.eventType, audit.now, audit.key);
      let allMatched = true;
      for (const input of inputs) {
        const now = iso(input.now);
        const updated = this.db.prepare(`UPDATE publish_deliveries AS d SET delivery_status = ?, receipt_json = ?,
          retry_count = retry_count + CASE WHEN ? = 'RETRY_WAIT' THEN 1 ELSE 0 END,
          next_retry_at = ?, updated_at = ?, claim_id = NULL, claim_expires_at = NULL, send_started_at = NULL
          WHERE d.delivery_id = ? AND d.claim_id = ? AND d.claim_expires_at > ?
          AND ${pending} AND ${eligible} AND ${dependency}
          RETURNING delivery_key, channel, item_type`)
          .get(input.status, JSON.stringify(input.receipt ?? null), input.status,
            input.nextRetryAt ? iso(input.nextRetryAt) : null, now, input.deliveryId, input.claimId, now);
        if (!updated) {
          this.recordAudit('outbox_ack_cas_miss', input.now);
          allMatched = false;
        } else if (updated.channel === 'gitlab' && updated.item_type === 'summary') {
          if (input.status === 'SUPERSEDED') {
            this.cascadeOnGitLabSuperseded(String(updated.delivery_key), input.now);
          } else if (input.status === 'AMBIGUOUS' || input.status === 'FAILED_FINAL') {
            this.recordAudit('gitlab_summary_blocking_feishu', input.now);
          }
        }
      }
      return allMatched;
    });
  }

  resolveAmbiguousDelivery(input: ResolveAmbiguousDeliveryInput): boolean {
    const now = input.now ?? new Date();
    const nowIso = iso(now);
    const nextRetryIso = input.status === 'RETRY_WAIT' && input.nextRetryAt ? iso(input.nextRetryAt) : null;
    return inTransaction(this.db, () => {
      const updated = this.db.prepare(`UPDATE publish_deliveries SET
        delivery_status = ?, receipt_json = ?,
        retry_count = retry_count + CASE WHEN ? = 'RETRY_WAIT' THEN 1 ELSE 0 END,
        next_retry_at = ?, updated_at = ?,
        claim_id = NULL, claim_expires_at = NULL, send_started_at = NULL
        WHERE delivery_key = ? AND delivery_status = 'AMBIGUOUS'
        RETURNING channel, item_type`)
        .get(
          input.status,
          JSON.stringify(input.receipt ?? null),
          input.status,
          nextRetryIso,
          nowIso,
          input.deliveryKey,
        );
      if (!updated) {
        this.recordAudit('outbox_ambiguous_resolve_miss', now);
        return false;
      }
      this.recordAudit('outbox_ambiguous_resolved', now);
      if (updated.channel === 'gitlab' && updated.item_type === 'summary') {
        if (input.status === 'SUPERSEDED') {
          this.cascadeOnGitLabSuperseded(input.deliveryKey, now);
        } else if (input.status === 'FAILED_FINAL') {
          this.recordAudit('gitlab_summary_failed_final_blocking_feishu', now);
        }
      }
      return true;
    });
  }

  listBlockedByParentDeliveries(): Array<OutboxDelivery & { parent_delivery_status: DeliveryStatus }> {
    return this.db.prepare(`SELECT d.*, json_extract(p.receipt_json, '$.discussion_url') AS discussion_url,
      p.delivery_status AS parent_delivery_status
      FROM publish_deliveries d
      JOIN publish_deliveries p ON p.delivery_key = d.depends_on_delivery_key
      WHERE d.channel = 'feishu' AND ${pending}
        AND p.channel = 'gitlab' AND p.item_type = 'summary'
        AND p.delivery_status IN ('AMBIGUOUS', 'FAILED_FINAL')
      ORDER BY d.delivery_id`)
      .all() as unknown as Array<OutboxDelivery & { parent_delivery_status: DeliveryStatus }>;
  }

  cascadeOnGitLabSuperseded(deliveryKey: string, now = new Date()): number {
    return Number(this.db.prepare(`UPDATE publish_deliveries AS d SET delivery_status = 'SKIPPED',
      claim_id = NULL, claim_expires_at = NULL, updated_at = ?
      WHERE d.channel = 'feishu' AND d.depends_on_delivery_key = ? AND ${pending}
        AND d.send_started_at IS NULL AND EXISTS (SELECT 1 FROM publish_deliveries p
          WHERE p.delivery_key = ? AND p.channel = 'gitlab' AND p.item_type = 'summary'
          AND p.delivery_status = 'SUPERSEDED')`).run(iso(now), deliveryKey, deliveryKey).changes);
  }

  recordDailyUsageAndCheckBudget(input: {
    requestId: string; runId: string; attemptId: string; fencingToken: number;
    usage: RawUsage; costUsd?: number; reservedCostUsd?: number; pricingSnapshotVersion: string;
    dailyBudgetUsd: number; occurredAt?: Date; now?: Date; action?: 'pause_all' | 'p0_risk_only';
  }) {
    if (!(input.dailyBudgetUsd > 0) || !Number.isFinite(input.dailyBudgetUsd) ||
      (input.costUsd !== undefined && (!Number.isFinite(input.costUsd) || input.costUsd < 0)) ||
      (input.reservedCostUsd !== undefined && (!Number.isFinite(input.reservedCostUsd) || input.reservedCostUsd < 0))) {
      throw new RangeError('Invalid USD amount');
    }
    const now = input.now ?? input.occurredAt ?? new Date();
    const occurred = input.occurredAt ?? now;
    const detailsJson = input.reservedCostUsd !== undefined
      ? JSON.stringify({ reservedCostUsd: input.reservedCostUsd })
      : null;
    return inTransaction(this.db, () => {
      const usage = input.usage;
      const added = this.db.prepare(`INSERT INTO usage_and_audit_log(
        request_id, run_id, attempt_id, fencing_token, prompt_tokens, cache_hit_tokens, cache_miss_tokens,
        completion_tokens, estimated_cost_usd, pricing_snapshot_version, unknown_billing,
        event_type, billing_day_cst, details_json, occurred_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'gateway_usage', ?, ?, ?) ON CONFLICT DO NOTHING`)
        .run(input.requestId, input.runId, input.attemptId, input.fencingToken, usage.promptTokens ?? null,
          usage.cacheHitTokens ?? null, usage.cacheMissTokens ?? null, usage.completionTokens ?? null,
          input.costUsd ?? null, input.pricingSnapshotVersion, Number(usage.unknownBilling || input.costUsd === undefined),
          shanghaiDay.format(occurred), detailsJson, iso(occurred)).changes !== 0;
      const status = this.getDailyBudgetStatus({ dailyBudgetUsd: input.dailyBudgetUsd, action: input.action, now: occurred });
      const warn = status.warnThresholdReached &&
        this.db.prepare(`INSERT INTO usage_and_audit_log(event_type,event_key,billing_day_cst,occurred_at)
          VALUES ('daily_budget_80_percent', ?, ?, ?) ON CONFLICT DO NOTHING`)
          .run(status.billingDayCst, status.billingDayCst, iso(now)).changes !== 0;
      const { warnThresholdReached: _threshold, ...current } = this.getDailyBudgetStatus({
        dailyBudgetUsd: input.dailyBudgetUsd, action: input.action, now,
      });
      return { added, ...current, warn };
    });
  }

  getDailyBudgetStatus({ dailyBudgetUsd, action = 'pause_all', now = new Date() }: {
    dailyBudgetUsd: number; action?: 'pause_all' | 'p0_risk_only'; now?: Date;
  }) {
    if (!Number.isFinite(dailyBudgetUsd) || dailyBudgetUsd <= 0) throw new RangeError('Invalid daily budget');
    const billingDayCst = shanghaiDay.format(now);
    const totals = this.db.prepare(`SELECT coalesce(sum(estimated_cost_usd),0) AS total,
      coalesce(sum(CASE WHEN unknown_billing = 1 THEN coalesce(json_extract(details_json, '$.reservedCostUsd'), 0) ELSE 0 END), 0) AS unknown_reserved,
      coalesce(sum(unknown_billing),0) AS unknown FROM usage_and_audit_log
      WHERE event_type = 'gateway_usage' AND billing_day_cst = ?`).get(billingDayCst)!;
    const totalUsd = Number(totals.total);
    const unknownReservedUsd = Number(totals.unknown_reserved);
    const effectiveSpentUsd = totalUsd + unknownReservedUsd;
    const closeEnough = (threshold: number) => effectiveSpentUsd >= threshold ||
      threshold - effectiveSpentUsd <= Number.EPSILON * threshold * 4;
    const blocked = closeEnough(dailyBudgetUsd);
    return {
      billingDayCst, totalUsd, unknownReservedUsd, effectiveSpentUsd,
      unknownBillingRequests: Number(totals.unknown),
      warnThresholdReached: closeEnough(dailyBudgetUsd * 0.8),
      blocked, action: blocked ? action : null,
    };
  }

  recordFindingFeedback(input: {
    eventId: string; actorId: string; projectId: string; mrIid: number; findingId?: string;
    fingerprint: string; kind: 'ignore' | 'downvote'; authorized: boolean; reason?: string; occurredAt?: Date;
  }): boolean {
    return this.db.prepare(`INSERT INTO finding_feedback
      (event_id, actor_id, project_id, mr_iid, finding_id, finding_fingerprint, kind, authorized, reason, occurred_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING`)
      .run(input.eventId, input.actorId, input.projectId, input.mrIid, input.findingId ?? null,
        input.fingerprint, input.kind, Number(input.authorized), input.reason ?? null, iso(input.occurredAt)).changes !== 0;
  }

  getIgnoredFingerprintsForMr(projectId: string, mrIid: number): string[] {
    return this.db.prepare(`SELECT DISTINCT finding_fingerprint FROM finding_feedback WHERE project_id = ?
      AND mr_iid = ? AND kind = 'ignore' AND authorized = 1 ORDER BY finding_fingerprint`)
      .all(projectId, mrIid).map(row => String(row.finding_fingerprint));
  }

  getStatsSummary({ from = new Date(0), to = new Date(), projectId }: { from?: Date; to?: Date; projectId?: string } = {}) {
    const period = [iso(from), iso(to), projectId ?? null, projectId ?? null] as const;
    const row = this.db.prepare(`SELECT count(*) AS reviewed_mrs FROM (
      SELECT j.project_id,j.mr_iid FROM verified_results v JOIN review_jobs j USING(run_id)
      WHERE v.created_at >= ? AND v.created_at < ? AND (? IS NULL OR j.project_id = ?) GROUP BY j.project_id,j.mr_iid
    )`).get(...period)!;
    const findings = this.db.prepare(`SELECT severity, count(*) AS confirmed,
      sum(resolved) AS resolved FROM (
        SELECT f.project_id,f.mr_iid,f.finding_fingerprint,f.severity,
          max(f.resolution_status = 'resolved') AS resolved
        FROM findings f JOIN verified_results v USING(run_id)
        WHERE v.created_at >= ? AND v.created_at < ? AND (? IS NULL OR f.project_id = ?) AND f.verification_status = 'verified'
          AND f.severity IN ('P0','P1') AND f.resolution_status != 'ignored'
        GROUP BY f.project_id,f.mr_iid,f.finding_fingerprint,f.severity
      ) GROUP BY severity`).all(...period);
    const usage = this.db.prepare(`SELECT coalesce(sum(estimated_cost_usd),0) AS cost_usd,
      coalesce(sum(cache_hit_tokens),0) AS hits, coalesce(sum(prompt_tokens),0) AS prompts,
      coalesce(sum(unknown_billing),0) AS unknown FROM usage_and_audit_log
      WHERE event_type = 'gateway_usage' AND occurred_at >= ? AND occurred_at < ?
        AND (? IS NULL OR run_id IN (SELECT run_id FROM review_jobs WHERE project_id = ?))`).get(...period)!;
    const durations = this.db.prepare(`SELECT queue_wait_ms + preflight_ms + llm_ms + verify_ms + publish_ms AS ms
      FROM review_attempts WHERE ended_at >= ? AND ended_at < ? AND ms IS NOT NULL
        AND (? IS NULL OR run_id IN (SELECT run_id FROM review_jobs WHERE project_id = ?)) ORDER BY ms`).all(...period);
    const issues = this.db.prepare(`SELECT count(*) AS count FROM publish_deliveries WHERE updated_at >= ?
      AND updated_at < ? AND (? IS NULL OR run_id IN (SELECT run_id FROM review_jobs WHERE project_id = ?))
      AND delivery_status IN ('AMBIGUOUS','FAILED_FINAL')`).get(...period)!;
    const feedback = this.db.prepare(`SELECT finding_fingerprint, count(*) AS count FROM finding_feedback
      WHERE occurred_at >= ? AND occurred_at < ? AND (? IS NULL OR project_id = ?) AND authorized = 1
      GROUP BY finding_fingerprint ORDER BY count DESC, finding_fingerprint LIMIT 5`).all(...period);
    const confirmed = findings.reduce((sum, finding) => sum + Number(finding.confirmed), 0);
    const resolved = findings.reduce((sum, finding) => sum + Number(finding.resolved), 0);
    const confirmedAt = (severity: string) => Number(findings.find(f => f.severity === severity)?.confirmed ?? 0);
    return {
      reviewedMrs: Number(row.reviewed_mrs), confirmedP0: confirmedAt('P0'), confirmedP1: confirmedAt('P1'),
      fixAdoptionRate: confirmed ? resolved / confirmed : null, costUsd: Number(usage.cost_usd),
      cacheHitRate: Number(usage.prompts) ? Number(usage.hits) / Number(usage.prompts) : null,
      unknownBillingRequests: Number(usage.unknown),
      latencyP95Ms: durations.length ? Number(durations[Math.ceil(durations.length * 0.95) - 1].ms) : null,
      anomalies: Number(issues.count),
      topFalsePositives: feedback.map(item => ({ fingerprint: String(item.finding_fingerprint), count: Number(item.count) })),
    };
  }
}
