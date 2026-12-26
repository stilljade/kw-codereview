import type { DatabaseSync } from 'node:sqlite';
import {
  CoverageStatusSchema, DeliveryStatusSchema, JobExecutionStatusSchema, ReportFindingVerdictSchema,
} from '../contracts/index.js';
import { inTransaction } from './db.js';

const sqlEnum = (options: readonly string[]) => options.map(value => `'${value}'`).join(', ');

export function migrate(db: DatabaseSync): void {
  inTransaction(db, () => db.exec(`
    CREATE TABLE IF NOT EXISTS webhook_events (
      source TEXT NOT NULL, event_id TEXT NOT NULL, project_id TEXT NOT NULL, mr_iid INTEGER,
      note_id INTEGER, actor_id TEXT, occurred_at TEXT NOT NULL, processing_result TEXT,
      PRIMARY KEY (source, event_id)
    ) STRICT;
    CREATE UNIQUE INDEX IF NOT EXISTS webhook_note_once ON webhook_events(project_id, mr_iid, note_id)
      WHERE note_id IS NOT NULL;

    CREATE TABLE IF NOT EXISTS review_jobs (
      run_id TEXT PRIMARY KEY, project_id TEXT NOT NULL, mr_iid INTEGER NOT NULL,
      review_key TEXT NOT NULL, base_sha TEXT NOT NULL, start_sha TEXT, head_sha TEXT NOT NULL,
      target_branch TEXT NOT NULL, target_sha_snapshot TEXT, mr_author_username TEXT,
      head_commit_author_username TEXT, previous_summary_note_id INTEGER, priority INTEGER NOT NULL DEFAULT 0,
      fencing_token INTEGER NOT NULL DEFAULT 0 CHECK (fencing_token >= 0),
      lease_owner TEXT, lease_expires_at TEXT, trigger_source TEXT,
      execution_status TEXT NOT NULL DEFAULT 'RECEIVED' CHECK (execution_status IN (${sqlEnum(JobExecutionStatusSchema.options)})),
      coverage_status TEXT NOT NULL DEFAULT 'unknown_coverage' CHECK (coverage_status IN (${sqlEnum(CoverageStatusSchema.options)})),
      finding_verdict TEXT NOT NULL DEFAULT 'indeterminate' CHECK (finding_verdict IN (${sqlEnum(ReportFindingVerdictSchema.options)})),
      delivery_status TEXT NOT NULL DEFAULT 'PENDING' CHECK (delivery_status IN (${sqlEnum(DeliveryStatusSchema.options)})),
      created_at TEXT NOT NULL, updated_at TEXT NOT NULL
    ) STRICT;
    CREATE INDEX IF NOT EXISTS jobs_review_key ON review_jobs(review_key);
    CREATE INDEX IF NOT EXISTS jobs_mr ON review_jobs(project_id, mr_iid, created_at);
    CREATE INDEX IF NOT EXISTS jobs_queue ON review_jobs(execution_status, priority DESC, created_at);

    CREATE TABLE IF NOT EXISTS review_attempts (
      attempt_id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES review_jobs(run_id),
      fencing_token INTEGER NOT NULL, pgid INTEGER, snapshot_dir TEXT, output_dir TEXT,
      queue_wait_ms INTEGER, preflight_ms INTEGER, llm_ms INTEGER, verify_ms INTEGER, publish_ms INTEGER,
      started_at TEXT NOT NULL, ended_at TEXT, exit_code INTEGER, failure_reason TEXT,
      UNIQUE (run_id, fencing_token)
    ) STRICT;

    CREATE TABLE IF NOT EXISTS verified_results (
      run_id TEXT PRIMARY KEY REFERENCES review_jobs(run_id), attempt_id TEXT NOT NULL REFERENCES review_attempts(attempt_id),
      fencing_token INTEGER NOT NULL, evidence_package_digest TEXT, coverage_status TEXT NOT NULL,
      limitations_json TEXT NOT NULL, previous_findings_json TEXT, unresolved_json TEXT,
      result_json TEXT NOT NULL, created_at TEXT NOT NULL
    ) STRICT;

    CREATE TABLE IF NOT EXISTS findings (
      run_id TEXT NOT NULL REFERENCES verified_results(run_id), finding_id TEXT NOT NULL,
      finding_fingerprint TEXT NOT NULL, project_id TEXT NOT NULL, mr_iid INTEGER NOT NULL,
      path TEXT NOT NULL, rule_id TEXT, severity TEXT NOT NULL,
      verification_status TEXT NOT NULL, verification_note TEXT, skeptic_status TEXT,
      resolution_status TEXT NOT NULL CHECK (resolution_status IN ('new','persisted','resolved','ignored')),
      PRIMARY KEY (run_id, finding_id)
    ) STRICT;
    CREATE INDEX IF NOT EXISTS findings_mr ON findings(project_id, mr_iid, finding_fingerprint);

    CREATE TABLE IF NOT EXISTS publish_deliveries (
      delivery_id INTEGER PRIMARY KEY, delivery_key TEXT NOT NULL UNIQUE,
      run_id TEXT REFERENCES review_jobs(run_id), fencing_token INTEGER,
      depends_on_delivery_key TEXT REFERENCES publish_deliveries(delivery_key) DEFERRABLE INITIALLY DEFERRED,
      source_engine TEXT NOT NULL CHECK (source_engine IN ('kw_v1.3','dsh_legacy')),
      channel TEXT NOT NULL CHECK (channel IN ('gitlab','feishu')), target_id TEXT NOT NULL,
      item_type TEXT NOT NULL CHECK (item_type IN ('summary','inline','previous_summary','review','ops','weekly')),
      delivery_status TEXT NOT NULL DEFAULT 'PENDING' CHECK (delivery_status IN (${sqlEnum(DeliveryStatusSchema.options)})),
      payload_json TEXT NOT NULL, receipt_json TEXT, claim_id TEXT, claim_expires_at TEXT, send_started_at TEXT,
      send_snapshot_json TEXT, retry_count INTEGER NOT NULL DEFAULT 0, next_retry_at TEXT,
      created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
      CHECK ((run_id IS NULL) = (fencing_token IS NULL)),
      CHECK (source_engine != 'kw_v1.3' OR item_type != 'review' OR
        (channel = 'feishu' AND run_id IS NOT NULL AND depends_on_delivery_key IS NOT NULL))
    ) STRICT;
    CREATE INDEX IF NOT EXISTS deliveries_queue ON publish_deliveries(channel, delivery_status, next_retry_at);
    CREATE INDEX IF NOT EXISTS deliveries_dependency ON publish_deliveries(depends_on_delivery_key);
    CREATE INDEX IF NOT EXISTS deliveries_run ON publish_deliveries(run_id);

    CREATE TABLE IF NOT EXISTS usage_and_audit_log (
      log_id INTEGER PRIMARY KEY, request_id TEXT, run_id TEXT, attempt_id TEXT, fencing_token INTEGER,
      prompt_tokens INTEGER, cache_hit_tokens INTEGER, cache_miss_tokens INTEGER, completion_tokens INTEGER,
      estimated_cost_usd REAL, pricing_snapshot_version TEXT, unknown_billing INTEGER,
      event_type TEXT NOT NULL, event_key TEXT, billing_day_cst TEXT, details_json TEXT, occurred_at TEXT NOT NULL
    ) STRICT;
    CREATE UNIQUE INDEX IF NOT EXISTS usage_request_once ON usage_and_audit_log(request_id)
      WHERE request_id IS NOT NULL;
    CREATE UNIQUE INDEX IF NOT EXISTS audit_event_once ON usage_and_audit_log(event_type, event_key)
      WHERE event_key IS NOT NULL;
    CREATE INDEX IF NOT EXISTS usage_billing_day ON usage_and_audit_log(billing_day_cst, event_type);

    CREATE TABLE IF NOT EXISTS finding_feedback (
      event_id TEXT PRIMARY KEY, actor_id TEXT NOT NULL, project_id TEXT NOT NULL, mr_iid INTEGER NOT NULL,
      finding_id TEXT, finding_fingerprint TEXT NOT NULL,
      kind TEXT NOT NULL CHECK (kind IN ('ignore','downvote')),
      authorized INTEGER NOT NULL CHECK (authorized IN (0,1)),
      reason TEXT, review_outcome TEXT, occurred_at TEXT NOT NULL
    ) STRICT;
    CREATE INDEX IF NOT EXISTS feedback_mr ON finding_feedback(project_id, mr_iid, kind, authorized);
  `));
}
