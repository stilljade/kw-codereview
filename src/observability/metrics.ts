import type { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';
import { sanitizeGitLabInline } from '../publisher/sanitizer.js';
import { priceUsage, type PriceTable } from '../review/engine/pricing.js';
import { openReadOnlyDb, StorageRepository } from '../storage/index.js';

export type MetricsOptions = ({ dbPath: string; db?: never } | { db: DatabaseSync; dbPath?: never }) & {
  from?: Date; to?: Date; now?: Date; projectId?: string; fxUsdToCny?: number;
  dailyBudgetUsd?: number; dailyBudgetAction?: 'pause_all' | 'p0_risk_only'; priceTable?: PriceTable;
};
export type LedgerFilters = { page?: number; pageSize?: number; mrIid?: number; author?: string; severity?: string; status?: string };

// Read-side contracts only. Unknown keys (including raw request/response data) never leave the parser.
const count = z.number().int().nonnegative();
const fraction = z.number().min(0).max(1);
const scores = z.object({ precision: fraction.optional(), recall: fraction.optional(), f1: fraction.optional(),
  sampleCount: count.optional() });
export const dashboardAuditSchemas = {
  golden_eval_baseline: scores.extend({ aiAssistedHiddenBugs: scores.optional() }),
  disk_watermark: z.object({ diskUsedRatio: fraction, inodeUsedRatio: fraction }),
  tool_call_metric: z.object({ tool: z.string().min(1), durationMs: z.number().nonnegative(), count: count.default(1) }),
  feishu_legacy_baseline: z.object({ legacyBaselineRequests: count }),
  feishu_noise: z.object({ incomingEvents: count, dedupedSuppressed: count, actualHttpRequests: count }),
  http_request: z.object({ channel: z.enum(['gateway', 'gitlab', 'feishu']), httpStatus: z.number().int().min(100).max(599) }),
};
export type DashboardAuditDetails = { [K in keyof typeof dashboardAuditSchemas]: z.input<typeof dashboardAuditSchemas[K]> };
function json(value: unknown): unknown {
  if (typeof value !== 'string') return null;
  try { return JSON.parse(value); } catch { return null; }
}
function object(value: unknown): Record<string, unknown> {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : {};
}
// Reject free text that repeats protected fields, including copies embedded in otherwise safe summaries.
function reportText(report: Record<string, unknown>) {
  const forbidden = new Set<string>();
  const stack: unknown[] = [report];
  while (stack.length) {
    const current = stack.pop();
    if (!current || typeof current !== 'object') continue;
    for (const [key, value] of Object.entries(current)) {
      if (typeof value === 'object') stack.push(value);
      if (typeof value === 'string' && /^(?:code_?anchor|reasoning(?:_?content)?|thinking|source(?:_?code)?|raw_?source)$/i.test(key)) {
        for (const line of value.split(/\r?\n/)) if (line.trim()) forbidden.add(line.trim());
      }
    }
  }
  return (value: unknown) => {
    if (typeof value !== 'string') return '';
    for (const text of forbidden) if (value.includes(text)) return '[REDACTED]';
    return clean(value);
  };
}
function clean(value: unknown): string {
  if (typeof value !== 'string') return '';
  const text = value.normalize('NFKC');
  if (/code[_-]?anchor|reasoning[_-]?content|<\/?think|```|~~~|payload_json|send_snapshot_json|\b(?:const|let|var|function|class|def)\s+\w+\s*[=({:]|(?:secret|token|password|api[_-]?key)["']?\s*[:=]|\beyJ[\w-]+\.[\w-]+\.|(?:sk-|glpat-|gh[pousr]_|github_pat_)[\w-]+/i.test(text)) return '[REDACTED]';
  try { return sanitizeGitLabInline(text, { maxFieldBytes: 512 }).split('\n')[0]; }
  catch { return '[REDACTED]'; }
}
const ratio = (n: number, d: number) => d > 0 ? n / d : null;
const sum = (values: number[]) => values.reduce((a, b) => a + b, 0);
const mean = (values: number[]) => ratio(sum(values), values.length);
function percentile(values: number[], p: number) {
  return values.sort((a, b) => a - b)[Math.ceil(values.length * p) - 1] ?? null;
}
const dayMs = 86_400_000;
const cst = new Intl.DateTimeFormat('sv-SE', { timeZone: 'Asia/Shanghai', dateStyle: 'short' });
const dayOf = (iso: unknown) => cst.format(new Date(String(iso)));
function context(db: DatabaseSync, options: MetricsOptions) {
  const now = options.now ?? new Date();
  const to = options.to ?? now;
  const from = options.from ?? new Date(+to - 7 * dayMs);
  const project = options.projectId ?? null;
  const period = [from.toISOString(), to.toISOString(), project, project] as const;
  return { db, options, now, from, to, project, period, repo: new StorageRepository(db) };
}
type Context = ReturnType<typeof context>;
function read<T>(options: MetricsOptions, fn: (ctx: Context) => T): T {
  const db = options.db ?? openReadOnlyDb(options.dbPath);
  try {
    const ctx = context(db, options);
    if (db.isTransaction) return fn(ctx);
    // The storage write helper uses BEGIN IMMEDIATE. A deferred read snapshot never requests that lock.
    db.exec('BEGIN DEFERRED');
    try { return fn(ctx); } finally { db.exec('ROLLBACK'); }
  } finally { if (!options.db) db.close(); }
}

const usageColumns = `sum(estimated_cost_usd) AS usd, sum(prompt_tokens) AS prompts,
  sum(completion_tokens) AS outputs, sum(cache_hit_tokens) AS hits, sum(cache_miss_tokens) AS misses,
  sum(unknown_billing) AS unknowns, count(*) AS requests,
  count(*) FILTER (WHERE estimated_cost_usd IS NOT NULL AND coalesce(unknown_billing,0)=0 AND
    (cache_hit_tokens IS NULL OR cache_miss_tokens IS NULL OR prompt_tokens != cache_hit_tokens + cache_miss_tokens)) AS estimated`;
function usageTotals(row: Record<string, unknown>) {
  const promptTokens = Number(row.prompts ?? 0), cacheHitTokens = Number(row.hits ?? 0);
  return { costUsd: Number(row.usd ?? 0), promptTokens, completionTokens: Number(row.outputs ?? 0),
    cacheHitTokens, cacheMissTokens: Number(row.misses ?? 0), cacheHitRate: ratio(cacheHitTokens, promptTokens),
    unknownBillingRequests: Number(row.unknowns ?? 0), estimatedSplitRequests: Number(row.estimated ?? 0),
    requestCount: Number(row.requests) };
}
const usageScope = `FROM usage_and_audit_log u LEFT JOIN review_jobs j USING(run_id)
  WHERE u.event_type='gateway_usage' AND u.occurred_at >= ? AND u.occurred_at < ? AND (? IS NULL OR j.project_id=?)`;
function mrCosts({ db, period }: Context) {
  const rows = db.prepare(`SELECT j.project_id, j.mr_iid, sum(estimated_cost_usd) AS usd,
    sum(unknown_billing) AS unknowns ${usageScope} AND j.project_id IS NOT NULL
    GROUP BY j.project_id,j.mr_iid`).all(...period);
  const projects = new Map<string, { costs: number[]; unknownBillingRequests: number }>();
  const costs: number[] = [];
  for (const row of rows) {
    const id = String(row.project_id);
    const project = projects.get(id) ?? { costs: [], unknownBillingRequests: 0 };
    project.unknownBillingRequests += Number(row.unknowns);
    // Unknown-only MRs have no observed cost, not a zero-dollar sample.
    if (row.usd !== null) { project.costs.push(Number(row.usd)); costs.push(Number(row.usd)); }
    projects.set(id, project);
  }
  const byProject = [...projects].map(([projectId, p]) => ({ projectId: clean(projectId),
    costUsd: p.costs.length ? sum(p.costs) : null, unknownBillingRequests: p.unknownBillingRequests,
    averageMrCostUsd: mean(p.costs), p95MrCostUsd: percentile(p.costs, .95) }))
    .sort((a, b) => (b.costUsd ?? -1) - (a.costUsd ?? -1));
  return { byProject, averageMrCostUsd: mean(costs), p95MrCostUsd: percentile(costs, .95) };
}
function savings({ db, options: { priceTable: table }, period }: Context) {
  if (!table) return null;
  let saved = 0;
  for (const row of db.prepare(`SELECT pricing_snapshot_version AS version, occurred_at, cache_hit_tokens AS hits
    ${usageScope} AND cache_hit_tokens > 0`).iterate(...period)) {
    const version = row.version === table.version ? priceUsage({}, table, new Date(String(row.occurred_at))).version : row.version;
    const rates = version === `${table.version}:peak` ? table.peak : version === `${table.version}:off_peak` ? table.off_peak : null;
    if (!rates) return null;
    saved += Number(row.hits) * (rates.cache_miss - rates.cache_hit) / table.tokens_per_unit;
  }
  return saved;
}
function budget({ db, repo, now, options }: Context) {
  const limit = options.dailyBudgetUsd;
  const dailyBudgetUsd = limit && limit > 0 && Number.isFinite(limit) ? limit : null;
  const status = repo.getDailyBudgetStatus({ dailyBudgetUsd: dailyBudgetUsd ?? Number.MAX_VALUE,
    now, action: options.dailyBudgetAction });
  const warned = db.prepare(`SELECT 1 FROM usage_and_audit_log WHERE event_type='daily_budget_80_percent'
    AND (billing_day_cst=? OR event_key=?) LIMIT 1`).get(status.billingDayCst, status.billingDayCst);
  return { billingDayCst: status.billingDayCst, spentUsd: status.totalUsd, unknownReservedUsd: status.unknownReservedUsd,
    unknownBillingRequests: status.unknownBillingRequests, effectiveSpentUsd: status.effectiveSpentUsd, dailyBudgetUsd,
    utilizationRatio: dailyBudgetUsd ? status.effectiveSpentUsd / dailyBudgetUsd : null,
    warn80Reached: !!warned || status.warnThresholdReached, breakerTripped: status.blocked, action: status.action };
}
function cost(ctx: Context, costs = mrCosts(ctx)) {
  const { db, period, now, project, options: { fxUsdToCny: fx } } = ctx;
  const today = cst.format(now);
  const midnight = Date.parse(`${today}T00:00:00+08:00`);
  const monday = midnight - (new Date(today).getUTCDay() + 6) % 7 * dayMs;
  const calendar = db.prepare(`SELECT sum(estimated_cost_usd) AS usd, sum(unknown_billing) AS unknowns ${usageScope}`);
  function since(start: number) {
    const row = calendar.get(new Date(start).toISOString(), new Date(midnight + dayMs).toISOString(), project, project)!;
    const usd = Number(row.usd ?? 0);
    return { usd, cny: fx && fx > 0 && Number.isFinite(fx) ? usd * fx : null, unknownBillingRequests: Number(row.unknowns) };
  }
  return { ...usageTotals(db.prepare(`SELECT ${usageColumns} ${usageScope}`).get(...period)!), ...costs,
    today: since(midnight), week: since(monday), month: since(Date.parse(`${today.slice(0, 7)}-01T00:00:00+08:00`)),
    estimatedSavingsUsd: savings(ctx), dailyBudget: budget(ctx) };
}
export function getCostAndTokenView(options: MetricsOptions) { return read(options, ctx => cost(ctx)); }

function latency(ctx: Context, costs = mrCosts(ctx)) {
  const { db, period, project } = ctx;
  const ended = db.prepare(`SELECT queue_wait_ms, preflight_ms, llm_ms, verify_ms + publish_ms AS verify_publish_ms,
    queue_wait_ms + preflight_ms + llm_ms + verify_ms + publish_ms AS total
    FROM review_attempts JOIN review_jobs USING(run_id) WHERE ended_at >= ? AND ended_at < ?
    AND (? IS NULL OR project_id=?)`).all(...period);
  function samples(key: string) { return ended.flatMap(row => row[key] === null ? [] : [Number(row[key])]); }
  const totals = samples('total');
  const stages = ['queue_wait_ms', 'preflight_ms', 'llm_ms', 'verify_publish_ms'].map(stage => {
    const values = samples(stage);
    return { stage, meanMs: mean(values), p95Ms: percentile(values, .95) };
  });
  const attempts = db.prepare(`SELECT count(*) AS started, count(DISTINCT CASE WHEN execution_status='SUPERSEDED'
    THEN run_id END) AS superseded FROM review_attempts JOIN review_jobs USING(run_id)
    WHERE started_at >= ? AND started_at < ? AND (? IS NULL OR project_id=?)`).get(...period)!;
  const inFlight = db.prepare(`SELECT count(*) AS n FROM review_attempts JOIN review_jobs USING(run_id)
    WHERE ended_at IS NULL AND (? IS NULL OR project_id=?)`).get(project, project)!;
  const byProject = db.prepare(`SELECT project_id, sum(execution_status IN ('RUNNING','VERIFYING','PREFLIGHT')) AS active,
    sum(execution_status IN ('RECEIVED','QUEUED')) AS queued FROM review_jobs WHERE (? IS NULL OR project_id=?)
    GROUP BY project_id HAVING active + queued > 0 ORDER BY active DESC, project_id`).all(project, project)
    .map(row => ({ projectId: clean(row.project_id), active: Number(row.active), queued: Number(row.queued) }));
  const skipped = db.prepare(`SELECT project_id, count(*) AS n FROM review_jobs WHERE execution_status='SKIPPED'
    AND updated_at >= ? AND updated_at < ? AND (? IS NULL OR project_id=?) GROUP BY project_id`).all(...period);
  const estimates = skipped.map(row => {
    const avg = costs.byProject.find(p => p.projectId === row.project_id)?.averageMrCostUsd;
    return avg == null ? null : avg * Number(row.n);
  });
  return { p50Ms: percentile(totals, .5), p95Ms: percentile(totals, .95), maxMs: totals.at(-1) ?? null,
    inFlightCount: Number(inFlight.n), stages, byProject, activeSlots: sum(byProject.map(p => p.active)),
    queueDepth: sum(byProject.map(p => p.queued)), startedAttempts: Number(attempts.started),
    supersededCount: Number(attempts.superseded), supersededRate: ratio(Number(attempts.superseded), Number(attempts.started)),
    skippedDrafts: sum(skipped.map(row => Number(row.n))),
    estimatedSkippedSavingsUsd: estimates.includes(null) ? null : sum(estimates.filter(x => x !== null)) };
}
export function getLatencyAndConcurrencyView(options: MetricsOptions) { return read(options, ctx => latency(ctx)); }

function auditRows({ db, period }: Context, events: string[]) {
  return db.prepare(`SELECT event_type, details_json, occurred_at FROM usage_and_audit_log u LEFT JOIN review_jobs j USING(run_id)
    WHERE occurred_at >= ? AND occurred_at < ? AND (? IS NULL OR j.project_id=?)
    AND event_type IN (${events.map(() => '?').join(',')}) ORDER BY occurred_at,log_id`).iterate(...period, ...events);
}
function baselines(ctx: Context) {
  type Point = z.infer<typeof scores> & { occurredAt: string };
  const goldenBaseline: Point[] = [], aiAssistedHiddenBugs: Point[] = [];
  for (const row of auditRows(ctx, ['golden_eval_baseline'])) {
    const parsed = dashboardAuditSchemas.golden_eval_baseline.safeParse(json(row.details_json));
    if (!parsed.success) continue;
    const { aiAssistedHiddenBugs: subset, ...metrics } = parsed.data;
    const occurredAt = new Date(String(row.occurred_at)).toISOString();
    if (Object.keys(metrics).length) goldenBaseline.push({ occurredAt, ...metrics });
    if (subset && Object.keys(subset).length) aiAssistedHiddenBugs.push({ occurredAt, ...subset });
  }
  return { goldenBaseline, aiAssistedHiddenBugs };
}
function feedback({ db, period }: Context) {
  const rows = db.prepare(`SELECT b.kind,b.authorized,b.project_id,b.finding_fingerprint,
    (SELECT f.rule_id FROM findings f WHERE f.project_id=b.project_id AND f.mr_iid=b.mr_iid
      AND f.finding_fingerprint=b.finding_fingerprint AND f.rule_id IS NOT NULL
      ORDER BY f.rowid DESC LIMIT 1) AS rule_id
    FROM finding_feedback b WHERE b.occurred_at >= ? AND b.occurred_at < ? AND (? IS NULL OR b.project_id=?)`).all(...period);
  const authorized = rows.filter(row => row.authorized === 1);
  function top(key: string) {
    const counts = new Map<string, number>();
    for (const row of authorized) {
      if (!row[key]) continue;
      const name = clean(row[key]);
      counts.set(name, (counts.get(name) ?? 0) + 1);
    }
    return [...counts].map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count ||
      (a.name < b.name ? -1 : 1)).slice(0, 5);
  }
  return { ignored: authorized.filter(row => row.kind === 'ignore').length,
    downvotes: authorized.filter(row => row.kind === 'downvote').length,
    unauthorized: rows.length - authorized.length, topRules: top('rule_id'),
    topFingerprints: top('finding_fingerprint'), topProjects: top('project_id') };
}
function quality(ctx: Context) {
  const { db, period } = ctx;
  const empty = () => ({ P0: 0, P1: 0, P2: 0, noFindings: 0, PARTIAL: 0, FAILED: 0,
    new: 0, ignored: 0, resolved: 0, persisted: 0, insufficientCoverage: 0 });
  const days = new Map<string, ReturnType<typeof empty>>();
  function daily(date: unknown) {
    const day = dayOf(date);
    if (!days.has(day)) days.set(day, empty());
    return days.get(day)!;
  }
  for (const row of db.prepare(`SELECT j.execution_status AS status, coalesce(v.created_at,j.updated_at) AS stamp,
    coalesce(v.coverage_status,j.coverage_status) AS coverage, NOT EXISTS (SELECT 1 FROM findings f WHERE f.run_id=j.run_id
    AND f.verification_status!='rejected' AND f.resolution_status NOT IN ('ignored','resolved')) AS none
    FROM review_jobs j LEFT JOIN verified_results v USING(run_id) WHERE stamp >= ? AND stamp < ?
    AND (? IS NULL OR j.project_id=?) AND j.execution_status IN ('PARTIAL','FAILED','COMPLETED')`).iterate(...period)) {
    const d = daily(row.stamp);
    if (row.status === 'FAILED' || row.status === 'PARTIAL') d[row.status]++;
    else if (row.none) d.noFindings++;
    if (row.coverage !== 'full_physical_coverage') d.insufficientCoverage++;
  }
  let confirmedBySkeptic = 0, demotedBySkeptic = 0, skippedBySkeptic = 0;
  for (const f of db.prepare(`SELECT v.created_at, f.severity, f.verification_status, f.resolution_status, f.skeptic_status
    FROM findings f JOIN verified_results v USING(run_id) WHERE v.created_at >= ? AND v.created_at < ?
    AND (? IS NULL OR f.project_id=?)`).iterate(...period)) {
    if (f.skeptic_status === 'confirmed') confirmedBySkeptic++;
    if (f.skeptic_status === 'p0_demoted_by_skeptic') demotedBySkeptic++;
    if (f.skeptic_status === 'skeptic_check_skipped') skippedBySkeptic++;
    const d = daily(f.created_at), severity = f.severity, status = f.resolution_status;
    if (f.verification_status === 'rejected') continue;
    if (severity === 'P0' || severity === 'P1' || severity === 'P2') d[severity]++;
    if ((severity === 'P0' || severity === 'P1') && f.verification_status === 'verified' &&
        (status === 'new' || status === 'ignored' || status === 'resolved' || status === 'persisted')) d[status]++;
  }
  const distribution = empty();
  const trend = [...days].sort(([a], [b]) => a.localeCompare(b)).map(([day, d]) => {
    for (const key of Object.keys(d) as (keyof typeof d)[]) distribution[key] += d[key];
    return { day, ...d, secondPassAdoptionRate: ratio(d.resolved, d.resolved + d.persisted) };
  });
  const sampled = trend.flatMap(d => d.secondPassAdoptionRate ?? []);
  const { resolved, persisted } = distribution;
  return { distribution, trend, secondPassAdoptionRate: ratio(resolved, resolved + persisted),
    adoptionAbove60Pct: sampled.length ? sampled.every(rate => rate > .6) : null,
    skepticCandidates: confirmedBySkeptic + demotedBySkeptic + skippedBySkeptic,
    confirmedBySkeptic, demotedBySkeptic, skippedBySkeptic, feedback: feedback(ctx), ...baselines(ctx) };
}
export function getQualityAndAdoptionView(options: MetricsOptions) { return read(options, quality); }

function ledger({ db, period }: Context, filters: LedgerFilters) {
  const { page = 1, pageSize = 20, author, mrIid, severity, status } = filters;
  if (![page, pageSize].every(n => Number.isSafeInteger(n) && n > 0) || pageSize > 100 ||
      !Number.isSafeInteger(pageSize * page)) throw new RangeError('Invalid pagination');
  const where = `FROM review_jobs j WHERE j.created_at >= ? AND j.created_at < ? AND (? IS NULL OR j.project_id=?)
    AND (? IS NULL OR j.mr_iid=?) AND (? IS NULL OR j.mr_author_username=? OR j.head_commit_author_username=?)
    AND (? IS NULL OR j.execution_status=?) AND (? IS NULL OR EXISTS (SELECT 1 FROM findings f
      WHERE f.run_id=j.run_id AND f.severity=? AND f.verification_status!='rejected'))`;
  const args = [...period, mrIid, mrIid, author, author, author, status, status, severity, severity].map(x => x ?? null);
  const total = Number(db.prepare(`SELECT count(*) AS n ${where}`).get(...args)!.n);
  const items = db.prepare(`SELECT run_id,project_id,mr_iid,mr_author_username,head_commit_author_username,
    execution_status,coverage_status,created_at,(SELECT min(severity) FROM findings f WHERE f.run_id=j.run_id
    AND f.verification_status!='rejected') AS severity ${where} ORDER BY j.created_at DESC,j.run_id LIMIT ? OFFSET ?`)
    .all(...args, pageSize, (page - 1) * pageSize).map(r => ({ runId: clean(r.run_id), projectId: clean(r.project_id),
      mrIid: Number(r.mr_iid), author: clean(r.head_commit_author_username ?? r.mr_author_username),
      mrAuthor: clean(r.mr_author_username), status: clean(r.execution_status), coverageStatus: clean(r.coverage_status),
      severity: r.severity ? clean(r.severity) : null, createdAt: clean(r.created_at) }));
  return { page, pageSize, total, items };
}
export function listReviewLedger(options: MetricsOptions & LedgerFilters) { return read(options, ctx => ledger(ctx, options)); }

// Only the GitLab publisher's successful receipt can supply a link, never model output or payloads.
function discussionLink(value: unknown, iid: number) {
  if (typeof value !== 'string' || !/^https:\/\/[\w.-]+(?::\d+)?(?:\/[\w.-]+)+\/-\/merge_requests\/\d+#note_\d+$/.test(value)
    || /sk-|glpat-|codeAnchor|reasoning_content|\/\.{1,2}\//i.test(value)) return null;
  const url = URL.parse(value);
  return url?.pathname.endsWith(`/-/merge_requests/${iid}`) ? url.href : null;
}
function httpStatus(receipt: Record<string, unknown>) {
  const reason = String(receipt.reason ?? '');
  const code = Number(receipt.httpStatus ?? receipt.http_status ?? receipt.statusCode ?? receipt.status ??
    (reason === 'rate_limited' ? 429 : /^http_(\d{3})$/.exec(reason)?.[1]));
  return Number.isInteger(code) && code >= 100 && code < 600 ? code : null;
}
function delivery(row: Record<string, unknown>) {
  const r = object(json(row.receipt_json));
  const gitlab = row.channel === 'gitlab' && row.delivery_status === 'SENT';
  return { deliveryId: Number(row.delivery_id), runId: row.run_id ? clean(row.run_id) : null,
    channel: clean(row.channel), itemType: clean(row.item_type), status: clean(row.delivery_status),
    updatedAt: clean(row.updated_at), retryCount: Number(row.retry_count), httpStatus: httpStatus(r),
    httpRequests: count.safeParse(r.httpRequests).data ?? null,
    noteId: gitlab ? count.safeParse(r.note_id).data ?? null : null,
    discussionUrl: gitlab ? discussionLink(r.discussion_url, Number(row.mr_iid)) : null };
}
const deliverySelect = `SELECT d.delivery_id,d.run_id,d.channel,d.item_type,d.delivery_status,d.retry_count,
  d.updated_at,d.receipt_json,j.mr_iid FROM publish_deliveries d LEFT JOIN review_jobs j USING(run_id)`;
function toolCalls(db: DatabaseSync, runId: string) {
  const totals = new Map<string, { tool: string; count: number; durationMs: number }>();
  for (const r of db.prepare(`SELECT details_json FROM usage_and_audit_log WHERE run_id=? AND event_type='tool_call_metric'`).iterate(runId)) {
    const metric = dashboardAuditSchemas.tool_call_metric.safeParse(json(r.details_json)).data;
    if (!metric) continue;
    const tool = clean(metric.tool);
    const entry = totals.get(tool) ?? { tool, count: 0, durationMs: 0 };
    entry.count += metric.count;
    entry.durationMs += metric.durationMs;
    totals.set(tool, entry);
  }
  return [...totals.values()];
}
export function getReviewMrDetail(options: MetricsOptions & { runId: string }) {
  return read(options, ({ db, project }) => {
    const { runId } = options;
    const job = db.prepare(`SELECT j.project_id,j.mr_iid,j.execution_status,coalesce(v.coverage_status,j.coverage_status) AS coverage,
      v.limitations_json,v.result_json FROM review_jobs j LEFT JOIN verified_results v USING(run_id)
      WHERE j.run_id=? AND (? IS NULL OR j.project_id=?)`).get(runId, project, project);
    if (!job) return null;
    const limitations = json(job.limitations_json);
    const report = object(json(job.result_json));
    const safeText = reportText(report);
    const summaries = new Map<string, string>();
    if (Array.isArray(report.findings)) for (const item of report.findings) {
      const f = object(item);
      if (typeof f.findingId === 'string') summaries.set(f.findingId, safeText(f.summary));
    }
    const inlineLinks = new Map<string, string>();
    const deliveries = db.prepare(`${deliverySelect} WHERE d.run_id=? ORDER BY d.delivery_id`).all(runId).map(row => {
      const receipt = delivery(row);
      if (receipt.itemType === 'inline' && receipt.discussionUrl) {
        const fingerprint = object(json(row.receipt_json)).findingFingerprint;
        if (typeof fingerprint === 'string') inlineLinks.set(fingerprint, receipt.discussionUrl);
      }
      return receipt;
    });
    const summaryLink = deliveries.find(d => d.itemType === 'summary' && d.discussionUrl)?.discussionUrl ?? null;
    const findings = db.prepare(`SELECT finding_id,finding_fingerprint,path,severity,verification_status,skeptic_status,
      resolution_status FROM findings WHERE run_id=? ORDER BY severity,finding_id`).all(runId).map(f => ({
      findingId: clean(f.finding_id), findingFingerprint: clean(f.finding_fingerprint), path: clean(f.path),
      severity: clean(f.severity), verificationStatus: clean(f.verification_status),
      skepticStatus: f.skeptic_status ? clean(f.skeptic_status) : null, resolutionStatus: clean(f.resolution_status),
      summary: summaries.get(String(f.finding_id)) ?? null,
      discussionUrl: inlineLinks.get(String(f.finding_fingerprint)) ?? summaryLink,
    }));
    const usage = usageTotals(db.prepare(`SELECT ${usageColumns} FROM usage_and_audit_log
      WHERE run_id=? AND event_type='gateway_usage'`).get(runId)!);
    return { runId: clean(runId), projectId: clean(job.project_id), mrIid: Number(job.mr_iid), status: clean(job.execution_status),
      coverageStatus: clean(job.coverage), limitations: Array.isArray(limitations) ? limitations.map(safeText).filter(Boolean) : [],
      findings, toolCalls: toolCalls(db, runId), usage, deliveries, ambiguous: deliveries.filter(d => d.status === 'AMBIGUOUS') };
  });
}

function health(ctx: Context) {
  const { db, period } = ctx;
  const pending: ReturnType<typeof delivery>[] = [];
  const counters = () => ({ samples: 0, count429: 0, count5xx: 0 });
  const channels = { gitlab: counters(), feishu: counters(), gateway: counters() };
  function observe(channel: keyof typeof channels, status: number | null) {
    if (status === null) return;
    const c = channels[channel];
    c.samples++;
    if (status === 429) c.count429++;
    if (status >= 500) c.count5xx++;
  }
  let incoming = 0, suppressed = 0, receiptRequests: number | null = null;
  for (const row of db.prepare(`${deliverySelect} WHERE d.updated_at >= ? AND d.updated_at < ?
    AND (? IS NULL OR j.project_id=?)`).iterate(...period)) {
    const d = delivery(row);
    if (d.status === 'AMBIGUOUS' || d.status === 'FAILED_FINAL') pending.push(d);
    if (d.channel === 'feishu' || d.channel === 'gitlab') observe(d.channel, d.httpStatus ?? (d.status === 'SENT' ? 200 : null));
    if (d.channel === 'feishu') {
      incoming++;
      if (d.status === 'SKIPPED') suppressed++;
      if (d.httpRequests !== null) receiptRequests = (receiptRequests ?? 0) + d.httpRequests;
    }
  }
  let staleLocksCleaned = 0, batches = 0, legacyBaselineRequests: number | null = null;
  let noise: DashboardAuditDetails['feishu_noise'] | undefined;
  for (const row of auditRows(ctx, ['stale_lock_cleaned','feishu_deduped','feishu_legacy_baseline','feishu_noise',
    'feishu_sent','feishu_ambiguous','feishu_retry_wait','feishu_failed_final','http_request','gateway_usage',
    'gateway_http_request','feishu_http_request','gitlab_http_request'])) {
    const details = object(json(row.details_json));
    switch (row.event_type) {
      case 'stale_lock_cleaned': staleLocksCleaned++; break;
      case 'feishu_deduped': incoming++; suppressed++; break;
      case 'feishu_legacy_baseline': {
        const baseline = dashboardAuditSchemas.feishu_legacy_baseline.safeParse(details).data;
        if (baseline) legacyBaselineRequests = (legacyBaselineRequests ?? 0) + baseline.legacyBaselineRequests;
        break;
      }
      case 'feishu_noise': {
        const sample = dashboardAuditSchemas.feishu_noise.safeParse(details).data;
        if (sample) {
          noise ??= { incomingEvents: 0, dedupedSuppressed: 0, actualHttpRequests: 0 };
          noise.incomingEvents += sample.incomingEvents;
          noise.dedupedSuppressed += sample.dedupedSuppressed;
          noise.actualHttpRequests += sample.actualHttpRequests;
        }
        break;
      }
      case 'feishu_sent': case 'feishu_ambiguous': case 'feishu_retry_wait': case 'feishu_failed_final':
        batches++; break;
      default: {
        const channel = row.event_type === 'http_request' ? details.channel : String(row.event_type).split('_')[0];
        const sample = dashboardAuditSchemas.http_request.safeParse({ channel, httpStatus: httpStatus(details) }).data;
        if (sample) observe(sample.channel, sample.httpStatus);
      }
    }
  }
  const watermark = db.prepare(`SELECT details_json FROM usage_and_audit_log WHERE event_type='disk_watermark'
    ORDER BY occurred_at DESC,log_id DESC LIMIT 1`).get();
  // One ACK audit per HTTP batch; receipts are repeated on each delivery in a batch.
  const actualHttpRequests = noise?.actualHttpRequests ?? (batches || receiptRequests);
  const feishu = { incomingEvents: noise?.incomingEvents ?? incoming, dedupedSuppressed: noise?.dedupedSuppressed ?? suppressed,
    actualHttpRequests, legacyBaselineRequests, reductionRatio: legacyBaselineRequests && actualHttpRequests !== null
      ? 1 - actualHttpRequests / legacyBaselineRequests : null };
  const rates = (c: ReturnType<typeof counters>) => ({ ...c, rate429: ratio(c.count429, c.samples), rate5xx: ratio(c.count5xx, c.samples) });
  return { pending, staleLocksCleaned, feishu, diskWatermark: dashboardAuditSchemas.disk_watermark.safeParse(json(watermark?.details_json)).data ?? null,
    channels: { gitlab: rates(channels.gitlab), feishu: rates(channels.feishu), gateway: rates(channels.gateway) } };
}
export function getHealthAndNoiseView(options: MetricsOptions) { return read(options, health); }
export function getDashboardSnapshot(options: MetricsOptions) {
  return read(options, ctx => {
    const summary = ctx.repo.getStatsSummary({ from: ctx.from, to: ctx.to, projectId: options.projectId });
    summary.topFalsePositives = summary.topFalsePositives.map(x => ({ ...x, fingerprint: clean(x.fingerprint) }));
    const costs = mrCosts(ctx);
    return { summary, cost: cost(ctx, costs), latency: latency(ctx, costs), quality: quality(ctx),
      ledger: ledger(ctx, {}), health: health(ctx), from: ctx.from.toISOString(), to: ctx.to.toISOString() };
  });
}
export type DashboardSnapshot = ReturnType<typeof getDashboardSnapshot>;
export type CostAndTokenView = DashboardSnapshot['cost'];
export type LatencyAndConcurrencyView = DashboardSnapshot['latency'];
export type QualityAndAdoptionView = DashboardSnapshot['quality'];
export type ReviewLedger = DashboardSnapshot['ledger'];
export type ReviewMrDetail = NonNullable<ReturnType<typeof getReviewMrDetail>>;
export type HealthAndNoiseView = DashboardSnapshot['health'];
