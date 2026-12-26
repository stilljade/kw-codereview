import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, type TestContext } from 'node:test';
import Fastify from 'fastify';
import { migrate, openDb, openReadOnlyDb } from '../../src/storage/index.js';
import { inspectStatsFromDb } from '../../src/observability/inspect.js';
import {
  getCostAndTokenView, getDashboardSnapshot, getHealthAndNoiseView, getLatencyAndConcurrencyView,
  getQualityAndAdoptionView, getReviewMrDetail, listReviewLedger, type DashboardAuditDetails,
} from '../../src/observability/metrics.js';
import { assertDashboardCredentialsClean, registerDashboardRoutes, startDashboardServer } from '../../src/observability/dashboard.js';
import { loadPriceTable } from '../../src/review/engine/pricing.js';

const now = new Date('2026-04-06T02:00:00.000Z');
const today = '2026-04-05T16:00:00.000Z', yesterday = '2026-04-05T15:59:59.999Z';
const discussion = 'https://git.example.invalid/group/repo/-/merge_requests/7#note_42';
const unsafe = {
  codeAnchor: 'raw-source-canary',
  reasoning_content: 'private-thought-canary',
  summary: 'sk-' + randomUUID(),
  discussionUrl: 'https://untrusted.invalid/?token=never'
};
function assertClean(value: unknown) {
  const text = JSON.stringify(value);
  assert.doesNotMatch(text, /codeAnchor|raw-source-canary|reasoning_content|private-thought-canary|sk-|untrusted|raw-response|payload_json|send_snapshot_json/i);
}
function database(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'dashboard-'));
  const dbPath = join(dir, 'test.sqlite');
  const db = openDb(dbPath);
  t.after(() => {
    db.close();
    rmSync(dir, { recursive: true, force: true });
  });
  migrate(db);
  const options = { dbPath, now, dailyBudgetUsd: 10, fxUsdToCny: 7, dailyBudgetAction: 'p0_risk_only' as const };
  function audit(event: string, details: unknown, run: string | null = 'r1', at = today) {
    db.prepare('INSERT INTO usage_and_audit_log(event_type,details_json,run_id,occurred_at) VALUES (?,?,?,?)')
      .run(event, JSON.stringify(details), run, at);
  }
  return { db, options, audit };
}
function fixture(t: TestContext) {
  const { db, options, audit } = database(t);
  db.prepare(`INSERT INTO webhook_events(source,event_id,project_id,mr_iid,occurred_at) VALUES ('gitlab','e1','a',7,?)`).run(today);
  const job = db.prepare(`INSERT INTO review_jobs(run_id,project_id,mr_iid,review_key,base_sha,head_sha,target_branch,
    mr_author_username,head_commit_author_username,execution_status,coverage_status,created_at,updated_at)
    VALUES (?,?,?,'key','base','head','main','reviewer','dev',?,?,?,?)`);
  for (const [id, project, iid, status] of [
    ['r1', 'a', 7, 'COMPLETED'], ['r2', 'b', 7, 'PARTIAL'], ['r3', 'a', 7, 'SUPERSEDED'], ['r4', 'a', 8, 'SKIPPED'],
    ['r5', 'b', 9, 'RUNNING'], ['r6', 'b', 10, 'QUEUED'], ['r7', 'b', 11, 'FAILED'], ['r8', 'a', 12, 'VERIFYING'],
    ['r9', 'a', 13, 'PREFLIGHT'], ['r10', 'a', 14, 'RECEIVED'], ['r11', 'a', 15, 'COMPLETED'],
  ] as const) job.run(id, project, iid, status, status === 'COMPLETED' ? 'full_physical_coverage' : 'partial_physical_coverage', today, today);
  const attempt = db.prepare(`INSERT INTO review_attempts(attempt_id,run_id,fencing_token,queue_wait_ms,preflight_ms,
    llm_ms,verify_ms,publish_ms,started_at,ended_at) VALUES (?,?,?,10,20,?,5,5,?,?)`);
  attempt.run('first', 'r1', 1, 60, today, today);
  attempt.run('retry', 'r1', 2, 160, today, today);
  attempt.run('other', 'r2', 1, 260, yesterday, yesterday);
  attempt.run('cancel', 'r3', 1, 360, today, today);
  attempt.run('live', 'r5', 1, null, today, null);
  const verified = db.prepare(`INSERT INTO verified_results(run_id,attempt_id,fencing_token,coverage_status,
    limitations_json,result_json,created_at) VALUES (?,?,?,?,?,?,?)`);
  verified.run('r1', 'retry', 2, 'full_physical_coverage', JSON.stringify(['limited', unsafe.summary, unsafe.reasoning_content, unsafe.codeAnchor]), JSON.stringify({
    ...unsafe, findings: [{ findingId: 'f1', ...unsafe }, { findingId: 'f2', summary: 'safe summary' }],
  }), today);
  verified.run('r2', 'other', 1, 'partial_physical_coverage', '[]', '{}', yesterday);
  const finding = db.prepare(`INSERT INTO findings(run_id,finding_id,finding_fingerprint,project_id,mr_iid,path,
    rule_id,severity,verification_status,skeptic_status,resolution_status) VALUES (?,?,?,?,7,'src/main.ts','rule',?,'verified',?,?)`);
  finding.run('r1', 'f1', 'fp1', 'a', 'P0', 'confirmed', 'resolved');
  finding.run('r1', 'f2', 'fp2', 'a', 'P1', 'p0_demoted_by_skeptic', 'new');
  finding.run('r1', 'f3', 'fp3', 'a', 'P1', null, 'ignored');
  finding.run('r1', 'f4', 'fp4', 'a', 'P2', null, 'new');
  finding.run('r2', 'f5', 'fp5', 'b', 'P0', 'skeptic_check_skipped', 'persisted');
  const fb = db.prepare(`INSERT INTO finding_feedback(event_id,actor_id,project_id,mr_iid,finding_fingerprint,kind,authorized,occurred_at)
    VALUES (?,'actor','a',7,'fp3',?,?,?)`);
  fb.run('i', 'ignore', 1, today);
  fb.run('v', 'downvote', 1, today);
  fb.run('x', 'ignore', 0, today);
  const usage = db.prepare(`INSERT INTO usage_and_audit_log(event_type,run_id,attempt_id,estimated_cost_usd,unknown_billing,
    prompt_tokens,completion_tokens,cache_hit_tokens,cache_miss_tokens,pricing_snapshot_version,billing_day_cst,occurred_at,details_json)
    VALUES ('gateway_usage',?,?,?,?,?,?,?,?,'v:peak',?,?,?)`);
  for (const [run, id, usd] of [['r1', 'first', 1], ['r1', 'retry', 2], ['r3', 'cancel', 4]] as const) {
    usage.run(run, id, usd, 0, 100, 20, 40, 60, '2026-04-06', today, null);
  }
  usage.run('r2', 'other', 5, 0, 100, 20, null, null, '2026-04-05', yesterday, null);
  usage.run('r2', 'other', null, 1, null, null, null, null, '2026-04-06', today, '{"reservedCostUsd":3}');
  db.prepare(`INSERT INTO usage_and_audit_log(event_type,billing_day_cst,occurred_at) VALUES ('daily_budget_80_percent','2026-04-06',?)`).run(today);
  const delivery = db.prepare(`INSERT INTO publish_deliveries(delivery_key,run_id,fencing_token,source_engine,channel,target_id,
    item_type,delivery_status,payload_json,send_snapshot_json,receipt_json,created_at,updated_at)
    VALUES (?,'r1',2,'kw_v1.3',?,'target',?,?,?, ?,?,?,?)`);
  for (const [key, channel, type, status, receipt] of [
    ['d1', 'gitlab', 'summary', 'SENT', { note_id: 42, discussion_url: discussion }],
    ['d2', 'feishu', 'ops', 'AMBIGUOUS', { reason: 'http_503', httpRequests: 1 }],
    ['d3', 'gitlab', 'inline', 'FAILED_FINAL', { reason: 'rate_limited' }],
  ] as const) delivery.run(key, channel, type, status, JSON.stringify(unsafe), JSON.stringify(unsafe),
    JSON.stringify({ ...receipt, body: 'raw-response', ...unsafe }), today, today);
  const samples: DashboardAuditDetails = {
    golden_eval_baseline: { precision: .9, recall: .8, aiAssistedHiddenBugs: { recall: .7, sampleCount: 12 } },
    disk_watermark: { diskUsedRatio: .5, inodeUsedRatio: .25 },
    tool_call_metric: { tool: 'read_code', durationMs: 12 },
    feishu_legacy_baseline: { legacyBaselineRequests: 8 },
    feishu_noise: { incomingEvents: 6, dedupedSuppressed: 3, actualHttpRequests: 2 },
    http_request: { channel: 'gateway', httpStatus: 429 },
  };
  for (const [event, details] of Object.entries(samples)) audit(event, { ...details, ...unsafe });
  audit('tool_call_metric', { tool: 'read_code', durationMs: 3 });
  audit('stale_lock_cleaned', {});
  audit('gateway_http_request', { httpStatus: 503 });
  return { db, options, audit };
}

test('dashboard refuses every upstream credential and empty dashboard tokens', async () => {
  for (const key of ['DEEPSEEK_API_KEY', 'GITLAB_WRITE_TOKEN', 'GITLAB_READ_TOKEN', 'FEISHU_WEBHOOK', 'FEISHU_ANY', 'KW_WEBHOOK_SECRET']) {
    assert.throws(() => assertDashboardCredentialsClean({ [key]: ' ' }));
    assert.doesNotThrow(() => assertDashboardCredentialsClean({ [key]: '' }));
  }
  assert.doesNotThrow(() => assertDashboardCredentialsClean({ DASHBOARD_TOKEN: 'ok' }));
  await assert.rejects(startDashboardServer({ dbPath: ':memory:', authToken: ' ', port: 0 }), /authToken/);
  assert.throws(() => registerDashboardRoutes(Fastify(), { dbPath: ':memory:', authToken: '' }), /authToken/);
});

test('five views reconcile to inspect under a concurrent writer, across Shanghai day and week boundaries', t => {
  const { db, options } = fixture(t);
  const reader = openReadOnlyDb(options.dbPath);
  t.after(() => reader.close());
  db.exec('BEGIN IMMEDIATE');
  try {
    db.exec('UPDATE usage_and_audit_log SET estimated_cost_usd=999 WHERE estimated_cost_usd IS NOT NULL');
    const snapshot = getDashboardSnapshot(options);
    const { summary, cost, latency, quality, ledger, health } = snapshot;
    assert.deepEqual(summary, inspectStatsFromDb(options).summary);
    assert.deepEqual(getDashboardSnapshot({ db: reader, now }).summary, summary);
    assert.equal(reader.isTransaction, false);
    assert.equal(db.isTransaction, true);
    assert.equal(summary.reviewedMrs, 2);
    assert.equal(summary.confirmedP0, 2);
    assert.equal(summary.confirmedP1, 1);
    assert.equal(summary.fixAdoptionRate, 1 / 3);
    assert.equal(cost.costUsd, summary.costUsd);
    assert.equal(cost.costUsd, 12);
    assert.equal(cost.cacheHitRate, summary.cacheHitRate);
    assert.equal(cost.cacheHitRate, .3);
    assert.equal(cost.unknownBillingRequests, summary.unknownBillingRequests);
    assert.equal(cost.unknownBillingRequests, 1);
    assert.equal(cost.estimatedSplitRequests, 1);
    assert.deepEqual([cost.promptTokens, cost.completionTokens, cost.cacheHitTokens, cost.cacheMissTokens], [400, 80, 120, 180]);
    assert.deepEqual(cost.today, { usd: 7, cny: 49, unknownBillingRequests: 1 });
    assert.deepEqual(cost.week, cost.today);
    assert.equal(cost.month.usd, 12);
    assert.equal(cost.estimatedSavingsUsd, null);
    const table = loadPriceTable();
    table.version = 'v';
    assert.equal(getCostAndTokenView({ ...options, priceTable: table }).estimatedSavingsUsd,
      120 * (table.peak.cache_miss - table.peak.cache_hit) / 1_000_000);
    assert.deepEqual(cost.byProject.map(p => p.costUsd), [7, 5]);
    assert.equal(cost.averageMrCostUsd, 6);
    assert.equal(cost.p95MrCostUsd, 7);
    assert.deepEqual(cost.dailyBudget, {
      billingDayCst: '2026-04-06',
      spentUsd: 7,
      unknownReservedUsd: 3,
      unknownBillingRequests: 1,
      effectiveSpentUsd: 10,
      dailyBudgetUsd: 10,
      utilizationRatio: 1,
      warn80Reached: true,
      breakerTripped: true,
      action: 'p0_risk_only'
    });
    const scoped = getDashboardSnapshot({ ...options, projectId: 'a' });
    assert.deepEqual(scoped.summary, inspectStatsFromDb({ ...options, projectId: 'a' }).summary);
    assert.deepEqual(scoped.cost.dailyBudget, cost.dailyBudget);
    assert.equal(scoped.quality.adoptionAbove60Pct, true);
    assert.equal(getCostAndTokenView({ ...options, dailyBudgetUsd: 100 }).dailyBudget.warn80Reached, true);
    assert.deepEqual(latency, getLatencyAndConcurrencyView(options));
    assert.equal(latency.p95Ms, summary.latencyP95Ms);
    assert.deepEqual([latency.p50Ms, latency.p95Ms, latency.maxMs, latency.inFlightCount], [200, 400, 400, 1]);
    assert.deepEqual(latency.stages.map(s => [s.meanMs, s.p95Ms]), [[10, 10], [20, 20], [210, 360], [10, 10]]);
    assert.deepEqual([latency.activeSlots, latency.queueDepth, latency.supersededRate, latency.skippedDrafts, latency.estimatedSkippedSavingsUsd], [3, 2, .2, 1, 7]);
    assert.equal(quality.secondPassAdoptionRate, .5);
    assert.equal(quality.adoptionAbove60Pct, false);
    assert.deepEqual(quality.trend.map(d => [d.day, d.secondPassAdoptionRate]), [['2026-04-05', 0], ['2026-04-06', 1]]);
    assert.deepEqual(quality.distribution, { P0: 2, P1: 2, P2: 1, noFindings: 1, PARTIAL: 1, FAILED: 1, new: 1, ignored: 1, resolved: 1, persisted: 1, insufficientCoverage: 2 });
    assert.deepEqual([quality.skepticCandidates, quality.confirmedBySkeptic, quality.demotedBySkeptic, quality.skippedBySkeptic], [3, 1, 1, 1]);
    assert.equal(quality.goldenBaseline[0].precision, .9);
    assert.equal(quality.aiAssistedHiddenBugs[0].recall, .7);
    assert.deepEqual(quality.feedback, {
      ignored: 1,
      downvotes: 1,
      unauthorized: 1,
      topRules: [{ name: 'rule', count: 2 }],
      topProjects: [{ name: 'a', count: 2 }],
      topFingerprints: [{ name: 'fp3', count: 2 }]
    });
    assert.deepEqual(summary.topFalsePositives, [{ fingerprint: 'fp3', count: 2 }]);
    assert.equal(ledger.total, 11);
    assert.equal(health.pending.length, summary.anomalies);
    assert.equal(summary.anomalies, 2);
    assert.deepEqual(health.feishu, { incomingEvents: 6, dedupedSuppressed: 3, actualHttpRequests: 2, legacyBaselineRequests: 8, reductionRatio: .75 });
    assert.equal(health.staleLocksCleaned, 1);
    assert.equal(health.diskWatermark?.inodeUsedRatio, .25);
    assert.equal(health.channels.gitlab.rate429, .5);
    assert.equal(health.channels.feishu.rate5xx, 1);
    assert.equal(health.channels.gateway.rate429, .5);
    assert.equal(health.channels.gateway.rate5xx, .5);
    assertClean(snapshot);
  } finally { db.exec('ROLLBACK'); }
});

test('ledger binds filters and detail projects safe findings, tools, usage and receipts only', t => {
  const { db, options } = fixture(t);
  const filter = { ...options, projectId: 'a', author: 'dev', mrIid: 7, severity: 'P0', status: 'COMPLETED', pageSize: 1 };
  assert.equal(listReviewLedger(filter).items[0].runId, 'r1');
  assert.equal(listReviewLedger({ ...filter, page: 2 }).items.length, 0);
  assert.equal(listReviewLedger({ ...filter, author: "' OR 1=1 --" }).total, 0);
  assert.equal(getReviewMrDetail({ ...options, projectId: 'b', runId: 'r1' }), null);
  const detail = getReviewMrDetail({ ...options, runId: 'r1' })!;
  assertClean(detail);
  assert.equal(detail.coverageStatus, 'full_physical_coverage');
  assert.equal(detail.limitations[0], 'limited');
  assert.equal(detail.findings[0].discussionUrl, discussion);
  assert.equal(detail.findings[1].summary, 'safe summary');
  assert.deepEqual(detail.toolCalls, [{ tool: 'read_code', durationMs: 15, count: 2 }]);
  assert.equal(detail.usage.costUsd, 3);
  assert.equal(detail.usage.promptTokens, 200);
  assert.equal(detail.deliveries[0].noteId, 42);
  assert.equal(detail.ambiguous.length, 1);
  db.prepare(`UPDATE publish_deliveries SET receipt_json=? WHERE delivery_key='d1'`).run(JSON.stringify({ discussion_url: discussion + '?token=bad' }));
  assert.equal(getReviewMrDetail({ ...options, runId: 'r1' })!.findings[0].discussionUrl, null);
  db.prepare(`UPDATE publish_deliveries SET delivery_status='SENT', receipt_json=? WHERE delivery_key='d3'`)
    .run(JSON.stringify({ findingFingerprint: 'fp2', discussion_url: discussion }));
  const updated = getReviewMrDetail({ ...options, runId: 'r1' })!;
  assert.equal(updated.findings[1].discussionUrl, discussion);
  assert.equal(updated.findings[0].discussionUrl, null);
});

test('rollout requires strictly more than 60% on every sampled day', t => {
  const { db, options } = fixture(t);
  const add = db.prepare(`INSERT INTO findings(run_id,finding_id,finding_fingerprint,project_id,mr_iid,path,
    severity,verification_status,resolution_status) VALUES ('r1',?,?,'a',7,'module.ts','P1','verified',?)`);
  for (const [i, status] of ['resolved', 'resolved', 'persisted', 'persisted'].entries()) add.run('extra' + i, 'extra' + i, status);
  const scoped = { ...options, projectId: 'a' };
  assert.equal(getQualityAndAdoptionView(scoped).secondPassAdoptionRate, .6);
  assert.equal(getQualityAndAdoptionView(scoped).adoptionAbove60Pct, false);
  add.run('extra4', 'extra4', 'resolved');
  add.run('extra5', 'extra5', 'resolved');
  assert.equal(getQualityAndAdoptionView(scoped).adoptionAbove60Pct, true);
  assert.ok(getQualityAndAdoptionView(options).secondPassAdoptionRate! > .6);
  assert.equal(getQualityAndAdoptionView(options).adoptionAbove60Pct, false);
});

test('absent, malformed or zero audit inputs do not create samples or ratios', t => {
  const { options, audit } = database(t);
  const s = getDashboardSnapshot({ ...options, fxUsdToCny: 0 });
  assert.deepEqual(s.summary, inspectStatsFromDb(options).summary);
  assert.equal(s.cost.today.cny, null);
  assert.equal(s.cost.cacheHitRate, null);
  assert.equal(s.latency.p95Ms, null);
  assert.equal(s.latency.supersededRate, null);
  assert.equal(s.quality.secondPassAdoptionRate, null);
  assert.equal(s.quality.adoptionAbove60Pct, null);
  assert.deepEqual(s.quality.goldenBaseline, []);
  assert.deepEqual(s.quality.aiAssistedHiddenBugs, []);
  assert.equal(s.health.diskWatermark, null);
  assert.equal(s.health.feishu.reductionRatio, null);
  assert.equal(s.health.feishu.actualHttpRequests, null);
  assert.equal(s.health.channels.gitlab.rate429, null);
  audit('golden_eval_baseline', { precision: 'bad' });
  audit('disk_watermark', { diskUsedRatio: 4 });
  audit('feishu_legacy_baseline', { legacyBaselineRequests: 0 });
  audit('feishu_deduped', {});
  audit('feishu_sent', {});
  assert.deepEqual(getQualityAndAdoptionView(options).goldenBaseline, []);
  const h = getHealthAndNoiseView(options);
  assert.equal(h.diskWatermark, null);
  assert.equal(h.feishu.reductionRatio, null);
  assert.equal(h.feishu.actualHttpRequests, 1);
  assert.equal(h.feishu.dedupedSuppressed, 1);
});

const security = {
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'content-security-policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
};
test('PM-448 protects all seven routes and serves only the installed ECharts bundle', async t => {
  const { options } = fixture(t);
  const authToken = randomUUID(), authorization = 'Bearer ' + authToken;
  const app = Fastify();
  t.after(() => app.close());
  app.get('/other', async () => ({ ok: true }));
  registerDashboardRoutes(app, { ...options, authToken, allowedHosts: ['local.invalid'], allowedOrigins: ['https://local.invalid'] });
  assert.equal((await app.inject('/other')).statusCode, 200);
  const host = '127.0.0.1:8787', headers = { host, authorization, origin: 'http://' + host };
  for (const path of ['/', '/dashboard', '/assets/echarts.min.js', '/api/overview', '/api/reviews', '/api/reviews/r1', '/api/health']) {
    async function check(code: number, extra: Record<string, string>, suffix = '') {
      const res = await app.inject({ method: 'GET', url: path + suffix, headers: extra });
      assert.equal(res.statusCode, code, path + suffix);
      for (const [key, value] of Object.entries(security)) assert.equal(res.headers[key], value);
      assert.notEqual(res.headers['access-control-allow-origin'], '*');
      if (code === 401) assert.equal(res.headers['www-authenticate'], 'Bearer realm="kwcr-dashboard"');
      return res;
    }
    await check(401, { host });
    await check(401, { host, authorization: 'Bearer wrong' });
    for (const key of ['token', 'auth', 'access_token', 'bearer', '%54oken']) await check(400, headers, '?' + key + '=dummy');
    await check(403, { ...headers, host: 'evil.example.invalid' });
    await check(403, { ...headers, origin: 'https://evil.example.invalid' });
    const res = await check(200, headers);
    if (path === '/assets/echarts.min.js') {
      assert.match(res.body, /echarts/i);
      assert.deepEqual(res.rawPayload, readFileSync(createRequire(import.meta.url).resolve('echarts/dist/echarts.min.js')));
    } else if (path.startsWith('/api/')) {
      assertClean(res.json());
      if (path === '/api/reviews/r1') assert.deepEqual(res.json(), getReviewMrDetail({ ...options, runId: 'r1' }));
      if (path === '/api/overview') assert.deepEqual(res.json().summary, inspectStatsFromDb(options).summary);
    } else {
      assert.match(res.body, /\/assets\/echarts\.min\.js/);
      assert.match(res.body, /审查台账与单 MR 钻取/);
      assert.doesNotMatch(res.body, /https?:\/\/|localStorage|sessionStorage|document\.cookie/i);
      assert.ok(!res.body.includes(authToken));
      assert.doesNotThrow(() => new Function(res.body.split('<script>')[1].split('</script>')[0]));
    }
  }
  assert.equal((await app.inject({ url: '/dashboard', headers: { host: 'local.invalid', origin: 'https://local.invalid', authorization } })).statusCode, 200);
  assert.equal((await app.inject({ url: '/api/reviews?pageSize=101', headers })).statusCode, 400);
  assert.equal((await app.inject({ url: '/api/reviews/missing', headers })).statusCode, 404);
  assert.equal((await app.inject({ url: '/api/reviews?projectId=a&mrIid=7&status=COMPLETED&author=dev&severity=P0', headers })).json().total, 1);
});

test('standalone server uses its actual loopback port and closes cleanly', async t => {
  const { options } = fixture(t);
  const authToken = randomUUID();
  const server = await startDashboardServer({ ...options, authToken, port: 0 });
  t.after(server.close);
  assert.equal(new URL(server.url).hostname, '127.0.0.1');
  const res = await fetch(server.url + '/api/health', { headers: { Authorization: 'Bearer ' + authToken } });
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), getHealthAndNoiseView(options));
});
