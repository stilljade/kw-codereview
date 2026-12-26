import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, get, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test, type TestContext } from 'node:test';
import { runCli } from '../../src/cli/index.js';
import { FairScheduler } from '../../src/controller/scheduler.js';
import { runDoctor } from '../../src/doctor/index.js';
import { startDashboardServer } from '../../src/observability/dashboard.js';
import { inspectStatsFromDb } from '../../src/observability/inspect.js';
import type { DashboardSnapshot } from '../../src/observability/metrics.js';
import { GitLabPublisher } from '../../src/publisher/gitlab.js';
import { migrate, openDb, StorageRepository, type OutboxInput } from '../../src/storage/index.js';

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kw3d-'));
  const dbPath = join(dir, 'local.sqlite');
  const db = openDb(dbPath);
  t.after(() => { db.close(); rmSync(dir, { recursive: true, force: true }); });
  migrate(db);
  const configPath = join(dir, 'routes.yaml'), accountsPath = join(dir, 'accounts.json'), rulesPath = join(dir, 'rules.md');
  function configure() {
    writeFileSync(rulesPath, '## Do-Not-Flag\n- Formatting');
    writeFileSync(accountsPath, JSON.stringify({ accounts: [], group_members: {} }));
    writeFileSync(configPath, JSON.stringify({ management_group_id: 'management',
      discovery: { mode: 'pull_only', poll_interval_sec: 30, group_ids: [1] },
      projects: [{ project_id: 7, publish_mode: 'gitlab_and_feishu', feishu_group_id: 'team', fallback_owner_open_id: 'ou_test' }],
    }));
  }
  return { dir, db, dbPath, configure, doctor: { configPath, accountsPath, rulesPath, diskPath: dir, env: {} } };
}

async function listen(t: TestContext, server: Server, socket?: string) {
  if (socket) server.listen(socket);
  else server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => { server.closeAllConnections(); server.close(); });
  return socket ?? `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

for (const fault of ['missing config', 'missing evidence', 'disconnected gateway']) {
  test(`doctor never claims verification: ${fault}`, async t => {
    const f = fixture(t);
    if (fault !== 'missing config') f.configure();
    let hits = 0;
    const socket = fault === 'disconnected gateway' ? await listen(t, createServer((_req, res) => {
      hits++;
      res.destroy();
    }), join(f.dir, 'admin.sock')) : undefined;
    const result = await runDoctor({ ...f.doctor, gatewayAdminSocket: socket, gatewayAdminToken: 'fake-admin' });
    const status = (id: string) => result.checks.find(c => c.id === id)?.status;
    for (const id of ['project_routes', 'account_map', 'default_rules']) {
      assert.equal(status(id), fault === 'missing config' ? 'FAIL' : 'PASS', id);
    }
    for (const id of ['gitlab_permissions', 'gitlab_connectivity', 'feishu_connectivity']) assert.equal(status(id), 'UNVERIFIED', id);
    assert.equal(status('gateway_health'), socket ? 'FAIL' : 'UNVERIFIED');
    assert.equal(hits, socket ? 1 : 0);
    if (fault !== 'missing evidence') assert.deepEqual([result.hasFail, result.ok], [true, false]);
    assert.doesNotMatch(JSON.stringify(result), /fake-admin/);
  });
}

const authToken = 'fake-dashboard-token';
const authorization = `Bearer ${authToken}`;
const now = new Date('2026-04-06T04:00:00.000Z');
const at = new Date(+now - 60000).toISOString();
const sensitive = { sourceCode: 'const sourceCanary = 1;', codeAnchor: 'anchorCanary()',
  reasoning_content: 'thoughtCanary', thinking: 'hiddenCanary', summary: 'sk-fake-canary glpat-fake-canary' };
const leak = /sourceCanary|codeAnchor|anchorCanary|thoughtCanary|hiddenCanary|reasoning_content|sk-fake|glpat-fake|fake-dashboard-token|payload_json|send_snapshot_json/i;

function seedViews(db: DatabaseSync) {
  const repo = new StorageRepository(db);
  db.prepare(`INSERT INTO review_jobs(run_id,project_id,mr_iid,review_key,base_sha,head_sha,target_branch,created_at,updated_at)
    VALUES ('r1','7',3,'ab','aa','bb','main',?,?)`).run(at, at);
  const stamp = new Date(at);
  const fencingToken = repo.acquireLease({ runId: 'r1', attemptId: 'a1', leaseMs: 10000, owner: 'test', now: stamp })!;
  db.prepare(`UPDATE review_attempts SET queue_wait_ms=5,preflight_ms=10,llm_ms=100,verify_ms=15,publish_ms=20,ended_at=?`).run(at);
  const identity = { runId: 'r1', attemptId: 'a1', fencingToken, now: stamp };
  assert.ok(repo.commitVerifiedResultWithOutbox({ ...identity, executionStatus: 'PARTIAL', coverageStatus: 'partial_physical_coverage',
    findingVerdict: 'has_confirmed', limitations: [sensitive.codeAnchor, sensitive.reasoning_content, sensitive.summary],
    result: { ...sensitive, findings: [{ findingId: 'f1', ...sensitive }, { findingId: 'f2', summary: 'safe detail' }] },
    deliveries: [{ deliveryKey: 'summary', channel: 'gitlab', sourceEngine: 'kw_v1.3', targetId: '7', itemType: 'summary', payload: sensitive }],
  }));
  const add = db.prepare(`INSERT INTO findings(run_id,finding_id,finding_fingerprint,project_id,mr_iid,path,severity,
    verification_status,skeptic_status,resolution_status) VALUES ('r1',?,?,'7',3,'src/demo.ts',?,'verified',?,?)`);
  add.run('f1', 'fp1', 'P0', 'confirmed', 'resolved');
  add.run('f2', 'fp2', 'P1', 'p0_demoted_by_skeptic', 'persisted');
  repo.recordDailyUsageAndCheckBudget({ ...identity, requestId: 'req', pricingSnapshotVersion: 'v', dailyBudgetUsd: 10,
    usage: { promptTokens: 200, cacheHitTokens: 80, cacheMissTokens: 120, completionTokens: 30 }, costUsd: 8 });
  repo.recordDailyUsageAndCheckBudget({ ...identity, requestId: 'lost', pricingSnapshotVersion: 'v', dailyBudgetUsd: 10,
    usage: { unknownBilling: true }, reservedCostUsd: 2 });
  const rows = repo.claimOutboxDeliveries({ channel: 'gitlab', now: stamp });
  assert.ok(repo.startOutboxSend(rows, sensitive, stamp));
  assert.ok(repo.ackOutboxDelivery({ deliveryId: rows[0].delivery_id, claimId: rows[0].claim_id!, now: stamp,
    status: 'AMBIGUOUS', receipt: { reason: 'http_502', ...sensitive } }));
  db.prepare(`INSERT INTO usage_and_audit_log(event_type,run_id,occurred_at,details_json) VALUES ('tool_call_metric','r1',?,?)`)
    .run(at, JSON.stringify({ tool: 'read_code', durationMs: 12, ...sensitive }));
}

async function dashboard(t: TestContext, dbPath: string) {
  const app = await startDashboardServer({ dbPath, port: 0, authToken, now, dailyBudgetUsd: 10 });
  t.after(app.close);
  assert.equal(new URL(app.url).hostname, '127.0.0.1');
  // Use node:http so Host is not silently replaced by the client.
  return (path: string, headers: Record<string, string> = { authorization }) => new Promise<string>((resolve, reject) => {
    const req = get(app.url + path, { headers }, res => {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', chunk => { text += chunk; });
      res.on('error', reject);
      res.on('end', () => {
        try {
          assert.notEqual(res.headers['access-control-allow-origin'], '*');
          assert.doesNotMatch(text, leak);
          resolve(`${res.statusCode} ${text}`);
        } catch (error) { reject(error); }
      });
    });
    req.on('error', reject);
  });
}

test('PM-448: reject credentials in URLs, missing/bad Bearer, foreign Host and Origin on all routes', async t => {
  const { dbPath } = fixture(t);
  const request = await dashboard(t, dbPath);
  for (const path of ['/', '/dashboard', '/assets/echarts.min.js', '/api/overview', '/api/reviews', '/api/reviews/r1', '/api/health']) {
    assert.match(await request(path, {}), /^401 /, path);
    assert.match(await request(path, { authorization: 'Bearer fake-wrong' }), /^401 /, path);
    assert.match(await request(`${path}?token=${authToken}`), /^400 /, path);
    assert.match(await request(path, { authorization, host: 'evil.example.invalid' }), /^403 /, path);
    assert.match(await request(path, { authorization, origin: 'https://evil.example.invalid' }), /^403 /, path);
  }
  assert.match(await request('/api/health'), /^200 /);
});

test('actual dashboard connections are read-only; all five views reconcile during BEGIN IMMEDIATE', async t => {
  const { db, dbPath } = fixture(t);
  seedViews(db);
  const request = await dashboard(t, dbPath);
  db.exec('BEGIN IMMEDIATE');
  try {
    db.exec("UPDATE usage_and_audit_log SET estimated_cost_usd=999 WHERE request_id='req'");
    const stats = inspectStatsFromDb({ dbPath, now }).summary;
    assert.deepEqual([stats.reviewedMrs, stats.confirmedP0, stats.confirmedP1, stats.fixAdoptionRate,
      stats.costUsd, stats.cacheHitRate, stats.unknownBillingRequests, stats.latencyP95Ms, stats.anomalies], [1, 1, 1, .5, 8, .4, 1, 150, 1]);
    // A writable connection doing only SELECTs would also pass a WAL concurrency test.
    // Probe each real reader before close: SQLITE_READONLY (8), not SQLITE_BUSY (5).
    const close = DatabaseSync.prototype.close;
    const readerCodes: number[] = [];
    const spy = t.mock.method(DatabaseSync.prototype, 'close', function (this: DatabaseSync) {
      try {
        this.exec('PRAGMA busy_timeout=0; UPDATE review_jobs SET priority=priority WHERE 0');
        readerCodes.push(0);
      } catch (err) { readerCodes.push((err as { errcode: number }).errcode); }
      finally { close.call(this); }
    });
    const [snapshot, ledger, detail, health] = await Promise.all(['/api/overview', '/api/reviews', '/api/reviews/r1', '/api/health'].map(async path => {
      const response = await request(path);
      assert.match(response, /^200 /, path);
      return JSON.parse(response.slice(4));
    }));
    spy.mock.restore();
    assert.deepEqual(readerCodes, [8, 8, 8, 8]);
    assert.equal(db.isTransaction, true);
    assert.equal(db.prepare("SELECT estimated_cost_usd FROM usage_and_audit_log WHERE request_id='req'").get()?.estimated_cost_usd, 999);
    const { summary, cost, latency, quality }: DashboardSnapshot = snapshot;
    assert.deepEqual(summary, stats);
    assert.deepEqual([cost.costUsd, cost.cacheHitRate, cost.unknownBillingRequests], [stats.costUsd, stats.cacheHitRate, stats.unknownBillingRequests]);
    assert.deepEqual([cost.dailyBudget.effectiveSpentUsd, cost.dailyBudget.breakerTripped], [10, true]);
    assert.equal(latency.p95Ms, stats.latencyP95Ms);
    assert.deepEqual([quality.distribution.P0, quality.distribution.P1, quality.secondPassAdoptionRate],
      [stats.confirmedP0, stats.confirmedP1, stats.fixAdoptionRate]);
    assert.deepEqual([quality.distribution.PARTIAL, quality.demotedBySkeptic], [1, 1]);
    assert.deepEqual(ledger, snapshot.ledger);
    assert.equal(ledger.total, stats.reviewedMrs);
    assert.equal(ledger.items[0].runId, 'r1');
    assert.equal(detail.usage.costUsd, stats.costUsd);
    assert.equal(detail.findings.length, 2);
    assert.ok(JSON.stringify(detail).includes('safe detail'));
    assert.deepEqual(health, snapshot.health);
    assert.equal(health.pending.length, stats.anomalies);
  } finally { db.exec('ROLLBACK'); }
});

test('feishu-flush --mode weekly-report: CLI reopens SQLite and sends one card per Shanghai week and group', async t => {
  const f = fixture(t);
  f.configure();
  const cards: string[] = [];
  const base = await listen(t, createServer(async (req, res) => {
    let body = '';
    for await (const chunk of req) body += chunk;
    cards.push(`${req.method} ${req.url} ${body}`);
    res.end('{"code":0}');
  }));
  t.mock.timers.enable({ apis: ['Date'], now: Date.parse('2026-04-05T16:00:00Z') });
  async function run() {
    const errors: string[] = [];
    const code = await runCli(['feishu-flush', '--mode', 'weekly-report', '--config', f.doctor.configPath,
      '--accounts', f.doctor.accountsPath, '--db', f.dbPath], { stdout: () => {}, stderr: text => errors.push(text),
      env: { FEISHU_WEBHOOK_MAP: JSON.stringify({ management: `${base}/management` }),
        FEISHU_SIGN_SECRET_MAP: JSON.stringify({ management: 'fake-sign' }) } });
    assert.equal(code, 0, errors.join('\n'));
  }
  await run(); await run();
  t.mock.timers.setTime(Date.parse('2026-04-12T15:59:59.999Z'));
  await run();
  assert.equal(cards.length, 1);
  assert.match(cards[0], /^POST \/management .*代码审查周报/);
  const sent = () => f.db.prepare(`SELECT count(*) AS n FROM publish_deliveries WHERE item_type='weekly'
    AND target_id='management' AND delivery_status='SENT'`).get()?.n;
  assert.equal(sent(), 1);
  t.mock.timers.setTime(Date.parse('2026-04-12T16:00:00Z'));
  await run();
  assert.equal(sent(), 2);
  assert.equal(cards.length, 2);
});

test('six-step cutover and rollback: drained sends, exclusive grants, durable watermarks and zombie fencing', async t => {
  const { db, dbPath } = fixture(t);
  const repo = new StorageRepository(db);
  const other = openDb(dbPath);
  t.after(() => other.close());
  const peer = new StorageRepository(other);
  const endpoint = '/api/v4/projects/7/merge_requests/3';
  const notes: { id: number; body: string; author: { username: string }; version: string }[] = [];
  const grants = new Set(['legacy']);
  const grantHistory: string[][] = [];
  const denied: string[] = [];
  let headSha = 'aa', targetBranch = 'main';
  let loseResponse = false;
  let inFlight!: () => void;
  let release!: () => void;
  // Only the remote ACL, MR and notes are simulated. Both roles use real publisher/claim/CAS paths.
  const base = await listen(t, createServer(async (req, res) => {
    const path = req.url!.split('?')[0];
    const actor = String(req.headers['private-token']).replace(/^fake-/, '');
    if (req.method === 'GET' && path === endpoint) {
      res.end(JSON.stringify({ state: 'opened', sha: headSha, target_branch: targetBranch,
        diff_refs: { head_sha: headSha, base_sha: '11', start_sha: '22' } }));
    } else if (req.method === 'GET' && path === `${endpoint}/notes`) {
      // During a lost response the read replica cannot confirm acceptance yet.
      res.end(JSON.stringify(loseResponse ? [] : notes));
    } else if (req.method === 'POST' && path === `${endpoint}/notes`) {
      let text = '';
      for await (const chunk of req) text += chunk;
      if (!grants.has(actor)) {
        denied.push(actor);
        res.writeHead(403).end('{}');
        return;
      }
      const note = { id: notes.length + 1, body: JSON.parse(text).body, author: { username: actor }, version: `${headSha}:${targetBranch}` };
      notes.push(note);
      if (loseResponse) {
        await new Promise<void>(resolve => { release = resolve; inFlight(); });
        res.destroy();
      } else res.end(JSON.stringify(note));
    } else res.writeHead(404).end();
  }));
  const publisher = (actor: string, repository: StorageRepository) => new GitLabPublisher({
    projectId: '7', botUsername: actor, gitlabBaseUrl: base, gitlabToken: `fake-${actor}`, repository,
  });
  const lease = (runId: string, owner: string) => {
    db.prepare(`INSERT INTO review_jobs(run_id,project_id,mr_iid,review_key,base_sha,head_sha,target_branch,created_at,updated_at)
      VALUES (?,'7',3,?,'11',?,?,?,?)`).run(runId, headSha + '00', headSha, targetBranch, at, at);
    const attemptId = `${runId}-${owner}`;
    const fencingToken = repo.acquireLease({ runId, attemptId, owner, leaseMs: 60000 })!;
    return { runId, attemptId, fencingToken };
  };
  function result(identity: ReturnType<typeof lease>, key: string) {
    const delivery: OutboxInput = { channel: 'gitlab', itemType: 'summary', sourceEngine: 'kw_v1.3', targetId: '7', deliveryKey: key,
      payload: { highestSeverity: 'P1', summaryText: `review ${key}` } };
    return { ...identity, executionStatus: 'COMPLETED' as const, coverageStatus: 'full_physical_coverage' as const,
      findingVerdict: 'has_confirmed' as const, result: {}, deliveries: [delivery] };
  }
  const row = (key: string) => db.prepare('SELECT * FROM publish_deliveries WHERE delivery_key=?').get(key)!;
  async function switchTo(from: string, to: string, drainingSha: string, nextSha: string, branch: string) {
    const outgoing = publisher(from, repo), incoming = publisher(to, peer);
    assert.deepEqual([...grants], [from]);
    headSha = drainingSha;
    const draining = lease(`drain-${from}`, from);
    assert.ok(repo.commitVerifiedResultWithOutbox(result(draining, draining.runId)));
    const zombie = lease(`job-${from}`, from);
    let frozen = false;
    const dispatched: string[] = [];
    const scheduler = new FairScheduler({ isGlobalPaused: () => frozen,
      diskProbe: () => ({ freeBytes: 1e12, freeInodes: 1e7 }), runPreflight: async () => ({}),
      runReview: async job => { dispatched.push(job.runId); await outgoing.publish(job.runId); },
    });
    loseResponse = true;
    const started = new Promise<void>(resolve => { inFlight = resolve; });
    scheduler.enqueueReadyForReview({ runId: draining.runId, projectId: '7', mrIid: 3 });
    await Promise.race([started, scheduler.drain().then(() => { throw new Error('expected an in-flight POST'); })]);
    const begin = performance.now();
    // 1. Freeze intake while the last POST is still outstanding.
    frozen = true;
    scheduler.enqueueReadyForReview({ runId: zombie.runId, projectId: '7', mrIid: 3 });
    assert.equal(scheduler.stats().queuedReviews, 1);
    assert.ok(row(draining.runId).send_started_at);
    // 2. Drain and quarantine the unacknowledged write. It must not be handed to the successor.
    release();
    await scheduler.drain();
    loseResponse = false;
    assert.equal(scheduler.stats().activeWorkers, 0);
    assert.deepEqual(dispatched, [draining.runId]);
    assert.equal(row(draining.runId).delivery_status, 'AMBIGUOUS');
    assert.ok(scheduler.cancelQueued(zombie.runId));
    // 3. Revoke both remote write permission and the abandoned worker's lease.
    grants.delete(from);
    grantHistory.push([...grants]);
    assert.equal(repo.revokeLease(zombie.runId, zombie.fencingToken, 'QUEUED'), zombie.fencingToken + 1);
    assert.equal(grants.size, 0);
    // 4. Persist the last observed version; read it back on the other connection.
    const mr = await (await fetch(base + endpoint)).json();
    const watermark = { headSha: mr.sha, targetBranch: mr.target_branch };
    repo.upsertAuditCursor('cutover_watermark', '7:3', watermark);
    const saved = peer.getAuditCursor<typeof watermark>('cutover_watermark', '7:3')!.details;
    assert.deepEqual(saved, { headSha: drainingSha, targetBranch });
    // 5. Enable only the successor. A reawakened old worker competes against a live new lease.
    grants.add(to);
    grantHistory.push([...grants]);
    const attemptId = `takeover-${to}`;
    const token = peer.acquireLease({ runId: zombie.runId, attemptId, owner: to, leaseMs: 60000 })!;
    assert.ok(token > zombie.fencingToken);
    const stale = db.prepare(`UPDATE review_jobs SET execution_status='FAILED' WHERE run_id=? AND fencing_token=?`)
      .run(zombie.runId, zombie.fencingToken);
    assert.equal(stale.changes, 0);
    assert.equal(repo.commitVerifiedResultWithOutbox(result(zombie, `stale-${from}`)), false);
    assert.equal(row(`stale-${from}`), undefined);
    await outgoing.publish(zombie.runId);
    const rejected = await fetch(`${base}${endpoint}/notes`, { method: 'POST', headers: { 'PRIVATE-TOKEN': `fake-${from}` },
      body: JSON.stringify({ body: 'stale queue replay' }) });
    assert.equal(rejected.status, 403);
    assert.equal(peer.revokeLease(zombie.runId, token, 'SUPERSEDED'), token + 1);
    await incoming.publish();
    assert.equal(notes.filter(n => n.version === `${saved.headSha}:${saved.targetBranch}`).length, 1);
    assert.equal(row(draining.runId).delivery_status, 'AMBIGUOUS');
    // 6. Read back the first new version independently of its POST response and local receipt.
    headSha = nextSha;
    targetBranch = branch;
    const first = lease(`first-${to}`, to);
    assert.ok(peer.commitVerifiedResultWithOutbox(result(first, first.runId)));
    await Promise.all([outgoing.publish(zombie.runId), incoming.publish(first.runId)]);
    await incoming.publish();
    const delivery = row(first.runId);
    assert.equal(delivery.delivery_status, 'SENT');
    const receipt = JSON.parse(String(delivery.receipt_json));
    const remote: typeof notes = await (await fetch(`${base}${endpoint}/notes`)).json();
    const hits = remote.filter(n => n.version === `${nextSha}:${branch}`);
    assert.equal(hits.length, 1);
    assert.equal(hits[0].author.username, to);
    assert.equal(hits[0].id, receipt.note_id);
    assert.ok(hits[0].body.endsWith(`<!-- kw-review:v1.3 key=${nextSha}00 sha=${nextSha} -->`));
    assert.equal(new Set(remote.map(n => n.version)).size, remote.length);
    t.diagnostic(`${from} -> ${to}: ${(performance.now() - begin).toFixed(2)} ms, stale CAS changes=${stale.changes}`);
  }
  await switchTo('legacy', 'current', 'aa', 'bb', 'release');
  await switchTo('current', 'legacy', 'cc', 'dd', 'main');
  assert.deepEqual(grantHistory, [[], ['current'], [], ['legacy']]);
  assert.deepEqual(denied, ['legacy', 'current']);
  assert.deepEqual(notes.map(n => n.author.username), ['legacy', 'current', 'current', 'legacy']);
  assert.equal(db.prepare("SELECT count(*) n FROM usage_and_audit_log WHERE event_type='verified_result_cas_miss'").get()?.n, 2);
});
