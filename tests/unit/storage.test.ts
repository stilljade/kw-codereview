import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { test } from 'node:test';
import { computeReviewKey, GatewayRequestReceiptSchema, matchesGatewayReceipt } from '../../src/contracts/index.js';
import { migrate, openDb, openReadOnlyDb, StorageRepository, withFileLock } from '../../src/storage/index.js';

const now = new Date('2026-12-26T12:00:00.000Z');
const at = now.toISOString();

function fixture(t: { after: (fn: () => void) => void }) {
  mkdirSync('cache', { recursive: true });
  const root = mkdtempSync('cache/storage-test-');
  const file = join(root, 'state.sqlite');
  const db = openDb(file);
  migrate(db);
  const repo = new StorageRepository(db);
  t.after(() => { db.close(); rmSync(root, { recursive: true }); });
  db.prepare(`INSERT INTO review_jobs(run_id, project_id, mr_iid, review_key, base_sha, head_sha, target_branch,
    created_at, updated_at) VALUES ('run', '101', 1, 'key', 'base', 'head', 'main', ?, ?)`).run(at, at);
  return { root, file, db, repo };
}

const summary = { deliveryKey: 'summary', sourceEngine: 'kw_v1.3', channel: 'gitlab',
  targetId: '101', itemType: 'summary', payload: {} } as const;
const feishu = { deliveryKey: 'feishu', dependsOnDeliveryKey: 'summary', sourceEngine: 'kw_v1.3', channel: 'feishu',
  targetId: 'team', itemType: 'review', payload: {} } as const;

function lease(repo: StorageRepository, attemptId = 'attempt', time = now) {
  return repo.acquireLease({ runId: 'run', attemptId, owner: 'test', leaseMs: 1000, now: time });
}

function result(repo: StorageRepository, fencingToken: number, attemptId = 'attempt', deliveries = [feishu, summary]) {
  return repo.commitVerifiedResultWithOutbox({
    runId: 'run', attemptId, fencingToken, executionStatus: 'COMPLETED', coverageStatus: 'full_physical_coverage',
    findingVerdict: 'none_found_in_covered', result: {}, deliveries, now,
  });
}

test('eight tables, WAL pragmas, idempotent migration and genuinely read-only connection', t => {
  const { db, file } = fixture(t);
  migrate(db);
  assert.equal(db.prepare("SELECT count(*) n FROM sqlite_master WHERE type='table'").get()?.n, 8);
  assert.equal(db.prepare('PRAGMA journal_mode').get()?.journal_mode, 'wal');
  assert.equal(db.prepare('PRAGMA busy_timeout').get()?.timeout, 5000);
  assert.equal(db.prepare('PRAGMA foreign_keys').get()?.foreign_keys, 1);
  const reader = openReadOnlyDb(file);
  t.after(() => reader.close());
  assert.equal(reader.prepare('SELECT count(*) n FROM review_jobs').get()?.n, 1);
  assert.throws(() => reader.exec('DELETE FROM review_jobs'), /readonly/);
});

test('computeReviewKey ignores the target pointer and includes the branch, and receipts match all four identifiers', () => {
  const keys = { projectId: '1', mrIid: 1, targetBranch: 'main', policyVersion: 'p', ruleSetVersion: 'r',
    snapshot: { baseSha: 'b', startSha: 's', headSha: 'h', targetShaSnapshot: 't', manifestHash: 'm',
      snapshotHash: 's', readOnlySnapshotDir: '/snapshot', outputWorkDir: '/output' } };
  assert.equal(computeReviewKey(keys), computeReviewKey({ ...keys, snapshot: { ...keys.snapshot, targetShaSnapshot: 't2' } }));
  assert.notEqual(computeReviewKey(keys), computeReviewKey({ ...keys, targetBranch: 'release' }));
  const receipt = GatewayRequestReceiptSchema.parse({
    requestId: 'q', runId: 'r', attemptId: 'a', fencingToken: 1, issuedAt: at,
    upstreamStatus: 'acknowledged', rawUsage: {},
  });
  assert.ok(matchesGatewayReceipt(receipt, receipt));
  assert.equal(matchesGatewayReceipt({ ...receipt, attemptId: 'old' }, receipt), false);
  assert.equal(GatewayRequestReceiptSchema.safeParse({ ...receipt, gatewaySignature: 'unexpected' }).success, false);
});

test('new lease fences stale verifier and terminal verifier cannot write twice', t => {
  const { repo, db } = fixture(t);
  assert.equal(lease(repo), 1);
  assert.equal(lease(repo, 'other'), undefined);
  assert.equal(lease(repo, 'replacement', new Date(+now + 1001)), 2);
  assert.equal(result(repo, 1), false);
  assert.equal(db.prepare('SELECT count(*) n FROM publish_deliveries').get()?.n, 0);
  assert.equal(result(repo, 2, 'replacement'), true);
  assert.equal(result(repo, 2, 'replacement'), false);
  assert.equal(db.prepare('SELECT count(*) n FROM publish_deliveries').get()?.n, 2);
});

test('delivery creation failure rolls back the terminal CAS and verified result', t => {
  const { repo, db } = fixture(t);
  lease(repo);
  assert.throws(() => result(repo, 1, 'attempt', [feishu]), /FOREIGN KEY/);
  assert.equal(db.prepare('SELECT execution_status FROM review_jobs').get()?.execution_status, 'RUNNING');
  assert.equal(db.prepare('SELECT count(*) n FROM verified_results').get()?.n, 0);
});

test('terminal delivery CAS enforces claim and GitLab summary receipt dependency', t => {
  const { repo, file } = fixture(t);
  lease(repo);
  result(repo, 1);
  assert.deepEqual(repo.claimOutboxDeliveries({ channel: 'feishu', now }), []);
  const [job] = repo.claimOutboxDeliveries({ channel: 'gitlab', now });
  const second = openDb(file);
  t.after(() => second.close());
  assert.deepEqual(new StorageRepository(second).claimOutboxDeliveries({ channel: 'gitlab', now }), []);
  assert.equal(repo.ackOutboxDelivery({ deliveryId: job.delivery_id, claimId: 'wrong', status: 'SENT', now }), false);
  const discussion_url = 'https://gitlab.example.invalid/p/-/merge_requests/1#note_12';
  assert.equal(repo.ackOutboxDelivery({
    deliveryId: job.delivery_id, claimId: job.claim_id!, status: 'SENT', receipt: { discussion_url }, now,
  }), true);
  const [delivery] = repo.claimOutboxDeliveries({ channel: 'feishu', now });
  assert.equal(delivery.discussion_url, discussion_url);
  assert.equal(repo.revokeLease('run', 1, 'SUPERSEDED', now), 2);
  assert.equal(repo.ackOutboxDelivery({
    deliveryId: delivery.delivery_id, claimId: delivery.claim_id!, status: 'SENT', now,
  }), false);
});

test('GitLab summary superseded cascades SKIPPED and legacy delivery has no prerequisite', t => {
  const { repo, db } = fixture(t);
  lease(repo);
  result(repo, 1);
  const [row] = repo.claimOutboxDeliveries({ channel: 'gitlab', now });
  assert.equal(repo.ackOutboxDelivery({
    deliveryId: row.delivery_id, claimId: row.claim_id!, status: 'SUPERSEDED', now,
  }), true);
  assert.equal(db.prepare("SELECT delivery_status FROM publish_deliveries WHERE delivery_key='feishu'").get()?.delivery_status, 'SKIPPED');
  const legacy = { ...feishu, sourceEngine: 'dsh_legacy', dependsOnDeliveryKey: undefined, deliveryKey: 'legacy' } as const;
  assert.equal(repo.enqueueIndependentDelivery(legacy, now), true);
  assert.equal(repo.enqueueIndependentDelivery(legacy, now), false);
  assert.equal(repo.claimOutboxDeliveries({ channel: 'feishu', now }).length, 1);
});

test('expired in-flight claim is AMBIGUOUS and never reclaimed', t => {
  const { repo, db } = fixture(t);
  repo.enqueueIndependentDelivery({ ...feishu, sourceEngine: 'dsh_legacy', dependsOnDeliveryKey: undefined }, now);
  const rows = repo.claimOutboxDeliveries({ channel: 'feishu', now, leaseMs: 5 });
  assert.ok(repo.startOutboxSend(rows, { card: 'snapshot' }, now));
  assert.deepEqual(repo.claimOutboxDeliveries({ channel: 'feishu', now: new Date(+now + 6) }), []);
  const row = db.prepare('SELECT delivery_status, send_snapshot_json FROM publish_deliveries').get();
  assert.equal(row?.delivery_status, 'AMBIGUOUS');
  assert.equal(row?.send_snapshot_json, '{"card":"snapshot"}');
});

test('Shanghai natural-day budget dedupes warning and requests, and retains old-attempt charges', t => {
  const { repo } = fixture(t);
  const record = (requestId: string, costUsd: number, date: string) => repo.recordDailyUsageAndCheckBudget({
    requestId, costUsd, occurredAt: new Date(date), runId: 'old-run', attemptId: 'old-attempt', fencingToken: 0,
    usage: { promptTokens: 100, cacheHitTokens: 80, cacheMissTokens: 20, completionTokens: 5 },
    pricingSnapshotVersion: '2026-12-26', dailyBudgetUsd: 1,
  });
  const beforeMidnight = '2026-12-26T15:59:59Z';
  assert.equal(record('first', 0.8, beforeMidnight).warn, true);
  assert.equal(record('first', 0.8, beforeMidnight).added, false);
  const capped = record('second', 0.2, beforeMidnight);
  assert.deepEqual([capped.warn, capped.blocked, capped.action], [false, true, 'pause_all']);
  const next = record('third', 0.1, '2026-12-26T16:00:00Z');
  assert.deepEqual([next.billingDayCst, next.totalUsd, next.blocked], ['2026-12-27', 0.1, false]);
});

test('feedback dedupe and MR-scoped authorized ignore; stats omit actor, reasons and paths', t => {
  const { repo } = fixture(t);
  const input = { eventId: 'note', actorId: 'private-actor', projectId: '101', mrIid: 1,
    kind: 'ignore', authorized: true, fingerprint: 'fp', reason: 'private-reason', occurredAt: now } as const;
  assert.equal(repo.recordFindingFeedback(input), true);
  assert.equal(repo.recordFindingFeedback(input), false);
  repo.recordFindingFeedback({ ...input, eventId: 'other', authorized: false, fingerprint: 'unauthorized' });
  assert.deepEqual(repo.getIgnoredFingerprintsForMr('101', 1), ['fp']);
  assert.deepEqual(repo.getIgnoredFingerprintsForMr('101', 2), []);
  const stats = repo.getStatsSummary({ to: new Date(+now + 1) });
  assert.deepEqual(stats.topFalsePositives, [{ fingerprint: 'fp', count: 1 }]);
  assert.doesNotMatch(JSON.stringify(stats), /private/);
});

test('cross-process file mutex releases on errors and recovers a stale dead PID', async t => {
  const { root } = fixture(t);
  const lock = join(root, 'lease.lock');
  const moduleUrl = new URL('../../src/storage/db.ts', import.meta.url).href;
  const child = spawn(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', `
    import { withFileLock } from ${JSON.stringify(moduleUrl)};
    await withFileLock(${JSON.stringify(lock)}, async () => {
      process.stdout.write('locked');
      await new Promise(resolve => process.stdin.once('data', resolve));
    });
  `], { stdio: ['pipe', 'pipe', 'inherit'] });
  t.after(() => { child.kill(); });
  const closed = new Promise(resolve => child.once('exit', resolve));
  await new Promise<void>((resolve, reject) => {
    child.once('error', reject);
    child.once('exit', () => reject(new Error('Child exited before locking')));
    child.stdout.once('data', () => resolve());
  });
  await assert.rejects(withFileLock(lock, () => 1, { timeoutMs: 30, staleMs: 0, retryMs: 5 }), /timed out/);
  child.stdin.end('release');
  assert.equal(await closed, 0);
  const old = new Date(+new Date() - 30_000);
  writeFileSync(lock, JSON.stringify({ pid: child.pid, createdAt: +old }));
  utimesSync(lock, old, old);
  await assert.rejects(withFileLock(lock, async () => { await sleep(1); throw new Error('callback'); },
    { staleMs: 10 }), /callback/);
  assert.equal(existsSync(lock), false);
});

test('AMBIGUOUS parent GitLab summary blocks Feishu child, reports via listBlockedByParentDeliveries, and reconciles SENT/SUPERSEDED', t => {
  const { repo, db } = fixture(t);
  lease(repo);
  result(repo, 1);

  // Non-AMBIGUOUS row (still PENDING) cannot be resolved via resolveAmbiguousDelivery
  assert.equal(repo.resolveAmbiguousDelivery({ deliveryKey: 'summary', status: 'SENT', now }), false);

  // Expire in-flight GitLab summary claim into AMBIGUOUS
  const claimed = repo.claimOutboxDeliveries({ channel: 'gitlab', now, leaseMs: 5 });
  assert.equal(claimed.length, 1);
  assert.equal(repo.startOutboxSend(claimed, { body: 'summary-snapshot' }, now), true);
  const expiredAt = new Date(+now + 6);
  assert.equal(repo.expireOutboxClaims(expiredAt, 'gitlab'), 1);

  // Dependent Feishu child stays PENDING (never blindly SKIPPED), hidden from listOutboxDeliveries, and surfaced in listBlockedByParentDeliveries
  assert.deepEqual(repo.listOutboxDeliveries('feishu', expiredAt), []);
  const blocked = repo.listBlockedByParentDeliveries();
  assert.equal(blocked.length, 1);
  assert.equal(blocked[0].delivery_key, 'feishu');
  assert.equal(blocked[0].delivery_status, 'PENDING');
  assert.equal(blocked[0].parent_delivery_status, 'AMBIGUOUS');

  // Reconcile AMBIGUOUS -> SENT with valid discussion_url unlocks dependent Feishu child immediately
  const discussionUrl = 'https://gitlab.example.invalid/g/p/-/merge_requests/1#note_99';
  assert.equal(repo.resolveAmbiguousDelivery({
    deliveryKey: 'summary',
    status: 'SENT',
    receipt: { discussion_url: discussionUrl },
    now: expiredAt,
  }), true);
  assert.equal(repo.resolveAmbiguousDelivery({ deliveryKey: 'summary', status: 'SENT', now: expiredAt }), false);
  assert.deepEqual(repo.listBlockedByParentDeliveries(), []);
  const unlocked = repo.listOutboxDeliveries('feishu', expiredAt);
  assert.equal(unlocked.length, 1);
  assert.equal(unlocked[0].delivery_key, 'feishu');
  assert.equal(unlocked[0].discussion_url, discussionUrl);

  // Second run: AMBIGUOUS GitLab summary reconciled as SUPERSEDED cascades dependent Feishu child to SKIPPED
  db.prepare(`INSERT INTO review_jobs(run_id, project_id, mr_iid, review_key, base_sha, head_sha, target_branch,
    created_at, updated_at) VALUES ('run2', '101', 2, 'key2', 'base2', 'head2', 'main', ?, ?)`).run(at, at);
  const token2 = repo.acquireLease({ runId: 'run2', attemptId: 'attempt2', owner: 'test', leaseMs: 1000, now });
  assert.equal(token2, 1);
  const summary2 = { ...summary, deliveryKey: 'summary2' } as const;
  const feishu2 = { ...feishu, deliveryKey: 'feishu2', dependsOnDeliveryKey: 'summary2' } as const;
  assert.equal(repo.commitVerifiedResultWithOutbox({
    runId: 'run2', attemptId: 'attempt2', fencingToken: 1, executionStatus: 'COMPLETED',
    coverageStatus: 'full_physical_coverage', findingVerdict: 'none_found_in_covered',
    result: {}, deliveries: [feishu2, summary2], now,
  }), true);

  const claimed2 = repo.claimOutboxDeliveries({ channel: 'gitlab', now, leaseMs: 5 });
  assert.equal(repo.startOutboxSend(claimed2, { body: 'summary2-snapshot' }, now), true);
  assert.equal(repo.expireOutboxClaims(expiredAt, 'gitlab'), 1);
  assert.equal(repo.listBlockedByParentDeliveries().some(row => row.delivery_key === 'feishu2' && row.parent_delivery_status === 'AMBIGUOUS'), true);

  assert.equal(repo.resolveAmbiguousDelivery({
    deliveryKey: 'summary2',
    status: 'SUPERSEDED',
    now: expiredAt,
  }), true);
  assert.equal(
    db.prepare("SELECT delivery_status FROM publish_deliveries WHERE delivery_key = 'feishu2'").get()?.delivery_status,
    'SKIPPED',
  );
  assert.deepEqual(repo.listBlockedByParentDeliveries(), []);

  // Third run: RETRY_WAIT reconciliation increments retry_count, and FAILED_FINAL keeps Feishu child blocked + records audits
  db.prepare(`INSERT INTO review_jobs(run_id, project_id, mr_iid, review_key, base_sha, head_sha, target_branch,
    created_at, updated_at) VALUES ('run3', '101', 3, 'key3', 'base3', 'head3', 'main', ?, ?)`).run(at, at);
  assert.equal(repo.acquireLease({ runId: 'run3', attemptId: 'attempt3', owner: 'test', leaseMs: 1000, now }), 1);
  const summary3 = { ...summary, deliveryKey: 'summary3' } as const;
  const feishu3 = { ...feishu, deliveryKey: 'feishu3', dependsOnDeliveryKey: 'summary3' } as const;
  assert.equal(repo.commitVerifiedResultWithOutbox({
    runId: 'run3', attemptId: 'attempt3', fencingToken: 1, executionStatus: 'COMPLETED',
    coverageStatus: 'full_physical_coverage', findingVerdict: 'none_found_in_covered',
    result: {}, deliveries: [feishu3, summary3], now,
  }), true);

  const claimed3a = repo.claimOutboxDeliveries({ channel: 'gitlab', now, leaseMs: 5 });
  assert.equal(repo.startOutboxSend(claimed3a, { body: 'summary3-snapshot' }, now), true);
  assert.equal(repo.expireOutboxClaims(expiredAt, 'gitlab'), 1);
  const retryAt = new Date(+expiredAt + 10);
  assert.equal(repo.resolveAmbiguousDelivery({
    deliveryKey: 'summary3',
    status: 'RETRY_WAIT',
    nextRetryAt: retryAt,
    now: expiredAt,
  }), true);
  const retriedRow = db.prepare("SELECT delivery_status, retry_count, claim_id, send_started_at FROM publish_deliveries WHERE delivery_key = 'summary3'").get();
  assert.equal(retriedRow?.delivery_status, 'RETRY_WAIT');
  assert.equal(retriedRow?.retry_count, 1);
  assert.equal(retriedRow?.claim_id, null);
  assert.equal(retriedRow?.send_started_at, null);

  const [claimed3b] = repo.claimOutboxDeliveries({ channel: 'gitlab', now: retryAt, leaseMs: 50 });
  assert.equal(repo.ackOutboxDelivery({
    deliveryId: claimed3b.delivery_id,
    claimId: claimed3b.claim_id!,
    status: 'FAILED_FINAL',
    now: retryAt,
  }), true);
  const failedBlocked = repo.listBlockedByParentDeliveries();
  assert.equal(failedBlocked.length, 1);
  assert.equal(failedBlocked[0].delivery_key, 'feishu3');
  assert.equal(failedBlocked[0].parent_delivery_status, 'FAILED_FINAL');

  const auditTypes = new Set(
    db.prepare('SELECT event_type FROM usage_and_audit_log').all().map(r => String(r.event_type)),
  );
  assert.equal(auditTypes.has('outbox_ambiguous_resolve_miss'), true);
  assert.equal(auditTypes.has('outbox_ambiguous_resolved'), true);
  assert.equal(auditTypes.has('gitlab_summary_blocking_feishu'), true);
});
