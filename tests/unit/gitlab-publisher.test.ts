import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { test, type TestContext } from 'node:test';
import { migrate, openDb, StorageRepository } from '../../src/storage/index.js';
import type { OutboxInput } from '../../src/storage/repository.js';
import { GitLabPublisher } from '../../src/publisher/gitlab.js';

const mark = '<!-- kw-review:v1.3 key=0123 sha=abc -->';
const author = { username: 'bot' };
const prefix = '/api/v4/projects/101/merge_requests/7';
const line = { findingFingerprint: 'fp', path: 'a.ts', side: 'new', lineRange: [7, 10],
  severity: 'P1', summary: 'line issue @other <!-- fake -->', recommendation: '/close' };
function delivery(itemType: OutboxInput['itemType'], payload = {} as object, deliveryKey = itemType as string): OutboxInput {
  return { itemType, payload, deliveryKey, channel: 'gitlab', sourceEngine: 'kw_v1.3', targetId: '101' };
}
type Call = { method: string; path: string; body: any; page: string | null };
type Reply = { status?: number; data?: unknown; next?: string; disconnect?: boolean };
async function fixture(t: TestContext, items: OutboxInput[] = [], summary = {} as object) {
  const db = openDb(':memory:');
  migrate(db);
  const repo = new StorageRepository(db);
  const now = new Date().toISOString();
  db.prepare(`INSERT INTO review_jobs(run_id,project_id,mr_iid,review_key,base_sha,start_sha,head_sha,target_branch,
    mr_author_username,head_commit_author_username,previous_summary_note_id,created_at,updated_at)
    VALUES ('run','101',7,'0123','1','2','abc','main','alice','bob',11,?,?)`).run(now, now);
  const fencingToken = repo.acquireLease({ runId: 'run', attemptId: 'try', leaseMs: 5000, owner: 'test' })!;
  const deliveries = [delivery('summary', { highestSeverity: 'P1', summaryText: 'Summary @extra <!-- forged -->', ...summary }),
    { ...delivery('review'), channel: 'feishu' as const, dependsOnDeliveryKey: 'summary' }, ...items];
  assert.ok(repo.commitVerifiedResultWithOutbox({ runId: 'run', attemptId: 'try', fencingToken,
    executionStatus: 'COMPLETED', coverageStatus: 'full_physical_coverage', findingVerdict: 'has_confirmed',
    result: {}, deliveries }));
  const row = (key: string) => db.prepare('SELECT * FROM publish_deliveries WHERE delivery_key=?').get(key)!;
  const status = (key: string) => row(key).delivery_status;
  const receipt = (key: string) => JSON.parse(String(row(key).receipt_json));
  const audit = (type: string) => db.prepare('SELECT 1 FROM usage_and_audit_log WHERE event_type=?').get(type);
  const calls: Call[] = [];
  const writes: Call[] = [];
  const mock: { reply?: (call: Call) => Reply | undefined } = {};
  const server = createServer(async (req, res) => {
    const url = new URL(req.url!, 'http://localhost');
    assert.ok(url.pathname.startsWith(prefix));
    assert.equal(req.headers['private-token'], 'mock-value');
    assert.ok(!url.search.includes('mock-value'));
    let body = '';
    for await (const part of req) body += part;
    const call = { method: req.method!, path: url.pathname.slice(prefix.length), body: body && JSON.parse(body),
      page: url.searchParams.get('page') };
    calls.push(call);
    if (call.method !== 'GET') {
      writes.push(call);
      assert.ok(db.prepare('SELECT 1 FROM publish_deliveries WHERE send_started_at IS NOT NULL').get());
    }
    const reply = mock.reply?.(call) ?? {};
    if (reply.disconnect) { res.destroy(); return; }
    if (reply.next !== undefined) res.setHeader('X-Next-Page', reply.next);
    res.writeHead(reply.status ?? 200, { 'Content-Type': 'application/json' });
    const fallback = !call.path ? mr : call.method === 'GET' ? [] : call.path === '/discussions'
      ? { id: 'outer', notes: [{ id: 77 }] } : { id: call.method === 'PUT' ? Number(call.path.split('/').pop()) : 88 };
    res.end(JSON.stringify(reply.data ?? fallback));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const mr = { state: 'opened', title: 'Change', sha: 'abc', target_branch: 'main', web_url: `${base}/project/-/merge_requests/7`,
    diff_refs: { base_sha: 'aa', start_sha: 'bb', head_sha: 'abc' } };
  const options = { gitlabBaseUrl: base, gitlabToken: 'mock-value', projectId: '101', botUsername: 'bot', repository: repo };
  const publisher = new GitLabPublisher(options);
  t.after(() => { server.closeAllConnections(); server.close(); db.close(); });
  return { db, repo, mock, calls, writes, row, status, receipt, audit, mr, options, publish: () => publisher.publish('run') };
}

test('live refs per write, one line per side, exact note anchors, then one sanitized summary', async t => {
  const f = await fixture(t, [delivery('inline', line), delivery('inline', { ...line, side: 'old' }, 'old')]);
  f.mock.reply = call => {
    if (call.path === '/discussions') {
      assert.equal(f.repo.listOutboxDeliveries('feishu').length, 0);
      f.mr.diff_refs.start_sha = 'cc';
    }
    return undefined;
  };
  await f.publish(); await f.publish();
  assert.deepEqual(f.calls.map(c => c.method + c.path), ['GET', 'POST/discussions', 'GET', 'POST/discussions', 'GET', 'POST/notes']);
  const [first, second, summary] = f.writes.map(w => w.body);
  assert.deepEqual(first.position, { position_type: 'text', old_path: 'a.ts', new_path: 'a.ts', new_line: 7,
    base_sha: 'aa', start_sha: 'bb', head_sha: 'abc' });
  assert.equal(second.position.old_line, 7);
  assert.equal(second.position.start_sha, 'cc');
  assert.ok(!('line_range' in second.position) && !('new_line' in second.position));
  assert.match(first.body, /<!-- kw-review:v1\.3 key=[a-f0-9]+ sha=abc -->$/);
  assert.doesNotMatch(first.body, /@|fake|^\/close/m);
  assert.ok(summary.body.endsWith(mark));
  assert.deepEqual(summary.body.match(/@\w+/g), ['@alice', '@bob']);
  assert.doesNotMatch(summary.body, /forged/);
  assert.match(summary.body, /上一轮问题.*已解决 0.*仍存在 0.*本次新引入 0/);
  assert.equal(f.receipt('inline').discussion_url, `${f.mr.web_url}#note_77`);
  assert.equal(f.receipt('summary').discussion_url, `${f.mr.web_url}#note_88`);
  assert.equal(f.repo.listOutboxDeliveries('feishu')[0].discussion_url, `${f.mr.web_url}#note_88`);
  assert.equal(f.db.prepare('SELECT start_sha FROM review_jobs').get()?.start_sha, '2');
});

for (const change of [{ state: 'closed' }, { state: 'merged' }, { title: ' Draft: change' }, { title: 'WIP: change' },
  { draft: true }, { work_in_progress: true }, { sha: 'def' }, { target_branch: 'other' }, { diff_refs: { head_sha: 'def' } }]) {
  test(`supersede entire round and skip Feishu: ${JSON.stringify(change)}`, async t => {
    const f = await fixture(t, [delivery('inline', line), delivery('previous_summary')]);
    Object.assign(f.mr, change);
    await f.publish();
    assert.deepEqual(['inline', 'summary', 'previous_summary', 'review'].map(f.status),
      ['SUPERSEDED', 'SUPERSEDED', 'SUPERSEDED', 'SKIPPED']);
    assert.equal(f.writes.length, 0);
  });
}

test('missing diff_refs delays inline; neither retry nor an active claim unlocks summary', async t => {
  const f = await fixture(t, [delivery('inline', line)]);
  const [held] = f.repo.claimOutboxDeliveries({ channel: 'gitlab', deliveryIds: [Number(f.row('inline').delivery_id)] });
  await f.publish();
  assert.equal(f.calls.length, 0);
  f.repo.ackOutboxDelivery({ deliveryId: held.delivery_id, claimId: held.claim_id!, status: 'RETRY_WAIT' });
  f.mr.diff_refs.base_sha = '';
  await f.publish(); await f.publish();
  assert.equal(f.status('inline'), 'RETRY_WAIT');
  assert.ok(f.row('inline').next_retry_at);
  assert.equal(f.status('summary'), 'PENDING');
  assert.equal(f.row('summary').claim_id, null);
  assert.equal(f.writes.length, 0);
});

test('summary-only findings retain different line ranges and collapse exact duplicates', async t => {
  const first = { ...line, lineRange: [10, 12], placement: 'summary_only' };
  const second = { ...first, lineRange: [50, 52] };
  const f = await fixture(t, [], { findings: [first, second, first] });

  await f.publish();

  assert.equal(f.status('summary'), 'SENT');
  assert.equal(f.writes[0].body.body.match(/line issue/g)?.length, 2);
  assert.equal(new Set(f.receipt('summary').fingerprints).size, 2);
});

test('first-pass 400 demotions survive the queue and merge once per fingerprint', async t => {
  const f = await fixture(t, [delivery('inline', line), delivery('inline', line, 'duplicate')], {
    findings: [{ ...line, placement: 'summary_only' }, { ...line, findingFingerprint: 'second', placement: 'summary_only', summary: 'another' }],
  });
  f.mock.reply = c => c.path === '/discussions' ? { status: 400 } : undefined;
  await f.publish();
  assert.equal(f.status('inline'), 'SKIPPED');
  assert.equal(f.receipt('inline').reason, 'inline_400_demoted_to_summary');
  assert.equal(f.receipt('inline').findingFingerprint, 'fp');
  const body = f.writes.at(-1)!.body.body;
  assert.equal(body.match(/line issue/g).length, 1);
  assert.match(body, /another/);
  assert.ok(body.endsWith(mark));
});

test('first-pass 400 demotions retain different line ranges and collapse exact duplicates', async t => {
  const first = { ...line, lineRange: [10, 12] };
  const second = { ...first, lineRange: [50, 52] };
  const f = await fixture(t, [delivery('inline', first), delivery('inline', second, 'second'),
    delivery('inline', first, 'duplicate')]);
  f.mock.reply = c => c.path === '/discussions' ? { status: 400 } : undefined;

  await f.publish();

  assert.deepEqual(['inline', 'second', 'duplicate'].map(key => f.receipt(key).reason),
    Array(3).fill('inline_400_demoted_to_summary'));
  assert.equal(f.status('summary'), 'SENT');
  assert.equal(f.writes.at(-1)!.body.body.match(/line issue/g)?.length, 2);
  assert.equal(new Set(f.receipt('summary').fingerprints).size, 2);
});

test('late 400 appends a distinct finding ID once even when its fingerprint is already in the summary', async t => {
  const first = { ...line, findingId: 'first', lineRange: [10, 12] };
  const second = { ...first, findingId: 'second' };
  const f = await fixture(t, [delivery('inline', first), delivery('inline', second, 'late')]);
  f.db.exec("UPDATE publish_deliveries SET delivery_status='AMBIGUOUS' WHERE delivery_key='late'");
  let stored = '';
  f.mock.reply = c => {
    if (c.path === '/discussions') return { status: 400 };
    if (c.path === '/notes/88' && c.method === 'GET') return { data: { id: 88, author, body: stored } };
    if ((c.path === '/notes' && c.method === 'POST') || c.method === 'PUT') stored = c.body.body;
  };
  await f.publish();
  assert.equal(f.status('summary'), 'SENT');
  assert.equal(stored.match(/line issue/g)?.length, 1);

  f.repo.resolveAmbiguousDelivery({ deliveryKey: 'late', status: 'RETRY_WAIT' });
  await f.publish();
  assert.equal(f.status('late'), 'SKIPPED');
  assert.equal(stored.match(/line issue/g)?.length, 2);

  f.db.exec("UPDATE publish_deliveries SET delivery_status='RETRY_WAIT' WHERE delivery_key='late'");
  await f.publish();
  assert.equal(f.status('late'), 'SKIPPED');
  assert.equal(stored.match(/line issue/g)?.length, 2);
  assert.equal(f.writes.filter(c => c.method === 'PUT').length, 1);
  assert.equal(f.writes.filter(c => c.path === '/discussions').length, 2);
});

for (const missing of [false, true]) test(`late 400 verifies the original note before append, missing=${missing}`, async t => {
  const f = await fixture(t, [delivery('inline', line)]);
  f.db.exec("UPDATE publish_deliveries SET delivery_status='AMBIGUOUS' WHERE item_type='inline'");
  await f.publish();
  const original = f.writes[0].body.body;
  const receipt = f.row('summary').receipt_json;
  const [feishu] = f.repo.claimOutboxDeliveries({ channel: 'feishu' });
  f.repo.ackOutboxDelivery({ deliveryId: feishu.delivery_id, claimId: feishu.claim_id!, status: 'SENT' });
  f.repo.resolveAmbiguousDelivery({ deliveryKey: 'inline', status: 'RETRY_WAIT' });
  let stored = original;
  f.mock.reply = c => {
    if (c.path === '/discussions') return { status: 400 };
    if (c.path === '/notes/88' && c.method === 'GET') return missing ? { status: 404 } : { data: { id: 88, author, body: stored } };
    if (c.method === 'PUT') stored = c.body.body;
  };
  await f.publish();
  if (missing) {
    assert.ok(f.audit('gitlab_note_missing'));
    assert.equal(f.status('inline'), 'AMBIGUOUS');
    assert.equal(f.receipt('inline').reason, 'note_missing');
    assert.equal(f.writes.length, 2);
  } else {
    assert.equal(f.status('inline'), 'SKIPPED');
    assert.deepEqual(f.calls.slice(-3).map(c => c.method + c.path), ['GET/notes/88', 'GET', 'PUT/notes/88']);
    assert.ok(stored.startsWith(original));
    assert.match(stored, /line issue/);
    assert.doesNotMatch(stored, /@other|fake/);
    assert.equal(stored.split(mark).length, 2);
    f.db.exec("UPDATE publish_deliveries SET delivery_status='RETRY_WAIT',receipt_json=NULL WHERE item_type='inline'");
    await f.publish();
    assert.equal(f.writes.filter(c => c.method === 'PUT').length, 1);
  }
  assert.equal(f.writes.filter(c => c.method === 'POST' && c.path === '/notes').length, 1);
  assert.equal(f.row('summary').receipt_json, receipt);
  assert.equal(f.status('review'), 'SENT');
  assert.equal(f.repo.listOutboxDeliveries('feishu').length, 0);
});

for (const owner of ['bot', 'other']) test(`old summary requires durable new receipt and correct author: ${owner}`, async t => {
  const f = await fixture(t, [delivery('previous_summary')]);
  const oldMark = '<!-- kw-review:v1.3 key=dead sha=beef -->';
  const warning = '[旧版本已过时，请查看最新审查]';
  let body = `@alice @bob\n\nOld\n${oldMark}`;
  f.mock.reply = c => {
    if (c.path !== '/notes/11') return;
    assert.equal(f.status('summary'), 'SENT');
    if (c.method === 'GET') return { data: { id: 11, author: { username: owner }, body } };
    body = c.body.body;
  };
  await f.publish();
  if (owner === 'other') {
    assert.equal(f.status('previous_summary'), 'SKIPPED');
    assert.equal(f.writes.length, 1);
    return;
  }
  assert.equal(f.status('previous_summary'), 'SENT');
  f.db.exec("UPDATE publish_deliveries SET delivery_status='RETRY_WAIT' WHERE item_type='previous_summary'");
  await f.publish();
  assert.equal(body, `${warning} Old\n${oldMark}`);
  assert.equal(f.writes[1].path, '/notes/11');
});

for (const hit of [true, false]) test(`5xx reconciliation paginates and authenticates marker, hit=${hit}`, async t => {
  const f = await fixture(t);
  f.mock.reply = c => {
    if (!c.path) return;
    if (c.method === 'POST') return { status: 502 };
    if (c.page === '1') return { data: [{ id: 43, author: { username: 'other' }, body: mark }], next: '2' };
    return { data: [{ id: 44, author, body: hit ? mark : mark.replace('abc', 'def') }], next: '' };
  };
  await f.publish(); await f.publish();
  assert.equal(f.writes.length, 1);
  assert.equal(f.status('summary'), hit ? 'SENT' : 'AMBIGUOUS');
  if (hit) assert.equal(f.receipt('summary').discussion_url, `${f.mr.web_url}#note_44`);
  assert.equal(f.repo.listOutboxDeliveries('feishu').length, hit ? 1 : 0);
});

test('disconnected discussion uses first bot note, not discussion ID, to reconcile', async t => {
  const f = await fixture(t, [delivery('inline', line)]);
  f.mock.reply = c => c.path !== '/discussions' ? undefined : c.method === 'POST' ? { disconnect: true }
    : { data: [{ id: 'outer', notes: [{ id: 55, body: f.writes[0].body.body, author }] }] };
  await f.publish();
  assert.equal(f.status('inline'), 'SENT');
  assert.equal(f.receipt('inline').discussion_url, `${f.mr.web_url}#note_55`);
});

test('429 and confirmed transport refusal back off without readback', async t => {
  const f = await fixture(t);
  f.mock.reply = c => c.method === 'POST' ? { status: 429 } : undefined;
  await f.publish();
  assert.equal(f.status('summary'), 'RETRY_WAIT');
  f.db.exec('UPDATE publish_deliveries SET next_retry_at=NULL');
  await new GitLabPublisher({ ...f.options, fetchImpl: async (url, init) => {
    if (init?.method === 'POST') throw Object.assign(new Error(), { code: 'ECONNREFUSED' });
    return fetch(url, init);
  } }).publish();
  assert.equal(f.row('summary').retry_count, 2);
  assert.equal(f.calls.length, 3);
});

test('verifier body-only outbox joins summary-only details and previous fingerprints', async t => {
  const f = await fixture(t, [delivery('inline', { projectId: '101', mrIid: 7, findingId: 'a', findingFingerprint: 'fp',
    path: 'a.ts', side: 'old', lineRange: [8, 10], body: 'verified inline' })],
    { summaryText: undefined, headSha: 'abc', body: '@alice @bob\n\nverified summary' });
  f.db.prepare('UPDATE verified_results SET result_json=?,previous_findings_json=?').run(JSON.stringify({ findings: [
    { ...line, placement: 'inline' }, { ...line, findingFingerprint: 'new', placement: 'summary_only', summary: 'summary detail' },
  ] }), JSON.stringify([{ fingerprint: 'fp' }, { fingerprint: 'gone' }]));
  f.mock.reply = c => c.path === '/discussions' ? { status: 400 } : undefined;
  await f.publish();
  assert.equal(f.status('inline'), 'SKIPPED');
  assert.match(f.writes[0].body.body, /verified inline/);
  const body = f.writes[1].body.body;
  assert.match(body, /verified summary/);
  assert.match(body, /verified inline/);
  assert.match(body, /summary detail/);
  assert.match(body, /已解决 1.*仍存在 1.*本次新引入 1/);
});

test('non-hex review key cannot escape the marker', async t => {
  const f = await fixture(t);
  f.db.exec("UPDATE review_jobs SET review_key='abc --> @all'");
  await f.publish();
  assert.equal(f.status('summary'), 'FAILED_FINAL');
  assert.equal(f.writes.length, 0);
});
