import assert from 'node:assert/strict';
import { test, type TestContext } from 'node:test';
import type { ReviewNotificationEvent } from '../../src/contracts/index.js';
import { migrate, openDb, StorageRepository } from '../../src/storage/index.js';
import {
  AccountMapSchema, FeishuAggregator, feishuSignature, loadAccountMap, loadProjectRoutes, ProjectRoutesSchema,
  resolveFeishuMentions, sendFeishu,
} from '../../src/publisher/feishu-aggregator/index.js';

const now = new Date('2026-12-28T16:00:00Z');
const eventAt = new Date(+now - 31 * 60_000).toISOString();
const event: ReviewNotificationEvent = {
  eventId: '1', sourceEngine: 'dsh_legacy', projectId: '101', projectName: 'Mock project', mrIid: 1,
  mrTitle: 'Change', mrUrl: 'https://gitlab.example.invalid/team/repo/-/merge_requests/1',
  authorUsername: 'dev', headCommitAuthorUsername: 'ex-member',
  headSha: 'head', targetBranch: 'main', targetChatGroupId: 'team', executionStatus: 'COMPLETED',
  highestSeverity: 'P0', confirmedP0Count: 1, confirmedP1Count: 0, confirmedP2Count: 0, suspectedCount: 0,
  topFindingFingerprints: ['fingerprint'], summaryText: 'Example alert', occurredAt: eventAt,
};

const routes = ProjectRoutesSchema.parse({
  discovery: { mode: 'pull_only', poll_interval_sec: 30, group_ids: [42] },
  ops_group_id: 'ops', management_group_id: 'management',
  projects: [{ project_id: 101, publish_mode: 'gitlab_and_feishu', feishu_group_id: 'team',
    fallback_owner_open_id: 'ou_owner', reviewer_open_ids: ['ou_reviewer'] }],
});
const accounts = AccountMapSchema.parse({
  accounts: [
    { gitlab_username: 'dev', name: 'Developer', feishu_open_id: 'ou_dev', group_ids: ['team'] },
    { gitlab_username: 'ex-member', name: 'Former member', feishu_open_id: 'ou_former', group_ids: [] },
  ],
  group_members: { team: ['ou_dev', 'ou_reviewer', 'ou_owner'] },
});
const fakeSecret = 'mock-signature-key';
const body = { msg_type: 'interactive', card: {} } as const;

test('project whitelist and account snapshots load, missing whitelist and duplicate IDs fail', () => {
  assert.equal(loadProjectRoutes('config/project-routes.yaml.example').projects.length, 2);
  assert.equal(loadAccountMap('config/account-map.json.example').accounts.length, 1);
  assert.equal(ProjectRoutesSchema.safeParse({ discovery: routes.discovery }).success, false);
  assert.equal(ProjectRoutesSchema.safeParse({ ...routes, projects: [...routes.projects, ...routes.projects] }).success, false);
});

test('mention resolution uses current group membership and safe fallback', () => {
  const strong = resolveFeishuMentions(event, routes.projects[0], accounts, true);
  assert.deepEqual(strong.mentions.map(item => item.openId), ['ou_dev', 'ou_reviewer', 'ou_owner']);
  assert.deepEqual(strong.names, ['Former member']);
  assert.equal(strong.warnings, 1);
  assert.deepEqual(resolveFeishuMentions(event, routes.projects[0], accounts, false).mentions.map(item => item.openId), ['ou_dev']);
  const missing = resolveFeishuMentions(event, routes.projects[0], { accounts: [], group_members: {} }, true);
  assert.deepEqual(missing.mentions, []);
  assert.ok(missing.warnings > 0);
});

test('local HTTP mock verifies signing and distinguishes retry, terminal and ambiguous outcomes', async () => {
  const calls: string[] = [];
  const base = 'http://127.0.0.1:18080';
  const mock: typeof fetch = async (target, init) => {
    const path = new URL(String(target)).pathname;
    calls.push(path);
    const data = JSON.parse(String(init?.body));
    assert.equal(data.timestamp, String(+now / 1000));
    assert.equal(data.sign, feishuSignature(data.timestamp, fakeSecret));
    assert.equal(init?.method, 'POST');
    assert.equal(init?.redirect, 'error');
    if (path === '/disconnect') throw Object.assign(new Error('mock disconnect'), { code: 'ECONNRESET' });
    if (path === '/timeout') {
      await new Promise((_, reject) => {
        init?.signal?.addEventListener('abort', () => reject(init.signal?.reason), { once: true });
        // Keep the process alive while the mocked fetch waits for AbortSignal.timeout.
        const timer = setTimeout(() => reject(new Error('mock hang')), 1000);
        init?.signal?.addEventListener('abort', () => clearTimeout(timer), { once: true });
      });
    }
    const status = Number(path.slice(1)) || 200;
    return new Response('{"code":0}', { status, headers: status === 429 ? { 'retry-after': '2' } : {} });
  };
  const send = (path: string, retryCount = 0) => sendFeishu({ webhookUrl: base + path, secret: fakeSecret },
    body, { retryCount, now }, { timeoutMs: 10, fetch: mock });
  assert.equal((await send('/ok')).status, 'SENT');
  assert.equal((await send('/429')).retryAfterMs, 2000);
  assert.equal((await send('/429', 3)).status, 'FAILED_FINAL');
  assert.equal((await send('/403')).status, 'FAILED_FINAL');
  for (const path of ['/500', '/502', '/503', '/504', '/disconnect', '/timeout']) {
    assert.equal((await send(path)).status, 'AMBIGUOUS', path);
  }
  assert.equal(calls.length, 10);
  const dns: typeof fetch = async () => {
    throw new TypeError('mock DNS error', { cause: Object.assign(new Error('mock'), { code: 'ENOTFOUND' }) });
  };
  assert.equal((await sendFeishu({ webhookUrl: base, secret: fakeSecret }, body, { retryCount: 0 }, { fetch: dns })).status,
    'RETRY_WAIT');
});

function setup(t: TestContext, options: {
  status?: number; split?: number; maxBytes?: number; quiet?: boolean; mrState?: 'opened' | 'merged' | 'closed' | 'superseded' | 'unknown';
  send?: typeof fetch;
} = {}) {
  const db = openDb(':memory:');
  migrate(db);
  t.after(() => db.close());
  const repo = new StorageRepository(db);
  const requests: { url: string; body: string }[] = [];
  const target = (group: string) => ({ webhookUrl: `http://127.0.0.1:18080/${group}`, secret: fakeSecret });
  const aggregator = new FeishuAggregator({
    repository: repo, accounts, gitlabBaseUrl: 'https://gitlab.example.invalid', clock: () => now,
    routes: { ...routes,
      projects: [{ ...routes.projects[0], quiet_hours: options.quiet ? { start: '22:00', end: '07:00' } : undefined }],
      groups: { team: { max_card_items: options.split, max_card_bytes: options.maxBytes } },
    },
    targets: { team: target('team'), ops: target('ops'), management: target('management') },
    oldHttpRequestsByGroup: { team: 10 },
    resolveMrState: () => options.mrState ?? 'opened',
    sender: { fetch: async (url, init) => {
      requests.push({ url: String(url), body: String(init?.body) });
      if (options.send) return options.send(url, init);
      return new Response(JSON.stringify({ code: 0 }), { status: options.status ?? 200 });
    } },
  });
  return { aggregator, requests, repo, db };
}

test('P0 penetrates quiet hours, dedupes same result and has a real reduction bound', async t => {
  const { aggregator, requests } = setup(t, { quiet: true });
  assert.equal(aggregator.enqueueReview(event), true);
  assert.equal(aggregator.enqueueReview({ ...event, eventId: '2' }), false);
  assert.equal(aggregator.enqueueReview({ ...event, projectId: '999' }), false);
  const result = await aggregator.flush('immediate');
  assert.equal(requests.length, 1);
  assert.match(requests[0].body, /<at id=ou_owner><\/at>/);
  assert.match(requests[0].body, /"template":"red"/);
  assert.equal(result.team.reduction, 0.9);
  assert.equal(result.team.theoreticalUpperBound, 0.9);
  assert.equal(result.team.p0_delivery_latency_p95, 31 * 60_000);
  assert.deepEqual(await aggregator.flush('immediate'), {});
});

test('window splits P1 cards by count and bytes, skips P2 and retains UNKNOWN for immediate', async t => {
  const { aggregator, requests, db } = setup(t, { split: 2, maxBytes: 800 });
  for (let i = 1; i <= 3; i++) aggregator.enqueueReview({
    ...event, mrIid: i, mrUrl: event.mrUrl.replace(/1$/, String(i)), highestSeverity: 'P1',
    summaryText: 'x'.repeat(270),
  });
  aggregator.enqueueReview({ ...event, mrIid: 5, highestSeverity: 'P2' });
  aggregator.enqueueReview({ ...event, mrIid: 6, highestSeverity: 'UNKNOWN' });
  const window = await aggregator.flush('window');
  assert.equal(window.team.actual_http_requests, 3);
  assert.equal(db.prepare("SELECT count(*) n FROM publish_deliveries WHERE delivery_status='SKIPPED'").get()?.n, 1);
  assert.ok(requests.every(request => Buffer.byteLength(request.body) <= 800));
  assert.ok(requests.every(request => !request.body.includes('ou_reviewer')));
  await aggregator.flush('immediate');
  assert.match(requests[3].body, /待分类复核/);
});

test('30-minute P1 window and quiet hours defer; merged MR suppresses notification', async t => {
  const held = setup(t, { quiet: true });
  held.aggregator.enqueueReview({ ...event, highestSeverity: 'P1' });
  await held.aggregator.flush('window');
  assert.equal(held.requests.length, 0);
  assert.equal(held.db.prepare('SELECT delivery_status FROM publish_deliveries').get()?.delivery_status, 'PENDING');
  const recent = setup(t);
  recent.aggregator.enqueueReview({ ...event, highestSeverity: 'P1', occurredAt: now.toISOString() });
  await recent.aggregator.flush('window');
  assert.equal(recent.requests.length, 0);
  const inactive = setup(t, { mrState: 'merged' });
  inactive.aggregator.enqueueReview({ ...event, highestSeverity: 'P1' });
  await inactive.aggregator.flush('window');
  assert.equal(inactive.requests.length, 0);
  assert.equal(inactive.db.prepare('SELECT delivery_status FROM publish_deliveries').get()?.delivery_status, 'SKIPPED');
});

test('502 suspends original delivery and enqueues a distinct operations alert', async t => {
  const { aggregator, requests, db } = setup(t, { status: 502 });
  aggregator.enqueueReview(event);
  const result = await aggregator.flush('immediate');
  assert.equal(result.team.ambiguous, 1);
  assert.equal(result.ops.actual_http_requests, 1);
  await aggregator.flush('immediate');
  assert.deepEqual(requests.map(request => new URL(request.url).pathname), ['/team', '/ops']);
  assert.equal(db.prepare("SELECT delivery_status FROM publish_deliveries WHERE item_type='review'").get()?.delivery_status, 'AMBIGUOUS');
});

test('concurrent flushers never submit the same packet twice', async t => {
  let release!: () => void;
  const gate = new Promise<void>(resolve => { release = resolve; });
  const { aggregator, requests } = setup(t, { send: async () => {
    await gate;
    return new Response('{"code":0}');
  } });
  aggregator.enqueueReview(event);
  const first = aggregator.flush('immediate');
  const second = aggregator.flush('immediate');
  release();
  await Promise.all([first, second]);
  assert.equal(requests.length, 1);
});

test('10-minute operations bucket and weekly report stay independent and idempotent', async t => {
  const { aggregator, requests } = setup(t);
  aggregator.enqueueOps('ops', '1', 'Mock event', false, new Date(+now - 11 * 60_000));
  aggregator.enqueueOps('ops', '2', 'Mock event', false, new Date(+now - 12 * 60_000));
  aggregator.enqueueOps('ops', '3', 'Mock event', false, now);
  const result = await aggregator.flush('window');
  assert.equal(result.ops.aggregated_batches, 1);
  assert.equal(result.ops.incoming_events, 2);
  await aggregator.flush('weekly-report');
  await aggregator.flush('weekly-report');
  assert.deepEqual(requests.map(request => new URL(request.url).pathname), ['/ops', '/management']);
  assert.match(requests[1].body, /代码审查周报/);
});
