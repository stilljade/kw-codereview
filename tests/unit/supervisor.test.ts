import assert from 'node:assert/strict';
import { once } from 'node:events';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join, resolve } from 'node:path';
import { test, type TestContext } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { ProcessSupervisor, unfreezeForCleanup } from '../../src/supervisor/index.js';

async function fixture(t: TestContext) {
  mkdirSync('cache', { recursive: true });
  const root = resolve(mkdtempSync('cache/sup-'));
  const leaseDir = join(root, 'leases');
  const adminSocket = join(root, 'admin.sock');
  const snapshotDir = join(root, 'snapshot');
  const outputWorkDir = join(root, 'out');
  mkdirSync(snapshotDir); mkdirSync(outputWorkDir);
  const calls: unknown[] = [];
  const audit: string[] = [];
  const server = createServer(async (req, res) => {
    let data = '';
    for await (const part of req) data += part;
    calls.push([req.url, req.headers.authorization, JSON.parse(data)]);
    res.end('{"revoked":true}');
  });
  server.listen(adminSocket);
  await once(server, 'listening');
  const options = { leaseDir, adminSocket, gatewaySocket: join(root, 'gateway.sock'), adminToken: 'mock-admin',
    audit: (event: string) => audit.push(event) };
  const supervisor = new ProcessSupervisor(options);
  const input = { runId: 'run', attemptId: 'try', fencingToken: 3, maxWallClockMs: 5000,
    command: process.execPath, taskToken: 'mock-task', snapshotDir, outputWorkDir };
  const metadata = `${outputWorkDir}.lease.json`;
  const read = () => JSON.parse(readFileSync(metadata, 'utf8'));
  const edit = (changes: object) => {
    const json = JSON.stringify({ ...read(), ...changes });
    writeFileSync(metadata, json);
    writeFileSync(join(leaseDir, readdirSync(leaseDir)[0]), json);
  };
  t.after(async () => {
    supervisor.stopReaper();
    await supervisor.cancel('run', 3);
    server.close();
    if (existsSync(outputWorkDir)) unfreezeForCleanup(outputWorkDir);
    rmSync(root, { recursive: true, force: true });
  });
  return { supervisor, options, input, calls, audit, read, edit, metadata, snapshotDir, outputWorkDir };
}
const wait = ['-e', 'setTimeout(() => {}, 4000)'];
const dead = (pid: number) => assert.throws(() => process.kill(pid, 0), { code: 'ESRCH' });

test('isolated env, both markers before workload, recursive freeze and pending verification protection', async t => {
  const f = await fixture(t);
  const old = process.env.SECRET_TEST_KEY;
  process.env.SECRET_TEST_KEY = 'not-in-child';
  t.after(() => { if (old === undefined) delete process.env.SECRET_TEST_KEY; else process.env.SECRET_TEST_KEY = old; });
  const extra = { KW_PRICE_TABLE: 'test', SECRET_TEST_KEY: 'no', PATH: 'no', NODE_OPTIONS: 'no' };
  const result = await f.supervisor.run({ ...f.input, extraSafeEnv: extra, args: ['-e', `
    const fs = require('node:fs'), dir = process.env.KW_OUTPUT_DIR;
    const lease = JSON.parse(fs.readFileSync(dir + '.lease.json'));
    if (lease.pid !== process.pid || lease.pgid !== process.pid || !lease.startTime) process.exit(1);
    fs.mkdirSync(dir + '/nested');
    fs.writeFileSync(dir + '/nested/env', JSON.stringify(process.env));
  `] });
  assert.equal(result.status, 'COMPLETED');
  const path = join(f.outputWorkDir, 'nested/env');
  const env = JSON.parse(readFileSync(path, 'utf8'));
  assert.equal(env.SECRET_TEST_KEY, undefined);
  assert.equal(env.NODE_OPTIONS, undefined);
  assert.equal(env.KW_PRICE_TABLE, 'test');
  assert.equal(env.PATH, '/usr/bin:/bin');
  assert.equal(env.LANG, 'C.UTF-8');
  assert.equal(env.KW_TASK_TOKEN, 'mock-task');
  assert.equal(env.KW_FENCING_TOKEN, '3');
  assert.equal(env.HOME, undefined);
  assert.ok(!readFileSync(result.leasePath, 'utf8').includes('mock-task'));
  for (const item of [path, join(f.outputWorkDir, 'nested'), f.outputWorkDir]) assert.equal(statSync(item).mode & 0o222, 0);
  assert.equal(f.read().pendingVerify, true);
  f.edit({ startedAt: Date.now() - 60_000 });
  await f.supervisor.runReaperOnce();
  assert.ok(existsSync(f.snapshotDir) && existsSync(path));
  f.supervisor.finishVerify(result.leasePath);
  await f.supervisor.runReaperOnce();
  assert.ok(!existsSync(f.snapshotDir) && !existsSync(path));
});

test('wall clock revokes over admin UDS and kills the isolated group including a grandchild', async t => {
  const f = await fixture(t);
  const result = await f.supervisor.run({ ...f.input, maxWallClockMs: 850, args: ['-e', `
    const child = require('node:child_process').spawn(process.execPath, ['-e', 'setTimeout(() => {}, 5000)']);
    require('node:fs').writeFileSync(process.env.KW_OUTPUT_DIR + '/pid', String(child.pid));
  `] });
  assert.equal(result.errorCode, 'TIMEOUT');
  assert.deepEqual(f.calls, [['/admin/leases/revoke', 'Bearer mock-admin', { runId: 'run', fencingToken: 3, abortInFlight: true }]]);
  const { pgid, pid } = f.read();
  assert.equal(pgid, pid);
  dead(-pgid); dead(Number(readFileSync(join(f.outputWorkDir, 'pid'), 'utf8')));
});

test('Reaper spares active leases and never kills a reused pid', async t => {
  const f = await fixture(t);
  const task = f.supervisor.run({ ...f.input, args: wait });
  const { pid, startTime } = f.read();
  await f.supervisor.runReaperOnce();
  assert.equal(f.calls.length, 0);
  assert.ok(existsSync(f.snapshotDir));
  f.edit({ startTime: 'different', startedAt: Date.now() - 60_000 });
  await f.supervisor.runReaperOnce();
  assert.ok(f.audit.includes('PID_IDENTITY_MISMATCH'));
  assert.ok(process.kill(pid, 0) && existsSync(f.snapshotDir));
  f.edit({ startTime });
  await f.supervisor.supersede('run', 3);
  assert.equal((await task).status, 'SUPERSEDED');
});

test('a fresh Reaper recovers an overdue group and removes its leased trees', async t => {
  const f = await fixture(t);
  const task = f.supervisor.run({ ...f.input, args: wait });
  const { pgid } = f.read();
  f.edit({ startedAt: Date.now() - 60_000 });
  const reaper = new ProcessSupervisor(f.options);
  reaper.startReaper(20);
  try {
    for (let i = 0; i < 100 && existsSync(f.metadata); i++) await sleep(25);
    await reaper.runReaperOnce();
    assert.equal((await task).status, 'FAILED');
    dead(-pgid);
    for (const path of [f.snapshotDir, f.outputWorkDir, f.metadata]) assert.ok(!existsSync(path));
  } finally { reaper.stopReaper(); }
});

test('invalid token is reaped before timeout, unlike an active lease', async t => {
  const f = await fixture(t);
  const result = await f.supervisor.run({ ...f.input, args: ['-e', 'process.exit(3)'] });
  assert.equal(result.status, 'FAILED');
  await f.supervisor.runReaperOnce();
  assert.ok(existsSync(f.snapshotDir));
  await new ProcessSupervisor({ ...f.options, isLeaseValid: () => false }).runReaperOnce();
  assert.ok(!existsSync(f.snapshotDir));
});

test('unsafe output cannot be frozen: fail closed without chmod on the link target', async t => {
  const f = await fixture(t);
  const before = statSync(f.snapshotDir).mode;
  const result = await f.supervisor.run({ ...f.input, args: ['-e', `require('node:fs').symlinkSync(
    process.env.KW_SNAPSHOT_DIR, process.env.KW_OUTPUT_DIR + '/bad')`] });
  assert.equal(result.status, 'FAILED');
  assert.equal(result.errorCode, 'FREEZE_FAILED');
  assert.equal(f.read().pendingVerify, false);
  assert.equal(statSync(f.snapshotDir).mode, before);
});
