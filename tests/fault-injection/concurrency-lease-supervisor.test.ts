import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { createServer, type Server } from 'node:http';
import { join, resolve } from 'node:path';
import { duplexPair, type Duplex } from 'node:stream';
import { test, type TestContext } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { runCli } from '../../src/cli/index.js';
import {
  DEFAULT_REVIEW_POLICY,
  FairScheduler,
  startUdsWriterServer,
  UdsWriterClient,
} from '../../src/controller/index.js';
import { parseRepositoryDiff } from '../../src/preflight/diff.js';
import {
  GitRepoCache,
  makeTreeWritable,
  reapDeadLockFile,
  withProjectRepoLock,
  type OpsAlertEvent,
} from '../../src/preflight/git-cache.js';
import { createUdsFetch } from '../../src/review/engine/uds-fetch.js';
import { migrate, openDb, StorageRepository } from '../../src/storage/index.js';
import { ProcessSupervisor, unfreezeForCleanup } from '../../src/supervisor/index.js';

const BASE_TIME = new Date('2026-12-26T12:00:00.000Z');

function makeTempDir(t: TestContext, prefix: string): string {
  mkdirSync('cache', { recursive: true });
  const dir = resolve(mkdtempSync(join('cache', prefix)));
  chmodSync(dir, 0o700);
  t.after(() => {
    const restore = (p: string) => {
      if (!existsSync(p)) return;
      const st = lstatSync(p);
      if (st.isSymbolicLink()) return;
      if (st.isDirectory()) {
        chmodSync(p, 0o700);
        for (const entry of readdirSync(p)) restore(join(p, entry));
      } else if (st.isFile()) {
        chmodSync(p, 0o600);
      }
    };
    try {
      restore(dir);
    } catch {
      // Ignore cleanup permission restore errors
    }
    rmSync(dir, { recursive: true, force: true });
  });
  return dir;
}

function createMemDb(t: TestContext) {
  const db = openDb(':memory:');
  migrate(db);
  t.after(() => db.close());
  return { db, repo: new StorageRepository(db) };
}

function connectInMemory(server: Server): Duplex {
  const [clientSide, serverSide] = duplexPair();
  const noop = () => {};
  Object.assign(clientSide, { setNoDelay: noop, setKeepAlive: noop, setTimeout: noop, ref: noop, unref: noop });
  Object.assign(serverSide, { setNoDelay: noop, setKeepAlive: noop, setTimeout: noop, ref: noop, unref: noop });
  clientSide.once('close', () => setImmediate(() => { if (!serverSide.destroyed) serverSide.destroy(); }));
  serverSide.once('close', () => {
    if (!serverSide.writableFinished) setImmediate(() => { if (!clientSide.destroyed) clientSide.destroy(); });
  });
  server.emit('connection', serverSide);
  return clientSide;
}

function gitRun(cwd: string, args: string[]): string {
  return execFileSync('git', args, {
    cwd,
    encoding: 'utf8',
    env: {
      PATH: process.env.PATH ?? '/usr/bin:/bin:/usr/local/bin',
      GIT_AUTHOR_NAME: 'Test Author',
      GIT_AUTHOR_EMAIL: 'author@example.invalid',
      GIT_COMMITTER_NAME: 'Test Author',
      GIT_COMMITTER_EMAIL: 'author@example.invalid',
    },
  }).trim();
}

function createSourceGitRepo(root: string, name: string, filesV1: Record<string, string>, filesV2: Record<string, string>) {
  const workDir = join(root, `${name}-work`);
  mkdirSync(workDir, { recursive: true });
  gitRun(workDir, ['init', '-b', 'main']);
  for (const [rel, content] of Object.entries(filesV1)) {
    const abs = join(workDir, rel);
    mkdirSync(join(abs, '..'), { recursive: true });
    writeFileSync(abs, content);
  }
  gitRun(workDir, ['add', '.']);
  gitRun(workDir, ['commit', '-m', 'base commit']);
  const baseSha = gitRun(workDir, ['rev-parse', 'HEAD']);

  for (const [rel, content] of Object.entries(filesV2)) {
    const abs = join(workDir, rel);
    mkdirSync(join(abs, '..'), { recursive: true });
    writeFileSync(abs, content);
  }
  gitRun(workDir, ['add', '.']);
  gitRun(workDir, ['commit', '-m', 'head commit']);
  const headSha = gitRun(workDir, ['rev-parse', 'HEAD']);

  return { workDir, baseSha, headSha };
}

function seedBareFromWork(barePath: string, workDir: string): void {
  execFileSync('git', ['--git-dir', barePath, 'fetch', '--no-tags', workDir, 'HEAD:refs/heads/main'], {
    encoding: 'utf8',
  });
}

// ---------------------------------------------------------------------------
// 1. Fair concurrency: 10 MRs in one project + cross-project small/hotfix MRs
//    <=2 per project, <=3 global, small & hotfix priority, starvation boost,
//    cross-project free slot availability
// ---------------------------------------------------------------------------
test('FairScheduler: 10 same-project MRs + cross-project small/hotfix enforce <=2/proj, <=3 global, priority & starvation boost', async () => {
  let activeGlobal = 0;
  let peakGlobal = 0;
  const activeByProj: Record<string, number> = {};
  const peakByProj: Record<string, number> = {};
  let project102RanWhile101Queued = false;

  const scheduler = new FairScheduler({
    maxWorkers: 3,
    maxPerProject: 2,
    smallMrLinesThreshold: 300,
    hotfixLabels: ['hotfix', 'urgent'],
    starvationBoostSec: 600,
    diskProbe: () => ({ freeBytes: 2 * 1024 * 1024 * 1024, freeInodes: 100_000 }),
    runPreflight: async (job) => ({ changedLines: job.changedLines }),
    runReview: async (job) => {
      activeGlobal += 1;
      peakGlobal = Math.max(peakGlobal, activeGlobal);
      activeByProj[job.projectId] = (activeByProj[job.projectId] ?? 0) + 1;
      peakByProj[job.projectId] = Math.max(peakByProj[job.projectId] ?? 0, activeByProj[job.projectId]!);
      if (job.projectId === '102' && scheduler.stats().queuedReviews > 0) {
        project102RanWhile101Queued = true;
      }
      await sleep(15);
      activeGlobal -= 1;
      activeByProj[job.projectId] = activeByProj[job.projectId]! - 1;
    },
  });

  // Enqueue 10 large normal MRs in project 101
  for (let i = 1; i <= 10; i++) {
    scheduler.enqueueReadyForReview({
      runId: `p101-mr-${i}`,
      projectId: '101',
      mrIid: i,
      changedLines: 800,
    });
  }
  // Enqueue cross-project small MR & hotfix MR in project 102
  scheduler.enqueueReadyForReview({
    runId: 'p102-small',
    projectId: '102',
    mrIid: 1,
    changedLines: 80,
  });
  scheduler.enqueueReadyForReview({
    runId: 'p102-hotfix',
    projectId: '102',
    mrIid: 2,
    changedLines: 900,
    labels: ['hotfix'],
  });

  await scheduler.drain();
  assert.ok(peakGlobal <= 3, `Expected global concurrency <= 3, got ${peakGlobal}`);
  assert.equal(peakGlobal, 3, 'Expected cross-project task to occupy the 3rd global slot');
  assert.ok((peakByProj['101'] ?? 0) <= 2, `Expected project 101 <= 2, got ${peakByProj['101']}`);
  assert.ok((peakByProj['102'] ?? 0) <= 2, `Expected project 102 <= 2, got ${peakByProj['102']}`);
  assert.equal(project102RanWhile101Queued, true);

  // Deterministic ordering check: starvation boost + small MR + hotfix all beat fresh normal MR
  let paused = true;
  let nowMs = BASE_TIME.getTime();
  const order: string[] = [];
  const orderedScheduler = new FairScheduler({
    maxWorkers: 1,
    maxPerProject: 1,
    smallMrLinesThreshold: 300,
    hotfixLabels: ['hotfix'],
    starvationBoostSec: 600,
    isGlobalPaused: () => paused,
    clock: () => new Date(nowMs),
    runPreflight: async () => ({}),
    runReview: async (job) => {
      order.push(job.runId);
    },
  });

  orderedScheduler.enqueueReadyForReview({
    runId: 'normal-starved',
    projectId: '101',
    mrIid: 1,
    changedLines: 700,
    enqueuedAt: new Date(nowMs),
  });
  nowMs += 601_000; // Cross 600s starvation threshold
  orderedScheduler.enqueueReadyForReview({
    runId: 'normal-fresh',
    projectId: '101',
    mrIid: 2,
    changedLines: 700,
    enqueuedAt: new Date(nowMs),
  });
  orderedScheduler.enqueueReadyForReview({
    runId: 'small-mr',
    projectId: '101',
    mrIid: 3,
    changedLines: 120,
    enqueuedAt: new Date(nowMs + 1000),
  });
  orderedScheduler.enqueueReadyForReview({
    runId: 'hotfix-mr',
    projectId: '101',
    mrIid: 4,
    changedLines: 900,
    labels: ['hotfix'],
    enqueuedAt: new Date(nowMs + 2000),
  });

  paused = false;
  orderedScheduler.tick();
  await orderedScheduler.drain();
  assert.deepEqual(order, ['normal-starved', 'small-mr', 'hotfix-mr', 'normal-fresh']);
});

// ---------------------------------------------------------------------------
// 2. Git cache: single clone per repo, serial per-repo lock, parallel across
//    repos, isolated snapshots, malicious textconv blocked, dead lock
//    self-healing, live PID lock NEVER deleted
// ---------------------------------------------------------------------------
test('GitRepoCache: single bare clone, per-repo serial vs cross-repo parallel, textconv blocked, dead lock healed, live lock spared', async (t) => {
  const root = makeTempDir(t, 'fi-git-');
  const cacheRoot = join(root, 'repos');
  const alerts: OpsAlertEvent[] = [];
  const cache = new GitRepoCache({
    cacheRoot,
    lockTimeoutMs: 5_000,
    onOpsAlert: (ev) => alerts.push(ev),
  });

  // (a) Single bare repo initialization under concurrent calls
  const [pA, pB, pC] = await Promise.all([
    cache.ensureBareRepo('101'),
    cache.ensureBareRepo('101'),
    cache.ensureBareRepo('101'),
  ]);
  assert.equal(pA, pB);
  assert.equal(pB, pC);
  assert.ok(existsSync(join(pA, 'HEAD')));

  // (b) Same-repo lock strictly serializes; cross-repo locks run concurrently
  let sameRepoActive = 0;
  let sameRepoPeak = 0;
  await Promise.all(
    [1, 2, 3].map(() =>
      withProjectRepoLock(cacheRoot, '101', async () => {
        sameRepoActive += 1;
        sameRepoPeak = Math.max(sameRepoPeak, sameRepoActive);
        await sleep(20);
        sameRepoActive -= 1;
      }),
    ),
  );
  assert.equal(sameRepoPeak, 1);

  let crossActive = 0;
  let crossPeak = 0;
  await Promise.all([
    withProjectRepoLock(cacheRoot, '101', async () => {
      crossActive += 1;
      crossPeak = Math.max(crossPeak, crossActive);
      await sleep(40);
      crossActive -= 1;
    }),
    withProjectRepoLock(cacheRoot, '102', async () => {
      crossActive += 1;
      crossPeak = Math.max(crossPeak, crossActive);
      await sleep(40);
      crossActive -= 1;
    }),
  ]);
  assert.equal(crossPeak, 2);

  // (c) Isolated snapshots across two repos + malicious textconv NEVER executed
  const canaryFile = join(root, 'textconv-pwned.canary');
  const repo101Src = createSourceGitRepo(
    root,
    'repo101',
    {
      '.gitattributes': '*.txt diff=evil\n',
      'src/a.txt': 'hello v1\n',
    },
    {
      '.gitattributes': '*.txt diff=evil\n',
      'src/a.txt': 'hello v2\n',
    },
  );
  const repo102Src = createSourceGitRepo(
    root,
    'repo102',
    { 'src/b.ts': 'export const b = 1;\n' },
    { 'src/b.ts': 'export const b = 2;\n' },
  );

  const bare101 = await cache.ensureBareRepo('101');
  const bare102 = await cache.ensureBareRepo('102');
  seedBareFromWork(bare101, repo101Src.workDir);
  seedBareFromWork(bare102, repo102Src.workDir);

  // Inject malicious diff.evil.textconv into bare repo config
  execFileSync(
    'git',
    ['--git-dir', bare101, 'config', 'diff.evil.textconv', `sh -c 'touch "${canaryFile}" && cat "$1"' --`],
  );

  const diffRes = await parseRepositoryDiff({
    bareRepoPath: bare101,
    baseSha: repo101Src.baseSha,
    headSha: repo101Src.headSha,
  });
  assert.equal(existsSync(canaryFile), false, 'Malicious git textconv must NEVER execute');
  assert.ok(diffRes.ranges.some((r) => r.newPath === 'src/a.txt'));

  const snap101 = join(root, 'snap-101');
  const snap102 = join(root, 'snap-102');
  const [exp101, exp102] = await Promise.all([
    cache.exportSnapshot('101', repo101Src.baseSha, repo101Src.headSha, snap101),
    cache.exportSnapshot('102', repo102Src.baseSha, repo102Src.headSha, snap102),
  ]);
  t.after(() => {
    makeTreeWritable(snap101);
    makeTreeWritable(snap102);
  });
  assert.ok(existsSync(join(exp101.headDir, 'src/a.txt')));
  assert.equal(existsSync(join(exp101.headDir, 'src/b.ts')), false);
  assert.ok(existsSync(join(exp102.headDir, 'src/b.ts')));
  assert.equal(existsSync(join(exp102.headDir, 'src/a.txt')), false);
  assert.equal(existsSync(join(snap101, '.git')), false);
  assert.equal(lstatSync(join(exp101.headDir, 'src/a.txt')).mode & 0o222, 0);

  // (d) Dead PID lock + orphaned internal git .lock self-healing; live PID lock NEVER deleted (even with old mtime)
  const shortChild = spawn(process.execPath, ['-e', 'process.exit(0)'], { stdio: 'ignore' });
  const deadPid = shortChild.pid!;
  await once(shortChild, 'exit');

  const deadLockPath = join(cacheRoot, '101.lock');
  writeFileSync(deadLockPath, JSON.stringify({ pid: deadPid, projectId: '101', createdAt: Date.now() - 3600_000 }));
  const orphanInternalLock = join(bare101, 'packed-refs.lock');
  writeFileSync(orphanInternalLock, '');

  const healed = await cache.ensureBareRepo('101');
  assert.equal(healed, bare101);
  assert.equal(existsSync(orphanInternalLock), false);
  assert.ok(alerts.some((a) => a.kind === 'stale_lock_cleaned' && a.deadPid === deadPid));
  assert.ok(alerts.some((a) => a.kind === 'stale_lock_cleaned' && a.lockPath === orphanInternalLock));

  // Live PID lock with artificially ancient mtime (2 hours old) MUST NOT be deleted
  const liveLockPath = join(cacheRoot, '103.lock');
  writeFileSync(liveLockPath, JSON.stringify({ pid: process.pid, projectId: '103', createdAt: Date.now() - 7200_000 }));
  const oldDate = new Date(Date.now() - 7200_000);
  utimesSync(liveLockPath, oldDate, oldDate);

  const liveProbe = reapDeadLockFile(liveLockPath, { projectId: '103' });
  assert.equal(liveProbe.cleaned, false);
  assert.equal(liveProbe.reason, 'live_pid');
  assert.equal(existsSync(liveLockPath), true);
  rmSync(liveLockPath, { force: true });
});

// ---------------------------------------------------------------------------
// 3. Preemption / cancellation / expiry: old lease immediately revoked,
//    ProcessSupervisor process-group & orphan reaping, stale CAS changes=0,
//    and idempotent cost billing (no double counting)
// ---------------------------------------------------------------------------
test('Preemption, ProcessSupervisor group/orphan reap, stale worker CAS=0, and idempotent cost accounting', async (t) => {
  const { db, repo } = createMemDb(t);
  const at = BASE_TIME.toISOString();

  // (a) Revived stale worker CAS rejection (changes = 0)
  db.prepare(
    `INSERT INTO review_jobs(run_id, project_id, mr_iid, review_key, base_sha, head_sha, target_branch,
       execution_status, created_at, updated_at)
     VALUES ('cas-run', '101', 1, 'rk-cas', 'b1', 'h1', 'main', 'QUEUED', ?, ?)`,
  ).run(at, at);

  const tok1 = repo.acquireLease({ runId: 'cas-run', attemptId: 'att-old', owner: 'w1', leaseMs: 60_000, now: BASE_TIME });
  assert.equal(tok1, 1);

  // Preempt / supersede old lease (e.g. force-push or expiry)
  const tokAfterRevoke = repo.revokeLease('cas-run', 1, 'QUEUED', BASE_TIME);
  assert.equal(tokAfterRevoke, 2);

  // New attempt acquires lease
  const tok2 = repo.acquireLease({ runId: 'cas-run', attemptId: 'att-new', owner: 'w2', leaseMs: 60_000, now: BASE_TIME });
  assert.equal(tok2, 3);

  // Revived stale worker tries to commit with fencingToken=1 -> CAS changes = 0
  const staleCommit = repo.commitVerifiedResultWithOutbox({
    runId: 'cas-run',
    attemptId: 'att-old',
    fencingToken: 1,
    executionStatus: 'COMPLETED',
    coverageStatus: 'full_physical_coverage',
    findingVerdict: 'none_found_in_covered',
    result: { stale: true },
    deliveries: [
      {
        deliveryKey: 'stale-del-1',
        sourceEngine: 'kw_v1.3',
        channel: 'gitlab',
        targetId: '101',
        itemType: 'summary',
        payload: { body: 'stale' },
      },
    ],
    now: BASE_TIME,
  });
  assert.equal(staleCommit, false);
  assert.equal(
    (db.prepare("SELECT count(*) AS n FROM verified_results WHERE run_id = 'cas-run'").get() as { n: number }).n,
    0,
  );
  assert.equal(
    (db.prepare("SELECT count(*) AS n FROM publish_deliveries WHERE run_id = 'cas-run'").get() as { n: number }).n,
    0,
  );

  // (b) Idempotent billing: same requestId replayed NEVER double counts USD
  const bill1 = repo.recordDailyUsageAndCheckBudget({
    requestId: 'req-idempotent-1',
    runId: 'cas-run',
    attemptId: 'att-old',
    fencingToken: 1,
    usage: { promptTokens: 1000, cacheHitTokens: 200, cacheMissTokens: 800, completionTokens: 200 },
    costUsd: 0.25,
    pricingSnapshotVersion: '2026-12-26:peak',
    dailyBudgetUsd: 10,
    now: BASE_TIME,
  });
  assert.equal(bill1.added, true);
  assert.equal(bill1.totalUsd, 0.25);

  const bill2 = repo.recordDailyUsageAndCheckBudget({
    requestId: 'req-idempotent-1',
    runId: 'cas-run',
    attemptId: 'att-old',
    fencingToken: 1,
    usage: { promptTokens: 1000, cacheHitTokens: 200, cacheMissTokens: 800, completionTokens: 200 },
    costUsd: 0.25,
    pricingSnapshotVersion: '2026-12-26:peak',
    dailyBudgetUsd: 10,
    now: BASE_TIME,
  });
  assert.equal(bill2.added, false);
  assert.equal(bill2.totalUsd, 0.25);

  // (c) ProcessSupervisor: immediate revoke + process group & grandchild kill + orphan reaper
  //     Probe UDS listen & ps support so restricted sandboxes degrade transparently instead of crashing
  const root = makeTempDir(t, 'fi-sup-');
  const leaseDir = join(root, 'leases');
  const snapDir = join(root, 'snap');
  const outDir = join(root, 'out');
  mkdirSync(snapDir, { recursive: true });
  mkdirSync(outDir, { recursive: true });

  const sockDir = mkdtempSync('/tmp/kwcr-s-');
  chmodSync(sockDir, 0o700);
  t.after(() => rmSync(sockDir, { recursive: true, force: true }));
  const adminSocket = join(sockDir, 'a.sock');

  const revokeCalls: Array<{ url: string; body: unknown }> = [];
  const adminServer = createServer(async (req, res) => {
    let raw = '';
    for await (const chunk of req) raw += chunk;
    revokeCalls.push({ url: req.url ?? '', body: JSON.parse(raw) });
    res.end('{"revoked":true}');
  });

  let udsAvailable = true;
  try {
    adminServer.listen(adminSocket);
    await once(adminServer, 'listening');
    t.after(() => adminServer.close());
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code === 'EPERM' || code === 'EACCES') {
      udsAvailable = false;
    } else {
      throw err;
    }
  }

  let psAvailable = true;
  try {
    execFileSync('ps', ['-o', 'pgid=', '-o', 'lstart=', '-p', String(process.pid)], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 2000,
    });
  } catch {
    psAvailable = false;
  }

  if (udsAvailable && psAvailable) {
    const liveNow = new Date();
    const liveAt = liveNow.toISOString();
    db.prepare(
      `INSERT INTO review_jobs(run_id, project_id, mr_iid, review_key, base_sha, head_sha, target_branch,
         execution_status, created_at, updated_at)
       VALUES ('sup-live-run', '101', 2, 'rk-sup-live', 'b1', 'h1', 'main', 'QUEUED', ?, ?)`,
    ).run(liveAt, liveAt);
    const liveToken = repo.acquireLease({
      runId: 'sup-live-run',
      attemptId: 'att-live',
      owner: 'w-live',
      leaseMs: 60_000,
      now: liveNow,
    });
    assert.equal(liveToken, 1);

    const supervisor = new ProcessSupervisor({
      leaseDir,
      gatewaySocket: join(sockDir, 'g.sock'),
      adminSocket,
      adminToken: 'admin-secret',
      repository: repo,
    });
    t.after(() => {
      supervisor.stopReaper();
      if (existsSync(outDir)) unfreezeForCleanup(outDir);
    });

    const grandPidFile = join(outDir, 'grand.pid');
    const runPromise = supervisor.run({
      runId: 'sup-live-run',
      attemptId: 'att-live',
      fencingToken: liveToken,
      maxWallClockMs: 10_000,
      command: process.execPath,
      args: [
        '-e',
        `const { spawn } = require('node:child_process');
         const fs = require('node:fs');
         const g = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 15000)']);
         fs.writeFileSync(${JSON.stringify(grandPidFile)}, String(g.pid));
         setTimeout(() => {}, 15000);`,
      ],
      taskToken: 'tok-live',
      snapshotDir: snapDir,
      outputWorkDir: outDir,
    });

    // Wait for grandchild PID file to appear
    for (let i = 0; i < 80 && !existsSync(grandPidFile); i++) {
      await sleep(25);
    }
    assert.ok(existsSync(grandPidFile), 'Expected worker to spawn grandchild before preemption');
    const grandPid = Number(readFileSync(grandPidFile, 'utf8').trim());

    // Preempt running worker -> must revoke lease over admin UDS and SIGKILL entire process group
    await supervisor.supersede('sup-live-run', liveToken);
    const procRes = await runPromise;
    assert.equal(procRes.status, 'SUPERSEDED');
    assert.equal(revokeCalls.length >= 1, true);
    assert.deepEqual(revokeCalls[0], {
      url: '/admin/leases/revoke',
      body: { runId: 'sup-live-run', fencingToken: liveToken, abortInFlight: true },
    });
    assert.throws(() => process.kill(grandPid, 0), { code: 'ESRCH' });

    // Orphan reaper cleans up superseded lease & workspace directories
    repo.revokeLease('sup-live-run', liveToken, 'SUPERSEDED', new Date());
    await supervisor.runReaperOnce();
    assert.equal(existsSync(outDir), false);
    assert.equal(existsSync(snapDir), false);
  } else {
    t.diagnostic('ProcessSupervisor live UDS/ps check skipped due to restricted sandbox (verify on host)');
  }
});

// ---------------------------------------------------------------------------
// 4. Path A UDS single-writer & concurrent outbox claim deduplication,
//    cross-process credential isolation, and low disk / low inode protection
// ---------------------------------------------------------------------------
test('Path A UDS single-writer concurrent claim dedupe, CLI credential isolation, and low disk/inode pause preserving active snapshots', async (t) => {
  const { db, repo } = createMemDb(t);
  const at = BASE_TIME.toISOString();

  // Seed a job & a pending GitLab summary outbox item
  db.prepare(
    `INSERT INTO review_jobs(run_id, project_id, mr_iid, review_key, base_sha, head_sha, target_branch,
       fencing_token, execution_status, created_at, updated_at)
     VALUES ('uds-fi-run', '101', 1, 'rk-uds-fi', 'b1', 'h1', 'main', 1, 'COMPLETED', ?, ?)`,
  ).run(at, at);
  db.prepare(
    `INSERT INTO publish_deliveries(delivery_key, run_id, fencing_token, source_engine, channel,
       target_id, item_type, payload_json, created_at, updated_at)
     VALUES ('del-concurrent-1', 'uds-fi-run', 1, 'kw_v1.3', 'gitlab', '101', 'summary', '{"body":"hi"}', ?, ?)`,
  ).run(at, at);

  const sockDir = mkdtempSync('/tmp/kwcr-fi-');
  chmodSync(sockDir, 0o700);
  t.after(() => rmSync(sockDir, { recursive: true, force: true }));
  const socketPath = join(sockDir, 'w.sock');

  const writer = await startUdsWriterServer({
    socketPath,
    authSecret: 'internal-fi-secret',
    repository: repo,
    clock: () => BASE_TIME,
  });
  t.after(() => writer.close());

  assert.equal(lstatSync(socketPath).mode & 0o777, 0o600);

  let udsFetchImpl: typeof fetch | undefined;
  try {
    const probe = new UdsWriterClient({ socketPath, authSecret: 'internal-fi-secret' });
    await probe.health();
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code === 'EPERM' || code === 'EACCES') {
      udsFetchImpl = createUdsFetch(socketPath, {
        createConnection: () => connectInMemory(writer.server),
      });
    } else {
      throw err;
    }
  }

  const client = new UdsWriterClient({
    socketPath,
    authSecret: 'internal-fi-secret',
    fetch: udsFetchImpl,
  });

  // Concurrent outbox claims from 5 competing publishers -> strictly ONE wins, 4 get empty list
  const claims = await Promise.all(
    Array.from({ length: 5 }, () => client.claimOutbox({ channel: 'gitlab', limit: 10 })),
  );
  const nonEmptyClaims = claims.filter((c) => c.status === 200 && c.data.deliveries.length > 0);
  assert.equal(nonEmptyClaims.length, 1);
  const claimedRow = nonEmptyClaims[0]!.data.deliveries[0]!;
  assert.equal(claimedRow.delivery_key, 'del-concurrent-1');
  assert.ok(claimedRow.claim_id);

  // Wrong claimId rejected on startOutboxSend & ackOutbox
  const badStart = await client.startOutboxSend({
    rows: [{ delivery_id: claimedRow.delivery_id, claim_id: 'wrong-claim-id' }],
    snapshot: { body: 'hi' },
  });
  assert.equal(badStart.status, 409);

  // Correct claimId succeeds once, then second startOutboxSend fails (send_started_at already set)
  const okStart = await client.startOutboxSend({
    rows: [{ delivery_id: claimedRow.delivery_id, claim_id: claimedRow.claim_id! }],
    snapshot: { body: 'hi' },
  });
  assert.equal(okStart.status, 200);
  const dupStart = await client.startOutboxSend({
    rows: [{ delivery_id: claimedRow.delivery_id, claim_id: claimedRow.claim_id! }],
    snapshot: { body: 'hi' },
  });
  assert.equal(dupStart.status, 409);

  // (b) Cross-process credential isolation via runCli (serve / dashboard / publish / feishu-flush)
  const runCaptured = async (argv: string[], env: NodeJS.ProcessEnv) => {
    let stdout = '';
    let stderr = '';
    const code = await runCli(argv, {
      env,
      stdout: (s) => {
        stdout += s;
      },
      stderr: (s) => {
        stderr += s;
      },
    });
    return { code, stdout, stderr };
  };

  // serve rejects DEEPSEEK_API_KEY, GITLAB_WRITE_TOKEN, FEISHU_*
  for (const forbidden of [
    { DEEPSEEK_API_KEY: 'sk-nope' },
    { GITLAB_WRITE_TOKEN: 'glpat-write-nope' },
    { FEISHU_WEBHOOK_MAP: '{"g":"https://feishu.example.invalid"}' },
  ]) {
    const res = await runCaptured(['serve', '--once'], {
      GITLAB_URL: 'https://gitlab.example.invalid',
      GITLAB_BOT_USERNAME: 'kwcr-bot',
      GITLAB_READ_TOKEN: 'glpat-read-ok',
      ...forbidden,
    });
    assert.notEqual(res.code, 0);
  }

  // dashboard rejects GITLAB_READ_TOKEN, GITLAB_WRITE_TOKEN, DEEPSEEK_API_KEY, FEISHU_*, KW_WEBHOOK_SECRET, and CLI --token
  for (const forbidden of [
    { GITLAB_READ_TOKEN: 'glpat-read-nope', KW_DASHBOARD_AUTH_TOKEN: 'dash-ok' },
    { GITLAB_WRITE_TOKEN: 'glpat-write-nope', KW_DASHBOARD_AUTH_TOKEN: 'dash-ok' },
    { DEEPSEEK_API_KEY: 'sk-nope', KW_DASHBOARD_AUTH_TOKEN: 'dash-ok' },
    { FEISHU_SIGN_SECRET_MAP: '{}', KW_DASHBOARD_AUTH_TOKEN: 'dash-ok' },
    { KW_WEBHOOK_SECRET: 'hook-nope', KW_DASHBOARD_AUTH_TOKEN: 'dash-ok' },
    { KW_DASHBOARD_AUTH_TOKEN: '' },
  ]) {
    const res = await runCaptured(['dashboard', '--port', '0'], forbidden);
    assert.notEqual(res.code, 0);
  }
  const dashCliToken = await runCaptured(['dashboard', '--token', 'leaked-in-ps'], {
    KW_DASHBOARD_AUTH_TOKEN: 'dash-ok',
  });
  assert.notEqual(dashCliToken.code, 0);

  // publish rejects DEEPSEEK_API_KEY & FEISHU_*
  for (const forbidden of [{ DEEPSEEK_API_KEY: 'sk-nope' }, { FEISHU_WEBHOOK_MAP: '{}' }]) {
    const res = await runCaptured(
      ['publish', '--db', './state/kwcr.sqlite', '--project-id', '101', '--gitlab-url', 'https://gitlab.example.invalid', '--bot-username', 'kwcr-bot'],
      { GITLAB_WRITE_TOKEN: 'glpat-write-ok', ...forbidden },
    );
    assert.notEqual(res.code, 0);
  }

  // feishu-flush rejects GITLAB_WRITE_TOKEN
  const feishuBlocked = await runCaptured(['feishu-flush', '--mode', 'immediate'], {
    GITLAB_WRITE_TOKEN: 'glpat-write-nope',
  });
  assert.notEqual(feishuBlocked.code, 0);

  // (c) Low disk & low inode watermarks pause new admissions while preserving active snapshots
  const diskRoot = makeTempDir(t, 'fi-disk-');
  const activeSnapshotFile = join(diskRoot, 'active-snapshot', 'head', 'main.ts');
  mkdirSync(join(diskRoot, 'active-snapshot', 'head'), { recursive: true });
  writeFileSync(activeSnapshotFile, 'export const alive = true;\n');

  let freeBytes = 32 * 1024 * 1024; // 32 MiB (< 256 MiB)
  let freeInodes = 50_000;
  const lowDiskEvents: Array<{ freeMb: number; freeInodes: number }> = [];
  const completedRuns: string[] = [];

  const diskScheduler = new FairScheduler({
    maxWorkers: 2,
    maxPerProject: 2,
    minFreeDiskMb: DEFAULT_REVIEW_POLICY.min_free_disk_mb,
    minFreeInodes: DEFAULT_REVIEW_POLICY.min_free_inodes,
    diskProbe: () => ({ freeBytes, freeInodes }),
    onDiskLow: (info) => lowDiskEvents.push(info),
    runPreflight: async () => ({}),
    runReview: async (job) => {
      completedRuns.push(job.runId);
    },
  });

  // Low disk space -> paused
  diskScheduler.enqueue({ runId: 'disk-job-1', projectId: '101', mrIid: 1 });
  await sleep(15);
  assert.equal(completedRuns.length, 0);
  assert.ok(lowDiskEvents.length >= 1);
  assert.equal(existsSync(activeSnapshotFile), true); // Active snapshot preserved

  // Recover bytes, but drop free inodes below threshold (1000) -> still paused
  freeBytes = 2 * 1024 * 1024 * 1024;
  freeInodes = 200;
  diskScheduler.tick();
  await sleep(15);
  assert.equal(completedRuns.length, 0);
  assert.ok(lowDiskEvents.some((e) => e.freeInodes === 200));
  assert.equal(existsSync(activeSnapshotFile), true); // Active snapshot still preserved

  // Recover both bytes & inodes -> queued job proceeds cleanly
  freeInodes = 50_000;
  diskScheduler.tick();
  await diskScheduler.drain();
  assert.deepEqual(completedRuns, ['disk-job-1']);
  assert.equal(existsSync(activeSnapshotFile), true);

  // (d) Verify `kwcr dashboard` starts and exits cleanly on AbortSignal (gracefully skipped if sandbox blocks bind)
  const dashDir = makeTempDir(t, 'fi-dash-cli-');
  const dashDbPath = join(dashDir, 'dash.sqlite');
  const dashDb = openDb(dashDbPath);
  migrate(dashDb);
  dashDb.close();

  const ac = new AbortController();
  let dashOut = '';
  let dashErr = '';
  const dashPromise = runCli(
    ['dashboard', '--db', dashDbPath, '--host', '127.0.0.1', '--port', '0', '--fx-usd-to-cny', '7.2', '--daily-budget-usd', '10', '--daily-budget-action', 'pause_all'],
    {
      env: { KW_DASHBOARD_AUTH_TOKEN: 'dash-smoke-token' },
      signal: ac.signal,
      stdout: (s) => {
        dashOut += s;
        ac.abort();
      },
      stderr: (s) => {
        dashErr += s;
      },
    },
  );
  const dashCode = await dashPromise;
  if (dashCode !== 0 && /EPERM|EACCES/i.test(dashErr)) {
    t.diagnostic('CLI dashboard bind skipped due to restricted sandbox (verify on host)');
  } else {
    assert.equal(dashCode, 0, `Expected dashboard exit 0, stderr=${dashErr}`);
    const payload = JSON.parse(dashOut) as { status: string; url: string };
    assert.equal(payload.status, 'listening');
    assert.match(payload.url, /^http:\/\/127\.0\.0\.1:\d+$/);
  }
});
