import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { createConnection, type AddressInfo } from 'node:net';
import { join, resolve } from 'node:path';
import { duplexPair, type Duplex } from 'node:stream';
import { test, type TestContext } from 'node:test';
import { runCli } from '../../src/cli/index.js';
import {
  computeReviewKey,
  RawReviewReportSchema,
  type BudgetPolicy,
  type ChangedRange,
  type ReviewRequest,
} from '../../src/contracts/index.js';
import { startGateway } from '../../src/gateway/index.js';
import {
  buildMinimalGitEnv,
  computeManifestHash,
  makeTreeWritable,
  prepareReviewSnapshot,
} from '../../src/preflight/index.js';
import {
  AccountMapSchema,
  FeishuAggregator,
  feishuSignature,
  ProjectRoutesSchema,
} from '../../src/publisher/feishu-aggregator/index.js';
import { createUdsFetch, loadPriceTable, type ReviewMessage } from '../../src/review/engine/index.js';
import { migrate, openDb, StorageRepository } from '../../src/storage/index.js';
import { ProcessSupervisor } from '../../src/supervisor/index.js';
import { freezeOutputWorkDir } from '../../src/verifier/index.js';

const CLI_ENTRY = resolve('src/cli/index.ts');
const TSX_LOADER_URL = import.meta.resolve('tsx');
const PRICE_TABLE_PATH = resolve('config/price-table.json');
const PRICE_TABLE = loadPriceTable(PRICE_TABLE_PATH);
const OFF_PEAK_TIME = new Date('2026-12-26T12:00:00.000Z');
const BOT_USERNAME = 'review-bot';
const PROJECT_ID = '101';
const MR_IID = 42;
const FEISHU_GROUP_ID = 'grp-team-a';
const FEISHU_SECRET = 'mock-feishu-sign-secret';
const GITLAB_WRITE_TOKEN = 'mock-gitlab-write-token';

function defaultBudget(overrides: Partial<BudgetPolicy> = {}): BudgetPolicy {
  return {
    maxRequests: 10,
    maxToolCalls: 12,
    maxInputTokens: 200_000,
    maxOutputTokens: 32_000,
    maxWallClockMs: 20_000,
    maxCostUsd: 5,
    softContextTokens: 8_000,
    hardContextTokens: 16_000,
    maxApiRetries: 1,
    reserveFinalRequests: 1,
    reserveFinalInputTokens: 1_000,
    reserveFinalOutputTokens: 1_000,
    firstByteTimeoutMs: 5_000,
    streamIdleTimeoutMs: 5_000,
    ...overrides,
  };
}

function createTempDir(t: TestContext, prefix = 'kwcr-'): string {
  const dir = mkdtempSync(`/tmp/${prefix}`);
  chmodSync(dir, 0o700);
  t.after(() => {
    if (existsSync(dir)) {
      makeTreeWritable(dir);
      rmSync(dir, { recursive: true, force: true });
    }
  });
  return dir;
}

function gitIn(cwd: string, args: string[]): string {
  return execFileSync('git', args, {
    cwd,
    env: {
      ...buildMinimalGitEnv(),
      GIT_AUTHOR_NAME: 'Test Author',
      GIT_AUTHOR_EMAIL: 'author@example.invalid',
      GIT_COMMITTER_NAME: 'Test Author',
      GIT_COMMITTER_EMAIL: 'author@example.invalid',
    },
    encoding: 'utf8',
  }).trim();
}

function createDefectRepo(root: string): { bareDir: string; baseSha: string; headSha: string; defectLine: string } {
  const workDir = join(root, 'work');
  const bareDir = join(root, 'bare.git');
  mkdirSync(workDir, { recursive: true });
  gitIn(workDir, ['init', '-b', 'main']);

  const baseAuth = [
    'export function verifyToken(token: string): boolean {',
    '  if (!token) return false;',
    '  return token.startsWith("valid_");',
    '}',
  ].join('\n');
  const defectLine = '  if (!token) return true;';
  const headAuth = [
    'export function verifyToken(token: string): boolean {',
    defectLine,
    '  return token.startsWith("valid_");',
    '}',
  ].join('\n');

  mkdirSync(join(workDir, 'src'), { recursive: true });
  writeFileSync(join(workDir, 'src/auth.ts'), `${baseAuth}\n`);
  gitIn(workDir, ['add', '-A']);
  gitIn(workDir, ['commit', '-m', 'base: initial auth check']);
  const baseSha = gitIn(workDir, ['rev-parse', 'HEAD']);

  writeFileSync(join(workDir, 'src/auth.ts'), `${headAuth}\n`);
  gitIn(workDir, ['add', '-A']);
  gitIn(workDir, ['commit', '-m', 'head: introduce empty-token auth bypass']);
  const headSha = gitIn(workDir, ['rev-parse', 'HEAD']);

  execFileSync('git', ['init', '--bare', bareDir], { encoding: 'utf8' });
  gitIn(workDir, ['push', bareDir, 'HEAD:refs/heads/main']);
  return { bareDir, baseSha, headSha, defectLine };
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

async function canConnectUdsSocket(socketPath: string): Promise<boolean> {
  return new Promise<boolean>((resolveProbe) => {
    const sock = createConnection(socketPath);
    sock.once('connect', () => {
      sock.destroy();
      resolveProbe(true);
    });
    sock.once('error', (err: NodeJS.ErrnoException) => {
      sock.destroy();
      resolveProbe(err.code !== 'EPERM');
    });
  });
}

function canProbeChildPs(): boolean {
  const child = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 2000)'], {
    detached: true,
    stdio: 'ignore',
  });
  try {
    if (!child.pid) return false;
    const out = execFileSync('ps', ['-o', 'pgid=', '-o', 'lstart=', '-p', String(child.pid)], {
      encoding: 'utf8',
      env: { PATH: '/usr/bin:/bin', LANG: 'C.UTF-8' },
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 2000,
    }).trim();
    return /^\d+\s+.+$/.test(out);
  } catch {
    return false;
  } finally {
    try {
      if (child.pid) process.kill(-child.pid, 'SIGKILL');
    } catch {
      // Ignore already exited child
    }
  }
}

function writeSseEvents(res: ServerResponse, events: unknown[]): void {
  res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
  for (const ev of events) {
    res.write(`data: ${JSON.stringify(ev)}\n\n`);
  }
  res.write('data: [DONE]\n\n');
  res.end();
}

function createTwoTurnMockOpenAiServer(t: TestContext): {
  server: Server;
  baseUrl: string;
  requestCount: () => number;
} {
  let count = 0;
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    void (async () => {
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(Buffer.from(chunk));
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
        model: string;
        messages: ReviewMessage[];
      };
      count += 1;

      if (count === 1) {
        writeSseEvents(res, [
          {
            id: 'chatcmpl-turn-1',
            object: 'chat.completion.chunk',
            model: body.model,
            choices: [
              {
                index: 0,
                delta: {
                  role: 'assistant',
                  tool_calls: [
                    {
                      index: 0,
                      id: 'call_read_auth_1',
                      type: 'function',
                      function: {
                        name: 'read_code',
                        arguments: JSON.stringify({
                          path: 'src/auth.ts',
                          side: 'new',
                          startLine: 1,
                          endLine: 4,
                        }),
                      },
                    },
                  ],
                },
                finish_reason: null,
              },
            ],
          },
          {
            id: 'chatcmpl-turn-1',
            object: 'chat.completion.chunk',
            model: body.model,
            choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }],
            usage: {
              prompt_tokens: 900,
              prompt_cache_hit_tokens: 0,
              prompt_cache_miss_tokens: 900,
              completion_tokens: 45,
            },
          },
        ]);
        return;
      }

      const lastToolMsg = [...body.messages].reverse().find((m) => m.role === 'tool');
      assert.ok(lastToolMsg?.content, 'Expected tool response in turn 2');
      const toolJson = JSON.parse(lastToolMsg.content) as { evidenceId?: string };
      assert.ok(toolJson.evidenceId, 'Expected evidenceId from read_code');

      writeSseEvents(res, [
        {
          id: 'chatcmpl-turn-2',
          object: 'chat.completion.chunk',
          model: body.model,
          choices: [
            {
              index: 0,
              delta: {
                role: 'assistant',
                tool_calls: [
                  {
                    index: 0,
                    id: 'call_submit_1',
                    type: 'function',
                    function: {
                      name: 'submit_review',
                      arguments: JSON.stringify({
                        kind: 'final',
                        findings: [
                          {
                            category: 'evidence_supported',
                            severity: 'P1',
                            locationEvidenceId: toolJson.evidenceId,
                            lineSpan: [2, 2],
                            summary: 'Empty token returns true and bypasses authentication',
                            counterCheck:
                              'Inspected verifyToken directly; empty string input immediately returns true without upstream guard',
                            recommendation: 'Return false when token is empty or blank',
                          },
                        ],
                        riskClosures: [],
                        unresolvedQuestions: [],
                        limitations: [],
                      }),
                    },
                  },
                ],
              },
              finish_reason: null,
            },
          ],
        },
        {
          id: 'chatcmpl-turn-2',
          object: 'chat.completion.chunk',
          model: body.model,
          choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }],
          usage: {
            prompt_tokens: 1100,
            prompt_cache_hit_tokens: 700,
            prompt_cache_miss_tokens: 400,
            completion_tokens: 80,
          },
        },
      ]);
    })().catch(() => {
      if (!res.destroyed) res.destroy();
    });
  });

  server.listen(0, '127.0.0.1');
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });

  return {
    server,
    get baseUrl() {
      const addr = server.address() as AddressInfo;
      return `http://127.0.0.1:${addr.port}/v1`;
    },
    requestCount: () => count,
  };
}

function buildSanitizedCliEnv(overrides: Record<string, string> = {}): NodeJS.ProcessEnv {
  const clean: NodeJS.ProcessEnv = {
    PATH: process.env.PATH ?? '/usr/bin:/bin',
    LANG: 'C.UTF-8',
  };
  for (const [k, v] of Object.entries(overrides)) {
    clean[k] = v;
  }
  return clean;
}

async function execCliProcess(
  args: string[],
  envOverrides: Record<string, string> = {},
  options: { inheritEnv?: boolean; timeoutMs?: number } = {},
): Promise<{ status: number | null; stdout: string; stderr: string }> {
  const timeoutMs = options.timeoutMs ?? 15_000;
  const env = options.inheritEnv
    ? { ...process.env, ...envOverrides }
    : buildSanitizedCliEnv(envOverrides);

  return new Promise((resolveResult, rejectResult) => {
    const child = spawn(process.execPath, ['--import', TSX_LOADER_URL, CLI_ENTRY, ...args], {
      env,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    child.stdout?.on('data', (chunk: Buffer | string) => {
      stdoutChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    });
    child.stderr?.on('data', (chunk: Buffer | string) => {
      stderrChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    });

    let timedOut = false;
    let killTimer: NodeJS.Timeout | undefined;
    const timer = setTimeout(() => {
      timedOut = true;
      try {
        child.kill('SIGTERM');
      } catch {
        // Ignore already exited child
      }
      killTimer = setTimeout(() => {
        try {
          child.kill('SIGKILL');
        } catch {
          // Ignore already exited child
        }
      }, 1_000);
      killTimer.unref?.();
    }, timeoutMs);
    timer.unref?.();

    const clearTimers = () => {
      clearTimeout(timer);
      if (killTimer) clearTimeout(killTimer);
    };

    child.once('error', (err) => {
      clearTimers();
      rejectResult(err);
    });

    child.once('close', (code) => {
      clearTimers();
      const stdout = Buffer.concat(stdoutChunks).toString('utf8');
      const stderr = Buffer.concat(stderrChunks).toString('utf8');
      resolveResult({
        status: timedOut ? null : code,
        stdout,
        stderr: timedOut ? `${stderr}\n[execCliProcess timed out after ${timeoutMs}ms]`.trim() : stderr,
      });
    });
  });
}

async function runVerticalPipelineStage(
  t: TestContext,
  options: {
    runId: string;
    attemptId: string;
    previousSummaryNoteId?: number;
    mrUrlBase: string;
  },
) {
  const workRoot = createTempDir(t, 'kwcr-m2-');
  const sockDir = createTempDir(t, 'kwcr-');

  const { bareDir, baseSha, headSha, defectLine } = createDefectRepo(workRoot);
  const snapshotDir = join(workRoot, 'snapshot');
  const outputWorkDir = join(workRoot, 'output');
  const receiptDir = join(sockDir, 'receipts');
  const leaseDir = join(workRoot, 'leases');
  const dbPath = join(workRoot, 'state.sqlite');
  mkdirSync(outputWorkDir, { recursive: true, mode: 0o700 });
  mkdirSync(receiptDir, { recursive: true, mode: 0o700 });

  const prepared = await prepareReviewSnapshot({
    projectId: PROJECT_ID,
    bareRepoPath: bareDir,
    baseSha,
    headSha,
    snapshotDir,
  });
  writeFileSync(
    join(outputWorkDir, 'preloaded-diff.json'),
    JSON.stringify(prepared.preloadedDiff),
    { mode: 0o600 },
  );

  const mockOpenAi = createTwoTurnMockOpenAiServer(t);
  await once(mockOpenAi.server, 'listening');

  const db = openDb(dbPath);
  migrate(db);
  t.after(() => db.close());
  const repo = new StorageRepository(db);

  const reviewKey = computeReviewKey({
    projectId: PROJECT_ID,
    mrIid: MR_IID,
    targetBranch: 'main',
    snapshot: {
      baseSha,
      startSha: baseSha,
      headSha,
      manifestHash: prepared.manifestHash,
      snapshotHash: prepared.snapshotHash,
      readOnlySnapshotDir: prepared.snapshotDir,
      outputWorkDir,
    },
    policyVersion: 'v1.3',
    ruleSetVersion: 'default-v1',
  });

  const nowIso = new Date().toISOString();
  db.prepare(
    `INSERT INTO review_jobs(
      run_id, project_id, mr_iid, review_key, base_sha, start_sha, head_sha, target_branch,
      mr_author_username, head_commit_author_username, previous_summary_note_id, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'main', 'alice', 'bob', ?, ?, ?)`,
  ).run(
    options.runId,
    PROJECT_ID,
    MR_IID,
    reviewKey,
    baseSha,
    baseSha,
    headSha,
    options.previousSummaryNoteId ?? null,
    nowIso,
    nowIso,
  );

  const fencingToken = repo.acquireLease({
    runId: options.runId,
    attemptId: options.attemptId,
    owner: 'm2-test-scheduler',
    leaseMs: 120_000,
  });
  assert.equal(fencingToken, 1);

  const gatewaySocket = join(sockDir, 'g.sock');
  const adminSocket = join(sockDir, 'a.sock');
  const adminToken = 'mock-admin-token-m2';
  const upstreamApiKey = 'mock-deepseek-api-key-m2';

  let useNativeSockets = true;
  const gateway = await startGateway({
    gatewaySocket,
    adminSocket,
    adminToken,
    apiKey: upstreamApiKey,
    baseUrl: mockOpenAi.baseUrl,
    model: 'deepseek-flash',
    receiptDir,
    repository: repo,
    priceTable: PRICE_TABLE,
    dailyBudgetUsd: 10,
    dailyBudgetAction: 'pause_all',
    clock: () => OFF_PEAK_TIME,
    fetch: async (input, init) => {
      if (useNativeSockets) return fetch(input, init);
      return createUdsFetch(gatewaySocket, {
        createConnection: () => connectInMemory(mockOpenAi.server),
      })(input, init);
    },
  });
  t.after(async () => {
    await gateway.close();
  });

  useNativeSockets = await canConnectUdsSocket(adminSocket);
  const canUseSupervisor = useNativeSockets && canProbeChildPs();

  const budget = defaultBudget();
  const adminFetch = useNativeSockets
    ? createUdsFetch(adminSocket)
    : createUdsFetch(adminSocket, { createConnection: () => connectInMemory(gateway.adminServer) });

  const regRes = await adminFetch('http://kwcr-gateway.local/admin/leases/register', {
    method: 'POST',
    headers: {
      authorization: `Bearer ${adminToken}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify({
      runId: options.runId,
      attemptId: options.attemptId,
      fencingToken,
      budget,
    }),
  });
  assert.equal(regRes.status, 200);
  const { taskToken } = (await regRes.json()) as { taskToken: string };
  assert.ok(taskToken.length > 10);

  const requestObj: ReviewRequest = {
    schemaVersion: '1.3',
    runId: options.runId,
    attemptId: options.attemptId,
    fencingToken,
    projectId: PROJECT_ID,
    mrIid: MR_IID,
    targetBranch: 'main',
    mrAuthorUsername: 'alice',
    headCommitAuthorUsername: 'bob',
    ...(options.previousSummaryNoteId !== undefined
      ? { previousSummaryNoteId: options.previousSummaryNoteId }
      : {}),
    reviewKey,
    snapshot: {
      baseSha,
      startSha: baseSha,
      headSha,
      manifestHash: prepared.manifestHash,
      snapshotHash: prepared.snapshotHash,
      readOnlySnapshotDir: prepared.snapshotDir,
      outputWorkDir,
    },
    policyVersion: 'v1.3',
    ruleSetVersion: 'default-v1',
    trustedRules: [],
    ranges: prepared.ranges,
    riskChecks: prepared.riskChecks,
    lockfilePrechecks: prepared.lockfilePrechecks,
    reasoningEffort: 'medium',
    budget,
  };

  const requestPath = join(workRoot, 'request.json');
  writeFileSync(requestPath, JSON.stringify(requestObj, null, 2), { mode: 0o600 });

  const notificationContextPath = join(workRoot, 'notification-context.json');
  writeFileSync(
    notificationContextPath,
    JSON.stringify({
      projectName: 'demo-service',
      mrTitle: 'Fix token validation',
      mrUrl: `${options.mrUrlBase}/team/repo/-/merge_requests/${MR_IID}`,
      targetChatGroupId: FEISHU_GROUP_ID,
      reviewerOpenIds: ['ou_reviewer'],
    }),
    { mode: 0o600 },
  );

  // Execute kwcr review via ProcessSupervisor (native) or isolated runCli fallback (restricted sandbox)
  if (canUseSupervisor) {
    const supervisor = new ProcessSupervisor({
      leaseDir,
      gatewaySocket,
      adminSocket,
      adminToken,
      repository: repo,
    });
    const procRes = await supervisor.run({
      runId: options.runId,
      attemptId: options.attemptId,
      fencingToken,
      maxWallClockMs: budget.maxWallClockMs,
      command: process.execPath,
      args: ['--import', TSX_LOADER_URL, CLI_ENTRY, 'review', '--request', requestPath],
      taskToken,
      snapshotDir: prepared.snapshotDir,
      outputWorkDir,
      extraSafeEnv: { KW_PRICE_TABLE: PRICE_TABLE_PATH },
    });
    assert.equal(procRes.status, 'COMPLETED');
    assert.equal(procRes.exitCode, 0);
  } else {
    const reviewLogs: string[] = [];
    const reviewErrs: string[] = [];
    const exitCode = await runCli(['review', '--request', requestPath], {
      stdout: (s) => reviewLogs.push(s),
      stderr: (s) => reviewErrs.push(s),
      env: {
        PATH: '/usr/bin:/bin',
        LANG: 'C.UTF-8',
        KW_GATEWAY_SOCKET: gatewaySocket,
        KW_TASK_TOKEN: taskToken,
        KW_RUN_ID: options.runId,
        KW_ATTEMPT_ID: options.attemptId,
        KW_FENCING_TOKEN: String(fencingToken),
        KW_SNAPSHOT_DIR: prepared.snapshotDir,
        KW_OUTPUT_DIR: outputWorkDir,
        KW_PRICE_TABLE: PRICE_TABLE_PATH,
      },
      fetchImpl: createUdsFetch(gatewaySocket, {
        createConnection: () => connectInMemory(gateway.businessServer),
      }),
    });
    assert.equal(exitCode, 0, `review failed: ${reviewErrs.join('\n')}`);
    freezeOutputWorkDir(outputWorkDir);
  }

  const rawReportPath = join(outputWorkDir, 'raw-report.json');
  assert.ok(existsSync(rawReportPath), 'raw-report.json must exist');
  const parsedRaw = RawReviewReportSchema.parse(JSON.parse(readFileSync(rawReportPath, 'utf8')));
  assert.equal(parsedRaw.executionStatus, 'completed');
  assert.equal(parsedRaw.rawFindings.length, 1);
  assert.equal(statSync(outputWorkDir).mode & 0o222, 0, 'outputWorkDir must be frozen (a-w)');
  assert.equal(statSync(rawReportPath).mode & 0o222, 0, 'raw-report.json must be frozen (a-w)');
  assert.equal(
    mockOpenAi.requestCount(),
    2,
    'submit_review with kind="final" must pass on first submission turn without retry',
  );

  // Execute kwcr verify via independent zero-secret CLI child process
  const verifyRes = await execCliProcess([
    'verify',
    '--request',
    requestPath,
    '--report',
    rawReportPath,
    '--receipt-dir',
    receiptDir,
    '--db',
    dbPath,
    '--notification-context',
    notificationContextPath,
  ]);
  assert.equal(
    verifyRes.status,
    0,
    `verify failed: status=${verifyRes.status} stderr=${verifyRes.stderr} stdout=${verifyRes.stdout}`,
  );
  const verifySummary = JSON.parse(verifyRes.stdout.trim()) as {
    executionStatus: string;
    coverageStatus: string;
    findingVerdict: string;
    committed: boolean;
    deliveryCount: number;
  };
  assert.equal(verifySummary.executionStatus, 'COMPLETED');
  assert.equal(verifySummary.coverageStatus, 'full_physical_coverage');
  assert.equal(verifySummary.findingVerdict, 'has_confirmed');
  assert.equal(verifySummary.committed, true);

  return {
    workRoot,
    dbPath,
    db,
    repo,
    request: requestObj,
    requestPath,
    rawReportPath,
    receiptDir,
    baseSha,
    headSha,
    defectLine,
    fencingToken,
    useNativeSockets,
    canUseSupervisor,
    deliveryCount: verifySummary.deliveryCount,
  };
}

test('M2 vertical pipeline: preflight -> gateway -> supervisor/review -> verify -> GitLab publish -> Feishu aggregator', async (t) => {
  const gitlabWrites: Array<{ method: string; path: string; body: Record<string, unknown> }> = [];
  const oldSummaryMarker = '<!-- kw-review:v1.3 key=0123456789abcdef sha=0123456789abcdef -->';
  let oldSummaryBody = `@alice @bob\n\nPrevious summary content\n${oldSummaryMarker}`;
  let expectedBaseSha = '';
  let expectedHeadSha = '';
  let gitlabBaseUrl = '';

  const gitlabServer = createServer((req, res) => {
    void (async () => {
      assert.equal(req.headers['private-token'], GITLAB_WRITE_TOKEN);
      const url = new URL(req.url!, 'http://localhost');
      const prefix = `/api/v4/projects/${PROJECT_ID}/merge_requests/${MR_IID}`;
      assert.ok(url.pathname.startsWith(prefix), `Unexpected GitLab path: ${url.pathname}`);
      const subPath = url.pathname.slice(prefix.length);
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(Buffer.from(chunk));
      const body = chunks.length > 0 ? (JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>) : {};

      if (req.method !== 'GET') {
        gitlabWrites.push({ method: req.method!, path: subPath, body });
      }

      if (req.method === 'GET' && subPath === '') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            state: 'opened',
            title: 'Fix token validation',
            sha: expectedHeadSha,
            target_branch: 'main',
            web_url: `${gitlabBaseUrl}/team/repo/-/merge_requests/${MR_IID}`,
            diff_refs: {
              base_sha: expectedBaseSha,
              start_sha: expectedBaseSha,
              head_sha: expectedHeadSha,
            },
          }),
        );
        return;
      }

      if (req.method === 'POST' && subPath === '/discussions') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            id: 'outer-discussion-id-999',
            notes: [{ id: 701, author: { username: BOT_USERNAME }, body: body.body }],
          }),
        );
        return;
      }

      if (req.method === 'POST' && subPath === '/notes') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ id: 802, author: { username: BOT_USERNAME }, body: body.body }));
        return;
      }

      if (req.method === 'GET' && subPath === '/notes/500') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ id: 500, author: { username: BOT_USERNAME }, body: oldSummaryBody }));
        return;
      }

      if (req.method === 'PUT' && subPath === '/notes/500') {
        oldSummaryBody = String(body.body ?? '');
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ id: 500, author: { username: BOT_USERNAME }, body: oldSummaryBody }));
        return;
      }

      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'not_found' }));
    })().catch(() => {
      if (!res.destroyed) res.destroy();
    });
  });
  gitlabServer.listen(0, '127.0.0.1');
  await once(gitlabServer, 'listening');
  gitlabBaseUrl = `http://127.0.0.1:${(gitlabServer.address() as AddressInfo).port}`;
  t.after(() => {
    gitlabServer.closeAllConnections();
    gitlabServer.close();
  });

  const stage = await runVerticalPipelineStage(t, {
    runId: 'm2_run_e2e_1',
    attemptId: 'att_e2e_1',
    previousSummaryNoteId: 500,
    mrUrlBase: gitlabBaseUrl,
  });
  expectedBaseSha = stage.baseSha;
  expectedHeadSha = stage.headSha;
  assert.equal(stage.deliveryCount, 4, 'Expected inline + summary + previous_summary + feishu review deliveries');

  // Verify codeAnchor was recomputed from immutable snapshot
  const verifiedRow = stage.db
    .prepare('SELECT result_json FROM verified_results WHERE run_id = ? AND fencing_token = ?')
    .get(stage.request.runId, stage.fencingToken) as { result_json: string };
  const verifiedJson = JSON.parse(verifiedRow.result_json) as { findings: Array<{ codeAnchor: string; placement: string }> };
  assert.equal(verifiedJson.findings.length, 1);
  assert.equal(verifiedJson.findings[0]!.codeAnchor, stage.defectLine);
  assert.equal(verifiedJson.findings[0]!.placement, 'inline');

  // Step 5a: Feishu outbox must be strictly blocked before GitLab summary reaches SENT
  assert.deepEqual(stage.repo.listOutboxDeliveries('feishu'), []);

  // Step 5b: Run kwcr publish (injecting ONLY GITLAB_WRITE_TOKEN)
  const publishArgs = [
    'publish',
    '--db',
    stage.dbPath,
    '--project-id',
    PROJECT_ID,
    '--gitlab-url',
    gitlabBaseUrl,
    '--bot-username',
    BOT_USERNAME,
    '--run-id',
    stage.request.runId,
  ];
  if (stage.useNativeSockets) {
    const pubRes = await execCliProcess(publishArgs, { GITLAB_WRITE_TOKEN });
    assert.equal(pubRes.status, 0, `publish failed: ${pubRes.stderr}`);
  } else {
    const pubErrs: string[] = [];
    const code = await runCli(publishArgs, {
      stdout: () => {},
      stderr: (s) => pubErrs.push(s),
      env: { GITLAB_WRITE_TOKEN },
      fetchImpl: createUdsFetch('/tmp/unused', {
        createConnection: () => connectInMemory(gitlabServer),
      }),
    });
    assert.equal(code, 0, `publish failed: ${pubErrs.join('\n')}`);
  }

  // Assert strict write order: inline -> summary -> previous_summary
  assert.deepEqual(
    gitlabWrites.map((w) => `${w.method} ${w.path}`),
    ['POST /discussions', 'POST /notes', 'PUT /notes/500'],
  );

  // Assert inline anchor uses #note_<notes[0].id> (NOT outer discussion.id)
  const inlineRow = stage.db
    .prepare("SELECT delivery_status, receipt_json FROM publish_deliveries WHERE run_id = ? AND item_type = 'inline'")
    .get(stage.request.runId) as { delivery_status: string; receipt_json: string };
  assert.equal(inlineRow.delivery_status, 'SENT');
  const inlineReceipt = JSON.parse(inlineRow.receipt_json) as { discussion_url: string; note_id: number };
  assert.equal(inlineReceipt.note_id, 701);
  assert.equal(
    inlineReceipt.discussion_url,
    `${gitlabBaseUrl}/team/repo/-/merge_requests/${MR_IID}#note_701`,
  );

  // Assert summary contains hidden review marker
  const summaryBody = String(gitlabWrites[1]!.body.body);
  assert.ok(
    summaryBody.includes(`<!-- kw-review:v1.3 key=${stage.request.reviewKey} sha=${stage.headSha} -->`),
    'Summary body must include hidden review marker',
  );

  // Assert previous_summary PUT contains outdated notice, preserves old hidden marker, and strips @
  assert.ok(oldSummaryBody.includes('[旧版本已过时，请查看最新审查]'));
  assert.ok(oldSummaryBody.includes(oldSummaryMarker));
  assert.equal(oldSummaryBody.includes('@'), false, 'Previous summary update must strip @ mentions');

  // Step 6: Feishu outbox is now unlocked with exact summary #note_802 anchor
  const unlockedFeishu = stage.repo.listOutboxDeliveries('feishu');
  assert.equal(unlockedFeishu.length, 1);
  assert.equal(
    unlockedFeishu[0]!.discussion_url,
    `${gitlabBaseUrl}/team/repo/-/merge_requests/${MR_IID}#note_802`,
  );

  const feishuPayloads: Array<Record<string, unknown>> = [];
  const feishuServer = createServer((req, res) => {
    void (async () => {
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(Buffer.from(chunk));
      const payload = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
        timestamp: string;
        sign: string;
        card: { elements: Array<{ content: string }> };
      };
      assert.equal(payload.sign, feishuSignature(payload.timestamp, FEISHU_SECRET));
      feishuPayloads.push(payload);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ code: 0 }));
    })().catch(() => {
      if (!res.destroyed) res.destroy();
    });
  });
  feishuServer.listen(0, '127.0.0.1');
  await once(feishuServer, 'listening');
  const feishuUrl = `http://127.0.0.1:${(feishuServer.address() as AddressInfo).port}/hook`;
  t.after(() => {
    feishuServer.closeAllConnections();
    feishuServer.close();
  });

  const routes = ProjectRoutesSchema.parse({
    discovery: { mode: 'pull_only', poll_interval_sec: 30, group_ids: [42] },
    ops_group_id: 'grp-ops',
    management_group_id: 'grp-mgmt',
    groups: { [FEISHU_GROUP_ID]: { window_minutes: 30 } },
    projects: [
      {
        project_id: Number(PROJECT_ID),
        publish_mode: 'gitlab_and_feishu',
        feishu_group_id: FEISHU_GROUP_ID,
        fallback_owner_open_id: 'ou_owner',
        reviewer_open_ids: ['ou_reviewer'],
      },
    ],
  });
  const accounts = AccountMapSchema.parse({
    accounts: [
      { gitlab_username: 'alice', name: 'Alice', feishu_open_id: 'ou_alice', group_ids: [FEISHU_GROUP_ID] },
      { gitlab_username: 'bob', name: 'Bob', feishu_open_id: 'ou_bob', group_ids: [FEISHU_GROUP_ID] },
    ],
    group_members: { [FEISHU_GROUP_ID]: ['ou_alice', 'ou_bob', 'ou_reviewer', 'ou_owner'] },
  });

  const feishuFetch: typeof fetch = stage.useNativeSockets
    ? fetch
    : createUdsFetch('/tmp/unused-feishu', {
        createConnection: () => connectInMemory(feishuServer),
      });

  const aggregator = new FeishuAggregator({
    repository: stage.repo,
    routes,
    accounts,
    targets: { [FEISHU_GROUP_ID]: { webhookUrl: feishuUrl, secret: FEISHU_SECRET } },
    gitlabBaseUrl,
    resolveMrState: () => 'opened',
    sender: { fetch: feishuFetch, timeoutMs: 5_000 },
    clock: () => new Date(Date.now() + 35 * 60_000),
  });

  await aggregator.flush('window');
  assert.equal(feishuPayloads.length, 1);
  const cardText = JSON.stringify(feishuPayloads[0]);
  assert.ok(cardText.includes('#note_802'), 'Feishu card must link to exact GitLab summary note anchor');

  const feishuRow = stage.db
    .prepare("SELECT delivery_status FROM publish_deliveries WHERE run_id = ? AND channel = 'feishu' AND item_type = 'review'")
    .get(stage.request.runId) as { delivery_status: string };
  assert.equal(feishuRow.delivery_status, 'SENT');
});

test('M2 negative security gates, child env isolation, inline 400 demotion, and 5xx readback reconciliation', async (t) => {
  // 1. Fail-closed credential checks on real CLI child processes
  for (const forbidden of [
    { DEEPSEEK_API_KEY: 'mock-forbidden-deepseek' },
    { GITLAB_WRITE_TOKEN: 'mock-forbidden-gitlab' },
    { FEISHU_WEBHOOK_MAP: '{"g":"https://example.invalid"}' },
  ]) {
    const revBlocked = await execCliProcess(['review', '--request', '/tmp/nonexistent.json'], forbidden);
    assert.equal(revBlocked.status, 3, `kwcr review must fail-closed with ${Object.keys(forbidden).join(',')}`);
    assert.match(revBlocked.stderr, /Security error/);

    const verBlocked = await execCliProcess(
      ['verify', '--request', '/tmp/nonexistent.json', '--receipt-dir', '/tmp'],
      forbidden,
    );
    assert.equal(verBlocked.status, 3, `kwcr verify must fail-closed with ${Object.keys(forbidden).join(',')}`);
    assert.match(verBlocked.stderr, /Security error/);
  }

  const pubMissingToken = await execCliProcess([
    'publish',
    '--db',
    '/tmp/nonexistent.sqlite',
    '--project-id',
    PROJECT_ID,
    '--gitlab-url',
    'http://127.0.0.1:1',
    '--bot-username',
    BOT_USERNAME,
  ]);
  assert.equal(pubMissingToken.status, 3);
  assert.match(pubMissingToken.stderr, /GITLAB_WRITE_TOKEN/);

  for (const forbidden of [
    { GITLAB_WRITE_TOKEN, DEEPSEEK_API_KEY: 'mock-forbidden-deepseek' },
    { GITLAB_WRITE_TOKEN, FEISHU_SIGN_SECRET_MAP: '{"g":"mock"}' },
  ]) {
    const pubBlocked = await execCliProcess(
      [
        'publish',
        '--db',
        '/tmp/nonexistent.sqlite',
        '--project-id',
        PROJECT_ID,
        '--gitlab-url',
        'http://127.0.0.1:1',
        '--bot-username',
        BOT_USERNAME,
      ],
      forbidden,
    );
    assert.equal(pubBlocked.status, 3);
    assert.match(pubBlocked.stderr, /Security error/);
  }

  // 2. Verify parent DEEPSEEK_API_KEY & GITLAB_WRITE_TOKEN are never visible inside child review process
  const prevDeepseek = process.env.DEEPSEEK_API_KEY;
  const prevGitlab = process.env.GITLAB_WRITE_TOKEN;
  process.env.DEEPSEEK_API_KEY = 'mock-parent-secret-deepseek';
  process.env.GITLAB_WRITE_TOKEN = 'mock-parent-secret-gitlab';
  t.after(() => {
    if (prevDeepseek === undefined) delete process.env.DEEPSEEK_API_KEY;
    else process.env.DEEPSEEK_API_KEY = prevDeepseek;
    if (prevGitlab === undefined) delete process.env.GITLAB_WRITE_TOKEN;
    else process.env.GITLAB_WRITE_TOKEN = prevGitlab;
  });

  // 3. Same vertical pipeline with GitLab inline 400 demotion + summary 502 reconciliation (zero duplicate posts)
  let expectedBaseSha = '';
  let expectedHeadSha = '';
  let gitlabBaseUrl = '';
  let summaryPostCount = 0;
  let storedSummaryNote: { id: number; author: { username: string }; body: string } | undefined;

  const mockGitlab = createServer((req, res) => {
    void (async () => {
      assert.equal(req.headers['private-token'], GITLAB_WRITE_TOKEN);
      const url = new URL(req.url!, 'http://localhost');
      const prefix = `/api/v4/projects/${PROJECT_ID}/merge_requests/${MR_IID}`;
      const subPath = url.pathname.slice(prefix.length);
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(Buffer.from(chunk));
      const body = chunks.length > 0 ? (JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, unknown>) : {};

      if (req.method === 'GET' && subPath === '') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            state: 'opened',
            title: 'Fix token validation',
            sha: expectedHeadSha,
            target_branch: 'main',
            web_url: `${gitlabBaseUrl}/team/repo/-/merge_requests/${MR_IID}`,
            diff_refs: {
              base_sha: expectedBaseSha,
              start_sha: expectedBaseSha,
              head_sha: expectedHeadSha,
            },
          }),
        );
        return;
      }

      if (req.method === 'POST' && subPath === '/discussions') {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ message: 'position invalid' }));
        return;
      }

      if (req.method === 'POST' && subPath === '/notes') {
        summaryPostCount += 1;
        // Persist note on server side, then return 502 to force readback reconciliation
        storedSummaryNote = {
          id: 909,
          author: { username: BOT_USERNAME },
          body: String(body.body ?? ''),
        };
        res.writeHead(502, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ message: 'bad gateway' }));
        return;
      }

      if (req.method === 'GET' && subPath === '/notes') {
        res.writeHead(200, { 'content-type': 'application/json', 'x-next-page': '' });
        res.end(JSON.stringify(storedSummaryNote ? [storedSummaryNote] : []));
        return;
      }

      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'not_found' }));
    })().catch(() => {
      if (!res.destroyed) res.destroy();
    });
  });
  mockGitlab.listen(0, '127.0.0.1');
  await once(mockGitlab, 'listening');
  gitlabBaseUrl = `http://127.0.0.1:${(mockGitlab.address() as AddressInfo).port}`;
  t.after(() => {
    mockGitlab.closeAllConnections();
    mockGitlab.close();
  });

  const stage = await runVerticalPipelineStage(t, {
    runId: 'm2_run_demote_5xx',
    attemptId: 'att_demote_5xx',
    mrUrlBase: gitlabBaseUrl,
  });
  expectedBaseSha = stage.baseSha;
  expectedHeadSha = stage.headSha;

  // Confirm raw-report never leaked parent secrets (and child did not inherit them)
  const rawReportText = readFileSync(stage.rawReportPath, 'utf8');
  assert.equal(rawReportText.includes('mock-parent-secret-deepseek'), false);
  assert.equal(rawReportText.includes('mock-parent-secret-gitlab'), false);

  // Explicitly verify real child review process with sanitized env cannot read parent secrets,
  // whereas inheriting parent env trips the fail-closed security gate.
  const isolatedChild = await execCliProcess(['review', '--request', stage.requestPath]);
  assert.equal(isolatedChild.status, 3);
  assert.doesNotMatch(isolatedChild.stderr, /Security error/);
  assert.match(isolatedChild.stderr, /KW_GATEWAY_SOCKET/);

  const inheritedChild = await execCliProcess(
    ['review', '--request', stage.requestPath],
    {},
    { inheritEnv: true },
  );
  assert.equal(inheritedChild.status, 3);
  assert.match(inheritedChild.stderr, /DEEPSEEK_API_KEY/);
  assert.match(inheritedChild.stderr, /GITLAB_WRITE_TOKEN/);

  const publishArgs = [
    'publish',
    '--db',
    stage.dbPath,
    '--project-id',
    PROJECT_ID,
    '--gitlab-url',
    gitlabBaseUrl,
    '--bot-username',
    BOT_USERNAME,
    '--run-id',
    stage.request.runId,
  ];
  if (stage.useNativeSockets) {
    const pubRes = await execCliProcess(publishArgs, { GITLAB_WRITE_TOKEN });
    assert.equal(pubRes.status, 0, `publish failed: ${pubRes.stderr}`);
    // Re-running publish must be a no-op (zero duplicate posts)
    const pubRes2 = await execCliProcess(publishArgs, { GITLAB_WRITE_TOKEN });
    assert.equal(pubRes2.status, 0);
  } else {
    const pubErrs: string[] = [];
    const code = await runCli(publishArgs, {
      stdout: () => {},
      stderr: (s) => pubErrs.push(s),
      env: { GITLAB_WRITE_TOKEN },
      fetchImpl: createUdsFetch('/tmp/unused-demote', {
        createConnection: () => connectInMemory(mockGitlab),
      }),
    });
    assert.equal(code, 0, `publish failed: ${pubErrs.join('\n')}`);
    const code2 = await runCli(publishArgs, {
      stdout: () => {},
      stderr: (s) => pubErrs.push(s),
      env: { GITLAB_WRITE_TOKEN },
      fetchImpl: createUdsFetch('/tmp/unused-demote', {
        createConnection: () => connectInMemory(mockGitlab),
      }),
    });
    assert.equal(code2, 0);
  }

  // Inline 400 was demoted to summary and marked SKIPPED
  const inlineRow = stage.db
    .prepare("SELECT delivery_status, receipt_json FROM publish_deliveries WHERE run_id = ? AND item_type = 'inline'")
    .get(stage.request.runId) as { delivery_status: string; receipt_json: string };
  assert.equal(inlineRow.delivery_status, 'SKIPPED');
  assert.equal(
    (JSON.parse(inlineRow.receipt_json) as { reason: string }).reason,
    'inline_400_demoted_to_summary',
  );

  // Summary reconciled via GET /notes readback after 502, marked SENT with zero duplicate POSTs
  assert.equal(summaryPostCount, 1);
  assert.ok(storedSummaryNote, 'Expected persisted summary note on mock GitLab');
  assert.ok(
    storedSummaryNote.body.includes('Empty token returns true and bypasses authentication'),
    'Demoted 400 inline finding must be merged into summary body',
  );

  const summaryRow = stage.db
    .prepare("SELECT delivery_status, receipt_json FROM publish_deliveries WHERE run_id = ? AND item_type = 'summary'")
    .get(stage.request.runId) as { delivery_status: string; receipt_json: string };
  assert.equal(summaryRow.delivery_status, 'SENT');
  const summaryReceipt = JSON.parse(summaryRow.receipt_json) as { note_id: number; discussion_url: string };
  assert.equal(summaryReceipt.note_id, 909);
  assert.equal(
    summaryReceipt.discussion_url,
    `${gitlabBaseUrl}/team/repo/-/merge_requests/${MR_IID}#note_909`,
  );
});

test('computeManifestHash ignores undefined keys identically before and after JSON roundtrip', () => {
  const addedRange: ChangedRange = {
    id: 'range_added_1',
    oldPath: undefined,
    newPath: 'src/new-module.ts',
    changeType: 'added',
    oldRange: undefined,
    newRange: [1, 20],
    disposition: 'required',
    reason: undefined,
  };
  const inMemoryInput = {
    ranges: [addedRange],
    riskChecks: [],
    lockfilePrechecks: [],
    emptyDiffReceipt: null,
  };
  const roundTrippedInput = JSON.parse(JSON.stringify(inMemoryInput)) as typeof inMemoryInput;
  assert.equal(
    computeManifestHash(inMemoryInput),
    computeManifestHash(roundTrippedInput),
  );
});
