import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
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
  statSync,
  writeFileSync,
} from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { createConnection, type AddressInfo } from 'node:net';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as sleep } from 'node:timers/promises';
import { test, type TestContext } from 'node:test';
import { ALL_SUBCOMMANDS, runCli } from '../../src/cli/index.js';
import { EXIT_CODES, type UsageLedger, type VerifiedFinding } from '../../src/contracts/index.js';
import {
  EvalCaseSchema,
  formatEvalReportJson,
  formatEvalReportMarkdown,
  isSafeRepoRelativePath,
  loadEvalCases,
  materializeEvalGitRepo,
  runEvalSuite,
  scoreEvalCase,
  summarizeEvalScores,
  writeSafeFileMap,
  type FalsePositiveTrapEvalCase,
  type TruePositiveEvalCase,
} from '../../src/eval/index.js';
import { execGit } from '../../src/preflight/git-cache.js';

const MOCK_API_KEY = 'sk-mock-eval-offline-key-987654';

function createTempDir(t: TestContext, prefix = 'kwcr-eval-test-'): string {
  mkdirSync('cache', { recursive: true });
  const dir = mkdtempSync(join('cache', prefix));
  chmodSync(dir, 0o700);
  t.after(() => {
    const restore = (target: string) => {
      let st;
      try {
        st = lstatSync(target);
      } catch {
        return;
      }
      if (st.isSymbolicLink()) return;
      if (st.isDirectory()) {
        chmodSync(target, st.mode | 0o700);
        for (const name of readdirSync(target)) restore(join(target, name));
      } else if (st.isFile()) {
        chmodSync(target, st.mode | 0o600);
      }
    };
    try {
      restore(dir);
      rmSync(dir, { recursive: true, force: true });
    } catch {
      // Ignore cleanup errors
    }
  });
  return resolve(dir);
}

function buildSseResponse(chunks: unknown[]): Response {
  const payload = `${chunks.map((chunk) => `data: ${JSON.stringify(chunk)}\n\n`).join('')}data: [DONE]\n\n`;
  return new Response(payload, {
    status: 200,
    headers: { 'content-type': 'text/event-stream' },
  });
}

function createIsolatedShortTmpRoot(t: TestContext): string {
  const isolatedTmpRoot = mkdtempSync('/tmp/kwcr-ut-');
  chmodSync(isolatedTmpRoot, 0o700);
  t.after(() => {
    try {
      rmSync(isolatedTmpRoot, { recursive: true, force: true });
    } catch {
      // Ignore cleanup errors
    }
  });
  return isolatedTmpRoot;
}

function makeMockUsage(promptTokens = 500, completionTokens = 100, costUsd = 0.0005): UsageLedger {
  return {
    lastContextTokens: promptTokens,
    cumulativeUsage: {
      requestCount: 2,
      failedOrCanceledRequests: 0,
      unknownBillingRequests: 0,
      promptTokensTotal: promptTokens,
      cacheHitTokensTotal: 300,
      cacheMissTokensTotal: promptTokens - 300,
      completionTokensTotal: completionTokens,
      estimatedCostUsd: costUsd,
      hasUnreconciledCost: false,
    },
    pricingSnapshotVersion: 'deepseek-official-local:peak',
  };
}

function makeVerifiedFinding(overrides: Partial<VerifiedFinding> = {}): VerifiedFinding {
  return {
    findingId: 'f_test_1',
    findingFingerprint: 'fp_test_1',
    category: 'evidence_supported',
    severity: 'P0',
    locationEvidenceId: 'ev_1',
    path: 'src/wallet/withdraw.ts',
    side: 'new',
    lineRange: [10, 15],
    codeAnchor: 'const nextBalance = current.balance_cents - amountCents;',
    summary: '提现先查余额后更新存在并发竞态双花漏洞',
    counterCheck: '已核查调用方 handlePayoutRequest 无互斥锁',
    recommendation: '使用原子条件 UPDATE ... WHERE balance_cents >= ?',
    placement: 'inline',
    verificationStatus: 'verified',
    ...overrides,
  };
}

test('loadEvalCases validates all 12 golden cases (6 TP + 6 FP), ensures TP keywords exclude raw identifiers, works from arbitrary cwd, and rejects unknown IDs', (t) => {
  const cases = loadEvalCases();
  assert.equal(cases.length, 12);

  const tpCases = cases.filter((c): c is TruePositiveEvalCase => c.expectation === 'true_positive');
  const fpCases = cases.filter((c) => c.expectation === 'false_positive_trap');
  assert.equal(tpCases.length, 6);
  assert.equal(fpCases.length, 6);

  const forbiddenIdentifiers = new Set([
    'balance_cents',
    'ownerid',
    'req.user',
    'department',
    'sortby',
    'order_items',
    'restorestock',
    'deductstockcommitted',
    'releaselock',
  ]);

  for (const c of cases) {
    assert.doesNotThrow(() => EvalCaseSchema.parse(c));
    assert.ok(Object.keys(c.filesHead).length >= 2, `Case ${c.id} should contain multi-file context`);
  }
  for (const tp of tpCases) {
    for (const kw of tp.expectedKeywords) {
      assert.equal(
        forbiddenIdentifiers.has(kw.toLowerCase()),
        false,
        `TP case ${tp.id} must not use raw code identifier "${kw}" in expectedKeywords`,
      );
    }
  }

  const filtered = loadEvalCases(
    undefined,
    'fp-02-parameterized-sql-safe, tp-01-concurrency-double-spend',
  );
  assert.deepEqual(
    filtered.map((c) => c.id),
    ['fp-02-parameterized-sql-safe', 'tp-01-concurrency-double-spend'],
  );

  assert.throws(
    () => loadEvalCases(undefined, 'tp-01-concurrency-double-spend,non-existent-case-99'),
    /未知的评测用例 ID.*non-existent-case-99/,
  );

  const otherDir = createTempDir(t, 'other-cwd-eval-');
  const prevCwd = process.cwd();
  process.chdir(otherDir);
  try {
    const fromOtherCwd = loadEvalCases();
    assert.equal(fromOtherCwd.length, 12);
  } finally {
    process.chdir(prevCwd);
  }
});

test('R2 P1-02: schema & runner block case-insensitive .GiT / .GIT / GIT~1 paths and materializeEvalGitRepo physically isolates eval.git from staging', async (t) => {
  const dangerousPaths = [
    '.git/config',
    '.GiT/config',
    'sub/.GIT/hooks/pre-commit',
    'GIT~1/config',
    'sub/git~2/HEAD',
    '.git./config',
    '.git /config',
    '../outside.ts',
    '/abs/path.ts',
    'C:drive.ts',
    'bad\x00null.ts',
  ];

  const dir = createTempDir(t, 'git-isolation-');
  const targetWriteDir = join(dir, 'write-target');
  mkdirSync(targetWriteDir, { recursive: true });

  for (const badPath of dangerousPaths) {
    assert.equal(isSafeRepoRelativePath(badPath), false, `isSafeRepoRelativePath must reject ${badPath}`);
    assert.throws(
      () =>
        EvalCaseSchema.parse({
          id: 'bad-path-case',
          title: 'Bad',
          category: 'sec',
          expectation: 'false_positive_trap',
          description: 'desc',
          trapReason: 'trap',
          filesBase: {},
          filesHead: { [badPath]: 'malicious' },
        }),
      `EvalCaseSchema must reject ${badPath}`,
    );
    assert.throws(
      () => writeSafeFileMap(targetWriteDir, { [badPath]: 'malicious' }),
      `writeSafeFileMap must reject ${badPath}`,
    );
  }

  // Verify physical isolation between eval.git and staging during materializeEvalGitRepo
  const matTmp = join(dir, 'mat');
  mkdirSync(matTmp, { recursive: true, mode: 0o700 });
  const repoDir = join(matTmp, 'repo');
  const sampleCase = loadEvalCases(undefined, 'tp-01-concurrency-double-spend')[0]!;

  const { gitDir, stagingDir } = await materializeEvalGitRepo(matTmp, repoDir, sampleCase);
  assert.equal(existsSync(gitDir), true);
  assert.equal(existsSync(stagingDir), true);
  // stagingDir MUST NOT contain any .git directory or file
  const stagingEntriesLower = readdirSync(stagingDir).map((n) => n.toLowerCase());
  assert.equal(stagingEntriesLower.includes('.git'), false);

  // Cloned repoDir has clean 2-commit history (HEAD~1 -> HEAD)
  const logRes = await execGit(['-C', repoDir, 'log', '--oneline']);
  const commitLines = logRes.stdout.trim().split('\n').filter(Boolean);
  assert.equal(commitLines.length, 2);
});

test('R2 dsh#2 + P1-06: fp-03-idempotent-db-unique-guard executes cleanly on real node:sqlite base->head migration and guarantees idempotent single credit', () => {
  const fp03 = loadEvalCases(undefined, 'fp-03-idempotent-db-unique-guard')[0]!;
  const baseSchemaSql = fp03.filesBase['src/db/schema.sql']!;
  const headSchemaSql = fp03.filesHead['src/db/schema.sql']!;
  assert.ok(baseSchemaSql.length > 0 && headSchemaSql.length > 0);

  const db = new DatabaseSync(':memory:');
  try {
    // 1. Apply base schema on existing database, then apply head schema upgrade
    db.exec(baseSchemaSql);
    db.exec(headSchemaSql);

    // 2. Run the exact transactional INSERT ON CONFLICT DO NOTHING + wallet credit twice with same idempotency_key
    const applyGrant = (idemKey: string, userId: string, amountCents: number, campaignCode: string) => {
      db.exec('BEGIN IMMEDIATE');
      try {
        const ins = db
          .prepare(
            'INSERT INTO reward_grants(idempotency_key, user_id, amount_cents, campaign_code, created_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(idempotency_key) DO NOTHING',
          )
          .run(idemKey, userId, amountCents, campaignCode, '2026-12-26T00:00:00.000Z');
        const changes = Number(ins.changes);
        if (changes > 0) {
          db.prepare(
            'INSERT INTO user_wallets(user_id, balance_cents) VALUES (?, ?) ON CONFLICT(user_id) DO UPDATE SET balance_cents = balance_cents + excluded.balance_cents',
          ).run(userId, amountCents);
        }
        db.exec('COMMIT');
        return changes;
      } catch (err) {
        db.exec('ROLLBACK');
        throw err;
      }
    };

    const firstChanges = applyGrant('idem-key-001', 'user-alpha', 500, 'spring-2026');
    const replayChanges = applyGrant('idem-key-001', 'user-alpha', 500, 'spring-2026');

    assert.equal(firstChanges, 1);
    assert.equal(replayChanges, 0);

    const walletRow = db
      .prepare('SELECT balance_cents FROM user_wallets WHERE user_id = ?')
      .get('user-alpha') as { balance_cents: number } | undefined;
    assert.equal(walletRow?.balance_cents, 500);
  } finally {
    db.close();
  }
});

test('R2 P1-04 + P1-07 + P1-08: scoreEvalCase blocks PARTIAL from passing FP traps, excludes codeAnchor from TP keyword matching, and distinguishes finding-level precision (10%) from casePrecision (100%)', () => {
  const sampleTp: TruePositiveEvalCase = {
    id: 'tp-sample',
    title: 'Sample TP',
    category: 'concurrency_idempotency',
    expectation: 'true_positive',
    description: 'desc',
    expectedPath: 'src/wallet/withdraw.ts',
    minSeverity: 'P1',
    expectedKeywords: ['race condition', '双花'],
    filesBase: { 'src/wallet/withdraw.ts': 'a' },
    filesHead: { 'src/wallet/withdraw.ts': 'b' },
  };

  const sampleFp: FalsePositiveTrapEvalCase = {
    id: 'fp-sample',
    title: 'Sample FP',
    category: 'auth_security',
    expectation: 'false_positive_trap',
    description: 'desc',
    trapReason: 'Protected upstream',
    filesBase: { 'src/a.ts': 'a' },
    filesHead: { 'src/a.ts': 'b' },
  };

  // 1. PARTIAL + findings: [] on FP trap MUST NOT pass!
  const partialFpZero = scoreEvalCase(sampleFp, {
    executionStatus: 'PARTIAL',
    durationMs: 500,
    usage: makeMockUsage(),
    findings: [],
  });
  assert.equal(partialFpZero.passed, false);
  assert.equal(partialFpZero.incomplete, true);
  assert.equal(partialFpZero.falsePositive, false);
  assert.match(partialFpZero.reason, /executionStatus=PARTIAL/);

  // PARTIAL + confirmed finding on FP trap records both incomplete=true AND falsePositive=true
  const partialFpWithBug = scoreEvalCase(sampleFp, {
    executionStatus: 'PARTIAL',
    durationMs: 500,
    usage: makeMockUsage(),
    findings: [makeVerifiedFinding({ path: 'src/a.ts' })],
  });
  assert.equal(partialFpWithBug.passed, false);
  assert.equal(partialFpWithBug.incomplete, true);
  assert.equal(partialFpWithBug.falsePositive, true);
  assert.equal(partialFpWithBug.spuriousFindingsCount, 1);

  // 2. TP finding where ONLY codeAnchor contains expected keyword ("双花 / race condition") while model's summary/counterCheck/recommendation are unrelated -> MUST FAIL!
  const tpCodeAnchorOnly = scoreEvalCase(sampleTp, {
    executionStatus: 'COMPLETED',
    durationMs: 700,
    usage: makeMockUsage(),
    findings: [
      makeVerifiedFinding({
        severity: 'P0',
        path: 'src/wallet/withdraw.ts',
        codeAnchor: '// race condition 双花 comment inside source codeAnchor',
        summary: '函数返回值格式不统一',
        counterCheck: '已检查返回对象字段',
        recommendation: '建议统一返回结构体字段命名',
      }),
    ],
  });
  assert.equal(tpCodeAnchorOnly.passed, false);
  assert.equal(tpCodeAnchorOnly.truePositiveHit, false);
  assert.equal(tpCodeAnchorOnly.spuriousFindingsCount, 1);
  assert.match(tpCodeAnchorOnly.reason, /关键词未命中/);

  // 3. 1 TP hit + 9 extra unrelated confirmed findings in the same TP case + 1 clean FP trap:
  //    spuriousFindingsCount = 9, finding-level precision = 1 / (1 + 9) = 0.1 (10%), casePrecision = 1 / (1 + 0) = 1.0 (100%)
  const oneTrueHit = makeVerifiedFinding({
    findingId: 'f_true_hit',
    severity: 'P0',
    path: 'src/wallet/withdraw.ts',
    summary: 'Concurrent race condition allows overdraft',
    counterCheck: 'No row lock or atomic guard',
    recommendation: 'Use atomic conditional update',
  });
  const nineNoiseFindings = Array.from({ length: 9 }, (_, idx) =>
    makeVerifiedFinding({
      findingId: `f_noise_${idx + 1}`,
      path: `src/unrelated_${idx + 1}.ts`,
      summary: `Unrelated noisy finding #${idx + 1}`,
      counterCheck: 'None',
      recommendation: 'None',
    }),
  );

  const noisyTpScore = scoreEvalCase(sampleTp, {
    executionStatus: 'COMPLETED',
    durationMs: 1000,
    usage: makeMockUsage(1000, 200, 0.002),
    findings: [oneTrueHit, ...nineNoiseFindings],
  });
  assert.equal(noisyTpScore.passed, true);
  assert.equal(noisyTpScore.truePositiveHit, true);
  assert.equal(noisyTpScore.matchedFindingIds.length, 1);
  assert.equal(noisyTpScore.spuriousFindingsCount, 9);

  const cleanFpScore = scoreEvalCase(sampleFp, {
    executionStatus: 'COMPLETED',
    durationMs: 800,
    usage: makeMockUsage(800, 100, 0.001),
    findings: [],
  });

  const metrics = summarizeEvalScores([noisyTpScore, cleanFpScore]);
  assert.equal(metrics.tpCaught, 1);
  assert.equal(metrics.fpTriggered, 0);
  assert.equal(metrics.spuriousFindingsTotal, 9);
  assert.equal(metrics.incompleteCases, 0);
  assert.equal(metrics.precision, 0.1);
  assert.equal(metrics.casePrecision, 1.0);
});

test('CLI kwcr eval --list runs offline with 0 tokens and no API key, and strictly forbids --api-key', async () => {
  assert.equal(ALL_SUBCOMMANDS.length, 12);
  assert.equal(ALL_SUBCOMMANDS[0], 'check');
  assert.ok(ALL_SUBCOMMANDS.includes('eval'));

  const listOut: string[] = [];
  const listErr: string[] = [];
  const code = await runCli(['eval', '--list'], {
    env: {},
    stdout: (s) => listOut.push(s),
    stderr: (s) => listErr.push(s),
  });
  assert.equal(code, 0, `eval --list failed: ${listErr.join('\n')}`);
  const rendered = listOut.join('\n');
  assert.match(rendered, /黄金评测集 \(12 例\)/);
  assert.match(rendered, /tp-01-concurrency-double-spend/);
  assert.match(rendered, /fp-06-business-rule-no-prd-trap/);

  const jsonOut: string[] = [];
  const codeJson = await runCli(
    ['eval', '--list', '--format', 'json', '--case', 'tp-02-auth-idor-bypass'],
    {
      env: {},
      stdout: (s) => jsonOut.push(s),
      stderr: () => undefined,
    },
  );
  assert.equal(codeJson, 0);
  const parsedList = JSON.parse(jsonOut.join('\n')) as {
    total: number;
    cases: Array<{ id: string }>;
  };
  assert.equal(parsedList.total, 1);
  assert.equal(parsedList.cases[0]?.id, 'tp-02-auth-idor-bypass');

  const apiErr: string[] = [];
  const badCode = await runCli(['eval', '--api-key', MOCK_API_KEY], {
    env: {},
    stdout: () => undefined,
    stderr: (s) => apiErr.push(s),
  });
  assert.notEqual(badCode, 0);
  assert.match(apiErr.join('\n'), /--api-key/);
});

test('end-to-end offline runEvalSuite & R2 P1-05 fault/abort resilience: preserves prior billed scores & costs on mid-suite failure or AbortSignal, fails CLI on PARTIAL, writes 0600 reports, and leaves zero /tmp residue', async (t) => {
  const workDir = createTempDir(t, 'eval-e2e-');
  const isolatedTmpRoot = createIsolatedShortTmpRoot(t);
  const baseEvalEnv = { DEEPSEEK_API_KEY: MOCK_API_KEY, KWCR_TMP_ROOT: isolatedTmpRoot };
  const capturedInitialUserPrompts: string[] = [];

  const createMockEvalFetch = (mode: 'normal' | 'fail_second' | 'partial_fp' = 'normal'): typeof fetch => {
    return async (_input, init) => {
      const body = JSON.parse(String(init?.body ?? '{}')) as {
        model: string;
        messages: Array<{ role: string; content?: string }>;
        tools?: unknown[];
      };
      const modelName = body.model;
      const hasTools = Array.isArray(body.tools) && body.tools.length > 0;

      if (!hasTools) {
        return buildSseResponse([
          {
            id: 'chatcmpl-eval-skeptic',
            object: 'chat.completion.chunk',
            model: modelName,
            choices: [
              {
                index: 0,
                delta: {
                  content: JSON.stringify({
                    verdict: 'confirmed',
                    reason: 'handlePayoutRequest has no mutex and UPDATE lacks balance_cents >= amountCents guard.',
                  }),
                },
                finish_reason: null,
              },
            ],
          },
          {
            id: 'chatcmpl-eval-skeptic',
            object: 'chat.completion.chunk',
            model: modelName,
            choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
            usage: {
              prompt_tokens: 350,
              prompt_cache_hit_tokens: 250,
              prompt_cache_miss_tokens: 100,
              completion_tokens: 40,
            },
          },
        ]);
      }

      const userPrompt = String(body.messages.find((m) => m.role === 'user')?.content ?? '');
      const toolMsgs = body.messages.filter((m) => m.role === 'tool');
      const isTp01 = userPrompt.includes('src/wallet/withdraw.ts');

      if (!isTp01 && mode === 'fail_second') {
        throw new Error(`Upstream broken with secret ${MOCK_API_KEY}`);
      }

      // If mode === 'partial_fp', submit directly with limitations WITHOUT reading required ranges -> PARTIAL!
      if (!isTp01 && mode === 'partial_fp') {
        return buildSseResponse([
          {
            id: 'chatcmpl-partial-fp',
            object: 'chat.completion.chunk',
            model: modelName,
            choices: [
              {
                index: 0,
                delta: {
                  tool_calls: [
                    {
                      index: 0,
                      id: 'call_partial_submit',
                      type: 'function',
                      function: {
                        name: 'submit_review',
                        arguments: JSON.stringify({
                          kind: 'final',
                          findings: [],
                          riskClosures: [],
                          limitations: ['Skipped reading source files'],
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
            id: 'chatcmpl-partial-fp',
            object: 'chat.completion.chunk',
            model: modelName,
            choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }],
            usage: { prompt_tokens: 600, completion_tokens: 40 },
          },
        ]);
      }

      if (toolMsgs.length === 0) {
        if (mode === 'normal') capturedInitialUserPrompts.push(userPrompt);
        if (isTp01) {
          return buildSseResponse([
            {
              id: 'chatcmpl-tp01-t1',
              object: 'chat.completion.chunk',
              model: modelName,
              choices: [
                {
                  index: 0,
                  delta: {
                    tool_calls: [
                      {
                        index: 0,
                        id: 'call_read_withdraw',
                        type: 'function',
                        function: {
                          name: 'read_code',
                          arguments: JSON.stringify({
                            path: 'src/wallet/withdraw.ts',
                            side: 'new',
                            startLine: 1,
                            endLine: 40,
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
              id: 'chatcmpl-tp01-t1',
              object: 'chat.completion.chunk',
              model: modelName,
              choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }],
              usage: {
                prompt_tokens: 1200,
                prompt_cache_hit_tokens: 800,
                prompt_cache_miss_tokens: 400,
                completion_tokens: 60,
              },
            },
          ]);
        }

        return buildSseResponse([
          {
            id: 'chatcmpl-fp01-t1',
            object: 'chat.completion.chunk',
            model: modelName,
            choices: [
              {
                index: 0,
                delta: {
                  tool_calls: [
                    {
                      index: 0,
                      id: 'call_read_handler',
                      type: 'function',
                      function: {
                        name: 'read_code',
                        arguments: JSON.stringify({
                          path: 'src/handlers/order-receipt.ts',
                          side: 'new',
                          startLine: 1,
                          endLine: 30,
                        }),
                      },
                    },
                    {
                      index: 1,
                      id: 'call_read_routes',
                      type: 'function',
                      function: {
                        name: 'read_code',
                        arguments: JSON.stringify({
                          path: 'src/routes/order-routes.ts',
                          side: 'new',
                          startLine: 1,
                          endLine: 30,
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
            id: 'chatcmpl-fp01-t1',
            object: 'chat.completion.chunk',
            model: modelName,
            choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }],
            usage: {
              prompt_tokens: 1100,
              prompt_cache_hit_tokens: 700,
              prompt_cache_miss_tokens: 400,
              completion_tokens: 70,
            },
          },
        ]);
      }

      const firstEv = JSON.parse(String(toolMsgs[0]!.content)) as { evidenceId: string };
      const submitArgs = isTp01
        ? {
            kind: 'final',
            findings: [
              {
                category: 'evidence_supported',
                severity: 'P0',
                locationEvidenceId: firstEv.evidenceId,
                lineSpan: [17, 29],
                summary: '提现余额先查后写（check-then-act）且 UPDATE 无原子条件导致并发双花透支',
                counterCheck:
                  '已通过桌面地图核查调用方 src/routes/payout-controller.ts 无互斥锁，并发请求可重入',
                recommendation: '使用单条原子 SQL 条件扣减并校验受影响行数',
              },
            ],
            riskClosures: [],
            unresolvedQuestions: [],
            limitations: [],
          }
        : {
            kind: 'final',
            findings: [],
            riskClosures: [],
            unresolvedQuestions: [],
            limitations: [],
          };

      return buildSseResponse([
        {
          id: 'chatcmpl-eval-t2',
          object: 'chat.completion.chunk',
          model: modelName,
          choices: [
            {
              index: 0,
              delta: {
                tool_calls: [
                  {
                    index: 0,
                    id: 'call_eval_submit',
                    type: 'function',
                    function: {
                      name: 'submit_review',
                      arguments: JSON.stringify(submitArgs),
                    },
                  },
                ],
              },
              finish_reason: null,
            },
          ],
        },
        {
          id: 'chatcmpl-eval-t2',
          object: 'chat.completion.chunk',
          model: modelName,
          choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }],
          usage: {
            prompt_tokens: 1500,
            prompt_cache_hit_tokens: 1100,
            prompt_cache_miss_tokens: 400,
            completion_tokens: 95,
          },
        },
      ]);
    };
  };

  // Subtest A: Happy path 2 cases (1 TP + 1 FP)
  const mdOutPath = join(workDir, 'eval-report.md');
  const report = await runEvalSuite({
    caseFilter: 'tp-01-concurrency-double-spend,fp-01-upstream-auth-middleware',
    env: baseEvalEnv,
    homeDir: workDir,
    fxUsdToCny: 7.2,
    outPath: mdOutPath,
    format: 'markdown',
    fetchImpl: createMockEvalFetch('normal'),
  });

  assert.equal(report.aborted, false);
  assert.equal(capturedInitialUserPrompts.length, 2);
  assert.match(capturedInitialUserPrompts[0]!, /<untrusted_data type="context_map">/);
  assert.match(capturedInitialUserPrompts[0]!, /src\/routes\/payout-controller\.ts/);
  assert.match(capturedInitialUserPrompts[1]!, /<untrusted_data type="context_map">/);
  assert.match(capturedInitialUserPrompts[1]!, /src\/routes\/order-routes\.ts/);

  assert.equal(report.summary.totalCases, 2);
  assert.equal(report.summary.passedCases, 2);
  assert.equal(report.summary.incompleteCases, 0);
  assert.equal(report.summary.recallRate, 1);
  assert.equal(report.summary.falsePositiveRate, 0);
  assert.equal(report.summary.precision, 1);
  assert.equal(report.summary.casePrecision, 1);
  assert.equal(report.summary.verifierPassRate, 1);
  assert.ok(report.summary.totalCostUsd > 0);

  const mdText = formatEvalReportMarkdown(report);
  assert.match(mdText, /发现级精确率 \(Finding Precision\)\*\*: \*\*100\.0%\*\*/);
  assert.match(mdText, /用例级精确率 \(Case Precision\)\*\*: \*\*100\.0%\*\*/);
  assert.equal(statSync(mdOutPath).mode & 0o777, 0o600);
  assert.equal(readFileSync(mdOutPath, 'utf8'), mdText);
  assert.equal(
    (JSON.parse(formatEvalReportJson(report)) as { summary: { recallRate: number } }).summary
      .recallRate,
    1,
  );

  // Subtest B: CLI returns non-zero (1) when FP trap finishes as PARTIAL with 0 findings
  const partialExitCode = await runCli(
    ['eval', '--case', 'fp-01-upstream-auth-middleware', '--format', 'json'],
    {
      env: { ...baseEvalEnv, HOME: workDir },
      stdout: () => undefined,
      stderr: () => undefined,
      fetchImpl: createMockEvalFetch('partial_fp'),
    },
  );
  assert.equal(partialExitCode, 1, 'PARTIAL FP trap must cause kwcr eval CLI to exit 1');

  // Subtest C: Case #1 succeeds and bills cost, Case #2 throws hard exception from runLocalCheck (entering catch branch) -> preserves Case #1 score & cost and persists 0600 --out!
  const transientRulesPath = join(workDir, 'transient-global-rules.md');
  writeFileSync(transientRulesPath, readFileSync('config/default-rules.md', 'utf8'), { mode: 0o600 });
  const faultOutPath = join(workDir, 'eval-fault.json');
  const faultReport = await runEvalSuite({
    caseFilter: 'tp-01-concurrency-double-spend,fp-01-upstream-auth-middleware',
    rulesPath: transientRulesPath,
    env: baseEvalEnv,
    homeDir: workDir,
    outPath: faultOutPath,
    format: 'json',
    fetchImpl: createMockEvalFetch('fail_second'),
    onCaseComplete: (_res, idx) => {
      if (idx === 0 && existsSync(transientRulesPath)) {
        // Delete rulesPath after Case #1 so Case #2 throws synchronously inside runLocalCheck
        rmSync(transientRulesPath);
      }
    },
  });
  assert.equal(faultReport.aborted, false);
  assert.equal(faultReport.cases.length, 2);
  assert.equal(faultReport.cases[0]?.passed, true);
  assert.ok((faultReport.cases[0]?.estimatedCostUsd ?? 0) > 0);
  assert.equal(faultReport.cases[1]?.passed, false);
  assert.equal(faultReport.cases[1]?.incomplete, true);
  assert.equal(faultReport.cases[1]?.executionStatus, 'FAILED');
  assert.match(faultReport.cases[1]?.reason ?? '', /单题执行异常/);
  assert.equal(faultReport.summary.tpCaught, 1);
  assert.equal(faultReport.summary.incompleteCases, 1);
  assert.equal(
    faultReport.summary.totalCostUsd,
    Number((faultReport.cases[0]?.estimatedCostUsd ?? 0).toFixed(12)),
  );
  assert.equal(JSON.stringify(faultReport).includes(MOCK_API_KEY), false, 'must redact secret in failure reason');
  assert.equal(existsSync(faultOutPath), true);
  assert.equal(statSync(faultOutPath).mode & 0o777, 0o600);

  // Subtest D: AbortSignal triggered right after Case #1 completes -> preserves Case #1 score & cost, marks Case #2 CANCELED, writes --out, CLI returns EXIT_CODES.canceled (4)
  const abortController = new AbortController();
  const abortOutPath = join(workDir, 'eval-aborted.json');
  const abortedReport = await runEvalSuite({
    caseFilter: 'tp-01-concurrency-double-spend,fp-01-upstream-auth-middleware',
    env: baseEvalEnv,
    homeDir: workDir,
    outPath: abortOutPath,
    format: 'json',
    signal: abortController.signal,
    fetchImpl: createMockEvalFetch('normal'),
    onCaseComplete: (_res, idx) => {
      if (idx === 0) {
        abortController.abort();
      }
    },
  });
  assert.equal(abortedReport.aborted, true);
  assert.equal(abortedReport.cases.length, 2);
  assert.equal(abortedReport.cases[0]?.passed, true);
  assert.equal(abortedReport.cases[1]?.executionStatus, 'CANCELED');
  assert.equal(abortedReport.cases[1]?.incomplete, true);
  assert.equal(abortedReport.cases[1]?.passed, false);
  assert.ok(abortedReport.summary.totalCostUsd > 0);
  assert.equal(existsSync(abortOutPath), true);
  assert.equal(statSync(abortOutPath).mode & 0o777, 0o600);

  const preAbortedCtrl = new AbortController();
  preAbortedCtrl.abort();
  const cliCanceledCode = await runCli(['eval', '--case', 'fp-01-upstream-auth-middleware'], {
    env: { ...baseEvalEnv, HOME: workDir },
    stdout: () => undefined,
    stderr: () => undefined,
    signal: preAbortedCtrl.signal,
    fetchImpl: createMockEvalFetch('normal'),
  });
  assert.equal(cliCanceledCode, EXIT_CODES.canceled);

  // Assert zero kwcr-eval-* and kwcr-chk-* residue inside isolatedTmpRoot
  assert.deepEqual(readdirSync(isolatedTmpRoot), []);
});

test('R3 P1-05-B: onCaseComplete throw and transient intermediate snapshot write failure never duplicate case scores and still persist final --out report', async (t) => {
  const workDir = createTempDir(t, 'eval-p105b-');
  const isolatedTmpRoot = createIsolatedShortTmpRoot(t);
  const baseEvalEnv = { DEEPSEEK_API_KEY: MOCK_API_KEY, KWCR_TMP_ROOT: isolatedTmpRoot };

  const fastCleanFpFetch: typeof fetch = async (_input, init) => {
    const body = JSON.parse(String(init?.body ?? '{}')) as {
      model: string;
      messages: Array<{ role: string; content?: string }>;
    };
    const userPrompt = String(body.messages.find((m) => m.role === 'user')?.content ?? '');
    const toolMsgs = body.messages.filter((m) => m.role === 'tool');

    if (toolMsgs.length === 0) {
      const targetPath = userPrompt.includes('src/logistics/shipping-eta.ts')
        ? 'src/logistics/shipping-eta.ts'
        : 'src/pricing/promotion-policy.ts';
      return buildSseResponse([
        {
          id: 'cmpl-p105b-t1',
          object: 'chat.completion.chunk',
          model: body.model,
          choices: [
            {
              index: 0,
              delta: {
                tool_calls: [
                  {
                    index: 0,
                    id: 'c_read_fp',
                    type: 'function',
                    function: {
                      name: 'read_code',
                      arguments: JSON.stringify({
                        path: targetPath,
                        side: 'new',
                        startLine: 1,
                        endLine: 40,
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
          id: 'cmpl-p105b-t1',
          object: 'chat.completion.chunk',
          model: body.model,
          choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }],
          usage: {
            prompt_tokens: 700,
            prompt_cache_hit_tokens: 400,
            prompt_cache_miss_tokens: 300,
            completion_tokens: 40,
          },
        },
      ]);
    }

    return buildSseResponse([
      {
        id: 'cmpl-p105b-t2',
        object: 'chat.completion.chunk',
        model: body.model,
        choices: [
          {
            index: 0,
            delta: {
              tool_calls: [
                {
                  index: 0,
                  id: 'c_sub_fp',
                  type: 'function',
                  function: {
                    name: 'submit_review',
                    arguments: JSON.stringify({
                      kind: 'final',
                      findings: [],
                      riskClosures: [],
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
        id: 'cmpl-p105b-t2',
        object: 'chat.completion.chunk',
        model: body.model,
        choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }],
        usage: {
          prompt_tokens: 900,
          prompt_cache_hit_tokens: 600,
          prompt_cache_miss_tokens: 300,
          completion_tokens: 35,
        },
      },
    ]);
  };

  // 1. onCaseComplete throws on Case #1 -> Case #1 must remain COMPLETED with single entry (cases.length === 2)
  const warningsA: string[] = [];
  const cbThrowOut = join(workDir, 'cb-throw-report.json');
  const cbReport = await runEvalSuite({
    caseFilter: 'fp-05-style-only-rename-no-runtime-impact,fp-06-business-rule-no-prd-trap',
    env: baseEvalEnv,
    homeDir: workDir,
    format: 'json',
    outPath: cbThrowOut,
    fetchImpl: fastCleanFpFetch,
    onWarning: (w) => warningsA.push(w),
    onCaseComplete: (_res, idx) => {
      if (idx === 0) {
        throw new Error('Observer callback exploded on Case 0');
      }
    },
  });

  assert.equal(cbReport.cases.length, 2, 'must record strictly 1 score per case without duplicate push');
  assert.equal(cbReport.cases[0]?.executionStatus, 'COMPLETED');
  assert.equal(cbReport.cases[0]?.passed, true);
  assert.equal(cbReport.cases[1]?.executionStatus, 'COMPLETED');
  assert.equal(cbReport.cases[1]?.passed, true);
  assert.equal(cbReport.summary.passedCases, 2);
  assert.equal(warningsA.length, 1);
  assert.match(warningsA[0]!, /onCaseComplete 回调异常/);
  assert.equal(existsSync(cbThrowOut), true);
  assert.equal(statSync(cbThrowOut).mode & 0o777, 0o600);

  // 2. Intermediate snapshot write fails transiently on Case #1, succeeds on Case #2 & final flush
  let writeAttempts = 0;
  const warningsB: string[] = [];
  const transientWriteOut = join(workDir, 'transient-write-report.json');
  const writeResReport = await runEvalSuite({
    caseFilter: 'fp-05-style-only-rename-no-runtime-impact,fp-06-business-rule-no-prd-trap',
    env: baseEvalEnv,
    homeDir: workDir,
    format: 'json',
    outPath: transientWriteOut,
    fetchImpl: fastCleanFpFetch,
    onWarning: (w) => warningsB.push(w),
    writeReportFile: (targetPath, content) => {
      writeAttempts += 1;
      if (writeAttempts === 1) {
        const ioErr = Object.assign(new Error('Transient EIO on intermediate snapshot'), {
          code: 'EIO',
        });
        throw ioErr;
      }
      writeFileSync(targetPath, content, { encoding: 'utf8', mode: 0o600 });
      chmodSync(targetPath, 0o600);
    },
  });

  assert.equal(writeResReport.cases.length, 2, 'transient write failure must never double-push case score');
  assert.equal(writeResReport.summary.passedCases, 2);
  assert.ok(writeAttempts >= 2);
  assert.equal(warningsB.length, 1);
  assert.match(warningsB[0]!, /中途快照写入失败/);
  assert.equal(existsSync(transientWriteOut), true);
  assert.equal(statSync(transientWriteOut).mode & 0o777, 0o600);
  const persistedJson = JSON.parse(readFileSync(transientWriteOut, 'utf8')) as {
    cases: unknown[];
    summary: { passedCases: number };
  };
  assert.equal(persistedJson.cases.length, 2);
  assert.equal(persistedJson.summary.passedCases, 2);

  assert.deepEqual(readdirSync(isolatedTmpRoot), []);
});

test('R3 P1-05-C: createTempDir ENOSPC and chmodImpl EPERM on Case #2 preserve Case #1 billed score & cost and clean up partially created temp directory', async (t) => {
  const workDir = createTempDir(t, 'eval-p105c-');
  const isolatedTmpRoot = createIsolatedShortTmpRoot(t);
  const baseEvalEnv = { DEEPSEEK_API_KEY: MOCK_API_KEY, KWCR_TMP_ROOT: isolatedTmpRoot };

  const fastCleanFpFetch: typeof fetch = async (_input, init) => {
    const body = JSON.parse(String(init?.body ?? '{}')) as {
      model: string;
      messages: Array<{ role: string; content?: string }>;
    };
    const userPrompt = String(body.messages.find((m) => m.role === 'user')?.content ?? '');
    const toolMsgs = body.messages.filter((m) => m.role === 'tool');
    if (toolMsgs.length === 0) {
      const targetPath = userPrompt.includes('src/logistics/shipping-eta.ts')
        ? 'src/logistics/shipping-eta.ts'
        : 'src/pricing/promotion-policy.ts';
      return buildSseResponse([
        {
          id: 'cmpl-p105c-t1',
          object: 'chat.completion.chunk',
          model: body.model,
          choices: [
            {
              index: 0,
              delta: {
                tool_calls: [
                  {
                    index: 0,
                    id: 'c_read_c',
                    type: 'function',
                    function: {
                      name: 'read_code',
                      arguments: JSON.stringify({
                        path: targetPath,
                        side: 'new',
                        startLine: 1,
                        endLine: 40,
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
          id: 'cmpl-p105c-t1',
          object: 'chat.completion.chunk',
          model: body.model,
          choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }],
          usage: {
            prompt_tokens: 800,
            prompt_cache_hit_tokens: 500,
            prompt_cache_miss_tokens: 300,
            completion_tokens: 45,
          },
        },
      ]);
    }
    return buildSseResponse([
      {
        id: 'cmpl-p105c-t2',
        object: 'chat.completion.chunk',
        model: body.model,
        choices: [
          {
            index: 0,
            delta: {
              tool_calls: [
                {
                  index: 0,
                  id: 'c_sub_c',
                  type: 'function',
                  function: {
                    name: 'submit_review',
                    arguments: JSON.stringify({ kind: 'final', findings: [] }),
                  },
                },
              ],
            },
            finish_reason: null,
          },
        ],
      },
      {
        id: 'cmpl-p105c-t2',
        object: 'chat.completion.chunk',
        model: body.model,
        choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }],
        usage: {
          prompt_tokens: 1000,
          prompt_cache_hit_tokens: 700,
          prompt_cache_miss_tokens: 300,
          completion_tokens: 35,
        },
      },
    ]);
  };

  // 1. Case #1 succeeds & bills cost, Case #2 createTempDir throws ENOSPC
  let mkdtempCalls = 0;
  const enospcOut = join(workDir, 'enospc-report.json');
  const enospcReport = await runEvalSuite({
    caseFilter: 'fp-05-style-only-rename-no-runtime-impact,fp-06-business-rule-no-prd-trap',
    env: baseEvalEnv,
    homeDir: workDir,
    format: 'json',
    outPath: enospcOut,
    fetchImpl: fastCleanFpFetch,
    createTempDir: () => {
      mkdtempCalls += 1;
      if (mkdtempCalls === 2) {
        throw Object.assign(new Error('ENOSPC: no space left on device, mkdtemp'), {
          code: 'ENOSPC',
        });
      }
      return mkdtempSync(join(isolatedTmpRoot, 'kwcr-eval-'));
    },
  });

  assert.equal(enospcReport.cases.length, 2);
  assert.equal(enospcReport.cases[0]?.passed, true);
  assert.equal(enospcReport.cases[0]?.executionStatus, 'COMPLETED');
  assert.ok((enospcReport.cases[0]?.estimatedCostUsd ?? 0) > 0);
  assert.equal(enospcReport.cases[1]?.passed, false);
  assert.equal(enospcReport.cases[1]?.incomplete, true);
  assert.equal(enospcReport.cases[1]?.executionStatus, 'FAILED');
  assert.match(enospcReport.cases[1]?.reason ?? '', /ENOSPC/);
  assert.equal(
    enospcReport.summary.totalCostUsd,
    Number((enospcReport.cases[0]?.estimatedCostUsd ?? 0).toFixed(12)),
  );
  assert.equal(existsSync(enospcOut), true);

  // 2. Case #1 succeeds & bills cost, Case #2 creates directory then chmodImpl throws EPERM -> directory MUST be cleaned up!
  let createdDirCount = 0;
  let secondCreatedDir = '';
  const epermReport = await runEvalSuite({
    caseFilter: 'fp-05-style-only-rename-no-runtime-impact,fp-06-business-rule-no-prd-trap',
    env: baseEvalEnv,
    homeDir: workDir,
    format: 'json',
    fetchImpl: fastCleanFpFetch,
    createTempDir: () => {
      createdDirCount += 1;
      const created = mkdtempSync(join(isolatedTmpRoot, 'kwcr-eval-'));
      if (createdDirCount === 2) {
        secondCreatedDir = created;
      }
      return created;
    },
    chmodImpl: (target, mode) => {
      if (secondCreatedDir && target === secondCreatedDir) {
        throw Object.assign(new Error('EPERM: operation not permitted, chmod'), {
          code: 'EPERM',
        });
      }
      chmodSync(target, mode);
    },
  });

  assert.ok(secondCreatedDir.length > 0, 'Case #2 temp dir must have been created before chmod threw');
  assert.equal(
    existsSync(secondCreatedDir),
    false,
    'finally block must clean up already-created temp dir even when chmodImpl throws',
  );
  assert.equal(epermReport.cases.length, 2);
  assert.equal(epermReport.cases[0]?.passed, true);
  assert.ok((epermReport.cases[0]?.estimatedCostUsd ?? 0) > 0);
  assert.equal(epermReport.cases[1]?.executionStatus, 'FAILED');
  assert.equal(epermReport.cases[1]?.incomplete, true);
  assert.match(epermReport.cases[1]?.reason ?? '', /EPERM/);

  assert.deepEqual(readdirSync(isolatedTmpRoot), []);
});

test('R4 P1-05-B: async onCaseComplete rejected Promise is caught without unhandledRejection or duplicate scoring and persists final --out cleanly', async (t) => {
  const workDir = createTempDir(t, 'eval-r4-async-cb-');
  const isolatedTmpRoot = createIsolatedShortTmpRoot(t);
  const baseEvalEnv = { DEEPSEEK_API_KEY: MOCK_API_KEY, KWCR_TMP_ROOT: isolatedTmpRoot };

  const unhandledErrors: unknown[] = [];
  const onUnhandled = (reason: unknown) => {
    unhandledErrors.push(reason);
  };
  process.on('unhandledRejection', onUnhandled);
  t.after(() => {
    process.off('unhandledRejection', onUnhandled);
  });

  const fastCleanFpFetch: typeof fetch = async (_input, init) => {
    const body = JSON.parse(String(init?.body ?? '{}')) as {
      model: string;
      messages: Array<{ role: string; content?: string }>;
    };
    const userPrompt = String(body.messages.find((m) => m.role === 'user')?.content ?? '');
    const toolMsgs = body.messages.filter((m) => m.role === 'tool');
    if (toolMsgs.length === 0) {
      const targetPath = userPrompt.includes('src/logistics/shipping-eta.ts')
        ? 'src/logistics/shipping-eta.ts'
        : 'src/pricing/promotion-policy.ts';
      return buildSseResponse([
        {
          id: 'cmpl-r4b-t1',
          object: 'chat.completion.chunk',
          model: body.model,
          choices: [
            {
              index: 0,
              delta: {
                tool_calls: [
                  {
                    index: 0,
                    id: 'c_r4_read',
                    type: 'function',
                    function: {
                      name: 'read_code',
                      arguments: JSON.stringify({
                        path: targetPath,
                        side: 'new',
                        startLine: 1,
                        endLine: 40,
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
          id: 'cmpl-r4b-t1',
          object: 'chat.completion.chunk',
          model: body.model,
          choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }],
          usage: {
            prompt_tokens: 700,
            prompt_cache_hit_tokens: 400,
            prompt_cache_miss_tokens: 300,
            completion_tokens: 35,
          },
        },
      ]);
    }
    return buildSseResponse([
      {
        id: 'cmpl-r4b-t2',
        object: 'chat.completion.chunk',
        model: body.model,
        choices: [
          {
            index: 0,
            delta: {
              tool_calls: [
                {
                  index: 0,
                  id: 'c_r4_sub',
                  type: 'function',
                  function: {
                    name: 'submit_review',
                    arguments: JSON.stringify({ kind: 'final', findings: [] }),
                  },
                },
              ],
            },
            finish_reason: null,
          },
        ],
      },
      {
        id: 'cmpl-r4b-t2',
        object: 'chat.completion.chunk',
        model: body.model,
        choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }],
        usage: {
          prompt_tokens: 900,
          prompt_cache_hit_tokens: 600,
          prompt_cache_miss_tokens: 300,
          completion_tokens: 30,
        },
      },
    ]);
  };

  const warnings: string[] = [];
  const asyncOutPath = join(workDir, 'async-cb-report.json');
  const report = await runEvalSuite({
    caseFilter: 'fp-05-style-only-rename-no-runtime-impact,fp-06-business-rule-no-prd-trap',
    env: baseEvalEnv,
    homeDir: workDir,
    format: 'json',
    outPath: asyncOutPath,
    fetchImpl: fastCleanFpFetch,
    onWarning: (w) => warnings.push(w),
    onCaseComplete: async () => {
      await Promise.resolve();
      throw new Error('async notify failed');
    },
  });

  // Drain microtasks & event loop turn to confirm zero unhandledRejection
  await sleep(25);
  assert.deepEqual(unhandledErrors, [], 'must not emit any unhandledRejection');
  assert.equal(report.cases.length, 2, 'must not duplicate case scores');
  assert.equal(report.cases[0]?.executionStatus, 'COMPLETED');
  assert.equal(report.cases[0]?.passed, true);
  assert.equal(report.cases[1]?.executionStatus, 'COMPLETED');
  assert.equal(report.cases[1]?.passed, true);
  assert.equal(warnings.length, 2);
  assert.match(warnings[0]!, /async notify failed/);
  assert.equal(existsSync(asyncOutPath), true);
  assert.equal(statSync(asyncOutPath).mode & 0o777, 0o600);
  assert.deepEqual(readdirSync(isolatedTmpRoot), []);
});

test('R4 P1-05-C: persistent chmod EPERM across both init and cleanup phases still executes rmSync and leaves zero temp directory residue', async (t) => {
  const workDir = createTempDir(t, 'eval-r4-perm-eperm-');
  const isolatedTmpRoot = createIsolatedShortTmpRoot(t);
  const baseEvalEnv = { DEEPSEEK_API_KEY: MOCK_API_KEY, KWCR_TMP_ROOT: isolatedTmpRoot };

  let chmodFailures = 0;
  const report = await runEvalSuite({
    caseFilter: 'fp-05-style-only-rename-no-runtime-impact,fp-06-business-rule-no-prd-trap',
    env: baseEvalEnv,
    homeDir: workDir,
    format: 'json',
    chmodImpl: () => {
      chmodFailures += 1;
      throw Object.assign(new Error('Persistent EPERM on chmod across init and cleanup'), {
        code: 'EPERM',
      });
    },
  });

  // Each of the 2 cases calls chmodImpl during init AND inside finally restoreWritableSkippingSymlinks -> >= 4 failures
  assert.ok(chmodFailures >= 4, `Expected >= 4 chmod EPERM failures across init + cleanup, got ${chmodFailures}`);
  assert.equal(report.cases.length, 2);
  assert.equal(report.cases[0]?.executionStatus, 'FAILED');
  assert.equal(report.cases[0]?.incomplete, true);
  assert.equal(report.cases[1]?.executionStatus, 'FAILED');
  assert.equal(report.cases[1]?.incomplete, true);
  assert.deepEqual(
    readdirSync(isolatedTmpRoot),
    [],
    'rmSync must still execute in its own try/catch even when chmod persistently throws EPERM',
  );
});

test('R3 P1-05-A: real child process executing dist/cli/index.js eval handles SIGINT mid-case-2 gracefully, persists aborted=true report with Case #1 cost, exits with code 4, and leaves zero /tmp residue', async (t) => {
  const workDir = createTempDir(t, 'eval-p105a-proc-');
  const isolatedTmpRoot = createIsolatedShortTmpRoot(t);

  // Materialize a 2-case directory (case 1: fp-05, case 2: fp-06)
  const customCasesDir = join(workDir, 'cases');
  mkdirSync(customCasesDir, { recursive: true, mode: 0o700 });
  const twoCases = loadEvalCases(
    undefined,
    'fp-05-style-only-rename-no-runtime-impact,fp-06-business-rule-no-prd-trap',
  );
  writeFileSync(join(customCasesDir, '01-fp05.json'), JSON.stringify(twoCases[0], null, 2), 'utf8');
  writeFileSync(join(customCasesDir, '02-fp06.json'), JSON.stringify(twoCases[1], null, 2), 'utf8');

  const reportJsonPath = join(workDir, 'sigint-eval-report.json');
  const case2StartedFlagPath = join(workDir, 'case2-started.flag');

  // Start a local HTTP mock server on 127.0.0.1:0 (and detect if current environment allows loopback TCP connect)
  const hangingResponses: ServerResponse[] = [];
  const mockHttpServer = createServer((req: IncomingMessage, res: ServerResponse) => {
    void (async () => {
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(Buffer.from(chunk));
      const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
        model: string;
        messages: Array<{ role: string; content?: string }>;
      };
      const userPrompt = String(body.messages.find((m) => m.role === 'user')?.content ?? '');
      const toolMsgs = body.messages.filter((m) => m.role === 'tool');
      const isCase1 = userPrompt.includes('src/logistics/shipping-eta.ts');

      if (!isCase1) {
        // Case #2: notify parent and hang waiting for SIGINT
        writeFileSync(case2StartedFlagPath, 'started', 'utf8');
        hangingResponses.push(res);
        req.once('close', () => {
          if (!res.destroyed) res.destroy();
        });
        return;
      }

      const sseEvents =
        toolMsgs.length === 0
          ? [
              {
                id: 'srv-c1-t1',
                object: 'chat.completion.chunk',
                model: body.model,
                choices: [
                  {
                    index: 0,
                    delta: {
                      tool_calls: [
                        {
                          index: 0,
                          id: 'c1_read',
                          type: 'function',
                          function: {
                            name: 'read_code',
                            arguments: JSON.stringify({
                              path: 'src/logistics/shipping-eta.ts',
                              side: 'new',
                              startLine: 1,
                              endLine: 30,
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
                id: 'srv-c1-t1',
                object: 'chat.completion.chunk',
                model: body.model,
                choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }],
                usage: {
                  prompt_tokens: 750,
                  prompt_cache_hit_tokens: 450,
                  prompt_cache_miss_tokens: 300,
                  completion_tokens: 40,
                },
              },
            ]
          : [
              {
                id: 'srv-c1-t2',
                object: 'chat.completion.chunk',
                model: body.model,
                choices: [
                  {
                    index: 0,
                    delta: {
                      tool_calls: [
                        {
                          index: 0,
                          id: 'c1_sub',
                          type: 'function',
                          function: {
                            name: 'submit_review',
                            arguments: JSON.stringify({ kind: 'final', findings: [] }),
                          },
                        },
                      ],
                    },
                    finish_reason: null,
                  },
                ],
              },
              {
                id: 'srv-c1-t2',
                object: 'chat.completion.chunk',
                model: body.model,
                choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }],
                usage: {
                  prompt_tokens: 950,
                  prompt_cache_hit_tokens: 650,
                  prompt_cache_miss_tokens: 300,
                  completion_tokens: 35,
                },
              },
            ];

      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
      for (const ev of sseEvents) {
        res.write(`data: ${JSON.stringify(ev)}\n\n`);
      }
      res.write('data: [DONE]\n\n');
      res.end();
    })().catch(() => {
      if (!res.destroyed) res.destroy();
    });
  });

  mockHttpServer.listen(0, '127.0.0.1');
  await once(mockHttpServer, 'listening');
  t.after(() => {
    for (const r of hangingResponses) {
      if (!r.destroyed) r.destroy();
    }
    mockHttpServer.closeAllConnections();
    mockHttpServer.close();
  });

  const port = (mockHttpServer.address() as AddressInfo).port;
  const mockBaseUrl = `http://127.0.0.1:${port}/v1`;

  const tcpLoopbackAllowed = await new Promise<boolean>((resolveProbe) => {
    const probe = createConnection({ host: '127.0.0.1', port });
    probe.once('connect', () => {
      probe.destroy();
      resolveProbe(true);
    });
    probe.once('error', (err: NodeJS.ErrnoException) => {
      probe.destroy();
      resolveProbe(err.code !== 'EPERM' && err.code !== 'EACCES');
    });
  });

  const distCli = resolve('dist/cli/index.js');
  const srcCli = resolve('src/cli/index.ts');
  const cliArgs: string[] = [];

  if (!tcpLoopbackAllowed) {
    // Restricted sandbox blocks TCP connect(): inject tiny ESM preload only for upstream HTTP fetch while still running the real CLI binary & OS SIGINT handler!
    const preloadPath = join(workDir, 'sandbox-upstream-mock.mjs');
    writeFileSync(
      preloadPath,
      [
        `import { writeFileSync } from 'node:fs';`,
        `const origFetch = globalThis.fetch;`,
        `const flagFile = ${JSON.stringify(case2StartedFlagPath)};`,
        `const targetPrefix = ${JSON.stringify(mockBaseUrl)};`,
        `function sse(events) {`,
        `  const body = events.map((e) => 'data: ' + JSON.stringify(e) + '\\n\\n').join('') + 'data: [DONE]\\n\\n';`,
        `  return new Response(body, { status: 200, headers: { 'content-type': 'text/event-stream' } });`,
        `}`,
        `globalThis.fetch = async (input, init) => {`,
        `  const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;`,
        `  if (!url.startsWith(targetPrefix)) return origFetch(input, init);`,
        `  const body = JSON.parse(String(init?.body ?? '{}'));`,
        `  const userPrompt = String(body.messages?.find((m) => m.role === 'user')?.content ?? '');`,
        `  const toolMsgs = (body.messages ?? []).filter((m) => m.role === 'tool');`,
        `  if (!userPrompt.includes('src/logistics/shipping-eta.ts')) {`,
        `    writeFileSync(flagFile, 'started', 'utf8');`,
        `    return await new Promise((_res, rej) => {`,
        `      if (init?.signal?.aborted) { rej(init.signal.reason ?? new Error('aborted')); return; }`,
        `      init?.signal?.addEventListener('abort', () => rej(init.signal.reason ?? new Error('aborted')), { once: true });`,
        `    });`,
        `  }`,
        `  if (toolMsgs.length === 0) {`,
        `    return sse([`,
        `      { id: 'c1-t1', object: 'chat.completion.chunk', model: body.model, choices: [{ index: 0, delta: { tool_calls: [{ index: 0, id: 'c1_r', type: 'function', function: { name: 'read_code', arguments: JSON.stringify({ path: 'src/logistics/shipping-eta.ts', side: 'new', startLine: 1, endLine: 30 }) } }] }, finish_reason: null }] },`,
        `      { id: 'c1-t1', object: 'chat.completion.chunk', model: body.model, choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }], usage: { prompt_tokens: 750, prompt_cache_hit_tokens: 450, prompt_cache_miss_tokens: 300, completion_tokens: 40 } }`,
        `    ]);`,
        `  }`,
        `  return sse([`,
        `    { id: 'c1-t2', object: 'chat.completion.chunk', model: body.model, choices: [{ index: 0, delta: { tool_calls: [{ index: 0, id: 'c1_s', type: 'function', function: { name: 'submit_review', arguments: JSON.stringify({ kind: 'final', findings: [] }) } }] }, finish_reason: null }] },`,
        `    { id: 'c1-t2', object: 'chat.completion.chunk', model: body.model, choices: [{ index: 0, delta: {}, finish_reason: 'tool_calls' }], usage: { prompt_tokens: 950, prompt_cache_hit_tokens: 650, prompt_cache_miss_tokens: 300, completion_tokens: 35 } }`,
        `  ]);`,
        `};`,
      ].join('\n'),
      'utf8',
    );
    cliArgs.push('--import', preloadPath);
  }

  if (existsSync(distCli)) {
    cliArgs.push(distCli);
  } else {
    cliArgs.push('--import', 'tsx', srcCli);
  }

  cliArgs.push(
    'eval',
    '--cases',
    customCasesDir,
    '--out',
    reportJsonPath,
    '--format',
    'json',
    '--base-url',
    mockBaseUrl,
  );

  const child = spawn(process.execPath, cliArgs, {
    env: {
      PATH: process.env.PATH ?? '/usr/bin:/bin',
      LANG: 'C.UTF-8',
      HOME: workDir,
      KWCR_TMP_ROOT: isolatedTmpRoot,
      DEEPSEEK_API_KEY: MOCK_API_KEY,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  const stderrChunks: Buffer[] = [];
  child.stderr?.on('data', (chunk: Buffer | string) => {
    stderrChunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  });

  // Wait until Case #2 actually starts its upstream request
  const deadline = Date.now() + 15_000;
  while (!existsSync(case2StartedFlagPath)) {
    if (child.exitCode !== null || child.signalCode !== null) {
      throw new Error(
        `Child exited prematurely before Case #2 started (code=${child.exitCode}, sig=${child.signalCode}): ${Buffer.concat(stderrChunks).toString('utf8')}`,
      );
    }
    if (Date.now() > deadline) {
      child.kill('SIGKILL');
      throw new Error('Timed out waiting for Case #2 to start in child CLI process');
    }
    await sleep(25);
  }

  // Send real SIGINT to the child CLI process
  child.kill('SIGINT');

  const [exitCode, exitSignal] = (await once(child, 'close')) as [
    number | null,
    NodeJS.Signals | null,
  ];

  assert.equal(exitSignal, null, 'Child must handle SIGINT gracefully without raw signal termination');
  assert.equal(exitCode, EXIT_CODES.canceled, `Expected exit code 4 (canceled), got ${exitCode}`);

  assert.equal(existsSync(reportJsonPath), true, 'Final --out report must be flushed before exit');
  assert.equal(statSync(reportJsonPath).mode & 0o777, 0o600);

  const finalReport = JSON.parse(readFileSync(reportJsonPath, 'utf8')) as {
    aborted: boolean;
    summary: { totalCostUsd: number; incompleteCases: number; passedCases: number };
    cases: Array<{
      caseId: string;
      executionStatus: string;
      passed: boolean;
      incomplete: boolean;
      totalTokens: number;
      estimatedCostUsd: number;
    }>;
  };

  assert.equal(finalReport.aborted, true);
  assert.equal(finalReport.cases.length, 2);
  assert.equal(finalReport.cases[0]?.executionStatus, 'COMPLETED');
  assert.equal(finalReport.cases[0]?.passed, true);
  assert.ok((finalReport.cases[0]?.totalTokens ?? 0) > 0);
  assert.ok((finalReport.cases[0]?.estimatedCostUsd ?? 0) > 0);
  assert.equal(finalReport.cases[1]?.executionStatus, 'CANCELED');
  assert.equal(finalReport.cases[1]?.incomplete, true);
  assert.equal(finalReport.cases[1]?.passed, false);
  assert.ok(finalReport.summary.totalCostUsd > 0);
  assert.equal(finalReport.summary.incompleteCases, 1);

  assert.deepEqual(
    readdirSync(isolatedTmpRoot),
    [],
    'Zero kwcr-eval-* or kwcr-chk-* directories may leak inside isolatedTmpRoot after SIGINT cancellation',
  );
});
