import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { createConnection, type AddressInfo } from 'node:net';
import { join } from 'node:path';
import { duplexPair, type Duplex } from 'node:stream';
import { test, type TestContext } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import {
  type BudgetPolicy,
  EXIT_CODES,
  GatewayRequestReceiptSchema,
  matchesGatewayReceipt,
  type ReviewNotificationEvent,
  type UsageLedger,
  type VerifiedFinding,
} from '../../src/contracts/index.js';
import { runCli } from '../../src/cli/index.js';
import { formatDoctorReport, runDoctor } from '../../src/doctor/index.js';
import { startGateway } from '../../src/gateway/index.js';
import { FeishuAggregator, loadAccountMap, loadProjectRoutes } from '../../src/publisher/feishu-aggregator/index.js';
import {
  canonicalizeAndEstimateMessages,
  createUdsFetch,
  loadPriceTable,
  normalizeToolSchema,
  type ReviewMessage,
  type ReviewToolDef,
  runP0SkepticChecks,
  runReviewLoop,
  stripPriorTurnReasoningContent,
} from '../../src/review/engine/index.js';
import { migrate, openDb, StorageRepository } from '../../src/storage/index.js';

const OFF_PEAK_TIME = new Date('2026-12-26T12:00:00.000Z'); // Saturday 20:00 CST -> off_peak
const PRICE_TABLE = loadPriceTable('config/price-table.json');

function defaultBudget(overrides: Partial<BudgetPolicy> = {}): BudgetPolicy {
  return {
    maxRequests: 12,
    maxToolCalls: 20,
    maxInputTokens: 200_000,
    maxOutputTokens: 32_000,
    maxWallClockMs: 10_000,
    maxCostUsd: 5,
    softContextTokens: 8_000,
    hardContextTokens: 16_000,
    maxApiRetries: 2,
    reserveFinalRequests: 1,
    reserveFinalInputTokens: 1_000,
    reserveFinalOutputTokens: 1_000,
    firstByteTimeoutMs: 3_000,
    streamIdleTimeoutMs: 3_000,
    ...overrides,
  };
}

interface CapturedUpstreamRequest {
  headers: IncomingMessage['headers'];
  body: {
    model: string;
    messages: ReviewMessage[];
    tools?: unknown[];
    stream?: boolean;
    max_tokens?: number;
    [key: string]: unknown;
  };
}

type UpstreamResponder = (
  reqInfo: CapturedUpstreamRequest,
  index: number,
  res: ServerResponse,
  rawReq: IncomingMessage,
) => void | Promise<void>;

function writeSseChunks(res: ServerResponse, events: unknown[], includeDone = true): void {
  res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
  for (const ev of events) {
    res.write(`data: ${typeof ev === 'string' ? ev : JSON.stringify(ev)}\n\n`);
  }
  if (includeDone) {
    res.write('data: [DONE]\n\n');
  }
  res.end();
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

let cachedNativeConnectAllowed: boolean | undefined;
async function canConnectUdsSocket(socketPath: string): Promise<boolean> {
  if (cachedNativeConnectAllowed !== undefined) return cachedNativeConnectAllowed;
  cachedNativeConnectAllowed = await new Promise<boolean>((resolveProbe) => {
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
  return cachedNativeConnectAllowed;
}

async function setupHarness(
  t: TestContext,
  options: {
    responder: UpstreamResponder;
    dailyBudgetUsd?: number;
    dailyBudgetAction?: 'pause_all' | 'p0_risk_only';
    clock?: () => Date;
    onDailyBudgetWarn?: (day: string, totalUsd: number) => void;
  },
) {
  const dir = mkdtempSync('/tmp/kwcr-');
  chmodSync(dir, 0o700);

  const gatewaySocket = join(dir, 'g.sock');
  const adminSocket = join(dir, 'a.sock');
  const receiptDir = join(dir, 'r');
  const dbPath = join(dir, 's.db');
  const adminToken = 'mock-admin-token-001';
  const apiKey = 'mock-upstream-key-secret';

  const captured: CapturedUpstreamRequest[] = [];
  const upstreamServer = createServer((req, res) => {
    void (async () => {
      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        chunks.push(Buffer.from(chunk));
      }
      const parsedBody = chunks.length > 0 ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
      const info: CapturedUpstreamRequest = { headers: req.headers, body: parsedBody };
      const idx = captured.length;
      captured.push(info);
      await options.responder(info, idx, res, req);
    })().catch(() => {
      if (!res.destroyed) res.destroy();
    });
  });

  await new Promise<void>((resolveListen) => upstreamServer.listen(0, '127.0.0.1', resolveListen));
  const port = (upstreamServer.address() as AddressInfo).port;

  const db = openDb(dbPath);
  migrate(db);
  const repository = new StorageRepository(db);

  let useNativeSockets = true;
  const upstreamTransport: typeof fetch = async (input, init) => {
    if (useNativeSockets) return fetch(input, init);
    return createUdsFetch(gatewaySocket, {
      createConnection: () => connectInMemory(upstreamServer),
    })(input, init);
  };

  const gateway = await startGateway({
    gatewaySocket,
    adminSocket,
    adminToken,
    apiKey,
    baseUrl: `http://127.0.0.1:${port}/v1`,
    receiptDir,
    repository,
    priceTable: PRICE_TABLE,
    dailyBudgetUsd: options.dailyBudgetUsd ?? 10,
    dailyBudgetAction: options.dailyBudgetAction ?? 'pause_all',
    clock: options.clock ?? (() => OFF_PEAK_TIME),
    onDailyBudgetWarn: options.onDailyBudgetWarn,
    fetch: upstreamTransport,
  });

  useNativeSockets = await canConnectUdsSocket(adminSocket);

  t.after(async () => {
    await gateway.close();
    upstreamServer.closeAllConnections();
    await new Promise<void>((r) => upstreamServer.close(() => r()));
    db.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const adminFetch = useNativeSockets
    ? createUdsFetch(adminSocket)
    : createUdsFetch(adminSocket, { createConnection: () => connectInMemory(gateway.adminServer) });
  const businessFetch = useNativeSockets
    ? createUdsFetch(gatewaySocket)
    : createUdsFetch(gatewaySocket, { createConnection: () => connectInMemory(gateway.businessServer) });

  async function registerLease(params: {
    runId?: string;
    attemptId?: string;
    fencingToken?: number;
    budget?: BudgetPolicy;
    isP0RiskFile?: boolean;
  } = {}) {
    const payload = {
      runId: params.runId ?? 'run_1',
      attemptId: params.attemptId ?? 'att_1',
      fencingToken: params.fencingToken ?? 1,
      budget: params.budget ?? defaultBudget(),
      ...(params.isP0RiskFile !== undefined ? { isP0RiskFile: params.isP0RiskFile } : {}),
    };
    const res = await adminFetch('http://kwcr-gateway.local/admin/leases/register', {
      method: 'POST',
      headers: {
        authorization: `Bearer ${adminToken}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify(payload),
    });
    const body = (await res.json()) as { taskToken: string; expiresAt: string; error?: string };
    return { status: res.status, ...body, ...payload };
  }

  return {
    dir,
    db,
    dbPath,
    repository,
    gatewaySocket,
    adminSocket,
    receiptDir,
    adminToken,
    apiKey,
    captured,
    adminFetch,
    businessFetch,
    registerLease,
  };
}

function basicTools(log: string[] = []): ReviewToolDef[] {
  return [
    {
      name: 'get_diff',
      description: 'Read diff',
      parameters: { type: 'object', properties: { rangeId: { type: 'string' } } },
      execute: (args) => {
        log.push(`get_diff:${JSON.stringify(args)}`);
        return { ok: true, diff: '@@ -1 +1 @@\n-old\n+new', evidenceId: `ev_${log.length}` };
      },
    },
    {
      name: 'read_code',
      description: 'Read code slice',
      parameters: { type: 'object', properties: { path: { type: 'string' } } },
      execute: (args) => {
        log.push(`read_code:${JSON.stringify(args)}`);
        return { ok: true, content: 'const x = 1;', evidenceId: `ev_${log.length}` };
      },
    },
    {
      name: 'search_code',
      description: 'Search snapshot',
      parameters: { type: 'object', properties: { query: { type: 'string' } } },
      execute: (args) => {
        log.push(`search_code:${JSON.stringify(args)}`);
        return { ok: true, matches: ['src/a.ts:1'], evidenceId: `ev_${log.length}` };
      },
    },
    { name: 'submit_review', description: 'Finalize review' },
  ];
}

// 1. 03 §3.2 Case 1: 5+ turns intra-turn reasoning_content byte-for-byte preservation + cross-turn stripping
test('5+ intra-turn reasoning_content preserved byte-for-byte and stripped across completed user turns', async (t) => {
  const reasoningSamples = [
    'Turn-1 reasoning:\n  alpha βγ \t [exact-bytes-1]  ',
    'Turn-2 reasoning:\n\n  step 2 {"check": true} ',
    'Turn-3 reasoning:   leading & trailing spaces   ',
    'Turn-4 reasoning: multi-chunk-A | multi-chunk-B',
    'Turn-5 reasoning before plain text stop',
    'Turn-6 reasoning in new user turn after nudge',
  ];

  const harness = await setupHarness(t, {
    responder: (_req, idx, res) => {
      if (idx < 4) {
        const reason = reasoningSamples[idx];
        const mid = Math.floor(reason.length / 2);
        writeSseChunks(res, [
          { choices: [{ index: 0, delta: { role: 'assistant', reasoning_content: reason.slice(0, mid) } }] },
          {
            choices: [
              {
                index: 0,
                delta: {
                  reasoning_content: reason.slice(mid),
                  tool_calls: [
                    {
                      index: 0,
                      id: `call_${idx + 1}`,
                      type: 'function',
                      function: { name: 'read_code', arguments: JSON.stringify({ path: `f${idx}.ts` }) },
                    },
                  ],
                },
                finish_reason: 'tool_calls',
              },
            ],
            usage: { prompt_tokens: 100 + idx * 20, completion_tokens: 20 },
          },
        ]);
        return;
      }
      if (idx === 4) {
        // Turn 5: emits plain text without submit_review -> triggers user nudge (new user turn!)
        writeSseChunks(res, [
          {
            choices: [
              {
                index: 0,
                delta: { reasoning_content: reasoningSamples[4], content: 'Let me summarize without tool...' },
                finish_reason: 'stop',
              },
            ],
            usage: { prompt_tokens: 200, completion_tokens: 15 },
          },
        ]);
        return;
      }
      // Turn 6: exclusive submit_review
      writeSseChunks(res, [
        {
          choices: [
            {
              index: 0,
              delta: {
                reasoning_content: reasoningSamples[5],
                tool_calls: [
                  {
                    index: 0,
                    id: 'call_submit_6',
                    type: 'function',
                    function: {
                      name: 'submit_review',
                      arguments: JSON.stringify({ findings: [], limitations: [] }),
                    },
                  },
                ],
              },
              finish_reason: 'tool_calls',
            },
          ],
          usage: { prompt_tokens: 250, completion_tokens: 25 },
        },
      ]);
    },
  });

  const lease = await harness.registerLease();
  assert.equal(lease.status, 200);

  const result = await runReviewLoop({
    gatewaySocket: harness.gatewaySocket,
    fetch: harness.businessFetch,
    taskToken: lease.taskToken,
    messages: [
      { role: 'system', content: 'Review system prompt' },
      { role: 'user', content: 'Review MR #1' },
    ],
    tools: basicTools(),
    budget: defaultBudget(),
    priceTable: PRICE_TABLE,
  });

  assert.equal(result.executionStatus, 'completed');
  assert.equal(harness.captured.length, 6);

  // Request #5 (idx 4) is still inside the first user turn: all 4 prior assistant messages MUST retain exact reasoning_content.
  const req5Assistants = harness.captured[4].body.messages.filter((m) => m.role === 'assistant');
  assert.equal(req5Assistants.length, 4);
  for (let i = 0; i < 4; i++) {
    assert.equal(req5Assistants[i].reasoning_content, reasoningSamples[i]);
  }

  // Request #6 (idx 5) occurs AFTER a new user correction message: all prior turn assistant messages MUST have reasoning_content stripped!
  const req6Assistants = harness.captured[5].body.messages.filter((m) => m.role === 'assistant');
  assert.equal(req6Assistants.length, 5);
  for (const msg of req6Assistants) {
    assert.equal(msg.reasoning_content, undefined);
  }

  // Direct unit check on stripPriorTurnReasoningContent as well
  const directStripped = stripPriorTurnReasoningContent([
    { role: 'user', content: 'u1' },
    { role: 'assistant', content: 'a1', reasoning_content: 'old_r' },
    { role: 'user', content: 'u2' },
    { role: 'assistant', content: '', reasoning_content: 'current_r', tool_calls: [{ id: '1', type: 'function', function: { name: 'get_diff', arguments: '{}' } }] },
  ]);
  assert.equal(directStripped[1].reasoning_content, undefined);
  assert.equal(directStripped[3].reasoning_content, 'current_r');
});

// 2. 03 §3.2 Case 2: PM-090 normalizeToolSchema deep-clones readonly getters and fills required/properties
test('PM-090 normalizeToolSchema deep-clones readonly getter objects and recursively populates required and properties', async (t) => {
  const innerLeaf = {};
  Object.defineProperty(innerLeaf, 'type', {
    get: () => ['object', 'null'],
    enumerable: true,
  });
  Object.freeze(innerLeaf);

  const readonlySchema: Record<string, unknown> = {};
  Object.defineProperty(readonlySchema, 'type', {
    get: () => 'object',
    enumerable: true,
  });
  Object.defineProperty(readonlySchema, 'properties', {
    get: () => Object.freeze({ filter: innerLeaf }),
    enumerable: true,
  });
  Object.freeze(readonlySchema);

  const normalized = normalizeToolSchema(readonlySchema) as {
    type: string;
    required: unknown[];
    properties: { filter: { properties: Record<string, unknown>; required: unknown[] } };
  };
  assert.deepEqual(normalized.required, []);
  assert.deepEqual(normalized.properties.filter.properties, {});
  assert.deepEqual(normalized.properties.filter.required, []);
  // Original frozen object remains untouched without required property
  assert.equal('required' in readonlySchema, false);

  const harness = await setupHarness(t, {
    responder: (_req, _idx, res) => {
      writeSseChunks(res, [
        {
          choices: [
            {
              index: 0,
              delta: {
                tool_calls: [
                  {
                    index: 0,
                    id: 'submit_1',
                    type: 'function',
                    function: { name: 'submit_review', arguments: '{"findings":[]}' },
                  },
                ],
              },
              finish_reason: 'tool_calls',
            },
          ],
          usage: { prompt_tokens: 50, completion_tokens: 10 },
        },
      ]);
    },
  });
  const lease = await harness.registerLease();
  const res = await runReviewLoop({
    gatewaySocket: harness.gatewaySocket,
    fetch: harness.businessFetch,
    taskToken: lease.taskToken,
    messages: [{ role: 'user', content: 'check' }],
    tools: [
      { name: 'search_code', parameters: readonlySchema, execute: () => ({ ok: true }) },
      { name: 'submit_review' },
    ],
    budget: defaultBudget(),
    priceTable: PRICE_TABLE,
  });
  assert.equal(res.executionStatus, 'completed');
  const sentSearchTool = (harness.captured[0].body.tools as { function: { name: string; parameters: unknown } }[]).find(
    (item) => item.function.name === 'search_code',
  );
  assert.deepEqual(sentSearchTool?.function.parameters, normalized);
});

// 3. 03 §3.2 Case 3: PM-316 valid empty content + tool_calls kept vs corrupted empty shell assistant dropped
test('PM-316 preserves valid empty content assistant with tool_calls and drops corrupted empty assistant shells', async (t) => {
  const harness = await setupHarness(t, {
    responder: (_req, _idx, res) => {
      writeSseChunks(res, [
        {
          choices: [
            {
              index: 0,
              delta: {
                tool_calls: [
                  {
                    index: 0,
                    id: 'submit_clean',
                    type: 'function',
                    function: { name: 'submit_review', arguments: '{"findings":[]}' },
                  },
                ],
              },
              finish_reason: 'tool_calls',
            },
          ],
          usage: { prompt_tokens: 80, completion_tokens: 12 },
        },
      ]);
    },
  });

  const lease = await harness.registerLease();
  const result = await runReviewLoop({
    gatewaySocket: harness.gatewaySocket,
    fetch: harness.businessFetch,
    taskToken: lease.taskToken,
    messages: [
      { role: 'system', content: 'sys' },
      { role: 'user', content: 'start' },
      // Corrupted shell 1: empty content, no tool_calls (even with reasoning_content)
      { role: 'assistant', content: '', reasoning_content: 'orphan thinking' },
      // Corrupted shell 2: whitespace content, empty tool_calls array
      { role: 'assistant', content: '   ', tool_calls: [] },
      // Valid empty content "" with valid tool_calls
      {
        role: 'assistant',
        content: '',
        tool_calls: [{ id: 'valid_tc_1', type: 'function', function: { name: 'get_diff', arguments: '{}' } }],
      },
      { role: 'tool', tool_call_id: 'valid_tc_1', content: '{"ok":true}' },
    ],
    tools: basicTools(),
    budget: defaultBudget(),
    priceTable: PRICE_TABLE,
  });

  assert.equal(result.executionStatus, 'completed');
  assert.equal(result.protocolRepairCount, 2);
  const sentMessages = harness.captured[0].body.messages;
  assert.equal(sentMessages.length, 4);
  assert.equal(sentMessages[2].role, 'assistant');
  assert.equal(sentMessages[2].content, '');
  assert.equal(sentMessages[2].tool_calls?.[0].id, 'valid_tc_1');
});

// 4. 03 §3.2 Case 4: Parallel out-of-order tool_calls merged by index + malformed JSON -> INVALID_TOOL_ARGUMENTS + single-chunk finish_reason+usage+[DONE] + thinking-only/plain-text single nudge degradation
test('parallel out-of-order tool_calls, malformed JSON recovery, single-chunk finish+usage+[DONE], and 1-nudge degradation', async (t) => {
  const executedLog: string[] = [];
  const harness = await setupHarness(t, {
    responder: (_req, idx, res) => {
      if (idx === 0) {
        // Out-of-order tool_calls across index 2 (broken JSON), index 0, index 1; final single chunk carries finish_reason + usage + [DONE]
        res.writeHead(200, { 'content-type': 'text/event-stream' });
        res.write(
          `data: ${JSON.stringify({
            choices: [{ index: 0, delta: { tool_calls: [{ index: 2, id: 'tc_bad', type: 'function', function: { name: 'read_code', arguments: '{"path":"unclosed' } }] } }],
          })}\n\n`,
        );
        res.write(
          `data: ${JSON.stringify({
            choices: [{ index: 0, delta: { tool_calls: [{ index: 0, id: 'tc_0', type: 'function', function: { name: 'get_diff', arguments: '{"ran' } }] } }],
          })}\n\n`,
        );
        res.write(
          `data: ${JSON.stringify({
            choices: [{ index: 0, delta: { tool_calls: [{ index: 1, id: 'tc_1', type: 'function', function: { name: 'search_code', arguments: '{"query":"auth"}' } }] } }],
          })}\n\n`,
        );
        // Final write sends BOTH the finishing chunk with usage AND [DONE] in one single socket write!
        const finalChunk = JSON.stringify({
          choices: [
            {
              index: 0,
              delta: { tool_calls: [{ index: 0, function: { arguments: 'geId":"r1"}' } }] },
              finish_reason: 'tool_calls',
            },
          ],
          usage: { prompt_tokens: 120, completion_tokens: 30 },
        });
        res.end(`data: ${finalChunk}\n\ndata: [DONE]\n\n`);
        return;
      }
      if (idx === 1) {
        writeSseChunks(res, [
          {
            choices: [
              {
                index: 0,
                delta: {
                  tool_calls: [
                    {
                      index: 0,
                      id: 'tc_submit',
                      type: 'function',
                      function: { name: 'submit_review', arguments: '{"findings":[]}' },
                    },
                  ],
                },
                finish_reason: 'tool_calls',
              },
            ],
            usage: { prompt_tokens: 180, completion_tokens: 12 },
          },
        ]);
        return;
      }
      // Subsequent requests for sub-case B (thinking-only -> 1 correction nudge -> plain-text -> degrade)
      if (idx === 2) {
        writeSseChunks(res, [
          {
            choices: [{ index: 0, delta: { reasoning_content: 'Thinking without output...' }, finish_reason: 'stop' }],
            usage: { prompt_tokens: 60, completion_tokens: 20 },
          },
        ]);
        return;
      }
      writeSseChunks(res, [
        {
          choices: [{ index: 0, delta: { content: 'Plain text still without submit_review' }, finish_reason: 'stop' }],
          usage: { prompt_tokens: 90, completion_tokens: 10 },
        },
      ]);
    },
  });

  const lease1 = await harness.registerLease({ runId: 'run_parallel' });
  const res1 = await runReviewLoop({
    gatewaySocket: harness.gatewaySocket,
    fetch: harness.businessFetch,
    taskToken: lease1.taskToken,
    messages: [{ role: 'user', content: 'review parallel' }],
    tools: basicTools(executedLog),
    budget: defaultBudget(),
    priceTable: PRICE_TABLE,
  });

  assert.equal(res1.executionStatus, 'completed');
  // Sorted order execution: index 0 (get_diff) then index 1 (search_code)
  assert.deepEqual(executedLog, ['get_diff:{"rangeId":"r1"}', 'search_code:{"query":"auth"}']);

  // Verify index 2 received structured INVALID_TOOL_ARGUMENTS
  const secondReqTools = harness.captured[1].body.messages.filter((m) => m.role === 'tool');
  assert.equal(secondReqTools.length, 3);
  assert.equal(secondReqTools[2].tool_call_id, 'tc_bad');
  const badPayload = JSON.parse(secondReqTools[2].content!);
  assert.equal(badPayload.ok, false);
  assert.equal(badPayload.error.code, 'INVALID_TOOL_ARGUMENTS');
  assert.equal(badPayload.error.retryable, true);

  // Sub-case B: Thinking-only turn -> at most 1 correction user message -> plain-text turn -> partial degradation
  const lease2 = await harness.registerLease({ runId: 'run_nudge' });
  const res2 = await runReviewLoop({
    gatewaySocket: harness.gatewaySocket,
    fetch: harness.businessFetch,
    taskToken: lease2.taskToken,
    messages: [{ role: 'user', content: 'review without tools' }],
    tools: basicTools(),
    budget: defaultBudget(),
    priceTable: PRICE_TABLE,
  });
  assert.equal(res2.executionStatus, 'partial');
  assert.equal(res2.terminationReason, 'missing_submit_review');
  assert.equal(res2.usage.cumulativeUsage.requestCount, 2);
});

// 5. 03 §3.2 Case 5: PM-413 dual-caliber raw 4-tuple zero double-deduction, failed/unknown billing accounting, throttle & stagnation
test('PM-413 dual-caliber UsageLedger zero double-deduction, failed/unknown billing, waterline throttle and stagnation', async (t) => {
  const harness = await setupHarness(t, {
    responder: (_req, idx, res) => {
      if (idx === 0) {
        // Request 1: cache split known (1000 = 800 hit + 200 miss, output 100), crosses softContextTokens (900)
        writeSseChunks(res, [
          {
            choices: [
              {
                index: 0,
                delta: {
                  tool_calls: [{ index: 0, id: 'u_1', type: 'function', function: { name: 'get_diff', arguments: '{}' } }],
                },
                finish_reason: 'tool_calls',
              },
            ],
            usage: {
              prompt_tokens: 1_000,
              prompt_cache_hit_tokens: 800,
              prompt_cache_miss_tokens: 200,
              completion_tokens: 100,
            },
          },
        ]);
        return;
      }
      if (idx === 1) {
        // Request 2: rate limited 429 -> triggers bounded retry & counts in failedOrCanceledRequests + unknownBillingRequests
        res.writeHead(429, { 'content-type': 'application/json', 'retry-after': '0.01' });
        res.end(JSON.stringify({ error: 'rate_limited' }));
        return;
      }
      // Request 3 (retry of turn 2): 1500 = 1200 hit + 300 miss, output 50 -> submit_review
      writeSseChunks(res, [
        {
          choices: [
            {
              index: 0,
              delta: {
                tool_calls: [
                  { index: 0, id: 'u_2', type: 'function', function: { name: 'submit_review', arguments: '{"findings":[]}' } },
                ],
              },
              finish_reason: 'tool_calls',
            },
          ],
          usage: {
            prompt_tokens: 1_500,
            prompt_cache_hit_tokens: 1_200,
            prompt_cache_miss_tokens: 300,
            completion_tokens: 50,
          },
        },
      ]);
    },
  });

  const sysPrompt = 'Immutable system prompt for KV cache';
  const lease = await harness.registerLease({
    runId: 'run_ledger',
    budget: defaultBudget({ softContextTokens: 900, hardContextTokens: 1_400, maxApiRetries: 2 }),
  });

  const result = await runReviewLoop({
    gatewaySocket: harness.gatewaySocket,
    fetch: harness.businessFetch,
    taskToken: lease.taskToken,
    messages: [
      { role: 'system', content: sysPrompt },
      { role: 'user', content: 'audit billing' },
    ],
    tools: basicTools(),
    budget: defaultBudget({ softContextTokens: 900, hardContextTokens: 1_400, maxApiRetries: 2 }),
    priceTable: PRICE_TABLE,
    retryBaseDelayMs: 10,
  });

  assert.equal(result.executionStatus, 'completed');
  // Dual-caliber check: lastContextTokens is ONLY the last successful promptTokens (1500), NOT 2500
  assert.equal(result.usage.lastContextTokens, 1_500);
  assert.equal(result.usage.cumulativeUsage.requestCount, 3);
  assert.equal(result.usage.cumulativeUsage.failedOrCanceledRequests, 1);
  assert.equal(result.usage.cumulativeUsage.unknownBillingRequests, 1);
  assert.equal(result.usage.cumulativeUsage.hasUnreconciledCost, true);
  assert.equal(result.usage.cumulativeUsage.promptTokensTotal, 2_500);
  assert.equal(result.usage.cumulativeUsage.cacheHitTokensTotal, 2_000);
  assert.equal(result.usage.cumulativeUsage.cacheMissTokensTotal, 500);
  assert.equal(result.usage.cumulativeUsage.completionTokensTotal, 150);

  // Off-peak exact cost without double deduction:
  // Hit: 2000 * 0.003 / 1e6 = 0.000006
  // Miss: 500 * 0.15 / 1e6 = 0.000075
  // Out: 150 * 0.60 / 1e6 = 0.000090
  // Sum = 0.000171 USD
  const expectedUsd = (2_000 * 0.003 + 500 * 0.15 + 150 * 0.6) / 1_000_000;
  assert.ok(Math.abs(result.usage.cumulativeUsage.estimatedCostUsd - expectedUsd) < 1e-12);

  // Context throttle injected ONLY into tool response, system prefix untouched
  assert.equal(harness.captured[1].body.messages[0].content, sysPrompt);
  const turn1ToolMsg = JSON.parse(
    harness.captured[1].body.messages.find((m) => m.role === 'tool')!.content!,
  );
  assert.equal(turn1ToolMsg._runtime.budgetLevel, 'conserve');

  // Stagnation test: 3 identical tool calls without new evidence -> warning on turn 3 -> partial stagnation_detected on turn 4
  let stagTurn = 0;
  const stagHarness = await setupHarness(t, {
    responder: (_req, _idx, res) => {
      stagTurn += 1;
      writeSseChunks(res, [
        {
          choices: [
            {
              index: 0,
              delta: {
                tool_calls: [
                  {
                    index: 0,
                    id: `stag_${stagTurn}`,
                    type: 'function',
                    function: { name: 'read_code', arguments: '{"path":"same.ts"}' },
                  },
                ],
              },
              finish_reason: 'tool_calls',
            },
          ],
          usage: { prompt_tokens: 100, completion_tokens: 10 },
        },
      ]);
    },
  });
  const stagLease = await stagHarness.registerLease({ runId: 'run_stag' });
  const stagResult = await runReviewLoop({
    gatewaySocket: stagHarness.gatewaySocket,
    fetch: stagHarness.businessFetch,
    taskToken: stagLease.taskToken,
    messages: [{ role: 'user', content: 'loop forever' }],
    tools: [
      {
        name: 'read_code',
        execute: () => ({ ok: true, content: 'unchanged', hasNewEvidence: false }),
      },
      { name: 'submit_review' },
    ],
    budget: defaultBudget(),
    priceTable: PRICE_TABLE,
  });
  assert.equal(stagResult.executionStatus, 'partial');
  assert.equal(stagResult.terminationReason, 'stagnation_detected');
  assert.equal(stagHarness.captured.length, 4);
  const thirdToolReply = JSON.parse(
    stagHarness.captured[3].body.messages.filter((m) => m.role === 'tool').at(-1)!.content!,
  );
  assert.match(String(thirdToolReply._runtime?.warning), /Repeated identical tool calls/);
});

// 6. 03 §3.2 Case 6: PM-480/512 3-stage timeouts + heartbeat + AbortSignal + >32,000 tokens no blind retry
test('PM-480/512 firstByte/streamIdle/wallClock timeouts, heartbeat callback, AbortSignal, and >32k no-retry guard', async (t) => {
  let mode: 'first_byte' | 'stream_idle' | 'wall_clock' | 'abort' | 'large_429' = 'first_byte';
  const abortTrigger = new AbortController();

  const harness = await setupHarness(t, {
    responder: async (_req, _idx, res) => {
      if (mode === 'first_byte') {
        await sleep(300);
        if (!res.destroyed) res.end();
        return;
      }
      if (mode === 'stream_idle') {
        res.writeHead(200, { 'content-type': 'text/event-stream' });
        res.write(`data: ${JSON.stringify({ choices: [{ index: 0, delta: { content: 'start' } }] })}\n\n`);
        await sleep(350);
        if (!res.destroyed) res.end();
        return;
      }
      if (mode === 'wall_clock') {
        res.writeHead(200, { 'content-type': 'text/event-stream' });
        for (let i = 0; i < 10; i++) {
          if (res.destroyed) return;
          res.write(`data: ${JSON.stringify({ choices: [{ index: 0, delta: { content: 'tick ' } }] })}\n\n`);
          await sleep(35);
        }
        return;
      }
      if (mode === 'abort') {
        res.writeHead(200, { 'content-type': 'text/event-stream' });
        res.write(`data: ${JSON.stringify({ choices: [{ index: 0, delta: { content: 'chunk1' } }] })}\n\n`);
        setTimeout(() => abortTrigger.abort(), 25);
        await sleep(300);
        return;
      }
      // large_429
      res.writeHead(429, { 'content-type': 'application/json', 'retry-after': '0.01' });
      res.end(JSON.stringify({ error: 'rate_limited' }));
    },
  });

  // (a) firstByteTimeoutMs
  mode = 'first_byte';
  const l1 = await harness.registerLease({
    runId: 'run_t1',
    budget: defaultBudget({ firstByteTimeoutMs: 60, streamIdleTimeoutMs: 500, maxWallClockMs: 1_000 }),
  });
  const r1 = await runReviewLoop({
    gatewaySocket: harness.gatewaySocket,
    fetch: harness.businessFetch,
    taskToken: l1.taskToken,
    messages: [{ role: 'user', content: 'hi' }],
    tools: basicTools(),
    budget: defaultBudget({ firstByteTimeoutMs: 60, streamIdleTimeoutMs: 500, maxWallClockMs: 1_000 }),
    priceTable: PRICE_TABLE,
  });
  assert.equal(r1.terminationReason, 'first_byte_timeout');
  assert.equal(r1.usage.cumulativeUsage.failedOrCanceledRequests, 1);

  // (b) streamIdleTimeoutMs + onHeartbeat
  mode = 'stream_idle';
  const heartbeats: string[] = [];
  const l2 = await harness.registerLease({
    runId: 'run_t2',
    budget: defaultBudget({ firstByteTimeoutMs: 500, streamIdleTimeoutMs: 90, maxWallClockMs: 1_000 }),
  });
  const r2 = await runReviewLoop({
    gatewaySocket: harness.gatewaySocket,
    fetch: harness.businessFetch,
    taskToken: l2.taskToken,
    messages: [{ role: 'user', content: 'hi' }],
    tools: basicTools(),
    budget: defaultBudget({ firstByteTimeoutMs: 500, streamIdleTimeoutMs: 90, maxWallClockMs: 1_000 }),
    priceTable: PRICE_TABLE,
    heartbeatIntervalMs: 25,
    onHeartbeat: (hb) => heartbeats.push(hb.phase),
  });
  assert.equal(r2.terminationReason, 'stream_idle_timeout');
  assert.ok(heartbeats.length >= 1);

  // (c) maxWallClockMs
  mode = 'wall_clock';
  const l3 = await harness.registerLease({
    runId: 'run_t3',
    budget: defaultBudget({ firstByteTimeoutMs: 500, streamIdleTimeoutMs: 500, maxWallClockMs: 110 }),
  });
  const r3 = await runReviewLoop({
    gatewaySocket: harness.gatewaySocket,
    fetch: harness.businessFetch,
    taskToken: l3.taskToken,
    messages: [{ role: 'user', content: 'hi' }],
    tools: basicTools(),
    budget: defaultBudget({ firstByteTimeoutMs: 500, streamIdleTimeoutMs: 500, maxWallClockMs: 110 }),
    priceTable: PRICE_TABLE,
  });
  assert.equal(r3.terminationReason, 'wall_clock_timeout');

  // (d) External AbortSignal immediate stop
  mode = 'abort';
  const l4 = await harness.registerLease({ runId: 'run_t4' });
  const r4 = await runReviewLoop({
    gatewaySocket: harness.gatewaySocket,
    fetch: harness.businessFetch,
    taskToken: l4.taskToken,
    messages: [{ role: 'user', content: 'hi' }],
    tools: basicTools(),
    budget: defaultBudget(),
    priceTable: PRICE_TABLE,
    signal: abortTrigger.signal,
  });
  assert.equal(r4.executionStatus, 'canceled');
  assert.equal(r4.terminationReason, 'aborted');

  // (e) > 32,000 estimated input tokens strictly forbids automatic retry even on 429 with maxApiRetries: 3
  mode = 'large_429';
  const beforeCount = harness.captured.length;
  const hugePrompt = 'A'.repeat(100_000); // ~33,340 estimated tokens (> 32,000)
  const l5 = await harness.registerLease({
    runId: 'run_t5',
    budget: defaultBudget({ maxApiRetries: 3, maxInputTokens: 500_000 }),
  });
  const r5 = await runReviewLoop({
    gatewaySocket: harness.gatewaySocket,
    fetch: harness.businessFetch,
    taskToken: l5.taskToken,
    messages: [{ role: 'user', content: hugePrompt }],
    tools: basicTools(),
    budget: defaultBudget({ maxApiRetries: 3, maxInputTokens: 500_000 }),
    priceTable: PRICE_TABLE,
    retryBaseDelayMs: 5,
  });
  assert.equal(r5.terminationReason, 'large_context_retry_forbidden');
  assert.equal(harness.captured.length - beforeCount, 1);
});

// 7. 03 §3.2 Case 7: Mixed submit_review rejection without deadlock + exclusive valid submit exits with 0 extra LLM requests
test('submit_review mixed batch returns SUBMIT_MUST_BE_EXCLUSIVE while running read tools, then exclusive submit exits with 0 extra requests', async (t) => {
  const toolLog: string[] = [];
  const harness = await setupHarness(t, {
    responder: (_req, idx, res) => {
      if (idx === 0) {
        // Mixed batch: read_code + submit_review in the same assistant turn
        writeSseChunks(res, [
          {
            choices: [
              {
                index: 0,
                delta: {
                  tool_calls: [
                    {
                      index: 0,
                      id: 'mix_read',
                      type: 'function',
                      function: { name: 'read_code', arguments: '{"path":"src/main.ts"}' },
                    },
                    {
                      index: 1,
                      id: 'mix_submit',
                      type: 'function',
                      function: { name: 'submit_review', arguments: '{"findings":[]}' },
                    },
                  ],
                },
                finish_reason: 'tool_calls',
              },
            ],
            usage: { prompt_tokens: 100, completion_tokens: 25 },
          },
        ]);
        return;
      }
      // Turn 2: Exclusive valid submit_review
      writeSseChunks(res, [
        {
          choices: [
            {
              index: 0,
              delta: {
                tool_calls: [
                  {
                    index: 0,
                    id: 'exclusive_submit',
                    type: 'function',
                    function: {
                      name: 'submit_review',
                      arguments: JSON.stringify({
                        findings: [
                          {
                            category: 'evidence_supported',
                            severity: 'P1',
                            locationEvidenceId: 'ev_1',
                            lineSpan: [1, 1],
                            summary: 'Unchecked input',
                            counterCheck: 'Verified no upstream guard',
                            recommendation: 'Validate schema',
                          },
                        ],
                        limitations: [],
                      }),
                    },
                  },
                ],
              },
              finish_reason: 'tool_calls',
            },
          ],
          usage: { prompt_tokens: 150, completion_tokens: 40 },
        },
      ]);
    },
  });

  const lease = await harness.registerLease({ runId: 'run_exclusive' });
  const result = await runReviewLoop({
    gatewaySocket: harness.gatewaySocket,
    fetch: harness.businessFetch,
    taskToken: lease.taskToken,
    messages: [{ role: 'user', content: 'audit mix' }],
    tools: basicTools(toolLog),
    budget: defaultBudget(),
    priceTable: PRICE_TABLE,
  });

  assert.equal(result.executionStatus, 'completed');
  assert.equal(result.terminationReason, 'submitted');
  assert.equal(result.submission?.findings.length, 1);
  // Read-only tool executed normally during mixed batch
  assert.deepEqual(toolLog, ['read_code:{"path":"src/main.ts"}']);
  // Turn 2 saw SUBMIT_MUST_BE_EXCLUSIVE for mix_submit
  const mixSubmitToolReply = JSON.parse(
    harness.captured[1].body.messages.find((m) => m.role === 'tool' && m.tool_call_id === 'mix_submit')!.content!,
  );
  assert.equal(mixSubmitToolReply.error.code, 'SUBMIT_MUST_BE_EXCLUSIVE');
  // 0 extra LLM requests after valid exclusive submit_review!
  assert.equal(harness.captured.length, 2);
});

// 8. 03 §3.2 Case 8: PM-569 whitelist rejections (400, 0 upstream), revoked lease (409), auth isolation (401), atomic gateway receipt
test('PM-569 whitelist blocks unknown fields/tools/models with 0 upstream calls, enforces auth/revocation, and writes signature-free receipts', async (t) => {
  const harness = await setupHarness(t, {
    responder: (_req, _idx, res) => {
      writeSseChunks(res, [
        {
          choices: [{ index: 0, delta: { content: 'ok' }, finish_reason: 'stop' }],
          usage: { prompt_tokens: 40, completion_tokens: 5 },
        },
      ]);
    },
  });

  const lease = await harness.registerLease({ runId: 'run_sec', attemptId: 'att_sec', fencingToken: 7 });

  const postBusiness = (token: string, body: unknown) =>
    harness.businessFetch('http://kwcr-gateway.local/v1/chat/completions', {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });

  // Wrong token & adminToken against business socket -> 401
  assert.equal((await postBusiness('wrong-token', { model: 'deepseek-flash', messages: [{ role: 'user', content: 'x' }] })).status, 401);
  assert.equal((await postBusiness(harness.adminToken, { model: 'deepseek-flash', messages: [{ role: 'user', content: 'x' }] })).status, 401);
  // Business taskToken against admin socket -> 401
  assert.equal(
    (
      await harness.adminFetch('http://kwcr-gateway.local/admin/health', {
        headers: { authorization: `Bearer ${lease.taskToken}` },
      })
    ).status,
    401,
  );

  // Whitelist blocks: stream_options, web_search, unauthorized tool name, wrong model -> all 400 and 0 upstream requests
  const invalidPayloads = [
    { model: 'deepseek-flash', messages: [{ role: 'user', content: 'x' }], stream: true, stream_options: { include_usage: true } },
    { model: 'deepseek-flash', messages: [{ role: 'user', content: 'x' }], stream: true, web_search: true },
    {
      model: 'deepseek-flash',
      messages: [{ role: 'user', content: 'x' }],
      stream: true,
      tools: [{ type: 'function', function: { name: 'exec_shell', parameters: { type: 'object' } } }],
    },
    { model: 'other-model', messages: [{ role: 'user', content: 'x' }], stream: true },
  ];
  for (const bad of invalidPayloads) {
    const resp = await postBusiness(lease.taskToken, bad);
    assert.equal(resp.status, 400);
  }
  assert.equal(harness.captured.length, 0);

  // Valid request succeeds and writes atomic receipt without gatewaySignature
  const okResp = await postBusiness(lease.taskToken, {
    model: 'deepseek-flash',
    messages: [{ role: 'user', content: 'hello' }],
    stream: true,
  });
  assert.equal(okResp.status, 200);
  const requestId = okResp.headers.get('x-kwcr-request-id');
  assert.ok(requestId);
  await okResp.text();

  const runReceiptsDir = join(harness.receiptDir, 'run_sec');
  const files = readdirSync(runReceiptsDir);
  assert.deepEqual(files, [`${requestId}.json`]);
  const rawReceiptJson = JSON.parse(readFileSync(join(runReceiptsDir, files[0]), 'utf8'));
  assert.equal(Object.hasOwn(rawReceiptJson, 'gatewaySignature'), false);
  const parsedReceipt = GatewayRequestReceiptSchema.parse(rawReceiptJson);
  assert.equal(
    matchesGatewayReceipt({ requestId: requestId!, runId: 'run_sec', attemptId: 'att_sec', fencingToken: 7 }, parsedReceipt),
    true,
  );

  // Revoke lease -> subsequent call returns 409
  const revResp = await harness.adminFetch('http://kwcr-gateway.local/admin/leases/revoke', {
    method: 'POST',
    headers: { authorization: `Bearer ${harness.adminToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ runId: 'run_sec', fencingToken: 7 }),
  });
  assert.equal(revResp.status, 200);
  assert.equal(
    (await postBusiness(lease.taskToken, { model: 'deepseek-flash', messages: [{ role: 'user', content: 'after' }], stream: true }))
      .status,
    409,
  );
});

// 9. Daily budget circuit breaker: 80% deduped warning, 100% pause_all vs p0_risk_only, and /admin/budget/resume 409 vs 200
test('KW_DAILY_BUDGET_USD enforces 80% deduped Shanghai-day warning, pause_all, p0_risk_only, and resume budget checks', async (t) => {
  // Off-peak output rate is $0.60 / 1M tokens -> 1,000 output tokens = $0.0006 USD.
  // Daily budget = $0.01 USD.
  // Req 1: 14,000 completion tokens = $0.0084 (84% >= 80% -> triggers warning #1)
  // Req 2: 1,000 completion tokens = $0.0006 (total $0.0090 = 90% -> warning NOT re-triggered)
  // Req 3: 2,000 completion tokens = $0.0012 (total $0.0102 >= 100% -> trips daily breaker!)
  const warnings: { day: string; totalUsd: number }[] = [];
  let nextCompletionTokens = 14_000;

  const harness = await setupHarness(t, {
    dailyBudgetUsd: 0.01,
    dailyBudgetAction: 'pause_all',
    onDailyBudgetWarn: (day, totalUsd) => warnings.push({ day, totalUsd }),
    responder: (_req, _idx, res) => {
      writeSseChunks(res, [
        {
          choices: [{ index: 0, delta: { content: 'ok' }, finish_reason: 'stop' }],
          usage: { prompt_tokens: 0, prompt_cache_hit_tokens: 0, prompt_cache_miss_tokens: 0, completion_tokens: nextCompletionTokens },
        },
      ]);
    },
  });

  const smallMaxTokensBudget = defaultBudget({ maxOutputTokens: 100_000 });
  const normalLease = await harness.registerLease({ runId: 'run_b_norm', budget: smallMaxTokensBudget });
  const p0Lease = await harness.registerLease({ runId: 'run_b_p0', budget: smallMaxTokensBudget, isP0RiskFile: true });

  const callOnce = async (token: string) => {
    const r = await harness.businessFetch('http://kwcr-gateway.local/v1/chat/completions', {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'deepseek-flash', messages: [{ role: 'user', content: 'hi' }], stream: true, max_tokens: 100 }),
    });
    await r.text();
    return r.status;
  };

  assert.equal(await callOnce(normalLease.taskToken), 200);
  assert.equal(warnings.length, 1);
  assert.equal(warnings[0].day, '2026-12-26');

  nextCompletionTokens = 1_000;
  assert.equal(await callOnce(normalLease.taskToken), 200);
  assert.equal(warnings.length, 1); // Deduped!

  nextCompletionTokens = 2_000;
  assert.equal(await callOnce(normalLease.taskToken), 200);

  // Now totalUsd = 0.0102 >= 0.01 -> pause_all blocks BOTH normal and P0 leases!
  assert.equal(await callOnce(normalLease.taskToken), 409);
  assert.equal(await callOnce(p0Lease.taskToken), 409);

  // /admin/budget/resume without raising budget above 0.0102 returns 409
  const resumeLow = await harness.adminFetch('http://kwcr-gateway.local/admin/budget/resume', {
    method: 'POST',
    headers: { authorization: `Bearer ${harness.adminToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ dailyBudgetUsd: 0.0101 }),
  });
  assert.equal(resumeLow.status, 409);

  // Raising budget to 0.02 unblocks normal traffic (200)
  const resumeOk = await harness.adminFetch('http://kwcr-gateway.local/admin/budget/resume', {
    method: 'POST',
    headers: { authorization: `Bearer ${harness.adminToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ dailyBudgetUsd: 0.02 }),
  });
  assert.equal(resumeOk.status, 200);
  nextCompletionTokens = 100;
  assert.equal(await callOnce(normalLease.taskToken), 200);

  // Verify p0_risk_only mode in a second gateway instance
  const p0Harness = await setupHarness(t, {
    dailyBudgetUsd: 0.005,
    dailyBudgetAction: 'p0_risk_only',
    responder: (_req, _idx, res) => {
      writeSseChunks(res, [
        {
          choices: [{ index: 0, delta: { content: 'ok' }, finish_reason: 'stop' }],
          usage: { prompt_tokens: 0, prompt_cache_hit_tokens: 0, prompt_cache_miss_tokens: 0, completion_tokens: 10_000 },
        },
      ]);
    },
  });
  const lNorm = await p0Harness.registerLease({ runId: 'p0_norm', budget: smallMaxTokensBudget, isP0RiskFile: false });
  const lHigh = await p0Harness.registerLease({ runId: 'p0_high', budget: smallMaxTokensBudget, isP0RiskFile: true });
  const sendP0Harness = async (token: string) => {
    const r = await p0Harness.businessFetch('http://kwcr-gateway.local/v1/chat/completions', {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ model: 'deepseek-flash', messages: [{ role: 'user', content: 'hi' }], stream: true, max_tokens: 100 }),
    });
    await r.text();
    return r.status;
  };
  // Trip budget ($0.006 >= $0.005)
  assert.equal(await sendP0Harness(lNorm.taskToken), 200);
  // Normal is now blocked (409), while isP0RiskFile: true is allowed (200)!
  assert.equal(await sendP0Harness(lNorm.taskToken), 409);
  assert.equal(await sendP0Harness(lHigh.taskToken), 200);
});

// 10. P0 Skeptic verification: demote to P1, demote to suspected, confirmed, bad JSON/timeout skip, and usage accumulation
test('runP0SkepticChecks handles P1/suspected demotions, confirmations, bad-JSON/timeout skips, and accumulates UsageLedger', async (t) => {
  const replies = [
    '{"verdict":"demoted","demoteTo":"P1","reason":"Auth middleware checks role at line 8"}',
    '```json\n{"verdict":"demoted","demoteTo":"suspected","reason":"Caller outside diff may sanitize input"}\n```',
    '{"verdict":"confirmed","reason":"Direct SQL string concatenation without parameterization"}',
    'not-valid-json-at-all',
  ];

  const harness = await setupHarness(t, {
    responder: async (_req, idx, res) => {
      if (idx === 4) {
        await sleep(200);
        if (!res.destroyed) res.end();
        return;
      }
      writeSseChunks(res, [
        {
          choices: [{ index: 0, delta: { content: replies[idx] }, finish_reason: 'stop' }],
          usage: {
            prompt_tokens: 200,
            prompt_cache_hit_tokens: 0,
            prompt_cache_miss_tokens: 200,
            completion_tokens: 30,
          },
        },
      ]);
    },
  });

  const lease = await harness.registerLease({ runId: 'run_skeptic' });
  const makeFinding = (id: string, overrides: Partial<VerifiedFinding> = {}): VerifiedFinding => ({
    findingId: id,
    findingFingerprint: `fp_${id}`,
    category: 'evidence_supported',
    severity: 'P0',
    locationEvidenceId: 'ev_loc',
    supportEvidenceIds: ['ev_sup'],
    path: 'src/db.ts',
    side: 'new',
    lineRange: [10, 15],
    codeAnchor: 'db.exec(rawQuery)',
    placement: 'inline',
    verificationStatus: 'verified',
    summary: `Issue ${id}`,
    counterCheck: 'Initial check',
    recommendation: 'Parameterize query',
    ...overrides,
  });

  const ledger: UsageLedger = {
    lastContextTokens: 1_234,
    cumulativeUsage: {
      requestCount: 2,
      failedOrCanceledRequests: 0,
      unknownBillingRequests: 0,
      promptTokensTotal: 1_000,
      cacheHitTokensTotal: 500,
      cacheMissTokensTotal: 500,
      completionTokensTotal: 100,
      estimatedCostUsd: 0.0002,
      hasUnreconciledCost: false,
    },
    pricingSnapshotVersion: '2026-12-26:off_peak',
  };

  const inputFindings: VerifiedFinding[] = [
    makeFinding('f_non_p0', { severity: 'P1' }), // Skipped without request
    makeFinding('f_demote_p1'),
    makeFinding('f_demote_suspected'),
    makeFinding('f_confirmed'),
    makeFinding('f_bad_json'),
    makeFinding('f_timeout'),
  ];

  const skepticRes = await runP0SkepticChecks({
    findings: inputFindings,
    evidences: { ev_loc: '10: db.exec(rawQuery)', ev_sup: '8: verifyRole(user)' },
    gatewaySocket: harness.gatewaySocket,
    fetch: harness.businessFetch,
    taskToken: lease.taskToken,
    usageLedger: ledger,
    priceTable: PRICE_TABLE,
    timeoutMs: 60,
    clock: () => OFF_PEAK_TIME,
  });

  // Only the 5 P0 candidates triggered requests, each with blank single-turn zero-tool context
  assert.equal(harness.captured.length, 5);
  for (const req of harness.captured) {
    assert.equal(req.body.messages.length, 1);
    assert.equal(req.body.messages[0].role, 'user');
    assert.equal(req.body.tools, undefined);
    assert.equal('stream_options' in req.body, false);
  }

  const [fNonP0, fP1, fSus, fConf, fBad, fTime] = skepticRes.findings;
  assert.equal(fNonP0.severity, 'P1');
  assert.equal(fNonP0.skepticStatus, undefined);

  assert.equal(fP1.severity, 'P1');
  assert.equal(fP1.category, 'evidence_supported');
  assert.equal(fP1.skepticStatus, 'p0_demoted_by_skeptic');

  assert.equal(fSus.category, 'suspected');
  assert.equal(fSus.skepticStatus, 'p0_demoted_by_skeptic');

  assert.equal(fConf.severity, 'P0');
  assert.equal(fConf.skepticStatus, 'confirmed');

  assert.equal(fBad.severity, 'P0');
  assert.equal(fBad.skepticStatus, 'skeptic_check_skipped');

  assert.equal(fTime.severity, 'P0');
  assert.equal(fTime.skepticStatus, 'skeptic_check_skipped');

  // UsageLedger.cumulativeUsage accumulated all 5 requests (4 succeeded + 1 timed out) while preserving lastContextTokens
  assert.equal(ledger.lastContextTokens, 1_234);
  assert.equal(ledger.cumulativeUsage.requestCount, 2 + 5);
  assert.equal(ledger.cumulativeUsage.failedOrCanceledRequests, 1);
  assert.equal(ledger.cumulativeUsage.unknownBillingRequests, 1);
  assert.equal(ledger.cumulativeUsage.promptTokensTotal, 1_000 + 4 * 200);
  assert.equal(ledger.cumulativeUsage.completionTokensTotal, 100 + 4 * 30);
  assert.ok(ledger.cumulativeUsage.estimatedCostUsd > 0.0002);
});

// 11. CLI smoke tests: --help (10 commands), doctor, inspect CSV formula-injection guard, feishu-flush fail-closed, placeholders exit 3
test('CLI end-to-end smoke: 10 subcommands, doctor, CSV formula-injection guard, feishu-flush token gate, and exit 3 placeholders', (t) => {
  const tmpDir = mkdtempSync('/tmp/kwcr-');
  chmodSync(tmpDir, 0o700);
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const execCli = (args: string[], extraEnv: Record<string, string> = {}) => {
    const cleanEnv: NodeJS.ProcessEnv = { ...process.env };
    delete cleanEnv.GITLAB_WRITE_TOKEN;
    delete cleanEnv.KW_PROJECT_ALLOWLIST;
    return spawnSync(process.execPath, ['--import', 'tsx', 'src/cli/index.ts', ...args], {
      encoding: 'utf8',
      env: { ...cleanEnv, ...extraEnv },
      timeout: 15_000,
    });
  };

  // (1) --help lists all 10 top-level subcommands
  const helpRes = execCli(['--help']);
  assert.equal(helpRes.status, 0);
  for (const cmd of [
    'serve',
    'gateway',
    'ctl',
    'review',
    'verify',
    'publish',
    'feishu-flush',
    'doctor',
    'dashboard',
    'inspect',
  ]) {
    assert.match(helpRes.stdout, new RegExp(`\\b${cmd}\\b`));
  }

  // (2) doctor exits 0 and outputs both PASS and UNVERIFIED
  const docRes = execCli([
    'doctor',
    '--config',
    './config/project-routes.yaml.example',
    '--accounts',
    './config/account-map.json.example',
  ]);
  assert.equal(docRes.status, 0);
  assert.match(docRes.stdout, /\[PASS\]/);
  assert.match(docRes.stdout, /\[UNVERIFIED\]/);
  assert.doesNotMatch(docRes.stdout, /\[FAIL\]/);

  // (3) inspect --stats --format csv prefixes formula-injection triggers with "'" and inspect --report works
  const statsDbPath = join(tmpDir, 'stats.sqlite');
  const db = openDb(statsDbPath);
  migrate(db);
  const repo = new StorageRepository(db);
  const now = new Date();
  for (const [idx, dangerousFp] of ['=SUM(A1)', '+cmd|"/C calc"!A0', '  -2+3', '@IMPORTXML(A1)', '\t=evil'].entries()) {
    repo.recordFindingFeedback({
      eventId: `ev_${idx}`,
      actorId: 'dev',
      projectId: '101',
      mrIid: 1,
      fingerprint: dangerousFp,
      kind: 'ignore',
      authorized: true,
      occurredAt: new Date(+now - 60_000),
    });
  }
  db.close();

  const csvRes = execCli(['inspect', '--stats', '--db', statsDbPath, '--since', '7d', '--format', 'csv']);
  assert.equal(csvRes.status, 0);
  const csvLines = csvRes.stdout.trim().split('\n');
  assert.equal(csvLines.length, 2);
  assert.match(csvLines[1], /'=SUM\(A1\):1/);
  assert.match(csvLines[1], /"\'\+cmd\|""\/C calc""!A0:1"/);
  assert.match(csvLines[1], /'  -2\+3:1/);
  assert.match(csvLines[1], /'@IMPORTXML\(A1\):1/);
  assert.match(csvLines[1], /'\t=evil:1/);

  const reportFile = join(tmpDir, 'report.json');
  mkdirSync(tmpDir, { recursive: true });
  writeFileSync(
    reportFile,
    JSON.stringify({
      coverageStatus: 'full_physical_coverage',
      executionStatus: 'completed',
      findings: [],
      limitations: ['none'],
      usage: {
        lastContextTokens: 512,
        cumulativeUsage: {
          requestCount: 1,
          failedOrCanceledRequests: 0,
          unknownBillingRequests: 0,
          promptTokensTotal: 512,
          cacheHitTokensTotal: 0,
          cacheMissTokensTotal: 512,
          completionTokensTotal: 64,
          estimatedCostUsd: 0.000115,
          hasUnreconciledCost: false,
        },
        pricingSnapshotVersion: '2026-12-26:off_peak',
      },
    }),
  );
  const repRes = execCli(['inspect', '--report', reportFile, '--usage']);
  assert.equal(repRes.status, 0);
  assert.match(repRes.stdout, /lastContextTokens:\s+512/);

  // (4) feishu-flush fail-closed when GITLAB_WRITE_TOKEN is non-empty
  const blockedFlush = execCli(
    [
      'feishu-flush',
      '--mode',
      'immediate',
      '--config',
      './config/project-routes.yaml.example',
      '--accounts',
      './config/account-map.json.example',
      '--db',
      statsDbPath,
    ],
    { GITLAB_WRITE_TOKEN: 'glpat-forbidden-in-feishu-flush' },
  );
  assert.notEqual(blockedFlush.status, 0);
  assert.match(blockedFlush.stderr, /GITLAB_WRITE_TOKEN/);

  const cleanFlush = execCli([
    'feishu-flush',
    '--mode',
    'immediate',
    '--config',
    './config/project-routes.yaml.example',
    '--accounts',
    './config/account-map.json.example',
    '--db',
    statsDbPath,
  ]);
  assert.equal(cleanFlush.status, 0);

  // (5) All M2 & M3 first-class subcommands support --help with exit code 0, and enforce fail-closed credential isolation
  for (const implemented of ['review', 'verify', 'publish', 'serve', 'dashboard']) {
    const res = execCli([implemented, '--help']);
    assert.equal(res.status, 0, `Expected exit code 0 for "${implemented} --help"`);
    assert.match(res.stdout, new RegExp(`Usage: kwcr ${implemented}`));
  }

  for (const [key, val] of [
    ['GITLAB_WRITE_TOKEN', 'glpat-forbidden-in-serve'],
    ['DEEPSEEK_API_KEY', 'sk-forbidden-in-serve'],
  ] as const) {
    const blockedServe = execCli(
      ['serve', '--once', '--config', './config/project-routes.yaml.example', '--db', statsDbPath],
      {
        GITLAB_URL: 'https://gitlab.example.invalid',
        GITLAB_BOT_USERNAME: 'kwcr-bot',
        GITLAB_READ_TOKEN: 'glpat-read-only-mock',
        [key]: val,
      },
    );
    assert.notEqual(blockedServe.status, 0, `Expected serve to fail-closed when ${key} is set`);
    assert.match(blockedServe.stderr, new RegExp(key));
  }

  const serveSameSecret = execCli(
    [
      'serve',
      '--once',
      '--config',
      './config/project-routes.yaml.example',
      '--db',
      statsDbPath,
      '--dashboard-port',
      '0',
    ],
    {
      GITLAB_URL: 'https://gitlab.example.invalid',
      GITLAB_BOT_USERNAME: 'kwcr-bot',
      GITLAB_READ_TOKEN: 'glpat-read-only-mock',
      KW_WEBHOOK_SECRET: 'shared-secret-forbidden',
      KW_DASHBOARD_AUTH_TOKEN: 'shared-secret-forbidden',
    },
  );
  assert.notEqual(serveSameSecret.status, 0);
  assert.match(serveSameSecret.stderr, /KW_DASHBOARD_AUTH_TOKEN/);

  for (const [label, extraEnv] of [
    ['GITLAB_READ_TOKEN', { GITLAB_READ_TOKEN: 'glpat-forbidden-in-dashboard', KW_DASHBOARD_AUTH_TOKEN: 'dash-tok' }],
    ['DEEPSEEK_API_KEY', { DEEPSEEK_API_KEY: 'sk-forbidden-in-dashboard', KW_DASHBOARD_AUTH_TOKEN: 'dash-tok' }],
    ['missing KW_DASHBOARD_AUTH_TOKEN', { KW_DASHBOARD_AUTH_TOKEN: '' }],
  ] as const) {
    const blockedDash = execCli(['dashboard', '--db', statsDbPath, '--port', '0'], extraEnv);
    assert.notEqual(blockedDash.status, 0, `Expected dashboard to fail-closed for ${label}`);
  }

  // (6) Missing DB path in inspect --stats exits non-zero with clear error, and ctl lease acquire/revoke works
  const missingDbRes = execCli(['inspect', '--stats', '--db', join(tmpDir, 'does-not-exist.sqlite')]);
  assert.notEqual(missingDbRes.status, 0);
  assert.match(missingDbRes.stderr, /Database file not found/);

  const ctlDb = openDb(statsDbPath);
  const ts = new Date().toISOString();
  ctlDb
    .prepare(
      `INSERT INTO review_jobs(run_id, project_id, mr_iid, review_key, base_sha, head_sha, target_branch, created_at, updated_at)
       VALUES ('ctl_run_1', '101', 2, 'rk', 'b', 'h', 'main', ?, ?)`,
    )
    .run(ts, ts);
  ctlDb.close();

  const acqRes = execCli(['ctl', 'lease', '--acquire', '--run-id', 'ctl_run_1', '--db', statsDbPath]);
  assert.equal(acqRes.status, 0);
  const acqJson = JSON.parse(acqRes.stdout) as { fencingToken: number };
  assert.equal(acqJson.fencingToken, 1);

  const revRes = execCli([
    'ctl',
    'lease',
    '--revoke',
    '--run-id',
    'ctl_run_1',
    '--fencing-token',
    '1',
    '--db',
    statsDbPath,
  ]);
  assert.equal(revRes.status, 0);
  assert.equal((JSON.parse(revRes.stdout) as { revoked: boolean }).revoked, true);
});

// 12. Additional protocol edge cases: Request/URL inputs + pre-aborted signal, x-kwcr-safe-retry connect backoff, duplicate tool_call_id, hardContextTokens finish_now, and submit rejection cap
test('UdsFetch Request/URL/pre-abort inputs, safe connect retry, duplicate tool_call_id, finish_now waterline, and submit rejection cap', async (t) => {
  let turn = 0;
  const harness = await setupHarness(t, {
    responder: (_req, idx, res) => {
      turn = idx;
      if (idx === 0) {
        // Simulate gateway 503 safe connect failure style or valid response crossing hardContextTokens
        writeSseChunks(res, [
          {
            choices: [
              {
                index: 0,
                delta: {
                  tool_calls: [
                    { index: 0, id: 'dup_id', type: 'function', function: { name: 'get_diff', arguments: '{}' } },
                    { index: 1, id: 'dup_id', type: 'function', function: { name: 'read_code', arguments: '{"path":"a.ts"}' } },
                  ],
                },
                finish_reason: 'tool_calls',
              },
            ],
            usage: { prompt_tokens: 20_000, completion_tokens: 20 }, // >= hardContextTokens (16_000) -> finish_now
          },
        ]);
        return;
      }
      // Subsequent turns keep sending invalid submit_review schema to hit maxSubmitRejections (default 2 -> fails on 3rd rejection)
      writeSseChunks(res, [
        {
          choices: [
            {
              index: 0,
              delta: {
                tool_calls: [
                  {
                    index: 0,
                    id: `bad_sub_${idx}`,
                    type: 'function',
                    function: { name: 'submit_review', arguments: '{"unexpectedField":123}' },
                  },
                ],
              },
              finish_reason: 'tool_calls',
            },
          ],
          usage: { prompt_tokens: 20_100, completion_tokens: 15 },
        },
      ]);
    },
  });

  // Pre-aborted signal rejects immediately before issuing request
  const preAborted = new AbortController();
  preAborted.abort(new Error('already_canceled'));
  await assert.rejects(
    harness.adminFetch(new URL('http://kwcr-gateway.local/admin/health'), { signal: preAborted.signal }),
    /already_canceled/,
  );

  // Request object input works seamlessly with createUdsFetch
  const healthReq = new Request('http://kwcr-gateway.local/admin/health', {
    method: 'GET',
    headers: { authorization: `Bearer ${harness.adminToken}` },
  });
  const healthResp = await harness.adminFetch(healthReq);
  assert.equal(healthResp.status, 200);
  const healthData = (await healthResp.json()) as { ok: boolean };
  assert.equal(healthData.ok, true);

  // Duplicate tool_call_id + hardContextTokens finish_now + submit_validation_exhausted
  const lease = await harness.registerLease({ runId: 'run_edges' });
  const executed: string[] = [];
  const res = await runReviewLoop({
    gatewaySocket: harness.gatewaySocket,
    fetch: harness.businessFetch,
    taskToken: lease.taskToken,
    messages: [{ role: 'user', content: 'test edges' }],
    tools: basicTools(executed),
    budget: defaultBudget({ softContextTokens: 8_000, hardContextTokens: 16_000 }),
    priceTable: PRICE_TABLE,
  });

  assert.equal(res.executionStatus, 'partial');
  assert.equal(res.terminationReason, 'submit_validation_exhausted');
  assert.equal(turn, 3); // 1 initial tool turn + 3 rejected submit_review attempts (maxSubmitRejections = 2 retries)
  assert.equal(executed.length, 1); // Second tool call with duplicate ID 'dup_id' was blocked!

  const secondReqTools = harness.captured[1].body.messages.filter((m) => m.role === 'tool');
  const firstToolOut = JSON.parse(secondReqTools[0].content!);
  const dupToolOut = JSON.parse(secondReqTools[1].content!);
  assert.equal(firstToolOut._runtime.budgetLevel, 'finish_now');
  assert.equal(dupToolOut.error.code, 'DUPLICATE_TOOL_CALL_ID');
  assert.equal(dupToolOut._runtime.budgetLevel, 'finish_now');
});

// 13. P1-1 regression: SSE stream without usage charges reservedCostUsd to effectiveSpentUsd (80% warn + 100% breaker + runSpend), while 429/503 failed do not
test('P1-1: unknown-billing SSE without usage reserves cost toward 80% warning, 100% daily breaker, and run maxCostUsd, while 429/503 failed do not', async (t) => {
  const sampleMessages: ReviewMessage[] = [{ role: 'user', content: 'hi' }];
  const estInput = canonicalizeAndEstimateMessages(sampleMessages).estimatedTokens;
  const maxPeakMiss = Math.max(PRICE_TABLE.peak.cache_miss, PRICE_TABLE.off_peak.cache_miss);
  const maxPeakOut = Math.max(PRICE_TABLE.peak.output, PRICE_TABLE.off_peak.output);
  const reservedForMaxTokens = (maxTokens: number) =>
    (estInput * maxPeakMiss + maxTokens * maxPeakOut) / PRICE_TABLE.tokens_per_unit;

  const unitCost = reservedForMaxTokens(1_000);
  // Sum 6 identical unitCost values so IEEE-754 addition matches SQLite SUM() bit-for-bit:
  // Req 1..4 = 16.7%..66.7% (< 80%), Req 5 = 83.3% (>= 80% warning #1), Req 6 = 100% (deduped warn + trips daily.blocked)
  const dailyBudgetUsd = unitCost + unitCost + unitCost + unitCost + unitCost + unitCost;
  const warnings: { day: string; totalUsd: number }[] = [];
  let responseMode: 'rate_limit_429' | 'unavailable_503' | 'sse_no_usage' = 'rate_limit_429';

  const harness = await setupHarness(t, {
    dailyBudgetUsd,
    dailyBudgetAction: 'pause_all',
    onDailyBudgetWarn: (day, totalUsd) => warnings.push({ day, totalUsd }),
    responder: (_req, _idx, res) => {
      if (responseMode === 'rate_limit_429') {
        res.writeHead(429, { 'content-type': 'application/json', 'retry-after': '0.01' });
        res.end(JSON.stringify({ error: 'rate_limited' }));
        return;
      }
      if (responseMode === 'unavailable_503') {
        res.writeHead(503, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'service_unavailable' }));
        return;
      }
      // Valid SSE stream with finish_reason: "stop" + [DONE], but NO usage field!
      writeSseChunks(res, [{ choices: [{ index: 0, delta: { content: 'no-usage-chunk' }, finish_reason: 'stop' }] }]);
    },
  });

  const lease = await harness.registerLease({
    runId: 'run_p1_1_daily',
    budget: defaultBudget({ maxOutputTokens: 100_000, maxCostUsd: 10 }),
  });

  const sendReq = async (token: string, maxTokens = 1_000) => {
    const r = await harness.businessFetch('http://kwcr-gateway.local/v1/chat/completions', {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        model: 'deepseek-flash',
        messages: sampleMessages,
        stream: true,
        max_tokens: maxTokens,
      }),
    });
    await r.text();
    return r.status;
  };

  // (a) Explicit 429 and 503 failed requests do NOT charge reservedCostUsd
  responseMode = 'rate_limit_429';
  assert.equal(await sendReq(lease.taskToken), 429);
  responseMode = 'unavailable_503';
  assert.equal(await sendReq(lease.taskToken), 502);

  let status = harness.repository.getDailyBudgetStatus({ dailyBudgetUsd, now: OFF_PEAK_TIME });
  assert.equal(status.unknownBillingRequests, 2);
  assert.equal(status.totalUsd, 0);
  assert.equal(status.unknownReservedUsd, 0);
  assert.equal(status.effectiveSpentUsd, 0);
  assert.equal(status.blocked, false);
  assert.equal(warnings.length, 0);

  // (b) Per-run maxCostUsd also enforces unknown-billing reservedCostUsd via runSpend(runId) (Req 1 of 6 daily units)
  responseMode = 'sse_no_usage';
  const runCapLease = await harness.registerLease({
    runId: 'run_p1_1_runcap',
    budget: defaultBudget({ maxOutputTokens: 100_000, maxCostUsd: unitCost * 1.5 }),
  });
  assert.equal(await sendReq(runCapLease.taskToken), 200);
  const runBlockedResp = await harness.businessFetch('http://kwcr-gateway.local/v1/chat/completions', {
    method: 'POST',
    headers: { authorization: `Bearer ${runCapLease.taskToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({
      model: 'deepseek-flash',
      messages: sampleMessages,
      stream: true,
      max_tokens: 1_000,
    }),
  });
  assert.equal(runBlockedResp.status, 409);
  assert.deepEqual(await runBlockedResp.json(), { error: 'run_budget_blocked' });

  // (c) Unknown-billing SSE streams accumulate into effectiveSpentUsd -> 80% deduped warning -> 100% circuit breaker
  assert.equal(await sendReq(lease.taskToken), 200); // Req 2/6 = 33.3%
  assert.equal(await sendReq(lease.taskToken), 200); // Req 3/6 = 50.0%
  assert.equal(await sendReq(lease.taskToken), 200); // Req 4/6 = 66.7% (< 80%)
  assert.equal(warnings.length, 0);

  assert.equal(await sendReq(lease.taskToken), 200); // Req 5/6 = 83.3% (>= 80% -> triggers warning #1)
  assert.equal(warnings.length, 1);
  assert.equal(warnings[0].day, '2026-12-26');
  assert.ok(warnings[0].totalUsd >= dailyBudgetUsd * 0.8);

  assert.equal(await sendReq(lease.taskToken), 200); // Req 6/6 = 100.0% (warning deduped + trips daily.blocked!)
  assert.equal(warnings.length, 1);

  status = harness.repository.getDailyBudgetStatus({ dailyBudgetUsd, now: OFF_PEAK_TIME });
  assert.equal(status.totalUsd, 0); // Confirmed spend stays honest 0 (NULL in estimated_cost_usd)
  assert.ok(Math.abs(status.unknownReservedUsd - dailyBudgetUsd) < 1e-12);
  assert.equal(status.effectiveSpentUsd, status.unknownReservedUsd);
  assert.equal(status.blocked, true);

  const healthRes = await harness.adminFetch('http://kwcr-gateway.local/admin/health', {
    headers: { authorization: `Bearer ${harness.adminToken}` },
  });
  const healthBody = (await healthRes.json()) as {
    dailySpentUsd: number;
    dailyUnknownReservedUsd: number;
    dailyEffectiveSpentUsd: number;
    breakerTripped: boolean;
  };
  assert.equal(healthBody.dailySpentUsd, 0);
  assert.ok(Math.abs(healthBody.dailyUnknownReservedUsd - dailyBudgetUsd) < 1e-12);
  assert.equal(healthBody.dailyEffectiveSpentUsd, healthBody.dailyUnknownReservedUsd);
  assert.equal(healthBody.breakerTripped, true);

  // Subsequent request is blocked by daily budget circuit breaker
  assert.equal(await sendReq(lease.taskToken, 100), 409);
});

// 14. P1-2 regression: feishu-flush --mode window --mr-state-file delivers opened P1, prunes merged P1, and warns on stderr without fabricating opened when omitted
test('P1-2: CLI feishu-flush --mode window delivers opened P1 and skips merged via --mr-state-file, while warning and keeping PENDING when omitted', async (t) => {
  const tmpDir = mkdtempSync('/tmp/kwcr-');
  chmodSync(tmpDir, 0o700);
  t.after(() => rmSync(tmpDir, { recursive: true, force: true }));

  const routesFile = join(tmpDir, 'routes.yaml');
  writeFileSync(
    routesFile,
    [
      'discovery:',
      '  mode: pull_only',
      '  poll_interval_sec: 30',
      '  group_ids: [42]',
      'ops_group_id: oc_ops',
      'management_group_id: oc_management',
      'projects:',
      '  - project_id: 101',
      '    publish_mode: gitlab_and_feishu',
      '    feishu_group_id: oc_team_a',
      '    reviewer_open_ids: [ou_reviewer_a]',
      '    fallback_owner_open_id: ou_owner_a',
      'groups:',
      '  oc_team_a:',
      '    window_minutes: 30',
      '    max_card_items: 15',
      '    max_card_bytes: 24000',
    ].join('\n'),
  );

  const accountsFile = './config/account-map.json.example';
  const dbPath = join(tmpDir, 'feishu-window.sqlite');
  const occurredAt = new Date(Date.now() - 45 * 60_000).toISOString();

  const seedDb = openDb(dbPath);
  migrate(seedDb);
  const seedRepo = new StorageRepository(seedDb);
  const seedAggregator = new FeishuAggregator({
    repository: seedRepo,
    routes: loadProjectRoutes(routesFile),
    accounts: loadAccountMap(accountsFile),
    targets: {},
  });

  const makeP1Event = (mrIid: number): ReviewNotificationEvent => ({
    eventId: `p1_evt_${mrIid}`,
    sourceEngine: 'dsh_legacy',
    projectId: '101',
    projectName: 'DemoRepo',
    mrIid,
    mrTitle: `Feature MR ${mrIid}`,
    mrUrl: `https://gitlab.example.invalid/group/demo/-/merge_requests/${mrIid}`,
    authorUsername: 'example_author',
    headSha: `sha_${mrIid}`,
    targetBranch: 'main',
    targetChatGroupId: 'oc_team_a',
    executionStatus: 'COMPLETED',
    highestSeverity: 'P1',
    confirmedP0Count: 0,
    confirmedP1Count: 1,
    confirmedP2Count: 0,
    suspectedCount: 0,
    topFindingFingerprints: [`fp_mr_${mrIid}`],
    summaryText: `Detected P1 issue in MR !${mrIid}`,
    occurredAt,
  });

  assert.equal(seedAggregator.enqueueReview(makeP1Event(1)), true);
  assert.equal(seedAggregator.enqueueReview(makeP1Event(2)), true);
  seedDb.close();

  const sentCards: { url: string; body: string }[] = [];
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async (input, init) => {
    sentCards.push({ url: String(input), body: String(init?.body ?? '') });
    return new Response(JSON.stringify({ code: 0 }), { status: 200 });
  };
  t.after(() => {
    globalThis.fetch = originalFetch;
  });

  const baseEnv: NodeJS.ProcessEnv = {
    FEISHU_WEBHOOK_MAP: JSON.stringify({ oc_team_a: 'http://127.0.0.1:18080/oc_team_a' }),
    FEISHU_SIGN_SECRET_MAP: JSON.stringify({ oc_team_a: 'mock-feishu-secret-key' }),
    GITLAB_URL: 'https://gitlab.example.invalid',
  };

  // (a) Omitting --mr-state-file / KW_MR_STATE_FILE emits clear stderr warning and leaves P1 items PENDING (never fakes 'opened')
  const outNoState: string[] = [];
  const errNoState: string[] = [];
  const codeNoState = await runCli(
    ['feishu-flush', '--mode', 'window', '--config', routesFile, '--accounts', accountsFile, '--db', dbPath],
    { stdout: (s) => outNoState.push(s), stderr: (s) => errNoState.push(s), env: baseEnv },
  );
  assert.equal(codeNoState, EXIT_CODES.completed);
  assert.equal(sentCards.length, 0);
  assert.match(errNoState.join('\n'), /KW_MR_STATE_FILE|--mr-state-file/);

  const checkDb1 = openDb(dbPath);
  const statusesBefore = checkDb1
    .prepare("SELECT delivery_status FROM publish_deliveries WHERE channel='feishu' AND item_type='review' ORDER BY delivery_id")
    .all()
    .map((r) => String(r.delivery_status));
  checkDb1.close();
  assert.deepEqual(statusesBefore, ['PENDING', 'PENDING']);

  // (b) Malformed --mr-state-file fails closed with non-zero exit code
  const badStateFile = join(tmpDir, 'bad-mr-state.json');
  writeFileSync(badStateFile, JSON.stringify({ 'invalid-key-without-iid': 'opened' }));
  const errBadState: string[] = [];
  const codeBadState = await runCli(
    [
      'feishu-flush',
      '--mode',
      'window',
      '--config',
      routesFile,
      '--accounts',
      accountsFile,
      '--db',
      dbPath,
      '--mr-state-file',
      badStateFile,
    ],
    { stdout: () => {}, stderr: (s) => errBadState.push(s), env: baseEnv },
  );
  assert.notEqual(codeBadState, 0);
  assert.match(errBadState.join('\n'), /Failed to load MR state snapshot/);

  // (c) Valid --mr-state-file with "101:1": "opened" and "101:2": "merged" delivers MR !1 and prunes MR !2
  const validStateFile = join(tmpDir, 'mr-state.json');
  writeFileSync(validStateFile, JSON.stringify({ '101:1': 'opened', '101:2': 'merged' }));
  const outWithState: string[] = [];
  const errWithState: string[] = [];
  const codeWithState = await runCli(
    [
      'feishu-flush',
      '--mode',
      'window',
      '--config',
      routesFile,
      '--accounts',
      accountsFile,
      '--db',
      dbPath,
      '--mr-state-file',
      validStateFile,
    ],
    { stdout: (s) => outWithState.push(s), stderr: (s) => errWithState.push(s), env: baseEnv },
  );
  assert.equal(codeWithState, EXIT_CODES.completed);
  assert.equal(errWithState.length, 0);
  assert.equal(sentCards.length, 1);
  assert.match(sentCards[0].body, /MR !1/);
  assert.doesNotMatch(sentCards[0].body, /MR !2/);

  const flushMetrics = JSON.parse(outWithState.join('')) as Record<
    string,
    { incoming_events: number; deduped_suppressed: number; succeeded: number }
  >;
  assert.equal(flushMetrics.oc_team_a.incoming_events, 2);
  assert.equal(flushMetrics.oc_team_a.deduped_suppressed, 1);
  assert.equal(flushMetrics.oc_team_a.succeeded, 1);

  const checkDb2 = openDb(dbPath);
  const rowsAfter = checkDb2
    .prepare("SELECT payload_json, delivery_status FROM publish_deliveries WHERE channel='feishu' AND item_type='review' ORDER BY delivery_id")
    .all()
    .map((r) => ({
      mrIid: (JSON.parse(String(r.payload_json)) as { mrIid: number }).mrIid,
      status: String(r.delivery_status),
    }));
  checkDb2.close();
  assert.deepEqual(rowsAfter, [
    { mrIid: 1, status: 'SENT' },
    { mrIid: 2, status: 'SKIPPED' },
  ]);
});

// 15. P1-3 regression: reserveFinalRequests switches runner to submit_review-only finalization on turn 3 and gateway protects reserve slice with 409
test('P1-3: maxRequests=3,reserveFinalRequests=1 switches turn 3 to submit_review-only and completes, while gateway blocks non-final reserve encroachment with 409', async (t) => {
  const executedTools: string[] = [];
  const harness = await setupHarness(t, {
    responder: (_req, idx, res) => {
      if (idx === 0) {
        writeSseChunks(res, [
          {
            choices: [
              {
                index: 0,
                delta: {
                  tool_calls: [{ index: 0, id: 'r_tc_1', type: 'function', function: { name: 'get_diff', arguments: '{}' } }],
                },
                finish_reason: 'tool_calls',
              },
            ],
            usage: { prompt_tokens: 100, completion_tokens: 15 },
          },
        ]);
        return;
      }
      if (idx === 1) {
        writeSseChunks(res, [
          {
            choices: [
              {
                index: 0,
                delta: {
                  tool_calls: [
                    { index: 0, id: 'r_tc_2', type: 'function', function: { name: 'read_code', arguments: '{"path":"src/a.ts"}' } },
                  ],
                },
                finish_reason: 'tool_calls',
              },
            ],
            usage: { prompt_tokens: 140, completion_tokens: 15 },
          },
        ]);
        return;
      }
      // Request 3 (idx === 2) is inside finalReserveMode -> only submit_review tool is exposed
      writeSseChunks(res, [
        {
          choices: [
            {
              index: 0,
              delta: {
                tool_calls: [
                  {
                    index: 0,
                    id: 'r_tc_submit',
                    type: 'function',
                    function: {
                      name: 'submit_review',
                      arguments: JSON.stringify({ findings: [], limitations: ['partial_due_to_request_reserve'] }),
                    },
                  },
                ],
              },
              finish_reason: 'tool_calls',
            },
          ],
          usage: { prompt_tokens: 160, completion_tokens: 20 },
        },
      ]);
    },
  });

  const reserveBudget = defaultBudget({ maxRequests: 3, reserveFinalRequests: 1 });
  const lease = await harness.registerLease({ runId: 'run_p1_3_loop', budget: reserveBudget });
  const sysPrompt = 'System prefix must stay untouched';

  const result = await runReviewLoop({
    gatewaySocket: harness.gatewaySocket,
    fetch: harness.businessFetch,
    taskToken: lease.taskToken,
    messages: [
      { role: 'system', content: sysPrompt },
      { role: 'user', content: 'Review MR with 3-request budget' },
    ],
    tools: basicTools(executedTools),
    budget: reserveBudget,
    priceTable: PRICE_TABLE,
  });

  assert.equal(result.executionStatus, 'completed');
  assert.equal(result.terminationReason, 'submitted');
  assert.equal(result.usage.cumulativeUsage.requestCount, 3);
  assert.deepEqual(executedTools, ['get_diff:{}', 'read_code:{"path":"src/a.ts"}']);

  // Requests 1 & 2 offered all 4 tools; Request 3 offered ONLY submit_review and preserved system prefix
  assert.equal((harness.captured[0].body.tools as unknown[]).length, 4);
  assert.equal((harness.captured[1].body.tools as unknown[]).length, 4);
  const thirdReqTools = harness.captured[2].body.tools as { function: { name: string } }[];
  assert.deepEqual(
    thirdReqTools.map((tool) => tool.function.name),
    ['submit_review'],
  );
  assert.equal(harness.captured[2].body.messages[0].content, sysPrompt);
  assert.equal(harness.captured[2].body.messages.at(-1)?.role, 'user');
  assert.match(String(harness.captured[2].body.messages.at(-1)?.content), /submit_review/);

  // Gateway direct enforcement: after 2 requests on a maxRequests=3,reserveFinalRequests=1 lease,
  // a non-final multi-tool request is rejected with 409 run_reserve_budget_protected, whereas submit_review-only is allowed!
  const guardLease = await harness.registerLease({ runId: 'run_p1_3_guard', budget: reserveBudget });
  const twoTools = [
    { type: 'function', function: { name: 'get_diff', parameters: { type: 'object', properties: {} } } },
    { type: 'function', function: { name: 'submit_review', parameters: { type: 'object', properties: {} } } },
  ];
  const onlySubmitTool = [
    { type: 'function', function: { name: 'submit_review', parameters: { type: 'object', properties: {} } } },
  ];

  const postGuard = async (tools?: unknown[]) => {
    const resp = await harness.businessFetch('http://kwcr-gateway.local/v1/chat/completions', {
      method: 'POST',
      headers: { authorization: `Bearer ${guardLease.taskToken}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        model: 'deepseek-flash',
        messages: [{ role: 'user', content: 'explore' }],
        stream: true,
        ...(tools !== undefined ? { tools } : {}),
      }),
    });
    const text = await resp.text();
    return { status: resp.status, text };
  };

  assert.equal((await postGuard(twoTools)).status, 200);
  assert.equal((await postGuard(twoTools)).status, 200);

  const countBeforeProtected = harness.captured.length;
  const blockedExploration = await postGuard(twoTools);
  assert.equal(blockedExploration.status, 409);
  assert.deepEqual(JSON.parse(blockedExploration.text), { error: 'run_reserve_budget_protected' });
  assert.equal(harness.captured.length, countBeforeProtected); // 0 upstream leakage

  // Final submit_review-only request is allowed to consume the reserved 3rd request
  assert.equal((await postGuard(onlySubmitTool)).status, 200);
});

// 16. P1-4 regression: doctor reports FAIL and exits non-zero when gateway /admin/health has breakerTripped=true
test('P1-4: doctor reports FAIL with circuit breaker detail and exits non-zero when gateway is paused / breakerTripped=true', async (t) => {
  const harness = await setupHarness(t, {
    responder: (_req, _idx, res) => {
      writeSseChunks(res, [
        {
          choices: [{ index: 0, delta: { content: 'ok' }, finish_reason: 'stop' }],
          usage: { prompt_tokens: 10, completion_tokens: 5 },
        },
      ]);
    },
  });

  // (a) Before pause: breakerTripped=false -> gateway_health is PASS
  const healthyDoc = await runDoctor({
    configPath: './config/project-routes.yaml.example',
    accountsPath: './config/account-map.json.example',
    gatewayAdminSocket: harness.adminSocket,
    gatewayAdminToken: harness.adminToken,
    fetch: harness.adminFetch,
  });
  assert.equal(healthyDoc.ok, true);
  const healthyCheck = healthyDoc.checks.find((c) => c.id === 'gateway_health');
  assert.equal(healthyCheck?.status, 'PASS');
  assert.match(healthyCheck?.detail ?? '', /Healthy \(model=deepseek-flash, breakerTripped=false\)/);

  // (b) Pause gateway -> /admin/health returns ok: true, breakerTripped: true
  const pauseRes = await harness.adminFetch('http://kwcr-gateway.local/admin/budget/pause', {
    method: 'POST',
    headers: { authorization: `Bearer ${harness.adminToken}`, 'content-type': 'application/json' },
    body: '{}',
  });
  assert.equal(pauseRes.status, 200);

  const trippedDoc = await runDoctor({
    configPath: './config/project-routes.yaml.example',
    accountsPath: './config/account-map.json.example',
    gatewayAdminSocket: harness.adminSocket,
    gatewayAdminToken: harness.adminToken,
    fetch: harness.adminFetch,
  });
  assert.equal(trippedDoc.ok, false);
  assert.equal(trippedDoc.hasFail, true);
  const trippedCheck = trippedDoc.checks.find((c) => c.id === 'gateway_health');
  assert.equal(trippedCheck?.status, 'FAIL');
  assert.match(
    trippedCheck?.detail ?? '',
    /Circuit breaker tripped \(model=deepseek-flash, dailySpentUsd=0, dailyBudgetUsd=10, action=pause_all, breakerTripped=true\)/,
  );
  assert.match(formatDoctorReport(trippedDoc), /\[FAIL\] gateway_health/);

  // (c) CLI doctor --gateway-admin-socket <sock> exits with non-zero EXIT_CODES.failed
  const cliOut: string[] = [];
  const cliCode = await runCli(
    [
      'doctor',
      '--config',
      './config/project-routes.yaml.example',
      '--accounts',
      './config/account-map.json.example',
      '--gateway-admin-socket',
      harness.adminSocket,
    ],
    {
      stdout: (s) => cliOut.push(s),
      stderr: () => {},
      env: { ...process.env, KW_GATEWAY_ADMIN_TOKEN: harness.adminToken },
    },
  );
  assert.equal(cliCode, EXIT_CODES.failed);
  assert.notEqual(cliCode, 0);
  if (await canConnectUdsSocket(harness.adminSocket)) {
    assert.match(cliOut.join('\n'), /Circuit breaker tripped .*breakerTripped=true/);
  }
});

// 17. R1 regression: finalReserveMode blocks unadvertised read_code execution and returns TOOL_NOT_ALLOWED_IN_FINAL_MODE
test('R1: finalReserveMode rejects forced unadvertised read_code with 0 executions and TOOL_NOT_ALLOWED_IN_FINAL_MODE', async (t) => {
  let readCodeExecCount = 0;
  const executedLog: string[] = [];
  const tools: ReviewToolDef[] = [
    {
      name: 'get_diff',
      description: 'Read diff',
      parameters: { type: 'object', properties: { rangeId: { type: 'string' } } },
      execute: (args) => {
        executedLog.push(`get_diff:${JSON.stringify(args)}`);
        return { ok: true, diff: '@@ -1 +1 @@\n-a\n+b', evidenceId: 'ev_diff_1' };
      },
    },
    {
      name: 'read_code',
      description: 'Read code slice',
      parameters: { type: 'object', properties: { path: { type: 'string' } } },
      execute: (args) => {
        readCodeExecCount += 1;
        executedLog.push(`read_code:${JSON.stringify(args)}`);
        return { ok: true, content: 'const y = 2;', evidenceId: 'ev_read_1' };
      },
    },
    { name: 'submit_review', description: 'Finalize review' },
  ];

  const harness = await setupHarness(t, {
    responder: (_req, idx, res) => {
      if (idx === 0) {
        // Turn 1 (exploration): normal get_diff call
        writeSseChunks(res, [
          {
            choices: [
              {
                index: 0,
                delta: {
                  tool_calls: [{ index: 0, id: 'tc_explore_1', type: 'function', function: { name: 'get_diff', arguments: '{}' } }],
                },
                finish_reason: 'tool_calls',
              },
            ],
            usage: { prompt_tokens: 80, completion_tokens: 15 },
          },
        ]);
        return;
      }
      // Turn 2 (finalReserveMode): model forces unadvertised read_code call despite only submit_review being exposed
      writeSseChunks(res, [
        {
          choices: [
            {
              index: 0,
              delta: {
                tool_calls: [
                  {
                    index: 0,
                    id: 'tc_forced_read_2',
                    type: 'function',
                    function: { name: 'read_code', arguments: '{"path":"src/index.ts"}' },
                  },
                ],
              },
              finish_reason: 'tool_calls',
            },
          ],
          usage: { prompt_tokens: 120, completion_tokens: 15 },
        },
      ]);
    },
  });

  const reserveBudget = defaultBudget({ maxRequests: 2, reserveFinalRequests: 1 });
  const lease = await harness.registerLease({ runId: 'run_r1_final_guard', budget: reserveBudget });

  const result = await runReviewLoop({
    gatewaySocket: harness.gatewaySocket,
    fetch: harness.businessFetch,
    taskToken: lease.taskToken,
    messages: [
      { role: 'system', content: 'Review system prompt' },
      { role: 'user', content: 'Review MR under tight request reserve' },
    ],
    tools,
    budget: reserveBudget,
    priceTable: PRICE_TABLE,
  });

  // Turn 2 advertised ONLY submit_review
  const turn2Tools = harness.captured[1].body.tools as { function: { name: string } }[];
  assert.deepEqual(
    turn2Tools.map((tool) => tool.function.name),
    ['submit_review'],
  );

  // Forced read_code MUST NOT execute and MUST NOT increment toolCallCount
  assert.equal(readCodeExecCount, 0);
  assert.deepEqual(executedLog, ['get_diff:{}']);
  assert.equal(result.toolCallCount, 1);

  const forcedToolReplyMsg = result.messages.find(
    (m) => m.role === 'tool' && m.tool_call_id === 'tc_forced_read_2',
  );
  assert.ok(forcedToolReplyMsg?.content);
  const forcedToolPayload = JSON.parse(forcedToolReplyMsg.content);
  assert.equal(forcedToolPayload.ok, false);
  assert.equal(forcedToolPayload.error.code, 'TOOL_NOT_ALLOWED_IN_FINAL_MODE');
  assert.equal(forcedToolPayload.error.retryable, true);
});
