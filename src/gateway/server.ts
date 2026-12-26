import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { chmodSync, lstatSync, mkdirSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { createConnection } from 'node:net';
import { once } from 'node:events';
import { dirname, resolve } from 'node:path';
import { z } from 'zod';
import { BudgetPolicySchema, GatewayRequestReceiptSchema, type RawUsage } from '../contracts/index.js';
import { withFileLock, type StorageRepository } from '../storage/index.js';
import { canonicalizeAndEstimateMessages } from '../review/engine/messages.js';
import { loadPriceTable, priceUsage, readUpstreamUsage } from '../review/engine/pricing.js';
import { reconstructChatRequest } from './whitelist.js';

const runId = z.string().regex(/^[A-Za-z0-9_-]{1,128}$/);
const fence = z.number().int().nonnegative();
const identification = { runId, fencingToken: fence };
const registerSchema = z.strictObject({ ...identification, attemptId: z.string().min(1),
  budget: BudgetPolicySchema, isP0RiskFile: z.boolean().optional() });
const revokeSchema = z.strictObject({ ...identification, abortInFlight: z.boolean().optional() });
const resumeSchema = z.strictObject({ dailyBudgetUsd: z.number().positive().optional() });
const sha = (token: string) => createHash('sha256').update(token).digest();
const shanghaiDay = new Intl.DateTimeFormat('sv-SE', { timeZone: 'Asia/Shanghai', dateStyle: 'short' });

type Lease = z.infer<typeof registerSchema> & {
  digest: Buffer; expires: number; revoked: boolean; requests: Set<AbortController>;
};
type Totals = { requests: number; input: number; output: number; cost: number };
type Reservation = { runId: string; day: string; input: number; output: number; cost: number };
export interface GatewayOptions {
  gatewaySocket: string; adminSocket: string; adminToken: string;
  apiKey: string; baseUrl: string; model?: string; receiptDir: string;
  repository: StorageRepository; priceTable?: string | object;
  dailyBudgetUsd: number; dailyBudgetAction?: 'pause_all' | 'p0_risk_only';
  leaseTtlMs?: number; clock?: () => Date; fetch?: typeof fetch;
  peerCredVerifier?: (request: IncomingMessage, channel: 'business' | 'admin') => boolean | Promise<boolean>;
  onDailyBudgetWarn?: (day: string, totalUsd: number) => void;
  opsGroupId?: string;
}

function json(response: ServerResponse, status: number, payload: object, headers: Record<string, string> = {}) {
  response.writeHead(status, { 'content-type': 'application/json', ...headers });
  response.end(JSON.stringify(payload));
}

async function readJson(request: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const part of request.iterator({ destroyOnReturn: false })) {
    const chunk = Buffer.from(part);
    total += chunk.length;
    if (total > 4 * 1024 * 1024) throw new Error('body_limit');
    chunks.push(chunk);
  }
  return chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
}

function authorization(request: IncomingMessage): string | undefined {
  return /^Bearer ([^\s]+)$/i.exec(request.headers.authorization ?? '')?.[1];
}

function connectFailure(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  if (error instanceof AggregateError) return error.errors.length > 0 && error.errors.every(connectFailure);
  const code = (error as NodeJS.ErrnoException).code;
  return code ? ['ENOTFOUND', 'EAI_AGAIN', 'ECONNREFUSED', 'ENETUNREACH', 'EHOSTUNREACH',
    'UND_ERR_CONNECT_TIMEOUT'].includes(code) : connectFailure(error.cause);
}

function missing(path: string) {
  try { return lstatSync(path); } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
  }
}

async function clearStaleSocket(path: string) {
  const original = missing(path);
  if (!original) return;
  if (!original.isSocket()) throw new Error('gateway_socket_path_occupied');
  const result = await new Promise<string>(done => {
    const probe = createConnection(path);
    const finish = (result: string) => { probe.destroy(); done(result); };
    probe.once('connect', () => finish('active'));
    probe.once('error', (error: NodeJS.ErrnoException) => finish(error.code ?? 'unknown'));
    probe.setTimeout(1000, () => finish('unknown'));
  });
  if (result !== 'ECONNREFUSED' && result !== 'ENOENT') throw new Error('gateway_socket_in_use');
  const current = missing(path);
  if (current?.isSocket() && current.ino === original.ino && current.dev === original.dev) unlinkSync(path);
}

async function listen(server: Server, path: string) {
  const parent = dirname(path);
  mkdirSync(parent, { recursive: true, mode: 0o700 });
  const stat = lstatSync(parent);
  if (!stat.isDirectory() || (stat.mode & 0o777) !== 0o700 || stat.uid !== process.getuid?.()) {
    throw new Error('gateway_requires_private_socket_directory');
  }
  await withFileLock(`${path}.lock`, async () => {
    await clearStaleSocket(path);
    server.listen(path);
    await once(server, 'listening');
    chmodSync(path, 0o600);
  });
}

function closeServer(server: Server) {
  server.closeAllConnections();
  return new Promise<void>(done => server.close(() => done()));
}

export async function startGateway(options: GatewayOptions) {
  const apiKey = options.apiKey?.trim();
  const adminToken = options.adminToken?.trim();
  if (!apiKey || !adminToken || apiKey === adminToken) throw new Error('gateway_credentials_invalid');
  const businessPath = resolve(options.gatewaySocket);
  const adminPath = resolve(options.adminSocket);
  if (businessPath === adminPath || [businessPath, adminPath].some(path => Buffer.byteLength(path) >= 104)) {
    throw new Error('gateway_socket_paths_invalid');
  }
  const clock = options.clock ?? (() => new Date());
  const repo = options.repository;
  const model = options.model ?? 'deepseek-flash';
  const table = loadPriceTable(options.priceTable);
  if (table.model !== model) throw new Error('gateway_pricing_model_mismatch');
  const upstream = new URL(options.baseUrl.replace(/\/+$/, '') + '/chat/completions');
  if (!['http:', 'https:'].includes(upstream.protocol) || upstream.username || upstream.password ||
    upstream.search || upstream.hash) throw new Error('gateway_upstream_invalid');
  if (upstream.protocol === 'http:' && !['127.0.0.1', 'localhost', '[::1]'].includes(upstream.hostname)) {
    throw new Error('gateway_upstream_requires_tls');
  }
  const action = options.dailyBudgetAction ?? 'pause_all';
  let dailyBudgetUsd = options.dailyBudgetUsd;
  let paused = false;
  const adminDigest = sha(adminToken);
  const leases = new Map<string, Lease>();
  const latestFence = new Map<string, number>();
  const inFlight = new Map<string, Reservation>();
  let settlementFailed = false;
  const budgetState = () => repo.getDailyBudgetStatus({ dailyBudgetUsd, action, now: clock() });
  budgetState();
  const receiptRoot = resolve(options.receiptDir);
  mkdirSync(receiptRoot, { recursive: true, mode: 0o700 });

  function runSpend(runId: string): Totals {
    const row = repo.db.prepare(`SELECT count(*) AS requests, coalesce(sum(prompt_tokens),0) AS input,
      coalesce(sum(completion_tokens),0) AS output,
      coalesce(sum(estimated_cost_usd),0) + coalesce(sum(CASE WHEN unknown_billing = 1 THEN coalesce(json_extract(details_json, '$.reservedCostUsd'), 0) ELSE 0 END), 0) AS cost
      FROM usage_and_audit_log WHERE run_id = ? AND event_type = 'gateway_usage'`).get(runId)!;
    return { requests: Number(row.requests), input: Number(row.input), output: Number(row.output), cost: Number(row.cost) };
  }

  async function admin(request: IncomingMessage, response: ServerResponse) {
    if (request.method === 'GET' && request.url === '/admin/health') {
      const daily = budgetState();
      return json(response, 200, {
        ok: !settlementFailed, model, dailyBudgetUsd,
        dailySpentUsd: daily.totalUsd,
        dailyUnknownReservedUsd: daily.unknownReservedUsd,
        dailyEffectiveSpentUsd: daily.effectiveSpentUsd,
        dailyBudgetAction: action, breakerTripped: daily.blocked || paused || settlementFailed,
        activeLeases: [...leases.values()].filter(lease => !lease.revoked && lease.expires > +clock()).length,
      });
    }
    if (request.method !== 'POST') return json(response, 404, { error: 'not_found' });
    const body = await readJson(request);
    if (request.url === '/admin/leases/register') {
      const input = registerSchema.parse(body);
      const current = latestFence.get(input.runId);
      const durable = repo.db.prepare('SELECT fencing_token, execution_status FROM review_jobs WHERE run_id = ?')
        .get(input.runId);
      if ((current !== undefined && current >= input.fencingToken) ||
        (durable && (durable.fencing_token !== input.fencingToken ||
          ['CANCELED', 'SUPERSEDED'].includes(String(durable.execution_status))))) {
        return json(response, 409, { error: 'lease_fenced' });
      }
      for (const lease of leases.values()) if (lease.runId === input.runId) lease.revoked = true;
      const taskToken = randomBytes(32).toString('base64url');
      const digest = sha(taskToken);
      latestFence.set(input.runId, input.fencingToken);
      const expires = +clock() + (options.leaseTtlMs ?? 15 * 60_000);
      leases.set(digest.toString('hex'), { ...input, digest, expires, revoked: false, requests: new Set() });
      return json(response, 200, { taskToken, expiresAt: new Date(expires).toISOString() });
    }
    if (request.url === '/admin/leases/revoke') {
      const input = revokeSchema.parse(body);
      latestFence.set(input.runId, Math.max(latestFence.get(input.runId) ?? -1, input.fencingToken));
      for (const lease of leases.values()) {
        if (lease.runId !== input.runId || lease.fencingToken > input.fencingToken) continue;
        lease.revoked = true;
        if (input.abortInFlight !== false) for (const active of lease.requests) active.abort('lease_revoked');
      }
      return json(response, 200, { revoked: true });
    }
    if (request.url === '/admin/budget/pause') {
      resumeSchema.parse(body);
      paused = true;
      return json(response, 200, { paused });
    }
    if (request.url === '/admin/budget/resume') {
      const input = resumeSchema.parse(body);
      dailyBudgetUsd = input.dailyBudgetUsd ?? dailyBudgetUsd;
      const daily = budgetState();
      if (daily.blocked || settlementFailed) return json(response, 409, daily);
      paused = false;
      return json(response, 200, daily);
    }
    return json(response, 404, { error: 'not_found' });
  }

  function settle(lease: Lease, requestId: string, occurredAt: Date,
    upstreamStatus: 'acknowledged' | 'failed' | 'unknown', usage: RawUsage, reservedCostUsd: number) {
    const pricing = priceUsage(usage, table, occurredAt);
    const rawUsage = { ...usage, unknownBilling: pricing.unknownBilling };
    const receipt = GatewayRequestReceiptSchema.parse({ requestId, runId: lease.runId,
      attemptId: lease.attemptId, fencingToken: lease.fencingToken, upstreamStatus, rawUsage,
      issuedAt: clock().toISOString() });
    const dir = resolve(receiptRoot, lease.runId);
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const stat = lstatSync(dir);
    if (!stat.isDirectory() || (stat.mode & 0o077)) throw new Error('unsafe_receipt_directory');
    const temp = resolve(dir, `${requestId}.tmp`);
    try {
      writeFileSync(temp, JSON.stringify(receipt), { mode: 0o600, flag: 'wx' });
      renameSync(temp, resolve(dir, `${requestId}.json`));
    } finally {
      if (missing(temp)) unlinkSync(temp);
    }
    const effectiveReservedCostUsd = pricing.unknownBilling && upstreamStatus !== 'failed'
      ? reservedCostUsd
      : undefined;
    const recorded = repo.recordDailyUsageAndCheckBudget({
      requestId, runId: lease.runId, attemptId: lease.attemptId, fencingToken: lease.fencingToken,
      usage: rawUsage, costUsd: pricing.costUsd, reservedCostUsd: effectiveReservedCostUsd,
      pricingSnapshotVersion: pricing.version,
      dailyBudgetUsd, occurredAt, now: clock(), action,
    });
    if (recorded.warn) {
      const day = shanghaiDay.format(occurredAt);
      if (options.opsGroupId) repo.enqueueIndependentDelivery({
        deliveryKey: `daily-budget:${day}`, channel: 'feishu', targetId: options.opsGroupId, itemType: 'ops',
        sourceEngine: 'kw_v1.3', payload: { text: '模型日预算已达到 80%。', occurredAt: clock().toISOString(), urgent: true },
      }, clock());
      try { options.onDailyBudgetWarn?.(day, repo.getDailyBudgetStatus({ dailyBudgetUsd, now: occurredAt }).effectiveSpentUsd); }
      catch { repo.recordAudit('gateway_budget_notification_failed'); }
    }
  }

  async function business(request: IncomingMessage, response: ServerResponse, lease: Lease) {
    if (request.method !== 'POST' || request.url !== '/v1/chat/completions') {
      return json(response, 404, { error: 'not_found' });
    }
    let body: unknown;
    try { body = await readJson(request); } catch { /* Invalid JSON follows the whitelist rejection path. */ }
    const outbound = reconstructChatRequest(body, model);
    if (!outbound) {
      repo.recordAudit('gateway_whitelist_rejected', clock());
      return json(response, 400, { error: 'invalid_chat_request' });
    }
    if (lease.revoked || lease.expires <= +clock()) return json(response, 409, { error: 'lease_fenced' });
    const now = clock();
    const daily = budgetState();
    const totals = runSpend(lease.runId);
    let reservedDaily = 0;
    for (const pending of inFlight.values()) {
      if (pending.day === daily.billingDayCst) reservedDaily += pending.cost;
      if (pending.runId !== lease.runId) continue;
      totals.requests++;
      totals.input += pending.input;
      totals.output += pending.output;
      totals.cost += pending.cost;
    }
    const canonical = canonicalizeAndEstimateMessages(outbound.messages, outbound.tools);
    if (!canonical.messages.length) return json(response, 400, { error: 'empty_chat_context' });
    outbound.messages = canonical.messages;
    const budget = lease.budget;
    const isFinalSubmitOnly = outbound.tools?.length === 1 && outbound.tools[0].function.name === 'submit_review';
    const isNonFinalExploration = Boolean(outbound.tools?.length) && !isFinalSubmitOnly;
    const rawRemainingOutput = budget.maxOutputTokens - totals.output;
    const maxAllowedOutput = isNonFinalExploration
      ? rawRemainingOutput - budget.reserveFinalOutputTokens
      : rawRemainingOutput;
    const output = Math.min(outbound.max_tokens ?? 4096, maxAllowedOutput);
    const input = canonical.estimatedTokens;
    const cost = (input * Math.max(table.peak.cache_miss, table.off_peak.cache_miss) +
      Math.max(0, output) * Math.max(table.peak.output, table.off_peak.output)) / table.tokens_per_unit;
    const p0Exception = action === 'p0_risk_only' && lease.isP0RiskFile === true;
    if (paused || settlementFailed || (!p0Exception &&
      (daily.blocked || daily.effectiveSpentUsd + reservedDaily + cost > dailyBudgetUsd))) {
      return json(response, 409, { error: 'daily_budget_blocked' });
    }
    if (totals.requests >= budget.maxRequests || totals.input + input > budget.maxInputTokens ||
      rawRemainingOutput <= 0 || totals.cost + cost > budget.maxCostUsd) {
      return json(response, 409, { error: 'run_budget_blocked' });
    }
    if (isNonFinalExploration && (
      totals.requests + budget.reserveFinalRequests >= budget.maxRequests ||
      totals.input + input + budget.reserveFinalInputTokens > budget.maxInputTokens ||
      maxAllowedOutput <= 0
    )) {
      return json(response, 409, { error: 'run_reserve_budget_protected' });
    }
    outbound.max_tokens = output;
    const requestId = randomUUID();
    const identity = { 'x-kwcr-request-id': requestId };
    inFlight.set(requestId, { runId: lease.runId, input, output, cost, day: daily.billingDayCst });
    const controller = new AbortController();
    lease.requests.add(controller);
    const close = () => { if (!response.writableEnded) controller.abort('client_closed'); };
    response.once('close', close);
    if (response.destroyed) controller.abort('client_closed');
    const first = setTimeout(() => controller.abort('first_byte_timeout'), budget.firstByteTimeoutMs);
    const wall = setTimeout(() => controller.abort('wall_clock_timeout'), budget.maxWallClockMs);
    let idle: ReturnType<typeof setTimeout> | undefined;
    let received = false;
    let usage: RawUsage = {};
    let status: 'acknowledged' | 'failed' | 'unknown' = 'unknown';
    let failure: { code: number; reason: string; headers?: Record<string, string> } | undefined;
    try {
      const up = await (options.fetch ?? fetch)(upstream, {
        method: 'POST', headers: { authorization: `Bearer ${apiKey}`, 'content-type': 'application/json' },
        body: JSON.stringify(outbound), signal: controller.signal, redirect: 'error',
      });
      if (!up.ok || !up.body) {
        void up.body?.cancel().catch(() => undefined);
        status = 'failed';
        const after = up.headers.get('retry-after');
        failure = up.status === 429
          ? { code: 429, reason: 'upstream_rate_limited', headers: after ? { 'retry-after': after } : undefined }
          : { code: 502, reason: 'upstream_rejected' };
      } else {
        const decoder = new TextDecoder();
        let pending = '';
        let done = false;
        let finished = false;
        const reader = up.body.getReader();
        const abort = () => void reader.cancel().catch(() => undefined);
        controller.signal.addEventListener('abort', abort, { once: true });
        try {
          for (;;) {
            controller.signal.throwIfAborted();
            const part = await reader.read();
            controller.signal.throwIfAborted();
            if (part.done) break;
            if (!part.value.length) continue;
            received = true;
            clearTimeout(first);
            clearTimeout(idle);
            idle = setTimeout(() => controller.abort('stream_idle_timeout'), budget.streamIdleTimeoutMs);
            pending += decoder.decode(part.value, { stream: true });
            if (pending.length > 4 * 1024 * 1024) throw new Error('upstream_line_limit');
            let end: number;
            while ((end = pending.indexOf('\n')) >= 0) {
              const line = pending.slice(0, end + 1);
              pending = pending.slice(end + 1);
              if (line.includes(apiKey)) throw new Error('upstream_credential_echo');
              if (line.startsWith('data:')) {
                const data = line.slice(5).trim();
                if (data === '[DONE]') { done = true; continue; }
                if (data) {
                  const chunk = JSON.parse(data);
                  if (chunk.error) throw new Error('upstream_stream_error');
                  usage = readUpstreamUsage(chunk) ?? usage;
                  finished ||= Array.isArray(chunk.choices) && chunk.choices.some(
                    (choice: { finish_reason?: string }) => !!choice.finish_reason);
                }
              }
              if (!response.headersSent) response.writeHead(200, { ...identity, 'content-type': 'text/event-stream' });
              if (!response.write(line)) await once(response, 'drain', { signal: controller.signal });
            }
            if (done) break;
          }
        } finally {
          controller.signal.removeEventListener('abort', abort);
          void reader.cancel().catch(() => undefined);
          reader.releaseLock();
        }
        if (!done || !finished || pending.trim()) throw new Error('upstream_incomplete');
        status = 'acknowledged';
      }
    } catch (error) {
      const abort = controller.signal.reason;
      if (controller.signal.aborted) {
        failure = { code: 504, reason: typeof abort === 'string' ? abort : 'upstream_timeout' };
      } else if (!received && connectFailure(error)) {
        status = 'failed';
        failure = { code: 503, reason: 'upstream_connect_failed', headers: { 'x-kwcr-safe-retry': 'connect' } };
      } else failure = { code: 502, reason: 'upstream_stream_failed' };
    } finally {
      clearTimeout(first); clearTimeout(idle); clearTimeout(wall);
      response.off('close', close);
      try { settle(lease, requestId, now, status, usage, cost); }
      catch {
        settlementFailed = true;
        failure = { code: 500, reason: 'gateway_settlement_failed' };
      }
      inFlight.delete(requestId);
      lease.requests.delete(controller);
    }
    if (response.destroyed) return;
    if (!failure) response.end('data: [DONE]\n\n');
    else if (response.headersSent) response.end(`data: ${JSON.stringify({ error: { message: failure.reason } })}\n\n`);
    else json(response, failure.code, { error: failure.reason }, { ...identity, ...failure.headers });
  }

  function server(channel: 'business' | 'admin') {
    return createServer((request, response) => {
      void (async () => {
        if (request.socket.remoteAddress || (options.peerCredVerifier &&
          !await options.peerCredVerifier(request, channel))) return json(response, 401, { error: 'unauthorized' });
        const token = authorization(request);
        if (!token) return json(response, 401, { error: 'unauthorized' });
        const digest = sha(token);
        if (channel === 'admin') {
          if (!timingSafeEqual(digest, adminDigest)) return json(response, 401, { error: 'unauthorized' });
          return admin(request, response);
        }
        const lease = leases.get(digest.toString('hex'));
        if (!timingSafeEqual(digest, lease?.digest ?? adminDigest) || !lease) {
          return json(response, 401, { error: 'unauthorized' });
        }
        if (lease.revoked || lease.expires <= +clock()) return json(response, 409, { error: 'lease_fenced' });
        return business(request, response, lease);
      })().catch(error => {
        if (response.destroyed) return;
        if (response.headersSent) response.destroy();
        else json(response, error instanceof z.ZodError || error instanceof SyntaxError ? 400 : 500,
          { error: 'gateway_request_failed' });
      });
    });
  }
  const businessServer = server('business');
  const adminServer = server('admin');
  try {
    await listen(businessServer, businessPath);
    await listen(adminServer, adminPath);
  } catch (error) {
    await Promise.all([closeServer(businessServer), closeServer(adminServer)]);
    throw error;
  }
  return { businessServer, adminServer, close: async () => {
    for (const lease of leases.values()) for (const controller of lease.requests) controller.abort('gateway_shutdown');
    await Promise.all([closeServer(businessServer), closeServer(adminServer)]);
  } };
}
