#!/usr/bin/env node
import { randomUUID } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, realpathSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { z } from 'zod';
import { BudgetPolicySchema, EXIT_CODES, type ReviewNotificationEvent } from '../contracts/index.js';
import { formatDoctorReport, runDoctor } from '../doctor/index.js';
import { startGateway } from '../gateway/index.js';
import {
  inspectReportFile,
  inspectStatsFromDb,
  type StatsOutputFormat,
} from '../observability/inspect.js';
import {
  FeishuAggregator,
  loadAccountMap,
  loadProjectRoutes,
} from '../publisher/feishu-aggregator/index.js';
import { createUdsFetch } from '../review/engine/uds-fetch.js';
import { migrate, openDb, StorageRepository } from '../storage/index.js';

export const ALL_SUBCOMMANDS = [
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
] as const;

export interface CliIo {
  stdout?: (text: string) => void;
  stderr?: (text: string) => void;
  env?: NodeJS.ProcessEnv;
  signal?: AbortSignal;
}

const MAIN_HELP = `kwcr - KW CodeReview Agent v1.3 CLI

Usage:
  kwcr <command> [options]

Commands:
  serve         Start MR discovery & orchestration service (Milestone 3)
  gateway       Start local UDS model billing & whitelist gateway
  ctl           Manage job leases and daily budget circuit breaker
  review        Execute sandboxed MR review loop (Milestone 2)
  verify        Verify raw review evidence & run P0 skeptic check (Milestone 2)
  publish       Publish verified review to GitLab & Outbox (Milestone 2)
  feishu-flush  Flush pending Feishu notifications (immediate|window|weekly-report)
  doctor        Run read-only environment & configuration diagnostics
  dashboard     Start local read-only observability dashboard (Milestone 3)
  inspect       Inspect a review report JSON or query SQLite metrics

Run "kwcr <command> --help" for command-specific options.`;

function ensurePrivateParentDir(filePath: string): void {
  mkdirSync(dirname(resolve(filePath)), { recursive: true, mode: 0o700 });
}

function parseJsonMap(raw: string | undefined, label: string): Record<string, string> {
  if (!raw || !raw.trim()) return {};
  const parsed = JSON.parse(raw) as unknown;
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`${label} must be a JSON object mapping group_id to string`);
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
    if (typeof v === 'string' && v.trim().length > 0) out[k] = v.trim();
  }
  return out;
}

async function callAdminJson(
  adminSocket: string,
  adminToken: string,
  path: string,
  body: Record<string, unknown>,
): Promise<{ status: number; data: unknown }> {
  const udsFetch = createUdsFetch(adminSocket);
  const res = await udsFetch(`http://kwcr-gateway.local${path}`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${adminToken}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(5_000),
  });
  const data = await res.json().catch(() => ({}));
  return { status: res.status, data };
}

async function handleGateway(args: string[], env: NodeJS.ProcessEnv, out: (s: string) => void, err: (s: string) => void, signal?: AbortSignal): Promise<number> {
  const { values } = parseArgs({
    args,
    options: {
      help: { type: 'boolean', short: 'h' },
    },
    strict: true,
  });
  if (values.help) {
    out(`Usage: kwcr gateway

Environment variables:
  DEEPSEEK_API_KEY          Upstream model API key (required)
  DEEPSEEK_BASE_URL         Upstream API base URL (required)
  KW_GATEWAY_ADMIN_TOKEN    Local admin UDS bearer token (required)
  KW_MODEL                  Allowed model identifier (default: deepseek-flash)
  KW_GATEWAY_SOCKET         Business UDS path (default: ./state/gateway.sock)
  KW_GATEWAY_ADMIN_SOCKET   Admin UDS path (default: ./state/gateway-admin.sock)
  KW_RECEIPT_DIR            Atomic gateway receipt directory (default: ./state/gateway-receipts)
  KW_DB_PATH                SQLite state database path (default: ./state/kwcr.sqlite)
  KW_DAILY_BUDGET_USD       Daily USD budget cap (default: 10)
  KW_DAILY_BUDGET_ACTION    pause_all | p0_risk_only (default: pause_all)
  KW_PRICE_TABLE_FILE       Price table JSON path (default: ./config/price-table.json)`);
    return EXIT_CODES.completed;
  }

  const apiKey = env.DEEPSEEK_API_KEY?.trim();
  const baseUrl = env.DEEPSEEK_BASE_URL?.trim();
  const adminToken = env.KW_GATEWAY_ADMIN_TOKEN?.trim();
  if (!apiKey || !baseUrl || !adminToken) {
    err('gateway requires DEEPSEEK_API_KEY, DEEPSEEK_BASE_URL, and KW_GATEWAY_ADMIN_TOKEN');
    return EXIT_CODES.failed;
  }

  const model = env.KW_MODEL?.trim() || 'deepseek-flash';
  const gatewaySocket = env.KW_GATEWAY_SOCKET?.trim() || './state/gateway.sock';
  const adminSocket = env.KW_GATEWAY_ADMIN_SOCKET?.trim() || './state/gateway-admin.sock';
  const receiptDir = env.KW_RECEIPT_DIR?.trim() || './state/gateway-receipts';
  const dbPath = env.KW_DB_PATH?.trim() || './state/kwcr.sqlite';
  const priceTable = env.KW_PRICE_TABLE_FILE?.trim() || './config/price-table.json';
  const dailyBudgetUsd = Number(env.KW_DAILY_BUDGET_USD ?? '10');
  const dailyBudgetAction = (env.KW_DAILY_BUDGET_ACTION?.trim() || 'pause_all') as 'pause_all' | 'p0_risk_only';
  if (!Number.isFinite(dailyBudgetUsd) || dailyBudgetUsd <= 0) {
    err('KW_DAILY_BUDGET_USD must be a positive number');
    return EXIT_CODES.failed;
  }
  if (!['pause_all', 'p0_risk_only'].includes(dailyBudgetAction)) {
    err('KW_DAILY_BUDGET_ACTION must be pause_all or p0_risk_only');
    return EXIT_CODES.failed;
  }

  ensurePrivateParentDir(dbPath);
  const db = openDb(dbPath);
  try {
    migrate(db);
    const repository = new StorageRepository(db);
    const gw = await startGateway({
      gatewaySocket,
      adminSocket,
      adminToken,
      apiKey,
      baseUrl,
      model,
      receiptDir,
      repository,
      priceTable,
      dailyBudgetUsd,
      dailyBudgetAction,
      opsGroupId: env.KW_OPS_GROUP_ID?.trim() || undefined,
    });

    out(`kwcr gateway listening (model=${model})`);
    await new Promise<void>((resolveStop) => {
      const stop = () => {
        process.off('SIGINT', stop);
        process.off('SIGTERM', stop);
        signal?.removeEventListener('abort', stop);
        resolveStop();
      };
      if (signal?.aborted) {
        stop();
        return;
      }
      process.once('SIGINT', stop);
      process.once('SIGTERM', stop);
      signal?.addEventListener('abort', stop, { once: true });
    });

    await gw.close();
    return EXIT_CODES.completed;
  } finally {
    db.close();
  }
}

const MrStateValueSchema = z.enum(['opened', 'merged', 'closed', 'superseded', 'draft', 'unknown']);
const MrStateSnapshotSchema = z.record(
  z.string().regex(/^[^:\s]+:[1-9]\d*$/, 'MR state snapshot key must match "<projectId>:<mrIid>"'),
  MrStateValueSchema,
);
type MrStateValue = z.infer<typeof MrStateValueSchema>;

async function handleFeishuFlush(args: string[], env: NodeJS.ProcessEnv, out: (s: string) => void, err: (s: string) => void): Promise<number> {
  // Hard security gate: fail-closed immediately if GITLAB_WRITE_TOKEN is present in environment.
  if ((env.GITLAB_WRITE_TOKEN ?? '') !== '') {
    err('Security error: feishu-flush refuses to run when GITLAB_WRITE_TOKEN is non-empty (fail-closed)');
    return EXIT_CODES.failed;
  }

  const { values } = parseArgs({
    args,
    options: {
      help: { type: 'boolean', short: 'h' },
      mode: { type: 'string' },
      config: { type: 'string' },
      accounts: { type: 'string' },
      db: { type: 'string' },
      'mr-state-file': { type: 'string' },
    },
    strict: true,
  });

  if (values.help) {
    out(`Usage: kwcr feishu-flush --mode <immediate|window|weekly-report> [options]

Options:
  --mode <mode>            Flush mode: immediate | window | weekly-report (required)
  --config <path>          Project routes YAML (default: KW_PROJECT_ROUTE_FILE or ./config/project-routes.yaml)
  --accounts <path>        Account map JSON (default: KW_ACCOUNT_MAP_FILE or ./config/account-map.json)
  --db <path>              SQLite database path (default: KW_DB_PATH or ./state/kwcr.sqlite)
  --mr-state-file <path>   Read-only MR state snapshot JSON (default: KW_MR_STATE_FILE)`);
    return EXIT_CODES.completed;
  }

  const mode = values.mode;
  if (mode !== 'immediate' && mode !== 'window' && mode !== 'weekly-report') {
    err('feishu-flush requires --mode immediate|window|weekly-report');
    return EXIT_CODES.failed;
  }

  if (values['mr-state-file'] !== undefined && !values['mr-state-file'].trim()) {
    err('--mr-state-file requires a non-empty file path');
    return EXIT_CODES.failed;
  }
  const mrStateFile = values['mr-state-file']?.trim() || env.KW_MR_STATE_FILE?.trim() || undefined;
  let mrStateMap: Record<string, MrStateValue> = {};
  if (mrStateFile) {
    try {
      mrStateMap = MrStateSnapshotSchema.parse(JSON.parse(readFileSync(mrStateFile, 'utf8')));
    } catch (error) {
      err(`Failed to load MR state snapshot (${mrStateFile}): ${error instanceof Error ? error.message : String(error)}`);
      return EXIT_CODES.failed;
    }
  }

  const routeFile = values.config ?? env.KW_PROJECT_ROUTE_FILE ?? './config/project-routes.yaml';
  const accountFile = values.accounts ?? env.KW_ACCOUNT_MAP_FILE ?? './config/account-map.json';
  const dbPath = values.db ?? env.KW_DB_PATH ?? './state/kwcr.sqlite';

  const routes = loadProjectRoutes(routeFile);
  const accounts = loadAccountMap(accountFile);
  const webhookMap = parseJsonMap(env.FEISHU_WEBHOOK_MAP, 'FEISHU_WEBHOOK_MAP');
  const secretMap = parseJsonMap(env.FEISHU_SIGN_SECRET_MAP, 'FEISHU_SIGN_SECRET_MAP');

  const targets: Record<string, { webhookUrl: string; secret: string }> = {};
  for (const [groupId, webhookUrl] of Object.entries(webhookMap)) {
    const secret = secretMap[groupId];
    if (webhookUrl && secret) {
      targets[groupId] = { webhookUrl, secret };
    }
  }

  ensurePrivateParentDir(dbPath);
  const db = openDb(dbPath);
  try {
    migrate(db);
    const repository = new StorageRepository(db);
    let unknownP1Count = 0;
    const resolveMrState = (event: ReviewNotificationEvent): MrStateValue => {
      const key = `${event.projectId}:${event.mrIid}`;
      const stateFromFile = Object.hasOwn(mrStateMap, key) ? mrStateMap[key] : undefined;
      if (stateFromFile !== undefined) {
        if (stateFromFile === 'unknown' && event.highestSeverity === 'P1') unknownP1Count += 1;
        return stateFromFile;
      }
      const latestJob = db
        .prepare(
          `SELECT execution_status, head_sha FROM review_jobs
           WHERE project_id = ? AND mr_iid = ?
           ORDER BY created_at DESC, rowid DESC LIMIT 1`,
        )
        .get(event.projectId, event.mrIid) as { execution_status: string; head_sha: string } | undefined;
      if (latestJob) {
        if (latestJob.execution_status === 'SUPERSEDED' || latestJob.head_sha !== event.headSha) {
          return 'superseded';
        }
        if (latestJob.execution_status === 'CANCELED') {
          return 'closed';
        }
      }
      if (event.highestSeverity === 'P1') unknownP1Count += 1;
      return 'unknown';
    };

    const aggregator = new FeishuAggregator({
      repository,
      routes,
      accounts,
      targets,
      gitlabBaseUrl: env.GITLAB_URL?.trim() || undefined,
      resolveMrState,
    });
    const result = await aggregator.flush(mode);
    if (mode === 'window') {
      const pendingReviewCount = Number(
        db
          .prepare(
            `SELECT count(*) AS n FROM publish_deliveries
             WHERE channel = 'feishu' AND item_type = 'review' AND delivery_status IN ('PENDING', 'RETRY_WAIT')`,
          )
          .get()?.n ?? 0,
      );
      if ((!mrStateFile && pendingReviewCount > 0) || (unknownP1Count > 0 && pendingReviewCount > 0)) {
        err(
          `Warning: feishu-flush --mode window left ${pendingReviewCount} pending review delivery item(s) with unverified MR state` +
            `${mrStateFile ? '' : ' (KW_MR_STATE_FILE / --mr-state-file not configured)'}. ` +
            'Provide a read-only scheduler MR state snapshot via KW_MR_STATE_FILE or --mr-state-file.',
        );
      }
    }
    out(JSON.stringify(result));
    return EXIT_CODES.completed;
  } finally {
    db.close();
  }
}

async function handleCtl(args: string[], env: NodeJS.ProcessEnv, out: (s: string) => void, err: (s: string) => void): Promise<number> {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      help: { type: 'boolean', short: 'h' },
      acquire: { type: 'boolean' },
      revoke: { type: 'boolean' },
      'run-id': { type: 'string' },
      'attempt-id': { type: 'string' },
      owner: { type: 'string' },
      'lease-ms': { type: 'string' },
      'fencing-token': { type: 'string' },
      status: { type: 'string' },
      'daily-budget-usd': { type: 'string' },
      'budget-json': { type: 'string' },
      'p0-risk': { type: 'boolean' },
      db: { type: 'string' },
      'admin-socket': { type: 'string' },
    },
    strict: true,
  });

  const action = positionals[0];
  if (values.help || !action) {
    out(`Usage:
  kwcr ctl lease --acquire --run-id <id> [--attempt-id <id>] [--owner <name>] [--lease-ms <ms>] [--db <path>] [--admin-socket <sock>]
  kwcr ctl lease --revoke --run-id <id> --fencing-token <n> [--status CANCELED|SUPERSEDED|QUEUED] [--db <path>] [--admin-socket <sock>]
  kwcr ctl pause [--admin-socket <sock>]
  kwcr ctl resume [--daily-budget-usd <n>] [--admin-socket <sock>]`);
    return values.help ? EXIT_CODES.completed : EXIT_CODES.failed;
  }

  const adminSocket = values['admin-socket'] ?? env.KW_GATEWAY_ADMIN_SOCKET;
  const adminToken = env.KW_GATEWAY_ADMIN_TOKEN?.trim();

  if (action === 'pause') {
    if (!adminSocket || !adminToken) {
      err('ctl pause requires --admin-socket (or KW_GATEWAY_ADMIN_SOCKET) and KW_GATEWAY_ADMIN_TOKEN');
      return EXIT_CODES.failed;
    }
    const res = await callAdminJson(adminSocket, adminToken, '/admin/budget/pause', {});
    out(JSON.stringify(res.data));
    return res.status === 200 ? EXIT_CODES.completed : EXIT_CODES.failed;
  }

  if (action === 'resume') {
    if (!adminSocket || !adminToken) {
      err('ctl resume requires --admin-socket (or KW_GATEWAY_ADMIN_SOCKET) and KW_GATEWAY_ADMIN_TOKEN');
      return EXIT_CODES.failed;
    }
    const payload: Record<string, unknown> = {};
    if (values['daily-budget-usd'] !== undefined) {
      const amount = Number(values['daily-budget-usd']);
      if (!Number.isFinite(amount) || amount <= 0) {
        err('--daily-budget-usd must be a positive number');
        return EXIT_CODES.failed;
      }
      payload.dailyBudgetUsd = amount;
    }
    const res = await callAdminJson(adminSocket, adminToken, '/admin/budget/resume', payload);
    out(JSON.stringify(res.data));
    return res.status === 200 ? EXIT_CODES.completed : EXIT_CODES.failed;
  }

  if (action === 'lease') {
    if (Boolean(values.acquire) === Boolean(values.revoke)) {
      err('ctl lease requires exactly one of --acquire or --revoke');
      return EXIT_CODES.failed;
    }
    const runId = values['run-id'];
    if (!runId) {
      err('ctl lease requires --run-id <id>');
      return EXIT_CODES.failed;
    }
    const dbPath = values.db ?? env.KW_DB_PATH ?? './state/kwcr.sqlite';

    if (values.acquire) {
      if (!existsSync(dbPath)) {
        err(`Database file not found: ${dbPath}`);
        return EXIT_CODES.failed;
      }
      const attemptId = values['attempt-id'] ?? `attempt-${randomUUID()}`;
      const owner = values.owner ?? `ctl-${process.pid}`;
      const leaseMs = Number(values['lease-ms'] ?? '900000');
      const db = openDb(dbPath);
      let fencingToken: number | undefined;
      try {
        const repo = new StorageRepository(db);
        fencingToken = repo.acquireLease({ runId, attemptId, owner, leaseMs });
      } finally {
        db.close();
      }
      if (fencingToken === undefined) {
        err(`Failed to acquire lease for runId=${runId}`);
        return EXIT_CODES.failed;
      }

      let gatewayLease: unknown;
      if (adminSocket && values['budget-json']) {
        if (!adminToken) {
          err('KW_GATEWAY_ADMIN_TOKEN is required when registering lease on admin socket');
          return EXIT_CODES.failed;
        }
        const budget = BudgetPolicySchema.parse(JSON.parse(values['budget-json']));
        const reg = await callAdminJson(adminSocket, adminToken, '/admin/leases/register', {
          runId,
          attemptId,
          fencingToken,
          budget,
          ...(values['p0-risk'] ? { isP0RiskFile: true } : {}),
        });
        if (reg.status !== 200) {
          err(`Gateway lease registration failed (HTTP ${reg.status})`);
          return EXIT_CODES.failed;
        }
        gatewayLease = reg.data;
      }
      out(JSON.stringify({ runId, attemptId, fencingToken, ...(gatewayLease ? { gateway: gatewayLease } : {}) }));
      return EXIT_CODES.completed;
    }

    // --revoke
    const tokenRaw = values['fencing-token'];
    if (tokenRaw === undefined) {
      err('ctl lease --revoke requires --fencing-token <n>');
      return EXIT_CODES.failed;
    }
    const fencingToken = Number(tokenRaw);
    if (!Number.isInteger(fencingToken) || fencingToken < 0) {
      err('--fencing-token must be a non-negative integer');
      return EXIT_CODES.failed;
    }
    const revokeStatus = (values.status ?? 'CANCELED') as 'CANCELED' | 'SUPERSEDED' | 'QUEUED';
    if (!['CANCELED', 'SUPERSEDED', 'QUEUED'].includes(revokeStatus)) {
      err('--status must be CANCELED, SUPERSEDED, or QUEUED');
      return EXIT_CODES.failed;
    }

    let nextFencingToken: number | undefined;
    if (existsSync(dbPath)) {
      const db = openDb(dbPath);
      try {
        const repo = new StorageRepository(db);
        nextFencingToken = repo.revokeLease(runId, fencingToken, revokeStatus);
      } finally {
        db.close();
      }
    }

    let gatewayRevoked = false;
    if (adminSocket) {
      if (!adminToken) {
        err('KW_GATEWAY_ADMIN_TOKEN is required when revoking lease on admin socket');
        return EXIT_CODES.failed;
      }
      const res = await callAdminJson(adminSocket, adminToken, '/admin/leases/revoke', {
        runId,
        fencingToken,
        abortInFlight: true,
      });
      if (res.status !== 200) {
        err(`Gateway lease revoke failed (HTTP ${res.status})`);
        return EXIT_CODES.failed;
      }
      gatewayRevoked = true;
    }

    if (nextFencingToken === undefined && !gatewayRevoked) {
      err(`Lease revoke did not match active runId=${runId} fencingToken=${fencingToken}`);
      return EXIT_CODES.failed;
    }
    out(JSON.stringify({ revoked: true, runId, nextFencingToken, gatewayRevoked }));
    return EXIT_CODES.completed;
  }

  err(`Unknown ctl subcommand: ${action}`);
  return EXIT_CODES.failed;
}

async function handleDoctor(args: string[], env: NodeJS.ProcessEnv, out: (s: string) => void): Promise<number> {
  const { values } = parseArgs({
    args,
    options: {
      help: { type: 'boolean', short: 'h' },
      config: { type: 'string' },
      accounts: { type: 'string' },
      rules: { type: 'string' },
      'gateway-admin-socket': { type: 'string' },
      'probe-receipts': { type: 'string' },
      json: { type: 'boolean' },
    },
    strict: true,
  });

  if (values.help) {
    out(`Usage: kwcr doctor [options]

Options:
  --config <path>                Project routes YAML file
  --accounts <path>              Account map JSON file
  --rules <path>                 Default review rules Markdown file
  --gateway-admin-socket <path>  Optional gateway admin UDS path to probe /admin/health
  --probe-receipts <path>        Optional sanitized remote probe receipts JSON
  --json                         Output structured JSON diagnostics`);
    return EXIT_CODES.completed;
  }

  const result = await runDoctor({
    configPath: values.config,
    accountsPath: values.accounts,
    rulesPath: values.rules,
    gatewayAdminSocket: values['gateway-admin-socket'],
    probeReceiptsPath: values['probe-receipts'],
    env,
  });

  if (values.json) {
    out(JSON.stringify(result, null, 2));
  } else {
    out(formatDoctorReport(result));
  }
  return result.ok ? EXIT_CODES.completed : EXIT_CODES.failed;
}

async function handleInspect(args: string[], env: NodeJS.ProcessEnv, out: (s: string) => void, err: (s: string) => void): Promise<number> {
  const { values } = parseArgs({
    args,
    options: {
      help: { type: 'boolean', short: 'h' },
      report: { type: 'string' },
      usage: { type: 'boolean' },
      stats: { type: 'boolean' },
      since: { type: 'string' },
      project: { type: 'string' },
      db: { type: 'string' },
      format: { type: 'string' },
    },
    strict: true,
  });

  if (values.help) {
    out(`Usage:
  kwcr inspect --report <file> [--usage]
  kwcr inspect --stats [--since 7d] [--project <id>] [--db <path>] [--format table|json|csv]`);
    return EXIT_CODES.completed;
  }

  if (Boolean(values.report) === Boolean(values.stats)) {
    err('inspect requires either --report <file> or --stats');
    return EXIT_CODES.failed;
  }

  if (values.report) {
    const { formatted } = inspectReportFile(values.report, { showUsage: Boolean(values.usage) });
    out(formatted);
    return EXIT_CODES.completed;
  }

  const format = (values.format ?? 'table') as StatsOutputFormat;
  if (!['table', 'json', 'csv'].includes(format)) {
    err('--format must be table, json, or csv');
    return EXIT_CODES.failed;
  }
  const dbPath = values.db ?? env.KW_DB_PATH ?? './state/kwcr.sqlite';
  const { formatted } = inspectStatsFromDb({
    dbPath,
    since: values.since ?? '7d',
    projectId: values.project,
    format,
  });
  out(formatted);
  return EXIT_CODES.completed;
}

function handleMilestonePlaceholder(
  command: string,
  milestone: 'Milestone 2' | 'Milestone 3',
  args: string[],
  out: (s: string) => void,
  err: (s: string) => void,
): number {
  const { values } = parseArgs({
    args,
    options: { help: { type: 'boolean', short: 'h' } },
    strict: false,
  });
  if (values.help) {
    out(`Usage: kwcr ${command} [options]\n\nNote: "${command}" is a placeholder scheduled for ${milestone}.`);
    return EXIT_CODES.failed;
  }
  err(`Command "${command}" is not implemented yet (scheduled for ${milestone}).`);
  return EXIT_CODES.failed;
}

export async function runCli(argv: string[], io: CliIo = {}): Promise<number> {
  const out = io.stdout ?? ((text: string) => console.log(text));
  const err = io.stderr ?? ((text: string) => console.error(text));
  const env = io.env ?? process.env;

  const [first, ...rest] = argv;
  if (!first || first === '--help' || first === '-h' || first === 'help') {
    out(MAIN_HELP);
    return EXIT_CODES.completed;
  }

  try {
    switch (first) {
      case 'gateway':
        return await handleGateway(rest, env, out, err, io.signal);
      case 'feishu-flush':
        return await handleFeishuFlush(rest, env, out, err);
      case 'ctl':
        return await handleCtl(rest, env, out, err);
      case 'doctor':
        return await handleDoctor(rest, env, out);
      case 'inspect':
        return await handleInspect(rest, env, out, err);
      case 'review':
      case 'verify':
      case 'publish':
        return handleMilestonePlaceholder(first, 'Milestone 2', rest, out, err);
      case 'serve':
      case 'dashboard':
        return handleMilestonePlaceholder(first, 'Milestone 3', rest, out, err);
      default:
        err(`Unknown command: "${first}". Run "kwcr --help" to list available commands.`);
        return EXIT_CODES.failed;
    }
  } catch (error) {
    err(error instanceof Error ? error.message : String(error));
    return EXIT_CODES.failed;
  }
}

function isDirectExecution(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(resolve(entry));
  } catch {
    return false;
  }
}

if (isDirectExecution()) {
  runCli(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (error) => {
      console.error(error instanceof Error ? error.message : String(error));
      process.exitCode = EXIT_CODES.failed;
    },
  );
}
