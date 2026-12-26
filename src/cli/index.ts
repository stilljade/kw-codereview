#!/usr/bin/env node
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { z } from 'zod';
import {
  BudgetPolicySchema,
  EXIT_CODES,
  GatewayRequestReceiptSchema,
  RawReviewReportSchema,
  ReviewRequestSchema,
  type ChangedRange,
  type CoverageEntry,
  type CoverageStatus,
  type EvidenceRef,
  type GatewayRequestReceipt,
  type ReviewNotificationEvent,
} from '../contracts/index.js';
import {
  assertServeCredentialsClean,
  DEFAULT_REVIEW_POLICY,
  loadReviewPolicy,
  startServe,
  type ServeExecutionConfig,
  type StartServeOptions,
} from '../controller/index.js';
import { formatDoctorReport, runDoctor } from '../doctor/index.js';
import { startGateway } from '../gateway/index.js';
import {
  assertDashboardCredentialsClean,
  registerDashboardRoutes,
  startDashboardServer,
} from '../observability/dashboard.js';
import {
  inspectReportFile,
  inspectStatsFromDb,
  type StatsOutputFormat,
} from '../observability/inspect.js';
import {
  buildContextMap,
  computeManifestHash,
  computeSnapshotHash,
  parseRepositoryDiff,
  type EmptyDiffReceipt,
  type PreloadedDiff,
} from '../preflight/index.js';
import {
  DiscoveryModeSchema,
  FeishuAggregator,
  loadAccountMap,
  loadProjectRoutes,
} from '../publisher/feishu-aggregator/index.js';
import { GitLabPublisher } from '../publisher/gitlab.js';
import { createUdsFetch, runReviewLoop } from '../review/engine/index.js';
import { loadPriceTable } from '../review/engine/pricing.js';
import { buildInitialReviewMessages } from '../review/prompts/index.js';
import { createReviewTools } from '../review/tools/index.js';
import { migrate, openDb, StorageRepository } from '../storage/index.js';
import {
  computeEvidencePackageDigest,
  verifyReviewPackage,
  type SkepticOutcomeInput,
  type VerifierNotificationContext,
} from '../verifier/index.js';
import {
  formatLocalCheckJson,
  resolveLocalCheckExitCode,
  runLocalCheck,
  type FailOnThreshold,
  type LocalOutputFormat,
} from '../local/index.js';
import {
  formatEvalCaseList,
  formatEvalReportJson,
  formatEvalReportMarkdown,
  loadEvalCases,
  runEvalSuite,
} from '../eval/index.js';

export const ALL_SUBCOMMANDS = [
  'check',
  'eval',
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
  fetchImpl?: typeof fetch;
}

const MAIN_HELP = `kwcr - KW CodeReview Agent v1.3 CLI

Usage:
  kwcr <command> [options]

Commands:
  check         Zero-config local Git repository CodeReview Agent (DeepSeek-first)
  eval          Run golden diff benchmark suite (recall, false-positive rate & cost)
  serve         Start MR discovery & orchestration service
  gateway       Start local UDS model billing & whitelist gateway
  ctl           Manage job leases and daily budget circuit breaker
  review        Execute sandboxed read-only MR review loop
  verify        Verify raw review evidence & commit verified results
  publish       Publish verified review deliveries to GitLab
  feishu-flush  Flush pending Feishu notifications (immediate|window|weekly-report)
  doctor        Run read-only environment & configuration diagnostics
  dashboard     Start local read-only observability dashboard
  inspect       Inspect a review report JSON or query SQLite metrics

Run "kwcr <command> --help" for command-specific options.`;

const CLI_DIR = dirname(fileURLToPath(import.meta.url));
const PACKAGE_ROOT = resolve(CLI_DIR, '../..');

function ensurePrivateParentDir(filePath: string): void {
  mkdirSync(dirname(resolve(filePath)), { recursive: true, mode: 0o700 });
}

function atomicWriteJson(targetPath: string, value: unknown): void {
  const absTarget = resolve(targetPath);
  ensurePrivateParentDir(absTarget);
  const tmpPath = `${absTarget}.${process.pid}.${randomUUID()}.tmp`;
  try {
    writeFileSync(tmpPath, JSON.stringify(value, null, 2), { flag: 'wx', mode: 0o600, flush: true });
    renameSync(tmpPath, absTarget);
  } catch (error) {
    try {
      if (existsSync(tmpPath)) unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup error while preserving original exception
    }
    throw error;
  }
}

function findForbiddenEnvVars(
  env: NodeJS.ProcessEnv,
  exactNames: readonly string[],
  prefixes: readonly string[],
): string[] {
  const hits: string[] = [];
  for (const [key, val] of Object.entries(env)) {
    if (typeof val !== 'string' || val.length === 0) continue;
    if (exactNames.includes(key) || prefixes.some((prefix) => key.startsWith(prefix))) {
      hits.push(key);
    }
  }
  return hits.sort();
}

function resolveDefaultConfigFile(relativePath: string): string {
  const cwdCandidate = resolve(relativePath);
  if (existsSync(cwdCandidate)) return cwdCandidate;
  return resolve(PACKAGE_ROOT, relativePath);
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

const SkepticOutcomeInputSchema = z.strictObject({
  findingId: z.string().min(1).optional(),
  findingFingerprint: z.string().min(1).optional(),
  locationEvidenceId: z.string().min(1).optional(),
  status: z.enum(['confirmed', 'p0_demoted_by_skeptic', 'skeptic_check_skipped']),
  demoteTo: z.enum(['P1', 'suspected']).optional(),
  note: z.string().optional(),
});

const VerifierNotificationContextSchema = z.strictObject({
  projectName: z.string().min(1),
  mrTitle: z.string(),
  mrUrl: z.url(),
  targetChatGroupId: z.string().min(1),
  reviewerOpenIds: z.array(z.string().min(1)).optional(),
});

function isRangeFullyCoveredLocally(
  range: ChangedRange,
  intervals: readonly { side: 'old' | 'new'; from: number; to: number }[],
): boolean {
  const checkSide = (side: 'old' | 'new', expected: [number, number] | undefined): boolean => {
    if (!expected) return true;
    const matching = intervals
      .filter((iv) => iv.side === side)
      .sort((a, b) => a.from - b.from || a.to - b.to);
    if (matching.length === 0) return false;
    let coveredUpTo = expected[0] - 1;
    for (const iv of matching) {
      if (iv.from > coveredUpTo + 1) break;
      if (iv.to > coveredUpTo) coveredUpTo = iv.to;
      if (coveredUpTo >= expected[1]) return true;
    }
    return coveredUpTo >= expected[1];
  };

  if (range.newRange) return checkSide('new', range.newRange);
  if (range.oldRange) return checkSide('old', range.oldRange);
  return intervals.length > 0;
}

function computePreliminaryCoverageStatus(
  ranges: readonly ChangedRange[],
  coverageEntries: readonly CoverageEntry[],
  evidences: readonly EvidenceRef[],
  emptyDiffReceipt: EmptyDiffReceipt | null,
): CoverageStatus {
  const requiredRanges = ranges.filter((r) => r.disposition === 'required');
  if (ranges.length === 0 && emptyDiffReceipt?.treesIdentical) {
    return 'full_physical_coverage';
  }
  if (requiredRanges.length === 0) {
    return 'unknown_coverage';
  }
  const evMap = new Map(evidences.map((ev) => [ev.id, ev]));
  const covMap = new Map(coverageEntries.map((c) => [c.rangeId, c]));
  let full = 0;
  let partial = 0;
  for (const range of requiredRanges) {
    const entry = covMap.get(range.id);
    if (!entry || entry.evidenceIds.length === 0) continue;
    const refs = entry.evidenceIds
      .map((id) => evMap.get(id))
      .filter((ev): ev is EvidenceRef => Boolean(ev));
    if (refs.length === 0) continue;
    const anyTruncated = refs.some((ev) => ev.truncated);
    if (!anyTruncated && isRangeFullyCoveredLocally(range, entry.deliveredIntervals)) {
      full += 1;
    } else {
      partial += 1;
    }
  }
  if (full === requiredRanges.length) return 'full_physical_coverage';
  if (full > 0 || partial > 0) return 'partial_physical_coverage';
  return 'unknown_coverage';
}

async function loadOrBuildPreloadedDiff(options: {
  snapshotDir: string;
  outputWorkDir: string;
  requestOutputWorkDir: string;
  baseSha: string;
  headSha: string;
  ranges: readonly ChangedRange[];
  signal?: AbortSignal;
}): Promise<PreloadedDiff> {
  const candidates = [
    join(resolve(options.outputWorkDir), 'preloaded-diff.json'),
    join(resolve(options.requestOutputWorkDir), 'preloaded-diff.json'),
    join(resolve(options.snapshotDir), 'preloaded-diff.json'),
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return JSON.parse(readFileSync(candidate, 'utf8')) as PreloadedDiff;
    }
  }

  // Minimal fallback: if snapshotDir is a bare git repo, delegate to parseRepositoryDiff.
  if (existsSync(join(resolve(options.snapshotDir), 'HEAD'))) {
    const parsed = await parseRepositoryDiff({
      bareRepoPath: resolve(options.snapshotDir),
      baseSha: options.baseSha,
      headSha: options.headSha,
      signal: options.signal,
    });
    return parsed.preloadedDiff;
  }

  // Fallback for read-only exported snapshots without preloaded-diff.json: synthesize minimal hunks from head/base trees.
  const hunks: PreloadedDiff['hunks'] = [];
  const textLines: string[] = [];
  for (const range of options.ranges) {
    if (range.disposition !== 'required') continue;
    const relPath = range.newPath ?? range.oldPath;
    if (!relPath) continue;
    const sideDir = range.newPath ? 'head' : 'base';
    const span = range.newPath ? range.newRange : range.oldRange;
    const absFile = join(resolve(options.snapshotDir), sideDir, relPath);
    if (!existsSync(absFile)) continue;
    const fileLines = readFileSync(absFile, 'utf8').replace(/\r\n/g, '\n').split('\n');
    const start = span ? Math.max(1, span[0]) : 1;
    const end = span ? Math.min(fileLines.length, span[1]) : fileLines.length;
    const header = `@@ -${range.oldRange ? `${range.oldRange[0]},${range.oldRange[1] - range.oldRange[0] + 1}` : '0,0'} +${range.newRange ? `${range.newRange[0]},${range.newRange[1] - range.newRange[0] + 1}` : '0,0'} @@`;
    const prefix = range.newPath ? '+' : '-';
    const lines = [header, ...fileLines.slice(start - 1, end).map((line) => `${prefix}${line}`)];
    hunks.push({
      rangeId: range.id,
      oldPath: range.oldPath,
      newPath: range.newPath,
      changeType: range.changeType,
      oldRange: range.oldRange,
      newRange: range.newRange,
      header,
      lines,
      lineTruncated: false,
      truncated: false,
      complete: true,
    });
    textLines.push(...lines);
  }
  return {
    text: textLines.join('\n'),
    hunks,
    totalLines: textLines.length,
    maxLines: 2000,
    maxLineBytes: 4096,
    lineTruncated: false,
    truncated: false,
    complete: true,
    coverageGaps: [],
  };
}

async function handleReview(
  args: string[],
  env: NodeJS.ProcessEnv,
  out: (s: string) => void,
  err: (s: string) => void,
  signal?: AbortSignal,
  fetchImpl?: typeof fetch,
): Promise<number> {
  const { values } = parseArgs({
    args,
    options: {
      help: { type: 'boolean', short: 'h' },
      request: { type: 'string' },
      out: { type: 'string' },
      'gateway-socket': { type: 'string' },
      'task-token': { type: 'string' },
      'snapshot-dir': { type: 'string' },
      'output-dir': { type: 'string' },
      'price-table': { type: 'string' },
      model: { type: 'string' },
      'default-rules': { type: 'string' },
      'project-rules': { type: 'string' },
    },
    strict: true,
  });

  if (values.help) {
    out(`Usage: kwcr review --request <json> [options]

Options:
  --request <json>         ReviewRequest JSON file path (required)
  --out <file>             Optional extra output path for raw-report JSON
  --gateway-socket <sock>  Local gateway UDS path (default: KW_GATEWAY_SOCKET)
  --task-token <tok>       Short-lived gateway task token (default: KW_TASK_TOKEN)
  --snapshot-dir <dir>     Immutable read-only snapshot dir (default: KW_SNAPSHOT_DIR or request)
  --output-dir <dir>       Writable output work dir (default: KW_OUTPUT_DIR or request)
  --price-table <path>     Price table JSON path (default: KW_PRICE_TABLE or config/price-table.json)
  --model <name>           Allowed model name (default: KW_MODEL or deepseek-flash)
  --default-rules <path>   Optional global default rules Markdown file
  --project-rules <path>   Optional project rules Markdown file`);
    return EXIT_CODES.completed;
  }

  // Hard zero-credential security gate (fail-closed)
  const forbiddenEnv = findForbiddenEnvVars(env, ['DEEPSEEK_API_KEY', 'GITLAB_WRITE_TOKEN'], ['FEISHU_']);
  if (forbiddenEnv.length > 0) {
    err(`Security error: review refuses to run with forbidden credential environment variable(s): ${forbiddenEnv.join(', ')}`);
    return EXIT_CODES.failed;
  }

  const requestPath = values.request?.trim();
  if (!requestPath) {
    err('review requires --request <json>');
    return EXIT_CODES.failed;
  }

  const request = ReviewRequestSchema.parse(JSON.parse(readFileSync(resolve(requestPath), 'utf8')));

  if (env.KW_RUN_ID && env.KW_RUN_ID !== request.runId) {
    err(`Identity mismatch: KW_RUN_ID (${env.KW_RUN_ID}) does not match request.runId (${request.runId})`);
    return EXIT_CODES.failed;
  }
  if (env.KW_ATTEMPT_ID && env.KW_ATTEMPT_ID !== request.attemptId) {
    err(`Identity mismatch: KW_ATTEMPT_ID (${env.KW_ATTEMPT_ID}) does not match request.attemptId (${request.attemptId})`);
    return EXIT_CODES.failed;
  }
  if (env.KW_FENCING_TOKEN !== undefined && env.KW_FENCING_TOKEN !== '') {
    const envFence = Number(env.KW_FENCING_TOKEN);
    if (!Number.isInteger(envFence) || envFence !== request.fencingToken) {
      err(`Identity mismatch: KW_FENCING_TOKEN (${env.KW_FENCING_TOKEN}) does not match request.fencingToken (${request.fencingToken})`);
      return EXIT_CODES.failed;
    }
  }

  const gatewaySocket = values['gateway-socket']?.trim() || env.KW_GATEWAY_SOCKET?.trim();
  const taskToken = values['task-token']?.trim() || env.KW_TASK_TOKEN?.trim();
  if (!gatewaySocket || !taskToken) {
    err('review requires --gateway-socket / KW_GATEWAY_SOCKET and --task-token / KW_TASK_TOKEN');
    return EXIT_CODES.failed;
  }

  const snapshotDir = resolve(
    values['snapshot-dir']?.trim() || env.KW_SNAPSHOT_DIR?.trim() || request.snapshot.readOnlySnapshotDir,
  );
  const outputWorkDir = resolve(
    values['output-dir']?.trim() || env.KW_OUTPUT_DIR?.trim() || request.snapshot.outputWorkDir,
  );
  mkdirSync(outputWorkDir, { recursive: true, mode: 0o700 });

  const priceTablePath =
    values['price-table']?.trim() ||
    env.KW_PRICE_TABLE?.trim() ||
    env.KW_PRICE_TABLE_FILE?.trim() ||
    resolveDefaultConfigFile('config/price-table.json');
  const model = values.model?.trim() || env.KW_MODEL?.trim() || 'deepseek-flash';
  const defaultRulesPath = values['default-rules']?.trim() || resolveDefaultConfigFile('config/default-rules.md');
  const projectRulesPath = values['project-rules']?.trim();

  let emptyDiffReceipt: EmptyDiffReceipt | null = null;
  for (const candidate of [
    join(outputWorkDir, 'empty-diff-receipt.json'),
    join(resolve(request.snapshot.outputWorkDir), 'empty-diff-receipt.json'),
    join(snapshotDir, 'empty-diff-receipt.json'),
  ]) {
    if (existsSync(candidate)) {
      emptyDiffReceipt = JSON.parse(readFileSync(candidate, 'utf8')) as EmptyDiffReceipt;
      break;
    }
  }

  const snapshotHash = computeSnapshotHash(snapshotDir, request.snapshot.baseSha, request.snapshot.headSha);
  if (snapshotHash !== request.snapshot.snapshotHash) {
    err('Snapshot integrity mismatch: recomputed snapshotHash does not match ReviewRequest');
    return EXIT_CODES.failed;
  }
  const manifestHash = computeManifestHash({
    ranges: request.ranges,
    riskChecks: request.riskChecks,
    lockfilePrechecks: request.lockfilePrechecks,
    emptyDiffReceipt,
  });
  if (manifestHash !== request.snapshot.manifestHash) {
    err('Manifest integrity mismatch: recomputed manifestHash does not match ReviewRequest');
    return EXIT_CODES.failed;
  }

  const preloadedDiff = await loadOrBuildPreloadedDiff({
    snapshotDir,
    outputWorkDir,
    requestOutputWorkDir: request.snapshot.outputWorkDir,
    baseSha: request.snapshot.baseSha,
    headSha: request.snapshot.headSha,
    ranges: request.ranges,
    signal,
  });

  const requestMeta = new Map<
    string,
    {
      requestId: string;
      status: 'sent' | 'acknowledged' | 'failed' | 'unknown';
      sentEvidenceIds: string[];
      issuedAt: string;
    }
  >();
  let inFlightRequestId: string | undefined;

  let suiteRef: ReturnType<typeof createReviewTools> | undefined;
  const markInFlightAcknowledged = () => {
    if (!inFlightRequestId) return;
    const meta = requestMeta.get(inFlightRequestId);
    if (meta && meta.status === 'sent') {
      meta.status = 'acknowledged';
      if (meta.sentEvidenceIds.length > 0) {
        suiteRef?.ledger.bindDeliveredRequestId(meta.sentEvidenceIds, meta.requestId);
      }
    }
    inFlightRequestId = undefined;
  };

  const suite = createReviewTools({
    snapshotDir,
    outputWorkDir,
    baseSha: request.snapshot.baseSha,
    headSha: request.snapshot.headSha,
    ranges: request.ranges,
    preloadedDiff,
    // Tools only run after the previous turn's SSE stream completed cleanly.
    getCurrentRequestId: () => {
      markInFlightAcknowledged();
      return undefined;
    },
  });
  suiteRef = suite;

  const baseFetch = fetchImpl ?? createUdsFetch(gatewaySocket);
  const trackingFetch: typeof fetch = async (input, init) => {
    const unboundEvidenceIds = suite.ledger
      .listEvidences()
      .filter((ev) => !ev.deliveredInRequestId)
      .map((ev) => ev.id);
    const response = await baseFetch(input, init);
    const reqId = response.headers.get('x-kwcr-request-id');
    if (reqId) {
      inFlightRequestId = reqId;
      requestMeta.set(reqId, {
        requestId: reqId,
        status: response.ok ? 'sent' : 'failed',
        sentEvidenceIds: unboundEvidenceIds,
        issuedAt: new Date().toISOString(),
      });
    }
    return response;
  };

  const contextMap = await buildContextMap({
    headDir: join(snapshotDir, 'head'),
    ranges: request.ranges,
    preloadedDiff,
    signal,
  });

  const messages = buildInitialReviewMessages({
    targetBranch: request.targetBranch,
    baseSha: request.snapshot.baseSha,
    headSha: request.snapshot.headSha,
    ranges: request.ranges,
    riskChecks: request.riskChecks,
    lockfilePrechecks: request.lockfilePrechecks,
    trustedRules: request.trustedRules,
    previousUnresolvedFindings: request.previousUnresolvedFindings,
    contextMap,
    preloadedDiff,
    defaultRulesPath,
    projectRulesPath,
  });

  const loopResult = await runReviewLoop({
    gatewaySocket,
    taskToken,
    model,
    messages,
    tools: suite.tools,
    budget: request.budget,
    priceTable: priceTablePath,
    reasoningEffort: request.reasoningEffort,
    signal,
    fetch: trackingFetch,
    validateSubmission: (submission) => {
      markInFlightAcknowledged();
      return suite.submitGate.validateForRunner(submission);
    },
  });

  if (loopResult.executionStatus === 'completed') {
    markInFlightAcknowledged();
  }

  const nowIso = new Date().toISOString();
  const gatewayReceipts: GatewayRequestReceipt[] = loopResult.requestIds.map((requestId) => {
    const tracked = requestMeta.get(requestId);
    const upstreamStatus: GatewayRequestReceipt['upstreamStatus'] =
      tracked?.status === 'acknowledged'
        ? 'acknowledged'
        : tracked?.status === 'failed'
          ? 'failed'
          : 'unknown';
    return GatewayRequestReceiptSchema.parse({
      requestId,
      runId: request.runId,
      attemptId: request.attemptId,
      fencingToken: request.fencingToken,
      upstreamStatus,
      rawUsage: {},
      issuedAt: tracked?.issuedAt ?? nowIso,
    });
  });

  const evidences = suite.ledger.listEvidences();
  const coverage = suite.ledger.buildCoverageEntries(request.ranges);
  const coverageStatus = computePreliminaryCoverageStatus(
    request.ranges,
    coverage,
    evidences,
    emptyDiffReceipt,
  );

  const manifestWithoutDigest = JSON.parse(
    JSON.stringify({
      manifestVersion: '1.3' as const,
      runId: request.runId,
      attemptId: request.attemptId,
      fencingToken: request.fencingToken,
      snapshotHash,
      manifestHash,
      evidences,
      coverage,
      gatewayReceipts,
    }),
  ) as {
    manifestVersion: '1.3';
    runId: string;
    attemptId: string;
    fencingToken: number;
    snapshotHash: string;
    manifestHash: string;
    evidences: EvidenceRef[];
    coverage: CoverageEntry[];
    gatewayReceipts: GatewayRequestReceipt[];
  };
  const packageDigest = computeEvidencePackageDigest(manifestWithoutDigest);

  const submission =
    loopResult.submission ??
    suite.submitGate.getAcceptedSubmission() ??
    suite.submitGate.getRetainedValidSubmission();
  const rawReport = RawReviewReportSchema.parse({
    schemaVersion: '1.3',
    runId: request.runId,
    attemptId: request.attemptId,
    fencingToken: request.fencingToken,
    reviewKey: request.reviewKey,
    snapshotHash,
    executionStatus: loopResult.executionStatus,
    coverageStatus,
    riskClosures: submission?.riskClosures ?? [],
    rawFindings: submission?.findings ?? [],
    unresolvedQuestions: submission?.unresolvedQuestions ?? [],
    limitations: submission?.limitations ?? [],
    terminationReason: loopResult.terminationReason,
    evidenceManifest: {
      ...manifestWithoutDigest,
      packageDigest,
    },
    usage: loopResult.usage,
  });

  const defaultReportPath = join(outputWorkDir, 'raw-report.json');
  atomicWriteJson(defaultReportPath, rawReport);
  if (values.out?.trim()) {
    const extraOut = resolve(values.out.trim());
    if (extraOut !== defaultReportPath) {
      atomicWriteJson(extraOut, rawReport);
    }
  }

  out(
    JSON.stringify({
      runId: rawReport.runId,
      attemptId: rawReport.attemptId,
      executionStatus: rawReport.executionStatus,
      coverageStatus: rawReport.coverageStatus,
      findingsCount: rawReport.rawFindings.length,
      terminationReason: rawReport.terminationReason,
    }),
  );
  return EXIT_CODES[rawReport.executionStatus];
}

async function handleVerify(
  args: string[],
  env: NodeJS.ProcessEnv,
  out: (s: string) => void,
  err: (s: string) => void,
): Promise<number> {
  const { values } = parseArgs({
    args,
    options: {
      help: { type: 'boolean', short: 'h' },
      request: { type: 'string' },
      report: { type: 'string' },
      'receipt-dir': { type: 'string' },
      'snapshot-dir': { type: 'string' },
      'output-dir': { type: 'string' },
      'empty-diff-receipt': { type: 'string' },
      db: { type: 'string' },
      'skeptic-outcomes': { type: 'string' },
      'notification-context': { type: 'string' },
      out: { type: 'string' },
      'max-age-check': { type: 'boolean' },
    },
    strict: true,
  });

  if (values.help) {
    out(`Usage: kwcr verify --request <json> --receipt-dir <dir> [options]

Options:
  --request <json>               ReviewRequest JSON file path (required)
  --report <json>                RawReviewReport JSON path (default: <outputWorkDir>/raw-report.json)
  --receipt-dir <dir>            Gateway authoritative receipt directory (required)
  --snapshot-dir <dir>           Immutable read-only snapshot dir (default: request)
  --output-dir <dir>             Frozen output work dir (default: request)
  --empty-diff-receipt <json>    Optional EmptyDiffReceipt JSON file
  --db <path>                    Optional SQLite DB path for online atomic CAS commit
  --skeptic-outcomes <json>      Optional control-plane P0 skeptic outcomes JSON array
  --notification-context <json>  Optional VerifierNotificationContext JSON object
  --out <json>                   Optional VerifiedReviewResult JSON output path
  --max-age-check                Enforce strict frozen artifact checks`);
    return EXIT_CODES.completed;
  }

  // Hard zero-credential security gate (fail-closed)
  const forbiddenEnv = findForbiddenEnvVars(env, ['DEEPSEEK_API_KEY', 'GITLAB_WRITE_TOKEN'], ['FEISHU_']);
  if (forbiddenEnv.length > 0) {
    err(`Security error: verify refuses to run with forbidden credential environment variable(s): ${forbiddenEnv.join(', ')}`);
    return EXIT_CODES.failed;
  }

  const requestPath = values.request?.trim();
  const receiptDir = values['receipt-dir']?.trim();
  if (!requestPath || !receiptDir) {
    err('verify requires --request <json> and --receipt-dir <dir>');
    return EXIT_CODES.failed;
  }

  const request = ReviewRequestSchema.parse(JSON.parse(readFileSync(resolve(requestPath), 'utf8')));
  const rawReport = values.report?.trim()
    ? RawReviewReportSchema.parse(JSON.parse(readFileSync(resolve(values.report.trim()), 'utf8')))
    : undefined;
  const emptyDiffReceipt = values['empty-diff-receipt']?.trim()
    ? (JSON.parse(readFileSync(resolve(values['empty-diff-receipt'].trim()), 'utf8')) as EmptyDiffReceipt)
    : undefined;
  const skepticOutcomes: SkepticOutcomeInput[] | undefined = values['skeptic-outcomes']?.trim()
    ? z.array(SkepticOutcomeInputSchema).parse(JSON.parse(readFileSync(resolve(values['skeptic-outcomes'].trim()), 'utf8')))
    : undefined;
  const notificationContext: VerifierNotificationContext | undefined = values['notification-context']?.trim()
    ? VerifierNotificationContextSchema.parse(JSON.parse(readFileSync(resolve(values['notification-context'].trim()), 'utf8')))
    : undefined;

  const dbPath = values.db?.trim();
  const outPath = values.out?.trim();
  if (outPath) {
    ensurePrivateParentDir(outPath);
  }

  if (dbPath && !existsSync(resolve(dbPath))) {
    err(`Database file not found: ${dbPath}`);
    return EXIT_CODES.failed;
  }

  const db = dbPath ? openDb(resolve(dbPath)) : undefined;
  try {
    let repository: StorageRepository | undefined;
    if (db) {
      migrate(db);
      repository = new StorageRepository(db);
    }

    const result = verifyReviewPackage({
      request,
      rawReport,
      receiptDir: resolve(receiptDir),
      readOnlySnapshotDir: values['snapshot-dir']?.trim() ? resolve(values['snapshot-dir'].trim()) : undefined,
      outputWorkDir: values['output-dir']?.trim() ? resolve(values['output-dir'].trim()) : undefined,
      emptyDiffReceipt,
      requireFrozenOutputDir: true,
      skepticOutcomes,
      repository,
      notificationContext,
      outputJsonPath: !repository && outPath ? resolve(outPath) : undefined,
    });

    if (repository && !result.committed) {
      err(`Verification CAS commit missed for runId=${request.runId} attemptId=${request.attemptId}`);
      return EXIT_CODES.failed;
    }

    if (repository && outPath) {
      atomicWriteJson(outPath, result.verifiedResult);
    }

    out(
      JSON.stringify({
        runId: result.verifiedResult.runId,
        attemptId: result.verifiedResult.attemptId,
        executionStatus: result.verifiedResult.executionStatus,
        coverageStatus: result.verifiedResult.coverageStatus,
        findingVerdict: result.verifiedResult.findingVerdict,
        highestSeverity: result.verifiedResult.highestSeverity,
        committed: result.committed,
        deliveryCount: result.deliveries.length,
      }),
    );

    if (result.verifiedResult.executionStatus === 'COMPLETED') return EXIT_CODES.completed;
    if (result.verifiedResult.executionStatus === 'PARTIAL') return EXIT_CODES.partial;
    return EXIT_CODES.failed;
  } finally {
    db?.close();
  }
}

async function handlePublish(
  args: string[],
  env: NodeJS.ProcessEnv,
  out: (s: string) => void,
  err: (s: string) => void,
  fetchImpl?: typeof fetch,
): Promise<number> {
  const { values } = parseArgs({
    args,
    options: {
      help: { type: 'boolean', short: 'h' },
      db: { type: 'string' },
      'project-id': { type: 'string' },
      'gitlab-url': { type: 'string' },
      'bot-username': { type: 'string' },
      'run-id': { type: 'string' },
      'timeout-ms': { type: 'string' },
    },
    strict: true,
  });

  if (values.help) {
    out(`Usage: kwcr publish --db <path> --project-id <id> --gitlab-url <url> --bot-username <name> [options]

Options:
  --db <path>             SQLite state database path (default: KW_DB_PATH)
  --project-id <id>       GitLab project ID (required)
  --gitlab-url <url>      GitLab base URL (default: GITLAB_URL)
  --bot-username <name>   GitLab bot username for author identity verification (required)
  --run-id <id>           Optional specific runId filter
  --timeout-ms <ms>       Optional per-request HTTP timeout in milliseconds

Environment variables:
  GITLAB_WRITE_TOKEN      Required GitLab write token (fail-closed if absent)`);
    return EXIT_CODES.completed;
  }

  // Hard credential isolation gate (fail-closed)
  const forbiddenEnv = findForbiddenEnvVars(env, ['DEEPSEEK_API_KEY'], ['FEISHU_']);
  if (forbiddenEnv.length > 0) {
    err(`Security error: publish refuses to run with forbidden credential environment variable(s): ${forbiddenEnv.join(', ')}`);
    return EXIT_CODES.failed;
  }

  const gitlabToken = env.GITLAB_WRITE_TOKEN?.trim();
  if (!gitlabToken) {
    err('Security error: publish requires non-empty GITLAB_WRITE_TOKEN in environment (fail-closed)');
    return EXIT_CODES.failed;
  }

  const dbPath = values.db?.trim() || env.KW_DB_PATH?.trim();
  const projectId = values['project-id']?.trim();
  const gitlabBaseUrl = values['gitlab-url']?.trim() || env.GITLAB_URL?.trim();
  const botUsername = values['bot-username']?.trim() || env.GITLAB_BOT_USERNAME?.trim();

  if (!dbPath || !projectId || !gitlabBaseUrl || !botUsername) {
    err('publish requires --db <path>, --project-id <id>, --gitlab-url <url>, and --bot-username <name>');
    return EXIT_CODES.failed;
  }

  let timeoutMs: number | undefined;
  if (values['timeout-ms'] !== undefined) {
    timeoutMs = Number(values['timeout-ms']);
    if (!Number.isInteger(timeoutMs) || timeoutMs <= 0) {
      err('--timeout-ms must be a positive integer');
      return EXIT_CODES.failed;
    }
  }

  const resolvedDbPath = resolve(dbPath);
  if (!existsSync(resolvedDbPath)) {
    err(`Database file not found: ${dbPath}`);
    return EXIT_CODES.failed;
  }

  const db = openDb(resolvedDbPath);
  try {
    migrate(db);
    const repository = new StorageRepository(db);
    const publisher = new GitLabPublisher({
      repository,
      gitlabBaseUrl,
      gitlabToken,
      projectId,
      botUsername,
      timeoutMs,
      fetchImpl,
    });
    await publisher.publish(values['run-id']?.trim() || undefined);
    out(JSON.stringify({ ok: true, projectId, runId: values['run-id']?.trim() ?? null }));
    return EXIT_CODES.completed;
  } finally {
    db.close();
  }
}

function parseCsvList(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw
    .split(',')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

function parsePort(raw: string, label: string): number {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new Error(`${label} must be an integer TCP port between 0 and 65535`);
  }
  const port = Number(trimmed);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`${label} must be an integer TCP port between 0 and 65535`);
  }
  return port;
}

function isSameSecret(left: string | undefined, right: string | undefined): boolean {
  if (!left || !right) return false;
  const a = createHash('sha256').update(left, 'utf8').digest();
  const b = createHash('sha256').update(right, 'utf8').digest();
  return timingSafeEqual(a, b);
}

async function waitForShutdownSignal(signal?: AbortSignal): Promise<void> {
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
}

async function handleServe(
  args: string[],
  env: NodeJS.ProcessEnv,
  out: (s: string) => void,
  err: (s: string) => void,
  signal?: AbortSignal,
  fetchImpl?: typeof fetch,
): Promise<number> {
  const { values } = parseArgs({
    args,
    options: {
      help: { type: 'boolean', short: 'h' },
      config: { type: 'string' },
      policy: { type: 'string' },
      db: { type: 'string' },
      'gitlab-url': { type: 'string' },
      'bot-username': { type: 'string' },
      mode: { type: 'string' },
      'writer-socket': { type: 'string' },
      'webhook-host': { type: 'string' },
      'webhook-port': { type: 'string' },
      'allowed-hosts': { type: 'string' },
      'allowed-origins': { type: 'string' },
      'dashboard-port': { type: 'string' },
      'gateway-socket': { type: 'string' },
      'gateway-admin-socket': { type: 'string' },
      'receipt-dir': { type: 'string' },
      'lease-dir': { type: 'string' },
      'cache-root': { type: 'string' },
      'snapshot-root': { type: 'string' },
      'output-root': { type: 'string' },
      'default-rules': { type: 'string' },
      'discover-only': { type: 'boolean' },
      once: { type: 'boolean' },
    },
    strict: true,
  });

  if (values.help) {
    out(`Usage: kwcr serve [options]

Options:
  --config <yaml>               Project routes YAML (default: KW_PROJECT_ROUTE_FILE or config/project-routes.yaml)
  --policy <yaml>               Review policy YAML (default: KW_POLICY_FILE or config/review-policy.yaml)
  --db <path>                   SQLite state database path (default: KW_DB_PATH or ./state/kwcr.sqlite)
  --gitlab-url <url>            GitLab base URL (default: GITLAB_URL, required)
  --bot-username <name>         GitLab bot username (default: GITLAB_BOT_USERNAME, required)
  --mode <mode>                 Discovery mode: pull_only | webhook | webhook_with_fallback | hybrid (default: KW_DISCOVERY_MODE or config)
  --writer-socket <sock>        Optional Path A UDS single-writer socket path (default: KW_WRITER_SOCKET)
  --webhook-host <host>         Webhook bind host (non-pull_only modes only, default: 127.0.0.1)
  --webhook-port <port>         Webhook bind port (non-pull_only modes only, default: 8080)
  --allowed-hosts <csv>         Allowed Host header values (default: KW_ALLOWED_HOSTS)
  --allowed-origins <csv>       Allowed Origin header values (default: KW_ALLOWED_ORIGINS)
  --dashboard-port <port>       Optional loopback port to mount read-only /dashboard (requires KW_DASHBOARD_AUTH_TOKEN)
  --gateway-socket <sock>       Gateway business UDS path (default: KW_GATEWAY_SOCKET; required unless --once --discover-only)
  --gateway-admin-socket <sock> Gateway admin UDS path (default: KW_GATEWAY_ADMIN_SOCKET; required unless --once --discover-only)
  --receipt-dir <dir>           Gateway receipt directory (default: KW_RECEIPT_DIR; required unless --once --discover-only)
  --lease-dir <dir>             Supervisor lease directory (default: KW_LEASE_DIR; required unless --once --discover-only)
  --cache-root <dir>            Bare Git repo cache directory (default: KW_CACHE_ROOT; required unless --once --discover-only)
  --snapshot-root <dir>         Read-only snapshot root directory (default: KW_SNAPSHOT_ROOT; required unless --once --discover-only)
  --output-root <dir>           Per-run writable output root directory (default: KW_OUTPUT_ROOT; required unless --once --discover-only)
  --default-rules <path>        Global default rules Markdown path (default: KW_DEFAULT_RULES_FILE; required unless --once --discover-only)
  --discover-only               Discovery-only inventory mode (ONLY permitted together with --once)
  --once                        Run one pollOnce() cycle, output JSON summary, and exit cleanly
  -h, --help                    Show this help message

Environment variables:
  GITLAB_READ_TOKEN             Required read-only GitLab token (fail-closed if empty)
  GITLAB_URL                    GitLab base URL (if --gitlab-url omitted)
  GITLAB_BOT_USERNAME           GitLab bot username (if --bot-username omitted)
  KW_GATEWAY_ADMIN_TOKEN        Required gateway admin token (env only; required unless --once --discover-only)
  KW_GATEWAY_SOCKET             Gateway business UDS path
  KW_GATEWAY_ADMIN_SOCKET       Gateway admin UDS path
  KW_RECEIPT_DIR                Gateway receipt directory
  KW_LEASE_DIR                  Supervisor lease directory
  KW_CACHE_ROOT                 Bare Git repo cache directory
  KW_SNAPSHOT_ROOT              Read-only snapshot root directory
  KW_OUTPUT_ROOT                Per-run writable output root directory
  KW_DEFAULT_RULES_FILE         Global default rules Markdown path
  KW_WEBHOOK_SECRET             Required in webhook / webhook_with_fallback / hybrid modes
  KW_INTERNAL_AUTH_SECRET       Required when --writer-socket / KW_WRITER_SOCKET is enabled
  KW_DASHBOARD_AUTH_TOKEN       Required when --dashboard-port is set (must differ from webhook/internal secrets)

Forbidden environment variables (fail-closed):
  DEEPSEEK_API_KEY, GITLAB_WRITE_TOKEN, FEISHU_*`);
    return EXIT_CODES.completed;
  }

  // Hard credential isolation gate (fail-closed)
  assertServeCredentialsClean(env);

  const gitlabReadToken = env.GITLAB_READ_TOKEN?.trim();
  if (!gitlabReadToken) {
    err('Security error: serve requires non-empty GITLAB_READ_TOKEN in environment (fail-closed)');
    return EXIT_CODES.failed;
  }

  const gitlabBaseUrl = values['gitlab-url']?.trim() || env.GITLAB_URL?.trim();
  const botUsername = values['bot-username']?.trim() || env.GITLAB_BOT_USERNAME?.trim();
  if (!gitlabBaseUrl || !botUsername) {
    err('serve requires --gitlab-url (or GITLAB_URL) and --bot-username (or GITLAB_BOT_USERNAME)');
    return EXIT_CODES.failed;
  }

  const configPath =
    values.config?.trim() ||
    env.KW_PROJECT_ROUTE_FILE?.trim() ||
    resolveDefaultConfigFile('config/project-routes.yaml');
  const routes = loadProjectRoutes(configPath);

  const explicitPolicyPath = values.policy?.trim() || env.KW_POLICY_FILE?.trim();
  const defaultPolicyPath = resolveDefaultConfigFile('config/review-policy.yaml');
  const policy = explicitPolicyPath
    ? loadReviewPolicy(explicitPolicyPath)
    : existsSync(defaultPolicyPath)
      ? loadReviewPolicy(defaultPolicyPath)
      : DEFAULT_REVIEW_POLICY;

  const rawMode = values.mode?.trim() || env.KW_DISCOVERY_MODE?.trim() || routes.discovery.mode;
  const parsedMode = DiscoveryModeSchema.safeParse(rawMode);
  if (!parsedMode.success) {
    err(
      `Invalid discovery mode "${rawMode}": expected pull_only, webhook, webhook_with_fallback, or hybrid`,
    );
    return EXIT_CODES.failed;
  }
  const discoveryMode = parsedMode.data;

  const rawDbPath = values.db?.trim() || env.KW_DB_PATH?.trim() || './state/kwcr.sqlite';
  const resolvedDbPath = rawDbPath === ':memory:' ? ':memory:' : resolve(rawDbPath);
  const writerSocketPath =
    values['writer-socket']?.trim() || env.KW_WRITER_SOCKET?.trim() || undefined;
  const webhookHost = values['webhook-host']?.trim() || undefined;
  const webhookPort =
    values['webhook-port'] !== undefined
      ? parsePort(values['webhook-port'], '--webhook-port')
      : undefined;

  const allowedHostsRaw = values['allowed-hosts'] ?? env.KW_ALLOWED_HOSTS;
  const allowedOriginsRaw = values['allowed-origins'] ?? env.KW_ALLOWED_ORIGINS;
  const allowedHosts = allowedHostsRaw !== undefined ? parseCsvList(allowedHostsRaw) : undefined;
  const allowedOrigins =
    allowedOriginsRaw !== undefined ? parseCsvList(allowedOriginsRaw) : undefined;

  let attachRoutes: StartServeOptions['attachRoutes'];
  let dashboardHttp: StartServeOptions['dashboardHttp'];
  if (values['dashboard-port'] !== undefined) {
    const dashboardPort = parsePort(values['dashboard-port'], '--dashboard-port');
    const rawDashboardToken = env.KW_DASHBOARD_AUTH_TOKEN;
    const dashboardToken = rawDashboardToken?.trim();
    if (!dashboardToken || /\s/.test(rawDashboardToken ?? '')) {
      err(
        'Security error: serve --dashboard-port requires non-empty KW_DASHBOARD_AUTH_TOKEN without whitespace',
      );
      return EXIT_CODES.failed;
    }
    const webhookSecret = env.KW_WEBHOOK_SECRET?.trim();
    const internalSecret = env.KW_INTERNAL_AUTH_SECRET?.trim();
    if (
      isSameSecret(dashboardToken, webhookSecret) ||
      isSameSecret(dashboardToken, internalSecret)
    ) {
      err(
        'Security error: KW_DASHBOARD_AUTH_TOKEN must not equal KW_WEBHOOK_SECRET or KW_INTERNAL_AUTH_SECRET',
      );
      return EXIT_CODES.failed;
    }

    let fxUsdToCny: number | undefined;
    const fxRaw = env.KW_FX_USD_TO_CNY?.trim();
    if (fxRaw) {
      fxUsdToCny = Number(fxRaw);
      if (!Number.isFinite(fxUsdToCny) || fxUsdToCny <= 0) {
        err('KW_FX_USD_TO_CNY must be a positive number');
        return EXIT_CODES.failed;
      }
    }

    const explicitPricePath = env.KW_PRICE_TABLE_FILE?.trim() || env.KW_PRICE_TABLE?.trim();
    const defaultPricePath = resolveDefaultConfigFile('config/price-table.json');
    const priceTable = explicitPricePath
      ? loadPriceTable(resolve(explicitPricePath))
      : existsSync(defaultPricePath)
        ? loadPriceTable(defaultPricePath)
        : undefined;

    dashboardHttp = { host: '127.0.0.1', port: dashboardPort };
    attachRoutes = (app) => {
      registerDashboardRoutes(app, {
        dbPath: resolvedDbPath,
        authToken: dashboardToken,
        host: '127.0.0.1',
        port: dashboardPort,
        allowedHosts,
        allowedOrigins,
        fxUsdToCny,
        dailyBudgetUsd: policy.budget_defaults.daily_budget_usd,
        dailyBudgetAction: policy.budget_defaults.action,
        priceTable,
      });
    };
  }

  const discoverOnly = Boolean(values['discover-only']);
  if (discoverOnly && !values.once) {
    err('serve --discover-only is only allowed together with --once');
    return EXIT_CODES.failed;
  }

  let executionConfig: ServeExecutionConfig | undefined;
  if (!discoverOnly) {
    const gatewaySocket = values['gateway-socket']?.trim() || env.KW_GATEWAY_SOCKET?.trim() || '';
    const adminSocket =
      values['gateway-admin-socket']?.trim() || env.KW_GATEWAY_ADMIN_SOCKET?.trim() || '';
    const adminToken = env.KW_GATEWAY_ADMIN_TOKEN?.trim() || '';
    const receiptDir = values['receipt-dir']?.trim() || env.KW_RECEIPT_DIR?.trim() || '';
    const leaseDir = values['lease-dir']?.trim() || env.KW_LEASE_DIR?.trim() || '';
    const cacheRoot = values['cache-root']?.trim() || env.KW_CACHE_ROOT?.trim() || '';
    const snapshotRoot = values['snapshot-root']?.trim() || env.KW_SNAPSHOT_ROOT?.trim() || '';
    const outputRoot = values['output-root']?.trim() || env.KW_OUTPUT_ROOT?.trim() || '';
    const defaultRulesPath =
      values['default-rules']?.trim() ||
      env.KW_DEFAULT_RULES_FILE?.trim() ||
      env.KW_DEFAULT_RULES?.trim() ||
      '';
    const explicitPricePath = env.KW_PRICE_TABLE_FILE?.trim() || env.KW_PRICE_TABLE?.trim();

    const missingExec: string[] = [];
    if (!gatewaySocket) missingExec.push('--gateway-socket / KW_GATEWAY_SOCKET');
    if (!adminSocket) missingExec.push('--gateway-admin-socket / KW_GATEWAY_ADMIN_SOCKET');
    if (!adminToken) missingExec.push('KW_GATEWAY_ADMIN_TOKEN');
    if (!receiptDir) missingExec.push('--receipt-dir / KW_RECEIPT_DIR');
    if (!leaseDir) missingExec.push('--lease-dir / KW_LEASE_DIR');
    if (!cacheRoot) missingExec.push('--cache-root / KW_CACHE_ROOT');
    if (!snapshotRoot) missingExec.push('--snapshot-root / KW_SNAPSHOT_ROOT');
    if (!outputRoot) missingExec.push('--output-root / KW_OUTPUT_ROOT');
    if (!defaultRulesPath) missingExec.push('--default-rules / KW_DEFAULT_RULES_FILE');

    if (missingExec.length > 0) {
      err(
        `serve requires execution configuration (${missingExec.join(', ')}) unless running with --once --discover-only`,
      );
      return EXIT_CODES.failed;
    }

    executionConfig = {
      gatewaySocket,
      adminSocket,
      adminToken,
      receiptDir,
      leaseDir,
      cacheRoot,
      snapshotRoot,
      outputRoot,
      defaultRulesPath,
      reviewCliPath: resolve(PACKAGE_ROOT, 'dist/cli/index.js'),
      priceTablePath: explicitPricePath ? resolve(explicitPricePath) : undefined,
    };
  }

  const handle = await startServe({
    routes,
    policy,
    env,
    dbPath: resolvedDbPath,
    gitlabBaseUrl,
    gitlabReadToken,
    botUsername,
    gitlabFetch: fetchImpl,
    discoveryMode,
    executionConfig,
    discoverOnly,
    enableUdsWriter: Boolean(writerSocketPath),
    writerSocketPath,
    allowedHosts,
    allowedOrigins,
    webhookHost,
    webhookPort,
    attachRoutes,
    dashboardHttp,
    enablePollTimer: !values.once,
  });

  try {
    if (values.once) {
      const poll = await handle.pollOnce();
      if (!discoverOnly) {
        await handle.scheduler.drain();
      }
      out(
        JSON.stringify({
          mode: handle.discoveryMode,
          recovery: handle.recovery,
          poll,
        }),
      );
      return EXIT_CODES.completed;
    }

    out(
      JSON.stringify({
        status: 'listening',
        mode: handle.discoveryMode,
        recovery: handle.recovery,
        udsWriter: handle.udsWriter?.socketPath ?? null,
        webhookListening: Boolean(handle.webhookServer),
        dashboardListening: Boolean(handle.dashboardServer),
      }),
    );
    await waitForShutdownSignal(signal);
    return EXIT_CODES.completed;
  } finally {
    await handle.close();
  }
}

async function handleDashboard(
  args: string[],
  env: NodeJS.ProcessEnv,
  out: (s: string) => void,
  err: (s: string) => void,
  signal?: AbortSignal,
): Promise<number> {
  const { values } = parseArgs({
    args,
    options: {
      help: { type: 'boolean', short: 'h' },
      db: { type: 'string' },
      host: { type: 'string' },
      port: { type: 'string' },
      project: { type: 'string' },
      'allowed-hosts': { type: 'string' },
      'allowed-origins': { type: 'string' },
      'fx-usd-to-cny': { type: 'string' },
      'daily-budget-usd': { type: 'string' },
      'daily-budget-action': { type: 'string' },
      'price-table': { type: 'string' },
    },
    strict: true,
  });

  if (values.help) {
    out(`Usage: kwcr dashboard [options]

Options:
  --db <path>                       SQLite state database path (default: KW_DB_PATH or ./state/kwcr.sqlite)
  --host <host>                     Bind host (default: 127.0.0.1)
  --port <port>                     Bind port (default: KW_DASHBOARD_PORT or 8787)
  --project <id>                    Optional single-project scope lock
  --allowed-hosts <csv>             Additional allowed Host headers (default: KW_ALLOWED_HOSTS)
  --allowed-origins <csv>           Additional allowed Origin headers (default: KW_ALLOWED_ORIGINS)
  --fx-usd-to-cny <rate>            Optional USD-to-CNY exchange rate (default: KW_FX_USD_TO_CNY)
  --daily-budget-usd <usd>          Optional daily USD budget limit (default: KW_DAILY_BUDGET_USD)
  --daily-budget-action <action>    pause_all | p0_risk_only (default: KW_DAILY_BUDGET_ACTION)
  --price-table <path>              Price table JSON path (default: KW_PRICE_TABLE_FILE or KW_PRICE_TABLE)
  -h, --help                        Show this help message

Environment variables:
  KW_DASHBOARD_AUTH_TOKEN           Required Bearer token (env only; CLI token flags are forbidden)

Forbidden environment variables (fail-closed):
  DEEPSEEK_API_KEY, GITLAB_READ_TOKEN, GITLAB_WRITE_TOKEN, FEISHU_*, KW_WEBHOOK_SECRET`);
    return EXIT_CODES.completed;
  }

  // Hard credential isolation gate (fail-closed)
  assertDashboardCredentialsClean(env);

  const rawAuthToken = env.KW_DASHBOARD_AUTH_TOKEN;
  const authToken = rawAuthToken?.trim();
  if (!authToken || /\s/.test(rawAuthToken ?? '')) {
    err(
      'Security error: dashboard requires non-empty KW_DASHBOARD_AUTH_TOKEN in environment without whitespace',
    );
    return EXIT_CODES.failed;
  }

  const rawDbPath = values.db?.trim() || env.KW_DB_PATH?.trim() || './state/kwcr.sqlite';
  const dbPath = rawDbPath === ':memory:' ? ':memory:' : resolve(rawDbPath);
  const host = values.host?.trim() || '127.0.0.1';
  const port = parsePort(values.port ?? env.KW_DASHBOARD_PORT ?? '8787', '--port');
  const projectId = values.project?.trim() || undefined;

  const allowedHostsRaw = values['allowed-hosts'] ?? env.KW_ALLOWED_HOSTS;
  const allowedOriginsRaw = values['allowed-origins'] ?? env.KW_ALLOWED_ORIGINS;
  const allowedHosts = allowedHostsRaw !== undefined ? parseCsvList(allowedHostsRaw) : undefined;
  const allowedOrigins =
    allowedOriginsRaw !== undefined ? parseCsvList(allowedOriginsRaw) : undefined;

  let fxUsdToCny: number | undefined;
  const fxRaw = values['fx-usd-to-cny']?.trim() || env.KW_FX_USD_TO_CNY?.trim();
  if (fxRaw) {
    fxUsdToCny = Number(fxRaw);
    if (!Number.isFinite(fxUsdToCny) || fxUsdToCny <= 0) {
      err('--fx-usd-to-cny / KW_FX_USD_TO_CNY must be a positive number');
      return EXIT_CODES.failed;
    }
  }

  let dailyBudgetUsd: number | undefined;
  const budgetRaw = values['daily-budget-usd']?.trim() || env.KW_DAILY_BUDGET_USD?.trim();
  if (budgetRaw) {
    dailyBudgetUsd = Number(budgetRaw);
    if (!Number.isFinite(dailyBudgetUsd) || dailyBudgetUsd <= 0) {
      err('--daily-budget-usd / KW_DAILY_BUDGET_USD must be a positive number');
      return EXIT_CODES.failed;
    }
  }

  let dailyBudgetAction: 'pause_all' | 'p0_risk_only' | undefined;
  const actionRaw = values['daily-budget-action']?.trim() || env.KW_DAILY_BUDGET_ACTION?.trim();
  if (actionRaw) {
    if (actionRaw !== 'pause_all' && actionRaw !== 'p0_risk_only') {
      err('--daily-budget-action / KW_DAILY_BUDGET_ACTION must be pause_all or p0_risk_only');
      return EXIT_CODES.failed;
    }
    dailyBudgetAction = actionRaw;
  }

  const explicitPriceTable =
    values['price-table']?.trim() ||
    env.KW_PRICE_TABLE_FILE?.trim() ||
    env.KW_PRICE_TABLE?.trim();
  const defaultPriceTable = resolveDefaultConfigFile('config/price-table.json');
  const priceTable = explicitPriceTable
    ? loadPriceTable(resolve(explicitPriceTable))
    : existsSync(defaultPriceTable)
      ? loadPriceTable(defaultPriceTable)
      : undefined;

  const srv = await startDashboardServer({
    dbPath,
    authToken,
    host,
    port,
    projectId,
    allowedHosts,
    allowedOrigins,
    fxUsdToCny,
    dailyBudgetUsd,
    dailyBudgetAction,
    priceTable,
  });

  try {
    out(
      JSON.stringify({
        status: 'listening',
        url: srv.url,
        projectId: projectId ?? null,
      }),
    );
    await waitForShutdownSignal(signal);
    return EXIT_CODES.completed;
  } finally {
    await srv.close();
  }
}

async function handleCheck(
  args: string[],
  env: NodeJS.ProcessEnv,
  out: (s: string) => void,
  err: (s: string) => void,
  signal?: AbortSignal,
  fetchImpl?: typeof fetch,
): Promise<number> {
  const { values } = parseArgs({
    args,
    options: {
      help: { type: 'boolean', short: 'h' },
      repo: { type: 'string' },
      staged: { type: 'boolean' },
      base: { type: 'string' },
      'include-uncommitted': { type: 'boolean' },
      range: { type: 'string' },
      model: { type: 'string' },
      'base-url': { type: 'string' },
      'env-file': { type: 'string' },
      'price-table': { type: 'string' },
      rules: { type: 'string' },
      'no-project-rules': { type: 'boolean' },
      'no-skeptic': { type: 'boolean' },
      'reasoning-effort': { type: 'string' },
      thinking: { type: 'string' },
      'max-cost-usd': { type: 'string' },
      format: { type: 'string' },
      out: { type: 'string' },
      db: { type: 'string' },
      'fail-on': { type: 'string' },
      'fx-usd-to-cny': { type: 'string' },
    },
    strict: true,
  });

  if (values.help) {
    out(`Usage: kwcr check [options]

Zero-config local Git repository CodeReview Agent (DeepSeek-first, 100% read-only on target repo).

Options:
  --repo <dir>                       Target Git repository directory (default: current directory)
  --staged                           Review staged changes in index vs HEAD
  --base <ref>                       Review committed changes since merge-base(<ref>, HEAD)
  --include-uncommitted              Include working-tree changes when combined with --base <ref>
  --range <base..head>               Review explicit commit range (<A..B> or <A...B>)
  --model <name>                     Model identifier (default: KW_MODEL / DEEPSEEK_MODEL / deepseek-chat)
  --base-url <url>                   OpenAI-compatible base URL (default: https://api.deepseek.com)
  --env-file <path>                  Load API key / defaults from explicit env file (also auto-loads ~/.kwcr.env)
  --price-table <path>               Optional custom price-table JSON path
  --rules <path>                     Optional global review rules Markdown path
  --no-project-rules                 Ignore repository .kwcr-rules.md / .kwcr/rules.md
  --no-skeptic                       Skip P0 skeptic counter-proof verification pass
  --reasoning-effort <level>         Optional reasoning_effort: low | medium | high | max
  --thinking <state>                 Optional thinking mode: enabled | disabled
  --max-cost-usd <usd>               Per-run USD budget cap (default: 5)
  --format <markdown|json>           Terminal & --out output format (default: markdown)
  --out <file>                       Atomically write report to file (mode 0600)
  --db <path>                        Persist verified review & usage into SQLite DB (queryable via kwcr inspect --stats)
  --fail-on <none|p0|p1>             Exit with code 1 when verified findings hit threshold (default: none)
  --fx-usd-to-cny <rate>             Optional USD-to-CNY exchange rate for cost display
  -h, --help                         Show this help message

Environment variables (CLI --api-key is strictly forbidden):
  KW_API_KEY / DEEPSEEK_API_KEY / OPENAI_API_KEY       Model API key (required)
  KW_BASE_URL / DEEPSEEK_BASE_URL / OPENAI_BASE_URL    Upstream API base URL
  KW_MODEL / DEEPSEEK_MODEL                            Default model identifier`);
    return EXIT_CODES.completed;
  }

  const formatRaw = values.format?.trim() || 'markdown';
  if (formatRaw !== 'markdown' && formatRaw !== 'json') {
    err('--format must be markdown or json');
    return EXIT_CODES.failed;
  }
  const format = formatRaw as LocalOutputFormat;

  const failOnRaw = values['fail-on']?.trim() || 'none';
  if (failOnRaw !== 'none' && failOnRaw !== 'p0' && failOnRaw !== 'p1') {
    err('--fail-on must be none, p0, or p1');
    return EXIT_CODES.failed;
  }
  const failOn = failOnRaw as FailOnThreshold;

  let reasoningEffort: 'low' | 'medium' | 'high' | 'max' | undefined;
  if (values['reasoning-effort'] !== undefined) {
    const effort = values['reasoning-effort'].trim();
    if (effort !== 'low' && effort !== 'medium' && effort !== 'high' && effort !== 'max') {
      err('--reasoning-effort must be low, medium, high, or max');
      return EXIT_CODES.failed;
    }
    reasoningEffort = effort;
  }

  let thinking: 'enabled' | 'disabled' | undefined;
  if (values.thinking !== undefined) {
    const t = values.thinking.trim();
    if (t !== 'enabled' && t !== 'disabled') {
      err('--thinking must be enabled or disabled');
      return EXIT_CODES.failed;
    }
    thinking = t;
  }

  let maxCostUsd: number | undefined;
  if (values['max-cost-usd'] !== undefined) {
    maxCostUsd = Number(values['max-cost-usd'].trim());
    if (!Number.isFinite(maxCostUsd) || maxCostUsd <= 0) {
      err('--max-cost-usd must be a positive number');
      return EXIT_CODES.failed;
    }
  }

  let fxUsdToCny: number | undefined;
  if (values['fx-usd-to-cny'] !== undefined) {
    fxUsdToCny = Number(values['fx-usd-to-cny'].trim());
    if (!Number.isFinite(fxUsdToCny) || fxUsdToCny <= 0) {
      err('--fx-usd-to-cny must be a positive number');
      return EXIT_CODES.failed;
    }
  }

  const result = await runLocalCheck({
    repoPath: values.repo,
    staged: Boolean(values.staged),
    base: values.base,
    includeUncommitted: Boolean(values['include-uncommitted']),
    range: values.range,
    model: values.model,
    baseUrl: values['base-url'],
    envFile: values['env-file'],
    priceTablePath: values['price-table'],
    rulesPath: values.rules,
    noProjectRules: Boolean(values['no-project-rules']),
    noSkeptic: Boolean(values['no-skeptic']),
    reasoningEffort,
    thinking,
    maxCostUsd,
    format,
    outPath: values.out,
    dbPath: values.db,
    failOn,
    fxUsdToCny,
    env,
    signal,
    fetchImpl,
  });

  if (format === 'json') {
    out(formatLocalCheckJson(result).trimEnd());
  } else {
    out(result.markdown.trimEnd());
  }

  return resolveLocalCheckExitCode(result, failOn);
}

async function handleEval(
  args: string[],
  env: NodeJS.ProcessEnv,
  out: (s: string) => void,
  err: (s: string) => void,
  signal?: AbortSignal,
  fetchImpl?: typeof fetch,
): Promise<number> {
  const { values } = parseArgs({
    args,
    options: {
      help: { type: 'boolean', short: 'h' },
      cases: { type: 'string' },
      case: { type: 'string' },
      list: { type: 'boolean' },
      model: { type: 'string' },
      'base-url': { type: 'string' },
      'env-file': { type: 'string' },
      'price-table': { type: 'string' },
      rules: { type: 'string' },
      'no-skeptic': { type: 'boolean' },
      'reasoning-effort': { type: 'string' },
      thinking: { type: 'string' },
      'max-cost-usd': { type: 'string' },
      format: { type: 'string' },
      out: { type: 'string' },
      'fx-usd-to-cny': { type: 'string' },
    },
    strict: true,
  });

  if (values.help) {
    out(`Usage: kwcr eval [options]

Run the golden diff benchmark suite (true-positive recall, false-positive trap resistance & cost).

Options:
  --cases <dir>                      Custom eval cases directory (default: built-in evals/cases)
  --case <id[,id2]>                  Filter specific case ID(s) separated by commas
  --list                             List all matching eval cases offline (0-Token, no API key required)
  --model <name>                     Model identifier (default: KW_MODEL / DEEPSEEK_MODEL / deepseek-chat)
  --base-url <url>                   OpenAI-compatible base URL (default: https://api.deepseek.com)
  --env-file <path>                  Load API key / defaults from explicit env file (also auto-loads ~/.kwcr.env)
  --price-table <path>               Optional custom price-table JSON path
  --rules <path>                     Optional global review rules Markdown path
  --no-skeptic                       Skip P0 skeptic counter-proof verification pass
  --reasoning-effort <level>         Optional reasoning_effort: low | medium | high | max
  --thinking <state>                 Optional thinking mode: enabled | disabled
  --max-cost-usd <usd>               Per-case USD budget cap (default: 5)
  --format <markdown|json>           Terminal & --out output format (default: markdown)
  --out <file>                       Atomically write benchmark report to file (mode 0600)
  --fx-usd-to-cny <rate>             Optional USD-to-CNY exchange rate for cost display
  -h, --help                         Show this help message

Environment variables (CLI --api-key is strictly forbidden):
  KW_API_KEY / DEEPSEEK_API_KEY / OPENAI_API_KEY       Model API key (required unless --list)
  KW_BASE_URL / DEEPSEEK_BASE_URL / OPENAI_BASE_URL    Upstream API base URL
  KW_MODEL / DEEPSEEK_MODEL                            Default model identifier`);
    return EXIT_CODES.completed;
  }

  const formatRaw = values.format?.trim() || 'markdown';
  if (formatRaw !== 'markdown' && formatRaw !== 'json') {
    err('--format must be markdown or json');
    return EXIT_CODES.failed;
  }
  const format = formatRaw as LocalOutputFormat;

  if (values.list) {
    const cases = loadEvalCases(values.cases, values.case);
    out(formatEvalCaseList(cases, format).trimEnd());
    return EXIT_CODES.completed;
  }

  let reasoningEffort: 'low' | 'medium' | 'high' | 'max' | undefined;
  if (values['reasoning-effort'] !== undefined) {
    const effort = values['reasoning-effort'].trim();
    if (effort !== 'low' && effort !== 'medium' && effort !== 'high' && effort !== 'max') {
      err('--reasoning-effort must be low, medium, high, or max');
      return EXIT_CODES.failed;
    }
    reasoningEffort = effort;
  }

  let thinking: 'enabled' | 'disabled' | undefined;
  if (values.thinking !== undefined) {
    const t = values.thinking.trim();
    if (t !== 'enabled' && t !== 'disabled') {
      err('--thinking must be enabled or disabled');
      return EXIT_CODES.failed;
    }
    thinking = t;
  }

  let maxCostUsd: number | undefined;
  if (values['max-cost-usd'] !== undefined) {
    maxCostUsd = Number(values['max-cost-usd'].trim());
    if (!Number.isFinite(maxCostUsd) || maxCostUsd <= 0) {
      err('--max-cost-usd must be a positive number');
      return EXIT_CODES.failed;
    }
  }

  let fxUsdToCny: number | undefined;
  if (values['fx-usd-to-cny'] !== undefined) {
    fxUsdToCny = Number(values['fx-usd-to-cny'].trim());
    if (!Number.isFinite(fxUsdToCny) || fxUsdToCny <= 0) {
      err('--fx-usd-to-cny must be a positive number');
      return EXIT_CODES.failed;
    }
  }

  const hasExternalSignal = Boolean(signal);
  const localAbortController = hasExternalSignal ? undefined : new AbortController();
  const effectiveSignal = signal ?? localAbortController!.signal;
  const onLocalTerminate = (sig: 'SIGINT' | 'SIGTERM') => {
    localAbortController?.abort(new Error(`Received ${sig}`));
  };
  const onLocalSigint = () => onLocalTerminate('SIGINT');
  const onLocalSigterm = () => onLocalTerminate('SIGTERM');
  if (!hasExternalSignal) {
    process.once('SIGINT', onLocalSigint);
    process.once('SIGTERM', onLocalSigterm);
  }

  let report;
  try {
    report = await runEvalSuite({
      casesDir: values.cases,
      caseFilter: values.case,
      model: values.model,
      baseUrl: values['base-url'],
      envFile: values['env-file'],
      priceTablePath: values['price-table'],
      rulesPath: values.rules,
      noSkeptic: Boolean(values['no-skeptic']),
      reasoningEffort,
      thinking,
      maxCostUsd,
      format,
      outPath: values.out,
      fxUsdToCny,
      env,
      signal: effectiveSignal,
      fetchImpl,
    });
  } finally {
    if (!hasExternalSignal) {
      process.off('SIGINT', onLocalSigint);
      process.off('SIGTERM', onLocalSigterm);
    }
  }

  if (format === 'json') {
    out(formatEvalReportJson(report).trimEnd());
  } else {
    out(formatEvalReportMarkdown(report).trimEnd());
  }

  if (report.aborted) {
    return EXIT_CODES.canceled;
  }
  return report.summary.failedCases.length === 0 && report.summary.incompleteCases === 0
    ? EXIT_CODES.completed
    : 1;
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
      case 'check':
        return await handleCheck(rest, env, out, err, io.signal, io.fetchImpl);
      case 'eval':
        return await handleEval(rest, env, out, err, io.signal, io.fetchImpl);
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
        return await handleReview(rest, env, out, err, io.signal, io.fetchImpl);
      case 'verify':
        return await handleVerify(rest, env, out, err);
      case 'publish':
        return await handlePublish(rest, env, out, err, io.fetchImpl);
      case 'serve':
        return await handleServe(rest, env, out, err, io.signal, io.fetchImpl);
      case 'dashboard':
        return await handleDashboard(rest, env, out, err, io.signal);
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
  const controller = new AbortController();
  let signalCount = 0;
  const handleProcessSignal = (sig: 'SIGINT' | 'SIGTERM') => {
    signalCount += 1;
    if (signalCount === 1) {
      controller.abort(new Error(`Received ${sig}`));
      return;
    }
    process.exit(sig === 'SIGINT' ? 130 : 143);
  };
  const onSigint = () => handleProcessSignal('SIGINT');
  const onSigterm = () => handleProcessSignal('SIGTERM');
  process.on('SIGINT', onSigint);
  process.on('SIGTERM', onSigterm);

  runCli(process.argv.slice(2), { signal: controller.signal })
    .then(
      (code) => {
        process.exitCode = code;
      },
      (error) => {
        console.error(error instanceof Error ? error.message : String(error));
        process.exitCode = EXIT_CODES.failed;
      },
    )
    .finally(() => {
      process.off('SIGINT', onSigint);
      process.off('SIGTERM', onSigterm);
    });
}
