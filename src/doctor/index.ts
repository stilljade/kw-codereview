import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, statfsSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { z } from 'zod';
import { loadAccountMap, loadProjectRoutes } from '../publisher/feishu-aggregator/config.js';
import { createUdsFetch } from '../review/engine/uds-fetch.js';
import { checkVersion } from '../storage/db.js';

export type DoctorStatus = 'PASS' | 'FAIL' | 'UNVERIFIED';

export interface DoctorCheck {
  id: string;
  name: string;
  status: DoctorStatus;
  detail: string;
}

export interface DoctorResult {
  ok: boolean;
  hasFail: boolean;
  checks: DoctorCheck[];
}

const SingleProbeReceiptSchema = z.strictObject({
  verified: z.boolean(),
  detail: z.string().min(1),
  checkedAt: z.iso.datetime({ offset: true }).optional(),
});

export const RemoteProbeReceiptsSchema = z.strictObject({
  gitlabPermissions: SingleProbeReceiptSchema.optional(),
  gitlabConnectivity: SingleProbeReceiptSchema.optional(),
  feishuConnectivity: SingleProbeReceiptSchema.optional(),
});
export type RemoteProbeReceipts = z.infer<typeof RemoteProbeReceiptsSchema>;

export interface DoctorOptions {
  rulesPath?: string;
  configPath?: string;
  accountsPath?: string;
  gatewayAdminSocket?: string;
  gatewayAdminToken?: string;
  projectAllowlist?: string;
  diskPath?: string;
  minFreeDiskBytes?: number;
  probeReceipts?: RemoteProbeReceipts;
  probeReceiptsPath?: string;
  nodeVersion?: string;
  env?: NodeJS.ProcessEnv;
  fetch?: typeof fetch;
}

const SECRET_PATTERNS = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/gi,
  /\b(?:sk-|glpat-)[\w-]+/gi,
  /\bBearer[ \t]+[\w.~+/=-]+/gi,
  /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis(?:s)?|mariadb|mssql|amqp(?:s)?):\/\/[^\s<>"`]+/gi,
  /\b(?:api[_-]?key|secret|token|password)\s*[:=]\s*["']?[^\s"']+/gi,
];

export function redactDoctorText(input: string, extraSecrets: readonly (string | undefined)[] = []): string {
  let output = input;
  for (const raw of extraSecrets) {
    const trimmed = raw?.trim();
    if (trimmed && trimmed.length >= 4) {
      output = output.split(trimmed).join('[REDACTED]');
    }
  }
  for (const pattern of SECRET_PATTERNS) {
    output = output.replace(pattern, '[REDACTED]');
  }
  return output;
}

function parseSemver(version: string): [number, number, number] | undefined {
  const cleaned = version.trim().replace(/^v/i, '');
  const match = /^(\d+)\.(\d+)\.(\d+)/.exec(cleaned);
  if (!match) return undefined;
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}

function semverGte(actual: [number, number, number], minimum: [number, number, number]): boolean {
  for (let i = 0; i < 3; i++) {
    if (actual[i] > minimum[i]) return true;
    if (actual[i] < minimum[i]) return false;
  }
  return true;
}

function checkBinary(binary: string): { ok: boolean; version?: string; error?: string } {
  const res = spawnSync(binary, ['--version'], { encoding: 'utf8', timeout: 5_000 });
  if (res.error || res.status !== 0) {
    return { ok: false, error: res.error?.message ?? `exit ${res.status ?? 'unknown'}` };
  }
  const firstLine = (res.stdout || res.stderr || '').split(/\r?\n/)[0]?.trim();
  return { ok: true, version: firstLine || binary };
}

export async function runDoctor(options: DoctorOptions = {}): Promise<DoctorResult> {
  const env = options.env ?? process.env;
  const adminToken = options.gatewayAdminToken ?? env.KW_GATEWAY_ADMIN_TOKEN;
  const sensitiveValues = [
    adminToken,
    env.DEEPSEEK_API_KEY,
    env.GITLAB_READ_TOKEN,
    env.GITLAB_WRITE_TOKEN,
    env.KW_WEBHOOK_SECRET,
    env.KW_INTERNAL_AUTH_SECRET,
  ];
  const safeText = (text: string) => redactDoctorText(text, sensitiveValues);
  const checks: DoctorCheck[] = [];

  // 1. Node >= 22.19.0
  const nodeVerStr = options.nodeVersion ?? process.versions.node;
  const nodeVer = parseSemver(nodeVerStr);
  if (nodeVer && semverGte(nodeVer, [22, 19, 0])) {
    checks.push({
      id: 'node_version',
      name: 'Node.js runtime version',
      status: 'PASS',
      detail: safeText(`Node.js ${nodeVerStr} (>= 22.19.0)`),
    });
  } else {
    checks.push({
      id: 'node_version',
      name: 'Node.js runtime version',
      status: 'FAIL',
      detail: safeText(`Node.js ${nodeVerStr} is below required 22.19.0`),
    });
  }

  // 2. SQLite WAL-reset version >= 3.37.0 + WAL-reset fix verification
  try {
    const db = new DatabaseSync(':memory:');
    try {
      const sqliteVerStr = String(db.prepare('SELECT sqlite_version() AS version').get()?.version ?? '');
      const sqliteVer = parseSemver(sqliteVerStr);
      if (!sqliteVer || !semverGte(sqliteVer, [3, 37, 0])) {
        checks.push({
          id: 'sqlite_version',
          name: 'SQLite WAL-reset version',
          status: 'FAIL',
          detail: safeText(`SQLite ${sqliteVerStr || 'unknown'} is below 3.37.0`),
        });
      } else {
        checkVersion(db);
        checks.push({
          id: 'sqlite_version',
          name: 'SQLite WAL-reset version',
          status: 'PASS',
          detail: safeText(`SQLite ${sqliteVerStr} (>= 3.37.0, WAL-reset fix verified)`),
        });
      }
    } finally {
      db.close();
    }
  } catch (err) {
    checks.push({
      id: 'sqlite_version',
      name: 'SQLite WAL-reset version',
      status: 'FAIL',
      detail: safeText(err instanceof Error ? err.message : String(err)),
    });
  }

  // 3. git & rg executables
  const gitRes = checkBinary('git');
  const rgRes = checkBinary('rg');
  if (gitRes.ok && rgRes.ok) {
    checks.push({
      id: 'required_binaries',
      name: 'git and rg executables',
      status: 'PASS',
      detail: safeText(`${gitRes.version}; ${rgRes.version}`),
    });
  } else {
    const missing: string[] = [];
    if (!gitRes.ok) missing.push(`git (${gitRes.error})`);
    if (!rgRes.ok) missing.push(`rg (${rgRes.error})`);
    checks.push({
      id: 'required_binaries',
      name: 'git and rg executables',
      status: 'FAIL',
      detail: safeText(`Unavailable binaries: ${missing.join(', ')}`),
    });
  }

  // 4. Default rules file exists and contains "## Do-Not-Flag"
  const rulesPath = options.rulesPath ?? env.KW_RULES_FILE ?? 'config/default-rules.md';
  try {
    if (!existsSync(rulesPath)) {
      checks.push({
        id: 'default_rules',
        name: 'Default review rules',
        status: 'FAIL',
        detail: safeText(`Rules file not found: ${rulesPath}`),
      });
    } else {
      const content = readFileSync(rulesPath, 'utf8');
      if (content.includes('## Do-Not-Flag')) {
        checks.push({
          id: 'default_rules',
          name: 'Default review rules',
          status: 'PASS',
          detail: safeText(`Loaded ${rulesPath} with "## Do-Not-Flag" section`),
        });
      } else {
        checks.push({
          id: 'default_rules',
          name: 'Default review rules',
          status: 'FAIL',
          detail: safeText(`Rules file ${rulesPath} is missing required "## Do-Not-Flag" section`),
        });
      }
    }
  } catch (err) {
    checks.push({
      id: 'default_rules',
      name: 'Default review rules',
      status: 'FAIL',
      detail: safeText(err instanceof Error ? err.message : String(err)),
    });
  }

  // 5. Project routes config & KW_PROJECT_ALLOWLIST non-empty intersection
  const configPath = options.configPath ?? env.KW_PROJECT_ROUTE_FILE ?? 'config/project-routes.yaml';
  const allowlistRaw = (options.projectAllowlist ?? env.KW_PROJECT_ALLOWLIST ?? '').trim();
  try {
    const routes = loadProjectRoutes(configPath);
    const configuredIds = routes.projects.map((p) => String(p.project_id));
    if (allowlistRaw.length > 0) {
      const allowSet = new Set(
        allowlistRaw
          .split(/[\s,]+/)
          .map((s) => s.trim())
          .filter(Boolean),
      );
      const overlap = configuredIds.filter((id) => allowSet.has(id));
      if (overlap.length === 0) {
        checks.push({
          id: 'project_routes',
          name: 'Project routes and allowlist',
          status: 'FAIL',
          detail: safeText(
            `Routes parsed (${configuredIds.length} projects) but intersection with KW_PROJECT_ALLOWLIST is empty`,
          ),
        });
      } else {
        checks.push({
          id: 'project_routes',
          name: 'Project routes and allowlist',
          status: 'PASS',
          detail: safeText(
            `Parsed ${configuredIds.length} projects from ${configPath} (${overlap.length} matched KW_PROJECT_ALLOWLIST)`,
          ),
        });
      }
    } else {
      checks.push({
        id: 'project_routes',
        name: 'Project routes and allowlist',
        status: 'PASS',
        detail: safeText(`Parsed ${configuredIds.length} projects from ${configPath}`),
      });
    }
  } catch (err) {
    checks.push({
      id: 'project_routes',
      name: 'Project routes and allowlist',
      status: 'FAIL',
      detail: safeText(`Failed to load ${configPath}: ${err instanceof Error ? err.message : String(err)}`),
    });
  }

  // 6. Account map config
  const accountsPath = options.accountsPath ?? env.KW_ACCOUNT_MAP_FILE ?? 'config/account-map.json';
  try {
    const accountMap = loadAccountMap(accountsPath);
    checks.push({
      id: 'account_map',
      name: 'Account mapping snapshot',
      status: 'PASS',
      detail: safeText(`Parsed ${accountMap.accounts.length} accounts from ${accountsPath}`),
    });
  } catch (err) {
    checks.push({
      id: 'account_map',
      name: 'Account mapping snapshot',
      status: 'FAIL',
      detail: safeText(`Failed to load ${accountsPath}: ${err instanceof Error ? err.message : String(err)}`),
    });
  }

  // 7. Local disk free space check
  const diskPath = options.diskPath ?? process.cwd();
  const minFreeBytes = options.minFreeDiskBytes ?? 256 * 1024 * 1024;
  try {
    const stats = statfsSync(diskPath);
    const freeBytes = Number(stats.bavail) * Number(stats.bsize);
    const freeMiB = Math.floor(freeBytes / (1024 * 1024));
    if (freeBytes >= minFreeBytes) {
      checks.push({
        id: 'disk_space',
        name: 'Local disk free space',
        status: 'PASS',
        detail: safeText(`${freeMiB} MiB available (>= ${Math.ceil(minFreeBytes / (1024 * 1024))} MiB)`),
      });
    } else {
      checks.push({
        id: 'disk_space',
        name: 'Local disk free space',
        status: 'FAIL',
        detail: safeText(`${freeMiB} MiB available is below minimum ${Math.ceil(minFreeBytes / (1024 * 1024))} MiB`),
      });
    }
  } catch (err) {
    checks.push({
      id: 'disk_space',
      name: 'Local disk free space',
      status: 'FAIL',
      detail: safeText(`statfs failed: ${err instanceof Error ? err.message : String(err)}`),
    });
  }

  // 8. Optional gateway admin UDS health check
  if (!options.gatewayAdminSocket) {
    checks.push({
      id: 'gateway_health',
      name: 'Gateway admin UDS health',
      status: 'UNVERIFIED',
      detail: 'Gateway admin socket not specified (--gateway-admin-socket omitted)',
    });
  } else if (!adminToken?.trim()) {
    checks.push({
      id: 'gateway_health',
      name: 'Gateway admin UDS health',
      status: 'FAIL',
      detail: 'KW_GATEWAY_ADMIN_TOKEN is missing for gateway admin health probe',
    });
  } else {
    try {
      const udsFetch = options.fetch ?? createUdsFetch(options.gatewayAdminSocket);
      const res = await udsFetch('http://kwcr-gateway.local/admin/health', {
        method: 'GET',
        headers: { authorization: `Bearer ${adminToken.trim()}` },
        signal: AbortSignal.timeout(3_000),
      });
      if (!res.ok) {
        void res.body?.cancel().catch(() => undefined);
        checks.push({
          id: 'gateway_health',
          name: 'Gateway admin UDS health',
          status: 'FAIL',
          detail: safeText(`Gateway /admin/health returned HTTP ${res.status}`),
        });
      } else {
        const body = (await res.json()) as {
          ok?: boolean;
          model?: string;
          dailySpentUsd?: number;
          dailyEffectiveSpentUsd?: number;
          dailyBudgetUsd?: number;
          dailyBudgetAction?: string;
          breakerTripped?: boolean;
        };
        if (body?.ok === true && body.breakerTripped === true) {
          const spent = body.dailyEffectiveSpentUsd ?? body.dailySpentUsd ?? 'unknown';
          checks.push({
            id: 'gateway_health',
            name: 'Gateway admin UDS health',
            status: 'FAIL',
            detail: safeText(
              `Circuit breaker tripped (model=${body.model ?? 'unknown'}, dailySpentUsd=${spent}, dailyBudgetUsd=${body.dailyBudgetUsd ?? 'unknown'}, action=${body.dailyBudgetAction ?? 'unknown'}, breakerTripped=true)`,
            ),
          });
        } else if (body?.ok === true && !body.breakerTripped) {
          checks.push({
            id: 'gateway_health',
            name: 'Gateway admin UDS health',
            status: 'PASS',
            detail: safeText(
              `Healthy (model=${body.model ?? 'unknown'}, breakerTripped=false)`,
            ),
          });
        } else {
          checks.push({
            id: 'gateway_health',
            name: 'Gateway admin UDS health',
            status: 'FAIL',
            detail: 'Gateway /admin/health reported ok=false',
          });
        }
      }
    } catch (err) {
      checks.push({
        id: 'gateway_health',
        name: 'Gateway admin UDS health',
        status: 'FAIL',
        detail: safeText(`Gateway probe failed: ${err instanceof Error ? err.message : String(err)}`),
      });
    }
  }

  // 9. Remote probes: strictly UNVERIFIED unless sanitized probe receipts are provided
  let receipts: RemoteProbeReceipts | undefined = options.probeReceipts;
  let receiptError: string | undefined;
  if (!receipts && options.probeReceiptsPath) {
    try {
      receipts = RemoteProbeReceiptsSchema.parse(
        JSON.parse(readFileSync(options.probeReceiptsPath, 'utf8')),
      );
    } catch (err) {
      receiptError = err instanceof Error ? err.message : String(err);
    }
  }

  const remoteItems: {
    id: string;
    name: string;
    key: keyof RemoteProbeReceipts;
  }[] = [
    { id: 'gitlab_permissions', name: 'GitLab read/write token permissions', key: 'gitlabPermissions' },
    { id: 'gitlab_connectivity', name: 'GitLab Webhook/Pull connectivity', key: 'gitlabConnectivity' },
    { id: 'feishu_connectivity', name: 'Feishu webhook connectivity', key: 'feishuConnectivity' },
  ];

  for (const item of remoteItems) {
    if (receiptError) {
      checks.push({
        id: item.id,
        name: item.name,
        status: 'FAIL',
        detail: safeText(`Invalid probe receipts file: ${receiptError}`),
      });
      continue;
    }
    const entry = receipts?.[item.key];
    if (!entry) {
      checks.push({
        id: item.id,
        name: item.name,
        status: 'UNVERIFIED',
        detail: 'No sanitized remote probe receipt provided (offline read-only check)',
      });
    } else {
      checks.push({
        id: item.id,
        name: item.name,
        status: entry.verified ? 'PASS' : 'FAIL',
        detail: safeText(entry.detail),
      });
    }
  }

  const hasFail = checks.some((c) => c.status === 'FAIL');
  return {
    ok: !hasFail,
    hasFail,
    checks,
  };
}

export function formatDoctorReport(result: DoctorResult): string {
  const lines = result.checks.map((c) => `[${c.status}] ${c.id} (${c.name}): ${c.detail}`);
  const passCount = result.checks.filter((c) => c.status === 'PASS').length;
  const unverifiedCount = result.checks.filter((c) => c.status === 'UNVERIFIED').length;
  const failCount = result.checks.filter((c) => c.status === 'FAIL').length;
  lines.push(`Summary: ${passCount} PASS, ${unverifiedCount} UNVERIFIED, ${failCount} FAIL`);
  return redactDoctorText(lines.join('\n'));
}
