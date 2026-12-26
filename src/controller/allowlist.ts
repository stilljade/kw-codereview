import { readFileSync } from 'node:fs';
import { parse } from 'yaml';
import { z } from 'zod';
import type { BudgetPolicy } from '../contracts/index.js';
import {
  PublishModeSchema,
  type ProjectRoutes,
  type PublishMode,
} from '../publisher/feishu-aggregator/config.js';

const FORBIDDEN_SERVE_EXACT_ENVS = ['DEEPSEEK_API_KEY', 'GITLAB_WRITE_TOKEN'] as const;
const FORBIDDEN_SERVE_ENV_PREFIXES = ['FEISHU_'] as const;

export class ServeCredentialIsolationError extends Error {
  constructor(readonly forbiddenKeys: readonly string[]) {
    super(
      `Serve process refused to start: forbidden credentials detected in environment (${forbiddenKeys.join(', ')})`,
    );
    this.name = 'ServeCredentialIsolationError';
  }
}

/**
 * Fail-closed credential isolation gate for `kwcr serve`.
 * Refuses execution whenever DEEPSEEK_API_KEY, GITLAB_WRITE_TOKEN, or any FEISHU_* env var is non-empty.
 */
export function assertServeCredentialsClean(env: NodeJS.ProcessEnv = process.env): void {
  const hits: string[] = [];
  for (const [key, value] of Object.entries(env)) {
    if (typeof value !== 'string' || value.length === 0) continue;
    const isExact = (FORBIDDEN_SERVE_EXACT_ENVS as readonly string[]).includes(key);
    const isPrefixed = FORBIDDEN_SERVE_ENV_PREFIXES.some((prefix) => key.startsWith(prefix));
    if (isExact || isPrefixed) {
      hits.push(key);
    }
  }
  if (hits.length > 0) {
    hits.sort();
    throw new ServeCredentialIsolationError(hits);
  }
}

export interface EffectiveAllowlistResult {
  ok: boolean;
  allowedProjectIds: ReadonlySet<number>;
  configuredProjectIds: ReadonlySet<number>;
  envAllowlistIds: ReadonlySet<number> | null;
  reason?: string;
  errors: string[];
}

const POSITIVE_INT_PATTERN = /^[1-9]\d*$/;

function parsePositiveProjectId(raw: string): number | undefined {
  const trimmed = raw.trim();
  if (!POSITIVE_INT_PATTERN.test(trimmed)) return undefined;
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed <= 0) return undefined;
  return parsed;
}

/**
 * Computes the effective numeric project ID allowlist.
 * - Baseline is `routes.projects`.
 * - When `KW_PROJECT_ALLOWLIST` is unset or empty, returns the baseline set.
 * - When `KW_PROJECT_ALLOWLIST` is set, parses comma-separated positive integers and takes the intersection.
 * - Fail-closed: any invalid ID or empty intersection returns an empty set with `ok: false`.
 */
export function resolveEffectiveAllowlist(
  routes: ProjectRoutes,
  env: NodeJS.ProcessEnv = process.env,
): EffectiveAllowlistResult {
  const configuredProjectIds = new Set<number>(routes.projects.map((p) => p.project_id));
  const rawAllowlist = env.KW_PROJECT_ALLOWLIST;

  if (rawAllowlist === undefined || rawAllowlist.trim() === '') {
    if (configuredProjectIds.size === 0) {
      return {
        ok: false,
        allowedProjectIds: new Set<number>(),
        configuredProjectIds,
        envAllowlistIds: null,
        reason: 'configured_projects_empty',
        errors: ['No projects configured in project-routes'],
      };
    }
    return {
      ok: true,
      allowedProjectIds: new Set<number>(configuredProjectIds),
      configuredProjectIds,
      envAllowlistIds: null,
      errors: [],
    };
  }

  const tokens = rawAllowlist.split(',');
  const envAllowlistIds = new Set<number>();
  const errors: string[] = [];

  for (const token of tokens) {
    const id = parsePositiveProjectId(token);
    if (id === undefined) {
      errors.push(`Invalid project ID in KW_PROJECT_ALLOWLIST: "${token.trim()}"`);
    } else {
      envAllowlistIds.add(id);
    }
  }

  if (errors.length > 0) {
    return {
      ok: false,
      allowedProjectIds: new Set<number>(),
      configuredProjectIds,
      envAllowlistIds,
      reason: 'invalid_allowlist_entries',
      errors,
    };
  }

  const intersection = new Set<number>();
  for (const id of envAllowlistIds) {
    if (configuredProjectIds.has(id)) {
      intersection.add(id);
    }
  }

  if (intersection.size === 0) {
    return {
      ok: false,
      allowedProjectIds: new Set<number>(),
      configuredProjectIds,
      envAllowlistIds,
      reason: 'empty_allowlist_intersection',
      errors: ['Intersection of KW_PROJECT_ALLOWLIST and configured routes.projects is empty'],
    };
  }

  return {
    ok: true,
    allowedProjectIds: intersection,
    configuredProjectIds,
    envAllowlistIds,
    errors: [],
  };
}

export interface ControlSwitches {
  globalPause: boolean;
  killSwitchPublish: boolean;
  projectPublishModeOverrides: ReadonlyMap<number, PublishMode>;
}

function parseBoolEnv(raw: string | undefined, name: string): boolean {
  if (raw === undefined || raw.trim() === '') return false;
  const normalized = raw.trim().toLowerCase();
  if (['1', 'true', 'yes', 'on'].includes(normalized)) return true;
  if (['0', 'false', 'no', 'off'].includes(normalized)) return false;
  throw new Error(`Invalid boolean value for ${name}`);
}

function parseProjectPublishModeOverrides(raw: string | undefined): Map<number, PublishMode> {
  const overrides = new Map<number, PublishMode>();
  if (raw === undefined || raw.trim() === '') return overrides;
  const trimmed = raw.trim();

  if (trimmed.startsWith('{')) {
    const parsed: unknown = JSON.parse(trimmed);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error('KW_PROJECT_PUBLISH_MODE JSON must be an object mapping project IDs to publish modes');
    }
    for (const [key, val] of Object.entries(parsed as Record<string, unknown>)) {
      const id = parsePositiveProjectId(key);
      if (id === undefined) {
        throw new Error(`Invalid project ID in KW_PROJECT_PUBLISH_MODE: "${key}"`);
      }
      const mode = PublishModeSchema.parse(val);
      overrides.set(id, mode);
    }
    return overrides;
  }

  for (const entry of trimmed.split(',')) {
    const piece = entry.trim();
    if (!piece) {
      throw new Error('Empty entry in KW_PROJECT_PUBLISH_MODE');
    }
    const colonIdx = piece.indexOf(':');
    if (colonIdx <= 0 || colonIdx === piece.length - 1) {
      throw new Error(`Invalid KW_PROJECT_PUBLISH_MODE entry: "${piece}"`);
    }
    const idRaw = piece.slice(0, colonIdx);
    const modeRaw = piece.slice(colonIdx + 1).trim();
    const id = parsePositiveProjectId(idRaw);
    if (id === undefined) {
      throw new Error(`Invalid project ID in KW_PROJECT_PUBLISH_MODE: "${idRaw.trim()}"`);
    }
    const mode = PublishModeSchema.parse(modeRaw);
    overrides.set(id, mode);
  }

  return overrides;
}

/**
 * Parses emergency operational switches from environment variables:
 * - `KW_GLOBAL_PAUSE`
 * - `KW_KILL_SWITCH_PUBLISH`
 * - `KW_PROJECT_PUBLISH_MODE` (JSON object or `101:publish_summary,102:off`)
 */
export function parseControlSwitches(
  env: NodeJS.ProcessEnv = process.env,
  _routes?: ProjectRoutes,
): ControlSwitches {
  return {
    globalPause: parseBoolEnv(env.KW_GLOBAL_PAUSE, 'KW_GLOBAL_PAUSE'),
    killSwitchPublish: parseBoolEnv(env.KW_KILL_SWITCH_PUBLISH, 'KW_KILL_SWITCH_PUBLISH'),
    projectPublishModeOverrides: parseProjectPublishModeOverrides(env.KW_PROJECT_PUBLISH_MODE),
  };
}

/**
 * Resolves the effective publish mode for a project after applying per-project overrides
 * and the global `KW_KILL_SWITCH_PUBLISH` emergency circuit breaker.
 * When `killSwitchPublish` is true, outbound publishing is strictly blocked (`off` stays `off`,
 * all other modes downgrade to `preview_only`).
 */
export function resolveProjectPublishMode(
  projectId: number | string,
  routes: ProjectRoutes,
  switches: ControlSwitches,
): PublishMode {
  const numericId = typeof projectId === 'number' ? projectId : parsePositiveProjectId(projectId);
  if (numericId === undefined) return 'off';

  const route = routes.projects.find((p) => p.project_id === numericId);
  const baseMode: PublishMode = route ? route.publish_mode : 'off';
  const overridden = switches.projectPublishModeOverrides.get(numericId) ?? baseMode;

  if (switches.killSwitchPublish) {
    return overridden === 'off' ? 'off' : 'preview_only';
  }
  return overridden;
}

export function isOutboundPublishMode(mode: PublishMode): boolean {
  return mode !== 'off' && mode !== 'preview_only';
}

function globToRegExp(glob: string): RegExp {
  let out = '^';
  let i = 0;
  while (i < glob.length) {
    const ch = glob[i]!;
    if (ch === '*') {
      if (glob[i + 1] === '*') {
        out += '.*';
        i += 2;
        if (glob[i] === '/') i += 1;
        continue;
      }
      out += '[^/]*';
      i += 1;
      continue;
    }
    if (ch === '?') {
      out += '[^/]';
      i += 1;
      continue;
    }
    out += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
    i += 1;
  }
  out += '$';
  return new RegExp(out, 'i');
}

/**
 * Checks whether any changed path matches the configured high-risk P0 path patterns
 * (used when the daily budget circuit breaker runs in `p0_risk_only` mode).
 */
export function isP0RiskPathMatch(
  paths: readonly string[],
  patterns: readonly string[],
): boolean {
  if (paths.length === 0 || patterns.length === 0) return false;
  const normalizedPaths = paths
    .map((p) => p.replace(/\\/g, '/').replace(/^\/+/, '').trim())
    .filter((p) => p.length > 0);
  if (normalizedPaths.length === 0) return false;

  for (const rawPattern of patterns) {
    const pattern = rawPattern.trim();
    if (!pattern) continue;
    if (pattern.includes('*') || pattern.includes('?')) {
      const regex = globToRegExp(pattern.replace(/\\/g, '/').replace(/^\/+/, ''));
      if (normalizedPaths.some((p) => regex.test(p))) return true;
    } else {
      const needle = pattern.toLowerCase();
      if (normalizedPaths.some((p) => p.toLowerCase().includes(needle))) return true;
    }
  }
  return false;
}

const positiveInt = z.number().int().positive();
const nonNegInt = z.number().int().nonnegative();

export const ReviewPolicySchema = z.strictObject({
  policy_version: z.string().min(1),
  debounce_sec: z.number().int().min(15).max(30).default(20),
  poll_interval_sec: z.number().int().min(30).max(60).default(30),
  fallback_poll_interval_sec: positiveInt.default(300),
  overlap_rescan_sec: nonNegInt.default(5),
  command_cooldown_sec: positiveInt.default(300),
  max_workers: z.number().int().min(1).max(16).default(3),
  max_per_project: z.number().int().min(1).max(8).default(2),
  small_mr_lines_threshold: positiveInt.default(300),
  hotfix_labels: z.array(z.string().min(1)).default(['hotfix', 'urgent']),
  starvation_boost_sec: positiveInt.default(600),
  min_free_disk_mb: positiveInt.default(256),
  min_free_inodes: positiveInt.default(1000),
  p0_risk_path_patterns: z.array(z.string().min(1)).default([
    'auth',
    'security',
    'payment',
    'billing',
    'crypto',
    'sql',
    'permission',
  ]),
  budget_defaults: z.strictObject({
    daily_budget_usd: z.number().positive(),
    action: z.enum(['pause_all', 'p0_risk_only']).default('pause_all'),
    max_requests: positiveInt,
    max_cost_usd: z.number().nonnegative(),
    max_output_tokens: positiveInt,
    max_tool_calls: nonNegInt.default(24),
    max_input_tokens: positiveInt.default(160_000),
    max_wall_clock_ms: positiveInt.default(180_000),
    soft_context_tokens: positiveInt.default(64_000),
    hard_context_tokens: positiveInt.default(96_000),
    max_api_retries: nonNegInt.default(2),
    reserve_final_requests: positiveInt.default(1),
    reserve_final_input_tokens: nonNegInt.default(8_000),
    reserve_final_output_tokens: nonNegInt.default(2_048),
    first_byte_timeout_ms: positiveInt.default(30_000),
    stream_idle_timeout_ms: positiveInt.default(30_000),
  }),
  feishu_window_minutes: positiveInt.default(30),
  ops_window_minutes: positiveInt.default(10),
  review_timeout_ms: positiveInt.default(180_000),
  skeptic_timeout_ms: positiveInt.default(15_000),
});

export type ReviewPolicy = z.infer<typeof ReviewPolicySchema>;

export const DEFAULT_REVIEW_POLICY: ReviewPolicy = ReviewPolicySchema.parse({
  policy_version: '1.3.0',
  debounce_sec: 20,
  poll_interval_sec: 30,
  fallback_poll_interval_sec: 300,
  overlap_rescan_sec: 5,
  command_cooldown_sec: 300,
  max_workers: 3,
  max_per_project: 2,
  small_mr_lines_threshold: 300,
  hotfix_labels: ['hotfix', 'urgent'],
  starvation_boost_sec: 600,
  min_free_disk_mb: 256,
  min_free_inodes: 1000,
  p0_risk_path_patterns: [
    'auth',
    'security',
    'payment',
    'billing',
    'crypto',
    'sql',
    'permission',
    'rbac',
    'oauth',
    'token',
    'session',
    'secret',
    'migration',
  ],
  budget_defaults: {
    daily_budget_usd: 10,
    action: 'pause_all',
    max_requests: 12,
    max_cost_usd: 1.5,
    max_output_tokens: 16_384,
    max_tool_calls: 24,
    max_input_tokens: 160_000,
    max_wall_clock_ms: 180_000,
    soft_context_tokens: 64_000,
    hard_context_tokens: 96_000,
    max_api_retries: 2,
    reserve_final_requests: 1,
    reserve_final_input_tokens: 8_000,
    reserve_final_output_tokens: 2_048,
    first_byte_timeout_ms: 30_000,
    stream_idle_timeout_ms: 30_000,
  },
  feishu_window_minutes: 30,
  ops_window_minutes: 10,
  review_timeout_ms: 180_000,
  skeptic_timeout_ms: 15_000,
});

export function loadReviewPolicy(policyPath: string): ReviewPolicy {
  const raw = readFileSync(policyPath, 'utf8');
  return ReviewPolicySchema.parse(parse(raw, { maxAliasCount: 0 }));
}

export function buildBudgetPolicyFromDefaults(policy: ReviewPolicy): BudgetPolicy {
  const d = policy.budget_defaults;
  return {
    maxRequests: d.max_requests,
    maxToolCalls: d.max_tool_calls,
    maxInputTokens: d.max_input_tokens,
    maxOutputTokens: d.max_output_tokens,
    maxWallClockMs: d.max_wall_clock_ms,
    maxCostUsd: d.max_cost_usd,
    softContextTokens: d.soft_context_tokens,
    hardContextTokens: d.hard_context_tokens,
    maxApiRetries: d.max_api_retries,
    reserveFinalRequests: d.reserve_final_requests,
    reserveFinalInputTokens: d.reserve_final_input_tokens,
    reserveFinalOutputTokens: d.reserve_final_output_tokens,
    firstByteTimeoutMs: d.first_byte_timeout_ms,
    streamIdleTimeoutMs: d.stream_idle_timeout_ms,
  };
}
