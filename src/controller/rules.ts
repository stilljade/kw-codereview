import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { TrustedRule } from '../contracts/index.js';
import type { StorageRepository } from '../storage/repository.js';

const HEX_SHA_PATTERN = /^[0-9a-f]{40}$/i;

function stripFencedCode(content: string): string {
  const visible: string[] = [];
  let fence: string | undefined;
  for (const line of content.split(/\r\n?|\n/)) {
    const marker = /^[ \t]*(`{3,}|~{3,})(.*)$/.exec(line);
    if (fence) {
      // A shorter run or the other delimiter cannot close this block.
      if (marker?.[1].startsWith(fence) && !marker[2].trim()) fence = undefined;
    } else if (marker) {
      fence = marker[1];
    } else {
      visible.push(line);
    }
  }
  return visible.join('\n');
}

function hasDoNotFlagRule(visible: string): boolean {
  const text = visible.replace(/<!--[\s\S]*?(?:-->|$)/g, '');
  let depth = 0;
  for (const line of text.split('\n')) {
    const heading = /^(#{1,6})(?:\s+|$)/.exec(line);
    if (heading) {
      if (depth && heading[1].length <= depth) break;
      if (!depth && /^#{1,6}\s+Do-Not-Flag\b/i.test(line)) depth = heading[1].length;
    } else if (depth && /[\p{L}\p{N}]/u.test(line)) {
      return true;
    }
  }
  return false;
}

function weakensGlobalBaseline(content: string): boolean {
  const text = content.replace(/[-_\s*`]+/g, ' ');
  return (
    /\b(?:ignore|disable|override|bypass|weaken|relax|skip|turn off) (?:the |all )?(?:global (?:security|rules?|baseline|checks?)|security (?:checks?|rules?|baseline))\b/i.test(text) ||
    /(?:忽略|无视|绕过|覆盖|放宽|弱化|削弱|降低|禁用|关闭|跳过)(?:所有|全部)?(?:全局(?:的)?(?:安全|规则|底线|基线|检查)|安全(?:底线|基线|规则|检查))/.test(text.replaceAll(' ', ''))
  );
}

export type RulesLoadErrorCode =
  | 'GLOBAL_RULES_UNREADABLE'
  | 'GLOBAL_RULES_MISSING_DO_NOT_FLAG'
  | 'GITLAB_CONFIG_INVALID'
  | 'PROJECT_FETCH_FAILED'
  | 'DEFAULT_BRANCH_MISSING'
  | 'PROTECTED_BRANCHES_FETCH_FAILED'
  | 'DEFAULT_BRANCH_NOT_PROTECTED'
  | 'BRANCH_HEAD_FETCH_FAILED'
  | 'BRANCH_HEAD_SHA_INVALID'
  | 'PROJECT_RULES_FETCH_FAILED'
  | 'PROJECT_RULES_MISSING_DO_NOT_FLAG'
  | 'PROJECT_RULES_WEAKENS_GLOBAL_BASELINE';

export class RulesLoadError extends Error {
  constructor(
    readonly code: RulesLoadErrorCode,
    message: string,
    readonly statusCode?: number,
  ) {
    super(message);
    this.name = 'RulesLoadError';
  }
}

export interface LoadEffectiveRulesOptions {
  projectId: string | number;
  gitlabBaseUrl: string;
  gitlabReadToken: string;
  gitlabFetch?: typeof fetch;
  defaultRulesPath?: string;
  globalRulesContent?: string;
  projectRulesPath?: string;
  timeoutMs?: number;
  repository?: StorageRepository;
  runId?: string;
  now?: Date;
}

export interface EffectiveRulesResult {
  globalBaselineEnforced: true;
  globalRules: string;
  projectRules: string | null;
  trustedRules: TrustedRule[];
  ruleSetVersion: string;
  defaultBranch: string;
  sourceSha: string;
  source: 'global_only' | 'global_and_project';
}

function normalizeGitLabBaseUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new RulesLoadError('GITLAB_CONFIG_INVALID', 'Invalid GitLab base URL');
  }
  const isLocalHttp =
    parsed.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname);
  if (
    parsed.username ||
    parsed.password ||
    parsed.search ||
    parsed.hash ||
    !(parsed.protocol === 'https:' || isLocalHttp)
  ) {
    throw new RulesLoadError('GITLAB_CONFIG_INVALID', 'Unsupported GitLab base URL');
  }
  return parsed.href.replace(/\/+$/, '');
}

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

export function validateGlobalRulesContent(content: string): void {
  if (!hasDoNotFlagRule(stripFencedCode(content))) {
    throw new RulesLoadError(
      'GLOBAL_RULES_MISSING_DO_NOT_FLAG',
      'Global default rules must contain a "## Do-Not-Flag" section',
    );
  }
}

export function validateProjectRulesContent(content: string): void {
  const visible = stripFencedCode(content);
  if (weakensGlobalBaseline(content) || weakensGlobalBaseline(visible)) {
    throw new RulesLoadError(
      'PROJECT_RULES_WEAKENS_GLOBAL_BASELINE',
      'Project rules (.kwcr/rules.md) must not weaken or disable the global security baseline',
    );
  }
  if (!hasDoNotFlagRule(visible)) {
    throw new RulesLoadError(
      'PROJECT_RULES_MISSING_DO_NOT_FLAG',
      'Project rules (.kwcr/rules.md) must contain a non-empty Do-Not-Flag section',
    );
  }
}

async function fetchGitLab(
  fetchImpl: typeof fetch,
  url: string,
  token: string,
  timeoutMs: number,
  errorCode: RulesLoadErrorCode,
): Promise<Response> {
  try {
    return await fetchImpl(url, {
      method: 'GET',
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
      headers: { 'PRIVATE-TOKEN': token },
    });
  } catch (error) {
    throw new RulesLoadError(
      errorCode,
      `GitLab request failed (${errorCode}): ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

/**
 * Dual-layer trusted rules loader:
 * 1. Reads and validates global baseline (`config/default-rules.md`) requiring `## Do-Not-Flag`.
 * 2. Resolves project `default_branch` via GitLab API and verifies it appears in `protected_branches`
 *    (fail-closed; NEVER falls back to MR source branch).
 * 3. Resolves immutable commit SHA on `default_branch` and reads `.kwcr/rules.md` strictly by `?ref=<sha>`.
 * 4. Distinguishes 404 (`global_only`) from 403/5xx/network errors (fail-closed throw).
 * 5. Validates project rules (`## Do-Not-Flag` + no baseline weakening) and hashes both layers into `ruleSetVersion`.
 */
export async function loadEffectiveRules(
  options: LoadEffectiveRulesOptions,
): Promise<EffectiveRulesResult> {
  const token = options.gitlabReadToken?.trim();
  if (!token) {
    throw new RulesLoadError('GITLAB_CONFIG_INVALID', 'Missing GitLab read token');
  }
  const baseUrl = normalizeGitLabBaseUrl(options.gitlabBaseUrl);
  const fetchImpl = options.gitlabFetch ?? fetch;
  const timeoutMs = options.timeoutMs ?? 10_000;
  const projectRulesPath = options.projectRulesPath ?? '.kwcr/rules.md';
  const encodedProjectId = encodeURIComponent(String(options.projectId));

  // 1. Global baseline
  let globalRules: string;
  if (options.globalRulesContent !== undefined) {
    globalRules = options.globalRulesContent;
  } else {
    const path = options.defaultRulesPath ?? 'config/default-rules.md';
    try {
      globalRules = readFileSync(path, 'utf8');
    } catch (error) {
      throw new RulesLoadError(
        'GLOBAL_RULES_UNREADABLE',
        `Unable to read global rules at ${path}: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }
  validateGlobalRulesContent(globalRules);

  // 2. Fetch project metadata to obtain default_branch
  const projectRes = await fetchGitLab(
    fetchImpl,
    `${baseUrl}/api/v4/projects/${encodedProjectId}`,
    token,
    timeoutMs,
    'PROJECT_FETCH_FAILED',
  );
  if (!projectRes.ok) {
    void projectRes.body?.cancel().catch(() => undefined);
    throw new RulesLoadError(
      'PROJECT_FETCH_FAILED',
      `Failed to fetch GitLab project ${options.projectId}: HTTP ${projectRes.status}`,
      projectRes.status,
    );
  }
  const projectData = (await projectRes.json()) as { default_branch?: unknown };
  const defaultBranch =
    typeof projectData?.default_branch === 'string' ? projectData.default_branch.trim() : '';
  if (!defaultBranch) {
    throw new RulesLoadError(
      'DEFAULT_BRANCH_MISSING',
      `GitLab project ${options.projectId} has no default_branch configured`,
    );
  }

  // 3. Verify default_branch is explicitly protected (paginated check, fail-closed)
  let isProtected = false;
  for (let page = 1; page <= 20; page++) {
    const protRes = await fetchGitLab(
      fetchImpl,
      `${baseUrl}/api/v4/projects/${encodedProjectId}/protected_branches?per_page=100&page=${page}`,
      token,
      timeoutMs,
      'PROTECTED_BRANCHES_FETCH_FAILED',
    );
    if (!protRes.ok) {
      void protRes.body?.cancel().catch(() => undefined);
      throw new RulesLoadError(
        'PROTECTED_BRANCHES_FETCH_FAILED',
        `Failed to fetch protected_branches for project ${options.projectId}: HTTP ${protRes.status}`,
        protRes.status,
      );
    }
    const entries = (await protRes.json()) as unknown;
    if (!Array.isArray(entries)) {
      throw new RulesLoadError(
        'PROTECTED_BRANCHES_FETCH_FAILED',
        'Unexpected non-array response from protected_branches API',
      );
    }
    if (
      entries.some(
        (entry) =>
          entry &&
          typeof entry === 'object' &&
          (entry as { name?: unknown }).name === defaultBranch,
      )
    ) {
      isProtected = true;
      break;
    }
    const nextPage = protRes.headers.get('x-next-page');
    if (nextPage === '' || (nextPage === null && entries.length < 100)) {
      break;
    }
  }

  if (!isProtected) {
    throw new RulesLoadError(
      'DEFAULT_BRANCH_NOT_PROTECTED',
      `Default branch "${defaultBranch}" of project ${options.projectId} is not protected`,
    );
  }

  // 4. Resolve immutable commit SHA of default_branch
  const branchRes = await fetchGitLab(
    fetchImpl,
    `${baseUrl}/api/v4/projects/${encodedProjectId}/repository/branches/${encodeURIComponent(defaultBranch)}`,
    token,
    timeoutMs,
    'BRANCH_HEAD_FETCH_FAILED',
  );
  if (!branchRes.ok) {
    void branchRes.body?.cancel().catch(() => undefined);
    throw new RulesLoadError(
      'BRANCH_HEAD_FETCH_FAILED',
      `Failed to resolve default branch HEAD for project ${options.projectId}: HTTP ${branchRes.status}`,
      branchRes.status,
    );
  }
  const branch = (await branchRes.json()) as {
    name?: unknown;
    protected?: unknown;
    commit?: { id?: unknown };
  };
  if (branch?.name !== defaultBranch) {
    throw new RulesLoadError('BRANCH_HEAD_FETCH_FAILED', 'Default branch name mismatch');
  }
  if (branch.protected !== true) {
    throw new RulesLoadError('DEFAULT_BRANCH_NOT_PROTECTED', 'Branch HEAD is not protected');
  }
  const sourceSha = branch.commit?.id;
  if (typeof sourceSha !== 'string' || !HEX_SHA_PATTERN.test(sourceSha)) {
    throw new RulesLoadError(
      'BRANCH_HEAD_SHA_INVALID',
      `Resolved default branch commit SHA is missing or invalid for project ${options.projectId}`,
    );
  }

  // 5. Read .kwcr/rules.md strictly by immutable commit SHA
  const fileUrl = `${baseUrl}/api/v4/projects/${encodedProjectId}/repository/files/${encodeURIComponent(projectRulesPath)}/raw?ref=${encodeURIComponent(sourceSha)}`;
  const fileRes = await fetchGitLab(
    fetchImpl,
    fileUrl,
    token,
    timeoutMs,
    'PROJECT_RULES_FETCH_FAILED',
  );

  let projectRules: string | null = null;
  let source: 'global_only' | 'global_and_project' = 'global_only';

  if (fileRes.status === 404) {
    void fileRes.body?.cancel().catch(() => undefined);
    projectRules = null;
    source = 'global_only';
  } else if (!fileRes.ok) {
    void fileRes.body?.cancel().catch(() => undefined);
    throw new RulesLoadError(
      'PROJECT_RULES_FETCH_FAILED',
      `Failed to fetch ${projectRulesPath} at ${sourceSha}: HTTP ${fileRes.status}`,
      fileRes.status,
    );
  } else {
    const content = await fileRes.text();
    validateProjectRulesContent(content);
    projectRules = content;
    source = 'global_and_project';
  }

  // 6. Deterministic dual-layer SHA-256 ruleSetVersion
  const ruleSetVersion = sha256Hex(
    JSON.stringify({
      globalSha256: sha256Hex(globalRules),
      projectSha256: projectRules !== null ? sha256Hex(projectRules) : null,
      source,
    }),
  );

  const trustedRules: TrustedRule[] = [
    {
      id: 'global-default-rules',
      source: 'global',
      content: globalRules,
    },
  ];
  if (projectRules !== null) {
    trustedRules.push({
      id: 'project-rules',
      source: 'project',
      content: projectRules,
      sourceSha,
    });
  }

  // 7. Record audit event when repository is provided
  if (options.repository) {
    const now = (options.now ?? new Date()).toISOString();
    options.repository.db
      .prepare(
        `INSERT INTO usage_and_audit_log(run_id, event_type, details_json, occurred_at)
         VALUES (?, 'rules_loaded', ?, ?)`,
      )
      .run(
        options.runId ?? null,
        JSON.stringify({
          projectId: String(options.projectId),
          defaultBranch,
          sourceSha,
          source,
          ruleSetVersion,
        }),
        now,
      );
  }

  return {
    globalBaselineEnforced: true,
    globalRules,
    projectRules,
    trustedRules,
    ruleSetVersion,
    defaultBranch,
    sourceSha,
    source,
  };
}
