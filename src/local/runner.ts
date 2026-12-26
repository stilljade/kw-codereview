import { createHash, randomBytes, randomUUID } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import type { Server } from 'node:http';
import { createConnection } from 'node:net';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import type { DatabaseSync } from 'node:sqlite';
import { duplexPair, type Duplex } from 'node:stream';
import {
  BudgetPolicySchema,
  computeReviewKey,
  EXIT_CODES,
  GatewayRequestReceiptSchema,
  RawReviewReportSchema,
  ReviewRequestSchema,
  type BudgetPolicy,
  type ChangedRange,
  type CoverageEntry,
  type CoverageStatus,
  type EvidenceRef,
  type GatewayRequestReceipt,
  type TrustedRule,
  type UsageLedger,
  type VerifiedFinding,
} from '../contracts/index.js';
import {
  validateGlobalRulesContent,
  validateProjectRulesContent,
} from '../controller/rules.js';
import { startGateway } from '../gateway/index.js';
import { buildContextMap } from '../preflight/context-map.js';
import type { EmptyDiffReceipt } from '../preflight/diff.js';
import {
  createUdsFetch,
  runP0SkepticChecks,
  runReviewLoop,
} from '../review/engine/index.js';
import { buildInitialReviewMessages } from '../review/prompts/index.js';
import { createReviewTools, type EvidenceLedger } from '../review/tools/index.js';
import { migrate, openDb, StorageRepository } from '../storage/index.js';
import {
  computeEvidencePackageDigest,
  freezeOutputWorkDir,
  verifyReviewPackage,
  type SkepticOutcomeInput,
} from '../verifier/index.js';
import {
  LOCAL_PACKAGE_ROOT,
  loadLocalEnvDefaults,
  resolveLocalPriceTable,
  resolveLocalProviderConfig,
} from './env.js';
import {
  formatLocalCheckJson,
  formatLocalCheckMarkdown,
  summarizeFindingCounts,
  type FailOnThreshold,
  type LocalCheckResult,
  type LocalOutputFormat,
} from './formatter.js';
import {
  resolveLocalGitSnapshot,
  validateLocalGitModeOptions,
} from './git-source.js';

export interface LocalCheckOptions {
  repoPath?: string;
  staged?: boolean;
  base?: string;
  includeUncommitted?: boolean;
  range?: string;
  model?: string;
  baseUrl?: string;
  envFile?: string;
  homeDir?: string;
  env?: NodeJS.ProcessEnv;
  priceTablePath?: string;
  rulesPath?: string;
  noProjectRules?: boolean;
  noSkeptic?: boolean;
  reasoningEffort?: 'low' | 'medium' | 'high' | 'max';
  thinking?: 'enabled' | 'disabled';
  maxCostUsd?: number;
  format?: LocalOutputFormat;
  outPath?: string;
  dbPath?: string;
  failOn?: FailOnThreshold;
  fxUsdToCny?: number;
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
}

function sha256Hex(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

function ensurePrivateParentDir(filePath: string): void {
  mkdirSync(dirname(resolve(filePath)), { recursive: true, mode: 0o700 });
}

function atomicWritePrivateFile(targetPath: string, content: string): void {
  const absTarget = resolve(targetPath);
  ensurePrivateParentDir(absTarget);
  const tmpPath = `${absTarget}.${process.pid}.${randomUUID()}.tmp`;
  try {
    writeFileSync(tmpPath, content, {
      encoding: 'utf8',
      flag: 'wx',
      mode: 0o600,
      flush: true,
    });
    chmodSync(tmpPath, 0o600);
    renameSync(tmpPath, absTarget);
  } catch (error) {
    try {
      if (existsSync(tmpPath)) unlinkSync(tmpPath);
    } catch {
      // 保留原始写入异常
    }
    throw error;
  }
}

/**
 * 递归恢复 `tmpRoot` 下目录与普通文件的写权限以便删除；
 * 严格跳过 symbolic link，绝不修改任何软链指向目标的宿主机权限。
 */
function restoreWritableSkippingSymlinks(target: string): void {
  let stat;
  try {
    stat = lstatSync(target);
  } catch {
    return;
  }
  if (stat.isSymbolicLink()) return;
  if (stat.isDirectory()) {
    chmodSync(target, stat.mode | 0o700);
    for (const entry of readdirSync(target)) {
      restoreWritableSkippingSymlinks(join(target, entry));
    }
  } else if (stat.isFile()) {
    chmodSync(target, stat.mode | 0o200);
  }
}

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

function buildLocalBudgetPolicy(maxCostUsd: number): BudgetPolicy {
  return BudgetPolicySchema.parse({
    maxRequests: 24,
    maxToolCalls: 40,
    maxInputTokens: 400_000,
    maxOutputTokens: 32_000,
    maxWallClockMs: 300_000,
    maxCostUsd,
    softContextTokens: 64_000,
    hardContextTokens: 120_000,
    maxApiRetries: 2,
    reserveFinalRequests: 2,
    reserveFinalInputTokens: 16_000,
    reserveFinalOutputTokens: 4_096,
    firstByteTimeoutMs: 60_000,
    streamIdleTimeoutMs: 45_000,
  });
}

function loadProjectRulesSafely(
  repoRoot: string,
  warnings: string[],
): { content?: string; relativePath?: string } {
  let repoReal: string;
  try {
    repoReal = realpathSync(repoRoot);
  } catch {
    return {};
  }

  for (const relCandidate of ['.kwcr-rules.md', '.kwcr/rules.md']) {
    const candidatePath = join(repoRoot, relCandidate);
    if (!existsSync(candidatePath)) continue;

    try {
      const targetReal = realpathSync(candidatePath);
      const relToRepo = relative(repoReal, targetReal);
      if (relToRepo.startsWith('..') || isAbsolute(relToRepo)) {
        warnings.push(
          `项目规则文件 ${relCandidate} 指向仓库边界之外，已拒绝加载并安全回退至全局默认规则。`,
        );
        return {};
      }

      const content = readFileSync(targetReal, 'utf8');
      validateProjectRulesContent(content);
      return { content, relativePath: relCandidate };
    } catch (error) {
      warnings.push(
        `项目规则文件 ${relCandidate} 校验未通过（${error instanceof Error ? error.message : String(error)}），已安全回退仅使用全局默认规则。`,
      );
      return {};
    }
  }

  return {};
}

function connectInMemoryServer(server: Server): Duplex {
  const [clientSide, serverSide] = duplexPair();
  const noop = () => {};
  Object.assign(clientSide, {
    setNoDelay: noop,
    setKeepAlive: noop,
    setTimeout: noop,
    ref: noop,
    unref: noop,
  });
  Object.assign(serverSide, {
    setNoDelay: noop,
    setKeepAlive: noop,
    setTimeout: noop,
    ref: noop,
    unref: noop,
  });
  clientSide.once('close', () =>
    setImmediate(() => {
      if (!serverSide.destroyed) serverSide.destroy();
    }),
  );
  serverSide.once('close', () => {
    if (!serverSide.writableFinished) {
      setImmediate(() => {
        if (!clientSide.destroyed) clientSide.destroy();
      });
    }
  });
  server.emit('connection', serverSide);
  return clientSide;
}

async function canConnectNativeUds(socketPath: string): Promise<boolean> {
  return await new Promise<boolean>((resolveProbe) => {
    const sock = createConnection(socketPath);
    sock.once('connect', () => {
      sock.destroy();
      resolveProbe(true);
    });
    sock.once('error', (err: NodeJS.ErrnoException) => {
      sock.destroy();
      resolveProbe(err.code !== 'EPERM' && err.code !== 'EACCES');
    });
  });
}

function buildInProcessUdsFetch(
  socketPath: string,
  server: Server,
  allowNativeConnect: boolean,
): typeof fetch {
  if (allowNativeConnect) {
    return createUdsFetch(socketPath);
  }
  return createUdsFetch(socketPath, {
    createConnection: () => connectInMemoryServer(server),
  });
}

async function registerLocalGatewayLease(
  adminFetch: typeof fetch,
  adminToken: string,
  payload: {
    runId: string;
    attemptId: string;
    fencingToken: number;
    budget: BudgetPolicy;
  },
): Promise<string> {
  const res = await adminFetch('http://kwcr-gateway.local/admin/leases/register', {
    method: 'POST',
    headers: {
      authorization: `Bearer ${adminToken}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(5_000),
  });
  if (!res.ok) {
    void res.body?.cancel().catch(() => undefined);
    throw new Error(`本地网关任务租约注册失败 (HTTP ${res.status})`);
  }
  const data = (await res.json()) as { taskToken?: string };
  if (!data?.taskToken) {
    throw new Error('本地网关任务租约注册未返回有效 taskToken');
  }
  return data.taskToken;
}

function readLedgerEvidenceSnippet(
  ledger: EvidenceLedger,
  outputWorkDir: string,
  evidenceId: string,
): string | undefined {
  const inMemory = ledger.getRawContent(evidenceId);
  if (inMemory !== undefined) return inMemory;
  const ref = ledger.get(evidenceId);
  if (ref?.artifactSliceRef) {
    const slicePath = resolve(outputWorkDir, ref.artifactSliceRef);
    if (existsSync(slicePath)) {
      return readFileSync(slicePath, 'utf8');
    }
  }
  return undefined;
}

function toSkepticOutcomes(
  candidates: readonly VerifiedFinding[],
  updated: readonly VerifiedFinding[],
): SkepticOutcomeInput[] {
  const byId = new Map(updated.map((f) => [f.findingId, f]));
  const outcomes: SkepticOutcomeInput[] = [];
  for (const original of candidates) {
    const after = byId.get(original.findingId);
    if (!after || !after.skepticStatus) {
      outcomes.push({
        findingId: original.findingId,
        findingFingerprint: original.findingFingerprint,
        locationEvidenceId: original.locationEvidenceId,
        status: 'skeptic_check_skipped',
      });
      continue;
    }
    if (after.skepticStatus === 'p0_demoted_by_skeptic') {
      outcomes.push({
        findingId: original.findingId,
        findingFingerprint: original.findingFingerprint,
        locationEvidenceId: original.locationEvidenceId,
        status: 'p0_demoted_by_skeptic',
        demoteTo: after.category === 'suspected' ? 'suspected' : 'P1',
      });
    } else {
      outcomes.push({
        findingId: original.findingId,
        findingFingerprint: original.findingFingerprint,
        locationEvidenceId: original.locationEvidenceId,
        status: after.skepticStatus,
      });
    }
  }
  return outcomes;
}

/**
 * 判断审查结果是否命中 `--fail-on` 退出门禁阈值：
 * - `none`：恒返回 `false`（exit 0）；
 * - `p0`：存在已核验 `evidence_supported` P0 时返回 `true`（exit 1）；
 * - `p1`：存在已核验 `evidence_supported` P0 或 P1 时返回 `true`（exit 1）。
 */
export function shouldFailForFindings(
  result: { findings: readonly VerifiedFinding[] },
  failOn: FailOnThreshold = 'none',
): boolean {
  if (failOn === 'none') return false;
  const confirmed = result.findings.filter(
    (f) => f.verificationStatus === 'verified' && f.category === 'evidence_supported',
  );
  if (failOn === 'p0') {
    return confirmed.some((f) => f.severity === 'P0');
  }
  if (failOn === 'p1') {
    return confirmed.some((f) => f.severity === 'P0' || f.severity === 'P1');
  }
  return false;
}

/**
 * 裁决 `kwcr check` 的权威退出码：
 * - `FAILED` -> `EXIT_CODES.failed` (3)
 * - `CANCELED` -> `EXIT_CODES.canceled` (4)
 * - 命中 `--fail-on` 阈值 -> `1`
 * - `PARTIAL` -> `EXIT_CODES.partial` (2)
 * - `COMPLETED`（且未触发 `failOn`，含空 diff）-> `EXIT_CODES.completed` (0)
 */
export function resolveLocalCheckExitCode(
  result: {
    executionStatus: LocalCheckResult['executionStatus'] | 'CANCELED';
    findings: readonly VerifiedFinding[];
  },
  failOn: FailOnThreshold = 'none',
): number {
  if (result.executionStatus === 'FAILED') {
    return EXIT_CODES.failed;
  }
  if (result.executionStatus === 'CANCELED') {
    return EXIT_CODES.canceled;
  }
  if (shouldFailForFindings(result, failOn)) {
    return 1;
  }
  if (result.executionStatus === 'PARTIAL') {
    return EXIT_CODES.partial;
  }
  return EXIT_CODES.completed;
}

/**
 * 执行本机零配置端到端只读代码审查（`kwcr check`）：
 * 本地只读快照 → 风险/锁文件预检 → 进程内短路径 UDS 网关 → 只读工具循环 → P0 怀疑论复核 → Verifier 锚点核验。
 */
export async function runLocalCheck(options: LocalCheckOptions = {}): Promise<LocalCheckResult> {
  const startedAtMono = performance.now();

  // 1. 早校验：在创建 /tmp/kwcr-chk-* 之前校验参数、凭据、URL、价格表与全局规则
  validateLocalGitModeOptions({
    range: options.range,
    base: options.base,
    staged: options.staged,
    includeUncommitted: options.includeUncommitted,
  });

  if (
    options.maxCostUsd !== undefined &&
    (!Number.isFinite(options.maxCostUsd) || options.maxCostUsd <= 0)
  ) {
    throw new Error('--max-cost-usd 必须为大于 0 的有效数字');
  }
  if (
    options.fxUsdToCny !== undefined &&
    (!Number.isFinite(options.fxUsdToCny) || options.fxUsdToCny <= 0)
  ) {
    throw new Error('--fx-usd-to-cny 必须为大于 0 的有效数字');
  }
  if (
    options.format !== undefined &&
    options.format !== 'markdown' &&
    options.format !== 'json'
  ) {
    throw new Error('--format 仅支持 markdown 或 json');
  }
  if (
    options.failOn !== undefined &&
    options.failOn !== 'none' &&
    options.failOn !== 'p0' &&
    options.failOn !== 'p1'
  ) {
    throw new Error('--fail-on 仅支持 none、p0 或 p1');
  }

  const envLoaded = loadLocalEnvDefaults({
    env: options.env,
    envFile: options.envFile,
    homeDir: options.homeDir,
  });
  const warnings: string[] = [...envLoaded.warnings];

  const provider = resolveLocalProviderConfig(
    {
      baseUrl: options.baseUrl,
      model: options.model,
    },
    envLoaded,
  );
  const priceInfo = resolveLocalPriceTable(provider.model, options.priceTablePath);
  if (priceInfo.priceTable.model !== provider.model) {
    throw new Error(
      `价格表中的 model ("${priceInfo.priceTable.model}") 与当前审查模型 ("${provider.model}") 不一致`,
    );
  }

  const fxFromEnvRaw = envLoaded.env.KW_FX_USD_TO_CNY?.trim();
  let fxUsdToCny = options.fxUsdToCny;
  if (fxUsdToCny === undefined && fxFromEnvRaw) {
    const parsedFx = Number(fxFromEnvRaw);
    if (Number.isFinite(parsedFx) && parsedFx > 0) {
      fxUsdToCny = parsedFx;
    }
  }

  const globalRulesPath = options.rulesPath?.trim()
    ? resolve(options.rulesPath.trim())
    : join(LOCAL_PACKAGE_ROOT, 'config/default-rules.md');
  if (!existsSync(globalRulesPath)) {
    throw new Error(`未找到全局审查规则文件: ${globalRulesPath}`);
  }
  const globalRulesContent = readFileSync(globalRulesPath, 'utf8');
  validateGlobalRulesContent(globalRulesContent);

  const isPersistentDb = Boolean(options.dbPath?.trim());
  const persistentDbResolved = isPersistentDb ? resolve(options.dbPath!.trim()) : undefined;

  // 2. 在 /tmp（或显式验证过短路径长度的 KWCR_TMP_ROOT）下创建 0700 私有临时目录（确保 UDS socket 远低于 macOS 104 字节限制）
  const customTmpRaw = (options.env ?? process.env).KWCR_TMP_ROOT?.trim();
  let tmpPrefix = '/tmp/kwcr-chk-';
  if (customTmpRaw) {
    const resolvedTmpBase = resolve(customTmpRaw);
    if (!existsSync(resolvedTmpBase) || !statSync(resolvedTmpBase).isDirectory()) {
      throw new Error(`KWCR_TMP_ROOT 目录不存在或不是有效目录: ${resolvedTmpBase}`);
    }
    if (Buffer.byteLength(resolvedTmpBase, 'utf8') > 64) {
      throw new Error(`KWCR_TMP_ROOT 路径过长（须 <= 64 UTF-8 字节以保障 UDS 长度安全）: ${resolvedTmpBase}`);
    }
    tmpPrefix = join(resolvedTmpBase, 'kwcr-chk-');
  }
  const tmpRoot = mkdtempSync(tmpPrefix);
  chmodSync(tmpRoot, 0o700);

  let gateway: Awaited<ReturnType<typeof startGateway>> | undefined;
  let db: DatabaseSync | undefined;

  try {
    const preflightStartMono = performance.now();
    const gitSnap = await resolveLocalGitSnapshot({
      repoPath: options.repoPath,
      range: options.range,
      base: options.base,
      staged: options.staged,
      includeUncommitted: options.includeUncommitted,
      tmpRoot,
      signal: options.signal,
    });
    const preflightMs = Math.max(0, Math.round(performance.now() - preflightStartMono));

    const runId = `local_${randomUUID().replace(/-/g, '')}`;
    const attemptId = `att_${randomUUID().replace(/-/g, '')}`;

    // 4. 空变更零 Token 快速退出（不启动网关、不调模型）
    if (gitSnap.empty) {
      if (persistentDbResolved) {
        ensurePrivateParentDir(persistentDbResolved);
        const initDb = openDb(persistentDbResolved);
        try {
          migrate(initDb);
        } finally {
          initDb.close();
        }
      }

      const emptyUsage: UsageLedger = {
        lastContextTokens: 0,
        cumulativeUsage: {
          requestCount: 0,
          failedOrCanceledRequests: 0,
          unknownBillingRequests: 0,
          promptTokensTotal: 0,
          cacheHitTokensTotal: 0,
          cacheMissTokensTotal: 0,
          completionTokensTotal: 0,
          estimatedCostUsd: 0,
          hasUnreconciledCost: false,
        },
        pricingSnapshotVersion: `${priceInfo.priceTable.version}:empty`,
      };
      warnings.push(gitSnap.reason);

      const durationMs = Math.max(0, Math.round(performance.now() - startedAtMono));
      const baseResult: Omit<LocalCheckResult, 'markdown'> = {
        schemaVersion: '1.3',
        empty: true,
        repoName: gitSnap.repoName,
        repoRoot: gitSnap.repoRoot,
        mode: gitSnap.mode,
        scopeLabel: gitSnap.label,
        targetBranch: gitSnap.targetBranch,
        baseSha: gitSnap.baseSha,
        headSha: gitSnap.headSha,
        model: provider.model,
        baseUrl: provider.baseUrl,
        runId,
        attemptId,
        fencingToken: 0,
        executionStatus: 'COMPLETED',
        coverageStatus: 'full_physical_coverage',
        findingVerdict: 'none_found_in_covered',
        highestSeverity: 'NONE',
        terminationReason: 'empty_diff',
        counts: { p0: 0, p1: 0, p2: 0, suspected: 0, rejected: 0 },
        findings: [],
        coverageGaps: [],
        limitations: [],
        unresolvedQuestions: [],
        warnings,
        usage: emptyUsage,
        isEstimatedPrice: priceInfo.isEstimatedPrice,
        pricingNote: priceInfo.pricingNote,
        fxUsdToCny,
        skepticSummary: {
          enabled: !options.noSkeptic,
          checkedCount: 0,
          confirmedCount: 0,
          demotedCount: 0,
          skippedCount: 0,
        },
        persistedDbPath: persistentDbResolved,
        durationMs,
      };
      const markdown = formatLocalCheckMarkdown(baseResult);
      const finalEmptyResult: LocalCheckResult = { ...baseResult, markdown };

      if (options.outPath?.trim()) {
        const payload =
          (options.format ?? 'markdown') === 'json'
            ? formatLocalCheckJson(finalEmptyResult)
            : finalEmptyResult.markdown;
        atomicWritePrivateFile(options.outPath.trim(), payload);
      }

      return finalEmptyResult;
    }

    // 5. 加载规则（支持项目级 .kwcr-rules.md / .kwcr/rules.md 自动校验与失败安全回退）
    const projectRulesLoaded = options.noProjectRules
      ? {}
      : loadProjectRulesSafely(gitSnap.repoRoot, warnings);

    const trustedRules: TrustedRule[] = [
      {
        id: 'global-default-rules',
        source: 'global',
        content: globalRulesContent,
      },
    ];
    if (projectRulesLoaded.content) {
      trustedRules.push({
        id: 'project-rules',
        source: 'project',
        content: projectRulesLoaded.content,
      });
    }
    const ruleSetVersion = sha256Hex(
      JSON.stringify({
        globalSha256: sha256Hex(globalRulesContent),
        projectSha256: projectRulesLoaded.content
          ? sha256Hex(projectRulesLoaded.content)
          : null,
      }),
    );

    // 6. 打开 SQLite（默认临时库，传 --db 时持久化到目标路径）并注册 review_jobs 租约
    const activeDbPath = persistentDbResolved ?? join(tmpRoot, 'local.sqlite');
    if (persistentDbResolved) {
      ensurePrivateParentDir(persistentDbResolved);
    }
    db = openDb(activeDbPath);
    migrate(db);
    const repository = new StorageRepository(db);

    const projectId = 'local';
    const nextIidRow = db
      .prepare(
        `SELECT coalesce(max(mr_iid), 0) + 1 AS next_iid FROM review_jobs WHERE project_id = ?`,
      )
      .get(projectId) as { next_iid?: number } | undefined;
    const mrIid = Math.max(1, Number(nextIidRow?.next_iid ?? 1));

    const maxCostUsd = options.maxCostUsd ?? 5;
    const budget = buildLocalBudgetPolicy(maxCostUsd);
    const outputWorkDir = join(tmpRoot, 'output');
    mkdirSync(outputWorkDir, { recursive: true, mode: 0o700 });
    const receiptDir = join(tmpRoot, 'receipts');
    mkdirSync(receiptDir, { recursive: true, mode: 0o700 });

    const { prepared } = gitSnap;
    const snapshotSpec = {
      baseSha: prepared.baseSha,
      headSha: prepared.headSha,
      manifestHash: prepared.manifestHash,
      snapshotHash: prepared.snapshotHash,
      readOnlySnapshotDir: prepared.snapshotDir,
      outputWorkDir,
    };
    const policyVersion = 'local-check-v1.3';
    const reviewKey = computeReviewKey({
      projectId,
      mrIid,
      targetBranch: gitSnap.targetBranch,
      snapshot: snapshotSpec,
      policyVersion,
      ruleSetVersion,
    });

    const jobCreatedAt = new Date();
    const jobCreatedIso = jobCreatedAt.toISOString();
    db.prepare(
      `INSERT INTO review_jobs(
        run_id, project_id, mr_iid, review_key, base_sha, head_sha, target_branch,
        mr_author_username, trigger_source, created_at, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'local', 'local_check', ?, ?)`,
    ).run(
      runId,
      projectId,
      mrIid,
      reviewKey,
      prepared.baseSha,
      prepared.headSha,
      gitSnap.targetBranch,
      jobCreatedIso,
      jobCreatedIso,
    );

    const acquiredFencingToken = repository.acquireLease({
      runId,
      attemptId,
      owner: `local-check-${process.pid}`,
      leaseMs: 30 * 60_000,
      now: jobCreatedAt,
    });
    if (acquiredFencingToken === undefined) {
      throw new Error('初始化本地审查任务租约失败');
    }
    const fencingToken = acquiredFencingToken;

    // 7. 进程内启动临时 UDS 网关（脱敏、白名单、预算与权威磁盘回执）
    let adminToken = randomBytes(32).toString('base64url');
    if (adminToken === provider.apiKey) {
      adminToken = randomBytes(32).toString('base64url');
    }
    const gatewaySocket = join(tmpRoot, 'gw.sock');
    const adminSocket = join(tmpRoot, 'ad.sock');

    // 若同一持久化 DB 当天已有历史花费，确保网关日预算上限至少能容纳本次 maxCostUsd
    const existingDaily = repository.getDailyBudgetStatus({
      dailyBudgetUsd: Math.max(maxCostUsd, 0.01),
    });
    const dailyBudgetUsd = Math.max(
      existingDaily.effectiveSpentUsd + maxCostUsd,
      maxCostUsd,
      0.01,
    );

    gateway = await startGateway({
      gatewaySocket,
      adminSocket,
      adminToken,
      apiKey: provider.apiKey,
      baseUrl: provider.baseUrl,
      model: provider.model,
      receiptDir,
      repository,
      priceTable: priceInfo.priceTable,
      dailyBudgetUsd,
      dailyBudgetAction: 'pause_all',
      fetch: options.fetchImpl,
    });

    // 8. 向 adminSocket 注册本次任务租约获取短生命周期 taskToken（受限沙箱禁 connect 时自动走进程内 UDS Server 双工流）
    const nativeUdsAllowed = await canConnectNativeUds(adminSocket);
    const adminUdsFetch = buildInProcessUdsFetch(adminSocket, gateway.adminServer, nativeUdsAllowed);
    const baseUdsFetch = buildInProcessUdsFetch(
      gatewaySocket,
      gateway.businessServer,
      nativeUdsAllowed,
    );

    const taskToken = await registerLocalGatewayLease(adminUdsFetch, adminToken, {
      runId,
      attemptId,
      fencingToken,
      budget,
    });

    // 9. 组装 ReviewRequest（注意 runReviewLoop 默认不传 reasoningEffort，仅显式指定时才透传）
    const schemaCompatibleEffort: 'low' | 'medium' | 'high' =
      options.reasoningEffort === 'low' ||
      options.reasoningEffort === 'medium' ||
      options.reasoningEffort === 'high'
        ? options.reasoningEffort
        : 'medium';

    const request = ReviewRequestSchema.parse({
      schemaVersion: '1.3',
      runId,
      attemptId,
      fencingToken,
      projectId,
      mrIid,
      targetBranch: gitSnap.targetBranch,
      mrAuthorUsername: 'local',
      reviewKey,
      snapshot: snapshotSpec,
      policyVersion,
      ruleSetVersion,
      trustedRules,
      ranges: prepared.ranges,
      riskChecks: prepared.riskChecks,
      lockfilePrechecks: prepared.lockfilePrechecks,
      reasoningEffort: schemaCompatibleEffort,
      budget,
    });

    // 10. 构建只读工具套件、追踪 deliveredInRequestId 与回执、运行审查循环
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
      snapshotDir: prepared.snapshotDir,
      outputWorkDir,
      baseSha: prepared.baseSha,
      headSha: prepared.headSha,
      ranges: request.ranges,
      preloadedDiff: prepared.preloadedDiff,
      getCurrentRequestId: () => {
        markInFlightAcknowledged();
        return undefined;
      },
    });
    suiteRef = suite;

    const trackingFetch: typeof fetch = async (input, init) => {
      const unboundEvidenceIds = suite.ledger
        .listEvidences()
        .filter((ev) => !ev.deliveredInRequestId)
        .map((ev) => ev.id);
      const response = await baseUdsFetch(input, init);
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

    const contextMap =
      prepared.contextMap ??
      (await buildContextMap({
        headDir: prepared.headDir,
        ranges: request.ranges,
        preloadedDiff: prepared.preloadedDiff,
        signal: options.signal,
      }));

    const messages = buildInitialReviewMessages({
      targetBranch: request.targetBranch,
      baseSha: prepared.baseSha,
      headSha: prepared.headSha,
      ranges: request.ranges,
      riskChecks: request.riskChecks,
      lockfilePrechecks: request.lockfilePrechecks,
      contextMap,
      preloadedDiff: prepared.preloadedDiff,
      defaultRulesContent: globalRulesContent,
      projectRulesContent: projectRulesLoaded.content,
    });

    const llmStartMono = performance.now();
    const loopResult = await runReviewLoop({
      gatewaySocket,
      taskToken,
      model: provider.model,
      messages,
      tools: suite.tools,
      budget: request.budget,
      priceTable: priceInfo.priceTable,
      ...(options.reasoningEffort !== undefined
        ? { reasoningEffort: options.reasoningEffort }
        : {}),
      ...(options.thinking !== undefined
        ? { thinking: { type: options.thinking } }
        : {}),
      signal: options.signal,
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
    const preliminaryCoverageStatus = computePreliminaryCoverageStatus(
      request.ranges,
      coverage,
      evidences,
      prepared.emptyDiffReceipt,
    );

    const manifestWithoutDigest = JSON.parse(
      JSON.stringify({
        manifestVersion: '1.3' as const,
        runId: request.runId,
        attemptId: request.attemptId,
        fencingToken: request.fencingToken,
        snapshotHash: prepared.snapshotHash,
        manifestHash: prepared.manifestHash,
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
    const evidenceManifest = {
      ...manifestWithoutDigest,
      packageDigest,
    };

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
      snapshotHash: prepared.snapshotHash,
      executionStatus: loopResult.executionStatus,
      coverageStatus: preliminaryCoverageStatus,
      riskClosures: submission?.riskClosures ?? [],
      rawFindings: submission?.findings ?? [],
      unresolvedQuestions: submission?.unresolvedQuestions ?? [],
      limitations: submission?.limitations ?? [],
      terminationReason: loopResult.terminationReason,
      evidenceManifest,
      usage: loopResult.usage,
    });

    // 落盘 evidence-manifest.json 与 raw-report.json 后冻结 outputWorkDir 供零凭据 Verifier 校验
    writeFileSync(
      join(outputWorkDir, 'evidence-manifest.json'),
      JSON.stringify(evidenceManifest, null, 2),
      { mode: 0o600 },
    );
    writeFileSync(join(outputWorkDir, 'raw-report.json'), JSON.stringify(rawReport, null, 2), {
      mode: 0o600,
    });
    if (prepared.emptyDiffReceipt) {
      writeFileSync(
        join(outputWorkDir, 'empty-diff-receipt.json'),
        JSON.stringify(prepared.emptyDiffReceipt, null, 2),
        { mode: 0o600 },
      );
    }

    freezeOutputWorkDir(outputWorkDir);

    const verifyStartMono = performance.now();
    let verifyOut = verifyReviewPackage({
      request,
      outputWorkDir,
      readOnlySnapshotDir: prepared.snapshotDir,
      receiptDir,
      rawReport,
      emptyDiffReceipt: prepared.emptyDiffReceipt,
      requireFrozenOutputDir: true,
    });

    // 11. P0 怀疑论反证复核（从 suite.ledger 提取真实定位证据与支持证据代码片段）
    let finalUsage: UsageLedger = structuredClone(loopResult.usage);
    const skepticSummary = {
      enabled: !options.noSkeptic,
      checkedCount: 0,
      confirmedCount: 0,
      demotedCount: 0,
      skippedCount: 0,
    };

    const p0Candidates = verifyOut.verifiedResult.findings.filter(
      (f) =>
        f.verificationStatus === 'verified' &&
        f.category === 'evidence_supported' &&
        f.severity === 'P0',
    );

    if (p0Candidates.length > 0 && !options.noSkeptic) {
      const skepticRes = await runP0SkepticChecks({
        findings: p0Candidates,
        gatewaySocket,
        taskToken,
        model: provider.model,
        priceTable: priceInfo.priceTable,
        usageLedger: finalUsage,
        fetch: baseUdsFetch,
        budget: {
          maxRequests: request.budget.maxRequests,
          maxCostUsd: request.budget.maxCostUsd,
          maxOutputTokens: request.budget.maxOutputTokens,
        },
        signal: options.signal,
        resolveEvidence: (finding) => {
          const locationSnippet = readLedgerEvidenceSnippet(
            suite.ledger,
            outputWorkDir,
            finding.locationEvidenceId,
          );
          const supportSnippets: string[] = [];
          for (const supId of finding.supportEvidenceIds ?? []) {
            const supSnippet = readLedgerEvidenceSnippet(suite.ledger, outputWorkDir, supId);
            if (supSnippet !== undefined) {
              supportSnippets.push(`[${supId}]\n${supSnippet}`);
            }
          }
          return {
            locationSnippet,
            supportSnippets,
          };
        },
      });

      finalUsage = skepticRes.usageLedger;
      skepticSummary.checkedCount = skepticRes.checkedCount;
      skepticSummary.confirmedCount = skepticRes.confirmedCount;
      skepticSummary.demotedCount = skepticRes.demotedCount;
      skepticSummary.skippedCount = skepticRes.skippedCount;

      const skepticOutcomes = toSkepticOutcomes(p0Candidates, skepticRes.findings);
      verifyOut = verifyReviewPackage({
        request,
        outputWorkDir,
        readOnlySnapshotDir: prepared.snapshotDir,
        receiptDir,
        rawReport,
        emptyDiffReceipt: prepared.emptyDiffReceipt,
        requireFrozenOutputDir: true,
        skepticOutcomes,
      });
    }

    const llmMs = Math.max(0, Math.round(verifyStartMono - llmStartMono));
    const verifyMs = Math.max(0, Math.round(performance.now() - verifyStartMono));

    // 12. 原子提交核验结果至 SQLite（兼容既有 8 表 Schema，不塞待外发 GitLab Outbox）
    const commitTime = new Date();
    const findingsWithResolution = verifyOut.verifiedResult.findings.map((f) => ({
      ...f,
      resolutionStatus: 'new' as const,
    }));
    repository.commitVerifiedResultWithOutbox({
      runId: request.runId,
      attemptId: request.attemptId,
      fencingToken: request.fencingToken,
      executionStatus: verifyOut.verifiedResult.executionStatus,
      coverageStatus: verifyOut.verifiedResult.coverageStatus,
      findingVerdict: verifyOut.verifiedResult.findingVerdict,
      evidencePackageDigest: verifyOut.verifiedResult.packageDigest,
      limitations: verifyOut.verifiedResult.limitations,
      previousFindings: null,
      unresolved: verifyOut.verifiedResult.unresolvedQuestions,
      result: verifyOut.verifiedResult,
      findings: findingsWithResolution,
      deliveries: [],
      now: commitTime,
    });

    const attemptExitCode =
      verifyOut.verifiedResult.executionStatus === 'COMPLETED'
        ? 0
        : verifyOut.verifiedResult.executionStatus === 'PARTIAL'
          ? 2
          : 3;
    db.prepare(
      `UPDATE review_attempts
       SET snapshot_dir = NULL, output_dir = NULL,
           queue_wait_ms = 0, preflight_ms = ?, llm_ms = ?, verify_ms = ?, publish_ms = 0,
           ended_at = ?, exit_code = ?
       WHERE attempt_id = ?`,
    ).run(preflightMs, llmMs, verifyMs, commitTime.toISOString(), attemptExitCode, attemptId);

    // 13. 汇总结果并按需原子写报告文件
    const counts = summarizeFindingCounts(verifyOut.verifiedResult.findings);
    const durationMs = Math.max(0, Math.round(performance.now() - startedAtMono));

    const baseResult: Omit<LocalCheckResult, 'markdown'> = {
      schemaVersion: '1.3',
      empty: false,
      repoName: gitSnap.repoName,
      repoRoot: gitSnap.repoRoot,
      mode: gitSnap.mode,
      scopeLabel: gitSnap.label,
      targetBranch: gitSnap.targetBranch,
      baseSha: prepared.baseSha,
      headSha: prepared.headSha,
      model: provider.model,
      baseUrl: provider.baseUrl,
      runId: request.runId,
      attemptId: request.attemptId,
      fencingToken: request.fencingToken,
      executionStatus: verifyOut.verifiedResult.executionStatus,
      coverageStatus: verifyOut.verifiedResult.coverageStatus,
      findingVerdict: verifyOut.verifiedResult.findingVerdict,
      highestSeverity: verifyOut.verifiedResult.highestSeverity,
      terminationReason: loopResult.terminationReason,
      counts,
      findings: verifyOut.verifiedResult.findings,
      coverageGaps: prepared.coverageGaps,
      limitations: verifyOut.verifiedResult.limitations,
      unresolvedQuestions: verifyOut.verifiedResult.unresolvedQuestions,
      warnings,
      usage: finalUsage,
      isEstimatedPrice: priceInfo.isEstimatedPrice,
      pricingNote: priceInfo.pricingNote,
      fxUsdToCny,
      skepticSummary,
      persistedDbPath: persistentDbResolved,
      durationMs,
    };

    const markdown = formatLocalCheckMarkdown(baseResult);
    const finalResult: LocalCheckResult = {
      ...baseResult,
      markdown,
    };

    if (options.outPath?.trim()) {
      const serialized =
        (options.format ?? 'markdown') === 'json'
          ? formatLocalCheckJson(finalResult)
          : finalResult.markdown;
      atomicWritePrivateFile(options.outPath.trim(), serialized);
    }

    return finalResult;
  } finally {
    if (gateway) {
      await gateway.close().catch(() => undefined);
    }
    if (db) {
      try {
        db.close();
      } catch {
        // 忽略关闭异常
      }
    }
    try {
      restoreWritableSkippingSymlinks(tmpRoot);
      rmSync(tmpRoot, { recursive: true, force: true });
    } catch {
      // 忽略清理异常
    }
  }
}
