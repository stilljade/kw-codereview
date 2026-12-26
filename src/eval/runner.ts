import { randomUUID } from 'node:crypto';
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  renameSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { redactDoctorText } from '../doctor/index.js';
import type { LocalOutputFormat } from '../local/formatter.js';
import { runLocalCheck } from '../local/runner.js';
import { execGit } from '../preflight/git-cache.js';
import { isSafeRepoRelativePath, loadEvalCases, type EvalCase } from './schema.js';
import {
  scoreEvalCase,
  summarizeEvalScores,
  type EvalCaseScoreResult,
  type EvalSummaryMetrics,
} from './scorer.js';

export interface RunEvalSuiteOptions {
  casesDir?: string;
  caseFilter?: string | readonly string[];
  model?: string;
  baseUrl?: string;
  envFile?: string;
  homeDir?: string;
  env?: NodeJS.ProcessEnv;
  priceTablePath?: string;
  rulesPath?: string;
  noSkeptic?: boolean;
  reasoningEffort?: 'low' | 'medium' | 'high' | 'max';
  thinking?: 'enabled' | 'disabled';
  maxCostUsd?: number;
  format?: LocalOutputFormat;
  outPath?: string;
  fxUsdToCny?: number;
  signal?: AbortSignal;
  fetchImpl?: typeof fetch;
  onCaseComplete?: (
    result: EvalCaseScoreResult,
    index: number,
    total: number,
  ) => void | Promise<void>;
  onWarning?: (warning: string) => void;
  createTempDir?: () => string;
  chmodImpl?: (path: string, mode: number) => void;
  writeReportFile?: (targetPath: string, content: string) => void;
}

export interface EvalSuiteReport {
  schemaVersion: '1.3';
  model: string;
  baseUrl: string;
  aborted: boolean;
  fxUsdToCny?: number;
  summary: EvalSummaryMetrics;
  cases: EvalCaseScoreResult[];
}

function restoreWritableSkippingSymlinks(
  target: string,
  chmodFn: (path: string, mode: number) => void = chmodSync,
): void {
  let st;
  try {
    st = lstatSync(target);
  } catch {
    return;
  }
  if (st.isSymbolicLink()) return;
  if (st.isDirectory()) {
    try {
      chmodFn(target, st.mode | 0o700);
    } catch {
      // 单次或持续 chmod EPERM 不得中断递归清理
    }
    let entries: string[] = [];
    try {
      entries = readdirSync(target);
    } catch {
      return;
    }
    for (const entry of entries) {
      restoreWritableSkippingSymlinks(join(target, entry), chmodFn);
    }
  } else if (st.isFile()) {
    try {
      chmodFn(target, st.mode | 0o200);
    } catch {
      // 忽略单文件 chmod 异常
    }
  }
}

function atomicWritePrivateFile(targetPath: string, content: string): void {
  const absTarget = resolve(targetPath);
  mkdirSync(dirname(absTarget), { recursive: true, mode: 0o700 });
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
      // 保留原始异常
    }
    throw error;
  }
}

function clearStagingFiles(
  stagingDir: string,
  chmodFn: (path: string, mode: number) => void = chmodSync,
): void {
  for (const name of readdirSync(stagingDir)) {
    const target = join(stagingDir, name);
    try {
      restoreWritableSkippingSymlinks(target, chmodFn);
    } catch {
      // 独立吞没权限恢复异常，确保下方 rmSync 仍执行
    }
    rmSync(target, { recursive: true, force: true });
  }
}

export function writeSafeFileMap(
  targetDir: string,
  fileMap: Readonly<Record<string, string>>,
): void {
  const absRoot = resolve(targetDir);
  const sortedPaths = Object.keys(fileMap).sort((a, b) => a.localeCompare(b));
  for (const relPath of sortedPaths) {
    if (!isSafeRepoRelativePath(relPath)) {
      throw new Error(`评测用例包含非法或越界文件路径: ${relPath}`);
    }
    const absFile = resolve(absRoot, relPath);
    const rel = relative(absRoot, absFile);
    if (!rel || rel.startsWith('..') || isAbsolute(rel)) {
      throw new Error(`评测用例包含越界文件路径: ${relPath}`);
    }
    for (const seg of rel.split(/[/\\]/)) {
      if (seg.toLowerCase() === '.git' || /^git~\d+$/i.test(seg)) {
        throw new Error(`评测用例禁止写入 Git 元数据路径: ${relPath}`);
      }
    }
    mkdirSync(dirname(absFile), { recursive: true, mode: 0o700 });
    writeFileSync(absFile, fileMap[relPath]!, { encoding: 'utf8', mode: 0o600 });
  }
}

/**
 * 物理隔离构建评测用 2-commit Git 仓库：
 * - Git 元数据位于 `tmpRoot/eval.git`，用例文件写入纯工作目录 `tmpRoot/staging`（内部完全不存在 `.git`）；
 * - 即使在大小写不敏感文件系统上，任何用例文件也无法触碰 Git 配置或钩子；
 * - 提交完 base 与 head 后，受控克隆出标准仓库 `repoDir` 供 `runLocalCheck` 只读审查。
 */
export async function materializeEvalGitRepo(
  tmpRoot: string,
  repoDir: string,
  evalCase: EvalCase,
  signal?: AbortSignal,
): Promise<{ gitDir: string; stagingDir: string; repoDir: string }> {
  const gitDir = join(tmpRoot, 'eval.git');
  const stagingDir = join(tmpRoot, 'staging');
  mkdirSync(gitDir, { recursive: true, mode: 0o700 });
  mkdirSync(stagingDir, { recursive: true, mode: 0o700 });

  await execGit(['init', '--bare', '-b', 'main', gitDir], { signal });
  await execGit(['--git-dir', gitDir, 'config', 'core.bare', 'false'], { signal });
  await execGit(['--git-dir', gitDir, 'config', 'user.name', 'KWCR Eval'], { signal });
  await execGit(['--git-dir', gitDir, 'config', 'user.email', 'eval@example.invalid'], { signal });

  writeSafeFileMap(stagingDir, evalCase.filesBase);
  await execGit(['--git-dir', gitDir, '--work-tree', stagingDir, 'add', '-A'], { signal });
  await execGit(
    [
      '--git-dir',
      gitDir,
      '--work-tree',
      stagingDir,
      'commit',
      '--allow-empty',
      '-m',
      `base: ${evalCase.id}`,
    ],
    { signal },
  );

  clearStagingFiles(stagingDir);
  writeSafeFileMap(stagingDir, evalCase.filesHead);
  await execGit(['--git-dir', gitDir, '--work-tree', stagingDir, 'add', '-A'], { signal });
  await execGit(
    [
      '--git-dir',
      gitDir,
      '--work-tree',
      stagingDir,
      'commit',
      '--allow-empty',
      '-m',
      `head: ${evalCase.id}`,
    ],
    { signal },
  );

  await execGit(
    ['-c', 'protocol.file.allow=always', 'clone', '--local', '--quiet', gitDir, repoDir],
    { signal },
  );

  return { gitDir, stagingDir, repoDir };
}

function formatPct(rate: number): string {
  return `${(rate * 100).toFixed(1)}%`;
}

export function formatEvalCaseList(
  cases: readonly EvalCase[],
  format: LocalOutputFormat = 'markdown',
): string {
  if (format === 'json') {
    const items = cases.map((c) => ({
      id: c.id,
      expectation: c.expectation,
      category: c.category,
      title: c.title,
      ...(c.expectation === 'true_positive'
        ? { expectedPath: c.expectedPath, minSeverity: c.minSeverity }
        : { trapReason: c.trapReason }),
    }));
    return `${JSON.stringify({ total: items.length, cases: items }, null, 2)}\n`;
  }

  const lines: string[] = [
    `# KW CodeReview 黄金评测集 (${cases.length} 例)`,
    '',
    '| ID | 类型 | 类别 | 目标/预期 | 标题 |',
    '| :--- | :--- | :--- | :--- | :--- |',
  ];
  for (const c of cases) {
    const targetDesc =
      c.expectation === 'true_positive'
        ? `检出 >= ${c.minSeverity} @ \`${c.expectedPath}\``
        : '0 误报 (反证陷阱)';
    lines.push(
      `| \`${c.id}\` | \`${c.expectation}\` | \`${c.category}\` | ${targetDesc} | ${c.title} |`,
    );
  }
  return `${lines.join('\n')}\n`;
}

export function formatEvalReportMarkdown(report: EvalSuiteReport): string {
  const { summary } = report;
  const costStr =
    report.fxUsdToCny && report.fxUsdToCny > 0
      ? `$${summary.totalCostUsd.toFixed(6)} (≈ ¥${(summary.totalCostUsd * report.fxUsdToCny).toFixed(4)} CNY)`
      : `$${summary.totalCostUsd.toFixed(6)} USD`;

  const lines: string[] = [
    '# KW CodeReview 黄金评测成绩单 (`kwcr eval`)',
    '',
    `- **评测模型**: \`${report.model}\` (\`${report.baseUrl}\`)${report.aborted ? ' **[已中止 / ABORTED]**' : ''}`,
    `- **总体通过**: **${summary.passedCases} / ${summary.totalCases}**（未完成 Incomplete: ${summary.incompleteCases}）`,
    `- **缺陷召回率 (Recall)**: **${formatPct(summary.recallRate)}** (${summary.tpCaught}/${summary.tpCount})`,
    `- **陷阱误报率 (False Positive Rate)**: **${formatPct(summary.falsePositiveRate)}** (${summary.fpTriggered}/${summary.fpTrapCount})`,
    `- **发现级精确率 (Finding Precision)**: **${formatPct(summary.precision)}**（额外误报数 Spurious Findings: ${summary.spuriousFindingsTotal}）`,
    `- **用例级精确率 (Case Precision)**: **${formatPct(summary.casePrecision)}**`,
    `- **Verifier 证据核验通过率**: **${formatPct(summary.verifierPassRate)}**`,
    `- **平均单题耗时 / Token**: ${summary.avgDurationMs} ms / ${summary.avgTokensPerCase} tokens`,
    `- **累计估算花费**: ${costStr}`,
    '',
    '## 逐题明细',
    '',
    '| 状态 | 执行态 | 用例 ID | 类型 | 确认发现数 | 额外误报 | 耗时 (ms) | 评判说明 |',
    '| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- |',
  ];

  for (const item of report.cases) {
    const icon = item.passed ? 'PASS' : 'FAIL';
    const cleanReason = item.reason.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
    lines.push(
      `| ${icon} | \`${item.executionStatus}\` | \`${item.caseId}\` | \`${item.expectation}\` | ${item.confirmedFindingsCount} | ${item.spuriousFindingsCount} | ${item.durationMs} | ${cleanReason} |`,
    );
  }

  if (summary.failedCases.length > 0) {
    lines.push('', `## 未通过或未完成用例 (${summary.failedCases.length})`, '');
    for (const id of summary.failedCases) {
      lines.push(`- \`${id}\``);
    }
  }

  return `${lines.join('\n')}\n`;
}

export function formatEvalReportJson(report: EvalSuiteReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}

function sanitizeEvalError(error: unknown, env?: NodeJS.ProcessEnv): string {
  const rawMsg = error instanceof Error ? error.message : String(error);
  const secrets = [
    env?.KW_API_KEY,
    env?.DEEPSEEK_API_KEY,
    env?.OPENAI_API_KEY,
  ];
  const redacted = redactDoctorText(rawMsg, secrets).replace(/\s+/g, ' ').trim();
  return redacted.length <= 240 ? redacted : `${redacted.slice(0, 237)}...`;
}

function makeCanceledScoreResult(
  evalCase: EvalCase,
  partialMetrics?: { durationMs?: number; totalTokens?: number; estimatedCostUsd?: number },
): EvalCaseScoreResult {
  return {
    caseId: evalCase.id,
    title: evalCase.title,
    category: evalCase.category,
    expectation: evalCase.expectation,
    passed: false,
    incomplete: true,
    truePositiveHit: false,
    falsePositive: false,
    matchedFindingIds: [],
    spuriousFindingsCount: 0,
    confirmedFindingsCount: 0,
    verifiedFindingsCount: 0,
    totalFindingsCount: 0,
    executionStatus: 'CANCELED',
    reason: '评测已中止 (AbortSignal canceled)',
    durationMs: partialMetrics?.durationMs ?? 0,
    totalTokens: partialMetrics?.totalTokens ?? 0,
    estimatedCostUsd: partialMetrics?.estimatedCostUsd ?? 0,
  };
}

function makeFailedScoreResult(
  evalCase: EvalCase,
  error: unknown,
  durationMs: number,
  env?: NodeJS.ProcessEnv,
): EvalCaseScoreResult {
  return {
    caseId: evalCase.id,
    title: evalCase.title,
    category: evalCase.category,
    expectation: evalCase.expectation,
    passed: false,
    incomplete: true,
    truePositiveHit: false,
    falsePositive: false,
    matchedFindingIds: [],
    spuriousFindingsCount: 0,
    confirmedFindingsCount: 0,
    verifiedFindingsCount: 0,
    totalFindingsCount: 0,
    executionStatus: 'FAILED',
    reason: `单题执行异常: ${sanitizeEvalError(error, env)}`,
    durationMs,
    totalTokens: 0,
    estimatedCostUsd: 0,
  };
}

/**
 * 运行黄金评测集套件：
 * - 物理隔离 `eval.git` 与 `staging` 工作目录构建 2-commit 仓库；
 * - 单题异常隔离容错（记录为 `FAILED` / `incomplete: true`，继续跑后续题目，绝不丢失已产生花费与前序成绩）；
 * - 收到 `AbortSignal` 中止时标记 `aborted: true`，将当前与剩余题目记为 `CANCELED` 并原子持久化已完成成绩单。
 */
export async function runEvalSuite(options: RunEvalSuiteOptions = {}): Promise<EvalSuiteReport> {
  if (
    options.format !== undefined &&
    options.format !== 'markdown' &&
    options.format !== 'json'
  ) {
    throw new Error('--format 仅支持 markdown 或 json');
  }

  const evalCases = loadEvalCases(options.casesDir, options.caseFilter);
  const caseResults: EvalCaseScoreResult[] = [];
  let observedModel = options.model ?? 'deepseek-chat';
  let observedBaseUrl = options.baseUrl ?? 'https://api.deepseek.com';
  let observedFx = options.fxUsdToCny;
  let aborted = false;

  const createTempDirFn =
    options.createTempDir ??
    (() => {
      const customTmpRaw = (options.env ?? process.env).KWCR_TMP_ROOT?.trim();
      if (!customTmpRaw) {
        return mkdtempSync('/tmp/kwcr-eval-');
      }
      const resolvedTmpBase = resolve(customTmpRaw);
      if (!existsSync(resolvedTmpBase) || !statSync(resolvedTmpBase).isDirectory()) {
        throw new Error(`KWCR_TMP_ROOT 目录不存在或不是有效目录: ${resolvedTmpBase}`);
      }
      if (Buffer.byteLength(resolvedTmpBase, 'utf8') > 64) {
        throw new Error(
          `KWCR_TMP_ROOT 路径过长（须 <= 64 UTF-8 字节以保障 UDS 长度安全）: ${resolvedTmpBase}`,
        );
      }
      return mkdtempSync(join(resolvedTmpBase, 'kwcr-eval-'));
    });
  const chmodFn = options.chmodImpl ?? chmodSync;
  const writeReportFn = options.writeReportFile ?? atomicWritePrivateFile;

  const buildSnapshotReport = (isAborted: boolean): EvalSuiteReport => {
    const summary = summarizeEvalScores(caseResults);
    return {
      schemaVersion: '1.3',
      model: observedModel,
      baseUrl: observedBaseUrl,
      aborted: isAborted,
      ...(observedFx !== undefined ? { fxUsdToCny: observedFx } : {}),
      summary,
      cases: [...caseResults],
    };
  };

  const persistSnapshotIfConfigured = (isAborted: boolean): EvalSuiteReport => {
    const currentReport = buildSnapshotReport(isAborted);
    if (options.outPath?.trim()) {
      const serialized =
        (options.format ?? 'markdown') === 'json'
          ? formatEvalReportJson(currentReport)
          : formatEvalReportMarkdown(currentReport);
      writeReportFn(options.outPath.trim(), serialized);
    }
    return currentReport;
  };

  const safeNotifyCaseComplete = async (
    score: EvalCaseScoreResult,
    index: number,
  ): Promise<void> => {
    if (!options.onCaseComplete) return;
    try {
      await Promise.resolve().then(() =>
        options.onCaseComplete?.(score, index, evalCases.length),
      );
    } catch (cbError) {
      options.onWarning?.(
        `onCaseComplete 回调异常 (${score.caseId}): ${sanitizeEvalError(cbError, options.env)}`,
      );
    }
  };

  const tryPersistIntermediateSnapshot = () => {
    if (!options.outPath?.trim()) return;
    try {
      persistSnapshotIfConfigured(false);
    } catch (persistError) {
      options.onWarning?.(
        `中途快照写入失败，将在后续题目或收尾阶段重试: ${sanitizeEvalError(persistError, options.env)}`,
      );
    }
  };

  const cancelRemainingFrom = async (
    startIndex: number,
    firstMetrics?: { durationMs?: number; totalTokens?: number; estimatedCostUsd?: number },
  ): Promise<void> => {
    aborted = true;
    for (let j = startIndex; j < evalCases.length; j++) {
      const canceledScore = makeCanceledScoreResult(
        evalCases[j]!,
        j === startIndex ? firstMetrics : undefined,
      );
      caseResults.push(canceledScore);
      await safeNotifyCaseComplete(canceledScore, j);
    }
  };

  for (let i = 0; i < evalCases.length; i++) {
    if (options.signal?.aborted) {
      await cancelRemainingFrom(i);
      break;
    }

    const evalCase = evalCases[i]!;
    const caseStartedMono = performance.now();
    let tmpRoot: string | undefined;
    let caseScore: EvalCaseScoreResult | undefined;
    let canceledMetrics:
      | { durationMs?: number; totalTokens?: number; estimatedCostUsd?: number }
      | undefined;
    let canceledMidCase = false;

    // 独立单题执行 try / catch / finally：临时目录初始化、Git 构造、审查与计分均在此隔离闭环
    try {
      tmpRoot = createTempDirFn();
      chmodFn(tmpRoot, 0o700);

      const repoDir = join(tmpRoot, 'repo');
      await materializeEvalGitRepo(tmpRoot, repoDir, evalCase, options.signal);

      const checkResult = await runLocalCheck({
        repoPath: repoDir,
        range: 'HEAD~1..HEAD',
        model: options.model,
        baseUrl: options.baseUrl,
        envFile: options.envFile,
        homeDir: options.homeDir,
        env: options.env,
        priceTablePath: options.priceTablePath,
        rulesPath: options.rulesPath,
        noSkeptic: options.noSkeptic,
        reasoningEffort: options.reasoningEffort,
        thinking: options.thinking,
        maxCostUsd: options.maxCostUsd,
        fxUsdToCny: options.fxUsdToCny,
        signal: options.signal,
        fetchImpl: options.fetchImpl,
      });

      observedModel = checkResult.model;
      observedBaseUrl = checkResult.baseUrl;
      if (observedFx === undefined && checkResult.fxUsdToCny !== undefined) {
        observedFx = checkResult.fxUsdToCny;
      }

      if (options.signal?.aborted) {
        canceledMidCase = true;
        const partialTokens =
          checkResult.usage.cumulativeUsage.promptTokensTotal +
          checkResult.usage.cumulativeUsage.completionTokensTotal;
        canceledMetrics = {
          durationMs: checkResult.durationMs,
          totalTokens: partialTokens,
          estimatedCostUsd: checkResult.usage.cumulativeUsage.estimatedCostUsd,
        };
      } else {
        caseScore = scoreEvalCase(evalCase, checkResult);
      }
    } catch (error) {
      const elapsedMs = Math.max(0, Math.round(performance.now() - caseStartedMono));
      if (options.signal?.aborted) {
        canceledMidCase = true;
        canceledMetrics = { durationMs: elapsedMs };
      } else {
        caseScore = makeFailedScoreResult(evalCase, error, elapsedMs, options.env);
      }
    } finally {
      if (tmpRoot !== undefined) {
        try {
          restoreWritableSkippingSymlinks(tmpRoot, chmodFn);
        } catch {
          // 忽略权限恢复异常，确保下方 rmSync 100% 独立执行
        }
        try {
          rmSync(tmpRoot, { recursive: true, force: true });
        } catch {
          // 忽略清理异常
        }
      }
    }

    if (canceledMidCase || options.signal?.aborted) {
      await cancelRemainingFrom(i, canceledMetrics);
      break;
    }

    // 严格在单题 try/catch 之外仅 push 唯一 1 次，杜绝回调或写盘异常导致重复计分
    caseResults.push(caseScore!);
    await safeNotifyCaseComplete(caseScore!, i);
    tryPersistIntermediateSnapshot();
  }

  return persistSnapshotIfConfigured(aborted);
}
