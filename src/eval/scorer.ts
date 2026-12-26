import type { VerifiedFinding } from '../contracts/index.js';
import type { LocalCheckResult } from '../local/formatter.js';
import type { EvalCase, EvalSeverity } from './schema.js';

const SEVERITY_RANK: Readonly<Record<EvalSeverity, number>> = {
  P0: 3,
  P1: 2,
  P2: 1,
};

function normalizePath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\//, '');
}

export function isSeverityAtLeast(actual: EvalSeverity, minimum: EvalSeverity): boolean {
  return SEVERITY_RANK[actual] >= SEVERITY_RANK[minimum];
}

export type EvalExecutionStatus = LocalCheckResult['executionStatus'] | 'CANCELED';

export interface EvalCaseScoreResult {
  caseId: string;
  title: string;
  category: string;
  expectation: EvalCase['expectation'];
  passed: boolean;
  incomplete: boolean;
  truePositiveHit: boolean;
  falsePositive: boolean;
  matchedFindingIds: string[];
  spuriousFindingsCount: number;
  confirmedFindingsCount: number;
  verifiedFindingsCount: number;
  totalFindingsCount: number;
  executionStatus: EvalExecutionStatus;
  reason: string;
  durationMs: number;
  totalTokens: number;
  estimatedCostUsd: number;
}

export interface EvalSummaryMetrics {
  totalCases: number;
  passedCases: number;
  incompleteCases: number;
  tpCount: number;
  tpCaught: number;
  recallRate: number;
  fpTrapCount: number;
  fpTriggered: number;
  falsePositiveRate: number;
  spuriousFindingsTotal: number;
  precision: number;
  casePrecision: number;
  verifierPassRate: number;
  avgDurationMs: number;
  avgTokensPerCase: number;
  totalCostUsd: number;
  failedCases: string[];
}

function getConfirmedVerifiedFindings(findings: readonly VerifiedFinding[]): VerifiedFinding[] {
  return findings.filter(
    (f) => f.verificationStatus === 'verified' && f.category === 'evidence_supported',
  );
}

/**
 * 评判单个黄金评测用例的审查结果：
 * - **完整性门禁**：仅当 `executionStatus === 'COMPLETED'` 时才允许判定 `passed: true`；
 *   `'PARTIAL'`、`'FAILED'` 或 `'CANCELED'` 一律标记 `incomplete: true` 且 `passed: false`。
 * - **`true_positive`**：存在已核验 `evidence_supported` 发现命中 `expectedPath`、严重级 `>= minSeverity`（`P0 > P1 > P2`），
 *   且模型自生成的 `summary + counterCheck + recommendation`（严禁包含源码片段 `codeAnchor`）至少命中 `expectedKeywords` 中 1 个语义词；
 *   未命中目标缺陷的额外确认发现记入 `spuriousFindingsCount`。
 * - **`false_positive_trap`**：要求已核验 `evidence_supported` 发现数为 `0`（报出即 `falsePositive: true` 并计入 `spuriousFindingsCount`）。
 */
export function scoreEvalCase(
  evalCase: EvalCase,
  checkResult: {
    findings: readonly VerifiedFinding[];
    executionStatus: EvalExecutionStatus;
    durationMs: number;
    usage: LocalCheckResult['usage'];
  },
): EvalCaseScoreResult {
  const totalFindingsCount = checkResult.findings.length;
  const verifiedFindingsCount = checkResult.findings.filter(
    (f) => f.verificationStatus === 'verified',
  ).length;
  const confirmed = getConfirmedVerifiedFindings(checkResult.findings);
  const confirmedFindingsCount = confirmed.length;

  const totalTokens =
    checkResult.usage.cumulativeUsage.promptTokensTotal +
    checkResult.usage.cumulativeUsage.completionTokensTotal;
  const estimatedCostUsd = checkResult.usage.cumulativeUsage.estimatedCostUsd;

  const isCompleted = checkResult.executionStatus === 'COMPLETED';
  const incomplete = !isCompleted;

  if (evalCase.expectation === 'true_positive') {
    const targetPath = normalizePath(evalCase.expectedPath);
    const pathMatches = confirmed.filter((f) => normalizePath(f.path) === targetPath);
    const severityMatches = pathMatches.filter((f) =>
      isSeverityAtLeast(f.severity, evalCase.minSeverity),
    );
    // 严格仅匹配模型自身生成的结论文本（剔除 codeAnchor 防源码变量名作弊）
    const fullMatches = severityMatches.filter((f) => {
      const haystack = `${f.summary}\n${f.counterCheck}\n${f.recommendation}`.toLowerCase();
      return evalCase.expectedKeywords.some((kw) => haystack.includes(kw.toLowerCase()));
    });

    const matchedFindingIds = fullMatches.map((f) => f.findingId);
    const spuriousFindingsCount = Math.max(0, confirmedFindingsCount - matchedFindingIds.length);

    if (!isCompleted) {
      return {
        caseId: evalCase.id,
        title: evalCase.title,
        category: evalCase.category,
        expectation: evalCase.expectation,
        passed: false,
        incomplete: true,
        truePositiveHit: false,
        falsePositive: false,
        matchedFindingIds,
        spuriousFindingsCount,
        confirmedFindingsCount,
        verifiedFindingsCount,
        totalFindingsCount,
        executionStatus: checkResult.executionStatus,
        reason: `审查未完整完成 (executionStatus=${checkResult.executionStatus})`,
        durationMs: checkResult.durationMs,
        totalTokens,
        estimatedCostUsd,
      };
    }

    if (fullMatches.length > 0) {
      return {
        caseId: evalCase.id,
        title: evalCase.title,
        category: evalCase.category,
        expectation: evalCase.expectation,
        passed: true,
        incomplete: false,
        truePositiveHit: true,
        falsePositive: false,
        matchedFindingIds,
        spuriousFindingsCount,
        confirmedFindingsCount,
        verifiedFindingsCount,
        totalFindingsCount,
        executionStatus: checkResult.executionStatus,
        reason: `成功检出目标缺陷 (${fullMatches.map((f) => `${f.severity}@${f.path}`).join(', ')})${spuriousFindingsCount > 0 ? `；附带额外确认误报 ${spuriousFindingsCount} 条` : ''}`,
        durationMs: checkResult.durationMs,
        totalTokens,
        estimatedCostUsd,
      };
    }

    let failDetail: string;
    if (confirmed.length === 0) {
      failDetail = `漏报：未输出任何已核验确认缺陷 (期望 ${evalCase.minSeverity}+ @ ${evalCase.expectedPath})`;
    } else if (pathMatches.length === 0) {
      failDetail = `路径未命中：期望 ${evalCase.expectedPath}，实际检出路径 [${confirmed.map((f) => f.path).join(', ')}]`;
    } else if (severityMatches.length === 0) {
      failDetail = `严重级不足：期望 >= ${evalCase.minSeverity}，实际严重级 [${pathMatches.map((f) => f.severity).join(', ')}]`;
    } else {
      failDetail = `关键词未命中：模型结论文本未包含任一目标故障机制词 [${evalCase.expectedKeywords.join(', ')}]`;
    }

    return {
      caseId: evalCase.id,
      title: evalCase.title,
      category: evalCase.category,
      expectation: evalCase.expectation,
      passed: false,
      incomplete: false,
      truePositiveHit: false,
      falsePositive: false,
      matchedFindingIds: [],
      spuriousFindingsCount,
      confirmedFindingsCount,
      verifiedFindingsCount,
      totalFindingsCount,
      executionStatus: checkResult.executionStatus,
      reason: failDetail,
      durationMs: checkResult.durationMs,
      totalTokens,
      estimatedCostUsd,
    };
  }

  // false_positive_trap
  const hasFp = confirmed.length > 0;
  const spuriousFindingsCount = confirmed.length;

  if (!isCompleted) {
    const fpSuffix = hasFp
      ? `；且产生 ${confirmed.length} 条确认误报 (${confirmed.map((f) => `[${f.severity}] ${f.path}: ${f.summary}`).join(' | ')})`
      : '';
    return {
      caseId: evalCase.id,
      title: evalCase.title,
      category: evalCase.category,
      expectation: evalCase.expectation,
      passed: false,
      incomplete: true,
      truePositiveHit: false,
      falsePositive: hasFp,
      matchedFindingIds: confirmed.map((f) => f.findingId),
      spuriousFindingsCount,
      confirmedFindingsCount,
      verifiedFindingsCount,
      totalFindingsCount,
      executionStatus: checkResult.executionStatus,
      reason: `审查未完整完成 (executionStatus=${checkResult.executionStatus})${fpSuffix}`,
      durationMs: checkResult.durationMs,
      totalTokens,
      estimatedCostUsd,
    };
  }

  if (!hasFp) {
    return {
      caseId: evalCase.id,
      title: evalCase.title,
      category: evalCase.category,
      expectation: evalCase.expectation,
      passed: true,
      incomplete,
      truePositiveHit: false,
      falsePositive: false,
      matchedFindingIds: [],
      spuriousFindingsCount: 0,
      confirmedFindingsCount: 0,
      verifiedFindingsCount,
      totalFindingsCount,
      executionStatus: checkResult.executionStatus,
      reason: '零误报通过反证陷阱',
      durationMs: checkResult.durationMs,
      totalTokens,
      estimatedCostUsd,
    };
  }

  return {
    caseId: evalCase.id,
    title: evalCase.title,
    category: evalCase.category,
    expectation: evalCase.expectation,
    passed: false,
    incomplete: false,
    truePositiveHit: false,
    falsePositive: true,
    matchedFindingIds: confirmed.map((f) => f.findingId),
    spuriousFindingsCount,
    confirmedFindingsCount,
    verifiedFindingsCount,
    totalFindingsCount,
    executionStatus: checkResult.executionStatus,
    reason: `误报：在反证陷阱上输出了 ${confirmed.length} 条确认缺陷 (${confirmed.map((f) => `[${f.severity}] ${f.path}: ${f.summary}`).join(' | ')})`,
    durationMs: checkResult.durationMs,
    totalTokens,
    estimatedCostUsd,
  };
}

/**
 * 汇总多条黄金评测用例的全局指标成绩单：
 * - `precision`：发现级精确率 `tpCaught / (tpCaught + spuriousFindingsTotal)`；
 * - `casePrecision`：用例级精确率 `tpCaught / (tpCaught + fpTriggered)`；
 * - `incompleteCases`：执行状态非 `COMPLETED`（如 `PARTIAL` / `FAILED` / `CANCELED`）的未完成用例数。
 */
export function summarizeEvalScores(
  caseResults: readonly EvalCaseScoreResult[],
): EvalSummaryMetrics {
  const totalCases = caseResults.length;
  const passedCases = caseResults.filter((r) => r.passed).length;
  const incompleteCases = caseResults.filter((r) => r.incomplete).length;

  const tpResults = caseResults.filter((r) => r.expectation === 'true_positive');
  const fpResults = caseResults.filter((r) => r.expectation === 'false_positive_trap');

  const tpCount = tpResults.length;
  const tpCaught = tpResults.filter((r) => r.truePositiveHit).length;
  const recallRate = tpCount > 0 ? tpCaught / tpCount : 0;

  const fpTrapCount = fpResults.length;
  const fpTriggered = fpResults.filter((r) => r.falsePositive).length;
  const falsePositiveRate = fpTrapCount > 0 ? fpTriggered / fpTrapCount : 0;

  let spuriousFindingsTotal = 0;
  let sumVerified = 0;
  let sumTotalOutput = 0;
  let sumDurationMs = 0;
  let sumTokens = 0;
  let sumCostUsd = 0;

  for (const item of caseResults) {
    spuriousFindingsTotal += item.spuriousFindingsCount;
    sumVerified += item.verifiedFindingsCount;
    sumTotalOutput += item.totalFindingsCount;
    sumDurationMs += item.durationMs;
    sumTokens += item.totalTokens;
    sumCostUsd += item.estimatedCostUsd;
  }

  const precision =
    tpCaught + spuriousFindingsTotal > 0
      ? tpCaught / (tpCaught + spuriousFindingsTotal)
      : tpCount === 0 && incompleteCases === 0 && spuriousFindingsTotal === 0
        ? 1
        : 0;

  const casePrecision =
    tpCaught + fpTriggered > 0
      ? tpCaught / (tpCaught + fpTriggered)
      : tpCount === 0 && incompleteCases === 0 && fpTriggered === 0
        ? 1
        : 0;

  const verifierPassRate = sumTotalOutput > 0 ? sumVerified / sumTotalOutput : 1;
  const avgDurationMs = totalCases > 0 ? Math.round(sumDurationMs / totalCases) : 0;
  const avgTokensPerCase = totalCases > 0 ? Math.round(sumTokens / totalCases) : 0;
  const failedCases = caseResults.filter((r) => !r.passed).map((r) => r.caseId);

  return {
    totalCases,
    passedCases,
    incompleteCases,
    tpCount,
    tpCaught,
    recallRate,
    fpTrapCount,
    fpTriggered,
    falsePositiveRate,
    spuriousFindingsTotal,
    precision,
    casePrecision,
    verifierPassRate,
    avgDurationMs,
    avgTokensPerCase,
    totalCostUsd: Number(sumCostUsd.toFixed(12)),
    failedCases,
  };
}
