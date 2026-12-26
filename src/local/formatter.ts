import type {
  CoverageStatus,
  ReportFindingVerdict,
  UsageLedger,
  VerifiedFinding,
} from '../contracts/index.js';
import type { CoverageGap } from '../preflight/diff.js';
import type { LocalGitMode } from './git-source.js';

export type FailOnThreshold = 'none' | 'p0' | 'p1';
export type LocalOutputFormat = 'markdown' | 'json';

export interface LocalCheckFindingCounts {
  p0: number;
  p1: number;
  p2: number;
  suspected: number;
  rejected: number;
}

export interface LocalCheckSkepticSummary {
  enabled: boolean;
  checkedCount: number;
  confirmedCount: number;
  demotedCount: number;
  skippedCount: number;
}

export interface LocalCheckResult {
  schemaVersion: '1.3';
  empty: boolean;
  repoName: string;
  repoRoot: string;
  mode: LocalGitMode;
  scopeLabel: string;
  targetBranch: string;
  baseSha: string;
  headSha: string;
  model: string;
  baseUrl: string;
  runId: string;
  attemptId: string;
  fencingToken: number;
  executionStatus: 'COMPLETED' | 'PARTIAL' | 'FAILED';
  coverageStatus: CoverageStatus;
  findingVerdict: ReportFindingVerdict;
  highestSeverity: 'P0' | 'P1' | 'P2' | 'NONE' | 'UNKNOWN';
  terminationReason: string;
  counts: LocalCheckFindingCounts;
  findings: VerifiedFinding[];
  coverageGaps: CoverageGap[];
  limitations: string[];
  unresolvedQuestions: string[];
  warnings: string[];
  usage: UsageLedger;
  isEstimatedPrice: boolean;
  pricingNote?: string;
  fxUsdToCny?: number;
  skepticSummary: LocalCheckSkepticSummary;
  persistedDbPath?: string;
  durationMs: number;
  markdown: string;
}

const SEVERITY_ORDER: Record<VerifiedFinding['severity'], number> = {
  P0: 0,
  P1: 1,
  P2: 2,
};

function isConfirmedFinding(finding: VerifiedFinding): boolean {
  return finding.verificationStatus === 'verified' && finding.category === 'evidence_supported';
}

function isSuspectedFinding(finding: VerifiedFinding): boolean {
  return (
    finding.verificationStatus !== 'rejected' &&
    (finding.category === 'suspected' || finding.verificationStatus === 'downgraded_suspected')
  );
}

export function summarizeFindingCounts(findings: readonly VerifiedFinding[]): LocalCheckFindingCounts {
  const counts: LocalCheckFindingCounts = {
    p0: 0,
    p1: 0,
    p2: 0,
    suspected: 0,
    rejected: 0,
  };
  for (const f of findings) {
    if (f.verificationStatus === 'rejected') {
      counts.rejected += 1;
      continue;
    }
    if (isConfirmedFinding(f)) {
      if (f.severity === 'P0') counts.p0 += 1;
      else if (f.severity === 'P1') counts.p1 += 1;
      else counts.p2 += 1;
    } else if (isSuspectedFinding(f)) {
      counts.suspected += 1;
    }
  }
  return counts;
}

export function sortDisplayFindings(findings: readonly VerifiedFinding[]): VerifiedFinding[] {
  return findings
    .filter((f) => f.verificationStatus !== 'rejected')
    .sort((left, right) => {
      const leftBucket = isConfirmedFinding(left) ? SEVERITY_ORDER[left.severity] : 3;
      const rightBucket = isConfirmedFinding(right) ? SEVERITY_ORDER[right.severity] : 3;
      if (leftBucket !== rightBucket) return leftBucket - rightBucket;

      const sevDiff = SEVERITY_ORDER[left.severity] - SEVERITY_ORDER[right.severity];
      if (sevDiff !== 0) return sevDiff;

      const pathDiff = left.path.localeCompare(right.path);
      if (pathDiff !== 0) return pathDiff;

      return left.lineRange[0] - right.lineRange[0] || left.lineRange[1] - right.lineRange[1];
    });
}

function formatModeLabelZh(mode: LocalGitMode): string {
  switch (mode) {
    case 'working_tree':
      return '工作区未提交变更';
    case 'staged':
      return '暂存区已暂存变更';
    case 'base':
      return '分支基线已提交对比';
    case 'base_with_uncommitted':
      return '分支基线 + 未提交工作区';
    case 'range':
      return '提交范围对比';
  }
}

function formatExecutionStatusZh(status: LocalCheckResult['executionStatus']): string {
  switch (status) {
    case 'COMPLETED':
      return '已完成 (COMPLETED)';
    case 'PARTIAL':
      return '部分完成 (PARTIAL)';
    case 'FAILED':
      return '失败 (FAILED)';
  }
}

function formatCoverageStatusZh(status: CoverageStatus): string {
  switch (status) {
    case 'full_physical_coverage':
      return '完整物理覆盖 (full_physical_coverage)';
    case 'partial_physical_coverage':
      return '部分物理覆盖 (partial_physical_coverage)';
    case 'unknown_coverage':
      return '覆盖未知 (unknown_coverage)';
  }
}

function formatVerificationAndSkepticZh(finding: VerifiedFinding): string {
  const parts: string[] = [];
  if (finding.verificationStatus === 'verified') {
    parts.push(
      finding.category === 'evidence_supported'
        ? '代码锚点与回执已核验 (verified)'
        : '已核验为疑似项 (suspected)',
    );
  } else if (finding.verificationStatus === 'downgraded_suspected') {
    parts.push('证据不完整，已自动降级为疑似 (downgraded_suspected)');
  }

  if (finding.skepticStatus === 'confirmed') {
    parts.push('P0 怀疑论反证：已复核确认保留 P0');
  } else if (finding.skepticStatus === 'p0_demoted_by_skeptic') {
    const targetLabel = finding.category === 'suspected' ? '疑似' : finding.severity;
    parts.push(`P0 怀疑论反证：反证成立，已由 P0 降级为 ${targetLabel}`);
  } else if (finding.skepticStatus === 'skeptic_check_skipped') {
    parts.push('P0 怀疑论反证：已跳过，保留原级');
  }

  if (finding.verificationNote) {
    parts.push(`备注：${finding.verificationNote}`);
  }

  return parts.join(' | ');
}

function formatCostSummaryZh(result: Omit<LocalCheckResult, 'markdown'>): string {
  const costUsd = result.usage.cumulativeUsage.estimatedCostUsd;
  if (!result.isEstimatedPrice) {
    return '未定价 ($0.000000 USD)';
  }
  const usdText = `$${costUsd.toFixed(6)} USD`;
  if (result.fxUsdToCny !== undefined && Number.isFinite(result.fxUsdToCny) && result.fxUsdToCny > 0) {
    const cny = costUsd * result.fxUsdToCny;
    return `${usdText}（约 ¥${cny.toFixed(4)} CNY，汇率 ${result.fxUsdToCny}）`;
  }
  return usdText;
}

/**
 * 将 `LocalCheckResult` 渲染为终端友好的简体中文 Markdown 报告。
 */
export function formatLocalCheckMarkdown(
  result: Omit<LocalCheckResult, 'markdown'> | LocalCheckResult,
): string {
  const u = result.usage.cumulativeUsage;
  const hitRate =
    u.promptTokensTotal > 0
      ? `${((u.cacheHitTokensTotal / u.promptTokensTotal) * 100).toFixed(1)}%`
      : '0.0%';
  const shortBase = result.baseSha ? result.baseSha.slice(0, 8) : '-';
  const shortHead = result.headSha ? result.headSha.slice(0, 8) : '-';

  const lines: string[] = [
    '# KW CodeReview 本地代码审查报告',
    '',
    '## 审查摘要',
    '',
    '| 指标 | 详情 |',
    '| :--- | :--- |',
    `| 仓库名称 | \`${result.repoName}\` |`,
    `| 检查模式与范围 | ${formatModeLabelZh(result.mode)}（\`${result.scopeLabel}\` / \`${shortBase}..${shortHead}\`） |`,
    `| 审查模型 | \`${result.model}\` |`,
    `| 执行状态 | ${formatExecutionStatusZh(result.executionStatus)}（终止原因：\`${result.terminationReason}\`） |`,
    `| 变更覆盖率 | ${formatCoverageStatusZh(result.coverageStatus)} |`,
    `| 问题统计 (P0 / P1 / P2 / 疑似) | **${result.counts.p0}** / **${result.counts.p1}** / **${result.counts.p2}** / **${result.counts.suspected}** |`,
    `| 耗时 | ${(result.durationMs / 1000).toFixed(2)}s（${result.durationMs} ms） |`,
    `| 模型请求数 | ${u.requestCount} |`,
    `| Token 与缓存命中率 | 输入 ${u.promptTokensTotal}（缓存命中 ${u.cacheHitTokensTotal}，命中率 ${hitRate}）/ 输出 ${u.completionTokensTotal} |`,
    `| 估算费用 | ${formatCostSummaryZh(result)} |`,
  ];

  if (result.pricingNote) {
    lines.push('', `> **计费说明**：${result.pricingNote}`);
  }

  const displayFindings = sortDisplayFindings(result.findings);
  const confirmedTotal = result.counts.p0 + result.counts.p1 + result.counts.p2;

  lines.push('', '## 审查结论与问题清单', '');

  if (confirmedTotal === 0) {
    lines.push('✅ 未发现 P0–P2 实质缺陷');
    if (result.empty) {
      lines.push('', '当前检查范围内无文件变更，已跳过模型调用（0 Token 消耗）。');
    } else if (displayFindings.length > 0) {
      lines.push('', `另有 ${displayFindings.length} 条疑似问题供人工复核：`);
    }
  }

  if (displayFindings.length > 0) {
    for (let idx = 0; idx < displayFindings.length; idx += 1) {
      const f = displayFindings[idx]!;
      const confirmed = isConfirmedFinding(f);
      const badge = confirmed ? f.severity : `疑似 / 原标 ${f.severity}`;
      const loc = `${f.path}:${f.lineRange[0]}-${f.lineRange[1]}`;

      lines.push(
        '',
        `### ${idx + 1}. [${badge}] \`${loc}\``,
        '',
        `- **位置**：\`${loc}\`（侧别：\`${f.side}\`）`,
        `- **核验状态**：${formatVerificationAndSkepticZh(f)}`,
        `- **问题摘要**：${f.summary}`,
        `- **反证核对**：${f.counterCheck}`,
      );

      if (f.codeAnchor.trim().length > 0) {
        lines.push('- **代码锚点**：', '```', f.codeAnchor, '```');
      }

      lines.push(`- **修复建议**：${f.recommendation}`);
    }
  }

  if (result.warnings.length > 0) {
    lines.push('', '## 告警提示', '');
    for (const warning of result.warnings) {
      lines.push(`- ${warning}`);
    }
  }

  if (result.coverageGaps.length > 0) {
    lines.push('', '## 覆盖缺口', '');
    for (const gap of result.coverageGaps) {
      const loc = gap.path ? `\`${gap.path}\` ` : '';
      lines.push(`- ${loc}(${gap.reason}): ${gap.detail}`);
    }
  }

  if (result.limitations.length > 0) {
    lines.push('', '## 审查局限性', '');
    for (const item of result.limitations) {
      lines.push(`- ${item}`);
    }
  }

  if (result.unresolvedQuestions.length > 0) {
    lines.push('', '## 待确认问题', '');
    for (const question of result.unresolvedQuestions) {
      lines.push(`- ${question}`);
    }
  }

  return `${lines.join('\n')}\n`;
}

/**
 * 将 `LocalCheckResult` 序列化为格式化 JSON 字符串。
 */
export function formatLocalCheckJson(result: LocalCheckResult): string {
  return `${JSON.stringify(result, null, 2)}\n`;
}
