import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { ChangedRange, LockfilePrecheck, RiskCheck } from '../contracts/index.js';
import {
  computeManifestHash,
  computeSnapshotHash,
  parseRepositoryDiff,
  type CoverageGap,
  type EmptyDiffReceipt,
  type PreloadedDiff,
} from './diff.js';
import {
  exportReadOnlySnapshot,
  GitRepoCache,
  type OpsAlertCallback,
} from './git-cache.js';
import { analyzeLockfileChange, isSupportedLockfile } from './lockfile.js';
import {
  buildContextMap,
  detectBusinessRiskChecks,
  type ContextMap,
} from './context-map.js';

export * from './git-cache.js';
export * from './diff.js';
export * from './lockfile.js';
export * from './context-map.js';

export interface PrepareReviewSnapshotOptions {
  projectId: string;
  baseSha: string;
  headSha: string;
  snapshotDir: string;
  cacheRoot?: string;
  bareRepoPath?: string;
  remoteUrl?: string;
  fetchRefspecs?: readonly string[];
  maxLines?: number;
  maxLineBytes?: number;
  policyExcluded?: (path: string) => string | undefined;
  includeContextMap?: boolean;
  onOpsAlert?: OpsAlertCallback;
  signal?: AbortSignal;
  clock?: () => Date;
}

export interface PreparedReviewSnapshot {
  snapshotDir: string;
  baseDir: string;
  headDir: string;
  baseSha: string;
  headSha: string;
  ranges: ChangedRange[];
  riskChecks: RiskCheck[];
  lockfilePrechecks: LockfilePrecheck[];
  snapshotHash: string;
  manifestHash: string;
  emptyDiffReceipt: EmptyDiffReceipt | null;
  preloadedDiff: PreloadedDiff;
  coverageGaps: CoverageGap[];
  contextMap?: ContextMap;
}

function readOptionalFile(filePath: string): string | undefined {
  if (!existsSync(filePath)) return undefined;
  return readFileSync(filePath, 'utf8');
}

export async function prepareReviewSnapshot(
  options: PrepareReviewSnapshotOptions,
): Promise<PreparedReviewSnapshot> {
  let bareRepoPath = options.bareRepoPath;
  let exported: { readOnlySnapshotDir: string; baseDir: string; headDir: string };

  if (bareRepoPath) {
    exported = await exportReadOnlySnapshot({
      bareRepoPath,
      baseSha: options.baseSha,
      headSha: options.headSha,
      snapshotDir: options.snapshotDir,
      signal: options.signal,
    });
  } else {
    const cache = new GitRepoCache({
      cacheRoot: options.cacheRoot,
      onOpsAlert: options.onOpsAlert,
    });
    if (options.remoteUrl && options.fetchRefspecs?.length) {
      await cache.fetchRefs(options.projectId, options.remoteUrl, options.fetchRefspecs, options.signal);
    } else {
      await cache.ensureBareRepo(options.projectId, options.signal);
    }
    bareRepoPath = cache.getBareRepoPath(options.projectId);
    exported = await cache.exportSnapshot(
      options.projectId,
      options.baseSha,
      options.headSha,
      options.snapshotDir,
      options.signal,
    );
  }

  const parsedDiff = await parseRepositoryDiff({
    bareRepoPath,
    baseSha: options.baseSha,
    headSha: options.headSha,
    maxLines: options.maxLines,
    maxLineBytes: options.maxLineBytes,
    policyExcluded: options.policyExcluded,
    signal: options.signal,
    clock: options.clock,
  });

  // Deterministic lockfile analysis on exported read-only trees
  const lockfileRangesByPath = new Map<string, string[]>();
  for (const range of parsedDiff.ranges) {
    const filePath = range.newPath ?? range.oldPath;
    if (!filePath || !isSupportedLockfile(filePath)) continue;
    const list = lockfileRangesByPath.get(filePath) ?? [];
    list.push(range.id);
    lockfileRangesByPath.set(filePath, list);
  }

  const lockfilePrechecks: LockfilePrecheck[] = [];
  const riskChecks: RiskCheck[] = [];

  for (const [lockPath, rangeIds] of lockfileRangesByPath.entries()) {
    const oldContent = readOptionalFile(join(exported.baseDir, lockPath));
    const newContent = readOptionalFile(join(exported.headDir, lockPath));
    const analysis = analyzeLockfileChange({
      path: lockPath,
      rangeIds,
      oldContent,
      newContent,
    });
    lockfilePrechecks.push(analysis.precheck);
    if (analysis.riskCheck) {
      riskChecks.push(analysis.riskCheck);
    }
  }

  const businessRiskChecks = detectBusinessRiskChecks({
    ranges: parsedDiff.ranges,
    preloadedDiff: parsedDiff.preloadedDiff,
    headDir: exported.headDir,
  });
  const seenRiskIds = new Set(riskChecks.map((rc) => rc.id));
  for (const bizCheck of businessRiskChecks) {
    if (!seenRiskIds.has(bizCheck.id)) {
      seenRiskIds.add(bizCheck.id);
      riskChecks.push(bizCheck);
    }
  }

  const contextMap = options.includeContextMap
    ? await buildContextMap({
        headDir: exported.headDir,
        ranges: parsedDiff.ranges,
        preloadedDiff: parsedDiff.preloadedDiff,
        signal: options.signal,
      })
    : undefined;

  const snapshotHash = computeSnapshotHash(exported.readOnlySnapshotDir, options.baseSha, options.headSha);
  const manifestHash = computeManifestHash({
    ranges: parsedDiff.ranges,
    riskChecks,
    lockfilePrechecks,
    emptyDiffReceipt: parsedDiff.emptyDiffReceipt,
  });

  return {
    snapshotDir: exported.readOnlySnapshotDir,
    baseDir: exported.baseDir,
    headDir: exported.headDir,
    baseSha: options.baseSha,
    headSha: options.headSha,
    ranges: parsedDiff.ranges,
    riskChecks,
    lockfilePrechecks,
    snapshotHash,
    manifestHash,
    emptyDiffReceipt: parsedDiff.emptyDiffReceipt,
    preloadedDiff: parsedDiff.preloadedDiff,
    coverageGaps: parsedDiff.coverageGaps,
    contextMap,
  };
}
