import { createHash } from 'node:crypto';
import { chmodSync, existsSync, lstatSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import {
  GatewayRequestReceiptSchema,
  matchesGatewayReceipt,
  RawReviewReportSchema,
  ReviewNotificationEventSchema,
  VerifiedFindingSchema,
  type ChangedRange,
  type CoverageStatus,
  type EvidenceArtifactManifest,
  type EvidenceRef,
  type GatewayRequestReceipt,
  type RawReviewReport,
  type ReportFindingVerdict,
  type ReviewNotificationEvent,
  type ReviewRequest,
  type VerifiedFinding,
} from '../contracts/index.js';
import {
  computeManifestHash,
  computeSnapshotHash,
  type EmptyDiffReceipt,
} from '../preflight/diff.js';
import { sanitizeGitLabInline, sanitizeGitLabSummary } from '../publisher/sanitizer.js';
import { resolveSnapshotPathSafe, sha256Hex } from '../review/tools/wrapper.js';
import type { OutboxInput, StorageRepository } from '../storage/index.js';

const SAFE_ID_SEGMENT = /^[A-Za-z0-9._-]{1,128}$/;

function isJsonOmitted(value: unknown): boolean {
  return value === undefined || typeof value === 'function' || typeof value === 'symbol';
}

function stableJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return isJsonOmitted(value) ? 'null' : JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (isJsonOmitted(item) ? 'null' : stableJson(item))).join(',')}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record)
    .filter((k) => !isJsonOmitted(record[k]))
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableJson(record[k])}`).join(',')}}`;
}

/**
 * Deterministic digest for an EvidenceArtifactManifest (excluding `packageDigest` itself).
 */
export function computeEvidencePackageDigest(
  manifest: Omit<EvidenceArtifactManifest, 'packageDigest'>,
): string {
  return createHash('sha256')
    .update(
      stableJson({
        manifestVersion: manifest.manifestVersion,
        runId: manifest.runId,
        attemptId: manifest.attemptId,
        fencingToken: manifest.fencingToken,
        snapshotHash: manifest.snapshotHash,
        manifestHash: manifest.manifestHash,
        evidences: manifest.evidences,
        coverage: manifest.coverage,
        gatewayReceipts: manifest.gatewayReceipts,
      }),
    )
    .digest('hex');
}

/**
 * Freeze an `outputWorkDir` (bottom-up chmod a-w) so verifier can assert immutability.
 */
export function freezeOutputWorkDir(outputWorkDir: string): void {
  const dir = resolve(outputWorkDir);
  if (!existsSync(dir)) return;
  const walk = (target: string) => {
    const stat = lstatSync(target);
    if (stat.isSymbolicLink()) return;
    if (stat.isDirectory()) {
      for (const entry of readdirSync(target, { withFileTypes: true })) {
        walk(join(target, entry.name));
      }
      chmodSync(target, stat.mode & ~0o222);
    } else if (stat.isFile()) {
      chmodSync(target, stat.mode & ~0o222);
    }
  };
  walk(dir);
}

function isDirFrozen(dirPath: string): boolean {
  if (!existsSync(dirPath)) return false;
  const check = (target: string): boolean => {
    const stat = lstatSync(target);
    if (stat.isSymbolicLink()) return false;
    if ((stat.mode & 0o222) !== 0) return false;
    if (stat.isDirectory()) {
      for (const entry of readdirSync(target, { withFileTypes: true })) {
        if (!check(join(target, entry.name))) return false;
      }
    }
    return true;
  };
  return check(dirPath);
}

function splitLinesPreserve(content: string): string[] {
  if (content.length === 0) return [];
  const normalized = content.replace(/\r\n/g, '\n');
  const lines = normalized.split('\n');
  if (lines.length > 1 && lines[lines.length - 1] === '') {
    lines.pop();
  }
  return lines;
}

export interface SkepticOutcomeInput {
  findingId?: string;
  findingFingerprint?: string;
  locationEvidenceId?: string;
  status: 'confirmed' | 'p0_demoted_by_skeptic' | 'skeptic_check_skipped';
  demoteTo?: 'P1' | 'suspected';
  note?: string;
}

export interface VerifierNotificationContext {
  projectName: string;
  mrTitle: string;
  mrUrl: string;
  targetChatGroupId: string;
  reviewerOpenIds?: string[];
}

export interface VerifyReviewPackageOptions {
  request: Pick<
    ReviewRequest,
    | 'runId'
    | 'attemptId'
    | 'fencingToken'
    | 'projectId'
    | 'mrIid'
    | 'targetBranch'
    | 'mrAuthorUsername'
    | 'headCommitAuthorUsername'
    | 'previousSummaryNoteId'
    | 'previousUnresolvedFindings'
    | 'snapshot'
    | 'ranges'
    | 'riskChecks'
    | 'lockfilePrechecks'
  >;
  outputWorkDir?: string;
  readOnlySnapshotDir?: string;
  receiptDir: string;
  rawReport?: RawReviewReport;
  emptyDiffReceipt?: EmptyDiffReceipt | null;
  requireFrozenOutputDir?: boolean;
  skepticOutcomes?: readonly SkepticOutcomeInput[];
  repository?: StorageRepository;
  notificationContext?: VerifierNotificationContext;
  outputJsonPath?: string;
  now?: Date;
}

export interface VerifiedReviewResult {
  schemaVersion: '1.3';
  runId: string;
  attemptId: string;
  fencingToken: number;
  projectId: string;
  mrIid: number;
  executionStatus: 'COMPLETED' | 'PARTIAL' | 'FAILED';
  coverageStatus: CoverageStatus;
  findingVerdict: ReportFindingVerdict;
  highestSeverity: 'P0' | 'P1' | 'P2' | 'NONE' | 'UNKNOWN';
  packageDigest: string;
  snapshotHash: string;
  manifestHash: string;
  verifiedReceiptIds: string[];
  rejectedReceipts: Array<{ requestId: string; reason: string }>;
  findings: VerifiedFinding[];
  limitations: string[];
  unresolvedQuestions: string[];
  verifiedAt: string;
}

export interface VerifyReviewPackageOutput {
  verifiedResult: VerifiedReviewResult;
  committed: boolean;
  deliveries: OutboxInput[];
}

function loadRawReport(options: VerifyReviewPackageOptions, outputWorkDir: string): RawReviewReport {
  if (options.rawReport) {
    return RawReviewReportSchema.parse(options.rawReport);
  }
  const reportPath = join(outputWorkDir, 'raw-report.json');
  if (!existsSync(reportPath)) {
    throw new Error(`Missing raw-report.json in outputWorkDir`);
  }
  const parsed: unknown = JSON.parse(readFileSync(reportPath, 'utf8'));
  return RawReviewReportSchema.parse(parsed);
}

function loadEmptyDiffReceipt(
  options: VerifyReviewPackageOptions,
  outputWorkDir: string,
): EmptyDiffReceipt | null {
  if (options.emptyDiffReceipt !== undefined) return options.emptyDiffReceipt;
  const path = join(outputWorkDir, 'empty-diff-receipt.json');
  if (!existsSync(path)) return null;
  return JSON.parse(readFileSync(path, 'utf8')) as EmptyDiffReceipt;
}

function verifyGatewayReceiptsFromDisk(
  receiptDir: string,
  runId: string,
  attemptId: string,
  fencingToken: number,
  manifest: EvidenceArtifactManifest,
): {
  verifiedIds: Set<string>;
  verifiedReceipts: GatewayRequestReceipt[];
  rejected: Array<{ requestId: string; reason: string }>;
} {
  const verifiedIds = new Set<string>();
  const verifiedReceipts: GatewayRequestReceipt[] = [];
  const rejected: Array<{ requestId: string; reason: string }> = [];

  if (!SAFE_ID_SEGMENT.test(runId)) {
    return {
      verifiedIds,
      verifiedReceipts,
      rejected: [{ requestId: '<runId>', reason: 'INVALID_RUN_ID' }],
    };
  }

  const candidateIds = new Set<string>();
  for (const r of manifest.gatewayReceipts) candidateIds.add(r.requestId);
  for (const ev of manifest.evidences) {
    if (ev.deliveredInRequestId) candidateIds.add(ev.deliveredInRequestId);
  }

  const runReceiptDir = resolve(receiptDir, runId);
  for (const requestId of candidateIds) {
    if (!SAFE_ID_SEGMENT.test(requestId)) {
      rejected.push({ requestId, reason: 'INVALID_REQUEST_ID' });
      continue;
    }
    const receiptPath = resolve(runReceiptDir, `${requestId}.json`);
    if (!existsSync(receiptPath)) {
      rejected.push({ requestId, reason: 'RECEIPT_NOT_FOUND_ON_DISK' });
      continue;
    }
    try {
      const raw: unknown = JSON.parse(readFileSync(receiptPath, 'utf8'));
      const diskReceipt = GatewayRequestReceiptSchema.parse(raw);
      if (
        !matchesGatewayReceipt(
          { requestId, runId, attemptId, fencingToken },
          diskReceipt,
        )
      ) {
        rejected.push({ requestId, reason: 'RECEIPT_TUPLE_MISMATCH' });
        continue;
      }
      if (diskReceipt.upstreamStatus !== 'acknowledged') {
        rejected.push({ requestId, reason: `UPSTREAM_STATUS_${diskReceipt.upstreamStatus.toUpperCase()}` });
        continue;
      }
      verifiedIds.add(requestId);
      verifiedReceipts.push(diskReceipt);
    } catch {
      rejected.push({ requestId, reason: 'RECEIPT_PARSE_ERROR' });
    }
  }

  return { verifiedIds, verifiedReceipts, rejected };
}

function isRangeFullyCovered(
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

function overlapsChangedRange(
  ranges: readonly ChangedRange[],
  path: string,
  side: 'old' | 'new',
  lineRange: [number, number],
): boolean {
  for (const range of ranges) {
    if (range.changeType === 'binary' || range.changeType === 'mode_only') continue;
    const rangePath = side === 'old' ? range.oldPath : range.newPath;
    if (rangePath !== path) continue;
    const span = side === 'old' ? range.oldRange : range.newRange;
    if (!span) continue;
    if (Math.max(lineRange[0], span[0]) <= Math.min(lineRange[1], span[1])) {
      return true;
    }
  }
  return false;
}

function computeFindingIds(input: {
  path: string;
  side: 'old' | 'new';
  lineRange: [number, number];
  codeAnchor: string;
  summary: string;
  index: number;
}): { findingId: string; findingFingerprint: string } {
  const normalizedAnchor = input.codeAnchor.trim().replace(/\s+/g, ' ');
  const findingFingerprint = sha256Hex(
    stableJson({
      path: input.path,
      side: input.side,
      lineRange: input.lineRange,
      anchor: normalizedAnchor,
      summary: input.summary.trim().toLowerCase(),
    }),
  ).slice(0, 24);
  const findingId = `f_${sha256Hex(`${findingFingerprint}:${input.lineRange[0]}-${input.lineRange[1]}:${input.index}`).slice(0, 16)}`;
  return { findingId, findingFingerprint };
}

function computeHighestSeverity(
  findings: readonly VerifiedFinding[],
  coverageStatus: CoverageStatus,
  executionStatus: 'COMPLETED' | 'PARTIAL' | 'FAILED',
): 'P0' | 'P1' | 'P2' | 'NONE' | 'UNKNOWN' {
  const active = findings.filter(
    (f) => f.verificationStatus === 'verified' && f.category === 'evidence_supported',
  );
  if (active.some((f) => f.severity === 'P0')) return 'P0';
  if (active.some((f) => f.severity === 'P1')) return 'P1';
  if (active.some((f) => f.severity === 'P2')) return 'P2';
  if (executionStatus === 'FAILED' || coverageStatus === 'unknown_coverage') return 'UNKNOWN';
  return 'NONE';
}

function computeFindingVerdict(
  findings: readonly VerifiedFinding[],
  coverageStatus: CoverageStatus,
  executionStatus: 'COMPLETED' | 'PARTIAL' | 'FAILED',
): ReportFindingVerdict {
  if (
    findings.some(
      (f) => f.verificationStatus === 'verified' && f.category === 'evidence_supported',
    )
  ) {
    return 'has_confirmed';
  }
  if (
    findings.some(
      (f) =>
        f.verificationStatus === 'downgraded_suspected' ||
        (f.verificationStatus === 'verified' && f.category === 'suspected'),
    )
  ) {
    return 'suspected_only';
  }
  if (executionStatus === 'FAILED' || coverageStatus === 'unknown_coverage') {
    return 'indeterminate';
  }
  return 'none_found_in_covered';
}

/**
 * Independent zero-credential Verifier (`verifyReviewPackage`).
 * Reads ONLY frozen `outputWorkDir`, immutable `readOnlySnapshotDir`, and gateway-controlled `receiptDir`.
 * Supports both online mode (atomic same-transaction CAS + Outbox commit) and offline JSON mode.
 */
export function verifyReviewPackage(
  options: VerifyReviewPackageOptions,
): VerifyReviewPackageOutput {
  const now = options.now ?? new Date();
  const { request } = options;
  const outputWorkDir = resolve(options.outputWorkDir ?? request.snapshot.outputWorkDir);
  const readOnlySnapshotDir = resolve(options.readOnlySnapshotDir ?? request.snapshot.readOnlySnapshotDir);
  const receiptDir = resolve(options.receiptDir);
  const requireFrozen = options.requireFrozenOutputDir ?? true;

  const rawReport = loadRawReport(options, outputWorkDir);
  const emptyDiffReceipt = loadEmptyDiffReceipt(options, outputWorkDir);
  const manifest = rawReport.evidenceManifest;

  const limitations = new Set<string>(rawReport.limitations);
  let integrityFailed = false;
  let highRiskGap = false;

  // 1. Verify frozen outputWorkDir
  if (requireFrozen && !isDirFrozen(outputWorkDir)) {
    integrityFailed = true;
    limitations.add('OUTPUT_DIR_NOT_FROZEN');
  }

  // 2. Verify run/attempt/fencing alignment
  if (
    rawReport.runId !== request.runId ||
    rawReport.attemptId !== request.attemptId ||
    rawReport.fencingToken !== request.fencingToken ||
    manifest.runId !== request.runId ||
    manifest.attemptId !== request.attemptId ||
    manifest.fencingToken !== request.fencingToken
  ) {
    integrityFailed = true;
    limitations.add('RUN_IDENTITY_MISMATCH');
  }

  // 3. Recompute packageDigest, snapshotHash, manifestHash
  const recomputedPackageDigest = computeEvidencePackageDigest(manifest);
  if (recomputedPackageDigest !== manifest.packageDigest) {
    integrityFailed = true;
    limitations.add('PACKAGE_DIGEST_MISMATCH');
  }

  const recomputedSnapshotHash = computeSnapshotHash(
    readOnlySnapshotDir,
    request.snapshot.baseSha,
    request.snapshot.headSha,
  );
  if (
    recomputedSnapshotHash !== rawReport.snapshotHash ||
    recomputedSnapshotHash !== manifest.snapshotHash ||
    recomputedSnapshotHash !== request.snapshot.snapshotHash
  ) {
    integrityFailed = true;
    limitations.add('SNAPSHOT_HASH_MISMATCH');
  }

  const recomputedManifestHash = computeManifestHash({
    ranges: request.ranges,
    riskChecks: request.riskChecks,
    lockfilePrechecks: request.lockfilePrechecks,
    emptyDiffReceipt,
  });
  if (
    recomputedManifestHash !== manifest.manifestHash ||
    recomputedManifestHash !== request.snapshot.manifestHash
  ) {
    integrityFailed = true;
    limitations.add('MANIFEST_HASH_MISMATCH');
  }

  if (integrityFailed) {
    limitations.add('INTEGRITY_CHECK_FAILED');
  }

  // 4. Authoritative Gateway Receipts verification from disk ONLY
  const receiptCheck = verifyGatewayReceiptsFromDisk(
    receiptDir,
    request.runId,
    request.attemptId,
    request.fencingToken,
    manifest,
  );
  if (receiptCheck.rejected.length > 0) {
    highRiskGap = true;
    limitations.add(
      `GATEWAY_RECEIPT_REJECTED:${receiptCheck.rejected.map((r) => `${r.requestId}(${r.reason})`).join(',')}`,
    );
  }

  const evidenceMap = new Map<string, EvidenceRef>();
  for (const ev of manifest.evidences) {
    evidenceMap.set(ev.id, ev);
  }
  const isEvidenceReceiptVerified = (ev: EvidenceRef | undefined): boolean => {
    if (!ev) return false;
    return Boolean(ev.deliveredInRequestId && receiptCheck.verifiedIds.has(ev.deliveredInRequestId));
  };

  // 5. Verify each finding against immutable readOnlySnapshotDir
  const verifiedFindings: VerifiedFinding[] = [];
  const skepticOutcomes = options.skepticOutcomes ?? [];

  for (let i = 0; i < rawReport.rawFindings.length; i++) {
    const raw = rawReport.rawFindings[i]!;
    const locEv = evidenceMap.get(raw.locationEvidenceId);
    const fallbackPath = locEv?.path ?? request.ranges[0]?.newPath ?? request.ranges[0]?.oldPath ?? 'unknown';
    const fallbackSide: 'old' | 'new' = locEv?.side ?? 'new';
    const fallbackRange: [number, number] = raw.lineSpan ?? locEv?.lineRange ?? [1, 1];

    const rejectFinding = (note: string): VerifiedFinding => {
      if (raw.severity === 'P0') highRiskGap = true;
      const { findingId, findingFingerprint } = computeFindingIds({
        path: fallbackPath,
        side: fallbackSide,
        lineRange: fallbackRange,
        codeAnchor: '',
        summary: raw.summary,
        index: i,
      });
      return VerifiedFindingSchema.parse({
        ...raw,
        findingId,
        findingFingerprint,
        path: fallbackPath,
        side: fallbackSide,
        lineRange: fallbackRange,
        codeAnchor: '',
        placement: 'summary_only',
        verificationStatus: 'rejected',
        verificationNote: note,
      });
    };

    if (!locEv) {
      verifiedFindings.push(rejectFinding('LOCATION_EVIDENCE_MISSING'));
      continue;
    }
    if (!isEvidenceReceiptVerified(locEv)) {
      verifiedFindings.push(rejectFinding('LOCATION_EVIDENCE_UNVERIFIED_RECEIPT'));
      continue;
    }
    if (!locEv.path || !locEv.side) {
      verifiedFindings.push(rejectFinding('LOCATION_EVIDENCE_NO_FILE_COORDINATES'));
      continue;
    }

    const pathCheck = resolveSnapshotPathSafe(readOnlySnapshotDir, locEv.side, locEv.path);
    if (!pathCheck.ok) {
      verifiedFindings.push(rejectFinding(`SNAPSHOT_PATH_INVALID:${pathCheck.message}`));
      continue;
    }

    const fileLines = splitLinesPreserve(readFileSync(pathCheck.absPath, 'utf8'));
    const totalLines = fileLines.length;

    // Recompute contentHash against immutable snapshot for code evidence
    if (locEv.source === 'code' && locEv.lineRange) {
      const [evStart, evEnd] = locEv.lineRange;
      if (evStart < 1 || evEnd > totalLines || evStart > evEnd) {
        verifiedFindings.push(rejectFinding('EVIDENCE_LINE_RANGE_OUT_OF_BOUNDS'));
        continue;
      }
      const recomputedSlice = fileLines.slice(evStart - 1, evEnd).join('\n');
      const recomputedHash = sha256Hex(recomputedSlice);
      if (recomputedHash !== locEv.contentHash) {
        verifiedFindings.push(rejectFinding('CONTENT_HASH_MISMATCH'));
        continue;
      }
    }

    const targetRange: [number, number] | undefined = raw.lineSpan ?? locEv.lineRange;
    if (
      !targetRange ||
      targetRange[0] < 1 ||
      targetRange[1] > totalLines ||
      targetRange[0] > targetRange[1]
    ) {
      verifiedFindings.push(rejectFinding('LINE_SPAN_OUT_OF_BOUNDS'));
      continue;
    }
    if (
      raw.lineSpan &&
      locEv.lineRange &&
      (raw.lineSpan[0] < locEv.lineRange[0] || raw.lineSpan[1] > locEv.lineRange[1])
    ) {
      verifiedFindings.push(rejectFinding('LINE_SPAN_OUTSIDE_EVIDENCE'));
      continue;
    }

    const codeAnchor = fileLines.slice(targetRange[0] - 1, targetRange[1]).join('\n').slice(0, 2000);

    // Check support evidences & detect cross-file findings
    let missingSupport = false;
    let isCrossFile = false;
    for (const supId of raw.supportEvidenceIds ?? []) {
      const supEv = evidenceMap.get(supId);
      if (!supEv || !isEvidenceReceiptVerified(supEv)) {
        missingSupport = true;
      } else if (supEv.path && supEv.path !== locEv.path) {
        isCrossFile = true;
      }
    }

    let verificationStatus: VerifiedFinding['verificationStatus'] = 'verified';
    let verificationNote: string | undefined;
    let category = raw.category;
    let severity = raw.severity;

    if (missingSupport) {
      verificationStatus = 'downgraded_suspected';
      verificationNote = 'SUPPORT_EVIDENCE_UNVERIFIED';
      category = 'suspected';
      if (raw.severity === 'P0') highRiskGap = true;
    } else if (locEv.truncated) {
      verificationStatus = 'downgraded_suspected';
      verificationNote = 'LOCATION_EVIDENCE_TRUNCATED';
      category = 'suspected';
      if (raw.severity === 'P0') highRiskGap = true;
    }

    const canInline =
      verificationStatus === 'verified' &&
      !isCrossFile &&
      overlapsChangedRange(request.ranges, locEv.path, locEv.side, targetRange);
    const placement: VerifiedFinding['placement'] = canInline ? 'inline' : 'summary_only';

    const { findingId, findingFingerprint } = computeFindingIds({
      path: locEv.path,
      side: locEv.side,
      lineRange: targetRange,
      codeAnchor,
      summary: raw.summary,
      index: i,
    });

    // Apply control-plane P0 skeptic outcome if provided
    let skepticStatus: VerifiedFinding['skepticStatus'];
    const matchedSkeptic = skepticOutcomes.find(
      (s) =>
        (s.findingId && s.findingId === findingId) ||
        (s.findingFingerprint && s.findingFingerprint === findingFingerprint) ||
        (s.locationEvidenceId && s.locationEvidenceId === raw.locationEvidenceId),
    );
    if (matchedSkeptic) {
      skepticStatus = matchedSkeptic.status;
      if (matchedSkeptic.status === 'p0_demoted_by_skeptic') {
        if (matchedSkeptic.demoteTo === 'suspected') {
          category = 'suspected';
        } else {
          severity = 'P1';
        }
        if (matchedSkeptic.note) {
          verificationNote = verificationNote
            ? `${verificationNote}; ${matchedSkeptic.note}`
            : matchedSkeptic.note;
        }
      }
    }

    verifiedFindings.push(
      VerifiedFindingSchema.parse({
        ...raw,
        category,
        severity,
        findingId,
        findingFingerprint,
        path: locEv.path,
        side: locEv.side,
        lineRange: targetRange,
        codeAnchor,
        placement,
        verificationStatus,
        verificationNote,
        skepticStatus,
      }),
    );
  }

  if (integrityFailed) {
    for (let i = 0; i < verifiedFindings.length; i++) {
      const finding = verifiedFindings[i]!;
      if (finding.verificationStatus === 'rejected') continue;
      if (finding.severity === 'P0' || rawReport.rawFindings[i]?.severity === 'P0') {
        highRiskGap = true;
      }
      verifiedFindings[i] = VerifiedFindingSchema.parse({
        ...finding,
        placement: 'summary_only',
        verificationStatus: 'rejected',
        verificationNote: finding.verificationNote
          ? `${finding.verificationNote}; INTEGRITY_CHECK_FAILED`
          : 'INTEGRITY_CHECK_FAILED',
      });
    }
  }

  // 6. Coverage calculation with Zero-Denominator Anti-Fake-Full-Coverage
  const requiredRanges = request.ranges.filter((r) => r.disposition === 'required');
  const isTrueEmptyDiff =
    request.ranges.length === 0 &&
    emptyDiffReceipt !== null &&
    emptyDiffReceipt.treesIdentical === true &&
    emptyDiffReceipt.baseSha === request.snapshot.baseSha &&
    emptyDiffReceipt.headSha === request.snapshot.headSha;

  let coverageStatus: CoverageStatus;
  if (integrityFailed) {
    coverageStatus = 'unknown_coverage';
  } else if (isTrueEmptyDiff) {
    coverageStatus = 'full_physical_coverage';
  } else if (requiredRanges.length === 0) {
    // Non-empty MR where all ranges are unavailable/policy_excluded/structural_only, OR empty ranges without emptyDiffReceipt
    coverageStatus = 'unknown_coverage';
    limitations.add('COVERAGE_UNKNOWN');
  } else {
    const coverageByRangeId = new Map(manifest.coverage.map((c) => [c.rangeId, c]));
    let fullyCoveredCount = 0;
    let partiallyCoveredCount = 0;

    for (const range of requiredRanges) {
      const entry = coverageByRangeId.get(range.id);
      if (!entry) continue;
      const verifiedEvidencesForRange = entry.evidenceIds
        .map((id) => evidenceMap.get(id))
        .filter((ev): ev is EvidenceRef => Boolean(ev && isEvidenceReceiptVerified(ev)));
      if (verifiedEvidencesForRange.length === 0) continue;

      const hasTruncatedEvidence = verifiedEvidencesForRange.some((ev) => ev.truncated);
      const intervals = entry.deliveredIntervals;
      if (!hasTruncatedEvidence && isRangeFullyCovered(range, intervals)) {
        fullyCoveredCount += 1;
      } else {
        partiallyCoveredCount += 1;
      }
    }

    if (fullyCoveredCount === requiredRanges.length && receiptCheck.rejected.length === 0) {
      coverageStatus = 'full_physical_coverage';
    } else if (fullyCoveredCount > 0 || partiallyCoveredCount > 0) {
      coverageStatus = 'partial_physical_coverage';
    } else {
      coverageStatus = 'unknown_coverage';
      limitations.add('COVERAGE_UNKNOWN');
    }
  }

  // 7. Check high-risk RiskChecks closure
  const closureByCheckId = new Map(rawReport.riskClosures.map((rc) => [rc.checkId, rc]));
  for (const rc of request.riskChecks) {
    if (rc.risk !== 'high') continue;
    const closure = closureByCheckId.get(rc.id);
    const hasVerifiedProof =
      closure !== undefined &&
      closure.status !== 'unresolved' &&
      closure.evidenceIds.length > 0 &&
      closure.evidenceIds.every((id) => isEvidenceReceiptVerified(evidenceMap.get(id)));
    if (!hasVerifiedProof) {
      highRiskGap = true;
      limitations.add(`UNRESOLVED_HIGH_RISK_CHECK:${rc.id}`);
    }
  }

  // 8. Final executionStatus
  let executionStatus: 'COMPLETED' | 'PARTIAL' | 'FAILED';
  if (integrityFailed || rawReport.executionStatus === 'failed') {
    executionStatus = 'FAILED';
  } else if (
    rawReport.executionStatus === 'partial' ||
    rawReport.executionStatus === 'canceled' ||
    highRiskGap ||
    coverageStatus !== 'full_physical_coverage'
  ) {
    executionStatus = 'PARTIAL';
  } else {
    executionStatus = 'COMPLETED';
  }

  const findingVerdict = computeFindingVerdict(verifiedFindings, coverageStatus, executionStatus);
  const highestSeverity = computeHighestSeverity(verifiedFindings, coverageStatus, executionStatus);

  const verifiedResult: VerifiedReviewResult = {
    schemaVersion: '1.3',
    runId: request.runId,
    attemptId: request.attemptId,
    fencingToken: request.fencingToken,
    projectId: request.projectId,
    mrIid: request.mrIid,
    executionStatus,
    coverageStatus,
    findingVerdict,
    highestSeverity,
    packageDigest: recomputedPackageDigest,
    snapshotHash: recomputedSnapshotHash,
    manifestHash: recomputedManifestHash,
    verifiedReceiptIds: [...receiptCheck.verifiedIds].sort(),
    rejectedReceipts: receiptCheck.rejected,
    findings: verifiedFindings,
    limitations: [...limitations],
    unresolvedQuestions: rawReport.unresolvedQuestions,
    verifiedAt: now.toISOString(),
  };

  // 9. Build independent Outbox deliveries (GitLab summary/inline/previous_summary + Feishu review dependent on summary)
  const deliveries: OutboxInput[] = [];
  if (!integrityFailed) {
    const gitlabSummaryKey = `gitlab:summary:${request.runId}:${request.fencingToken}`;

    const confirmedFindings = verifiedFindings.filter(
      (f) => f.verificationStatus === 'verified' && f.category === 'evidence_supported',
    );
    const suspectedFindings = verifiedFindings.filter(
      (f) =>
        f.verificationStatus === 'downgraded_suspected' ||
        (f.verificationStatus === 'verified' && f.category === 'suspected'),
    );
    const confirmedP0Count = confirmedFindings.filter((f) => f.severity === 'P0').length;
    const confirmedP1Count = confirmedFindings.filter((f) => f.severity === 'P1').length;
    const confirmedP2Count = confirmedFindings.filter((f) => f.severity === 'P2').length;

    const rawSummaryText = [
      `KW CodeReview 结论: ${executionStatus} | 覆盖: ${coverageStatus} | 最高级别: ${highestSeverity}`,
      `确认缺陷: P0=${confirmedP0Count}, P1=${confirmedP1Count}, P2=${confirmedP2Count} | 疑点: ${suspectedFindings.length}`,
      ...(verifiedResult.limitations.length > 0
        ? [`覆盖与验证局限: ${verifiedResult.limitations.join('; ')}`]
        : []),
    ].join('\n');

    const safeSummaryBody = sanitizeGitLabSummary(rawSummaryText, {
      highestSeverity,
      mrAuthorUsername: request.mrAuthorUsername,
      headCommitAuthorUsername: request.headCommitAuthorUsername,
    });

    deliveries.push({
      deliveryKey: gitlabSummaryKey,
      sourceEngine: 'kw_v1.3',
      channel: 'gitlab',
      targetId: request.projectId,
      itemType: 'summary',
      payload: {
        projectId: request.projectId,
        mrIid: request.mrIid,
        headSha: request.snapshot.headSha,
        body: safeSummaryBody,
        executionStatus,
        coverageStatus,
        highestSeverity,
      },
    });

    for (const finding of verifiedFindings) {
      if (finding.verificationStatus !== 'verified' || finding.placement !== 'inline') continue;
      const inlineBody = sanitizeGitLabInline(
        `[${finding.severity}] ${finding.summary}\n反证核对: ${finding.counterCheck}\n建议: ${finding.recommendation}`,
      );
      deliveries.push({
        deliveryKey: `gitlab:inline:${request.runId}:${request.fencingToken}:${finding.findingId}`,
        sourceEngine: 'kw_v1.3',
        channel: 'gitlab',
        targetId: request.projectId,
        itemType: 'inline',
        payload: {
          projectId: request.projectId,
          mrIid: request.mrIid,
          findingId: finding.findingId,
          findingFingerprint: finding.findingFingerprint,
          path: finding.path,
          side: finding.side,
          lineRange: finding.lineRange,
          body: inlineBody,
        },
      });
    }

    if (request.previousSummaryNoteId !== undefined) {
      const prevBody = sanitizeGitLabInline(
        `本轮审查 (${request.snapshot.headSha.slice(0, 8)}) 已更新摘要，结论为 ${executionStatus}（最高级别 ${highestSeverity}）。`,
      );
      deliveries.push({
        deliveryKey: `gitlab:previous_summary:${request.runId}:${request.fencingToken}:${request.previousSummaryNoteId}`,
        sourceEngine: 'kw_v1.3',
        channel: 'gitlab',
        targetId: request.projectId,
        itemType: 'previous_summary',
        payload: {
          projectId: request.projectId,
          mrIid: request.mrIid,
          noteId: request.previousSummaryNoteId,
          body: prevBody,
        },
      });
    }

    if (options.notificationContext) {
      const notif = options.notificationContext;
      const feishuEvent: ReviewNotificationEvent = ReviewNotificationEventSchema.parse({
        eventId: `feishu-evt:${request.runId}:${request.fencingToken}`,
        sourceEngine: 'kw_v1.3',
        projectId: request.projectId,
        projectName: notif.projectName,
        mrIid: request.mrIid,
        mrTitle: notif.mrTitle,
        mrUrl: notif.mrUrl,
        authorUsername: request.mrAuthorUsername,
        headCommitAuthorUsername: request.headCommitAuthorUsername,
        reviewerOpenIds: notif.reviewerOpenIds,
        dependsOnDeliveryKey: gitlabSummaryKey,
        headSha: request.snapshot.headSha,
        targetBranch: request.targetBranch,
        targetChatGroupId: notif.targetChatGroupId,
        executionStatus,
        coverageStatus,
        highestSeverity,
        confirmedP0Count,
        confirmedP1Count,
        confirmedP2Count,
        suspectedCount: suspectedFindings.length,
        topFindingFingerprints: verifiedFindings
          .filter((f) => f.verificationStatus === 'verified')
          .slice(0, 5)
          .map((f) => f.findingFingerprint),
        summaryText: rawSummaryText,
        occurredAt: now.toISOString(),
      });

      deliveries.push({
        deliveryKey: `feishu:review:${request.runId}:${request.fencingToken}`,
        dependsOnDeliveryKey: gitlabSummaryKey,
        sourceEngine: 'kw_v1.3',
        channel: 'feishu',
        targetId: notif.targetChatGroupId,
        itemType: 'review',
        payload: feishuEvent,
      });
    }
  }

  // 10. Online atomic CAS commit OR offline JSON output
  let committed = false;
  if (options.repository) {
    const prevFingerprints = new Set(
      (request.previousUnresolvedFindings ?? []).map((f) => f.fingerprint),
    );
    const findingsWithResolution = verifiedFindings.map((f) => ({
      ...f,
      resolutionStatus: (prevFingerprints.has(f.findingFingerprint) ? 'persisted' : 'new') as
        | 'new'
        | 'persisted',
    }));

    committed = options.repository.commitVerifiedResultWithOutbox({
      runId: request.runId,
      attemptId: request.attemptId,
      fencingToken: request.fencingToken,
      executionStatus,
      coverageStatus,
      findingVerdict,
      evidencePackageDigest: recomputedPackageDigest,
      limitations: verifiedResult.limitations,
      previousFindings: request.previousUnresolvedFindings ?? null,
      unresolved: verifiedResult.unresolvedQuestions,
      result: verifiedResult,
      findings: findingsWithResolution,
      deliveries,
      now,
    });
  } else if (options.outputJsonPath) {
    writeFileSync(options.outputJsonPath, JSON.stringify(verifiedResult, null, 2), 'utf8');
  }

  return {
    verifiedResult,
    committed,
    deliveries,
  };
}
