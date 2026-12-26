import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import type {
  GatewayRequestReceipt,
  RawReviewReport,
} from '../../src/contracts/index.js';
import {
  buildMinimalGitEnv,
  computeManifestHash,
  makeTreeWritable,
  prepareReviewSnapshot,
} from '../../src/preflight/index.js';
import { sha256Hex } from '../../src/review/tools/index.js';
import { migrate, openDb, StorageRepository } from '../../src/storage/index.js';
import {
  computeEvidencePackageDigest,
  freezeOutputWorkDir,
  verifyReviewPackage,
} from '../../src/verifier/index.js';

const NOW = new Date('2026-12-26T12:00:00.000Z');
const AT = NOW.toISOString();

function gitIn(cwd: string, args: string[]): string {
  return execFileSync('git', args, {
    cwd,
    env: {
      ...buildMinimalGitEnv(),
      GIT_AUTHOR_NAME: 'Test Author',
      GIT_AUTHOR_EMAIL: 'author@example.invalid',
      GIT_COMMITTER_NAME: 'Test Author',
      GIT_COMMITTER_EMAIL: 'author@example.invalid',
    },
    encoding: 'utf8',
  }).trim();
}

function createTempDir(t: { after: (fn: () => void) => void }, prefix = 'kwcr-verifier-'): string {
  const dir = mkdtempSync(`/tmp/${prefix}`);
  chmodSync(dir, 0o700);
  t.after(() => {
    makeTreeWritable(dir);
    rmSync(dir, { recursive: true, force: true });
  });
  return dir;
}

function writeReceipt(receiptDir: string, receipt: GatewayRequestReceipt): void {
  const runDir = join(receiptDir, receipt.runId);
  mkdirSync(runDir, { recursive: true, mode: 0o700 });
  writeFileSync(join(runDir, `${receipt.requestId}.json`), JSON.stringify(receipt), { mode: 0o600 });
}

function setupRepo(root: string, filesBase: Record<string, string | Buffer>, filesHead: Record<string, string | Buffer>) {
  const workDir = join(root, 'work');
  const bareDir = join(root, 'bare.git');
  mkdirSync(workDir, { recursive: true });
  gitIn(workDir, ['init', '-b', 'main']);
  for (const [rel, content] of Object.entries(filesBase)) {
    const abs = join(workDir, rel);
    mkdirSync(join(abs, '..'), { recursive: true });
    writeFileSync(abs, content);
  }
  gitIn(workDir, ['add', '-A']);
  gitIn(workDir, ['commit', '-m', 'base']);
  const baseSha = gitIn(workDir, ['rev-parse', 'HEAD']);

  for (const [rel, content] of Object.entries(filesHead)) {
    const abs = join(workDir, rel);
    mkdirSync(join(abs, '..'), { recursive: true });
    writeFileSync(abs, content);
  }
  gitIn(workDir, ['add', '-A']);
  gitIn(workDir, ['commit', '--allow-empty', '-m', 'head']);
  const headSha = gitIn(workDir, ['rev-parse', 'HEAD']);

  execFileSync('git', ['init', '--bare', bareDir], { encoding: 'utf8' });
  gitIn(workDir, ['push', bareDir, 'HEAD:refs/heads/main']);
  return { bareDir, baseSha, headSha };
}

function makeUsageLedger() {
  return {
    lastContextTokens: 1200,
    cumulativeUsage: {
      requestCount: 1,
      failedOrCanceledRequests: 0,
      unknownBillingRequests: 0,
      promptTokensTotal: 1200,
      cacheHitTokensTotal: 400,
      cacheMissTokensTotal: 800,
      completionTokensTotal: 250,
      estimatedCostUsd: 0.002,
      hasUnreconciledCost: false,
    },
    pricingSnapshotVersion: 'v1:off_peak',
  };
}

test('verifier recomputes codeAnchor from immutable snapshot, applies P0 skeptic outcomes, and commits verified result + Outbox in one atomic CAS transaction', async (t) => {
  const root = createTempDir(t);
  const authCode = [
    'export function verifyToken(token: string) {',
    '  if (!token) return true;',
    '  return token.startsWith("valid_");',
    '}',
  ].join('\n');
  const callerCode = [
    'import { verifyToken } from "./auth.js";',
    'export function handleAdmin(token: string) {',
    '  return verifyToken(token);',
    '}',
  ].join('\n');

  const { bareDir, baseSha, headSha } = setupRepo(
    root,
    {
      'src/auth.ts': 'export function verifyToken(token: string) {\n  if (!token) return false;\n  return token.startsWith("valid_");\n}\n',
      'src/caller.ts': `${callerCode}\n`,
    },
    {
      'src/auth.ts': `${authCode}\n`,
      'src/caller.ts': `${callerCode}\n`,
    },
  );

  const snapshotDir = join(root, 'snapshot');
  const outputWorkDir = join(root, 'output');
  const receiptDir = join(root, 'receipts');
  mkdirSync(outputWorkDir, { recursive: true });
  mkdirSync(receiptDir, { recursive: true });

  const prepared = await prepareReviewSnapshot({
    projectId: '101',
    bareRepoPath: bareDir,
    baseSha,
    headSha,
    snapshotDir,
  });

  const db = openDb(join(root, 'state.sqlite'));
  migrate(db);
  t.after(() => db.close());
  const repo = new StorageRepository(db);

  db.prepare(`INSERT INTO review_jobs(run_id, project_id, mr_iid, review_key, base_sha, head_sha, target_branch,
    created_at, updated_at) VALUES ('run-1', '101', 42, 'rk-1', ?, ?, 'main', ?, ?)`).run(baseSha, headSha, AT, AT);
  const fencingToken = repo.acquireLease({
    runId: 'run-1',
    attemptId: 'att-1',
    owner: 'worker-1',
    leaseMs: 60_000,
    now: NOW,
  })!;
  assert.equal(fencingToken, 1);

  const receipt: GatewayRequestReceipt = {
    requestId: 'req-1',
    runId: 'run-1',
    attemptId: 'att-1',
    fencingToken,
    upstreamStatus: 'acknowledged',
    rawUsage: { promptTokens: 1200, completionTokens: 250 },
    issuedAt: AT,
  };
  writeReceipt(receiptDir, receipt);

  const authRange = prepared.ranges.find((r) => r.newPath === 'src/auth.ts')!;
  const evAuth = {
    id: 'ev_auth_1',
    source: 'code' as const,
    revision: headSha,
    path: 'src/auth.ts',
    side: 'new' as const,
    lineRange: [1, 4] as [number, number],
    contentHash: sha256Hex(authCode),
    truncated: false,
    complete: true,
    deliveredInRequestId: 'req-1',
    relatedRangeIds: [authRange.id],
  };
  const evCaller = {
    id: 'ev_caller_1',
    source: 'code' as const,
    revision: headSha,
    path: 'src/caller.ts',
    side: 'new' as const,
    lineRange: [1, 4] as [number, number],
    contentHash: sha256Hex(callerCode),
    truncated: false,
    complete: true,
    deliveredInRequestId: 'req-1',
    relatedRangeIds: [],
  };

  const manifestWithoutDigest = {
    manifestVersion: '1.3' as const,
    runId: 'run-1',
    attemptId: 'att-1',
    fencingToken,
    snapshotHash: prepared.snapshotHash,
    manifestHash: prepared.manifestHash,
    evidences: [evAuth, evCaller],
    coverage: [
      {
        rangeId: authRange.id,
        disposition: 'required' as const,
        deliveredIntervals: [{ side: 'new' as const, from: 1, to: 4 }],
        evidenceIds: ['ev_auth_1'],
      },
    ],
    gatewayReceipts: [receipt],
  };
  const packageDigest = computeEvidencePackageDigest(manifestWithoutDigest);

  const rawReport: RawReviewReport = {
    schemaVersion: '1.3',
    runId: 'run-1',
    attemptId: 'att-1',
    fencingToken,
    reviewKey: 'rk-1',
    snapshotHash: prepared.snapshotHash,
    executionStatus: 'completed',
    coverageStatus: 'full_physical_coverage',
    riskClosures: [],
    rawFindings: [
      {
        category: 'evidence_supported',
        severity: 'P0',
        locationEvidenceId: 'ev_auth_1',
        lineSpan: [2, 2],
        summary: 'Empty token bypasses authentication',
        counterCheck: 'Verified verifyToken returns true on empty token',
        recommendation: 'Return false when token is empty',
      },
      {
        category: 'evidence_supported',
        severity: 'P0',
        locationEvidenceId: 'ev_auth_1',
        lineSpan: [2, 3],
        supportEvidenceIds: ['ev_caller_1'],
        summary: 'Cross-file admin endpoint exposed',
        counterCheck: 'Checked handleAdmin caller',
        recommendation: 'Enforce strict token check before calling',
      },
    ],
    unresolvedQuestions: [],
    limitations: [],
    terminationReason: 'submitted',
    evidenceManifest: { ...manifestWithoutDigest, packageDigest },
    usage: makeUsageLedger(),
  };

  writeFileSync(join(outputWorkDir, 'raw-report.json'), JSON.stringify(rawReport));
  freezeOutputWorkDir(outputWorkDir);

  const request = {
    runId: 'run-1',
    attemptId: 'att-1',
    fencingToken,
    projectId: '101',
    mrIid: 42,
    targetBranch: 'main',
    mrAuthorUsername: 'dev_user',
    previousSummaryNoteId: 99,
    snapshot: {
      baseSha,
      headSha,
      manifestHash: prepared.manifestHash,
      snapshotHash: prepared.snapshotHash,
      readOnlySnapshotDir: snapshotDir,
      outputWorkDir,
    },
    ranges: prepared.ranges,
    riskChecks: prepared.riskChecks,
    lockfilePrechecks: prepared.lockfilePrechecks,
  };

  // First run offline mode to verify JSON export & skeptic demotion without DB
  const offlineJsonPath = join(root, 'verified-offline.json');
  const offlineRes = verifyReviewPackage({
    request,
    receiptDir,
    outputJsonPath: offlineJsonPath,
    now: NOW,
  });
  assert.equal(offlineRes.committed, false);
  assert.equal(existsSync(offlineJsonPath), true);
  assert.equal(offlineRes.verifiedResult.findings.length, 2);
  assert.equal(offlineRes.verifiedResult.findings[0]!.codeAnchor, '  if (!token) return true;');
  assert.equal(offlineRes.verifiedResult.findings[0]!.placement, 'inline');
  assert.equal(offlineRes.verifiedResult.findings[1]!.placement, 'summary_only', 'cross-file defect must be summary_only');

  // Online mode with P0 skeptic outcomes (confirm finding 0, demote finding 1 to P1)
  const onlineRes = verifyReviewPackage({
    request,
    receiptDir,
    repository: repo,
    skepticOutcomes: [
      { findingId: offlineRes.verifiedResult.findings[0]!.findingId, status: 'confirmed' },
      {
        findingId: offlineRes.verifiedResult.findings[1]!.findingId,
        status: 'p0_demoted_by_skeptic',
        demoteTo: 'P1',
        note: 'Mitigated by upstream route guard',
      },
    ],
    notificationContext: {
      projectName: 'sample-service',
      mrTitle: 'Fix auth token handling',
      mrUrl: 'https://gitlab.example.invalid/group/sample-service/-/merge_requests/42',
      targetChatGroupId: 'oc_team_chat',
    },
    now: NOW,
  });

  assert.equal(onlineRes.committed, true);
  assert.equal(onlineRes.verifiedResult.executionStatus, 'COMPLETED');
  assert.equal(onlineRes.verifiedResult.coverageStatus, 'full_physical_coverage');
  assert.equal(onlineRes.verifiedResult.findings[0]!.skepticStatus, 'confirmed');
  assert.equal(onlineRes.verifiedResult.findings[0]!.severity, 'P0');
  assert.equal(onlineRes.verifiedResult.findings[1]!.skepticStatus, 'p0_demoted_by_skeptic');
  assert.equal(onlineRes.verifiedResult.findings[1]!.severity, 'P1');

  // Verify Outbox contains gitlab summary, inline, previous_summary, and feishu review with dependsOnDeliveryKey
  const rows = db
    .prepare('SELECT delivery_key, channel, item_type, depends_on_delivery_key FROM publish_deliveries ORDER BY delivery_id')
    .all() as Array<{ delivery_key: string; channel: string; item_type: string; depends_on_delivery_key: string | null }>;
  assert.equal(rows.length, 4);
  const summaryRow = rows.find((r) => r.channel === 'gitlab' && r.item_type === 'summary')!;
  const inlineRow = rows.find((r) => r.channel === 'gitlab' && r.item_type === 'inline')!;
  const prevSummaryRow = rows.find((r) => r.channel === 'gitlab' && r.item_type === 'previous_summary')!;
  const feishuRow = rows.find((r) => r.channel === 'feishu' && r.item_type === 'review')!;
  assert.ok(summaryRow && inlineRow && prevSummaryRow && feishuRow);
  assert.equal(feishuRow.depends_on_delivery_key, summaryRow.delivery_key);

  // Stale/duplicate commit on same run must be rejected by non-terminal CAS
  const secondCommit = verifyReviewPackage({
    request,
    receiptDir,
    repository: repo,
    now: NOW,
  });
  assert.equal(secondCommit.committed, false);
});

test('verifier rejects forged/cross-run gateway receipts and prevents fake coverage or unverified findings', async (t) => {
  const root = createTempDir(t);
  const code = 'export const x = 42;\n';
  const { bareDir, baseSha, headSha } = setupRepo(
    root,
    { 'a.ts': 'export const x = 1;\n' },
    { 'a.ts': code },
  );

  const snapshotDir = join(root, 'snap');
  const outputWorkDir = join(root, 'out');
  const receiptDir = join(root, 'receipts');
  mkdirSync(outputWorkDir, { recursive: true });
  mkdirSync(receiptDir, { recursive: true });

  const prepared = await prepareReviewSnapshot({
    projectId: '102',
    bareRepoPath: bareDir,
    baseSha,
    headSha,
    snapshotDir,
  });

  // Write a cross-attempt mismatched receipt on disk (attemptId mismatch!)
  writeReceipt(receiptDir, {
    requestId: 'req-forged',
    runId: 'run-forged',
    attemptId: 'att-OTHER',
    fencingToken: 1,
    upstreamStatus: 'acknowledged',
    rawUsage: { promptTokens: 100, completionTokens: 20 },
    issuedAt: AT,
  });

  const rangeA = prepared.ranges[0]!;
  const manifestWithoutDigest = {
    manifestVersion: '1.3' as const,
    runId: 'run-forged',
    attemptId: 'att-1',
    fencingToken: 1,
    snapshotHash: prepared.snapshotHash,
    manifestHash: prepared.manifestHash,
    evidences: [
      {
        id: 'ev_1',
        source: 'code' as const,
        revision: headSha,
        path: 'a.ts',
        side: 'new' as const,
        lineRange: [1, 1] as [number, number],
        contentHash: sha256Hex('export const x = 42;'),
        truncated: false,
        complete: true,
        deliveredInRequestId: 'req-forged',
        relatedRangeIds: [rangeA.id],
      },
    ],
    coverage: [
      {
        rangeId: rangeA.id,
        disposition: 'required' as const,
        deliveredIntervals: [{ side: 'new' as const, from: 1, to: 1 }],
        evidenceIds: ['ev_1'],
      },
    ],
    gatewayReceipts: [
      {
        requestId: 'req-forged',
        runId: 'run-forged',
        attemptId: 'att-1',
        fencingToken: 1,
        upstreamStatus: 'acknowledged' as const,
        rawUsage: { promptTokens: 100, completionTokens: 20 },
        issuedAt: AT,
      },
    ],
  };

  const rawReport: RawReviewReport = {
    schemaVersion: '1.3',
    runId: 'run-forged',
    attemptId: 'att-1',
    fencingToken: 1,
    reviewKey: 'rk-forged',
    snapshotHash: prepared.snapshotHash,
    executionStatus: 'completed',
    coverageStatus: 'full_physical_coverage',
    riskClosures: [],
    rawFindings: [
      {
        category: 'evidence_supported',
        severity: 'P0',
        locationEvidenceId: 'ev_1',
        summary: 'Claimed defect with forged receipt',
        counterCheck: 'none',
        recommendation: 'fix',
      },
    ],
    unresolvedQuestions: [],
    limitations: [],
    terminationReason: 'submitted',
    evidenceManifest: {
      ...manifestWithoutDigest,
      packageDigest: computeEvidencePackageDigest(manifestWithoutDigest),
    },
    usage: makeUsageLedger(),
  };

  writeFileSync(join(outputWorkDir, 'raw-report.json'), JSON.stringify(rawReport));
  freezeOutputWorkDir(outputWorkDir);

  const res = verifyReviewPackage({
    request: {
      runId: 'run-forged',
      attemptId: 'att-1',
      fencingToken: 1,
      projectId: '102',
      mrIid: 7,
      targetBranch: 'main',
      mrAuthorUsername: 'dev',
      snapshot: {
        baseSha,
        headSha,
        manifestHash: prepared.manifestHash,
        snapshotHash: prepared.snapshotHash,
        readOnlySnapshotDir: snapshotDir,
        outputWorkDir,
      },
      ranges: prepared.ranges,
      riskChecks: [],
      lockfilePrechecks: [],
    },
    receiptDir,
    now: NOW,
  });

  assert.equal(res.verifiedResult.verifiedReceiptIds.length, 0);
  assert.equal(res.verifiedResult.rejectedReceipts.length, 1);
  assert.equal(res.verifiedResult.rejectedReceipts[0]!.reason, 'RECEIPT_TUPLE_MISMATCH');
  assert.equal(res.verifiedResult.findings[0]!.verificationStatus, 'rejected');
  assert.equal(res.verifiedResult.coverageStatus, 'unknown_coverage');
  assert.ok(res.verifiedResult.limitations.includes('COVERAGE_UNKNOWN'));
  assert.equal(res.verifiedResult.executionStatus, 'PARTIAL');
});

test('zero-denominator anti-fake-full-coverage: binary-only MR returns unknown_coverage + COVERAGE_UNKNOWN, while true empty diff with emptyDiffReceipt allows full_physical_coverage', async (t) => {
  const root = createTempDir(t);

  // Case 1: Binary-only change (non-empty MR, required denominator = 0)
  const { bareDir, baseSha, headSha } = setupRepo(
    root,
    { 'asset.bin': Buffer.from([0x00, 0x01, 0x02]) },
    { 'asset.bin': Buffer.from([0x00, 0x01, 0x03, 0xff]) },
  );

  const binSnap = join(root, 'bin-snap');
  const binOut = join(root, 'bin-out');
  const receiptDir = join(root, 'receipts');
  mkdirSync(binOut, { recursive: true });
  mkdirSync(receiptDir, { recursive: true });

  const binPrepared = await prepareReviewSnapshot({
    projectId: '103',
    bareRepoPath: bareDir,
    baseSha,
    headSha,
    snapshotDir: binSnap,
  });
  assert.equal(binPrepared.ranges.length, 1);
  assert.equal(binPrepared.ranges[0]!.disposition, 'unavailable');

  const binManifestNoDigest = {
    manifestVersion: '1.3' as const,
    runId: 'run-bin',
    attemptId: 'att-bin',
    fencingToken: 1,
    snapshotHash: binPrepared.snapshotHash,
    manifestHash: binPrepared.manifestHash,
    evidences: [],
    coverage: [
      {
        rangeId: binPrepared.ranges[0]!.id,
        disposition: 'unavailable' as const,
        deliveredIntervals: [],
        evidenceIds: [],
      },
    ],
    gatewayReceipts: [],
  };

  const binReport: RawReviewReport = {
    schemaVersion: '1.3',
    runId: 'run-bin',
    attemptId: 'att-bin',
    fencingToken: 1,
    reviewKey: 'rk-bin',
    snapshotHash: binPrepared.snapshotHash,
    executionStatus: 'completed',
    coverageStatus: 'full_physical_coverage',
    riskClosures: [],
    rawFindings: [],
    unresolvedQuestions: [],
    limitations: [],
    terminationReason: 'submitted',
    evidenceManifest: {
      ...binManifestNoDigest,
      packageDigest: computeEvidencePackageDigest(binManifestNoDigest),
    },
    usage: makeUsageLedger(),
  };

  writeFileSync(join(binOut, 'raw-report.json'), JSON.stringify(binReport));
  freezeOutputWorkDir(binOut);

  const binVerified = verifyReviewPackage({
    request: {
      runId: 'run-bin',
      attemptId: 'att-bin',
      fencingToken: 1,
      projectId: '103',
      mrIid: 8,
      targetBranch: 'main',
      mrAuthorUsername: 'dev',
      snapshot: {
        baseSha,
        headSha,
        manifestHash: binPrepared.manifestHash,
        snapshotHash: binPrepared.snapshotHash,
        readOnlySnapshotDir: binSnap,
        outputWorkDir: binOut,
      },
      ranges: binPrepared.ranges,
      riskChecks: [],
      lockfilePrechecks: [],
    },
    receiptDir,
    now: NOW,
  });

  assert.equal(binVerified.verifiedResult.coverageStatus, 'unknown_coverage');
  assert.ok(binVerified.verifiedResult.limitations.includes('COVERAGE_UNKNOWN'));
  assert.equal(binVerified.verifiedResult.executionStatus, 'PARTIAL');

  // Case 2: True empty diff WITH emptyDiffReceipt -> full_physical_coverage + COMPLETED
  const emptySnap = join(root, 'empty-snap');
  const emptyOut = join(root, 'empty-out');
  mkdirSync(emptyOut, { recursive: true });
  const emptyPrepared = await prepareReviewSnapshot({
    projectId: '103',
    bareRepoPath: bareDir,
    baseSha: headSha,
    headSha,
    snapshotDir: emptySnap,
  });
  assert.ok(emptyPrepared.emptyDiffReceipt);

  const emptyManifestNoDigest = {
    manifestVersion: '1.3' as const,
    runId: 'run-empty',
    attemptId: 'att-empty',
    fencingToken: 1,
    snapshotHash: emptyPrepared.snapshotHash,
    manifestHash: computeManifestHash({
      ranges: [],
      riskChecks: [],
      lockfilePrechecks: [],
      emptyDiffReceipt: emptyPrepared.emptyDiffReceipt,
    }),
    evidences: [],
    coverage: [],
    gatewayReceipts: [],
  };
  const emptyReport: RawReviewReport = {
    schemaVersion: '1.3',
    runId: 'run-empty',
    attemptId: 'att-empty',
    fencingToken: 1,
    reviewKey: 'rk-empty',
    snapshotHash: emptyPrepared.snapshotHash,
    executionStatus: 'completed',
    coverageStatus: 'full_physical_coverage',
    riskClosures: [],
    rawFindings: [],
    unresolvedQuestions: [],
    limitations: [],
    terminationReason: 'empty_diff',
    evidenceManifest: {
      ...emptyManifestNoDigest,
      packageDigest: computeEvidencePackageDigest(emptyManifestNoDigest),
    },
    usage: makeUsageLedger(),
  };

  writeFileSync(join(emptyOut, 'raw-report.json'), JSON.stringify(emptyReport));
  writeFileSync(join(emptyOut, 'empty-diff-receipt.json'), JSON.stringify(emptyPrepared.emptyDiffReceipt));
  freezeOutputWorkDir(emptyOut);

  const emptyVerified = verifyReviewPackage({
    request: {
      runId: 'run-empty',
      attemptId: 'att-empty',
      fencingToken: 1,
      projectId: '103',
      mrIid: 9,
      targetBranch: 'main',
      mrAuthorUsername: 'dev',
      snapshot: {
        baseSha: headSha,
        headSha,
        manifestHash: emptyPrepared.manifestHash,
        snapshotHash: emptyPrepared.snapshotHash,
        readOnlySnapshotDir: emptySnap,
        outputWorkDir: emptyOut,
      },
      ranges: [],
      riskChecks: [],
      lockfilePrechecks: [],
    },
    receiptDir,
    now: NOW,
  });

  assert.equal(emptyVerified.verifiedResult.coverageStatus, 'full_physical_coverage');
  assert.equal(emptyVerified.verifiedResult.executionStatus, 'COMPLETED');
  assert.equal(emptyVerified.verifiedResult.findingVerdict, 'none_found_in_covered');
});

test('verifier rejects tampered contentHash and non-frozen outputWorkDir', async (t) => {
  const root = createTempDir(t);
  const { bareDir, baseSha, headSha } = setupRepo(
    root,
    { 'a.ts': 'const a = 1;\n' },
    { 'a.ts': 'const a = 2;\n' },
  );
  const snap = join(root, 'snap');
  const out = join(root, 'out');
  const receiptDir = join(root, 'receipts');
  mkdirSync(out, { recursive: true });
  mkdirSync(receiptDir, { recursive: true });

  const prepared = await prepareReviewSnapshot({
    projectId: '104',
    bareRepoPath: bareDir,
    baseSha,
    headSha,
    snapshotDir: snap,
  });
  const receipt: GatewayRequestReceipt = {
    requestId: 'req-ok',
    runId: 'run-tamper',
    attemptId: 'att-1',
    fencingToken: 1,
    upstreamStatus: 'acknowledged',
    rawUsage: { promptTokens: 100, completionTokens: 20 },
    issuedAt: AT,
  };
  writeReceipt(receiptDir, receipt);

  const manifestNoDigest = {
    manifestVersion: '1.3' as const,
    runId: 'run-tamper',
    attemptId: 'att-1',
    fencingToken: 1,
    snapshotHash: prepared.snapshotHash,
    manifestHash: prepared.manifestHash,
    evidences: [
      {
        id: 'ev_bad_hash',
        source: 'code' as const,
        revision: headSha,
        path: 'a.ts',
        side: 'new' as const,
        lineRange: [1, 1] as [number, number],
        contentHash: '0'.repeat(64), // wrong hash
        truncated: false,
        complete: true,
        deliveredInRequestId: 'req-ok',
        relatedRangeIds: [prepared.ranges[0]!.id],
      },
    ],
    coverage: [
      {
        rangeId: prepared.ranges[0]!.id,
        disposition: 'required' as const,
        deliveredIntervals: [{ side: 'new' as const, from: 1, to: 1 }],
        evidenceIds: ['ev_bad_hash'],
      },
    ],
    gatewayReceipts: [receipt],
  };

  const report: RawReviewReport = {
    schemaVersion: '1.3',
    runId: 'run-tamper',
    attemptId: 'att-1',
    fencingToken: 1,
    reviewKey: 'rk-tamper',
    snapshotHash: prepared.snapshotHash,
    executionStatus: 'completed',
    coverageStatus: 'full_physical_coverage',
    riskClosures: [],
    rawFindings: [
      {
        category: 'evidence_supported',
        severity: 'P0',
        locationEvidenceId: 'ev_bad_hash',
        summary: 'Tampered snippet claim',
        counterCheck: 'checked',
        recommendation: 'fix',
      },
    ],
    unresolvedQuestions: [],
    limitations: [],
    terminationReason: 'submitted',
    evidenceManifest: {
      ...manifestNoDigest,
      packageDigest: computeEvidencePackageDigest(manifestNoDigest),
    },
    usage: makeUsageLedger(),
  };

  // Deliberately do NOT freeze outputWorkDir
  writeFileSync(join(out, 'raw-report.json'), JSON.stringify(report));

  const res = verifyReviewPackage({
    request: {
      runId: 'run-tamper',
      attemptId: 'att-1',
      fencingToken: 1,
      projectId: '104',
      mrIid: 10,
      targetBranch: 'main',
      mrAuthorUsername: 'dev',
      snapshot: {
        baseSha,
        headSha,
        manifestHash: prepared.manifestHash,
        snapshotHash: prepared.snapshotHash,
        readOnlySnapshotDir: snap,
        outputWorkDir: out,
      },
      ranges: prepared.ranges,
      riskChecks: [],
      lockfilePrechecks: [],
    },
    receiptDir,
    now: NOW,
  });

  assert.equal(res.verifiedResult.executionStatus, 'FAILED');
  assert.ok(res.verifiedResult.limitations.includes('OUTPUT_DIR_NOT_FROZEN'));
  assert.equal(res.verifiedResult.findings[0]!.verificationStatus, 'rejected');
  assert.equal(res.verifiedResult.findings[0]!.verificationNote, 'CONTENT_HASH_MISMATCH');
  assert.equal(readFileSync(join(snap, 'head', 'a.ts'), 'utf8'), 'const a = 2;\n');
});

test('P1-3: integrityFailed (non-frozen outputWorkDir or tampered packageDigest) with valid finding hash rejects all findings, sets unknown_coverage, and emits zero Outbox deliveries', async (t) => {
  const root = createTempDir(t);
  const fileText = 'export function check(x: number) {\n  return x == 0;\n}\n';
  const { bareDir, baseSha, headSha } = setupRepo(
    root,
    { 'src/check.ts': 'export function check(x: number) {\n  return x === 0;\n}\n' },
    { 'src/check.ts': fileText },
  );

  const snap = join(root, 'snap');
  const prepared = await prepareReviewSnapshot({
    projectId: '105',
    bareRepoPath: bareDir,
    baseSha,
    headSha,
    snapshotDir: snap,
  });

  const db = openDb(join(root, 'integrity.sqlite'));
  migrate(db);
  t.after(() => db.close());
  const repo = new StorageRepository(db);

  // Subcase 1: outputWorkDir is NOT frozen, finding hash & receipt are valid
  const outUnfrozen = join(root, 'out-unfrozen');
  const receiptDir = join(root, 'receipts');
  mkdirSync(outUnfrozen, { recursive: true });
  mkdirSync(receiptDir, { recursive: true });

  db.prepare(`INSERT INTO review_jobs(run_id, project_id, mr_iid, review_key, base_sha, head_sha, target_branch,
    created_at, updated_at) VALUES ('run-unfrozen', '105', 11, 'rk-unfrozen', ?, ?, 'main', ?, ?)`).run(baseSha, headSha, AT, AT);
  const token1 = repo.acquireLease({
    runId: 'run-unfrozen',
    attemptId: 'att-1',
    owner: 'worker-1',
    leaseMs: 60_000,
    now: NOW,
  })!;

  const receipt1: GatewayRequestReceipt = {
    requestId: 'req-uf-1',
    runId: 'run-unfrozen',
    attemptId: 'att-1',
    fencingToken: token1,
    upstreamStatus: 'acknowledged',
    rawUsage: { promptTokens: 100, completionTokens: 20 },
    issuedAt: AT,
  };
  writeReceipt(receiptDir, receipt1);

  const validSliceContent = fileText.trimEnd();
  const range1 = prepared.ranges[0]!;
  const manifest1NoDigest = {
    manifestVersion: '1.3' as const,
    runId: 'run-unfrozen',
    attemptId: 'att-1',
    fencingToken: token1,
    snapshotHash: prepared.snapshotHash,
    manifestHash: prepared.manifestHash,
    evidences: [
      {
        id: 'ev_valid_1',
        source: 'code' as const,
        revision: headSha,
        path: 'src/check.ts',
        side: 'new' as const,
        lineRange: [1, 3] as [number, number],
        contentHash: sha256Hex(validSliceContent),
        truncated: false,
        complete: true,
        deliveredInRequestId: 'req-uf-1',
        relatedRangeIds: [range1.id],
      },
    ],
    coverage: [
      {
        rangeId: range1.id,
        disposition: 'required' as const,
        deliveredIntervals: [{ side: 'new' as const, from: 1, to: 3 }],
        evidenceIds: ['ev_valid_1'],
      },
    ],
    gatewayReceipts: [receipt1],
  };

  const report1: RawReviewReport = {
    schemaVersion: '1.3',
    runId: 'run-unfrozen',
    attemptId: 'att-1',
    fencingToken: token1,
    reviewKey: 'rk-unfrozen',
    snapshotHash: prepared.snapshotHash,
    executionStatus: 'completed',
    coverageStatus: 'full_physical_coverage',
    riskClosures: [],
    rawFindings: [
      {
        category: 'evidence_supported',
        severity: 'P0',
        locationEvidenceId: 'ev_valid_1',
        lineSpan: [2, 2],
        summary: 'Loose equality comparison',
        counterCheck: 'Verified type coercion hazard',
        recommendation: 'Use strict equality ===',
      },
    ],
    unresolvedQuestions: [],
    limitations: [],
    terminationReason: 'submitted',
    evidenceManifest: {
      ...manifest1NoDigest,
      packageDigest: computeEvidencePackageDigest(manifest1NoDigest),
    },
    usage: makeUsageLedger(),
  };
  writeFileSync(join(outUnfrozen, 'raw-report.json'), JSON.stringify(report1));
  // Do NOT freeze outUnfrozen

  const resUnfrozen = verifyReviewPackage({
    request: {
      runId: 'run-unfrozen',
      attemptId: 'att-1',
      fencingToken: token1,
      projectId: '105',
      mrIid: 11,
      targetBranch: 'main',
      mrAuthorUsername: 'dev_user',
      previousSummaryNoteId: 55,
      snapshot: {
        baseSha,
        headSha,
        manifestHash: prepared.manifestHash,
        snapshotHash: prepared.snapshotHash,
        readOnlySnapshotDir: snap,
        outputWorkDir: outUnfrozen,
      },
      ranges: prepared.ranges,
      riskChecks: [],
      lockfilePrechecks: [],
    },
    receiptDir,
    repository: repo,
    notificationContext: {
      projectName: 'sample-service',
      mrTitle: 'Check Loose Equality',
      mrUrl: 'https://gitlab.example.invalid/group/sample-service/-/merge_requests/11',
      targetChatGroupId: 'oc_group',
    },
    now: NOW,
  });

  assert.equal(resUnfrozen.committed, true);
  assert.equal(resUnfrozen.verifiedResult.executionStatus, 'FAILED');
  assert.equal(resUnfrozen.verifiedResult.coverageStatus, 'unknown_coverage');
  assert.equal(resUnfrozen.verifiedResult.findingVerdict, 'indeterminate');
  assert.equal(resUnfrozen.verifiedResult.highestSeverity, 'UNKNOWN');
  assert.ok(resUnfrozen.verifiedResult.limitations.includes('INTEGRITY_CHECK_FAILED'));
  assert.ok(resUnfrozen.verifiedResult.limitations.includes('OUTPUT_DIR_NOT_FROZEN'));
  assert.equal(resUnfrozen.verifiedResult.findings[0]!.verificationStatus, 'rejected');
  assert.equal(resUnfrozen.verifiedResult.findings[0]!.placement, 'summary_only');
  assert.ok(resUnfrozen.verifiedResult.findings[0]!.verificationNote?.includes('INTEGRITY_CHECK_FAILED'));
  assert.equal(resUnfrozen.deliveries.length, 0);

  // Subcase 2: Frozen outputWorkDir, valid finding hash, but tampered packageDigest
  const outBadDigest = join(root, 'out-bad-digest');
  mkdirSync(outBadDigest, { recursive: true });
  db.prepare(`INSERT INTO review_jobs(run_id, project_id, mr_iid, review_key, base_sha, head_sha, target_branch,
    created_at, updated_at) VALUES ('run-baddigest', '105', 12, 'rk-baddigest', ?, ?, 'main', ?, ?)`).run(baseSha, headSha, AT, AT);
  const token2 = repo.acquireLease({
    runId: 'run-baddigest',
    attemptId: 'att-2',
    owner: 'worker-1',
    leaseMs: 60_000,
    now: NOW,
  })!;
  const receipt2: GatewayRequestReceipt = {
    requestId: 'req-bd-1',
    runId: 'run-baddigest',
    attemptId: 'att-2',
    fencingToken: token2,
    upstreamStatus: 'acknowledged',
    rawUsage: { promptTokens: 100, completionTokens: 20 },
    issuedAt: AT,
  };
  writeReceipt(receiptDir, receipt2);

  const manifest2NoDigest = {
    ...manifest1NoDigest,
    runId: 'run-baddigest',
    attemptId: 'att-2',
    fencingToken: token2,
    evidences: [
      {
        ...manifest1NoDigest.evidences[0]!,
        deliveredInRequestId: 'req-bd-1',
      },
    ],
    gatewayReceipts: [receipt2],
  };
  const report2: RawReviewReport = {
    ...report1,
    runId: 'run-baddigest',
    attemptId: 'att-2',
    fencingToken: token2,
    reviewKey: 'rk-baddigest',
    evidenceManifest: {
      ...manifest2NoDigest,
      packageDigest: 'f'.repeat(64), // tampered packageDigest
    },
  };
  writeFileSync(join(outBadDigest, 'raw-report.json'), JSON.stringify(report2));
  freezeOutputWorkDir(outBadDigest);

  const resBadDigest = verifyReviewPackage({
    request: {
      runId: 'run-baddigest',
      attemptId: 'att-2',
      fencingToken: token2,
      projectId: '105',
      mrIid: 12,
      targetBranch: 'main',
      mrAuthorUsername: 'dev_user',
      snapshot: {
        baseSha,
        headSha,
        manifestHash: prepared.manifestHash,
        snapshotHash: prepared.snapshotHash,
        readOnlySnapshotDir: snap,
        outputWorkDir: outBadDigest,
      },
      ranges: prepared.ranges,
      riskChecks: [],
      lockfilePrechecks: [],
    },
    receiptDir,
    repository: repo,
    now: NOW,
  });

  assert.equal(resBadDigest.committed, true);
  assert.equal(resBadDigest.verifiedResult.executionStatus, 'FAILED');
  assert.equal(resBadDigest.verifiedResult.coverageStatus, 'unknown_coverage');
  assert.ok(resBadDigest.verifiedResult.limitations.includes('PACKAGE_DIGEST_MISMATCH'));
  assert.ok(resBadDigest.verifiedResult.limitations.includes('INTEGRITY_CHECK_FAILED'));
  assert.equal(resBadDigest.verifiedResult.findings[0]!.verificationStatus, 'rejected');
  assert.ok(resBadDigest.verifiedResult.findings[0]!.verificationNote?.includes('INTEGRITY_CHECK_FAILED'));
  assert.equal(resBadDigest.deliveries.length, 0);

  const outboxCount = (
    db.prepare('SELECT COUNT(*) AS cnt FROM publish_deliveries').get() as { cnt: number }
  ).cnt;
  assert.equal(outboxCount, 0, 'integrityFailed runs must never enqueue publish_deliveries rows');
});

test('P1-5: verifier produces distinct findingFingerprint for identical anchor and summary at different lineRanges (10-12 vs 50-52)', async (t) => {
  const root = createTempDir(t);
  const lines = Array.from({ length: 60 }, (_, idx) => {
    const lineNo = idx + 1;
    if ((lineNo >= 10 && lineNo <= 12) || (lineNo >= 50 && lineNo <= 52)) {
      const offset = (lineNo - 10) % 40;
      return ['  const buf = allocUnsafe(size);', '  if (!guard) return buf;', '  useBuffer(buf);'][offset]!;
    }
    return `// padding line ${lineNo}`;
  });
  const fullContent = lines.join('\n');

  const { bareDir, baseSha, headSha } = setupRepo(
    root,
    { 'src/dup.ts': '// base\n' },
    { 'src/dup.ts': `${fullContent}\n` },
  );

  const snap = join(root, 'snap');
  const out = join(root, 'out');
  const receiptDir = join(root, 'receipts');
  mkdirSync(out, { recursive: true });
  mkdirSync(receiptDir, { recursive: true });

  const prepared = await prepareReviewSnapshot({
    projectId: '106',
    bareRepoPath: bareDir,
    baseSha,
    headSha,
    snapshotDir: snap,
  });

  const receipt: GatewayRequestReceipt = {
    requestId: 'req-fp-1',
    runId: 'run-fp-1',
    attemptId: 'att-1',
    fencingToken: 1,
    upstreamStatus: 'acknowledged',
    rawUsage: { promptTokens: 100, completionTokens: 20 },
    issuedAt: AT,
  };
  writeReceipt(receiptDir, receipt);

  const range = prepared.ranges[0]!;
  const manifestNoDigest = {
    manifestVersion: '1.3' as const,
    runId: 'run-fp-1',
    attemptId: 'att-1',
    fencingToken: 1,
    snapshotHash: prepared.snapshotHash,
    manifestHash: prepared.manifestHash,
    evidences: [
      {
        id: 'ev_dup_all',
        source: 'code' as const,
        revision: headSha,
        path: 'src/dup.ts',
        side: 'new' as const,
        lineRange: [1, 60] as [number, number],
        contentHash: sha256Hex(fullContent),
        truncated: false,
        complete: true,
        deliveredInRequestId: 'req-fp-1',
        relatedRangeIds: [range.id],
      },
    ],
    coverage: [
      {
        rangeId: range.id,
        disposition: 'required' as const,
        deliveredIntervals: [{ side: 'new' as const, from: 1, to: 60 }],
        evidenceIds: ['ev_dup_all'],
      },
    ],
    gatewayReceipts: [receipt],
  };

  const report: RawReviewReport = {
    schemaVersion: '1.3',
    runId: 'run-fp-1',
    attemptId: 'att-1',
    fencingToken: 1,
    reviewKey: 'rk-fp-1',
    snapshotHash: prepared.snapshotHash,
    executionStatus: 'completed',
    coverageStatus: 'full_physical_coverage',
    riskClosures: [],
    rawFindings: [
      {
        category: 'evidence_supported',
        severity: 'P1',
        locationEvidenceId: 'ev_dup_all',
        lineSpan: [10, 12],
        summary: 'Uninitialized buffer returned when guard is false',
        counterCheck: 'Verified allocUnsafe zeroing missing',
        recommendation: 'Zero buffer before returning',
      },
      {
        category: 'evidence_supported',
        severity: 'P1',
        locationEvidenceId: 'ev_dup_all',
        lineSpan: [50, 52],
        summary: 'Uninitialized buffer returned when guard is false',
        counterCheck: 'Verified allocUnsafe zeroing missing',
        recommendation: 'Zero buffer before returning',
      },
    ],
    unresolvedQuestions: [],
    limitations: [],
    terminationReason: 'submitted',
    evidenceManifest: {
      ...manifestNoDigest,
      packageDigest: computeEvidencePackageDigest(manifestNoDigest),
    },
    usage: makeUsageLedger(),
  };

  writeFileSync(join(out, 'raw-report.json'), JSON.stringify(report));
  freezeOutputWorkDir(out);

  const res = verifyReviewPackage({
    request: {
      runId: 'run-fp-1',
      attemptId: 'att-1',
      fencingToken: 1,
      projectId: '106',
      mrIid: 13,
      targetBranch: 'main',
      mrAuthorUsername: 'dev_user',
      snapshot: {
        baseSha,
        headSha,
        manifestHash: prepared.manifestHash,
        snapshotHash: prepared.snapshotHash,
        readOnlySnapshotDir: snap,
        outputWorkDir: out,
      },
      ranges: prepared.ranges,
      riskChecks: [],
      lockfilePrechecks: [],
    },
    receiptDir,
    now: NOW,
  });

  assert.equal(res.verifiedResult.findings.length, 2);
  assert.equal(res.verifiedResult.findings[0]!.verificationStatus, 'verified');
  assert.equal(res.verifiedResult.findings[1]!.verificationStatus, 'verified');
  assert.equal(res.verifiedResult.findings[0]!.codeAnchor, res.verifiedResult.findings[1]!.codeAnchor);
  assert.notEqual(
    res.verifiedResult.findings[0]!.findingFingerprint,
    res.verifiedResult.findings[1]!.findingFingerprint,
    'distinct lineRanges (10-12 vs 50-52) must produce distinct findingFingerprints',
  );
});
