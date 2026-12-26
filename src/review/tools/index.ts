import type { PreloadedDiff } from '../../preflight/diff.js';
import type { ReviewToolDef } from '../engine/runner.js';
import { createGetDiffTool, type GetDiffToolOptions } from './get-diff.js';
import { createReadCodeTool, type ReadCodeToolOptions } from './read-code.js';
import { createSearchCodeTool, type SearchCodeToolOptions } from './search-code.js';
import {
  createSubmitReviewTool,
  type SubmitReviewGate,
  type SubmitReviewToolOptions,
} from './submit-review.js';
import {
  assertAllToolsWrapped,
  EvidenceLedger,
  MonotonicDegradationTracker,
  type ToolRuntimeContext,
} from './wrapper.js';

export * from './wrapper.js';
export * from './get-diff.js';
export * from './read-code.js';
export * from './search-code.js';
export * from './submit-review.js';

export interface CreateReviewToolsOptions extends Omit<ToolRuntimeContext, 'ledger' | 'degradation'> {
  preloadedDiff: PreloadedDiff;
  ledger?: EvidenceLedger;
  degradation?: MonotonicDegradationTracker;
  getDiffOptions?: Omit<GetDiffToolOptions, 'preloadedDiff'>;
  readCodeOptions?: ReadCodeToolOptions;
  searchCodeOptions?: SearchCodeToolOptions;
  submitReviewOptions?: SubmitReviewToolOptions;
}

export interface ReviewToolSuite {
  tools: ReviewToolDef[];
  ledger: EvidenceLedger;
  degradation: MonotonicDegradationTracker;
  submitGate: SubmitReviewGate;
}

/**
 * Build and validate the 4 core review tools (`get_diff`, `read_code`, `search_code`, `submit_review`).
 * Enforces 100% wrapper registration via `assertAllToolsWrapped`.
 */
export function createReviewTools(options: CreateReviewToolsOptions): ReviewToolSuite {
  const ledger =
    options.ledger ??
    new EvidenceLedger({
      outputWorkDir: options.outputWorkDir,
      maxArtifactQuotaBytes: options.maxArtifactQuotaBytes,
    });
  const degradation = options.degradation ?? new MonotonicDegradationTracker();

  const runtimeCtx: ToolRuntimeContext = {
    snapshotDir: options.snapshotDir,
    outputWorkDir: options.outputWorkDir,
    baseSha: options.baseSha,
    headSha: options.headSha,
    ranges: options.ranges,
    ledger,
    degradation,
    maxOutputChars: options.maxOutputChars,
    maxArtifactQuotaBytes: options.maxArtifactQuotaBytes,
    defaultTimeoutMs: options.defaultTimeoutMs,
    getCurrentRequestId: options.getCurrentRequestId,
  };

  const getDiff = createGetDiffTool(runtimeCtx, {
    preloadedDiff: options.preloadedDiff,
    ...options.getDiffOptions,
  });
  const readCode = createReadCodeTool(runtimeCtx, options.readCodeOptions);
  const searchCode = createSearchCodeTool(runtimeCtx, options.searchCodeOptions);
  const { tool: submitReview, gate: submitGate } = createSubmitReviewTool(
    runtimeCtx,
    options.submitReviewOptions,
  );

  const tools = [getDiff, readCode, searchCode, submitReview];
  assertAllToolsWrapped(tools);

  return {
    tools,
    ledger,
    degradation,
    submitGate,
  };
}
