import { z } from 'zod';
import {
  ModelFindingInputSchema,
  RiskClosureSchema,
  type ChangedRange,
  type ModelFindingInput,
  type RiskClosure,
} from '../../contracts/index.js';
import type { ReviewToolDef, SubmissionValidationResult } from '../engine/runner.js';
import type { ReviewSubmission } from '../engine/schema.js';
import {
  registerWrappedTool,
  type EvidenceLedger,
  type ToolRuntimeContext,
} from './wrapper.js';

export const DEFAULT_MAX_SUBMIT_REJECTIONS = 2;

const SubmitReviewRawInputSchema = z.strictObject({
  kind: z.literal('final').optional(),
  findings: z.array(z.unknown()),
  riskClosures: z.array(z.unknown()).optional(),
  unresolvedQuestions: z.array(z.string()).optional(),
  limitations: z.array(z.string()).optional(),
});

export interface SubmitItemError {
  section: 'findings' | 'riskClosures' | 'coverage';
  index?: number;
  code: string;
  message: string;
}

export interface SubmitGateEvaluation {
  ok: boolean;
  code?: string;
  message?: string;
  retryable: boolean;
  rejectionCount: number;
  rejectionsRemaining: number;
  validFindings: ModelFindingInput[];
  validRiskClosures: RiskClosure[];
  itemErrors: SubmitItemError[];
  submission?: ReviewSubmission & { kind: 'final' };
}

/**
 * Pure helper to verify `submit_review` is called exclusively without other tools in the same batch.
 */
export function checkSubmitBatchExclusivity(
  toolNamesInBatch: readonly string[],
): { ok: true } | { ok: false; code: 'SUBMIT_MUST_BE_EXCLUSIVE'; message: string } {
  if (toolNamesInBatch.includes('submit_review') && toolNamesInBatch.length > 1) {
    return {
      ok: false,
      code: 'SUBMIT_MUST_BE_EXCLUSIVE',
      message: 'submit_review must be invoked exclusively without other tool calls in the same turn',
    };
  }
  return { ok: true };
}

export interface SubmitReviewGateOptions {
  ranges: readonly ChangedRange[];
  ledger: EvidenceLedger;
  maxRejections?: number;
}

function findingDedupKey(finding: ModelFindingInput): string {
  return JSON.stringify({
    category: finding.category,
    severity: finding.severity,
    locationEvidenceId: finding.locationEvidenceId,
    lineSpan: finding.lineSpan ?? null,
    supportEvidenceIds: finding.supportEvidenceIds ? [...finding.supportEvidenceIds] : null,
    summary: finding.summary,
    counterCheck: finding.counterCheck,
    recommendation: finding.recommendation,
  });
}

/**
 * Stateful In-band Closure Gate for `submit_review`.
 * - Enforces exclusive invocation (`SUBMIT_MUST_BE_EXCLUSIVE`) without consuming content retry quota
 * - Validates each finding & riskClosure individually (retains valid items across retries)
 * - Verifies all referenced evidence IDs exist and were delivered in `EvidenceLedger`
 * - Enforces coverage of `required` ranges or explicit `limitations`
 * - Caps content rejection retries at 2 (`maxRejections = 2`)
 */
export class SubmitReviewGate {
  private readonly ranges: readonly ChangedRange[];
  private readonly ledger: EvidenceLedger;
  private readonly maxRejections: number;
  private rejectionCount = 0;
  private batchExclusivityRejections = 0;
  private acceptedSubmission?: ReviewSubmission & { kind: 'final' };
  private retainedFindings: ModelFindingInput[] = [];
  private retainedRiskClosures: RiskClosure[] = [];
  private retainedUnresolvedQuestions: string[] = [];
  private retainedLimitations: string[] = [];

  constructor(options: SubmitReviewGateOptions) {
    this.ranges = options.ranges;
    this.ledger = options.ledger;
    this.maxRejections = options.maxRejections ?? DEFAULT_MAX_SUBMIT_REJECTIONS;
  }

  getRejectionCount(): number {
    return this.rejectionCount;
  }

  getBatchExclusivityRejectionCount(): number {
    return this.batchExclusivityRejections;
  }

  getAcceptedSubmission(): (ReviewSubmission & { kind: 'final' }) | undefined {
    return this.acceptedSubmission;
  }

  getRetainedValidSubmission(): (ReviewSubmission & { kind: 'final' }) | undefined {
    if (this.retainedFindings.length === 0 && this.retainedRiskClosures.length === 0) {
      return undefined;
    }
    const limitations = [...this.retainedLimitations];
    if (!limitations.includes('SUBMIT_VALIDATION_EXHAUSTED_PARTIAL_RETAINED')) {
      limitations.push('SUBMIT_VALIDATION_EXHAUSTED_PARTIAL_RETAINED');
    }
    return {
      kind: 'final',
      findings: [...this.retainedFindings],
      riskClosures: [...this.retainedRiskClosures],
      unresolvedQuestions: [...this.retainedUnresolvedQuestions],
      limitations,
    };
  }

  private retainValidItems(
    validFindings: readonly ModelFindingInput[],
    validRiskClosures: readonly RiskClosure[],
    unresolvedQuestions: readonly string[],
    limitations: readonly string[],
  ): void {
    if (validFindings.length === 0 && validRiskClosures.length === 0) {
      return;
    }
    const existingKeys = new Set(this.retainedFindings.map(findingDedupKey));
    for (const finding of validFindings) {
      const key = findingDedupKey(finding);
      if (!existingKeys.has(key)) {
        existingKeys.add(key);
        this.retainedFindings.push(finding);
      }
    }
    for (const rc of validRiskClosures) {
      const idx = this.retainedRiskClosures.findIndex((item) => item.checkId === rc.checkId);
      if (idx >= 0) {
        this.retainedRiskClosures[idx] = rc;
      } else {
        this.retainedRiskClosures.push(rc);
      }
    }
    for (const q of unresolvedQuestions) {
      if (q.trim().length > 0 && !this.retainedUnresolvedQuestions.includes(q)) {
        this.retainedUnresolvedQuestions.push(q);
      }
    }
    for (const lim of limitations) {
      if (lim.trim().length > 0 && !this.retainedLimitations.includes(lim)) {
        this.retainedLimitations.push(lim);
      }
    }
  }

  evaluate(
    rawInput: unknown,
    options: { batchToolNames?: readonly string[] } = {},
  ): SubmitGateEvaluation {
    if (options.batchToolNames) {
      const batchCheck = checkSubmitBatchExclusivity(options.batchToolNames);
      if (!batchCheck.ok) {
        return this.recordBatchExclusivityRejection(batchCheck.code, batchCheck.message);
      }
    }

    const envelope = SubmitReviewRawInputSchema.safeParse(rawInput);
    if (!envelope.success) {
      return this.recordRejection(
        'INVALID_SUBMISSION_SCHEMA',
        envelope.error.message,
        [...this.retainedFindings],
        [...this.retainedRiskClosures],
        [],
      );
    }

    const itemErrors: SubmitItemError[] = [];
    const validFindings: ModelFindingInput[] = [];
    const validRiskClosures: RiskClosure[] = [];

    // Per-finding schema + EvidenceLedger validation (do NOT discard valid items silently)
    for (let i = 0; i < envelope.data.findings.length; i++) {
      const candidate = envelope.data.findings[i];
      const parsed = ModelFindingInputSchema.safeParse(candidate);
      if (!parsed.success) {
        itemErrors.push({
          section: 'findings',
          index: i,
          code: 'INVALID_FINDING_SCHEMA',
          message: parsed.error.message,
        });
        continue;
      }
      const finding = parsed.data;
      const missingEvidenceIds: string[] = [];
      if (!this.ledger.hasDelivered(finding.locationEvidenceId)) {
        missingEvidenceIds.push(finding.locationEvidenceId);
      }
      for (const supportId of finding.supportEvidenceIds ?? []) {
        if (!this.ledger.hasDelivered(supportId)) {
          missingEvidenceIds.push(supportId);
        }
      }
      if (missingEvidenceIds.length > 0) {
        itemErrors.push({
          section: 'findings',
          index: i,
          code: 'UNDELIVERED_EVIDENCE_ID',
          message: `Finding #${i} references unknown or undelivered evidenceId(s): ${missingEvidenceIds.join(', ')}`,
        });
        continue;
      }
      validFindings.push(finding);
    }

    // Per-riskClosure schema + EvidenceLedger validation
    for (let i = 0; i < (envelope.data.riskClosures ?? []).length; i++) {
      const candidate = envelope.data.riskClosures![i];
      const parsed = RiskClosureSchema.safeParse(candidate);
      if (!parsed.success) {
        itemErrors.push({
          section: 'riskClosures',
          index: i,
          code: 'INVALID_RISK_CLOSURE_SCHEMA',
          message: parsed.error.message,
        });
        continue;
      }
      const missingIds = parsed.data.evidenceIds.filter((id) => !this.ledger.hasDelivered(id));
      if (missingIds.length > 0) {
        itemErrors.push({
          section: 'riskClosures',
          index: i,
          code: 'UNDELIVERED_EVIDENCE_ID',
          message: `RiskClosure #${i} (${parsed.data.checkId}) references undelivered evidenceId(s): ${missingIds.join(', ')}`,
        });
        continue;
      }
      validRiskClosures.push(parsed.data);
    }

    const nonEmptyQuestions = (envelope.data.unresolvedQuestions ?? []).filter((item) => item.trim().length > 0);
    const nonEmptyLimitations = (envelope.data.limitations ?? []).filter((item) => item.trim().length > 0);
    this.retainValidItems(validFindings, validRiskClosures, nonEmptyQuestions, nonEmptyLimitations);

    // Coverage check: all required ranges must be covered OR explicit limitations must be stated
    const uncoveredRequired = this.ranges
      .filter((range) => range.disposition === 'required' && !this.ledger.isRangeCovered(range.id))
      .map((range) => range.id);
    if (uncoveredRequired.length > 0 && nonEmptyLimitations.length === 0) {
      itemErrors.push({
        section: 'coverage',
        code: 'UNCOVERED_REQUIRED_RANGES',
        message: `Required ranges were not inspected and no limitations were declared: ${uncoveredRequired.join(', ')}`,
      });
    }

    if (itemErrors.length > 0) {
      const summaryMessage = itemErrors.map((e) => `[${e.section}${e.index !== undefined ? `#${e.index}` : ''}:${e.code}] ${e.message}`).join('; ');
      return this.recordRejection(
        'SUBMISSION_VALIDATION_FAILED',
        summaryMessage,
        [...this.retainedFindings],
        [...this.retainedRiskClosures],
        itemErrors,
      );
    }

    const accepted: ReviewSubmission & { kind: 'final' } = {
      kind: 'final',
      findings: validFindings,
      riskClosures: validRiskClosures,
      unresolvedQuestions: envelope.data.unresolvedQuestions ?? [],
      limitations: nonEmptyLimitations,
    };
    this.acceptedSubmission = accepted;

    return {
      ok: true,
      retryable: false,
      rejectionCount: this.rejectionCount,
      rejectionsRemaining: Math.max(0, this.maxRejections - this.rejectionCount),
      validFindings,
      validRiskClosures,
      itemErrors: [],
      submission: accepted,
    };
  }

  /**
   * Adapter compatible with `runReviewLoop({ validateSubmission })`.
   */
  validateForRunner(submission: ReviewSubmission): SubmissionValidationResult {
    const result = this.evaluate({ kind: 'final', ...submission });
    if (result.ok) return { ok: true };
    return {
      ok: false,
      code: result.code ?? 'SUBMISSION_VALIDATION_FAILED',
      message: result.message ?? 'Submission rejected by closure gate',
      retryable: result.retryable,
    };
  }

  private recordBatchExclusivityRejection(
    code: 'SUBMIT_MUST_BE_EXCLUSIVE',
    message: string,
  ): SubmitGateEvaluation {
    this.batchExclusivityRejections += 1;
    return {
      ok: false,
      code,
      message,
      retryable: true,
      rejectionCount: this.rejectionCount,
      rejectionsRemaining: Math.max(0, this.maxRejections - this.rejectionCount),
      validFindings: [...this.retainedFindings],
      validRiskClosures: [...this.retainedRiskClosures],
      itemErrors: [],
    };
  }

  private recordRejection(
    code: string,
    message: string,
    validFindings: ModelFindingInput[],
    validRiskClosures: RiskClosure[],
    itemErrors: SubmitItemError[],
  ): SubmitGateEvaluation {
    this.rejectionCount += 1;
    const exhausted = this.rejectionCount > this.maxRejections;
    return {
      ok: false,
      code: exhausted ? 'SUBMIT_REJECTION_LIMIT_EXCEEDED' : code,
      message: exhausted
        ? `Exceeded maximum ${this.maxRejections} submission rejections: ${message}`
        : message,
      retryable: !exhausted,
      rejectionCount: this.rejectionCount,
      rejectionsRemaining: Math.max(0, this.maxRejections - this.rejectionCount),
      validFindings,
      validRiskClosures,
      itemErrors,
    };
  }
}

export interface SubmitReviewToolOptions {
  gate?: SubmitReviewGate;
  maxRejections?: number;
  getCurrentBatchToolNames?: () => readonly string[] | undefined;
}

export function createSubmitReviewTool(
  ctx: ToolRuntimeContext,
  options: SubmitReviewToolOptions = {},
): { tool: ReviewToolDef; gate: SubmitReviewGate } {
  const gate =
    options.gate ??
    new SubmitReviewGate({
      ranges: ctx.ranges,
      ledger: ctx.ledger,
      maxRejections: options.maxRejections,
    });

  const tool = registerWrappedTool(
    {
      name: 'submit_review',
      description:
        'Finalize the review exclusively in its own turn with verified findings, risk closures, unresolved questions, and explicit limitations.',
      parameters: {
        type: 'object',
        properties: {
          kind: { type: 'string', enum: ['final'], description: 'Must be "final"' },
          findings: { type: 'array', description: 'Structured findings backed by delivered evidenceIds' },
          riskClosures: { type: 'array', description: 'Closure statuses for preflight riskChecks' },
          unresolvedQuestions: { type: 'array', items: { type: 'string' } },
          limitations: { type: 'array', items: { type: 'string' } },
        },
        required: ['findings'],
      },
      inputSchema: SubmitReviewRawInputSchema,
      handler: (args) => {
        const batchToolNames = options.getCurrentBatchToolNames?.();
        const evaluated = gate.evaluate(args, { batchToolNames });
        if (!evaluated.ok) {
          return {
            kind: 'error',
            code: evaluated.code ?? 'SUBMISSION_VALIDATION_FAILED',
            message: evaluated.message ?? 'Submission rejected',
            retryable: evaluated.retryable,
            extra: {
              acceptedCount: evaluated.validFindings.length,
              rejectionCount: evaluated.rejectionCount,
              rejectionsRemaining: evaluated.rejectionsRemaining,
              itemErrors: evaluated.itemErrors,
            },
          };
        }
        return {
          kind: 'closure',
          payload: {
            ok: true,
            kind: 'final',
            acceptedFindings: evaluated.validFindings.length,
            acceptedRiskClosures: evaluated.validRiskClosures.length,
          },
        };
      },
    },
    ctx,
  );

  return { tool, gate };
}
