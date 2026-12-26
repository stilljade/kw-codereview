import type { z } from 'zod';
import { ModelFindingInputSchema, RiskClosureSchema } from '../../contracts/index.js';
import { z as validator } from 'zod';

export function normalizeToolSchema<T>(schema: T): T {
  const clone = structuredClone(schema);
  const seen = new WeakSet<object>();
  function visit(node: unknown) {
    if (!node || typeof node !== 'object' || seen.has(node)) return;
    seen.add(node);
    if (Array.isArray(node)) {
      node.forEach(visit);
      return;
    }
    const record = node as Record<string, unknown>;
    if (record.type === 'object' || (Array.isArray(record.type) && record.type.includes('object'))) {
      record.properties ??= {};
      record.required ??= [];
    }
    Object.values(record).forEach(visit);
  }
  visit(clone);
  return clone;
}

export const ReviewSubmissionSchema = validator.strictObject({
  kind: validator.literal('final').optional(),
  findings: validator.array(ModelFindingInputSchema),
  riskClosures: validator.array(RiskClosureSchema).optional(),
  unresolvedQuestions: validator.array(validator.string()).optional(),
  limitations: validator.array(validator.string()).optional(),
});
export type ReviewSubmission = z.infer<typeof ReviewSubmissionSchema>;
