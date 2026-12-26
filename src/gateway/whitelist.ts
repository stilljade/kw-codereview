import { z } from 'zod';
import type { ReviewMessage, ReviewTool } from '../review/engine/messages.js';

export const TOOL_NAMES = ['get_diff', 'read_code', 'search_code', 'submit_review'] as const;
const name = z.enum(TOOL_NAMES);
const call = z.strictObject({ id: z.string().min(1), type: z.literal('function'),
  function: z.strictObject({ name, arguments: z.string() }) });
const message = z.discriminatedUnion('role', [
  z.strictObject({ role: z.literal('system'), content: z.string(), name: z.string().optional() }),
  z.strictObject({ role: z.literal('user'), content: z.string(), name: z.string().optional() }),
  z.strictObject({ role: z.literal('assistant'), content: z.string().nullable().optional(), name: z.string().optional(),
    reasoning_content: z.string().nullable().optional(), tool_calls: z.array(call).optional() }),
  z.strictObject({ role: z.literal('tool'), content: z.string(), tool_call_id: z.string().min(1) }),
]);
const choice = z.strictObject({ type: z.literal('function'), function: z.strictObject({ name }) });
const schema = z.strictObject({
  model: z.string(), messages: z.array(message).min(1), stream: z.literal(true).optional(),
  tools: z.array(z.strictObject({ type: z.literal('function'), function: z.strictObject({
    name, description: z.string().optional(), parameters: z.record(z.string(), z.json()).optional(),
    strict: z.boolean().nullable().optional(),
  }) })).max(4).optional(),
  tool_choice: z.union([z.enum(['none', 'auto', 'required']), choice]).optional(),
  max_tokens: z.number().int().positive().optional(),
  reasoning_effort: z.enum(['low', 'medium', 'high', 'max']).optional(),
  thinking: z.strictObject({ type: z.enum(['enabled', 'disabled']) }).optional(),
});

export interface ChatRequest {
  model: string; messages: ReviewMessage[]; tools?: ReviewTool[]; stream: true;
  tool_choice?: z.infer<typeof schema>['tool_choice']; max_tokens?: number;
  reasoning_effort?: z.infer<typeof schema>['reasoning_effort']; thinking?: z.infer<typeof schema>['thinking'];
}

export function reconstructChatRequest(input: unknown, model = 'deepseek-flash'): ChatRequest | undefined {
  const parsed = schema.safeParse(input);
  if (!parsed.success || parsed.data.model !== model) return;
  const { messages, tools, tool_choice, max_tokens, reasoning_effort, thinking } = parsed.data;
  if (tools && new Set(tools.map(tool => tool.function.name)).size !== tools.length) return;
  if (typeof tool_choice === 'object' && !tools?.some(tool => tool.function.name === tool_choice.function.name)) return;
  return { model, messages, tools, tool_choice, stream: true, max_tokens, reasoning_effort, thinking };
}
