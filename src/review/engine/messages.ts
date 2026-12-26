export interface ToolCall {
  id: string;
  type: 'function';
  function: { name: string; arguments: string };
}
export interface ReviewMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content?: string | null;
  reasoning_content?: string | null;
  tool_calls?: ToolCall[];
  tool_call_id?: string;
  name?: string;
}
export interface ReviewTool {
  type: 'function';
  function: { name: string; description?: string; parameters?: Record<string, unknown>; strict?: boolean | null };
}

export function canonicalizeAndEstimateMessages(messages: readonly ReviewMessage[], tools: readonly ReviewTool[] = []) {
  const filtered = messages.filter(message => message.role !== 'assistant' || !!message.content?.trim() ||
    (message.tool_calls?.length && message.tool_calls.every(call =>
      call?.type === 'function' && !!call.id && !!call.function?.name && typeof call.function.arguments === 'string')));
  const tokens = Math.ceil(Buffer.byteLength(JSON.stringify({ messages: filtered, tools })) / 3) + 4 * filtered.length;
  return { messages: filtered, estimatedTokens: tokens, protocolRepairCount: messages.length - filtered.length };
}

export function stripPriorTurnReasoningContent(messages: readonly ReviewMessage[]): ReviewMessage[] {
  const lastUser = messages.map(message => message.role).lastIndexOf('user');
  return messages.map((message, index) => {
    if (message.role !== 'assistant' || (lastUser >= 0 && index > lastUser)) return message;
    const { reasoning_content: _reasoning, ...rest } = message;
    return rest;
  });
}
