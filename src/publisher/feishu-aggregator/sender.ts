import { createHmac } from 'node:crypto';

export type SendResult = {
  status: 'SENT' | 'RETRY_WAIT' | 'AMBIGUOUS' | 'FAILED_FINAL';
  reason: string;
  httpRequests: number;
  retryAfterMs?: number;
};

export interface SenderOptions {
  fetch?: typeof fetch;
  timeoutMs?: number;
  maxRetries?: number;
}

export function feishuSignature(timestamp: string, secret: string): string {
  return createHmac('sha256', `${timestamp}\n${secret}`).digest('base64');
}

const connectFailures = new Set(['ENOTFOUND', 'EAI_AGAIN', 'ECONNREFUSED',
  'ENETUNREACH', 'EHOSTUNREACH', 'UND_ERR_CONNECT_TIMEOUT']);

function isConnectFailure(error: unknown): boolean {
  if (!(error instanceof Error)) return false;
  if (error instanceof AggregateError) return error.errors.length > 0 && error.errors.every(isConnectFailure);
  const code = (error as NodeJS.ErrnoException).code;
  return code ? connectFailures.has(code) : isConnectFailure(error.cause);
}

export async function sendFeishu(
  target: { webhookUrl: string; secret: string },
  body: { msg_type: 'interactive'; card: object },
  attempt: { retryCount: number; now?: Date },
  options: SenderOptions = {},
): Promise<SendResult> {
  const now = attempt.now ?? new Date();
  const timestamp = Math.floor(+now / 1000).toString();
  const retry = (reason: string, minimum = 0, httpRequests = 1): SendResult => attempt.retryCount >= (options.maxRetries ?? 3)
    ? { status: 'FAILED_FINAL', reason: 'retry_exhausted', httpRequests }
    : { status: 'RETRY_WAIT', reason, httpRequests,
      retryAfterMs: Math.max(minimum, Math.min(60_000, 1_000 * 2 ** attempt.retryCount)) };
  const ambiguous = (reason: string): SendResult => ({ status: 'AMBIGUOUS', reason, httpRequests: 1 });
  try {
    const response = await (options.fetch ?? fetch)(target.webhookUrl, {
      method: 'POST', redirect: 'error', headers: { 'content-type': 'application/json' },
      signal: AbortSignal.timeout(options.timeoutMs ?? 10_000),
      body: JSON.stringify({ ...body, timestamp, sign: feishuSignature(timestamp, target.secret) }),
    });
    if (!response.ok) {
      void response.body?.cancel().catch(() => undefined);
      if (response.status === 429) {
        const header = response.headers.get('retry-after') ?? '0';
        const seconds = Number(header);
        const delay = Number.isFinite(seconds) ? seconds * 1_000 : Date.parse(header) - +now;
        return retry('http_429', Number.isFinite(delay) ? Math.max(0, delay) : 0);
      }
      if (response.status >= 500) return ambiguous(`http_${response.status}`);
      return { status: 'FAILED_FINAL', reason: `http_${response.status}`, httpRequests: 1 };
    }
    const reply = await response.json() as { code?: unknown; StatusCode?: unknown } | null;
    const code = reply?.code ?? reply?.StatusCode;
    if (code === 0) return { status: 'SENT', reason: 'accepted', httpRequests: 1 };
    if (typeof code === 'number') return { status: 'FAILED_FINAL', reason: 'platform_rejected', httpRequests: 1 };
    return ambiguous('unrecognized_response');
  } catch (error) {
    return isConnectFailure(error) ? retry('connect_failure', 0, 0) : ambiguous('response_unknown');
  }
}
