export class SanitizationBlockedError extends Error {
  constructor(readonly reason: string) {
    super(`Outbound sanitization blocked: ${reason}`);
    this.name = 'SanitizationBlockedError';
  }
}

type Audit = (event: 'QUICK_ACTION_SANITIZED' | 'SANITIZATION_BLOCKED', reason: string) => void;
interface Limits {
  maxFieldBytes?: number;
  maxBytes?: number;
  audit?: Audit;
}

const secrets = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/gi,
  /\b(?:sk-|glpat-)[\w-]+/gi,
  /\bBearer[ \t]+[\w.~+/=-]+/gi,
  /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis(?:s)?|mariadb|mssql|amqp(?:s)?):\/\/[^\s<>"`]+/gi,
  /\b(?:api[_-]?key|secret|token|password)\s*[:=]\s*["']?[\w+./=-]{20,}/gi,
];
const quickAction = /^(\s*(?:>\s*)*)\/(?=[a-z][a-z0-9_-]*(?:\s|$))/i;
const groupMention = /@(?:all\b|所有人|[\w.-]+\/[\w./-]+)/gi;
const groupAt = /<at\b[^>]*\b(?:id|user_id)\s*=\s*(?:"all"|'all'|all(?=[\s>]))[^>]*>(?:[^<]*<\/at\s*>)?/gi;
const username = /^[a-zA-Z0-9._-]+$/;
export const FEISHU_OPEN_ID = /^ou_[A-Za-z0-9_]+$/;

export function truncateUtf8(text: string, maxBytes: number): string {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 0) throw new RangeError('Invalid UTF-8 byte limit');
  if (Buffer.byteLength(text) <= maxBytes) return text;
  let bytes = 0;
  let end = 0;
  for (const char of text) {
    bytes += Buffer.byteLength(char);
    if (bytes > maxBytes) break;
    end += char.length;
  }
  return text.slice(0, end);
}

function redact(text: string): string {
  for (const pattern of secrets) text = text.replace(pattern, '[REDACTED_SECRET]');
  return text;
}

function preclean(text: string, maxBytes: number): string {
  return truncateUtf8(redact(redact(text.normalize('NFKC'))
    .replace(/\r\n?|[\u0085\u2028\u2029]/g, '\n')
    .replace(/[\p{Cf}\u0000-\u0008\u000B\u000C\u000E-\u001F]/gu, '')
    .replace(/<!--[^]*?(?:-->|$)|<\/?[a-z!][^>]*(?:>|$)/gi, ''))
    .replace(/&(?:#x[\da-f]+|#\d+|[a-z][\da-z]+);?/gi, '＆')
    .replace(/!?\[([^\]\n]*)\]\([^\n]*?\)|!?\[([^\]\n]*)\]\[[^\]\n]*\]/g,
      (_match, inline: string | undefined, reference: string | undefined) => inline ?? reference ?? '')
    .replace(/(?:[a-z][a-z\d+.-]*:\/\/|\/\/|(?:javascript|data|mailto):|\bwww\.)[^\s<>]+/gi, '[link removed]')
    .replace(/@(?:[\p{L}\p{N}_.-]+(?:\/[\p{L}\p{N}_.-]+)*)?/gu, '')
    .replace(/`{3,}|~{3,}/g, 'ˋˋ')
    .replace(/</g, '‹')
    .replace(/\[/g, '［').replace(/\]/g, '］')
    .replace(/［REDACTED_SECRET］/g, '[REDACTED_SECRET]'), maxBytes);
}

function block(limits: Limits, reason: string): never {
  limits.audit?.('SANITIZATION_BLOCKED', reason);
  throw new SanitizationBlockedError(reason);
}

function finish(rendered: string, limits: Limits, verify: (text: string) => boolean): string {
  let changed = false;
  const outbound = rendered.replace(groupAt, '[at-blocked]').replace(groupMention, '[at-blocked]')
    .split('\n').map(line => line.replace(quickAction, (_match, prefix: string) => {
      changed = true;
      return `${prefix}\\/`;
    })).join('\n');
  if (changed) limits.audit?.('QUICK_ACTION_SANITIZED', 'escaped_line_command');
  // Verify the exact rendered bytes. Never clean or truncate after this point.
  if (Buffer.byteLength(outbound) > (limits.maxBytes ?? 24_000)) block(limits, 'byte_limit');
  const visible = outbound.replace(/^[ \t>]*\\\//gm, '');
  if (outbound.split('\n').some(line => quickAction.test(line)) ||
    outbound !== redact(outbound) || visible !== redact(visible) || !verify(outbound)) {
    block(limits, 'final_scan');
  }
  return outbound;
}

interface SummaryOptions extends Limits {
  highestSeverity?: 'P0' | 'P1' | 'P2' | 'NONE' | 'UNKNOWN';
  mrAuthorUsername?: string;
  headCommitAuthorUsername?: string;
}

export function sanitizeGitLabSummary(text: string, options: SummaryOptions = {}): string {
  const mentions = options.highestSeverity === 'P0' || options.highestSeverity === 'P1'
    ? [...new Map([options.mrAuthorUsername, options.headCommitAuthorUsername]
      .filter((value): value is string => !!value && username.test(value) && value.toLowerCase() !== 'all')
      .reverse().map(value => [value.toLowerCase(), value])).values()].reverse()
    : [];
  const prefix = mentions.length ? `${mentions.map(name => `@${name}`).join(' ')}\n\n` : '';
  const body = preclean(text, options.maxFieldBytes ?? 16_000);
  return finish(prefix + body, options, value => value.startsWith(prefix) && !value.slice(prefix.length).includes('@'));
}

export function sanitizeGitLabInline(text: string, limits: Limits = {}): string {
  return finish(preclean(text, limits.maxFieldBytes ?? 8_000), limits, value => !value.includes('@'));
}

export interface FeishuCardOptions extends Limits {
  messageType?: 'interactive' | 'text' | 'post';
  mentions?: { openId: string; name?: string }[];
  allowedOpenIds?: readonly string[];
  links?: { label: string; url: string }[];
}

function controlledLink(link: NonNullable<FeishuCardOptions['links']>[number], options: FeishuCardOptions): string {
  let url: URL;
  try {
    url = new URL(link.url);
  } catch {
    return block(options, 'invalid_link');
  }
  if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password ||
    /[\s()<>"'@\\]/.test(link.url) || url.search) block(options, 'invalid_link');
  return `[${preclean(link.label, 160)}](${url.href})`;
}

export function sanitizeFeishuCard(text: string, options: FeishuCardOptions = {}): string {
  const whitelist = new Set(options.allowedOpenIds ?? []);
  const tags = new Set<string>();
  for (const { openId, name } of options.mentions ?? []) {
    if (!FEISHU_OPEN_ID.test(openId) || !whitelist.has(openId)) block(options, 'invalid_mention');
    const label = preclean(name ?? '', 128).replace(/\n/g, ' ');
    tags.add(options.messageType === 'text' || options.messageType === 'post'
      ? `<at user_id="${openId}">${label}</at>` : `<at id=${openId}></at>`);
  }
  const links = (options.links ?? []).map(link => controlledLink(link, options));
  const rendered = [preclean(text, options.maxFieldBytes ?? 8_000), ...links, [...tags].join(' ')]
    .filter(Boolean).join('\n');
  return finish(rendered, options, value => {
    const found = value.match(/<at\b[^>]*>[^<]*<\/at>/gi) ?? [];
    const stripped = value.replace(/<at\b[^>]*>[^<]*<\/at>/gi, '');
    return found.length === tags.size && found.every(tag => tags.has(tag)) &&
      !/<\/?at\b|@(?:all\b|所有人)/i.test(stripped);
  });
}
