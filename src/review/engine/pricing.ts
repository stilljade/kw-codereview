import { readFileSync } from 'node:fs';
import { z } from 'zod';
import type { RawUsage } from '../../contracts/index.js';

const rates = z.strictObject({
  cache_hit: z.number().nonnegative(), cache_miss: z.number().nonnegative(), output: z.number().nonnegative(),
});
const time = z.string().regex(/^(?:[01]\d|2[0-3]):[0-5]\d$/);
export const PriceTableSchema = z.strictObject({
  version: z.string().min(1), model: z.string().min(1), source: z.url().optional(),
  currency: z.literal('USD'), tokens_per_unit: z.literal(1_000_000), timezone: z.literal('Asia/Shanghai'),
  peak: rates.extend({
    days: z.array(z.enum(['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday'])).min(1),
    exclude_china_public_holidays: z.boolean(),
    windows: z.array(z.strictObject({ start: time, end: time }).refine(w => w.start < w.end)).min(1),
  }),
  off_peak: rates,
  holidays: z.array(z.iso.date()).optional(),
});
export type PriceTable = z.infer<typeof PriceTableSchema>;

export function loadPriceTable(input: string | object = 'config/price-table.json'): PriceTable {
  return PriceTableSchema.parse(typeof input === 'string' ? JSON.parse(readFileSync(input, 'utf8')) : input);
}

export function priceUsage(usage: RawUsage, table: PriceTable, now = new Date()) {
  const local = new Date(+now + 8 * 3_600_000);
  const [day, hour] = [local.toISOString().slice(0, 10), local.toISOString().slice(11, 16)];
  const weekday = local.toLocaleDateString('en-US', { weekday: 'long', timeZone: 'UTC' });
  const peak = table.peak.days.some(d => d === weekday) &&
    (!table.peak.exclude_china_public_holidays || !table.holidays?.includes(day)) &&
    table.peak.windows.some(window => hour >= window.start && hour < window.end);
  const rate = peak ? table.peak : table.off_peak;
  const version = `${table.version}:${peak ? 'peak' : 'off_peak'}`;
  const { promptTokens, cacheHitTokens, cacheMissTokens, completionTokens } = usage;
  const splitKnown = cacheHitTokens !== undefined && cacheMissTokens !== undefined &&
    (promptTokens === undefined || promptTokens === cacheHitTokens + cacheMissTokens);
  const unknownBilling = usage.unknownBilling === true || completionTokens === undefined ||
    (promptTokens === undefined && !splitKnown);
  const costUsd = unknownBilling ? undefined : (
    (splitKnown ? cacheHitTokens! * rate.cache_hit + cacheMissTokens! * rate.cache_miss :
      (promptTokens ?? 0) * rate.cache_miss) + completionTokens! * rate.output
  ) / table.tokens_per_unit;
  return { costUsd, unknownBilling, hasUnreconciledCost: unknownBilling || !splitKnown, version };
}

export function readUpstreamUsage(chunk: unknown): RawUsage | undefined {
  const usage = (chunk as { usage?: Record<string, unknown> } | null)?.usage;
  if (!usage || typeof usage !== 'object') return;
  const token = (key: string) => typeof usage[key] === 'number' &&
    Number.isSafeInteger(usage[key]) && Number(usage[key]) >= 0 ? Number(usage[key]) : undefined;
  return { promptTokens: token('prompt_tokens'), cacheHitTokens: token('prompt_cache_hit_tokens'),
    cacheMissTokens: token('prompt_cache_miss_tokens'), completionTokens: token('completion_tokens') };
}
