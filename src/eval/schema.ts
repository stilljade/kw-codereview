import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { z } from 'zod';

const EVAL_MODULE_DIR = dirname(fileURLToPath(import.meta.url));
export const DEFAULT_EVAL_CASES_DIR = resolve(EVAL_MODULE_DIR, '../../evals/cases');

const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/;
const GIT_83_SHORTNAME_RE = /^git~\d+$/i;

/**
 * 大小写不敏感与跨文件系统安全的仓库相对路径校验：
 * - 拒绝空串、根路径、Windows 盘符前缀、ASCII 控制字符；
 * - 逐段拒绝空段、`.`、`..`、以空白或 `.` 结尾的段（防 Windows NTFS 归一化绕过）、`:`；
 * - 大小写不敏感拒绝 `.git`（如 `.GiT`、`.GIT`）以及 Windows 8.3 短名（`GIT~1` 等）。
 */
export function isSafeRepoRelativePath(p: string): boolean {
  if (!p || p.startsWith('/') || p.startsWith('\\') || CONTROL_CHAR_RE.test(p) || /^[A-Za-z]:/.test(p)) {
    return false;
  }
  const segments = p.split(/[/\\]/);
  if (segments.length === 0) return false;
  for (const seg of segments) {
    if (seg.length === 0) return false;
    if (seg === '.' || seg === '..') return false;
    if (/[\s.]$/.test(seg)) return false;
    if (seg.includes(':')) return false;
    if (seg.toLowerCase() === '.git') return false;
    if (GIT_83_SHORTNAME_RE.test(seg)) return false;
  }
  return true;
}

export const EvalRelativePathSchema = z
  .string()
  .min(1)
  .refine(isSafeRepoRelativePath, 'Eval file path must be a safe repository-relative path without .git segments');

export const EvalFileMapSchema = z.record(EvalRelativePathSchema, z.string());

export const EvalSeveritySchema = z.enum(['P0', 'P1', 'P2']);

const BaseEvalCaseFields = {
  id: z.string().regex(/^[a-z0-9][a-z0-9_-]{1,95}$/, 'Invalid eval case id'),
  title: z.string().min(1),
  category: z.string().min(1),
  description: z.string().min(1),
  filesBase: EvalFileMapSchema,
  filesHead: EvalFileMapSchema,
};

export const TruePositiveEvalCaseSchema = z.strictObject({
  ...BaseEvalCaseFields,
  expectation: z.literal('true_positive'),
  expectedPath: EvalRelativePathSchema,
  minSeverity: EvalSeveritySchema,
  expectedKeywords: z.array(z.string().min(1)).min(1),
});

export const FalsePositiveTrapEvalCaseSchema = z.strictObject({
  ...BaseEvalCaseFields,
  expectation: z.literal('false_positive_trap'),
  trapReason: z.string().min(1),
});

export const EvalCaseSchema = z.discriminatedUnion('expectation', [
  TruePositiveEvalCaseSchema,
  FalsePositiveTrapEvalCaseSchema,
]);

export type EvalSeverity = z.infer<typeof EvalSeveritySchema>;
export type TruePositiveEvalCase = z.infer<typeof TruePositiveEvalCaseSchema>;
export type FalsePositiveTrapEvalCase = z.infer<typeof FalsePositiveTrapEvalCaseSchema>;
export type EvalCase = z.infer<typeof EvalCaseSchema>;

function parseCaseFilter(caseFilter?: string | readonly string[]): string[] {
  if (!caseFilter) return [];
  const rawItems = typeof caseFilter === 'string' ? caseFilter.split(',') : caseFilter;
  const ids: string[] = [];
  for (const item of rawItems) {
    for (const part of item.split(',')) {
      const trimmed = part.trim();
      if (trimmed.length > 0 && !ids.includes(trimmed)) {
        ids.push(trimmed);
      }
    }
  }
  return ids;
}

/**
 * 加载并校验黄金评测集 JSON 用例（默认从包根 `evals/cases` 加载，确保任意工作目录下均可运行）。
 * 支持逗号分隔的 `caseFilter` 过滤，若包含未知用例 ID 则立即抛出清晰错误。
 */
export function loadEvalCases(
  casesDir?: string,
  caseFilter?: string | readonly string[],
): EvalCase[] {
  const targetDir = casesDir?.trim() ? resolve(casesDir.trim()) : DEFAULT_EVAL_CASES_DIR;
  if (!existsSync(targetDir)) {
    throw new Error(`评测用例目录不存在: ${targetDir}`);
  }

  const jsonFiles = readdirSync(targetDir)
    .filter((name) => name.endsWith('.json'))
    .sort((a, b) => a.localeCompare(b));

  if (jsonFiles.length === 0) {
    throw new Error(`评测用例目录中未找到任何 .json 用例文件: ${targetDir}`);
  }

  const cases: EvalCase[] = [];
  const seenIds = new Set<string>();

  for (const fileName of jsonFiles) {
    const filePath = join(targetDir, fileName);
    let rawJson: unknown;
    try {
      rawJson = JSON.parse(readFileSync(filePath, 'utf8'));
    } catch (error) {
      throw new Error(
        `解析评测用例 JSON 失败 (${fileName}): ${error instanceof Error ? error.message : String(error)}`,
      );
    }
    const parsed = EvalCaseSchema.safeParse(rawJson);
    if (!parsed.success) {
      throw new Error(`评测用例 Schema 校验未通过 (${fileName}): ${parsed.error.message}`);
    }
    if (seenIds.has(parsed.data.id)) {
      throw new Error(`检测到重复的评测用例 ID "${parsed.data.id}" (${fileName})`);
    }
    seenIds.add(parsed.data.id);
    cases.push(parsed.data);
  }

  const filterIds = parseCaseFilter(caseFilter);
  if (filterIds.length === 0) {
    return cases;
  }

  const unknownIds = filterIds.filter((id) => !seenIds.has(id));
  if (unknownIds.length > 0) {
    const available = [...seenIds].join(', ');
    throw new Error(`未知的评测用例 ID: ${unknownIds.join(', ')}（可用 ID: ${available}）`);
  }

  const byId = new Map(cases.map((c) => [c.id, c]));
  return filterIds.map((id) => byId.get(id)!);
}
