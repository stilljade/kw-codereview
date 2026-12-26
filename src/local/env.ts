import { existsSync, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  loadPriceTable,
  PriceTableSchema,
  type PriceTable,
} from '../review/engine/pricing.js';

const LOCAL_DIR = dirname(fileURLToPath(import.meta.url));
export const LOCAL_PACKAGE_ROOT = resolve(LOCAL_DIR, '../..');

export type EnvSourceLayerName = 'explicit' | 'env_file' | 'home_env';

export interface EnvSourceLayer {
  name: EnvSourceLayerName;
  sourcePath?: string;
  values: NodeJS.ProcessEnv;
}

export type LocalProviderGroup = 'kw' | 'deepseek' | 'openai';

export interface LoadLocalEnvOptions {
  env?: NodeJS.ProcessEnv;
  envFile?: string;
  homeDir?: string;
}

export interface LoadedLocalEnvResult {
  env: NodeJS.ProcessEnv;
  loadedFiles: string[];
  warnings: string[];
  layers: EnvSourceLayer[];
}

export interface LocalProviderInput {
  baseUrl?: string;
  model?: string;
}

export interface ResolvedLocalProviderConfig {
  apiKey: string;
  apiKeyEnvName: 'KW_API_KEY' | 'DEEPSEEK_API_KEY' | 'OPENAI_API_KEY';
  providerGroup: LocalProviderGroup;
  baseUrl: string;
  model: string;
}

export interface ResolvedLocalPriceTable {
  priceTable: PriceTable;
  isEstimatedPrice: boolean;
  pricingNote?: string;
}

const ENV_KEY_VALUE_PATTERN = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$/;

function unescapeDoubleQuoted(raw: string): string {
  let result = '';
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i]!;
    if (ch !== '\\' || i + 1 >= raw.length) {
      result += ch;
      continue;
    }
    const next = raw[i + 1]!;
    switch (next) {
      case 'n':
        result += '\n';
        break;
      case 'r':
        result += '\r';
        break;
      case 't':
        result += '\t';
        break;
      case '"':
        result += '"';
        break;
      case '\\':
        result += '\\';
        break;
      case '$':
        result += '$';
        break;
      default:
        result += next;
        break;
    }
    i += 1;
  }
  return result;
}

function parseEnvValue(rawRight: string, lineNo: number, filePath: string): string {
  const trimmedStart = rawRight.trimStart();
  if (trimmedStart.length === 0) return '';

  if (trimmedStart.startsWith("'")) {
    const closeIdx = trimmedStart.indexOf("'", 1);
    if (closeIdx < 0) {
      throw new Error(`环境文件 ${filePath} 第 ${lineNo} 行单引号未闭合`);
    }
    const trailing = trimmedStart.slice(closeIdx + 1).trim();
    if (trailing.length > 0 && !trailing.startsWith('#')) {
      throw new Error(`环境文件 ${filePath} 第 ${lineNo} 行单引号后存在非法字符`);
    }
    return trimmedStart.slice(1, closeIdx);
  }

  if (trimmedStart.startsWith('"')) {
    let i = 1;
    let closedAt = -1;
    while (i < trimmedStart.length) {
      const ch = trimmedStart[i]!;
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === '"') {
        closedAt = i;
        break;
      }
      i += 1;
    }
    if (closedAt < 0) {
      throw new Error(`环境文件 ${filePath} 第 ${lineNo} 行双引号未闭合`);
    }
    const trailing = trimmedStart.slice(closedAt + 1).trim();
    if (trailing.length > 0 && !trailing.startsWith('#')) {
      throw new Error(`环境文件 ${filePath} 第 ${lineNo} 行双引号后存在非法字符`);
    }
    return unescapeDoubleQuoted(trimmedStart.slice(1, closedAt));
  }

  // 未加引号时支持行尾空白后跟随 `#` 注释
  let commentIdx = -1;
  for (let i = 0; i < trimmedStart.length; i += 1) {
    if (trimmedStart[i] === '#' && (i === 0 || /\s/.test(trimmedStart[i - 1]!))) {
      commentIdx = i;
      break;
    }
  }
  const valuePart = commentIdx >= 0 ? trimmedStart.slice(0, commentIdx) : trimmedStart;
  return valuePart.trim();
}

export function parseDotEnvContent(content: string, filePath = '.kwcr.env'): Record<string, string> {
  const parsed: Record<string, string> = {};
  const lines = content.split(/\r?\n/);
  for (let idx = 0; idx < lines.length; idx += 1) {
    const rawLine = lines[idx]!;
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const match = ENV_KEY_VALUE_PATTERN.exec(rawLine);
    if (!match) continue;
    const key = match[1]!;
    const value = parseEnvValue(match[2] ?? '', idx + 1, filePath);
    parsed[key] = value;
  }
  return parsed;
}

function hasNonEmptyEnvValue(env: NodeJS.ProcessEnv, key: string): boolean {
  const val = env[key];
  return typeof val === 'string' && val.trim().length > 0;
}

function checkEnvFilePermissions(filePath: string, warnings: string[]): void {
  if (process.platform === 'win32') return;
  try {
    const st = statSync(filePath);
    if ((st.mode & 0o077) !== 0) {
      warnings.push(
        `环境文件 ${filePath} 权限过宽（对用户组或其他人可读），建议执行 chmod 600 "${filePath}" 收紧权限。`,
      );
    }
  } catch {
    // 忽略 stat 异常，后续读取会处理真实错误
  }
}

/**
 * 按需加载 `--env-file` 与 `<homeDir>/.kwcr.env`：
 * - 显式传入 `envFile` 但文件不存在时直接抛清晰错误；
 * - 默认 `<homeDir>/.kwcr.env` 存在才读取；
 * - 绝不覆盖 `env` 中已有的非空环境变量（优先级：显式 env > envFile > ~/.kwcr.env）。
 */
export function loadLocalEnvDefaults(options: LoadLocalEnvOptions = {}): LoadedLocalEnvResult {
  const explicitEnv: NodeJS.ProcessEnv = { ...(options.env ?? process.env) };
  const merged: NodeJS.ProcessEnv = { ...explicitEnv };
  const loadedFiles: string[] = [];
  const warnings: string[] = [];
  const layers: EnvSourceLayer[] = [
    {
      name: 'explicit',
      values: explicitEnv,
    },
  ];
  const resolvedHome = resolve(options.homeDir ?? homedir());
  const defaultHomeEnvFile = join(resolvedHome, '.kwcr.env');

  const candidateFiles: Array<{ path: string; layerName: 'env_file' | 'home_env' }> = [];
  if (options.envFile !== undefined) {
    const trimmed = options.envFile.trim();
    if (!trimmed) {
      throw new Error('--env-file 参数不能为空路径');
    }
    const resolvedExplicit = resolve(trimmed);
    if (!existsSync(resolvedExplicit)) {
      throw new Error(`指定的环境文件不存在: ${options.envFile}`);
    }
    candidateFiles.push({ path: resolvedExplicit, layerName: 'env_file' });
  }

  if (
    existsSync(defaultHomeEnvFile) &&
    !candidateFiles.some((item) => item.path === defaultHomeEnvFile)
  ) {
    candidateFiles.push({ path: defaultHomeEnvFile, layerName: 'home_env' });
  }

  for (const candidate of candidateFiles) {
    checkEnvFilePermissions(candidate.path, warnings);
    const content = readFileSync(candidate.path, 'utf8');
    const entries = parseDotEnvContent(content, candidate.path);
    loadedFiles.push(candidate.path);
    layers.push({
      name: candidate.layerName,
      sourcePath: candidate.path,
      values: { ...entries },
    });
    for (const [key, value] of Object.entries(entries)) {
      if (!hasNonEmptyEnvValue(merged, key)) {
        merged[key] = value;
      }
    }
  }

  return {
    env: merged,
    loadedFiles,
    warnings,
    layers,
  };
}

/**
 * 脱敏 URL 用于异常提示，彻底剥离内嵌用户名、密码、查询参数与锚点，防止明文凭据回显。
 */
export function sanitizeUrlForError(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  try {
    const u = new URL(trimmed);
    if (u.host) {
      return `${u.protocol}//${u.host}${u.pathname}`;
    }
    return `${u.protocol}[REDACTED]`;
  } catch {
    return '[REDACTED]';
  }
}

function validateAndNormalizeBaseUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  const safeUrl = sanitizeUrlForError(rawUrl);
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`无效的模型 Base URL: "${safeUrl}"（示例：https://api.deepseek.com）`);
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`模型 Base URL 协议不受支持（仅允许 https: 或本地回环 http:）: "${safeUrl}"`);
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error(
      `模型 Base URL 安全校验未通过（禁止包含内嵌用户名/密码、查询参数 ? 或锚点 #）: "${safeUrl}"`,
    );
  }
  const isLoopback = ['127.0.0.1', 'localhost', '[::1]'].includes(parsed.hostname);
  if (parsed.protocol === 'http:' && !isLoopback) {
    throw new Error(
      `模型 Base URL 安全校验未通过：http:// 仅允许本地回环地址（127.0.0.1 / localhost / [::1]），远程服务请使用 https://（当前: "${safeUrl}"）`,
    );
  }

  const normalized = trimmed.replace(/\/+$/, '');
  // 与 startGateway 的 `${baseUrl}/chat/completions` 构造对齐二次校验
  const upstream = new URL(`${normalized}/chat/completions`);
  if (upstream.username || upstream.password || upstream.search || upstream.hash) {
    throw new Error(`模型 Base URL 格式不合法: "${safeUrl}"`);
  }
  return normalized;
}

const KEY_CANDIDATES: ReadonlyArray<{
  envName: ResolvedLocalProviderConfig['apiKeyEnvName'];
  group: LocalProviderGroup;
}> = [
  { envName: 'KW_API_KEY', group: 'kw' },
  { envName: 'DEEPSEEK_API_KEY', group: 'deepseek' },
  { envName: 'OPENAI_API_KEY', group: 'openai' },
];

const PROVIDER_GROUP_DEFAULTS: Readonly<
  Record<
    LocalProviderGroup,
    {
      baseUrlEnv: 'KW_BASE_URL' | 'DEEPSEEK_BASE_URL' | 'OPENAI_BASE_URL';
      defaultBaseUrl: string;
      modelEnv: 'KW_MODEL' | 'DEEPSEEK_MODEL' | 'OPENAI_MODEL';
      defaultModel: string;
    }
  >
> = {
  kw: {
    baseUrlEnv: 'KW_BASE_URL',
    defaultBaseUrl: 'https://api.deepseek.com',
    modelEnv: 'KW_MODEL',
    defaultModel: 'deepseek-chat',
  },
  deepseek: {
    baseUrlEnv: 'DEEPSEEK_BASE_URL',
    defaultBaseUrl: 'https://api.deepseek.com',
    modelEnv: 'DEEPSEEK_MODEL',
    defaultModel: 'deepseek-chat',
  },
  openai: {
    baseUrlEnv: 'OPENAI_BASE_URL',
    defaultBaseUrl: 'https://api.openai.com/v1',
    modelEnv: 'OPENAI_MODEL',
    defaultModel: 'gpt-4o-mini',
  },
};

function isLoadedLocalEnvResult(
  source: LoadedLocalEnvResult | NodeJS.ProcessEnv,
): source is LoadedLocalEnvResult {
  return (
    typeof source === 'object' &&
    source !== null &&
    Array.isArray((source as LoadedLocalEnvResult).layers) &&
    typeof (source as LoadedLocalEnvResult).env === 'object'
  );
}

function lookupLayerValue(
  layers: readonly EnvSourceLayer[],
  varName: string,
): string | undefined {
  for (const layer of layers) {
    const val = layer.values[varName]?.trim();
    if (val) return val;
  }
  return undefined;
}

/**
 * 解析本地审查的模型凭据、Base URL 与模型名称：
 * - 先按来源层级（`explicit` → `env_file` → `home_env`）优先，同层内按 `KW_API_KEY` → `DEEPSEEK_API_KEY` → `OPENAI_API_KEY` 锁定供应商组；
 * - 锁定 `providerGroup` 后仅读取同组 Base URL / Model 变量与同厂商安全默认值，严禁跨供应商混配。
 */
export function resolveLocalProviderConfig(
  opts: LocalProviderInput,
  source: LoadedLocalEnvResult | NodeJS.ProcessEnv,
): ResolvedLocalProviderConfig {
  const layers: readonly EnvSourceLayer[] = isLoadedLocalEnvResult(source)
    ? source.layers
    : [{ name: 'explicit', values: source }];

  let apiKey = '';
  let apiKeyEnvName: ResolvedLocalProviderConfig['apiKeyEnvName'] = 'DEEPSEEK_API_KEY';
  let providerGroup: LocalProviderGroup = 'deepseek';

  outer: for (const layer of layers) {
    for (const candidate of KEY_CANDIDATES) {
      const val = layer.values[candidate.envName]?.trim();
      if (val) {
        apiKey = val;
        apiKeyEnvName = candidate.envName;
        providerGroup = candidate.group;
        break outer;
      }
    }
  }

  if (!apiKey) {
    throw new Error(
      [
        '未检测到模型 API Key（按来源层级与优先级查找 KW_API_KEY → DEEPSEEK_API_KEY → OPENAI_API_KEY）。',
        '请通过环境变量或 ~/.kwcr.env 配置（严禁在命令行参数中明文传 Key）：',
        '  方式 1：export DEEPSEEK_API_KEY="sk-..."',
        '  方式 2：echo \'DEEPSEEK_API_KEY="sk-..."\' >> ~/.kwcr.env && chmod 600 ~/.kwcr.env',
      ].join('\n'),
    );
  }

  const groupSpec = PROVIDER_GROUP_DEFAULTS[providerGroup];

  const rawBaseUrl =
    opts.baseUrl?.trim() ||
    lookupLayerValue(layers, groupSpec.baseUrlEnv) ||
    groupSpec.defaultBaseUrl;
  const baseUrl = validateAndNormalizeBaseUrl(rawBaseUrl);

  const model =
    opts.model?.trim() ||
    lookupLayerValue(layers, groupSpec.modelEnv) ||
    groupSpec.defaultModel;

  return {
    apiKey,
    apiKeyEnvName,
    providerGroup,
    baseUrl,
    model,
  };
}

const PEAK_DAYS: PriceTable['peak']['days'] = [
  'Monday',
  'Tuesday',
  'Wednesday',
  'Thursday',
  'Friday',
];

const STANDARD_PEAK_WINDOWS: PriceTable['peak']['windows'] = [
  { start: '09:00', end: '12:00' },
  { start: '14:00', end: '18:00' },
];

/**
 * 解析与目标 `model` 严格对齐的价格表，避免自定义模型触发 `gateway_pricing_model_mismatch`。
 */
export function resolveLocalPriceTable(
  model: string,
  explicitPriceTablePath?: string,
): ResolvedLocalPriceTable {
  const trimmedExplicit = explicitPriceTablePath?.trim();
  if (trimmedExplicit) {
    const priceTable = loadPriceTable(resolve(trimmedExplicit));
    return {
      priceTable,
      isEstimatedPrice: true,
    };
  }

  if (model === 'deepseek-flash') {
    const defaultPriceTableFile = join(LOCAL_PACKAGE_ROOT, 'config/price-table.json');
    const priceTable = loadPriceTable(defaultPriceTableFile);
    return {
      priceTable,
      isEstimatedPrice: true,
    };
  }

  if (model === 'deepseek-chat' || model === 'deepseek-reasoner') {
    const priceTable = PriceTableSchema.parse({
      version: 'deepseek-official-local',
      model,
      source: 'https://api-docs.deepseek.com/quick_start/pricing/',
      currency: 'USD',
      tokens_per_unit: 1_000_000,
      timezone: 'Asia/Shanghai',
      peak: {
        days: PEAK_DAYS,
        exclude_china_public_holidays: true,
        windows: STANDARD_PEAK_WINDOWS,
        cache_hit: 0.028,
        cache_miss: 0.28,
        output: 0.42,
      },
      off_peak: {
        cache_hit: 0.028,
        cache_miss: 0.28,
        output: 0.42,
      },
    });
    return {
      priceTable,
      isEstimatedPrice: true,
    };
  }

  const unpricedFallback = PriceTableSchema.parse({
    version: 'custom-unpriced-local',
    model,
    currency: 'USD',
    tokens_per_unit: 1_000_000,
    timezone: 'Asia/Shanghai',
    peak: {
      days: PEAK_DAYS,
      exclude_china_public_holidays: true,
      windows: STANDARD_PEAK_WINDOWS,
      cache_hit: 0,
      cache_miss: 0,
      output: 0,
    },
    off_peak: {
      cache_hit: 0,
      cache_miss: 0,
      output: 0,
    },
  });

  return {
    priceTable: unpricedFallback,
    isEstimatedPrice: false,
    pricingNote: '自定义模型未配置单价（可传 --price-table 指定价格表）',
  };
}
