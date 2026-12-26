import { basename } from 'node:path';
import YAML from 'yaml';
import {
  LockfilePrecheckSchema,
  RiskCheckSchema,
  type LockfilePrecheck,
  type RiskCheck,
} from '../contracts/index.js';

export const SUPPORTED_LOCKFILES = new Set([
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'go.sum',
  'Cargo.lock',
]);

export function isSupportedLockfile(filePath: string): boolean {
  return SUPPORTED_LOCKFILES.has(basename(filePath));
}

export interface LockfilePackageEntry {
  key: string;
  name: string;
  version: string;
  registryHost?: string;
  integrity?: string;
  isDirect?: boolean;
  requiresIntegrity: boolean;
}

export interface LockfileAnalysisDetail {
  path: string;
  precheck: LockfilePrecheck;
  riskCheck?: RiskCheck;
  addedCount: number;
  removedCount: number;
  updatedCount: number;
  registryHostChanges: string[];
  integrityAnomalies: string[];
}

function extractHost(urlString: string | undefined): string | undefined {
  if (!urlString) return undefined;
  const cleaned = urlString.replace(/^registry\+/, '');
  try {
    const parsed = new URL(cleaned);
    return parsed.host.toLowerCase();
  } catch {
    return undefined;
  }
}

function integrityStrength(integrity: string | undefined): number {
  if (!integrity) return 0;
  const lower = integrity.toLowerCase();
  if (lower.startsWith('sha512-')) return 4;
  if (lower.startsWith('sha384-')) return 3;
  if (lower.startsWith('sha256-') || lower.startsWith('h1:') || /^[0-9a-f]{64}$/.test(lower)) return 3;
  if (lower.startsWith('sha1-') || /^[0-9a-f]{40}$/.test(lower)) return 1;
  if (lower.startsWith('md5-')) return 1;
  return 2;
}

function parsePackageLock(content: string): Map<string, LockfilePackageEntry> {
  const doc = JSON.parse(content) as Record<string, unknown>;
  if (!doc || typeof doc !== 'object') throw new Error('Invalid package-lock.json root');
  const entries = new Map<string, LockfilePackageEntry>();

  const packages = doc.packages as Record<string, Record<string, unknown>> | undefined;
  if (packages && typeof packages === 'object') {
    const rootPkg = packages[''] as Record<string, unknown> | undefined;
    const directNames = new Set<string>([
      ...Object.keys((rootPkg?.dependencies as Record<string, unknown>) ?? {}),
      ...Object.keys((rootPkg?.devDependencies as Record<string, unknown>) ?? {}),
      ...Object.keys((rootPkg?.optionalDependencies as Record<string, unknown>) ?? {}),
    ]);
    for (const [pkgPath, meta] of Object.entries(packages)) {
      if (!pkgPath || !meta || typeof meta !== 'object') continue;
      if (meta.link === true) continue;
      const version = typeof meta.version === 'string' ? meta.version : '';
      const resolved = typeof meta.resolved === 'string' ? meta.resolved : undefined;
      const integrity = typeof meta.integrity === 'string' ? meta.integrity : undefined;
      const name = pkgPath.replace(/^.*node_modules\//, '');
      const isDirect = !pkgPath.includes('node_modules/', pkgPath.indexOf('node_modules/') + 1) && directNames.has(name);
      entries.set(pkgPath, {
        key: pkgPath,
        name,
        version,
        registryHost: extractHost(resolved),
        integrity,
        isDirect,
        requiresIntegrity: Boolean(resolved && /^https?:\/\//i.test(resolved)),
      });
    }
    return entries;
  }

  const visitLegacy = (
    deps: Record<string, Record<string, unknown>> | undefined,
    prefix: string,
    isDirect: boolean,
  ) => {
    if (!deps || typeof deps !== 'object') return;
    for (const [name, meta] of Object.entries(deps)) {
      if (!meta || typeof meta !== 'object') continue;
      const key = prefix ? `${prefix}>${name}` : name;
      const resolved = typeof meta.resolved === 'string' ? meta.resolved : undefined;
      entries.set(key, {
        key,
        name,
        version: typeof meta.version === 'string' ? meta.version : '',
        registryHost: extractHost(resolved),
        integrity: typeof meta.integrity === 'string' ? meta.integrity : undefined,
        isDirect,
        requiresIntegrity: Boolean(resolved && /^https?:\/\//i.test(resolved)),
      });
      visitLegacy(meta.dependencies as Record<string, Record<string, unknown>> | undefined, key, false);
    }
  };
  visitLegacy(doc.dependencies as Record<string, Record<string, unknown>> | undefined, '', true);
  return entries;
}

function parsePnpmLock(content: string): Map<string, LockfilePackageEntry> {
  const doc = YAML.parse(content) as Record<string, unknown> | null;
  if (!doc || typeof doc !== 'object') throw new Error('Invalid pnpm-lock.yaml root');
  const entries = new Map<string, LockfilePackageEntry>();
  const packages = doc.packages as Record<string, Record<string, unknown>> | undefined;
  const directDeps = new Set<string>([
    ...Object.keys((doc.dependencies as Record<string, unknown>) ?? {}),
    ...Object.keys((doc.devDependencies as Record<string, unknown>) ?? {}),
  ]);
  const importers = doc.importers as Record<string, Record<string, unknown>> | undefined;
  if (importers && typeof importers === 'object') {
    for (const imp of Object.values(importers)) {
      if (!imp || typeof imp !== 'object') continue;
      for (const name of Object.keys((imp.dependencies as Record<string, unknown>) ?? {})) directDeps.add(name);
      for (const name of Object.keys((imp.devDependencies as Record<string, unknown>) ?? {})) directDeps.add(name);
    }
  }

  if (packages && typeof packages === 'object') {
    for (const [pkgKey, meta] of Object.entries(packages)) {
      if (!meta || typeof meta !== 'object') continue;
      const resolution = meta.resolution as Record<string, unknown> | undefined;
      const tarball = typeof resolution?.tarball === 'string' ? resolution.tarball : undefined;
      const integrity = typeof resolution?.integrity === 'string' ? resolution.integrity : undefined;
      const normalized = pkgKey.replace(/^\//, '');
      const match = /^(@?[^@/(]+(?:\/[^@/(]+)?)[@/]([^(_]+)/.exec(normalized);
      const name = match?.[1] ?? normalized;
      const version = match?.[2] ?? '';
      const isRemote = !resolution?.directory && !resolution?.type;
      entries.set(pkgKey, {
        key: pkgKey,
        name,
        version,
        registryHost: extractHost(tarball),
        integrity,
        isDirect: directDeps.has(name),
        requiresIntegrity: isRemote || Boolean(tarball),
      });
    }
  }
  return entries;
}

function parseYarnLock(content: string): Map<string, LockfilePackageEntry> {
  const entries = new Map<string, LockfilePackageEntry>();
  const lines = content.split(/\r?\n/);
  let currentKey: string | undefined;
  let version = '';
  let resolved: string | undefined;
  let integrity: string | undefined;

  const flush = () => {
    if (!currentKey) return;
    const cleanKey = currentKey.replace(/^["']|["']$/g, '').split(',')[0]!.trim().replace(/^["']|["']$/g, '');
    const atIdx = cleanKey.lastIndexOf('@');
    const name = atIdx > 0 ? cleanKey.slice(0, atIdx) : cleanKey;
    const resolvedHost = extractHost(resolved);
    // Yarn v1 encodes sha1 fragment in resolved URL `#<40-hex>` when integrity is omitted
    const fragmentSha = resolved && /#([0-9a-f]{40})$/i.exec(resolved)?.[1];
    const effectiveIntegrity = integrity ?? (fragmentSha ? `sha1-${fragmentSha}` : undefined);
    entries.set(cleanKey, {
      key: cleanKey,
      name,
      version,
      registryHost: resolvedHost,
      integrity: effectiveIntegrity,
      requiresIntegrity: Boolean(resolved && /^https?:\/\//i.test(resolved)),
    });
    currentKey = undefined;
    version = '';
    resolved = undefined;
    integrity = undefined;
  };

  for (const line of lines) {
    if (!line.trim() || line.trim().startsWith('#')) {
      if (!line.trim()) flush();
      continue;
    }
    if (!/^\s/.test(line) && line.trimEnd().endsWith(':')) {
      flush();
      const header = line.trimEnd().slice(0, -1).trim();
      if (header !== '__metadata') {
        currentKey = header;
      }
      continue;
    }
    if (!currentKey) continue;
    const trimmed = line.trim();
    const verMatch = /^version(?::|\s)\s*["']?([^"'\s]+)["']?/.exec(trimmed);
    if (verMatch) version = verMatch[1]!;
    const resMatch = /^(?:resolved|resolution)(?::|\s)\s*["']?([^"'\s]+)["']?/.exec(trimmed);
    if (resMatch) resolved = resMatch[1]!;
    const intMatch = /^(?:integrity|checksum)(?::|\s)\s*["']?([^"']+)["']?/.exec(trimmed);
    if (intMatch) integrity = intMatch[1]!.trim();
  }
  flush();

  if (entries.size === 0 && content.trim().length > 0 && !content.includes('# yarn lockfile')) {
    throw new Error('Unrecognized yarn.lock structure');
  }
  return entries;
}

function parseGoSum(content: string): Map<string, LockfilePackageEntry> {
  const entries = new Map<string, LockfilePackageEntry>();
  const lines = content.split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.trim();
    if (!line) continue;
    const parts = line.split(/\s+/);
    if (parts.length !== 3) {
      throw new Error(`Malformed go.sum line: ${line.slice(0, 80)}`);
    }
    const [mod, ver, hash] = parts as [string, string, string];
    const key = `${mod}@${ver}`;
    const host = mod.split('/')[0]?.includes('.') ? mod.split('/')[0]!.toLowerCase() : undefined;
    entries.set(key, {
      key,
      name: mod,
      version: ver,
      registryHost: host,
      integrity: hash.startsWith('h1:') ? hash : undefined,
      requiresIntegrity: true,
    });
  }
  return entries;
}

function parseCargoLock(content: string): Map<string, LockfilePackageEntry> {
  const entries = new Map<string, LockfilePackageEntry>();
  const blocks = content.split(/^\[\[package\]\]\s*$/m).slice(1);
  if (blocks.length === 0 && content.trim().length > 0 && !/^\s*(?:#|version\s*=)/m.test(content)) {
    throw new Error('Unrecognized Cargo.lock structure');
  }
  for (const block of blocks) {
    const nameMatch = /^\s*name\s*=\s*"([^"]+)"/m.exec(block);
    const versionMatch = /^\s*version\s*=\s*"([^"]+)"/m.exec(block);
    const sourceMatch = /^\s*source\s*=\s*"([^"]+)"/m.exec(block);
    const checksumMatch = /^\s*checksum\s*=\s*"([^"]+)"/m.exec(block);
    if (!nameMatch || !versionMatch) {
      throw new Error('Malformed [[package]] block in Cargo.lock');
    }
    const name = nameMatch[1]!;
    const version = versionMatch[1]!;
    const source = sourceMatch?.[1];
    const checksum = checksumMatch?.[1];
    const key = `${name}@${version}`;
    entries.set(key, {
      key,
      name,
      version,
      registryHost: extractHost(source),
      integrity: checksum,
      requiresIntegrity: Boolean(source && source.startsWith('registry+')),
    });
  }
  return entries;
}

function parseLockfileByPath(
  filePath: string,
  content: string,
): Map<string, LockfilePackageEntry> {
  const name = basename(filePath);
  switch (name) {
    case 'package-lock.json':
      return parsePackageLock(content);
    case 'pnpm-lock.yaml':
      return parsePnpmLock(content);
    case 'yarn.lock':
      return parseYarnLock(content);
    case 'go.sum':
      return parseGoSum(content);
    case 'Cargo.lock':
      return parseCargoLock(content);
    default:
      throw new Error(`Unsupported lockfile: ${name}`);
  }
}

export function analyzeLockfileChange(input: {
  path: string;
  rangeIds: string[];
  oldContent?: string;
  newContent?: string;
}): LockfileAnalysisDetail {
  const { path, rangeIds, oldContent, newContent } = input;
  const baseHosts = new Set<string>();

  let oldMap = new Map<string, LockfilePackageEntry>();
  let newMap = new Map<string, LockfilePackageEntry>();

  try {
    if (oldContent !== undefined && oldContent.trim().length > 0) {
      oldMap = parseLockfileByPath(path, oldContent);
      for (const item of oldMap.values()) {
        if (item.registryHost) baseHosts.add(item.registryHost);
      }
    }
    if (newContent !== undefined && newContent.trim().length > 0) {
      newMap = parseLockfileByPath(path, newContent);
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    const precheck = LockfilePrecheckSchema.parse({
      path,
      status: 'unavailable',
      summary: `Lockfile parse failed: ${message}`,
    });
    const riskCheck = RiskCheckSchema.parse({
      id: `risk:lockfile:${path}`,
      rangeIds: rangeIds.length > 0 ? rangeIds : [`range:${path}`],
      risk: 'high',
      category: 'supply_chain_lockfile',
      requiredEvidenceRoles: ['lockfile_precheck', 'diff'],
      question: `Lockfile ${path} failed deterministic parsing (${message}); verify dependency integrity and registry origin.`,
    });
    return {
      path,
      precheck,
      riskCheck,
      addedCount: 0,
      removedCount: 0,
      updatedCount: 0,
      registryHostChanges: [],
      integrityAnomalies: [`parse_error:${message}`],
    };
  }

  let addedCount = 0;
  let removedCount = 0;
  let updatedCount = 0;
  const registryHostChanges: string[] = [];
  const integrityAnomalies: string[] = [];

  // Map by package name as well to catch version swaps with registry or integrity downgrades.
  const oldByName = new Map<string, LockfilePackageEntry>();
  for (const item of oldMap.values()) {
    if (!oldByName.has(item.name)) oldByName.set(item.name, item);
  }

  for (const [key, next] of newMap.entries()) {
    const prev = oldMap.get(key) ?? oldByName.get(next.name);
    if (!prev) {
      addedCount += 1;
      if (next.registryHost && baseHosts.size > 0 && !baseHosts.has(next.registryHost)) {
        registryHostChanges.push(`${next.name}@${next.version}: unexpected registry host ${next.registryHost}`);
      }
    } else {
      if (prev.version !== next.version) {
        updatedCount += 1;
      }
      if (prev.registryHost && next.registryHost && prev.registryHost !== next.registryHost) {
        registryHostChanges.push(
          `${next.name}: registry changed ${prev.registryHost} -> ${next.registryHost}`,
        );
      } else if (!prev.registryHost && next.registryHost && baseHosts.size > 0 && !baseHosts.has(next.registryHost)) {
        registryHostChanges.push(`${next.name}@${next.version}: unexpected registry host ${next.registryHost}`);
      }
      if (prev.integrity && !next.integrity && next.requiresIntegrity) {
        integrityAnomalies.push(`${next.name}@${next.version}: integrity removed`);
      } else if (
        prev.integrity &&
        next.integrity &&
        integrityStrength(next.integrity) < integrityStrength(prev.integrity)
      ) {
        integrityAnomalies.push(
          `${next.name}@${next.version}: integrity downgraded (${prev.integrity.slice(0, 12)} -> ${next.integrity.slice(0, 12)})`,
        );
      }
    }

    if (next.requiresIntegrity && !next.integrity) {
      const msg = `${next.name}@${next.version}: missing integrity`;
      if (!integrityAnomalies.includes(msg)) integrityAnomalies.push(msg);
    } else if (next.requiresIntegrity && next.integrity && integrityStrength(next.integrity) <= 1) {
      const msg = `${next.name}@${next.version}: weak integrity hash (${next.integrity.slice(0, 12)})`;
      if (!integrityAnomalies.includes(msg)) integrityAnomalies.push(msg);
    }
  }

  for (const [key] of oldMap.entries()) {
    if (!newMap.has(key)) removedCount += 1;
  }

  const hasAnomalies = registryHostChanges.length > 0 || integrityAnomalies.length > 0;
  const summaryParts = [
    `added=${addedCount}, updated=${updatedCount}, removed=${removedCount}`,
  ];
  if (registryHostChanges.length > 0) {
    summaryParts.push(`registry_changes=${registryHostChanges.slice(0, 3).join('; ')}`);
  }
  if (integrityAnomalies.length > 0) {
    summaryParts.push(`integrity_anomalies=${integrityAnomalies.slice(0, 3).join('; ')}`);
  }

  const precheck = LockfilePrecheckSchema.parse({
    path,
    status: hasAnomalies ? 'failed' : 'passed',
    summary: summaryParts.join(' | '),
  });

  const riskCheck = hasAnomalies
    ? RiskCheckSchema.parse({
        id: `risk:lockfile:${path}`,
        rangeIds: rangeIds.length > 0 ? rangeIds : [`range:${path}`],
        risk: 'high',
        category: 'supply_chain_lockfile',
        requiredEvidenceRoles: ['lockfile_precheck', 'diff'],
        question: `Lockfile ${path} raised supply-chain anomaly (${summaryParts.slice(1).join('; ')}); verify dependency origin and integrity.`,
      })
    : undefined;

  return {
    path,
    precheck,
    riskCheck,
    addedCount,
    removedCount,
    updatedCount,
    registryHostChanges,
    integrityAnomalies,
  };
}
