import { execFile } from 'node:child_process';
import {
  chmodSync,
  closeSync,
  existsSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as sleep } from 'node:timers/promises';
import { promisify } from 'node:util';
import { inTransaction } from '../storage/db.js';

const execFileAsync = promisify(execFile);

const SAFE_PROJECT_ID = /^[A-Za-z0-9._-]{1,128}$/;
const MANDATORY_GIT_FLAGS = [
  '-c',
  'core.hooksPath=/dev/null',
  '-c',
  'core.fsmonitor=false',
  '-c',
  'protocol.file.allow=never',
  '-c',
  'core.quotePath=false',
] as const;

export type PreflightSecurityErrorCode =
  | 'INVALID_PROJECT_ID'
  | 'SYMLINK_ESCAPE_REJECTED'
  | 'SUBMODULE_REJECTED'
  | 'PATH_TRAVERSAL_REJECTED';

export class PreflightSecurityError extends Error {
  constructor(
    readonly code: PreflightSecurityErrorCode,
    message: string,
  ) {
    super(message);
    this.name = 'PreflightSecurityError';
  }
}

export type OpsAlertEvent =
  | {
      kind: 'stale_lock_cleaned';
      projectId: string;
      lockPath: string;
      deadPid?: number;
      detail: string;
    }
  | {
      kind: 'consecutive_git_errors';
      projectId: string;
      count: number;
      errorSignature: string;
      message: string;
    };

export type OpsAlertCallback = (event: OpsAlertEvent) => void;

export interface GitExecOptions {
  cwd?: string;
  signal?: AbortSignal;
  timeoutMs?: number;
  maxBuffer?: number;
  encoding?: 'utf8' | 'buffer';
  extraEnv?: Record<string, string>;
  redactSecrets?: readonly string[];
}

export interface GitExecResult<T extends string | Buffer = string> {
  stdout: T;
  stderr: string;
}

export interface ProjectLockOptions {
  timeoutMs?: number;
  retryMs?: number;
  onOpsAlert?: OpsAlertCallback;
  probeLockActive?: (lockPath: string) => boolean;
}

export interface ExportSnapshotOptions {
  bareRepoPath: string;
  baseSha: string;
  headSha: string;
  snapshotDir: string;
  signal?: AbortSignal;
}

export interface ExportedSnapshot {
  readOnlySnapshotDir: string;
  baseDir: string;
  headDir: string;
  baseFiles: string[];
  headFiles: string[];
}

function errorCode(error: unknown): string | undefined {
  return (error as NodeJS.ErrnoException | undefined)?.code;
}

function sameInode(
  left: { ino: number; dev: number },
  right: { ino: number; dev: number },
): boolean {
  return left.ino === right.ino && left.dev === right.dev;
}

function unlinkOwned(path: string, inode: { ino: number; dev: number }): boolean {
  try {
    if (sameInode(lstatSync(path), inode)) {
      unlinkSync(path);
      return true;
    }
  } catch (error) {
    if (errorCode(error) !== 'ENOENT') throw error;
  }
  return false;
}

export function validateProjectId(projectId: string): string {
  if (!SAFE_PROJECT_ID.test(projectId) || projectId === '.' || projectId === '..') {
    throw new PreflightSecurityError('INVALID_PROJECT_ID', `Unsafe projectId: ${projectId}`);
  }
  return projectId;
}

/**
 * Build a minimal clean environment for git subprocesses, stripping all GIT_* overrides.
 */
export function buildMinimalGitEnv(
  sourceEnv: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  const clean: NodeJS.ProcessEnv = {
    PATH: sourceEnv.PATH ?? '/usr/bin:/bin:/usr/local/bin',
    LANG: sourceEnv.LANG ?? 'C.UTF-8',
  };
  if (sourceEnv.LC_ALL) clean.LC_ALL = sourceEnv.LC_ALL;
  if (sourceEnv.HOME) clean.HOME = sourceEnv.HOME;
  if (sourceEnv.TMPDIR) clean.TMPDIR = sourceEnv.TMPDIR;
  return clean;
}

function redactText(text: string, secrets: readonly string[]): string {
  let out = text;
  for (const secret of secrets) {
    if (secret.length > 0 && out.includes(secret)) {
      out = out.split(secret).join('[REDACTED]');
    }
  }
  return out;
}

function sanitizeGitError(error: unknown, secrets?: readonly string[]): unknown {
  const validSecrets = (secrets ?? []).filter((s) => s.length > 0);
  if (validSecrets.length === 0) {
    return error;
  }
  const raw = error as {
    message?: string;
    stderr?: string | Buffer;
    stdout?: string | Buffer;
    code?: string | number;
    signal?: string | null;
  };
  const baseMsg = error instanceof Error ? error.message : String(error);
  const sanitized = new Error(redactText(baseMsg, validSecrets)) as Error & {
    code?: string | number;
    stderr?: string;
    stdout?: string;
    signal?: string | null;
  };
  if (error instanceof Error) {
    sanitized.name = error.name;
  }
  if (raw?.code !== undefined) sanitized.code = raw.code;
  if (raw?.signal !== undefined) sanitized.signal = raw.signal;
  if (typeof raw?.stderr === 'string') {
    sanitized.stderr = redactText(raw.stderr, validSecrets);
  } else if (Buffer.isBuffer(raw?.stderr)) {
    sanitized.stderr = redactText(raw.stderr.toString('utf8'), validSecrets);
  }
  if (typeof raw?.stdout === 'string') {
    sanitized.stdout = redactText(raw.stdout, validSecrets);
  } else if (Buffer.isBuffer(raw?.stdout)) {
    sanitized.stdout = redactText(raw.stdout.toString('utf8'), validSecrets);
  }
  return sanitized;
}

export async function execGit(
  args: readonly string[],
  options: GitExecOptions & { encoding: 'buffer' },
): Promise<GitExecResult<Buffer>>;
export async function execGit(
  args: readonly string[],
  options?: GitExecOptions & { encoding?: 'utf8' },
): Promise<GitExecResult<string>>;
export async function execGit(
  args: readonly string[],
  options: GitExecOptions = {},
): Promise<GitExecResult<string | Buffer>> {
  const fullArgs = [...MANDATORY_GIT_FLAGS, ...args];
  const baseEnv = buildMinimalGitEnv();
  const env: NodeJS.ProcessEnv = options.extraEnv
    ? { ...baseEnv, ...options.extraEnv }
    : baseEnv;
  const maxBuffer = options.maxBuffer ?? 64 * 1024 * 1024;
  try {
    if (options.encoding === 'buffer') {
      const res = await execFileAsync('git', fullArgs, {
        cwd: options.cwd,
        env,
        signal: options.signal,
        timeout: options.timeoutMs,
        maxBuffer,
        encoding: 'buffer',
      });
      return {
        stdout: res.stdout,
        stderr: res.stderr.toString('utf8'),
      };
    }
    const res = await execFileAsync('git', fullArgs, {
      cwd: options.cwd,
      env,
      signal: options.signal,
      timeout: options.timeoutMs,
      maxBuffer,
      encoding: 'utf8',
    });
    return {
      stdout: res.stdout,
      stderr: res.stderr,
    };
  } catch (error) {
    throw sanitizeGitError(error, options.redactSecrets);
  }
}

function parseLockPid(raw: string): number | undefined {
  const trimmed = raw.trim();
  if (!trimmed) return undefined;
  if (/^\d+$/.test(trimmed)) {
    const pid = Number(trimmed);
    return Number.isSafeInteger(pid) && pid > 0 ? pid : undefined;
  }
  try {
    const parsed = JSON.parse(trimmed) as { pid?: unknown };
    if (typeof parsed?.pid === 'number' && Number.isSafeInteger(parsed.pid) && parsed.pid > 0) {
      return parsed.pid;
    }
  } catch {
    return undefined;
  }
  return undefined;
}

function isPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    const code = errorCode(error);
    if (code === 'ESRCH') return false;
    if (code === 'EPERM') return true;
    throw error;
  }
}

export interface ReapLockResult {
  cleaned: boolean;
  reason: 'missing' | 'live_pid' | 'active_probe' | 'unknown_owner' | 'dead_pid_cleaned' | 'orphan_cleaned';
  deadPid?: number;
}

/**
 * PM-543 lock liveness probe & self-healing:
 * NEVER guesses lock staleness solely from file mtime.
 * Uses real PID liveness (`kill(pid, 0)`) and optional active lock probe, serialized via a
 * POSIX-locked SQLite reaper guard whose OS lock auto-releases if the reaper crashes.
 */
export function reapDeadLockFile(
  lockPath: string,
  options: {
    projectId?: string;
    onOpsAlert?: OpsAlertCallback;
    probeLockActive?: (path: string) => boolean;
    allowOrphanCleanup?: boolean;
  } = {},
  underGuard = false,
): ReapLockResult {
  let fd: number;
  try {
    fd = openSync(lockPath, 'r');
  } catch (error) {
    if (errorCode(error) === 'ENOENT') return { cleaned: false, reason: 'missing' };
    throw error;
  }

  try {
    const inode = fstatSync(fd);
    const content = readFileSync(fd, 'utf8');
    const pid = parseLockPid(content);

    if (options.probeLockActive?.(lockPath)) {
      return { cleaned: false, reason: 'active_probe' };
    }

    if (pid !== undefined) {
      if (isPidAlive(pid)) {
        return { cleaned: false, reason: 'live_pid' };
      }
      if (!underGuard) {
        return runUnderReaperGuard(lockPath, () => reapDeadLockFile(lockPath, options, true));
      }
      const removed = unlinkOwned(lockPath, inode);
      if (removed) {
        options.onOpsAlert?.({
          kind: 'stale_lock_cleaned',
          projectId: options.projectId ?? 'unknown',
          lockPath,
          deadPid: pid,
          detail: `Reaped dead lock held by exited PID ${pid}`,
        });
      }
      return { cleaned: removed, reason: 'dead_pid_cleaned', deadPid: pid };
    }

    if (options.allowOrphanCleanup) {
      if (!underGuard) {
        return runUnderReaperGuard(lockPath, () => reapDeadLockFile(lockPath, options, true));
      }
      const removed = unlinkOwned(lockPath, inode);
      if (removed) {
        options.onOpsAlert?.({
          kind: 'stale_lock_cleaned',
          projectId: options.projectId ?? 'unknown',
          lockPath,
          detail: 'Reaped orphaned git internal lock under exclusive project coordination lock',
        });
      }
      return { cleaned: removed, reason: 'orphan_cleaned' };
    }

    return { cleaned: false, reason: 'unknown_owner' };
  } finally {
    closeSync(fd);
  }
}

function runUnderReaperGuard<T>(lockPath: string, fn: () => T): T {
  const guardPath = `${lockPath}.reap.sqlite`;
  mkdirSync(dirname(guardPath), { recursive: true });
  closeSync(openSync(guardPath, 'a', 0o600));
  const guard = new DatabaseSync(guardPath);
  guard.exec('PRAGMA busy_timeout = 2000;');
  try {
    return inTransaction(guard, fn);
  } finally {
    guard.close();
  }
}

/**
 * Acquire an exclusive per-project O_CREAT|O_EXCL coordination lock with PID metadata
 * and PM-543 dead-lock self-healing.
 */
export async function withProjectRepoLock<T>(
  cacheRoot: string,
  projectId: string,
  fn: () => T | Promise<T>,
  options: ProjectLockOptions = {},
): Promise<T> {
  const safeId = validateProjectId(projectId);
  const root = resolve(cacheRoot);
  mkdirSync(root, { recursive: true, mode: 0o700 });
  const lockPath = join(root, `${safeId}.lock`);
  const timeoutMs = options.timeoutMs ?? 15_000;
  const retryMs = options.retryMs ?? 25;
  const deadline = performance.now() + timeoutMs;

  let fd: number;
  for (;;) {
    try {
      fd = openSync(lockPath, 'wx', 0o600);
      break;
    } catch (error) {
      if (errorCode(error) !== 'EEXIST') throw error;
      reapDeadLockFile(lockPath, {
        projectId: safeId,
        onOpsAlert: options.onOpsAlert,
        probeLockActive: options.probeLockActive,
      });
      if (performance.now() >= deadline) {
        throw new Error(`Project repo lock acquisition timed out for ${safeId}`);
      }
      await sleep(retryMs);
    }
  }

  const inode = fstatSync(fd);
  try {
    writeFileSync(
      fd,
      JSON.stringify({ pid: process.pid, projectId: safeId, createdAt: Date.now() }),
    );
    return await fn();
  } finally {
    try {
      unlinkOwned(lockPath, inode);
    } finally {
      closeSync(fd);
    }
  }
}

/**
 * Clean orphaned internal git *.lock files inside a bare repo ONLY while holding
 * the exclusive per-project coordination lock.
 */
function healInternalGitLocks(
  bareRepoPath: string,
  projectId: string,
  options: { onOpsAlert?: OpsAlertCallback; probeLockActive?: (path: string) => boolean } = {},
): void {
  if (!existsSync(bareRepoPath)) return;
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const fullPath = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (entry.name === 'objects') continue;
        walk(fullPath);
      } else if (entry.isFile() && entry.name.endsWith('.lock')) {
        reapDeadLockFile(fullPath, {
          projectId,
          onOpsAlert: options.onOpsAlert,
          probeLockActive: options.probeLockActive,
          allowOrphanCleanup: true,
        });
      }
    }
  };
  walk(bareRepoPath);
}

function isWithinRoot(rootReal: string, candidate: string): boolean {
  const rel = relative(rootReal, candidate);
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
}

function validateRelativeTreePath(entryPath: string): string[] {
  if (!entryPath || entryPath.startsWith('/') || entryPath.includes('\0') || /^[A-Za-z]:/.test(entryPath)) {
    throw new PreflightSecurityError('PATH_TRAVERSAL_REJECTED', `Invalid tree path: ${entryPath}`);
  }
  const parts = entryPath.split('/');
  for (const part of parts) {
    if (!part || part === '.' || part === '..' || part === '.git') {
      throw new PreflightSecurityError('PATH_TRAVERSAL_REJECTED', `Forbidden path segment in tree: ${entryPath}`);
    }
  }
  return parts;
}

interface TreeEntry {
  mode: string;
  type: string;
  oid: string;
  path: string;
}

async function listTreeEntries(
  bareRepoPath: string,
  revision: string,
  signal?: AbortSignal,
): Promise<TreeEntry[]> {
  const { stdout } = await execGit(['--git-dir', bareRepoPath, 'ls-tree', '-r', '-z', '--full-tree', revision], {
    signal,
  });
  if (!stdout) return [];
  const entries: TreeEntry[] = [];
  for (const record of stdout.split('\0')) {
    if (!record) continue;
    const tabIndex = record.indexOf('\t');
    if (tabIndex < 0) continue;
    const header = record.slice(0, tabIndex);
    const entryPath = record.slice(tabIndex + 1);
    const [mode, type, oid] = header.split(' ');
    if (!mode || !type || !oid) continue;
    entries.push({ mode, type, oid, path: entryPath });
  }
  return entries;
}

function makeTreeReadOnly(dirPath: string): void {
  const entries = readdirSync(dirPath, { withFileTypes: true });
  for (const entry of entries) {
    const full = join(dirPath, entry.name);
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) {
      makeTreeReadOnly(full);
    } else if (entry.isFile()) {
      const stat = lstatSync(full);
      chmodSync(full, stat.mode & ~0o222);
    }
  }
  const dirStat = lstatSync(dirPath);
  chmodSync(dirPath, dirStat.mode & ~0o222);
}

/**
 * Utility to restore write permissions before removing a read-only snapshot directory.
 */
export function makeTreeWritable(dirPath: string): void {
  if (!existsSync(dirPath)) return;
  const stat = lstatSync(dirPath);
  if (stat.isSymbolicLink()) return;
  if (stat.isDirectory()) {
    chmodSync(dirPath, stat.mode | 0o700);
    for (const entry of readdirSync(dirPath, { withFileTypes: true })) {
      makeTreeWritable(join(dirPath, entry.name));
    }
  } else if (stat.isFile()) {
    chmodSync(dirPath, stat.mode | 0o200);
  }
}

async function exportSingleSide(
  bareRepoPath: string,
  revision: string,
  sideDir: string,
  signal?: AbortSignal,
): Promise<string[]> {
  mkdirSync(sideDir, { recursive: true, mode: 0o700 });
  const sideRootReal = realpathSync(sideDir);
  const entries = await listTreeEntries(bareRepoPath, revision, signal);
  const exportedFiles: string[] = [];
  const symlinks: { entryPath: string; target: string; destPath: string }[] = [];

  for (const entry of entries) {
    if (entry.mode === '160000' || entry.type === 'commit') {
      throw new PreflightSecurityError(
        'SUBMODULE_REJECTED',
        `Submodule gitlink rejected during snapshot export: ${entry.path}`,
      );
    }
    validateRelativeTreePath(entry.path);
  }

  for (const entry of entries) {
    const destPath = resolve(sideRootReal, entry.path);
    if (!isWithinRoot(sideRootReal, destPath)) {
      throw new PreflightSecurityError('PATH_TRAVERSAL_REJECTED', `Escaping export path: ${entry.path}`);
    }
    const parentDir = dirname(destPath);
    mkdirSync(parentDir, { recursive: true, mode: 0o700 });
    const parentReal = realpathSync(parentDir);
    if (!isWithinRoot(sideRootReal, parentReal)) {
      throw new PreflightSecurityError(
        'SYMLINK_ESCAPE_REJECTED',
        `Parent directory escapes snapshot boundary: ${entry.path}`,
      );
    }

    if (entry.mode === '120000') {
      const { stdout } = await execGit(['--git-dir', bareRepoPath, 'cat-file', 'blob', entry.oid], {
        signal,
        encoding: 'utf8',
      });
      const target = stdout;
      if (!target || isAbsolute(target) || target.includes('\0') || /^[A-Za-z]:/.test(target)) {
        throw new PreflightSecurityError(
          'SYMLINK_ESCAPE_REJECTED',
          `Absolute or invalid symlink rejected: ${entry.path} -> ${target}`,
        );
      }
      const lexicalTarget = resolve(parentReal, target);
      if (!isWithinRoot(sideRootReal, lexicalTarget)) {
        throw new PreflightSecurityError(
          'SYMLINK_ESCAPE_REJECTED',
          `Symlink escapes snapshot root: ${entry.path} -> ${target}`,
        );
      }
      symlinks.push({ entryPath: entry.path, target, destPath });
      exportedFiles.push(entry.path);
      continue;
    }

    if (entry.type !== 'blob') continue;
    const { stdout } = await execGit(['--git-dir', bareRepoPath, 'cat-file', 'blob', entry.oid], {
      signal,
      encoding: 'buffer',
    });
    const mode = entry.mode === '100755' ? 0o700 : 0o600;
    writeFileSync(destPath, stdout, { mode, flag: 'wx' });
    exportedFiles.push(entry.path);
  }

  // Create validated symlinks after regular files, then verify realpath boundary (catches chained escapes).
  for (const link of symlinks) {
    symlinkSync(link.target, link.destPath);
  }
  for (const link of symlinks) {
    try {
      const resolvedReal = realpathSync(link.destPath);
      if (!isWithinRoot(sideRootReal, resolvedReal)) {
        throw new PreflightSecurityError(
          'SYMLINK_ESCAPE_REJECTED',
          `Resolved symlink escapes snapshot root: ${link.entryPath} -> ${link.target}`,
        );
      }
    } catch (error) {
      if (error instanceof PreflightSecurityError) throw error;
      // Broken relative symlink whose lexical target is already verified within sideRootReal is safe;
      // verify every existing ancestor stays inside sideRootReal.
      if (errorCode(error) === 'ELOOP') {
        throw new PreflightSecurityError(
          'SYMLINK_ESCAPE_REJECTED',
          `Symlink loop rejected: ${link.entryPath}`,
        );
      }
      if (errorCode(error) !== 'ENOENT') throw error;
    }
  }

  return exportedFiles.sort();
}

/**
 * Export immutable dual-side (`base/`, `head/`) read-only tree without `.git`.
 * Enforces realpath boundary checks, rejects escaping symlinks & submodules, then runs `chmod -R a-w`.
 */
export async function exportReadOnlySnapshot(
  options: ExportSnapshotOptions,
): Promise<ExportedSnapshot> {
  const snapshotDir = resolve(options.snapshotDir);
  mkdirSync(snapshotDir, { recursive: true, mode: 0o700 });
  const baseDir = join(snapshotDir, 'base');
  const headDir = join(snapshotDir, 'head');

  try {
    const baseFiles = await exportSingleSide(options.bareRepoPath, options.baseSha, baseDir, options.signal);
    const headFiles = await exportSingleSide(options.bareRepoPath, options.headSha, headDir, options.signal);
    makeTreeReadOnly(baseDir);
    makeTreeReadOnly(headDir);
    const rootStat = lstatSync(snapshotDir);
    chmodSync(snapshotDir, rootStat.mode & ~0o222);
    return {
      readOnlySnapshotDir: snapshotDir,
      baseDir,
      headDir,
      baseFiles,
      headFiles,
    };
  } catch (error) {
    try {
      makeTreeWritable(snapshotDir);
      rmSync(snapshotDir, { recursive: true, force: true });
    } catch {
      // Ignore cleanup failure; surface the primary security/export error.
    }
    throw error;
  }
}

export interface GitRepoCacheOptions {
  cacheRoot?: string;
  onOpsAlert?: OpsAlertCallback;
  lockTimeoutMs?: number;
  probeLockActive?: (lockPath: string) => boolean;
}

export function normalizeGitErrorSignatureLine(line: string): string {
  return line.replace(
    /\bafter\s+\d+(?:\.\d+)?\s*(?:ms|milliseconds?|s|sec|seconds?)\b/gi,
    'after <duration>',
  );
}

export class GitRepoCache {
  readonly cacheRoot: string;
  private readonly onOpsAlert?: OpsAlertCallback;
  private readonly lockTimeoutMs?: number;
  private readonly probeLockActive?: (lockPath: string) => boolean;
  private readonly errorStreaks = new Map<string, { signature: string; count: number }>();

  constructor(options: GitRepoCacheOptions = {}) {
    this.cacheRoot = resolve(options.cacheRoot ?? './cache/repos');
    this.onOpsAlert = options.onOpsAlert;
    this.lockTimeoutMs = options.lockTimeoutMs;
    this.probeLockActive = options.probeLockActive;
  }

  getBareRepoPath(projectId: string): string {
    const safeId = validateProjectId(projectId);
    return join(this.cacheRoot, `${safeId}.git`);
  }

  private recordGitSuccess(projectId: string): void {
    this.errorStreaks.delete(projectId);
  }

  private recordGitFailure(projectId: string, args: readonly string[], error: unknown): void {
    const err = error as { stderr?: string | Buffer; code?: string | number; message?: string };
    const stderrText =
      typeof err?.stderr === 'string'
        ? err.stderr
        : Buffer.isBuffer(err?.stderr)
          ? err.stderr.toString('utf8')
          : err?.message ?? String(error);
    const normalizedLine = stderrText.trim().split('\n')[0] ?? 'unknown_git_error';
    const signatureLine = normalizeGitErrorSignatureLine(normalizedLine);
    const subcommand = args.find((arg) => !arg.startsWith('-')) ?? 'git';
    const signature = `${subcommand}:${String(err?.code ?? 'err')}:${signatureLine}`;
    const prev = this.errorStreaks.get(projectId);
    const count = prev && prev.signature === signature ? prev.count + 1 : 1;
    this.errorStreaks.set(projectId, { signature, count });
    if (count >= 3) {
      this.onOpsAlert?.({
        kind: 'consecutive_git_errors',
        projectId,
        count,
        errorSignature: signature,
        message: normalizedLine,
      });
    }
  }

  async runProjectGit(
    projectId: string,
    args: readonly string[],
    options: Omit<GitExecOptions, 'encoding'> = {},
  ): Promise<GitExecResult<string>> {
    const safeId = validateProjectId(projectId);
    return withProjectRepoLock(
      this.cacheRoot,
      safeId,
      async () => {
        const bareRepoPath = this.getBareRepoPath(safeId);
        healInternalGitLocks(bareRepoPath, safeId, {
          onOpsAlert: this.onOpsAlert,
          probeLockActive: this.probeLockActive,
        });
        try {
          const result = await execGit(args, options);
          this.recordGitSuccess(safeId);
          return result;
        } catch (error) {
          this.recordGitFailure(safeId, args, error);
          throw error;
        }
      },
      {
        timeoutMs: this.lockTimeoutMs,
        onOpsAlert: this.onOpsAlert,
        probeLockActive: this.probeLockActive,
      },
    );
  }

  async ensureBareRepo(projectId: string, signal?: AbortSignal): Promise<string> {
    const safeId = validateProjectId(projectId);
    const bareRepoPath = this.getBareRepoPath(safeId);
    await withProjectRepoLock(
      this.cacheRoot,
      safeId,
      async () => {
        mkdirSync(this.cacheRoot, { recursive: true, mode: 0o700 });
        if (!existsSync(join(bareRepoPath, 'HEAD'))) {
          try {
            await execGit(['init', '--bare', bareRepoPath], { signal });
            this.recordGitSuccess(safeId);
          } catch (error) {
            this.recordGitFailure(safeId, ['init', '--bare'], error);
            throw error;
          }
        } else {
          healInternalGitLocks(bareRepoPath, safeId, {
            onOpsAlert: this.onOpsAlert,
            probeLockActive: this.probeLockActive,
          });
        }
      },
      {
        timeoutMs: this.lockTimeoutMs,
        onOpsAlert: this.onOpsAlert,
        probeLockActive: this.probeLockActive,
      },
    );
    return bareRepoPath;
  }

  async hasCommit(
    projectId: string,
    sha: string,
    signal?: AbortSignal,
  ): Promise<boolean> {
    const safeId = validateProjectId(projectId);
    const trimmedSha = sha.trim();
    if (!/^[0-9a-f]{4,64}$/i.test(trimmedSha)) {
      return false;
    }
    const bareRepoPath = this.getBareRepoPath(safeId);
    if (!existsSync(join(bareRepoPath, 'HEAD'))) {
      return false;
    }
    try {
      await execGit(
        ['--git-dir', bareRepoPath, 'cat-file', '-e', `${trimmedSha}^{commit}`],
        { signal },
      );
      return true;
    } catch {
      // Cache miss is expected prior to fetch; never count toward consecutive_git_errors.
      return false;
    }
  }

  async fetchRefs(
    projectId: string,
    remoteUrl: string,
    refspecs: readonly string[],
    signal?: AbortSignal,
    authOptions?: { gitlabReadToken?: string },
  ): Promise<void> {
    const safeId = validateProjectId(projectId);
    const token = authOptions?.gitlabReadToken?.trim();
    const extraEnv = token
      ? {
          GIT_CONFIG_COUNT: '1',
          GIT_CONFIG_KEY_0: 'http.extraHeader',
          GIT_CONFIG_VALUE_0: `PRIVATE-TOKEN: ${token}`,
        }
      : undefined;
    const secrets = token ? [token] : undefined;
    try {
      const bareRepoPath = await this.ensureBareRepo(safeId, signal);
      await this.runProjectGit(
        safeId,
        ['--git-dir', bareRepoPath, 'fetch', '--no-tags', '--prune', remoteUrl, ...refspecs],
        { signal, extraEnv, redactSecrets: secrets },
      );
    } catch (error) {
      throw sanitizeGitError(error, secrets);
    }
  }

  async exportSnapshot(
    projectId: string,
    baseSha: string,
    headSha: string,
    snapshotDir: string,
    signal?: AbortSignal,
  ): Promise<ExportedSnapshot> {
    const safeId = validateProjectId(projectId);
    const bareRepoPath = this.getBareRepoPath(safeId);
    return withProjectRepoLock(
      this.cacheRoot,
      safeId,
      async () => {
        healInternalGitLocks(bareRepoPath, safeId, {
          onOpsAlert: this.onOpsAlert,
          probeLockActive: this.probeLockActive,
        });
        try {
          const exported = await exportReadOnlySnapshot({
            bareRepoPath,
            baseSha,
            headSha,
            snapshotDir,
            signal,
          });
          this.recordGitSuccess(safeId);
          return exported;
        } catch (error) {
          if (!(error instanceof PreflightSecurityError)) {
            this.recordGitFailure(safeId, ['export-snapshot'], error);
          }
          throw error;
        }
      },
      {
        timeoutMs: this.lockTimeoutMs,
        onOpsAlert: this.onOpsAlert,
        probeLockActive: this.probeLockActive,
      },
    );
  }
}
