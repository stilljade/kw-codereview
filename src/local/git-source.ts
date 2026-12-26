import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import {
  execGit,
  prepareReviewSnapshot,
  type PreparedReviewSnapshot,
} from '../preflight/index.js';

export type LocalGitMode =
  | 'working_tree'
  | 'staged'
  | 'base'
  | 'base_with_uncommitted'
  | 'range';

export interface LocalGitModeFlags {
  range?: string;
  base?: string;
  staged?: boolean;
  includeUncommitted?: boolean;
}

export interface LocalGitSnapshotOptions extends LocalGitModeFlags {
  repoPath?: string;
  tmpRoot: string;
  signal?: AbortSignal;
}

export interface LocalGitEmptySnapshot {
  empty: true;
  mode: LocalGitMode;
  label: string;
  repoName: string;
  repoRoot: string;
  targetBranch: string;
  baseSha: string;
  headSha: string;
  reason: string;
}

export interface LocalGitPreparedSnapshot {
  empty: false;
  mode: LocalGitMode;
  label: string;
  repoName: string;
  repoRoot: string;
  targetBranch: string;
  baseSha: string;
  headSha: string;
  bareRepoPath: string;
  prepared: PreparedReviewSnapshot;
}

export type LocalGitSnapshotResult = LocalGitEmptySnapshot | LocalGitPreparedSnapshot;

/**
 * 校验本机 Git 范围参数互斥约束（可在创建临时目录前提前调用以快速失败）。
 */
export function validateLocalGitModeOptions(flags: LocalGitModeFlags): void {
  const hasRange = Boolean(flags.range?.trim());
  const hasBase = Boolean(flags.base?.trim());
  const hasStaged = Boolean(flags.staged);
  const hasIncludeUncommitted = Boolean(flags.includeUncommitted);

  if (flags.range !== undefined && !hasRange) {
    throw new Error('--range 参数不能为空');
  }
  if (flags.base !== undefined && !hasBase) {
    throw new Error('--base 参数不能为空');
  }
  if (hasRange && hasBase) {
    throw new Error('参数互斥：--range 与 --base 不能同时使用');
  }
  if (hasRange && hasStaged) {
    throw new Error('参数互斥：--range 与 --staged 不能同时使用');
  }
  if (hasStaged && hasBase) {
    throw new Error('参数互斥：--staged 与 --base 不能同时使用');
  }
  if (hasIncludeUncommitted && !hasBase) {
    throw new Error('--include-uncommitted 仅允许配合 --base <ref> 使用');
  }
}

async function resolveCommitSha(
  repoRoot: string,
  rev: string,
  label: string,
  signal?: AbortSignal,
): Promise<string> {
  try {
    const res = await execGit(['-C', repoRoot, 'rev-parse', '--verify', `${rev}^{commit}`], {
      signal,
    });
    return res.stdout.trim();
  } catch {
    throw new Error(`无法解析 Git 提交引用 ${label} ("${rev}")，请确认分支或提交存在`);
  }
}

async function resolveCurrentBranch(repoRoot: string, signal?: AbortSignal): Promise<string> {
  try {
    const res = await execGit(['-C', repoRoot, 'symbolic-ref', '--quiet', '--short', 'HEAD'], {
      signal,
    });
    const branch = res.stdout.trim();
    if (branch) return branch;
  } catch {
    // detached HEAD 回退为 'HEAD'
  }
  return 'HEAD';
}

function buildAlternatesContent(gitCommonDir: string): string {
  const primaryObjects = resolve(gitCommonDir, 'objects');
  const lines = [primaryObjects];
  const existingAlternatesPath = join(primaryObjects, 'info', 'alternates');
  if (existsSync(existingAlternatesPath)) {
    const raw = readFileSync(existingAlternatesPath, 'utf8');
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const resolvedAlt = resolve(primaryObjects, trimmed);
      if (!lines.includes(resolvedAlt)) {
        lines.push(resolvedAlt);
      }
    }
  }
  return `${lines.join('\n')}\n`;
}

/**
 * 在对目标仓库 `.git` 与工作区 100% 零污染的前提下解析变更并导出只读快照：
 * - 已提交范围（`--range` / `--base` 不含工作区）：零克隆直接以 `gitCommonDir` 只读导出；
 * - 未提交范围（默认工作区 / `--staged` / `--base --include-uncommitted`）：
 *   在 `<tmpRoot>/local-bare.git` 通过 `objects/info/alternates` + `<tmpRoot>/tmp.index` 生成隔离快照提交，
 *   绝不向用户 `.git/objects` 或 `.git/index` 写入任何字节。
 */
export async function resolveLocalGitSnapshot(
  options: LocalGitSnapshotOptions,
): Promise<LocalGitSnapshotResult> {
  validateLocalGitModeOptions(options);

  const resolvedRepoInput = resolve(options.repoPath ?? '.');
  if (!existsSync(resolvedRepoInput)) {
    throw new Error(`目标仓库路径不存在: ${resolvedRepoInput}`);
  }

  let repoRoot: string;
  let gitDir: string;
  let gitCommonDir: string;
  try {
    const topRes = await execGit(['-C', resolvedRepoInput, 'rev-parse', '--show-toplevel'], {
      signal: options.signal,
    });
    repoRoot = resolve(resolvedRepoInput, topRes.stdout.trim());

    const [gitDirRes, commonDirRes] = await Promise.all([
      execGit(['-C', resolvedRepoInput, 'rev-parse', '--git-dir'], { signal: options.signal }),
      execGit(['-C', resolvedRepoInput, 'rev-parse', '--git-common-dir'], {
        signal: options.signal,
      }),
    ]);
    gitDir = resolve(resolvedRepoInput, gitDirRes.stdout.trim());
    gitCommonDir = resolve(resolvedRepoInput, commonDirRes.stdout.trim());
  } catch {
    throw new Error(`目标目录不是有效的 Git 工作区仓库: ${resolvedRepoInput}`);
  }

  const repoName = basename(repoRoot) || 'local-repo';

  let headCommitSha: string;
  try {
    const headRes = await execGit(['-C', repoRoot, 'rev-parse', '--verify', 'HEAD^{commit}'], {
      signal: options.signal,
    });
    headCommitSha = headRes.stdout.trim();
  } catch {
    throw new Error(
      '当前 Git 仓库尚无任何提交（unborn HEAD），请先至少执行一次 git commit 建立基线后再运行 kwcr check。',
    );
  }

  const currentBranch = await resolveCurrentBranch(repoRoot, options.signal);
  const rangeArg = options.range?.trim();
  const baseArg = options.base?.trim();

  // 1. 纯已提交范围模式（--range 或 --base 且不带 --include-uncommitted）
  if (rangeArg || (baseArg && !options.includeUncommitted)) {
    let mode: LocalGitMode;
    let label: string;
    let baseSha: string;
    let headSha: string;
    let targetBranch = currentBranch;

    if (rangeArg) {
      mode = 'range';
      if (rangeArg.includes('...')) {
        const sepIdx = rangeArg.indexOf('...');
        const leftRef = rangeArg.slice(0, sepIdx).trim();
        const rightRef = rangeArg.slice(sepIdx + 3).trim() || 'HEAD';
        if (!leftRef) {
          throw new Error(`无效的 --range 表达式 "${rangeArg}"（缺少起始提交引用）`);
        }
        const leftSha = await resolveCommitSha(repoRoot, leftRef, 'range 起点', options.signal);
        headSha = await resolveCommitSha(repoRoot, rightRef, 'range 终点', options.signal);
        const mbRes = await execGit(['-C', repoRoot, 'merge-base', leftSha, headSha], {
          signal: options.signal,
        });
        baseSha = mbRes.stdout.trim();
        label = `${leftRef}...${rightRef}`;
        targetBranch = leftRef;
      } else if (rangeArg.includes('..')) {
        const sepIdx = rangeArg.indexOf('..');
        const leftRef = rangeArg.slice(0, sepIdx).trim();
        const rightRef = rangeArg.slice(sepIdx + 2).trim() || 'HEAD';
        if (!leftRef) {
          throw new Error(`无效的 --range 表达式 "${rangeArg}"（缺少起始提交引用）`);
        }
        baseSha = await resolveCommitSha(repoRoot, leftRef, 'range 起点', options.signal);
        headSha = await resolveCommitSha(repoRoot, rightRef, 'range 终点', options.signal);
        label = `${leftRef}..${rightRef}`;
        targetBranch = leftRef;
      } else {
        throw new Error(
          `无效的 --range 表达式 "${rangeArg}"，请使用 <base>..<head> 或 <base>...<head> 格式`,
        );
      }
    } else {
      mode = 'base';
      const baseCommitSha = await resolveCommitSha(repoRoot, baseArg!, '--base', options.signal);
      headSha = headCommitSha;
      const mbRes = await execGit(['-C', repoRoot, 'merge-base', baseCommitSha, headSha], {
        signal: options.signal,
      });
      baseSha = mbRes.stdout.trim();
      label = `${baseArg}...HEAD`;
      targetBranch = baseArg!;
    }

    const [baseTreeRes, headTreeRes] = await Promise.all([
      execGit(['--git-dir', gitCommonDir, 'rev-parse', `${baseSha}^{tree}`], {
        signal: options.signal,
      }),
      execGit(['--git-dir', gitCommonDir, 'rev-parse', `${headSha}^{tree}`], {
        signal: options.signal,
      }),
    ]);
    const baseTreeSha = baseTreeRes.stdout.trim();
    const headTreeSha = headTreeRes.stdout.trim();

    if (baseSha === headSha || baseTreeSha === headTreeSha) {
      return {
        empty: true,
        mode,
        label,
        repoName,
        repoRoot,
        targetBranch,
        baseSha,
        headSha,
        reason: `提交范围 ${label} 内无文件变更`,
      };
    }

    const prepared = await prepareReviewSnapshot({
      projectId: 'local',
      baseSha,
      headSha,
      bareRepoPath: gitCommonDir,
      snapshotDir: join(options.tmpRoot, 'snapshot'),
      signal: options.signal,
    });

    return {
      empty: false,
      mode,
      label,
      repoName,
      repoRoot,
      targetBranch,
      baseSha,
      headSha,
      bareRepoPath: gitCommonDir,
      prepared,
    };
  }

  // 2. 工作区 / --staged / --base --include-uncommitted 模式（隔离临时裸仓 + alternates + 临时 index）
  let mode: LocalGitMode;
  let label: string;
  let baseSha: string;
  let targetBranch = currentBranch;

  if (baseArg) {
    mode = 'base_with_uncommitted';
    const baseCommitSha = await resolveCommitSha(repoRoot, baseArg, '--base', options.signal);
    const mbRes = await execGit(['-C', repoRoot, 'merge-base', baseCommitSha, headCommitSha], {
      signal: options.signal,
    });
    baseSha = mbRes.stdout.trim();
    label = `${baseArg}...working-tree`;
    targetBranch = baseArg;
  } else if (options.staged) {
    mode = 'staged';
    baseSha = headCommitSha;
    label = 'staged (index vs HEAD)';
  } else {
    mode = 'working_tree';
    baseSha = headCommitSha;
    label = 'working-tree (vs HEAD)';
  }

  const tempBare = join(options.tmpRoot, 'local-bare.git');
  const tempIndex = join(options.tmpRoot, 'tmp.index');

  await execGit(['init', '--bare', tempBare], { signal: options.signal });

  const alternatesFile = join(tempBare, 'objects', 'info', 'alternates');
  mkdirSync(dirname(alternatesFile), { recursive: true, mode: 0o700 });
  writeFileSync(alternatesFile, buildAlternatesContent(gitCommonDir), { mode: 0o600 });

  // 通过 git rev-parse --git-path info/exclude 解析权威路径（兼容普通仓库与 linked worktree 共享 exclude）
  let sourceExclude = join(gitCommonDir, 'info', 'exclude');
  try {
    const excludePathRes = await execGit(
      ['-C', repoRoot, 'rev-parse', '--git-path', 'info/exclude'],
      { signal: options.signal },
    );
    const rawExcludePath = excludePathRes.stdout.trim();
    if (rawExcludePath) {
      sourceExclude = resolve(repoRoot, rawExcludePath);
    }
  } catch {
    sourceExclude = join(gitCommonDir, 'info', 'exclude');
  }
  if (existsSync(sourceExclude)) {
    const targetExclude = join(tempBare, 'info', 'exclude');
    mkdirSync(dirname(targetExclude), { recursive: true, mode: 0o700 });
    copyFileSync(sourceExclude, targetExclude);
    chmodSync(targetExclude, 0o600);
  }

  if (mode === 'staged') {
    const userIndexFile = join(gitDir, 'index');
    if (existsSync(userIndexFile)) {
      copyFileSync(userIndexFile, tempIndex);
      chmodSync(tempIndex, 0o600);
    } else {
      await execGit(['read-tree', headCommitSha], {
        extraEnv: {
          GIT_DIR: tempBare,
          GIT_INDEX_FILE: tempIndex,
        },
        signal: options.signal,
      });
    }
  } else {
    const workTreeEnv = {
      GIT_DIR: tempBare,
      GIT_WORK_TREE: repoRoot,
      GIT_INDEX_FILE: tempIndex,
    };
    await execGit(['read-tree', headCommitSha], {
      cwd: repoRoot,
      extraEnv: workTreeEnv,
      signal: options.signal,
    });
    await execGit(['add', '-A'], {
      cwd: repoRoot,
      extraEnv: workTreeEnv,
      signal: options.signal,
    });
  }

  const [treeRes, baseTreeRes] = await Promise.all([
    execGit(['write-tree'], {
      extraEnv: {
        GIT_DIR: tempBare,
        GIT_INDEX_FILE: tempIndex,
      },
      signal: options.signal,
    }),
    execGit(['--git-dir', tempBare, 'rev-parse', `${baseSha}^{tree}`], {
      signal: options.signal,
    }),
  ]);

  const treeSha = treeRes.stdout.trim();
  const baseTreeSha = baseTreeRes.stdout.trim();

  if (treeSha === baseTreeSha) {
    const emptyReason =
      mode === 'staged'
        ? '暂存区无已暂存变更（可改用 kwcr check 检查工作区，或先执行 git add）'
        : mode === 'base_with_uncommitted'
          ? `相对于基线 ${baseArg}（含未提交工作区）无任何文件变更`
          : '工作区干净，无未提交变更（可传 --range <A..B> 或 --base <branch> 检查历史提交）';
    return {
      empty: true,
      mode,
      label,
      repoName,
      repoRoot,
      targetBranch,
      baseSha,
      headSha: baseSha,
      reason: emptyReason,
    };
  }

  const commitRes = await execGit(
    ['commit-tree', treeSha, '-p', baseSha, '-m', 'kwcr local snapshot'],
    {
      extraEnv: {
        GIT_DIR: tempBare,
        GIT_AUTHOR_NAME: 'kwcr-local',
        GIT_AUTHOR_EMAIL: 'kwcr-local@localhost',
        GIT_AUTHOR_DATE: '2026-01-01T00:00:00Z',
        GIT_COMMITTER_NAME: 'kwcr-local',
        GIT_COMMITTER_EMAIL: 'kwcr-local@localhost',
        GIT_COMMITTER_DATE: '2026-01-01T00:00:00Z',
      },
      signal: options.signal,
    },
  );
  const headSha = commitRes.stdout.trim();

  const prepared = await prepareReviewSnapshot({
    projectId: 'local',
    baseSha,
    headSha,
    bareRepoPath: tempBare,
    snapshotDir: join(options.tmpRoot, 'snapshot'),
    signal: options.signal,
  });

  return {
    empty: false,
    mode,
    label,
    repoName,
    repoRoot,
    targetBranch,
    baseSha,
    headSha,
    bareRepoPath: tempBare,
    prepared,
  };
}
