import { closeSync, fstatSync, lstatSync, openSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as sleep } from 'node:timers/promises';

export function checkVersion(db: DatabaseSync): void {
  const version = String(db.prepare('SELECT sqlite_version() AS version').get()?.version);
  const [major, minor, patch] = version.split('.').map(Number);
  const fixed = major > 3 || (major === 3 &&
    (minor > 51 || (minor === 51 && patch >= 3) || (minor === 50 && patch >= 7) ||
      (minor === 44 && patch >= 6)));
  if (!fixed) throw new Error(`SQLite ${version} lacks a supported WAL-reset fix`);
}

function configure(db: DatabaseSync, readOnly: boolean): DatabaseSync {
  try {
    checkVersion(db);
    db.exec('PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;');
    if (!readOnly) db.exec('PRAGMA journal_mode = WAL;');
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

export function openDb(dbPath: string): DatabaseSync {
  if (dbPath !== ':memory:') closeSync(openSync(dbPath, 'a', 0o600));
  return configure(new DatabaseSync(dbPath), false);
}

export function openReadOnlyDb(dbPath: string): DatabaseSync {
  return configure(new DatabaseSync(dbPath, { readOnly: true }), true);
}

function errorCode(error: unknown): string | undefined {
  return (error as NodeJS.ErrnoException | undefined)?.code;
}

function sameInode(left: { ino: number; dev: number }, right: { ino: number; dev: number }): boolean {
  return left.ino === right.ino && left.dev === right.dev;
}

function unlinkOwned(path: string, inode: { ino: number; dev: number }): void {
  try {
    if (sameInode(lstatSync(path), inode)) unlinkSync(path);
  } catch (error) {
    if (errorCode(error) !== 'ENOENT') throw error;
  }
}

function reapDeadLock(path: string, staleMs: number, underGuard = false): void {
  let fd: number;
  try {
    fd = openSync(path, 'r');
  } catch (error) {
    if (errorCode(error) === 'ENOENT') return;
    throw error;
  }
  try {
    const inode = fstatSync(fd);
    if (Date.now() - inode.mtimeMs < staleMs) return;
    let owner: { pid?: number; createdAt?: number };
    try {
      owner = JSON.parse(readFileSync(fd, 'utf8'));
    } catch {
      return;
    }
    if (!owner || !Number.isSafeInteger(owner.pid) || owner.pid! <= 0 ||
      !Number.isFinite(owner.createdAt) || Date.now() - owner.createdAt! < staleMs) return;
    try {
      process.kill(owner.pid!, 0);
    } catch (error) {
      if (errorCode(error) === 'ESRCH') {
        if (underGuard) {
          unlinkOwned(path, inode);
        } else {
          // Serialize the recheck and unlink across reapers. Keep this inode
          // stable so a process dying during recovery releases the OS lock.
          const guardPath = `${path}.reap.sqlite`;
          closeSync(openSync(guardPath, 'a', 0o600));
          const guard = new DatabaseSync(guardPath);
          try {
            inTransaction(guard, () => reapDeadLock(path, staleMs, true));
          } catch (failure) {
            if ((failure as { errcode?: number }).errcode !== 5) throw failure;
          } finally {
            guard.close();
          }
        }
      }
      else if (errorCode(error) !== 'EPERM') throw error;
    }
  } finally {
    closeSync(fd);
  }
}

export interface FileLockOptions {
  timeoutMs?: number;
  staleMs?: number;
  retryMs?: number;
}

export async function withFileLock<T>(
  lockPath: string, fn: () => T | Promise<T>,
  { timeoutMs = 5_000, staleMs = 30_000, retryMs = 25 }: FileLockOptions = {},
): Promise<T> {
  const deadline = performance.now() + timeoutMs;
  let fd: number;
  for (;;) {
    try {
      fd = openSync(lockPath, 'wx', 0o600);
      break;
    } catch (error) {
      if (errorCode(error) !== 'EEXIST') throw error;
      reapDeadLock(lockPath, staleMs);
      if (performance.now() >= deadline) throw new Error('File lock acquisition timed out');
      await sleep(retryMs);
    }
  }
  const inode = fstatSync(fd);
  try {
    writeFileSync(fd, JSON.stringify({ pid: process.pid, createdAt: Date.now() }));
    return await fn();
  } finally {
    try {
      unlinkOwned(lockPath, inode);
    } finally {
      closeSync(fd);
    }
  }
}

export function inTransaction<T>(db: DatabaseSync, fn: () => T): T {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}
