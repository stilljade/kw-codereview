import { execFileSync, spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import {
  chmodSync, lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, renameSync,
  rmSync, unlinkSync, writeFileSync,
} from 'node:fs';
import { request } from 'node:http';
import { dirname, join, resolve, sep } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { z } from 'zod';
import { EXIT_CODES } from '../contracts/index.js';
import type { StorageRepository } from '../storage/repository.js';

const identity = z.object({
  runId: z.string().regex(/^[A-Za-z0-9_-]{1,128}$/), attemptId: z.string().min(1),
  fencingToken: z.number().int().nonnegative(), maxWallClockMs: z.number().int().positive().max(2147483647),
});
const marker = identity.extend({
  pid: z.number().int().gt(1), pgid: z.number().int().gt(1), startTime: z.string().min(1),
  startedAt: z.number().int().positive(), snapshotDir: z.string(), outputDir: z.string(),
  snapshotInode: z.string(), outputInode: z.string(), pendingVerify: z.boolean(),
}).refine(m => m.pid === m.pgid && m.pid !== process.pid);
type Lease = z.infer<typeof marker>;
export interface SupervisorOptions {
  leaseDir: string; gatewaySocket: string; adminSocket: string; adminToken: string;
  repository?: StorageRepository;
  isLeaseValid?: (lease: Readonly<Lease>) => boolean;
  audit?: (event: string, runId?: string) => void;
}
export interface ProcessInput extends z.infer<typeof identity> {
  command: string; args?: string[]; taskToken: string; snapshotDir: string; outputWorkDir: string;
  extraSafeEnv?: { KW_PRICE_TABLE?: string };
}
type StopReason = 'TIMEOUT' | 'SUPERSEDED' | 'CANCELED';
export interface ProcessResult {
  status: 'COMPLETED' | 'PARTIAL' | 'FAILED' | 'SUPERSEDED' | 'CANCELED';
  exitCode: number | null; errorCode?: string; leasePath: string;
}
const baseEnv = { PATH: '/usr/bin:/bin', LANG: 'C.UTF-8' };
// No workload runs until both copies of the OS identity are durable. EOF before
// release (including supervisor death) leaves no worker behind. execve keeps PID.
const launcher = `
  const data = require('node:fs').readFileSync(0, 'utf8');
  if (!data) process.exit(125);
  const {command, args, env} = JSON.parse(data);
  process.execve(command, [command, ...args], env);
`;
function osIdentity(pid: number) {
  try {
    if (process.platform === 'linux') {
      const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
      const fields = stat.slice(stat.lastIndexOf(')') + 2).split(' ');
      return { pgid: Number(fields[2]), startTime: fields[19] };
    }
    const line = execFileSync('ps', ['-o', 'pgid=', '-o', 'lstart=', '-p', String(pid)],
      { encoding: 'utf8', env: baseEnv, stdio: ['ignore', 'pipe', 'ignore'], timeout: 2000 }).trim();
    const match = /^(\d+)\s+(.+)$/.exec(line);
    if (match) return { pgid: Number(match[1]), startTime: match[2] };
  } catch { /* Absence is established separately with signal zero. */ }
}
function gone(id: number) {
  try { process.kill(id, 0); return false; }
  catch (error) { return (error as NodeJS.ErrnoException).code === 'ESRCH'; }
}
async function groupGone(pgid: number) {
  for (let i = 0; i < 100; i++) {
    if (gone(-pgid)) return true;
    await sleep(20);
  }
  return gone(-pgid);
}
function directory(path: string) {
  const stat = lstatSync(path);
  if (!stat.isDirectory() || realpathSync(path) !== path || dirname(path) === path) throw new Error('UNSAFE_DIRECTORY');
  return `${stat.dev}:${stat.ino}`;
}
function overlap(a: string, b: string) {
  return a === b || a.startsWith(b + sep) || b.startsWith(a + sep);
}
function permissions(path: string, cleanup: boolean) {
  const stat = lstatSync(path);
  if (stat.isDirectory()) {
    if (cleanup) chmodSync(path, (stat.mode & 0o777) | 0o700);
    for (const name of readdirSync(path)) permissions(join(path, name), cleanup);
  } else if (!stat.isFile() || stat.nlink !== 1) {
    if (cleanup) return; // unlink links; never chmod their targets
    throw new Error('UNSAFE_OUTPUT');
  }
  if (!cleanup) {
    chmodSync(path, stat.mode & 0o555);
    if (lstatSync(path).mode & 0o222) throw new Error('WRITABLE_OUTPUT');
  } else if (stat.isFile()) chmodSync(path, (stat.mode & 0o777) | 0o600);
}
export function unfreezeForCleanup(dir: string) {
  const path = resolve(dir);
  directory(path);
  permissions(path, true);
}
function writeMarker(path: string, value: object, create = false) {
  const temp = create ? path : `${path}.${randomUUID()}.tmp`;
  writeFileSync(temp, JSON.stringify(value), { flag: 'wx', mode: 0o600, flush: true });
  if (!create) renameSync(temp, path);
}
function readMarker(path: string): Lease {
  const stat = lstatSync(path);
  if (!stat.isFile() || stat.uid !== process.getuid?.() || (stat.mode & 0o077)) throw new Error('UNSAFE_LEASE');
  return marker.parse(JSON.parse(readFileSync(path, 'utf8')));
}
const sidecar = (lease: { outputDir: string }) => `${lease.outputDir}.lease.json`;
const same = (a: Lease, b: Lease) => JSON.stringify(a) === JSON.stringify(b);

export class ProcessSupervisor {
  private readonly root: string;
  private readonly running = new Map<string, (reason: StopReason) => Promise<void>>();
  private timer?: NodeJS.Timeout;
  private reaping?: Promise<void>;
  constructor(private readonly options: SupervisorOptions) {
    mkdirSync(options.leaseDir, { recursive: true, mode: 0o700 });
    this.root = realpathSync(options.leaseDir);
    const stat = lstatSync(options.leaseDir);
    if (!stat.isDirectory() || stat.uid !== process.getuid?.() || (stat.mode & 0o077)) throw new Error('UNSAFE_LEASE_DIR');
  }
  private audit(event: string, runId?: string) {
    if (!this.options.repository && !this.options.audit) process.emitWarning(event, { type: 'SupervisorAudit' });
    this.options.repository?.recordAudit(event);
    this.options.audit?.(event, runId);
  }
  private path(m: Pick<Lease, 'runId' | 'attemptId' | 'fencingToken'>) {
    const key = createHash('sha256').update(JSON.stringify([m.runId, m.attemptId, m.fencingToken])).digest('hex');
    return join(this.root, `${key}.json`);
  }
  private valid(m: Lease) {
    const repo = this.options.repository;
    if (repo) {
      const row = repo.db.prepare(`SELECT j.fencing_token, j.execution_status, j.lease_expires_at, a.attempt_id
        FROM review_jobs j LEFT JOIN review_attempts a USING(run_id, fencing_token) WHERE j.run_id = ?`).get(m.runId);
      if (!row) throw new Error('UNKNOWN_LEASE');
      if (row.fencing_token !== m.fencingToken || row.attempt_id !== m.attemptId ||
          ['CANCELED', 'SUPERSEDED'].includes(String(row.execution_status)) ||
          (row.lease_expires_at && Date.parse(String(row.lease_expires_at)) <= Date.now())) return false;
    }
    return this.options.isLeaseValid?.(m) ?? true;
  }
  private async revoke(m: Lease) {
    try {
      await new Promise<void>((done, reject) => {
        const req = request({ socketPath: this.options.adminSocket, path: '/admin/leases/revoke', method: 'POST',
          signal: AbortSignal.timeout(2000), headers: { authorization: `Bearer ${this.options.adminToken}`,
            'content-type': 'application/json' } }, res => {
          res.resume();
          if (res.statusCode === 200) done(); else reject();
        });
        req.on('error', reject);
        req.end(JSON.stringify({ runId: m.runId, fencingToken: m.fencingToken, abortInFlight: true }));
      });
    } catch { this.audit('LEASE_REVOKE_FAILED', m.runId); }
  }
  private kill(m: Lease) {
    const actual = osIdentity(m.pid);
    if (!actual && gone(m.pid) && gone(-m.pgid)) return;
    if (!actual || actual.startTime !== m.startTime || actual.pgid !== m.pgid || m.pid !== m.pgid) {
      this.audit('PID_IDENTITY_MISMATCH', m.runId);
      return;
    }
    try { process.kill(-m.pgid, 'SIGKILL'); }
    catch (error) { if ((error as NodeJS.ErrnoException).code !== 'ESRCH') this.audit('GROUP_KILL_FAILED', m.runId); }
  }
  cancel(runId: string, fencingToken: number) { return this.running.get(`${runId}:${fencingToken}`)?.('CANCELED'); }
  supersede(runId: string, fencingToken: number) { return this.running.get(`${runId}:${fencingToken}`)?.('SUPERSEDED'); }

  async run(input: ProcessInput): Promise<ProcessResult> {
    const id = identity.parse(input);
    const key = `${id.runId}:${id.fencingToken}`;
    const leasePath = this.path(id);
    const snapshotDir = realpathSync(input.snapshotDir);
    const outputDir = realpathSync(input.outputWorkDir);
    if (this.running.has(key) || overlap(snapshotDir, outputDir) || overlap(this.root, snapshotDir) ||
        overlap(this.root, outputDir) || lstatSync(input.outputWorkDir).isSymbolicLink() ||
        lstatSync(input.snapshotDir).isSymbolicLink()) throw new Error('UNSAFE_WORKSPACE');
    const env: Record<string, string> = { ...baseEnv, KW_GATEWAY_SOCKET: resolve(this.options.gatewaySocket),
      KW_TASK_TOKEN: input.taskToken, KW_RUN_ID: id.runId, KW_ATTEMPT_ID: id.attemptId,
      KW_FENCING_TOKEN: String(id.fencingToken), KW_SNAPSHOT_DIR: snapshotDir, KW_OUTPUT_DIR: outputDir };
    if (typeof input.extraSafeEnv?.KW_PRICE_TABLE === 'string') env.KW_PRICE_TABLE = input.extraSafeEnv.KW_PRICE_TABLE;
    const release = JSON.stringify({ command: resolve(input.command), args: input.args ?? [], env });
    const reserved = { ...id, snapshotDir, outputDir, snapshotInode: directory(snapshotDir), outputInode: directory(outputDir),
      startedAt: Date.now(), pendingVerify: false, pid: null, pgid: null, startTime: null };
    writeMarker(leasePath, reserved, true);
    try { writeMarker(sidecar(reserved), reserved, true); }
    catch (error) { unlinkSync(leasePath); throw error; }
    const child = spawn(process.execPath, ['-e', launcher], {
      env: baseEnv, detached: true, stdio: ['pipe', 'ignore', 'ignore'], cwd: snapshotDir,
    });
    const exited = new Promise<number | null>(done => {
      child.once('exit', done);
      child.once('error', () => done(null));
    });
    child.stdin.on('error', () => child.stdin.destroy());
    const pid = child.pid;
    const os = pid && osIdentity(pid);
    if (!pid || !os || os.pgid !== pid || !os.startTime) {
      child.stdin.end();
      await exited;
      this.audit('PROCESS_IDENTITY_UNAVAILABLE', id.runId);
      return { status: 'FAILED', errorCode: 'START_FAILED', exitCode: null, leasePath };
    }
    const lease = marker.parse({ ...reserved, pid, ...os });
    const persist = () => { writeMarker(sidecar(lease), lease); writeMarker(leasePath, lease); };
    let stopping: Promise<void> | undefined;
    let reason: StopReason | undefined;
    const stop = (why: StopReason) => {
      if (!stopping) {
        reason = why;
        stopping = this.revoke(lease).then(() => this.kill(lease));
      }
      return stopping;
    };
    const timeout = setTimeout(() => void stop('TIMEOUT'), Math.max(1, id.maxWallClockMs - (Date.now() - lease.startedAt)));
    this.running.set(key, stop);
    try {
      persist();
      if (!this.valid(lease)) await stop('SUPERSEDED');
      else child.stdin.end(release);
      const exitCode = await exited;
      clearTimeout(timeout);
      await stopping;
      if (!await groupGone(pid)) {
        this.audit('GROUP_NOT_REAPED', id.runId);
        return { status: 'FAILED', errorCode: 'GROUP_NOT_REAPED', exitCode, leasePath };
      }
      const result = { exitCode, leasePath };
      try {
        if (directory(outputDir) !== lease.outputInode) throw new Error('OUTPUT_CHANGED');
        permissions(outputDir, false);
      } catch {
        this.audit('FREEZE_FAILED', id.runId);
        return { ...result, status: 'FAILED', errorCode: 'FREEZE_FAILED' };
      }
      if (reason === 'TIMEOUT') return { ...result, status: 'FAILED', errorCode: reason };
      if (reason) return { ...result, status: reason };
      if (!this.valid(lease)) return { ...result, status: 'SUPERSEDED' };
      if (exitCode === EXIT_CODES.canceled) return { ...result, status: 'CANCELED' };
      if (exitCode !== EXIT_CODES.completed && exitCode !== EXIT_CODES.partial) return { ...result, status: 'FAILED' };
      lease.pendingVerify = true;
      persist();
      return { ...result, status: exitCode === EXIT_CODES.completed ? 'COMPLETED' : 'PARTIAL' };
    } finally {
      child.stdin.destroy();
      clearTimeout(timeout);
      this.running.delete(key);
    }
  }

  finishVerify(leasePath: string) {
    const m = readMarker(leasePath);
    if (this.path(m) !== leasePath || !same(m, readMarker(sidecar(m))) || !m.pendingVerify) throw new Error('INVALID_LEASE');
    m.pendingVerify = false;
    writeMarker(sidecar(m), m);
    writeMarker(leasePath, m);
  }
  private stale(m: Lease) {
    return !m.pendingVerify && (Date.now() - m.startedAt > m.maxWallClockMs + 30_000 || !this.valid(m));
  }
  private leases() {
    return readdirSync(this.root).filter(name => /^[a-f0-9]{64}\.json$/.test(name)).map(name => join(this.root, name));
  }
  private async sweep() {
    for (const path of this.leases()) {
      try {
        const m = readMarker(path);
        const intact = () => this.path(m) === path && same(m, readMarker(path)) && same(m, readMarker(sidecar(m))) &&
          directory(m.snapshotDir) === m.snapshotInode && directory(m.outputDir) === m.outputInode &&
          !overlap(m.outputDir, m.snapshotDir) && !overlap(m.outputDir, this.root) && !overlap(m.snapshotDir, this.root);
        if (!this.stale(m) || !intact()) continue;
        await this.revoke(m);
        if (!intact() || !this.stale(m)) continue;
        this.kill(m);
        if (!await groupGone(m.pgid) || !gone(m.pid) || !intact() || !this.stale(m)) continue;
        // A later attempt can share a read-only snapshot. Never remove a tree
        // while another lease references it, even when that lease is expired.
        const others = this.leases().filter(p => p !== path).map(readMarker);
        const shared = (dir: string) => others.some(o => overlap(dir, o.snapshotDir) || overlap(dir, o.outputDir));
        if (shared(m.outputDir)) continue;
        for (const dir of [m.outputDir, m.snapshotDir]) {
          if (shared(dir)) continue;
          unfreezeForCleanup(dir);
          rmSync(dir, { recursive: true });
        }
        unlinkSync(sidecar(m));
        unlinkSync(path);
      } catch { this.audit('REAPER_LEASE_UNSAFE'); }
    }
  }
  runReaperOnce() {
    return this.reaping ??= this.sweep().finally(() => { this.reaping = undefined; });
  }
  startReaper(intervalMs = 30_000) {
    this.stopReaper();
    this.timer = setInterval(() => void this.runReaperOnce().catch(() => this.audit('REAPER_FAILED')), intervalMs);
    this.timer.unref();
  }
  stopReaper() { clearInterval(this.timer); this.timer = undefined; }
}
