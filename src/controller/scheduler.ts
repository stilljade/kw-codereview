import { statfsSync } from 'node:fs';
import { isP0RiskPathMatch } from './allowlist.js';
import type { EnqueuedMrJob } from './discovery.js';

export interface DiskWatermarkInfo {
  freeBytes: number;
  freeInodes: number;
}

export interface BudgetGateState {
  blocked: boolean;
  action: 'pause_all' | 'p0_risk_only' | null;
}

export interface ScheduledJob {
  runId: string;
  projectId: string;
  mrIid: number;
  labels?: readonly string[];
  changedLines?: number;
  changedPaths?: readonly string[];
  isP0Risk?: boolean;
  enqueuedAt?: Date;
  job?: EnqueuedMrJob;
}

export interface PreflightStageResult {
  changedLines?: number;
  changedPaths?: readonly string[];
  isP0Risk?: boolean;
  data?: unknown;
}

export interface FairSchedulerOptions {
  maxWorkers?: number;
  maxPerProject?: number;
  smallMrLinesThreshold?: number;
  hotfixLabels?: readonly string[];
  starvationBoostSec?: number;
  minFreeDiskMb?: number;
  minFreeInodes?: number;
  p0RiskPathPatterns?: readonly string[];
  diskPath?: string;
  diskProbe?: () => DiskWatermarkInfo;
  isGlobalPaused?: () => boolean;
  getBudgetState?: () => BudgetGateState;
  clock?: () => Date;
  runPreflight: (job: ScheduledJob) => Promise<PreflightStageResult | void>;
  runReview: (job: ScheduledJob, preflight: PreflightStageResult) => Promise<void>;
  onDiskLow?: (info: { freeMb: number; freeInodes: number }) => void;
  onBudgetBlocked?: (job: ScheduledJob, reason: string) => void;
  onJobError?: (
    job: ScheduledJob,
    stage: 'preflight' | 'review',
    error: unknown,
  ) => Promise<void> | void;
}

interface InternalPreflightEntry {
  job: ScheduledJob;
  enqueuedAtMs: number;
  seq: number;
}

interface InternalReviewEntry {
  job: ScheduledJob;
  preflight: PreflightStageResult;
  enqueuedAtMs: number;
  seq: number;
}

function defaultDiskProbe(diskPath: string): DiskWatermarkInfo {
  const stats = statfsSync(diskPath);
  return {
    freeBytes: Number(stats.bavail) * Number(stats.bsize),
    freeInodes: Number(stats.ffree),
  };
}

/**
 * Two-stage fair concurrent scheduler:
 * - Stage 1 (Preflight): per-project serial lock (same repo serial, different repos concurrent),
 *   checks disk free MB & free inodes watermark before starting, releases project lock immediately
 *   after exporting snapshot and enqueues into Stage 2.
 * - Stage 2 (LLM Review): global concurrency <= `maxWorkers` (default 3) & per-project <= `maxPerProject`
 *   (default 2), per-project Round-Robin fairness, priority for `hotfix` labels or small MRs (< 300 lines),
 *   anti-starvation priority boost after `starvationBoostSec` (600s), FIFO tie-breaking,
 *   global pause and daily budget (`pause_all` / `p0_risk_only`) enforcement, and strict slot release
 *   only after child process reap / preemption confirmation.
 */
export class FairScheduler {
  private readonly maxWorkers: number;
  private readonly maxPerProject: number;
  private readonly smallMrLinesThreshold: number;
  private readonly hotfixLabelsLower: ReadonlySet<string>;
  private readonly starvationBoostMs: number;
  private readonly minFreeDiskBytes: number;
  private readonly minFreeInodes: number;
  private readonly p0RiskPathPatterns: readonly string[];
  private readonly diskProbe: () => DiskWatermarkInfo;
  private readonly clock: () => Date;

  private seqCounter = 0;

  // Stage 1 state (per-project serial queues)
  private readonly preflightQueues = new Map<string, InternalPreflightEntry[]>();
  private readonly activePreflightProjects = new Set<string>();

  // Stage 2 state (per-project ready queues + Round-Robin cursor)
  private readonly reviewQueues = new Map<string, InternalReviewEntry[]>();
  private readonly projectOrder: string[] = [];
  private rrIndex = 0;
  private activeWorkers = 0;
  private readonly activeByProject = new Map<string, number>();

  private readonly pendingPromises = new Set<Promise<void>>();
  private readonly queuedPreflightRunIds = new Set<string>();
  private readonly activePreflightRunIds = new Set<string>();
  private readonly queuedReviewRunIds = new Set<string>();
  private readonly activeRunIds = new Set<string>();
  private readonly preemptedRunIds = new Set<string>();

  constructor(private readonly options: FairSchedulerOptions) {
    this.maxWorkers = Math.max(1, options.maxWorkers ?? 3);
    this.maxPerProject = Math.max(1, options.maxPerProject ?? 2);
    this.smallMrLinesThreshold = options.smallMrLinesThreshold ?? 300;
    this.hotfixLabelsLower = new Set(
      (options.hotfixLabels ?? ['hotfix', 'urgent']).map((l) => l.toLowerCase()),
    );
    this.starvationBoostMs = (options.starvationBoostSec ?? 600) * 1000;
    this.minFreeDiskBytes = (options.minFreeDiskMb ?? 256) * 1024 * 1024;
    this.minFreeInodes = options.minFreeInodes ?? 1000;
    this.p0RiskPathPatterns = options.p0RiskPathPatterns ?? [];
    const diskPath = options.diskPath ?? process.cwd();
    this.diskProbe = options.diskProbe ?? (() => defaultDiskProbe(diskPath));
    this.clock = options.clock ?? (() => new Date());
  }

  private hasRunId(runId: string): boolean {
    return (
      this.queuedPreflightRunIds.has(runId) ||
      this.activePreflightRunIds.has(runId) ||
      this.queuedReviewRunIds.has(runId) ||
      this.activeRunIds.has(runId)
    );
  }

  enqueue(job: ScheduledJob): boolean {
    if (this.preemptedRunIds.has(job.runId) || this.hasRunId(job.runId)) {
      return false;
    }
    const enqueuedAtMs = (job.enqueuedAt ?? this.clock()).getTime();
    const entry: InternalPreflightEntry = {
      job,
      enqueuedAtMs,
      seq: ++this.seqCounter,
    };
    let queue = this.preflightQueues.get(job.projectId);
    if (!queue) {
      queue = [];
      this.preflightQueues.set(job.projectId, queue);
    }
    this.queuedPreflightRunIds.add(job.runId);
    queue.push(entry);
    this.pumpPreflight();
    return true;
  }

  /**
   * Direct Stage 2 enqueue helper (when preflight has already been completed externally).
   */
  enqueueReadyForReview(job: ScheduledJob, preflight: PreflightStageResult = {}): boolean {
    if (this.hasRunId(job.runId)) {
      return false;
    }
    const enqueuedAtMs = (job.enqueuedAt ?? this.clock()).getTime();
    this.queuedReviewRunIds.add(job.runId);
    this.pushReviewEntry({
      job,
      preflight,
      enqueuedAtMs,
      seq: ++this.seqCounter,
    });
    this.pumpReview();
    return true;
  }

  /**
   * Marks a queued job as preempted (removes it from pending queues immediately).
   * If already running in Stage 2, its worker slot will ONLY be freed when `runReview` finishes.
   */
  cancelQueued(runId: string): boolean {
    this.preemptedRunIds.add(runId);
    let removed = false;
    for (const [pid, q] of this.preflightQueues.entries()) {
      const idx = q.findIndex((e) => e.job.runId === runId);
      if (idx >= 0) {
        q.splice(idx, 1);
        this.queuedPreflightRunIds.delete(runId);
        removed = true;
        if (q.length === 0) this.preflightQueues.delete(pid);
      }
    }
    for (const [pid, q] of this.reviewQueues.entries()) {
      const idx = q.findIndex((e) => e.job.runId === runId);
      if (idx >= 0) {
        q.splice(idx, 1);
        this.queuedReviewRunIds.delete(runId);
        removed = true;
        if (q.length === 0) this.reviewQueues.delete(pid);
      }
    }
    return removed;
  }

  /**
   * Re-evaluates disk watermarks, pause flags, and budget gates to resume dispatching queued jobs.
   */
  tick(): void {
    this.pumpPreflight();
    this.pumpReview();
  }

  stats(): {
    activePreflights: number;
    queuedPreflights: number;
    activeWorkers: number;
    queuedReviews: number;
    activeByProject: Record<string, number>;
  } {
    let queuedPreflights = 0;
    for (const q of this.preflightQueues.values()) queuedPreflights += q.length;
    let queuedReviews = 0;
    for (const q of this.reviewQueues.values()) queuedReviews += q.length;
    return {
      activePreflights: this.activePreflightProjects.size,
      queuedPreflights,
      activeWorkers: this.activeWorkers,
      queuedReviews,
      activeByProject: Object.fromEntries(this.activeByProject.entries()),
    };
  }

  /**
   * Waits until all currently running tasks finish (and any newly triggered work completes).
   */
  async drain(): Promise<void> {
    while (this.pendingPromises.size > 0) {
      await Promise.all([...this.pendingPromises]);
    }
  }

  private checkDiskHealthy(): boolean {
    try {
      const info = this.diskProbe();
      if (info.freeBytes < this.minFreeDiskBytes || info.freeInodes < this.minFreeInodes) {
        this.options.onDiskLow?.({
          freeMb: Math.floor(info.freeBytes / (1024 * 1024)),
          freeInodes: info.freeInodes,
        });
        return false;
      }
      return true;
    } catch {
      this.options.onDiskLow?.({ freeMb: 0, freeInodes: 0 });
      return false;
    }
  }

  private pumpPreflight(): void {
    if (this.options.isGlobalPaused?.()) return;

    for (const [projectId, queue] of this.preflightQueues.entries()) {
      if (queue.length === 0) {
        this.preflightQueues.delete(projectId);
        continue;
      }
      // Stage 1: strictly serial per project, concurrent across different projects
      if (this.activePreflightProjects.has(projectId)) continue;
      if (!this.checkDiskHealthy()) return;

      let entry: InternalPreflightEntry | undefined;
      while (queue.length > 0) {
        const candidate = queue.shift()!;
        this.queuedPreflightRunIds.delete(candidate.job.runId);
        if (!this.preemptedRunIds.has(candidate.job.runId)) {
          entry = candidate;
          break;
        }
      }
      if (queue.length === 0) this.preflightQueues.delete(projectId);
      if (!entry) {
        continue;
      }

      this.activePreflightProjects.add(projectId);
      this.activePreflightRunIds.add(entry.job.runId);
      const task = (async () => {
        let preflightResult: PreflightStageResult = {};
        let succeeded = false;
        try {
          const out = await this.options.runPreflight(entry.job);
          if (out) preflightResult = out;
          succeeded = true;
        } catch (error) {
          try {
            await this.options.onJobError?.(entry.job, 'preflight', error);
          } catch {
            // Never let onJobError callback failure escape into an unhandled rejection
          }
        } finally {
          // Immediately release project preflight lock once snapshot export finishes
          this.activePreflightProjects.delete(projectId);
          this.activePreflightRunIds.delete(entry.job.runId);
        }

        if (succeeded && !this.preemptedRunIds.has(entry.job.runId)) {
          const mergedJob: ScheduledJob = {
            ...entry.job,
            changedLines: preflightResult.changedLines ?? entry.job.changedLines,
            changedPaths: preflightResult.changedPaths ?? entry.job.changedPaths,
            isP0Risk: preflightResult.isP0Risk ?? entry.job.isP0Risk,
          };
          this.queuedReviewRunIds.add(mergedJob.runId);
          this.pushReviewEntry({
            job: mergedJob,
            preflight: preflightResult,
            enqueuedAtMs: entry.enqueuedAtMs,
            seq: entry.seq,
          });
        }

        this.pumpPreflight();
        this.pumpReview();
      })();

      this.trackPromise(task);
    }
  }

  private pushReviewEntry(entry: InternalReviewEntry): void {
    const { projectId } = entry.job;
    let queue = this.reviewQueues.get(projectId);
    if (!queue) {
      queue = [];
      this.reviewQueues.set(projectId, queue);
    }
    queue.push(entry);
    if (!this.projectOrder.includes(projectId)) {
      this.projectOrder.push(projectId);
    }
  }

  private computePriorityTier(entry: InternalReviewEntry, nowMs: number): number {
    const labels = entry.job.labels ?? [];
    const isHotfix = labels.some((l) => this.hotfixLabelsLower.has(l.toLowerCase()));
    const isSmallMr =
      entry.job.changedLines !== undefined &&
      entry.job.changedLines < this.smallMrLinesThreshold;
    const isStarved = nowMs - entry.enqueuedAtMs >= this.starvationBoostMs;
    if (isHotfix || isSmallMr || isStarved) return 1;
    return 0;
  }

  private isBudgetEligible(
    entry: InternalReviewEntry,
    budgetState: BudgetGateState,
  ): boolean {
    if (!budgetState.blocked) return true;
    if (budgetState.action === 'pause_all') return false;
    if (budgetState.action === 'p0_risk_only') {
      if (entry.job.isP0Risk === true) return true;
      return isP0RiskPathMatch(entry.job.changedPaths ?? [], this.p0RiskPathPatterns);
    }
    return false;
  }

  private pickNextReviewEntry(
    nowMs: number,
    budgetState: BudgetGateState,
  ): { projectId: string; entry: InternalReviewEntry } | undefined {
    const projectCount = this.projectOrder.length;
    if (projectCount === 0) return undefined;

    type Candidate = {
      orderIdx: number;
      projectId: string;
      entryIdx: number;
      entry: InternalReviewEntry;
      tier: number;
    };

    const candidates: Candidate[] = [];

    for (let offset = 0; offset < projectCount; offset++) {
      const orderIdx = (this.rrIndex + offset) % projectCount;
      const projectId = this.projectOrder[orderIdx]!;
      const activeForProj = this.activeByProject.get(projectId) ?? 0;
      if (activeForProj >= this.maxPerProject) continue;

      const queue = this.reviewQueues.get(projectId);
      if (!queue || queue.length === 0) continue;

      let bestIdx = -1;
      let bestTier = -1;
      for (let i = 0; i < queue.length; i++) {
        const item = queue[i]!;
        if (!this.isBudgetEligible(item, budgetState)) continue;
        const tier = this.computePriorityTier(item, nowMs);
        if (
          bestIdx === -1 ||
          tier > bestTier ||
          (tier === bestTier &&
            (item.enqueuedAtMs < queue[bestIdx]!.enqueuedAtMs ||
              (item.enqueuedAtMs === queue[bestIdx]!.enqueuedAtMs &&
                item.seq < queue[bestIdx]!.seq)))
        ) {
          bestIdx = i;
          bestTier = tier;
        }
      }

      if (bestIdx >= 0) {
        candidates.push({
          orderIdx,
          projectId,
          entryIdx: bestIdx,
          entry: queue[bestIdx]!,
          tier: bestTier,
        });
      }
    }

    if (candidates.length === 0) return undefined;

    // Pick highest tier across eligible projects; among equal tiers, preserve Round-Robin order
    // (or FIFO when two high-tier items exist in the same project, already handled above).
    let chosen = candidates[0]!;
    for (let i = 1; i < candidates.length; i++) {
      const cand = candidates[i]!;
      if (cand.tier > chosen.tier) {
        chosen = cand;
      }
    }

    const queue = this.reviewQueues.get(chosen.projectId)!;
    queue.splice(chosen.entryIdx, 1);
    this.queuedReviewRunIds.delete(chosen.entry.job.runId);
    if (queue.length === 0) {
      this.reviewQueues.delete(chosen.projectId);
    }
    this.rrIndex = (chosen.orderIdx + 1) % this.projectOrder.length;
    return { projectId: chosen.projectId, entry: chosen.entry };
  }

  private pumpReview(): void {
    if (this.options.isGlobalPaused?.()) return;

    const budgetState: BudgetGateState = this.options.getBudgetState?.() ?? {
      blocked: false,
      action: null,
    };

    if (budgetState.blocked && budgetState.action === 'pause_all') {
      for (const queue of this.reviewQueues.values()) {
        for (const item of queue) {
          this.options.onBudgetBlocked?.(item.job, 'daily_budget_pause_all');
        }
      }
      return;
    }

    const nowMs = this.clock().getTime();
    while (this.activeWorkers < this.maxWorkers) {
      const picked = this.pickNextReviewEntry(nowMs, budgetState);
      if (!picked) {
        if (budgetState.blocked && budgetState.action === 'p0_risk_only') {
          for (const queue of this.reviewQueues.values()) {
            for (const item of queue) {
              if (!this.isBudgetEligible(item, budgetState)) {
                this.options.onBudgetBlocked?.(item.job, 'daily_budget_p0_risk_only');
              }
            }
          }
        }
        break;
      }

      const { projectId, entry } = picked;
      if (this.preemptedRunIds.has(entry.job.runId)) {
        continue;
      }

      this.activeWorkers += 1;
      this.activeByProject.set(projectId, (this.activeByProject.get(projectId) ?? 0) + 1);
      this.activeRunIds.add(entry.job.runId);

      const task = (async () => {
        try {
          await this.options.runReview(entry.job, entry.preflight);
        } catch (error) {
          try {
            await this.options.onJobError?.(entry.job, 'review', error);
          } catch {
            // Never let onJobError callback failure escape into an unhandled rejection
          }
        } finally {
          // Slot is strictly decremented ONLY after runReview (child reap / preemption) completes
          this.activeWorkers -= 1;
          const remaining = (this.activeByProject.get(projectId) ?? 1) - 1;
          if (remaining <= 0) this.activeByProject.delete(projectId);
          else this.activeByProject.set(projectId, remaining);
          this.activeRunIds.delete(entry.job.runId);
          this.pumpReview();
        }
      })();

      this.trackPromise(task);
    }
  }

  private trackPromise(promise: Promise<void>): void {
    this.pendingPromises.add(promise);
    void promise.finally(() => {
      this.pendingPromises.delete(promise);
    });
  }
}
