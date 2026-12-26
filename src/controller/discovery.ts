import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import type { IncomingHttpHeaders } from 'node:http';
import fastify, { type FastifyInstance } from 'fastify';
import { computeReviewKey } from '../contracts/index.js';
import type { ProjectRoutes } from '../publisher/feishu-aggregator/config.js';
import { inTransaction } from '../storage/db.js';
import type { StorageRepository } from '../storage/repository.js';
import {
  DEFAULT_REVIEW_POLICY,
  parseControlSwitches,
  resolveEffectiveAllowlist,
  resolveProjectPublishMode,
  type ReviewPolicy,
} from './allowlist.js';
import {
  processNoteCommand,
  type ProcessNoteCommandResult,
} from './commands.js';

const HEX_SHA_PATTERN = /^[0-9a-f]{7,64}$/i;
const DRAFT_TITLE_PATTERN = /^\s*(?:draft|wip)\s*:/i;

function sha256Buf(value: string): Buffer {
  return createHash('sha256').update(value, 'utf8').digest();
}

function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function singleHeader(headers: IncomingHttpHeaders, name: string): string | undefined {
  const value = headers[name.toLowerCase()];
  if (Array.isArray(value)) return value.length === 1 ? value[0] : undefined;
  return typeof value === 'string' ? value : undefined;
}

function normalizeHost(raw: string): string {
  return raw.trim().toLowerCase();
}

function monotonicNow(existingOccurredAt: string | undefined, now: Date): Date {
  if (!existingOccurredAt) return now;
  const prevMs = Date.parse(existingOccurredAt);
  if (!Number.isFinite(prevMs)) return now;
  return prevMs > now.getTime() ? new Date(prevMs) : now;
}

function parsePositiveIntId(raw: unknown): number | undefined {
  if (typeof raw === 'number' && Number.isSafeInteger(raw) && raw > 0) {
    return raw;
  }
  if (typeof raw === 'string' && /^[1-9]\d*$/.test(raw.trim())) {
    const num = Number(raw.trim());
    if (Number.isSafeInteger(num) && num > 0) return num;
  }
  return undefined;
}

export interface WebhookValidationOptions {
  webhookSecret: string;
  allowedHosts: readonly string[];
  allowedOrigins?: readonly string[];
}

export type WebhookValidationResult =
  | { ok: true }
  | { ok: false; statusCode: 401 | 403; reason: string };

/**
 * PM-448 Webhook request guard:
 * - Constant-time `timingSafeEqual` verification of `X-Gitlab-Token`
 * - Strict `Host` allowlist check
 * - Explicit `Origin` allowlist check whenever `Origin` is present (wildcard `*` forbidden)
 */
export function validateWebhookRequest(
  headers: IncomingHttpHeaders,
  options: WebhookValidationOptions,
): WebhookValidationResult {
  const expectedSecret = options.webhookSecret?.trim();
  if (!expectedSecret) {
    return { ok: false, statusCode: 401, reason: 'webhook_secret_unconfigured' };
  }

  const providedToken = singleHeader(headers, 'x-gitlab-token')?.trim();
  if (
    !providedToken ||
    !timingSafeEqual(sha256Buf(providedToken), sha256Buf(expectedSecret))
  ) {
    return { ok: false, statusCode: 401, reason: 'invalid_webhook_token' };
  }

  const rawHost = singleHeader(headers, 'host');
  const allowedHosts = new Set(
    options.allowedHosts
      .map(normalizeHost)
      .filter((h) => h.length > 0 && h !== '*'),
  );
  if (!rawHost || allowedHosts.size === 0) {
    return { ok: false, statusCode: 403, reason: 'forbidden_host' };
  }
  const hostNormalized = normalizeHost(rawHost);
  const hostWithoutPort = hostNormalized.replace(/:\d+$/, '');
  if (!allowedHosts.has(hostNormalized) && !allowedHosts.has(hostWithoutPort)) {
    return { ok: false, statusCode: 403, reason: 'forbidden_host' };
  }

  const rawOrigin = singleHeader(headers, 'origin')?.trim();
  if (rawOrigin !== undefined && rawOrigin.length > 0) {
    const allowedOrigins = new Set(
      (options.allowedOrigins ?? [])
        .map((o) => o.trim().toLowerCase())
        .filter((o) => o.length > 0 && o !== '*'),
    );
    if (!allowedOrigins.has(rawOrigin.toLowerCase())) {
      return { ok: false, statusCode: 403, reason: 'forbidden_origin' };
    }
  }

  return { ok: true };
}

export interface GitLabDiffRefs {
  base_sha?: string | null;
  start_sha?: string | null;
  head_sha?: string | null;
}

export interface GitLabMergeRequestInput {
  project_id: number;
  iid: number;
  title?: string;
  state: string;
  draft?: boolean;
  work_in_progress?: boolean;
  target_branch: string;
  target_sha?: string | null;
  source_branch?: string;
  sha?: string | null;
  updated_at?: string;
  web_url?: string;
  labels?: string[];
  author?: { username?: string };
  head_commit_author_username?: string;
  last_commit?: { author?: { username?: string; name?: string } };
  diff_refs?: GitLabDiffRefs | null;
}

export interface PreviousUnresolvedFindingRef {
  findingId: string;
  fingerprint: string;
  path: string;
  severity: 'P0' | 'P1' | 'P2';
  summary: string;
}

export interface EnqueuedMrJob {
  runId: string;
  projectId: string;
  mrIid: number;
  reviewKey: string;
  baseSha: string;
  startSha: string;
  headSha: string;
  targetBranch: string;
  targetShaSnapshot?: string;
  mrAuthorUsername: string;
  headCommitAuthorUsername?: string;
  previousSummaryNoteId?: number;
  previousUnresolvedFindings: PreviousUnresolvedFindingRef[];
  labels: string[];
  mrTitle: string;
  mrUrl?: string;
  triggerSource: string;
}

export type IngestMergeRequestResult =
  | { action: 'skipped_allowlist' }
  | { action: 'superseded_closed'; supersededRunIds: string[] }
  | { action: 'skipped_draft'; runId: string; supersededRunIds: string[] }
  | { action: 'diff_refs_pending'; retryAfterMs: number; attempt: number }
  | { action: 'skipped_unchanged'; reviewKey: string; existingRunId: string }
  | {
      action: 'skipped_stale';
      status: 'skipped_stale_event';
      reason: 'stale_mr_snapshot';
      existingRunId?: string;
      latestUpdatedAt: string;
    }
  | { action: 'enqueued'; job: EnqueuedMrJob; supersededRunIds: string[] };

export interface WebhookDispatchedEvent {
  eventType: 'merge_request' | 'note';
  rawEventType: string;
  eventId: string;
  pendingKey: string;
  projectId: string;
  mrIid: number | null;
  noteId: number | null;
  payload: Record<string, unknown>;
}

export interface PendingWebhookEventDetails {
  status: 'pending' | 'consumed' | 'ignored';
  eventType: 'merge_request' | 'note';
  eventId: string;
  projectId: string;
  mrIid: number | null;
  noteId?: number | null;
  payload: Record<string, unknown>;
  consumedAt?: string;
}

export interface PendingCommandReviewDetails {
  status: 'pending' | 'done' | 'skipped_allowlist' | 'skipped_publish_off';
  runId: string;
  projectId: string;
  mrIid: number;
  noteId: number;
  actorId: string;
  requestedAt: string;
  result?: string;
  completedAt?: string;
}

export interface PendingDiffRefsDetails {
  status: 'pending' | 'done';
  projectId: string;
  mrIid: number;
  nextRetryAt: string;
  attempts: number;
  completedAt?: string;
}

export interface DiscoveryResumeDetails {
  status: 'pending' | 'done';
  nextPage?: number;
  boundaryCursor?: string | null;
  startedAt?: string;
  completedAt?: string;
  maxUpdatedAt?: string;
  scannedCount?: number;
  maxNoteId?: number;
  prevTotal?: number | null;
  prevPageTailKey?: string | null;
}

function mrPageTailKey(items: readonly GitLabMergeRequestInput[]): string | null {
  if (items.length === 0) return null;
  const last = items[items.length - 1]!;
  return `${last.project_id}:${last.iid}`;
}

function parseNonNegativeIntHeader(raw: string | null): number | null {
  if (raw === null) return null;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const num = Number(trimmed);
  return Number.isSafeInteger(num) && num >= 0 ? num : null;
}

function resolveNextPage(
  currentPage: number,
  nextPageHeader: string | null,
  itemCount: number,
): number | null {
  if (nextPageHeader !== null) {
    const trimmed = nextPageHeader.trim();
    if (trimmed === '') return null;
    const parsed = Number(trimmed);
    return Number.isSafeInteger(parsed) && parsed > currentPage ? parsed : currentPage + 1;
  }
  return itemCount >= 100 ? currentPage + 1 : null;
}

export interface DiscoveryServiceOptions {
  repository: StorageRepository;
  routes: ProjectRoutes;
  gitlabBaseUrl: string;
  gitlabReadToken: string;
  botUsername: string;
  policy?: ReviewPolicy;
  env?: NodeJS.ProcessEnv;
  gitlabFetch?: typeof fetch;
  clock?: () => Date;
  timeoutMs?: number;
  maxPages?: number;
  resolveRuleSetVersion?: (projectId: number) => Promise<string> | string;
  onPreempt?: (runId: string, fencingToken: number) => Promise<void> | void;
  onJobEnqueued?: (job: EnqueuedMrJob) => Promise<void> | void;
}

export interface PollOnceSummary {
  allowlistOk: boolean;
  backfilledProjects: number[];
  polledScopes: string[];
  truncatedScopes: string[];
  scannedMrs: number;
  enqueuedRuns: string[];
  errors: string[];
}

export interface WebhookServerOptions {
  repository: StorageRepository;
  webhookSecret: string;
  allowedHosts: readonly string[];
  allowedOrigins?: readonly string[];
  webhookPath?: string;
  routes?: ProjectRoutes;
  env?: NodeJS.ProcessEnv;
  isProjectAllowed?: (projectId: number) => boolean;
  clock?: () => Date;
  onEvent: (event: WebhookDispatchedEvent) => Promise<void> | void;
}

function normalizeGitLabBaseUrl(rawUrl: string): string {
  const parsed = new URL(rawUrl);
  const isLocalHttp =
    parsed.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(parsed.hostname);
  if (
    parsed.username ||
    parsed.password ||
    parsed.search ||
    parsed.hash ||
    !(parsed.protocol === 'https:' || isLocalHttp)
  ) {
    throw new Error('Invalid GitLab base URL');
  }
  return parsed.href.replace(/\/+$/, '');
}

function isDraftMr(mr: Pick<GitLabMergeRequestInput, 'draft' | 'work_in_progress' | 'title'>): boolean {
  return (
    mr.draft === true ||
    mr.work_in_progress === true ||
    DRAFT_TITLE_PATTERN.test(mr.title ?? '')
  );
}

function hasCompleteDiffRefs(
  refs: GitLabDiffRefs | null | undefined,
): refs is { base_sha: string; start_sha: string; head_sha: string } {
  return Boolean(
    refs &&
      typeof refs.base_sha === 'string' &&
      HEX_SHA_PATTERN.test(refs.base_sha) &&
      typeof refs.start_sha === 'string' &&
      HEX_SHA_PATTERN.test(refs.start_sha) &&
      typeof refs.head_sha === 'string' &&
      HEX_SHA_PATTERN.test(refs.head_sha),
  );
}

function extractSummaryNoteId(receiptJson: string | null): number | undefined {
  if (!receiptJson) return undefined;
  try {
    const parsed = JSON.parse(receiptJson) as {
      summary_note_id?: unknown;
      note_id?: unknown;
      discussion_url?: unknown;
    } | null;
    if (!parsed || typeof parsed !== 'object') return undefined;
    if (
      typeof parsed.summary_note_id === 'number' &&
      Number.isSafeInteger(parsed.summary_note_id) &&
      parsed.summary_note_id > 0
    ) {
      return parsed.summary_note_id;
    }
    if (
      typeof parsed.note_id === 'number' &&
      Number.isSafeInteger(parsed.note_id) &&
      parsed.note_id > 0
    ) {
      return parsed.note_id;
    }
    if (typeof parsed.discussion_url === 'string') {
      const m = /#note_(\d+)$/.exec(parsed.discussion_url);
      if (m) {
        const id = Number(m[1]);
        if (Number.isSafeInteger(id) && id > 0) return id;
      }
    }
  } catch {
    return undefined;
  }
  return undefined;
}

function parseWebhookLabels(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item === 'string' && item.trim()) {
      out.push(item.trim());
    } else if (item && typeof item === 'object' && typeof (item as { title?: unknown }).title === 'string') {
      const title = String((item as { title: string }).title).trim();
      if (title) out.push(title);
    }
  }
  return out;
}

function extractMrFromWebhookPayload(
  projectId: number,
  mrIid: number,
  payload: Record<string, unknown>,
): GitLabMergeRequestInput | null {
  const attrs = payload.object_attributes;
  if (!attrs || typeof attrs !== 'object' || Array.isArray(attrs)) return null;
  const oa = attrs as Record<string, unknown>;
  const state = typeof oa.state === 'string' ? oa.state : undefined;
  const targetBranch = typeof oa.target_branch === 'string' ? oa.target_branch : undefined;
  if (!state || !targetBranch) return null;

  const userObj =
    payload.user && typeof payload.user === 'object' && !Array.isArray(payload.user)
      ? (payload.user as Record<string, unknown>)
      : undefined;
  const lastCommit =
    oa.last_commit && typeof oa.last_commit === 'object' && !Array.isArray(oa.last_commit)
      ? (oa.last_commit as Record<string, unknown>)
      : undefined;
  const lastCommitAuthor =
    lastCommit?.author && typeof lastCommit.author === 'object' && !Array.isArray(lastCommit.author)
      ? (lastCommit.author as Record<string, unknown>)
      : undefined;
  const diffRefs =
    oa.diff_refs && typeof oa.diff_refs === 'object' && !Array.isArray(oa.diff_refs)
      ? (oa.diff_refs as GitLabDiffRefs)
      : undefined;

  return {
    project_id: projectId,
    iid: mrIid,
    title: typeof oa.title === 'string' ? oa.title : undefined,
    state,
    draft: typeof oa.draft === 'boolean' ? oa.draft : undefined,
    work_in_progress: typeof oa.work_in_progress === 'boolean' ? oa.work_in_progress : undefined,
    target_branch: targetBranch,
    target_sha: typeof oa.target_sha === 'string' ? oa.target_sha : undefined,
    source_branch: typeof oa.source_branch === 'string' ? oa.source_branch : undefined,
    sha: typeof lastCommit?.id === 'string' ? lastCommit.id : typeof oa.sha === 'string' ? oa.sha : undefined,
    updated_at: typeof oa.updated_at === 'string' ? oa.updated_at : undefined,
    web_url: typeof oa.url === 'string' ? oa.url : typeof oa.web_url === 'string' ? oa.web_url : undefined,
    labels: parseWebhookLabels(payload.labels ?? oa.labels),
    author: typeof userObj?.username === 'string' ? { username: userObj.username } : undefined,
    head_commit_author_username:
      typeof lastCommitAuthor?.username === 'string' ? lastCommitAuthor.username : undefined,
    last_commit:
      lastCommitAuthor
        ? {
            author: {
              username: typeof lastCommitAuthor.username === 'string' ? lastCommitAuthor.username : undefined,
              name: typeof lastCommitAuthor.name === 'string' ? lastCommitAuthor.name : undefined,
            },
          }
        : undefined,
    diff_refs: diffRefs,
  };
}

/**
 * Creates the Webhook Fastify server (only used in `webhook`, `webhook_with_fallback`, or `hybrid` modes).
 * Enforces:
 * - Fail-closed requirement for `onEvent`
 * - PM-448 checks (Token, Host, Origin)
 * - Effective project allowlist filtering BEFORE any DB persistence (unregistered -> 202 `{ ignored: true }`)
 * - Durable persistence of `pending_webhook_event` BEFORE returning `202 Accepted`
 * - Strictly NEVER mounts `/dashboard` or unrelated routes
 */
export async function createWebhookServer(
  options: WebhookServerOptions,
): Promise<FastifyInstance> {
  if (typeof options.onEvent !== 'function') {
    throw new Error('createWebhookServer requires an onEvent handler');
  }

  const app = fastify({ logger: false });
  const webhookPath = options.webhookPath ?? '/webhooks/gitlab';
  const clock = options.clock ?? (() => new Date());

  const isProjectAllowed = (projectId: number): boolean => {
    if (!Number.isSafeInteger(projectId) || projectId <= 0) return false;
    if (options.isProjectAllowed) {
      return options.isProjectAllowed(projectId);
    }
    if (options.routes) {
      const allowlist = resolveEffectiveAllowlist(options.routes, options.env ?? process.env);
      return allowlist.ok && allowlist.allowedProjectIds.has(projectId);
    }
    return false;
  };

  app.post(webhookPath, async (request, reply) => {
    const check = validateWebhookRequest(request.headers, {
      webhookSecret: options.webhookSecret,
      allowedHosts: options.allowedHosts,
      allowedOrigins: options.allowedOrigins,
    });
    if (!check.ok) {
      return reply.code(check.statusCode).send({ error: check.reason });
    }

    const payload =
      request.body && typeof request.body === 'object' && !Array.isArray(request.body)
        ? (request.body as Record<string, unknown>)
        : {};
    const rawEventType = singleHeader(request.headers, 'x-gitlab-event') ?? 'unknown';
    const headerEventId = singleHeader(request.headers, 'x-gitlab-event-uuid')?.trim();
    const eventId =
      headerEventId && headerEventId.length > 0
        ? headerEventId
        : sha256Hex(JSON.stringify({ eventType: rawEventType, payload }));

    const projectObj =
      payload.project && typeof payload.project === 'object' && !Array.isArray(payload.project)
        ? (payload.project as Record<string, unknown>)
        : undefined;
    const objectAttrs =
      payload.object_attributes &&
      typeof payload.object_attributes === 'object' &&
      !Array.isArray(payload.object_attributes)
        ? (payload.object_attributes as Record<string, unknown>)
        : undefined;
    const mergeRequestObj =
      payload.merge_request &&
      typeof payload.merge_request === 'object' &&
      !Array.isArray(payload.merge_request)
        ? (payload.merge_request as Record<string, unknown>)
        : undefined;
    const userObj =
      payload.user && typeof payload.user === 'object' && !Array.isArray(payload.user)
        ? (payload.user as Record<string, unknown>)
        : undefined;

    // Filter against effective project allowlist BEFORE any DB write
    const projectIdNum = parsePositiveIntId(projectObj?.id ?? payload.project_id);
    if (projectIdNum === undefined || !isProjectAllowed(projectIdNum)) {
      return reply.code(202).send({ accepted: true, ignored: true, eventId });
    }

    const lowerEvent = rawEventType.toLowerCase();
    const isNote = lowerEvent.includes('note') || payload.object_kind === 'note';
    const isMergeRequest =
      !isNote &&
      (lowerEvent.includes('merge request') || payload.object_kind === 'merge_request');
    if (!isNote && !isMergeRequest) {
      return reply.code(202).send({ accepted: true, ignored: true, eventId });
    }

    const projectId = String(projectIdNum);
    const mrIid = parsePositiveIntId(mergeRequestObj?.iid ?? objectAttrs?.iid) ?? null;
    const noteId = isNote ? parsePositiveIntId(objectAttrs?.id) ?? null : null;
    const actorId = userObj?.id !== undefined ? String(userObj.id) : null;
    const pendingKey = `wh:${eventId}`;
    const now = clock();
    const nowIso = now.toISOString();

    const duplicate = inTransaction(options.repository.db, (): boolean => {
      if (isMergeRequest) {
        const inserted = options.repository.db
          .prepare(
            `INSERT INTO webhook_events(
               source, event_id, project_id, mr_iid, note_id, actor_id, occurred_at, processing_result
             ) VALUES ('webhook', ?, ?, ?, NULL, ?, ?, 'queued')
             ON CONFLICT DO NOTHING`,
          )
          .run(eventId, projectId, mrIid, actorId, nowIso);
        if (inserted.changes === 0) {
          return true;
        }
        options.repository.upsertAuditCursor(
          'pending_webhook_event',
          pendingKey,
          {
            status: 'pending',
            eventType: 'merge_request',
            eventId,
            projectId,
            mrIid,
            payload,
          } satisfies PendingWebhookEventDetails,
          now,
        );
        return false;
      }

      // Note event: persist durable pending_webhook_event before 202;
      // webhook_events deduplication by (project_id, mr_iid, note_id) is handled in processNoteCommand.
      const existingPending = options.repository.getAuditCursor<PendingWebhookEventDetails>(
        'pending_webhook_event',
        pendingKey,
      );
      if (existingPending) {
        return true;
      }
      options.repository.upsertAuditCursor(
        'pending_webhook_event',
        pendingKey,
        {
          status: 'pending',
          eventType: 'note',
          eventId,
          projectId,
          mrIid,
          noteId,
          payload,
        } satisfies PendingWebhookEventDetails,
        now,
      );
      return false;
    });

    if (!duplicate) {
      const dispatchedEvent: WebhookDispatchedEvent = {
        eventType: isNote ? 'note' : 'merge_request',
        rawEventType,
        eventId,
        pendingKey,
        projectId,
        mrIid,
        noteId,
        payload,
      };
      setImmediate(() => {
        void Promise.resolve(options.onEvent(dispatchedEvent))
          .then(() => {
            try {
              const current = options.repository.getAuditCursor<PendingWebhookEventDetails>(
                'pending_webhook_event',
                pendingKey,
              );
              const doneAt = monotonicNow(current?.occurredAt, clock());
              options.repository.upsertAuditCursor(
                'pending_webhook_event',
                pendingKey,
                {
                  ...(current?.details ?? {
                    eventType: dispatchedEvent.eventType,
                    eventId,
                    projectId,
                    mrIid,
                    ...(isNote ? { noteId } : {}),
                    payload,
                  }),
                  status: 'consumed',
                  consumedAt: doneAt.toISOString(),
                } satisfies PendingWebhookEventDetails,
                doneAt,
              );
              if (isMergeRequest) {
                options.repository.db
                  .prepare(
                    `UPDATE webhook_events SET processing_result = 'consumed'
                     WHERE source = 'webhook' AND event_id = ?`,
                  )
                  .run(eventId);
              }
            } catch {
              // Ignore DB writes if server/DB already closed during graceful shutdown
            }
          })
          .catch(() => {
            try {
              options.repository.recordAudit('webhook_async_dispatch_failed', clock());
            } catch {
              // Ignore if DB already closed
            }
          });
      });
    }

    return reply.code(202).send({ accepted: true, duplicate, eventId });
  });

  return app;
}

class GitLabHttpError extends Error {
  constructor(
    readonly status: number,
    readonly pathAndQuery: string,
  ) {
    super(`GitLab GET ${pathAndQuery} failed with HTTP ${status}`);
    this.name = 'GitLabHttpError';
  }
}

export class DiscoveryService {
  private readonly repo: StorageRepository;
  private readonly policy: ReviewPolicy;
  private readonly fetchImpl: typeof fetch;
  private readonly clock: () => Date;
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly maxPages: number;
  private activePoll?: Promise<PollOnceSummary>;

  constructor(private readonly options: DiscoveryServiceOptions) {
    this.repo = options.repository;
    this.policy = options.policy ?? DEFAULT_REVIEW_POLICY;
    this.fetchImpl = options.gitlabFetch ?? fetch;
    this.clock = options.clock ?? (() => new Date());
    this.baseUrl = normalizeGitLabBaseUrl(options.gitlabBaseUrl);
    this.timeoutMs = options.timeoutMs ?? 10_000;
    this.maxPages = Math.max(1, options.maxPages ?? 50);
  }

  private getEffectiveAllowlist() {
    return resolveEffectiveAllowlist(this.options.routes, this.options.env ?? process.env);
  }

  private async gitlabGetJson<T>(
    pathAndQuery: string,
  ): Promise<{ data: T; nextPage: string | null; totalCount: number | null }> {
    const res = await this.fetchImpl(`${this.baseUrl}${pathAndQuery}`, {
      method: 'GET',
      redirect: 'error',
      signal: AbortSignal.timeout(this.timeoutMs),
      headers: { 'PRIVATE-TOKEN': this.options.gitlabReadToken },
    });
    if (!res.ok) {
      void res.body?.cancel().catch(() => undefined);
      throw new GitLabHttpError(res.status, pathAndQuery);
    }
    const data = (await res.json()) as T;
    const nextPage = res.headers.get('x-next-page');
    const totalCount = parseNonNegativeIntHeader(res.headers.get('x-total'));
    return { data, nextPage, totalCount };
  }

  private async fetchMergeRequestDetail(
    projectId: string | number,
    mrIid: number,
  ): Promise<GitLabMergeRequestInput> {
    const { data } = await this.gitlabGetJson<GitLabMergeRequestInput>(
      `/api/v4/projects/${encodeURIComponent(String(projectId))}/merge_requests/${mrIid}`,
    );
    if (!data || typeof data !== 'object' || Array.isArray(data)) {
      throw new Error(`Unexpected non-object MR detail for ${projectId}!${mrIid}`);
    }
    return {
      ...data,
      project_id: data.project_id ?? Number(projectId),
      iid: data.iid ?? mrIid,
    };
  }

  /**
   * Atomically revokes active jobs for an MR inside an already-open SQLite transaction.
   * Mirrors `StorageRepository.revokeLease(..., 'SUPERSEDED', now)` without nested BEGIN IMMEDIATE.
   */
  private revokeActiveJobsInTx(
    projectId: string,
    mrIid: number,
    now: Date,
  ): Array<{ runId: string; fencingToken: number }> {
    const nowIso = now.toISOString();
    const activeRows = this.repo.db
      .prepare(
        `SELECT run_id, fencing_token FROM review_jobs
         WHERE project_id = ? AND mr_iid = ?
           AND execution_status IN ('RECEIVED','QUEUED','PREFLIGHT','RUNNING','VERIFYING')`,
      )
      .all(projectId, mrIid) as Array<{ run_id: string; fencing_token: number }>;

    const superseded: Array<{ runId: string; fencingToken: number }> = [];
    for (const active of activeRows) {
      const updated = this.repo.db
        .prepare(
          `UPDATE review_jobs
           SET fencing_token = fencing_token + 1,
               lease_owner = NULL,
               lease_expires_at = NULL,
               execution_status = 'SUPERSEDED',
               updated_at = ?
           WHERE run_id = ? AND fencing_token = ?
             AND execution_status NOT IN ('CANCELED','SUPERSEDED')
           RETURNING fencing_token`,
        )
        .get(nowIso, active.run_id, active.fencing_token);
      if (!updated) continue;

      const revokedDeliveries = this.repo.db
        .prepare(
          `UPDATE publish_deliveries
           SET delivery_status = CASE
             WHEN send_started_at IS NOT NULL THEN 'AMBIGUOUS'
             WHEN channel = 'feishu' THEN 'SKIPPED'
             ELSE 'SUPERSEDED' END,
             updated_at = ?
           WHERE run_id = ? AND delivery_status IN ('PENDING','RETRY_WAIT')
           RETURNING delivery_key, channel, item_type, delivery_status`,
        )
        .all(nowIso, active.run_id) as Array<{
        delivery_key: string;
        channel: string;
        item_type: string;
        delivery_status: string;
      }>;

      for (const delivery of revokedDeliveries) {
        if (
          delivery.channel === 'gitlab' &&
          delivery.item_type === 'summary' &&
          delivery.delivery_status === 'SUPERSEDED'
        ) {
          this.repo.cascadeOnGitLabSuperseded(String(delivery.delivery_key), now);
        }
      }

      superseded.push({ runId: active.run_id, fencingToken: active.fencing_token });
    }
    return superseded;
  }

  private markPendingDiffRefsDone(projectId: string, mrIid: number, now: Date): void {
    const key = `diff_refs:${projectId}:${mrIid}`;
    const existing = this.repo.getAuditCursor<PendingDiffRefsDetails>('pending_diff_refs', key);
    if (existing && existing.details?.status === 'pending') {
      const updateAt = monotonicNow(existing.occurredAt, now);
      this.repo.upsertAuditCursor(
        'pending_diff_refs',
        key,
        {
          ...existing.details,
          status: 'done',
          completedAt: updateAt.toISOString(),
        } satisfies PendingDiffRefsDetails,
        updateAt,
      );
    }
  }

  private lookupPreviousSummaryNoteId(projectId: string, mrIid: number): number | undefined {
    const row = this.repo.db
      .prepare(
        `SELECT d.receipt_json
         FROM publish_deliveries d
         JOIN review_jobs j ON j.run_id = d.run_id
         WHERE j.project_id = ? AND j.mr_iid = ?
           AND d.channel = 'gitlab' AND d.item_type = 'summary' AND d.delivery_status = 'SENT'
         ORDER BY d.delivery_id DESC LIMIT 1`,
      )
      .get(projectId, mrIid) as { receipt_json: string | null } | undefined;
    return row ? extractSummaryNoteId(row.receipt_json) : undefined;
  }

  getPreviousUnresolvedFindings(
    projectId: string,
    mrIid: number,
  ): PreviousUnresolvedFindingRef[] {
    return this.assemblePreviousUnresolvedFindings(projectId, mrIid);
  }

  /**
   * Reconstructs an `EnqueuedMrJob` directly from SQLite `review_jobs` so startup-recovered
   * `RECEIVED`/`QUEUED` jobs carry complete execution context.
   */
  reconstructJobFromDb(runId: string): EnqueuedMrJob | undefined {
    const row = this.repo.db
      .prepare(
        `SELECT run_id, project_id, mr_iid, review_key, base_sha, start_sha, head_sha,
                target_branch, target_sha_snapshot, mr_author_username,
                head_commit_author_username, previous_summary_note_id, priority, trigger_source
         FROM review_jobs
         WHERE run_id = ?`,
      )
      .get(runId) as
      | {
          run_id: string;
          project_id: string;
          mr_iid: number;
          review_key: string;
          base_sha: string;
          start_sha: string | null;
          head_sha: string;
          target_branch: string;
          target_sha_snapshot: string | null;
          mr_author_username: string | null;
          head_commit_author_username: string | null;
          previous_summary_note_id: number | null;
          priority: number;
          trigger_source: string | null;
        }
      | undefined;
    if (!row) return undefined;
    return {
      runId: row.run_id,
      projectId: row.project_id,
      mrIid: row.mr_iid,
      reviewKey: row.review_key,
      baseSha: row.base_sha,
      startSha: row.start_sha ?? row.base_sha,
      headSha: row.head_sha,
      targetBranch: row.target_branch,
      targetShaSnapshot: row.target_sha_snapshot ?? undefined,
      mrAuthorUsername: row.mr_author_username ?? '',
      headCommitAuthorUsername: row.head_commit_author_username ?? undefined,
      previousSummaryNoteId: row.previous_summary_note_id ?? undefined,
      previousUnresolvedFindings: this.assemblePreviousUnresolvedFindings(
        row.project_id,
        row.mr_iid,
      ),
      labels: row.priority >= 10 ? ['hotfix'] : [],
      mrTitle: `MR !${row.mr_iid}`,
      triggerSource: row.trigger_source ?? 'startup_recovery',
    };
  }

  private assemblePreviousUnresolvedFindings(
    projectId: string,
    mrIid: number,
  ): PreviousUnresolvedFindingRef[] {
    const ignoredSet = new Set(this.repo.getIgnoredFingerprintsForMr(projectId, mrIid));
    const latestVerified = this.repo.db
      .prepare(
        `SELECT v.run_id, v.result_json
         FROM verified_results v
         JOIN review_jobs j ON j.run_id = v.run_id
         WHERE j.project_id = ? AND j.mr_iid = ?
         ORDER BY v.created_at DESC, v.rowid DESC LIMIT 1`,
      )
      .get(projectId, mrIid) as { run_id: string; result_json: string } | undefined;

    if (!latestVerified) return [];

    const summaryByFindingId = new Map<string, string>();
    try {
      const parsed = JSON.parse(latestVerified.result_json) as {
        findings?: Array<{ findingId?: string; summary?: string }>;
      };
      for (const f of parsed?.findings ?? []) {
        if (typeof f.findingId === 'string' && typeof f.summary === 'string') {
          summaryByFindingId.set(f.findingId, f.summary);
        }
      }
    } catch {
      // Fall back to path-based summary if result_json is non-standard
    }

    const rows = this.repo.db
      .prepare(
        `SELECT finding_id, finding_fingerprint, path, severity
         FROM findings
         WHERE run_id = ? AND project_id = ? AND mr_iid = ?
           AND verification_status = 'verified'
           AND resolution_status IN ('new', 'persisted')`,
      )
      .all(latestVerified.run_id, projectId, mrIid) as Array<{
      finding_id: string;
      finding_fingerprint: string;
      path: string;
      severity: 'P0' | 'P1' | 'P2';
    }>;

    const result: PreviousUnresolvedFindingRef[] = [];
    for (const row of rows) {
      if (ignoredSet.has(row.finding_fingerprint)) continue;
      result.push({
        findingId: row.finding_id,
        fingerprint: row.finding_fingerprint,
        path: row.path,
        severity: row.severity,
        summary: summaryByFindingId.get(row.finding_id) ?? `${row.severity} finding at ${row.path}`,
      });
    }
    return result;
  }

  /**
   * Ingests a discovered Merge Request (from Pull-Only polling, Webhook, or `/kwcr review`):
   * - Enforces effective project allowlist
   * - Handles closed/merged preemption & Draft/WIP skipping
   * - Persists `pending_diff_refs` on incomplete `diff_refs` (never treated as empty diff)
   * - Atomically (within one short SQLite transaction) checks dedupe, monotonic `updated_at`,
   *   revokes superseded active jobs, and inserts the new `review_jobs` row
   * - Fires `onPreempt` and `onJobEnqueued` strictly AFTER transaction commit
   */
  async ingestMergeRequest(
    inputMr: GitLabMergeRequestInput,
    opts: {
      triggerSource?: string;
      runId?: string;
      ruleSetVersion?: string;
      forceReview?: boolean;
      now?: Date;
      _detailFetched?: boolean;
    } = {},
  ): Promise<IngestMergeRequestResult> {
    const allowlist = this.getEffectiveAllowlist();
    if (!allowlist.ok || !allowlist.allowedProjectIds.has(inputMr.project_id)) {
      return { action: 'skipped_allowlist' };
    }

    let mr = inputMr;
    const hasInitialValidUpdatedAt =
      typeof mr.updated_at === 'string' && Number.isFinite(Date.parse(mr.updated_at));
    if (
      !opts._detailFetched &&
      (mr.state !== 'opened' || isDraftMr(mr)) &&
      !hasInitialValidUpdatedAt
    ) {
      const liveDetail = await this.fetchMergeRequestDetail(mr.project_id, mr.iid);
      mr = {
        ...mr,
        ...liveDetail,
        project_id: liveDetail.project_id ?? mr.project_id,
        iid: liveDetail.iid ?? mr.iid,
        target_branch: liveDetail.target_branch ?? mr.target_branch,
      };
    }

    const now = opts.now ?? this.clock();
    const nowIso = now.toISOString();
    const projectId = String(mr.project_id);
    const mrIid = mr.iid;
    const triggerSource = opts.triggerSource ?? 'poll';
    const forceReview = opts.forceReview === true || triggerSource === 'command_review';
    const incomingUpdatedMs = mr.updated_at ? Date.parse(mr.updated_at) : NaN;
    const mrVersionKey = `${projectId}:${mrIid}`;
    const isDraft = mr.state === 'opened' && isDraftMr(mr);
    const isOpenReady = mr.state === 'opened' && !isDraft && hasCompleteDiffRefs(mr.diff_refs);

    let computedReviewKey: string | undefined;
    if (isOpenReady && hasCompleteDiffRefs(mr.diff_refs)) {
      const ruleSetVersion =
        opts.ruleSetVersion ??
        (this.options.resolveRuleSetVersion
          ? await this.options.resolveRuleSetVersion(mr.project_id)
          : 'default');
      computedReviewKey = computeReviewKey({
        projectId,
        mrIid,
        targetBranch: mr.target_branch,
        policyVersion: this.policy.policy_version,
        ruleSetVersion,
        snapshot: {
          baseSha: mr.diff_refs.base_sha,
          startSha: mr.diff_refs.start_sha,
          headSha: mr.diff_refs.head_sha,
          targetShaSnapshot: mr.target_sha ?? undefined,
          manifestHash: '',
          snapshotHash: '',
          readOnlySnapshotDir: '',
          outputWorkDir: '',
        },
      });
    }

    type TxOutcome =
      | {
          kind: 'skipped_stale';
          existingRunId?: string;
          latestUpdatedAt: string;
        }
      | {
          kind: 'superseded_closed';
          preempted: Array<{ runId: string; fencingToken: number }>;
        }
      | {
          kind: 'skipped_draft';
          runId: string;
          preempted: Array<{ runId: string; fencingToken: number }>;
        }
      | {
          kind: 'diff_refs_pending';
          attempts: number;
          retryAfterMs: number;
        }
      | {
          kind: 'skipped_unchanged';
          reviewKey: string;
          existingRunId: string;
        }
      | {
          kind: 'enqueued';
          job: EnqueuedMrJob;
          preempted: Array<{ runId: string; fencingToken: number }>;
        };

    const outcome = inTransaction(this.repo.db, (): TxOutcome => {
      const latestVersionCursor = this.repo.getAuditCursor<{
        updatedAt?: string;
        state?: string;
        isDraft?: boolean;
        headSha?: string;
        runId?: string;
      }>('mr_latest_updated_at', mrVersionKey);
      const latestUpdatedAt = latestVersionCursor?.details?.updatedAt;
      const latestUpdatedMs = latestUpdatedAt ? Date.parse(latestUpdatedAt) : NaN;

      const advanceMrVersionInTx = (headShaHint?: string, runIdHint?: string) => {
        if (!Number.isFinite(incomingUpdatedMs)) return;
        if (!Number.isFinite(latestUpdatedMs) || incomingUpdatedMs >= latestUpdatedMs) {
          const updateAt = monotonicNow(latestVersionCursor?.occurredAt, now);
          this.repo.upsertAuditCursor(
            'mr_latest_updated_at',
            mrVersionKey,
            {
              updatedAt: new Date(incomingUpdatedMs).toISOString(),
              state: mr.state,
              isDraft,
              ...(headShaHint ? { headSha: headShaHint } : {}),
              ...(runIdHint ? { runId: runIdHint } : {}),
            },
            updateAt,
          );
        }
      };

      // Unified monotonic updated_at guard at transaction entrance covering closed, merged, draft,
      // opened, target_sha refresh, AND forceReview (forceReview only bypasses review_key dedupe, never version order).
      if (
        Number.isFinite(incomingUpdatedMs) &&
        Number.isFinite(latestUpdatedMs) &&
        incomingUpdatedMs < latestUpdatedMs
      ) {
        const latestLiveJob = this.repo.db
          .prepare(
            `SELECT run_id FROM review_jobs
             WHERE project_id = ? AND mr_iid = ?
               AND execution_status NOT IN ('CANCELED','SUPERSEDED','FAILED','SKIPPED')
             ORDER BY created_at DESC, rowid DESC LIMIT 1`,
          )
          .get(projectId, mrIid) as { run_id: string } | undefined;
        const existingRunId = latestLiveJob?.run_id ?? latestVersionCursor?.details?.runId;
        this.repo.db
          .prepare(
            `INSERT INTO usage_and_audit_log(event_type, details_json, occurred_at)
             VALUES ('ingest_stale_snapshot_skipped', ?, ?)`,
          )
          .run(
            JSON.stringify({
              projectId,
              mrIid,
              state: mr.state,
              draft: isDraftMr(mr),
              forceReview,
              incomingUpdatedAt: mr.updated_at,
              latestUpdatedAt,
              existingRunId: existingRunId ?? null,
            }),
            nowIso,
          );
        return {
          kind: 'skipped_stale',
          ...(existingRunId ? { existingRunId } : {}),
          latestUpdatedAt: latestUpdatedAt!,
        };
      }

      // Live pull target-branch pointer refresh on the exact currently active open MR revision
      // (valid only for equal or newer MR snapshots after passing the monotonic updated_at check above).
      if (
        !forceReview &&
        triggerSource !== 'webhook' &&
        isOpenReady &&
        computedReviewKey &&
        hasCompleteDiffRefs(mr.diff_refs) &&
        typeof mr.target_sha === 'string' &&
        mr.target_sha.length > 0 &&
        (!latestVersionCursor?.details?.state || latestVersionCursor.details.state === 'opened') &&
        !latestVersionCursor?.details?.isDraft &&
        (!latestVersionCursor?.details?.headSha ||
          latestVersionCursor.details.headSha === mr.diff_refs.head_sha)
      ) {
        const activeTargetRefreshJob = this.repo.db
          .prepare(
            `SELECT run_id, target_sha_snapshot FROM review_jobs
             WHERE project_id = ? AND mr_iid = ? AND review_key = ?
               AND execution_status IN ('RECEIVED','QUEUED','PREFLIGHT','RUNNING','VERIFYING')
             ORDER BY created_at DESC LIMIT 1`,
          )
          .get(projectId, mrIid, computedReviewKey) as
          | { run_id: string; target_sha_snapshot: string | null }
          | undefined;
        if (
          activeTargetRefreshJob &&
          (!latestVersionCursor?.details?.runId ||
            latestVersionCursor.details.runId === activeTargetRefreshJob.run_id) &&
          activeTargetRefreshJob.target_sha_snapshot !== mr.target_sha
        ) {
          this.markPendingDiffRefsDone(projectId, mrIid, now);
          this.repo.db
            .prepare(
              `UPDATE review_jobs SET target_sha_snapshot = ?, updated_at = ?
               WHERE run_id = ?`,
            )
            .run(mr.target_sha, nowIso, activeTargetRefreshJob.run_id);
          advanceMrVersionInTx(mr.diff_refs.head_sha, activeTargetRefreshJob.run_id);
          return {
            kind: 'skipped_unchanged',
            reviewKey: computedReviewKey,
            existingRunId: activeTargetRefreshJob.run_id,
          };
        }
      }

      // 1. Closed / merged MR -> supersede active jobs atomically & clear pending_diff_refs
      if (mr.state !== 'opened') {
        this.markPendingDiffRefsDone(projectId, mrIid, now);
        const preempted = this.revokeActiveJobsInTx(projectId, mrIid, now);
        advanceMrVersionInTx(mr.diff_refs?.head_sha ?? mr.sha ?? undefined);
        return { kind: 'superseded_closed', preempted };
      }

      // 2. Draft / WIP MR -> preempt active jobs, mark SKIPPED, zero slot/token/notification
      if (isDraft) {
        const draftHead = mr.diff_refs?.head_sha ?? mr.sha ?? 'draft';
        const draftBase = mr.diff_refs?.base_sha ?? 'draft';
        const draftReviewKey = sha256Hex(
          `draft:${projectId}:${mrIid}:${draftHead}:${mr.target_branch}`,
        );
        this.markPendingDiffRefsDone(projectId, mrIid, now);
        const preempted = this.revokeActiveJobsInTx(projectId, mrIid, now);
        const existingDraft = this.repo.db
          .prepare(
            `SELECT run_id FROM review_jobs
             WHERE project_id = ? AND mr_iid = ? AND review_key = ? AND execution_status = 'SKIPPED'
             ORDER BY created_at DESC LIMIT 1`,
          )
          .get(projectId, mrIid, draftReviewKey) as { run_id: string } | undefined;
        if (existingDraft) {
          advanceMrVersionInTx(draftHead, existingDraft.run_id);
          return { kind: 'skipped_draft', runId: existingDraft.run_id, preempted };
        }
        const draftRunId = opts.runId ?? `draft-${randomUUID()}`;
        this.repo.db
          .prepare(
            `INSERT INTO review_jobs(
               run_id, project_id, mr_iid, review_key, base_sha, start_sha, head_sha,
               target_branch, target_sha_snapshot, mr_author_username, head_commit_author_username,
               trigger_source, execution_status, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'SKIPPED', ?, ?)`,
          )
          .run(
            draftRunId,
            projectId,
            mrIid,
            draftReviewKey,
            draftBase,
            mr.diff_refs?.start_sha ?? null,
            draftHead,
            mr.target_branch,
            mr.target_sha ?? null,
            mr.author?.username ?? '',
            mr.head_commit_author_username ?? mr.last_commit?.author?.username ?? null,
            triggerSource,
            nowIso,
            nowIso,
          );
        this.repo.db
          .prepare(
            `INSERT INTO usage_and_audit_log(run_id, event_type, details_json, occurred_at)
             VALUES (?, 'draft_mr_skipped', ?, ?)`,
          )
          .run(draftRunId, JSON.stringify({ projectId, mrIid, headSha: draftHead }), nowIso);
        advanceMrVersionInTx(draftHead, draftRunId);
        return { kind: 'skipped_draft', runId: draftRunId, preempted };
      }

      // 3. Verify diff_refs completeness & persist durable pending_diff_refs retry record
      if (!hasCompleteDiffRefs(mr.diff_refs)) {
        const pendingKey = `diff_refs:${projectId}:${mrIid}`;
        const existing = this.repo.getAuditCursor<PendingDiffRefsDetails>(
          'pending_diff_refs',
          pendingKey,
        );
        const attempts =
          (existing?.details?.status === 'pending' && Number.isInteger(existing.details.attempts)
            ? existing.details.attempts
            : 0) + 1;
        const retryAfterMs = Math.min(60_000, 2_000 * 2 ** Math.min(attempts - 1, 5));
        const nextRetryAt = new Date(now.getTime() + retryAfterMs).toISOString();
        const updateAt = monotonicNow(existing?.occurredAt, now);
        this.repo.upsertAuditCursor(
          'pending_diff_refs',
          pendingKey,
          {
            status: 'pending',
            projectId,
            mrIid,
            nextRetryAt,
            attempts,
          } satisfies PendingDiffRefsDetails,
          updateAt,
        );
        this.repo.db
          .prepare(
            `INSERT INTO usage_and_audit_log(event_type, details_json, occurred_at)
             VALUES ('diff_refs_pending', ?, ?)`,
          )
          .run(JSON.stringify({ projectId, mrIid, attempt: attempts, retryAfterMs }), nowIso);
        return { kind: 'diff_refs_pending', attempts, retryAfterMs };
      }

      const { base_sha: baseSha, start_sha: startSha, head_sha: headSha } = mr.diff_refs;
      const reviewKey = computedReviewKey!;
      const mrAuthorUsername = mr.author?.username ?? '';
      const headCommitAuthorUsername =
        mr.head_commit_author_username ?? mr.last_commit?.author?.username ?? undefined;
      const labels = Array.isArray(mr.labels) ? mr.labels : [];
      const hasHotfix = labels.some((label) =>
        this.policy.hotfix_labels.some((h) => h.toLowerCase() === label.toLowerCase()),
      );
      const priority = hasHotfix ? 10 : 0;
      const candidateRunId = opts.runId ?? `run-${randomUUID()}`;

      this.markPendingDiffRefsDone(projectId, mrIid, now);

      // Idempotency guard when caller supplies an explicit runId (e.g. pending_command_review)
      if (opts.runId) {
        const existingByRunId = this.repo.db
          .prepare('SELECT run_id FROM review_jobs WHERE run_id = ? LIMIT 1')
          .get(opts.runId) as { run_id: string } | undefined;
        if (existingByRunId) {
          advanceMrVersionInTx(headSha, existingByRunId.run_id);
          return {
            kind: 'skipped_unchanged',
            reviewKey,
            existingRunId: existingByRunId.run_id,
          };
        }
      }

      if (!forceReview) {
        const existingSameKey = this.repo.db
          .prepare(
            `SELECT run_id, target_sha_snapshot FROM review_jobs
             WHERE project_id = ? AND mr_iid = ? AND review_key = ?
               AND execution_status NOT IN ('CANCELED','SUPERSEDED','FAILED','SKIPPED')
             ORDER BY created_at DESC LIMIT 1`,
          )
          .get(projectId, mrIid, reviewKey) as
          | { run_id: string; target_sha_snapshot: string | null }
          | undefined;

        if (existingSameKey) {
          if (mr.target_sha && existingSameKey.target_sha_snapshot !== mr.target_sha) {
            this.repo.db
              .prepare(
                `UPDATE review_jobs SET target_sha_snapshot = ?, updated_at = ?
                 WHERE run_id = ?`,
              )
              .run(mr.target_sha, nowIso, existingSameKey.run_id);
          }
          advanceMrVersionInTx(headSha, existingSameKey.run_id);
          return {
            kind: 'skipped_unchanged',
            reviewKey,
            existingRunId: existingSameKey.run_id,
          };
        }
      }

      // Atomically preempt active jobs in the same transaction
      const preempted = this.revokeActiveJobsInTx(projectId, mrIid, now);
      const previousSummaryNoteId = this.lookupPreviousSummaryNoteId(projectId, mrIid);
      const previousUnresolvedFindings = this.assemblePreviousUnresolvedFindings(projectId, mrIid);

      this.repo.db
        .prepare(
          `INSERT INTO review_jobs(
             run_id, project_id, mr_iid, review_key, base_sha, start_sha, head_sha,
             target_branch, target_sha_snapshot, mr_author_username, head_commit_author_username,
             previous_summary_note_id, priority, trigger_source, execution_status,
             created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'QUEUED', ?, ?)`,
        )
        .run(
          candidateRunId,
          projectId,
          mrIid,
          reviewKey,
          baseSha,
          startSha,
          headSha,
          mr.target_branch,
          mr.target_sha ?? null,
          mrAuthorUsername,
          headCommitAuthorUsername ?? null,
          previousSummaryNoteId ?? null,
          priority,
          triggerSource,
          nowIso,
          nowIso,
        );

      advanceMrVersionInTx(headSha, candidateRunId);

      const job: EnqueuedMrJob = {
        runId: candidateRunId,
        projectId,
        mrIid,
        reviewKey,
        baseSha,
        startSha,
        headSha,
        targetBranch: mr.target_branch,
        targetShaSnapshot: mr.target_sha ?? undefined,
        mrAuthorUsername,
        headCommitAuthorUsername,
        previousSummaryNoteId,
        previousUnresolvedFindings,
        labels,
        mrTitle: mr.title ?? '',
        mrUrl: mr.web_url,
        triggerSource,
      };
      return { kind: 'enqueued', job, preempted };
    });

    if (outcome.kind === 'skipped_stale') {
      return {
        action: 'skipped_stale',
        status: 'skipped_stale_event',
        reason: 'stale_mr_snapshot',
        ...(outcome.existingRunId ? { existingRunId: outcome.existingRunId } : {}),
        latestUpdatedAt: outcome.latestUpdatedAt,
      };
    }
    if (outcome.kind === 'superseded_closed') {
      for (const p of outcome.preempted) {
        await this.options.onPreempt?.(p.runId, p.fencingToken);
      }
      return {
        action: 'superseded_closed',
        supersededRunIds: outcome.preempted.map((p) => p.runId),
      };
    }
    if (outcome.kind === 'skipped_draft') {
      for (const p of outcome.preempted) {
        await this.options.onPreempt?.(p.runId, p.fencingToken);
      }
      return {
        action: 'skipped_draft',
        runId: outcome.runId,
        supersededRunIds: outcome.preempted.map((p) => p.runId),
      };
    }
    if (outcome.kind === 'diff_refs_pending') {
      return {
        action: 'diff_refs_pending',
        retryAfterMs: outcome.retryAfterMs,
        attempt: outcome.attempts,
      };
    }
    if (outcome.kind === 'skipped_unchanged') {
      return {
        action: 'skipped_unchanged',
        reviewKey: outcome.reviewKey,
        existingRunId: outcome.existingRunId,
      };
    }

    // Strictly AFTER SQLite commit: notify preempted workers and enqueue new job
    for (const p of outcome.preempted) {
      await this.options.onPreempt?.(p.runId, p.fencingToken);
    }
    await this.options.onJobEnqueued?.(outcome.job);
    return {
      action: 'enqueued',
      job: outcome.job,
      supersededRunIds: outcome.preempted.map((p) => p.runId),
    };
  }

  /**
   * Consumes a single validated Webhook event (called live from `createWebhookServer.onEvent`
   * and during startup/`pollOnce()` replay of unconsumed `pending_webhook_event` records).
   */
  async consumeWebhookEvent(
    event: WebhookDispatchedEvent,
    now = this.clock(),
  ): Promise<{
    enqueuedRunIds: string[];
    status?: 'skipped_stale_event';
    reason?: 'stale_mr_snapshot';
  }> {
    const enqueuedRunIds: string[] = [];
    const allowlist = this.getEffectiveAllowlist();
    const projectIdNum = parsePositiveIntId(event.projectId);
    if (!allowlist.ok || projectIdNum === undefined || !allowlist.allowedProjectIds.has(projectIdNum)) {
      return { enqueuedRunIds };
    }

    if (event.eventType === 'merge_request') {
      const mrIid = event.mrIid;
      if (!mrIid) return { enqueuedRunIds };
      let mr = extractMrFromWebhookPayload(projectIdNum, mrIid, event.payload);
      let detailFetched = false;
      const hasValidUpdatedAt =
        typeof mr?.updated_at === 'string' && Number.isFinite(Date.parse(mr.updated_at));
      const needsDetail =
        !mr ||
        (mr.state === 'opened' && !isDraftMr(mr) && !hasCompleteDiffRefs(mr.diff_refs)) ||
        ((mr.state !== 'opened' || isDraftMr(mr)) && !hasValidUpdatedAt);
      if (needsDetail) {
        const liveDetail = await this.fetchMergeRequestDetail(projectIdNum, mrIid);
        mr = mr
          ? {
              ...mr,
              ...liveDetail,
              project_id: liveDetail.project_id ?? mr.project_id,
              iid: liveDetail.iid ?? mr.iid,
              target_branch: liveDetail.target_branch ?? mr.target_branch,
            }
          : liveDetail;
        detailFetched = true;
      }
      if (!mr) return { enqueuedRunIds };
      const res = await this.ingestMergeRequest(mr, {
        triggerSource: 'webhook',
        now,
        _detailFetched: detailFetched,
      });
      if (res.action === 'enqueued') {
        enqueuedRunIds.push(res.job.runId);
      } else if (res.action === 'skipped_stale') {
        return { enqueuedRunIds, status: res.status, reason: res.reason };
      }
      return { enqueuedRunIds };
    }

    // Note webhook event
    const payload = event.payload;
    const objectAttrs =
      payload.object_attributes &&
      typeof payload.object_attributes === 'object' &&
      !Array.isArray(payload.object_attributes)
        ? (payload.object_attributes as Record<string, unknown>)
        : undefined;
    const noteableType =
      typeof objectAttrs?.noteable_type === 'string' ? objectAttrs.noteable_type : undefined;
    if (noteableType && noteableType !== 'MergeRequest') {
      return { enqueuedRunIds };
    }

    const mrIid = event.mrIid ?? parsePositiveIntId(objectAttrs?.noteable_iid);
    const noteId = event.noteId ?? parsePositiveIntId(objectAttrs?.id);
    if (!mrIid || !noteId) {
      return { enqueuedRunIds };
    }

    const userObj =
      payload.user && typeof payload.user === 'object' && !Array.isArray(payload.user)
        ? (payload.user as Record<string, unknown>)
        : objectAttrs?.author && typeof objectAttrs.author === 'object' && !Array.isArray(objectAttrs.author)
          ? (objectAttrs.author as Record<string, unknown>)
          : undefined;
    const authorId = parsePositiveIntId(userObj?.id);
    const authorUsername = typeof userObj?.username === 'string' ? userObj.username : '';
    if (!authorId) {
      return { enqueuedRunIds };
    }

    const body =
      typeof objectAttrs?.note === 'string'
        ? objectAttrs.note
        : typeof objectAttrs?.body === 'string'
          ? objectAttrs.body
          : '';
    const createdAtRaw =
      typeof objectAttrs?.created_at === 'string' ? objectAttrs.created_at : undefined;
    const createdAtDate = createdAtRaw ? new Date(createdAtRaw) : undefined;
    const validCreatedAt =
      createdAtDate && Number.isFinite(createdAtDate.getTime()) ? createdAtDate : undefined;

    const cmdResult = await processNoteCommand({
      repository: this.repo,
      note: {
        source: 'webhook',
        eventId: event.eventId,
        projectId: String(projectIdNum),
        mrIid,
        noteId,
        body,
        system: objectAttrs?.system === true,
        author: {
          id: authorId,
          username: authorUsername,
          bot: userObj?.bot === true,
        },
        occurredAt: validCreatedAt,
      },
      gitlabBaseUrl: this.options.gitlabBaseUrl,
      gitlabReadToken: this.options.gitlabReadToken,
      botUsername: this.options.botUsername,
      gitlabFetch: this.fetchImpl,
      cooldownSec: this.policy.command_cooldown_sec,
      timeoutMs: this.timeoutMs,
      // Only pass fallback `now` if note.created_at was missing
      ...(validCreatedAt ? {} : { now }),
    });

    if (cmdResult.status === 'accepted' && cmdResult.action === 'review') {
      const cmdRuns = await this.consumePendingCommandReviews(now);
      enqueuedRunIds.push(...cmdRuns);
    }

    return { enqueuedRunIds };
  }

  /**
   * Replays all unconsumed `pending_webhook_event` records persisted in SQLite.
   */
  async consumePendingWebhookEvents(
    now = this.clock(),
    summary?: PollOnceSummary,
  ): Promise<string[]> {
    const enqueued: string[] = [];
    const allowlist = this.getEffectiveAllowlist();
    const rows = this.repo.db
      .prepare(
        `SELECT event_key, details_json, occurred_at
         FROM usage_and_audit_log
         WHERE event_type = 'pending_webhook_event' AND event_key IS NOT NULL
         ORDER BY log_id ASC`,
      )
      .all() as Array<{ event_key: string; details_json: string | null; occurred_at: string }>;

    for (const row of rows) {
      let details: PendingWebhookEventDetails;
      try {
        details = JSON.parse(row.details_json ?? '{}') as PendingWebhookEventDetails;
      } catch {
        continue;
      }
      if (details.status !== 'pending') continue;

      const projectIdNum = parsePositiveIntId(details.projectId);
      if (
        !allowlist.ok ||
        projectIdNum === undefined ||
        !allowlist.allowedProjectIds.has(projectIdNum)
      ) {
        const updateAt = monotonicNow(row.occurred_at, now);
        this.repo.upsertAuditCursor(
          'pending_webhook_event',
          row.event_key,
          { ...details, status: 'ignored', consumedAt: updateAt.toISOString() },
          updateAt,
        );
        continue;
      }

      try {
        const res = await this.consumeWebhookEvent(
          {
            eventType: details.eventType,
            rawEventType: details.eventType,
            eventId: details.eventId ?? row.event_key.replace(/^wh:/, ''),
            pendingKey: row.event_key,
            projectId: details.projectId,
            mrIid: details.mrIid ?? null,
            noteId: details.noteId ?? null,
            payload: details.payload ?? {},
          },
          now,
        );
        const updateAt = monotonicNow(row.occurred_at, now);
        this.repo.upsertAuditCursor(
          'pending_webhook_event',
          row.event_key,
          {
            ...details,
            status: 'consumed',
            consumedAt: updateAt.toISOString(),
          } satisfies PendingWebhookEventDetails,
          updateAt,
        );
        if (details.eventType === 'merge_request' && details.eventId) {
          this.repo.db
            .prepare(
              `UPDATE webhook_events SET processing_result = 'consumed'
               WHERE source = 'webhook' AND event_id = ?`,
            )
            .run(details.eventId);
        }
        for (const runId of res.enqueuedRunIds) {
          enqueued.push(runId);
          summary?.enqueuedRuns.push(runId);
          if (summary) summary.scannedMrs += 1;
        }
      } catch (error) {
        summary?.errors.push(
          `pending_webhook:${row.event_key}: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
    }

    return enqueued;
  }

  /**
   * Consumes persisted `/kwcr review` intents (`pending_command_review`) with strict allowlist,
   * Draft, daily budget, and publish-switch validation, creating jobs idempotently with `cmd.runId`.
   */
  async consumePendingCommandReviews(
    now = this.clock(),
    summary?: PollOnceSummary,
  ): Promise<string[]> {
    const enqueued: string[] = [];
    const allowlist = this.getEffectiveAllowlist();
    const switches = parseControlSwitches(this.options.env ?? process.env, this.options.routes);

    const rows = this.repo.db
      .prepare(
        `SELECT event_key, details_json, occurred_at
         FROM usage_and_audit_log
         WHERE event_type = 'pending_command_review' AND event_key IS NOT NULL
         ORDER BY log_id ASC`,
      )
      .all() as Array<{ event_key: string; details_json: string | null; occurred_at: string }>;

    for (const row of rows) {
      let details: PendingCommandReviewDetails;
      try {
        details = JSON.parse(row.details_json ?? '{}') as PendingCommandReviewDetails;
      } catch {
        continue;
      }
      if (details.status !== 'pending') continue;

      const projectIdNum = parsePositiveIntId(details.projectId);
      if (
        !allowlist.ok ||
        projectIdNum === undefined ||
        !allowlist.allowedProjectIds.has(projectIdNum)
      ) {
        const updateAt = monotonicNow(row.occurred_at, now);
        this.repo.upsertAuditCursor(
          'pending_command_review',
          row.event_key,
          {
            ...details,
            status: 'skipped_allowlist',
            completedAt: updateAt.toISOString(),
          } satisfies PendingCommandReviewDetails,
          updateAt,
        );
        continue;
      }

      const effectivePublishMode = resolveProjectPublishMode(
        projectIdNum,
        this.options.routes,
        switches,
      );
      if (effectivePublishMode === 'off') {
        const updateAt = monotonicNow(row.occurred_at, now);
        this.repo.upsertAuditCursor(
          'pending_command_review',
          row.event_key,
          {
            ...details,
            status: 'skipped_publish_off',
            completedAt: updateAt.toISOString(),
          } satisfies PendingCommandReviewDetails,
          updateAt,
        );
        this.repo.recordAudit('command_review_skipped_publish_off', now);
        continue;
      }

      if (switches.globalPause) {
        continue;
      }

      const budgetStatus = this.repo.getDailyBudgetStatus({
        dailyBudgetUsd: this.policy.budget_defaults.daily_budget_usd,
        action: this.policy.budget_defaults.action,
        now,
      });
      if (budgetStatus.blocked && budgetStatus.action === 'pause_all') {
        this.repo.recordAudit('command_review_blocked_budget', now);
        continue;
      }

      try {
        const mrDetail = await this.fetchMergeRequestDetail(projectIdNum, details.mrIid);
        const res = await this.ingestMergeRequest(mrDetail, {
          triggerSource: 'command_review',
          runId: details.runId,
          forceReview: true,
          now,
        });

        if (res.action === 'diff_refs_pending') {
          // Leave pending until diff_refs becomes ready
          continue;
        }

        const requestedAt = details.requestedAt ?? row.occurred_at;
        const updateAt = monotonicNow(row.occurred_at, now);
        this.repo.upsertAuditCursor(
          'pending_command_review',
          row.event_key,
          {
            ...details,
            requestedAt,
            status: 'done',
            result: res.action,
            completedAt: updateAt.toISOString(),
          } satisfies PendingCommandReviewDetails,
          updateAt,
        );

        if (res.action === 'enqueued') {
          this.repo.db
            .prepare(
              `INSERT INTO usage_and_audit_log(run_id, event_type, details_json, occurred_at)
               VALUES (?, 'command_review_job_created', ?, ?)`,
            )
            .run(
              res.job.runId,
              JSON.stringify({
                projectId: details.projectId,
                mrIid: details.mrIid,
                noteId: details.noteId,
                actorId: details.actorId,
                requestedAt,
              }),
              updateAt.toISOString(),
            );
          enqueued.push(res.job.runId);
          summary?.enqueuedRuns.push(res.job.runId);
          if (summary) summary.scannedMrs += 1;
        }
      } catch (error) {
        if (error instanceof GitLabHttpError && error.status === 404) {
          const updateAt = monotonicNow(row.occurred_at, now);
          this.repo.upsertAuditCursor(
            'pending_command_review',
            row.event_key,
            {
              ...details,
              status: 'done',
              result: 'mr_not_found',
              completedAt: updateAt.toISOString(),
            } satisfies PendingCommandReviewDetails,
            updateAt,
          );
          continue;
        }
        summary?.errors.push(
          `pending_command_review:${row.event_key}: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
    }

    return enqueued;
  }

  /**
   * Scans due `pending_diff_refs` entries and retries fetching MR detail until ready or closed.
   */
  async retryDueDiffRefs(
    now = this.clock(),
    summary?: PollOnceSummary,
  ): Promise<string[]> {
    const enqueued: string[] = [];
    const allowlist = this.getEffectiveAllowlist();
    if (!allowlist.ok) return enqueued;

    const rows = this.repo.db
      .prepare(
        `SELECT event_key, details_json, occurred_at
         FROM usage_and_audit_log
         WHERE event_type = 'pending_diff_refs' AND event_key IS NOT NULL
         ORDER BY log_id ASC`,
      )
      .all() as Array<{ event_key: string; details_json: string | null; occurred_at: string }>;

    for (const row of rows) {
      let details: PendingDiffRefsDetails;
      try {
        details = JSON.parse(row.details_json ?? '{}') as PendingDiffRefsDetails;
      } catch {
        continue;
      }
      if (details.status !== 'pending') continue;

      const nextRetryMs = Date.parse(details.nextRetryAt);
      if (Number.isFinite(nextRetryMs) && nextRetryMs > now.getTime()) {
        continue;
      }

      const projectIdNum = parsePositiveIntId(details.projectId);
      if (projectIdNum === undefined || !allowlist.allowedProjectIds.has(projectIdNum)) {
        continue;
      }

      try {
        const mrDetail = await this.fetchMergeRequestDetail(projectIdNum, details.mrIid);
        const res = await this.ingestMergeRequest(mrDetail, {
          triggerSource: 'diff_refs_retry',
          now,
        });
        if (res.action === 'enqueued') {
          enqueued.push(res.job.runId);
          summary?.enqueuedRuns.push(res.job.runId);
          if (summary) summary.scannedMrs += 1;
        }
      } catch (error) {
        if (error instanceof GitLabHttpError && error.status === 404) {
          this.markPendingDiffRefsDone(details.projectId, details.mrIid, now);
          continue;
        }
        summary?.errors.push(
          `pending_diff_refs:${row.event_key}: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
    }

    return enqueued;
  }

  /**
   * Wait for any currently running poll cycle to finish cleanly (used during graceful shutdown).
   */
  async waitForActivePoll(): Promise<void> {
    if (!this.activePoll) return;
    await this.activePoll.catch(() => undefined);
  }

  /**
   * Executes one serialized discovery cycle (concurrent calls share the active promise):
   * 1. Recover pending webhook events, pending `/kwcr review` intents, and due `pending_diff_refs`
   * 2. Backfill newly allowlisted projects & poll open MRs with `overlap_rescan_sec` and `maxPages` truncation guard
   * 3. Poll MR notes (`pollNotesForMr`) using `note.created_at` (never polling `now`)
   * 4. Recheck in-flight / pending-outbox MRs (`recheckInFlightMrs`)
   */
  async pollOnce(now = this.clock()): Promise<PollOnceSummary> {
    if (this.activePoll) {
      return this.activePoll;
    }
    const run = this.executePollOnce(now, false).finally(() => {
      if (this.activePoll === run) {
        this.activePoll = undefined;
      }
    });
    this.activePoll = run;
    return run;
  }

  /**
   * Executes pending recovery (webhooks, `/kwcr review`, due `pending_diff_refs`) and
   * in-flight MR rechecks without running full pull discovery (for pure `webhook` mode).
   */
  async recoverPendingAndRecheck(now = this.clock()): Promise<PollOnceSummary> {
    if (this.activePoll) {
      return this.activePoll;
    }
    const run = this.executePollOnce(now, true).finally(() => {
      if (this.activePoll === run) {
        this.activePoll = undefined;
      }
    });
    this.activePoll = run;
    return run;
  }

  private async hydrateAndIngestMr(
    mr: GitLabMergeRequestInput,
    triggerSource: string,
    now: Date,
  ): Promise<IngestMergeRequestResult> {
    let effectiveMr = mr;
    if (
      mr.state === 'opened' &&
      !isDraftMr(mr) &&
      !hasCompleteDiffRefs(mr.diff_refs)
    ) {
      effectiveMr = await this.fetchMergeRequestDetail(mr.project_id, mr.iid);
    }
    return this.ingestMergeRequest(effectiveMr, { triggerSource, now });
  }

  private async executePollOnce(now: Date, recoveryOnly: boolean): Promise<PollOnceSummary> {
    const allowlist = this.getEffectiveAllowlist();
    const summary: PollOnceSummary = {
      allowlistOk: allowlist.ok,
      backfilledProjects: [],
      polledScopes: [],
      truncatedScopes: [],
      scannedMrs: 0,
      enqueuedRuns: [],
      errors: [],
    };

    if (!allowlist.ok || allowlist.allowedProjectIds.size === 0) {
      this.repo.db
        .prepare(
          `INSERT INTO usage_and_audit_log(event_type, details_json, occurred_at)
           VALUES ('discovery_allowlist_blocked', ?, ?)`,
        )
        .run(
          JSON.stringify({ reason: allowlist.reason ?? 'empty', errors: allowlist.errors }),
          now.toISOString(),
        );
      summary.errors.push(...allowlist.errors);
      return summary;
    }

    // Step 1: Recover durable pending webhook events, pending command reviews, and due diff_refs
    await this.consumePendingWebhookEvents(now, summary);
    await this.consumePendingCommandReviews(now, summary);
    await this.retryDueDiffRefs(now, summary);

    const openMrTargets = new Map<string, { projectId: number; mrIid: number }>();

    if (!recoveryOnly) {
      // Step 2a: Backfill newly registered projects lacking a backfill marker
      for (const pid of allowlist.allowedProjectIds) {
        const backfillKey = `project_backfill:${pid}`;
        if (this.repo.getAuditCursor('discovery_cursor', backfillKey)) continue;
        const resumeKey = `resume:${backfillKey}`;
        const resumeCursor = this.repo.getAuditCursor<DiscoveryResumeDetails>(
          'discovery_resume',
          resumeKey,
        );
        const isResuming =
          resumeCursor?.details?.status === 'pending' &&
          ((typeof resumeCursor.details.nextPage === 'number' &&
            resumeCursor.details.nextPage >= 1) ||
            typeof resumeCursor.details.boundaryCursor === 'string');
        const startPage =
          isResuming &&
          typeof resumeCursor.details.nextPage === 'number' &&
          resumeCursor.details.nextPage >= 1
            ? resumeCursor.details.nextPage
            : 1;
        const boundaryCursor = isResuming ? (resumeCursor.details.boundaryCursor ?? null) : null;
        const prevTotal =
          isResuming && typeof resumeCursor.details.prevTotal === 'number'
            ? resumeCursor.details.prevTotal
            : null;
        const prevPageTailKey =
          isResuming &&
          typeof resumeCursor.details.prevPageTailKey === 'string' &&
          resumeCursor.details.prevPageTailKey.length > 0
            ? resumeCursor.details.prevPageTailKey
            : null;
        const startedAt = isResuming
          ? (resumeCursor.details.startedAt ?? now.toISOString())
          : now.toISOString();
        const updatedAfterParam = boundaryCursor
          ? `&updated_after=${encodeURIComponent(boundaryCursor)}`
          : '';
        const buildBackfillQuery = (p: number) =>
          `/api/v4/projects/${pid}/merge_requests?state=opened&order_by=updated_at&sort=asc&per_page=100&page=${p}${updatedAfterParam}`;

        try {
          let count = isResuming ? (resumeCursor.details.scannedCount ?? 0) : 0;
          let maxUpdatedMs = isResuming
            ? Date.parse(resumeCursor.details.maxUpdatedAt ?? '') || 0
            : 0;
          let pageMinUpdatedMs = Infinity;
          let pageMaxUpdatedMs = -Infinity;
          let lastTotalCount: number | null = null;
          let lastPageTailKey: string | null = null;
          let lastPageLength = 0;
          let naturalEnd = false;
          let rewoundOnShrink = false;
          let anchorVerified = false;
          let page = startPage;

          const processBackfillItems = async (items: readonly GitLabMergeRequestInput[]) => {
            for (const mr of items) {
              const mrUpdatedMs = Date.parse(mr.updated_at ?? '');
              if (Number.isFinite(mrUpdatedMs)) {
                if (mrUpdatedMs < pageMinUpdatedMs) pageMinUpdatedMs = mrUpdatedMs;
                if (mrUpdatedMs > pageMaxUpdatedMs) pageMaxUpdatedMs = mrUpdatedMs;
                if (mrUpdatedMs > maxUpdatedMs) maxUpdatedMs = mrUpdatedMs;
              }
              if (!allowlist.allowedProjectIds.has(mr.project_id)) continue;
              if (mr.state === 'opened') {
                openMrTargets.set(`${mr.project_id}:${mr.iid}`, {
                  projectId: mr.project_id,
                  mrIid: mr.iid,
                });
              }
              summary.scannedMrs += 1;
              count += 1;
              const res = await this.hydrateAndIngestMr(mr, 'project_backfill', now);
              if (res.action === 'enqueued') summary.enqueuedRuns.push(res.job.runId);
            }
          };

          if (startPage > 1 && prevPageTailKey !== null) {
            const anchorPage = startPage - 1;
            const {
              data: anchorData,
              nextPage: anchorNextPage,
              totalCount: anchorTotalCount,
            } = await this.gitlabGetJson<GitLabMergeRequestInput[]>(buildBackfillQuery(anchorPage));
            if (!Array.isArray(anchorData)) {
              throw new Error(`Unexpected non-array response while backfilling project ${pid}`);
            }
            const anchorTailKey = mrPageTailKey(anchorData);
            if (anchorTailKey === prevPageTailKey) {
              anchorVerified = true;
            } else if (anchorPage === 1) {
              await processBackfillItems(anchorData);
              lastTotalCount = anchorTotalCount;
              lastPageTailKey = anchorTailKey;
              lastPageLength = anchorData.length;
              this.repo.db
                .prepare(
                  `INSERT INTO usage_and_audit_log(event_type, details_json, occurred_at)
                   VALUES ('discovery_resume_rewound', ?, ?)`,
                )
                .run(
                  JSON.stringify({
                    scope: backfillKey,
                    reason: 'boundary_anchor_drifted',
                    fromPage: startPage,
                    toPage: 1,
                    expectedTailKey: prevPageTailKey,
                    actualTailKey: anchorTailKey,
                    prevTotal,
                    totalCount: anchorTotalCount,
                    returnedCount: anchorData.length,
                  }),
                  now.toISOString(),
                );
              const resolvedNext = resolveNextPage(1, anchorNextPage, anchorData.length);
              if (resolvedNext === null) {
                naturalEnd = true;
              } else {
                page = resolvedNext;
              }
            } else {
              rewoundOnShrink = true;
              this.repo.upsertAuditCursor(
                'discovery_resume',
                resumeKey,
                {
                  status: 'pending',
                  nextPage: 1,
                  boundaryCursor,
                  startedAt,
                  ...(maxUpdatedMs > 0
                    ? { maxUpdatedAt: new Date(maxUpdatedMs).toISOString() }
                    : {}),
                  scannedCount: count,
                  prevTotal: anchorTotalCount,
                  prevPageTailKey: null,
                } satisfies DiscoveryResumeDetails,
                now,
                { monotonic: false },
              );
              this.repo.db
                .prepare(
                  `INSERT INTO usage_and_audit_log(event_type, details_json, occurred_at)
                   VALUES ('discovery_resume_rewound', ?, ?)`,
                )
                .run(
                  JSON.stringify({
                    scope: backfillKey,
                    reason: 'boundary_anchor_drifted',
                    fromPage: startPage,
                    toPage: 1,
                    expectedTailKey: prevPageTailKey,
                    actualTailKey: anchorTailKey,
                    prevTotal,
                    totalCount: anchorTotalCount,
                    returnedCount: anchorData.length,
                  }),
                  now.toISOString(),
                );
              summary.truncatedScopes.push(backfillKey);
            }
          }

          if (!naturalEnd && !rewoundOnShrink && !(startPage > 1 && prevPageTailKey !== null && !anchorVerified)) {
            for (let pagesScanned = 0; pagesScanned < this.maxPages; pagesScanned++) {
              const { data, nextPage, totalCount } = await this.gitlabGetJson<
                GitLabMergeRequestInput[]
              >(buildBackfillQuery(page));
              if (!Array.isArray(data)) {
                throw new Error(`Unexpected non-array response while backfilling project ${pid}`);
              }
              lastTotalCount = totalCount;
              lastPageTailKey = mrPageTailKey(data);
              lastPageLength = data.length;
              if (
                !anchorVerified &&
                startPage > 1 &&
                page === startPage &&
                (data.length === 0 ||
                  (totalCount !== null && prevTotal !== null && totalCount < prevTotal))
              ) {
                rewoundOnShrink = true;
                this.repo.upsertAuditCursor(
                  'discovery_resume',
                  resumeKey,
                  {
                    status: 'pending',
                    nextPage: 1,
                    boundaryCursor,
                    startedAt,
                    ...(maxUpdatedMs > 0
                      ? { maxUpdatedAt: new Date(maxUpdatedMs).toISOString() }
                      : {}),
                    scannedCount: count,
                    prevTotal: totalCount,
                    prevPageTailKey: null,
                  } satisfies DiscoveryResumeDetails,
                  now,
                  { monotonic: false },
                );
                this.repo.db
                  .prepare(
                    `INSERT INTO usage_and_audit_log(event_type, details_json, occurred_at)
                     VALUES ('discovery_resume_rewound', ?, ?)`,
                  )
                  .run(
                    JSON.stringify({
                      scope: backfillKey,
                      fromPage: startPage,
                      toPage: 1,
                      prevTotal,
                      totalCount,
                      returnedCount: data.length,
                    }),
                    now.toISOString(),
                  );
                summary.truncatedScopes.push(backfillKey);
                break;
              }

              await processBackfillItems(data);
              const resolvedNext = resolveNextPage(page, nextPage, data.length);
              if (resolvedNext === null) {
                naturalEnd = true;
                break;
              }
              page = resolvedNext;
            }
          }

          if (rewoundOnShrink) {
            continue;
          }

          if (!naturalEnd) {
            const currentBoundaryMs = boundaryCursor ? Date.parse(boundaryCursor) : NaN;
            const watermarkAdvanced =
              Number.isFinite(pageMaxUpdatedMs) &&
              (pageMaxUpdatedMs > pageMinUpdatedMs ||
                (lastPageLength < 100 &&
                  Number.isFinite(currentBoundaryMs) &&
                  pageMaxUpdatedMs > currentBoundaryMs));
            const nextResumePage = watermarkAdvanced ? 1 : page;
            const nextBoundaryCursor = watermarkAdvanced
              ? new Date(pageMaxUpdatedMs).toISOString()
              : boundaryCursor;
            this.repo.upsertAuditCursor(
              'discovery_resume',
              resumeKey,
              {
                status: 'pending',
                nextPage: nextResumePage,
                boundaryCursor: nextBoundaryCursor,
                startedAt,
                ...(maxUpdatedMs > 0
                  ? { maxUpdatedAt: new Date(maxUpdatedMs).toISOString() }
                  : {}),
                scannedCount: count,
                prevTotal: watermarkAdvanced ? null : lastTotalCount,
                prevPageTailKey: watermarkAdvanced ? null : lastPageTailKey,
              } satisfies DiscoveryResumeDetails,
              now,
              { monotonic: false },
            );
            this.repo.db
              .prepare(
                `INSERT INTO usage_and_audit_log(event_type, details_json, occurred_at)
                 VALUES ('discovery_pagination_truncated', ?, ?)`,
              )
              .run(
                JSON.stringify({
                  scope: backfillKey,
                  maxPages: this.maxPages,
                  nextPage: nextResumePage,
                  boundaryCursor: nextBoundaryCursor,
                }),
                now.toISOString(),
              );
            summary.truncatedScopes.push(backfillKey);
          } else {
            // Only mark backfill complete after natural pagination completion
            this.repo.upsertAuditCursor(
              'discovery_cursor',
              backfillKey,
              { backfilledAt: now.toISOString(), count },
              now,
            );
            this.repo.upsertAuditCursor(
              'discovery_resume',
              resumeKey,
              {
                status: 'done',
                completedAt: now.toISOString(),
              } satisfies DiscoveryResumeDetails,
              now,
              { monotonic: false },
            );
            summary.backfilledProjects.push(pid);
          }
        } catch (error) {
          summary.errors.push(
            `backfill:${pid}: ${error instanceof Error ? error.message : String(error)}`,
          );
        }
      }

      // Step 2b: Incremental polling by group_ids (preferred) or by allowed project_ids
      const overlapMs = this.policy.overlap_rescan_sec * 1000;
      const scopes: Array<{ key: string; basePath: string }> =
        this.options.routes.discovery.group_ids.length > 0
          ? this.options.routes.discovery.group_ids.map((gid) => ({
              key: `group:${gid}`,
              basePath: `/api/v4/groups/${gid}/merge_requests`,
            }))
          : [...allowlist.allowedProjectIds].map((pid) => ({
              key: `project:${pid}`,
              basePath: `/api/v4/projects/${pid}/merge_requests`,
            }));

      for (const scope of scopes) {
        const existingCursor = this.repo.getAuditCursor<{ updatedAfter?: string }>(
          'discovery_cursor',
          scope.key,
        );
        const resumeKey = `resume:${scope.key}`;
        const resumeCursor = this.repo.getAuditCursor<DiscoveryResumeDetails>(
          'discovery_resume',
          resumeKey,
        );
        const isResuming =
          resumeCursor?.details?.status === 'pending' &&
          ((typeof resumeCursor.details.nextPage === 'number' &&
            resumeCursor.details.nextPage >= 1) ||
            typeof resumeCursor.details.boundaryCursor === 'string');

        let boundaryCursor: string | null = null;
        if (isResuming) {
          boundaryCursor = resumeCursor.details.boundaryCursor ?? null;
        } else if (existingCursor?.details?.updatedAfter) {
          const prevMs = Date.parse(existingCursor.details.updatedAfter);
          if (Number.isFinite(prevMs)) {
            boundaryCursor = new Date(Math.max(0, prevMs - overlapMs)).toISOString();
          }
        }
        const updatedAfterParam = boundaryCursor
          ? `&updated_after=${encodeURIComponent(boundaryCursor)}`
          : '';
        const startPage =
          isResuming &&
          typeof resumeCursor.details.nextPage === 'number' &&
          resumeCursor.details.nextPage >= 1
            ? resumeCursor.details.nextPage
            : 1;
        const prevTotal =
          isResuming && typeof resumeCursor.details.prevTotal === 'number'
            ? resumeCursor.details.prevTotal
            : null;
        const prevPageTailKey =
          isResuming &&
          typeof resumeCursor.details.prevPageTailKey === 'string' &&
          resumeCursor.details.prevPageTailKey.length > 0
            ? resumeCursor.details.prevPageTailKey
            : null;
        const startedAt = isResuming
          ? (resumeCursor.details.startedAt ?? now.toISOString())
          : now.toISOString();

        let maxUpdatedMs = Math.max(
          Date.parse(existingCursor?.details?.updatedAfter ?? '') || 0,
          isResuming ? Date.parse(resumeCursor.details.maxUpdatedAt ?? '') || 0 : 0,
        );
        let scopeScanned = isResuming ? (resumeCursor.details.scannedCount ?? 0) : 0;
        let pageMinUpdatedMs = Infinity;
        let pageMaxUpdatedMs = -Infinity;
        let lastTotalCount: number | null = null;
        let lastPageTailKey: string | null = null;
        let lastPageLength = 0;
        const buildScopeQuery = (p: number) =>
          `${scope.basePath}?state=opened&order_by=updated_at&sort=asc&per_page=100&page=${p}${updatedAfterParam}`;

        try {
          let naturalEnd = false;
          let rewoundOnShrink = false;
          let anchorVerified = false;
          let page = startPage;

          const processScopeItems = async (items: readonly GitLabMergeRequestInput[]) => {
            for (const mr of items) {
              const mrUpdatedMs = Date.parse(mr.updated_at ?? '');
              if (Number.isFinite(mrUpdatedMs)) {
                if (mrUpdatedMs < pageMinUpdatedMs) pageMinUpdatedMs = mrUpdatedMs;
                if (mrUpdatedMs > pageMaxUpdatedMs) pageMaxUpdatedMs = mrUpdatedMs;
                if (mrUpdatedMs > maxUpdatedMs) maxUpdatedMs = mrUpdatedMs;
              }
              // Filter unregistered projects immediately before any detail fetch / clone / billing
              if (!allowlist.allowedProjectIds.has(mr.project_id)) continue;
              if (mr.state === 'opened') {
                openMrTargets.set(`${mr.project_id}:${mr.iid}`, {
                  projectId: mr.project_id,
                  mrIid: mr.iid,
                });
              }
              summary.scannedMrs += 1;
              scopeScanned += 1;
              const res = await this.hydrateAndIngestMr(mr, 'poll', now);
              if (res.action === 'enqueued') summary.enqueuedRuns.push(res.job.runId);
            }
          };

          if (startPage > 1 && prevPageTailKey !== null) {
            const anchorPage = startPage - 1;
            const {
              data: anchorData,
              nextPage: anchorNextPage,
              totalCount: anchorTotalCount,
            } = await this.gitlabGetJson<GitLabMergeRequestInput[]>(buildScopeQuery(anchorPage));
            if (!Array.isArray(anchorData)) {
              throw new Error(`Unexpected non-array MR list for ${scope.key}`);
            }
            const anchorTailKey = mrPageTailKey(anchorData);
            if (anchorTailKey === prevPageTailKey) {
              anchorVerified = true;
            } else if (anchorPage === 1) {
              await processScopeItems(anchorData);
              lastTotalCount = anchorTotalCount;
              lastPageTailKey = anchorTailKey;
              lastPageLength = anchorData.length;
              this.repo.db
                .prepare(
                  `INSERT INTO usage_and_audit_log(event_type, details_json, occurred_at)
                   VALUES ('discovery_resume_rewound', ?, ?)`,
                )
                .run(
                  JSON.stringify({
                    scope: scope.key,
                    reason: 'boundary_anchor_drifted',
                    fromPage: startPage,
                    toPage: 1,
                    expectedTailKey: prevPageTailKey,
                    actualTailKey: anchorTailKey,
                    prevTotal,
                    totalCount: anchorTotalCount,
                    returnedCount: anchorData.length,
                  }),
                  now.toISOString(),
                );
              const resolvedNext = resolveNextPage(1, anchorNextPage, anchorData.length);
              if (resolvedNext === null) {
                naturalEnd = true;
              } else {
                page = resolvedNext;
              }
            } else {
              rewoundOnShrink = true;
              this.repo.upsertAuditCursor(
                'discovery_resume',
                resumeKey,
                {
                  status: 'pending',
                  nextPage: 1,
                  boundaryCursor,
                  startedAt,
                  ...(maxUpdatedMs > 0
                    ? { maxUpdatedAt: new Date(maxUpdatedMs).toISOString() }
                    : {}),
                  scannedCount: scopeScanned,
                  prevTotal: anchorTotalCount,
                  prevPageTailKey: null,
                } satisfies DiscoveryResumeDetails,
                now,
                { monotonic: false },
              );
              this.repo.db
                .prepare(
                  `INSERT INTO usage_and_audit_log(event_type, details_json, occurred_at)
                   VALUES ('discovery_resume_rewound', ?, ?)`,
                )
                .run(
                  JSON.stringify({
                    scope: scope.key,
                    reason: 'boundary_anchor_drifted',
                    fromPage: startPage,
                    toPage: 1,
                    expectedTailKey: prevPageTailKey,
                    actualTailKey: anchorTailKey,
                    prevTotal,
                    totalCount: anchorTotalCount,
                    returnedCount: anchorData.length,
                  }),
                  now.toISOString(),
                );
              summary.truncatedScopes.push(scope.key);
            }
          }

          if (!naturalEnd && !rewoundOnShrink && !(startPage > 1 && prevPageTailKey !== null && !anchorVerified)) {
            for (let pagesScanned = 0; pagesScanned < this.maxPages; pagesScanned++) {
              const { data, nextPage, totalCount } = await this.gitlabGetJson<
                GitLabMergeRequestInput[]
              >(buildScopeQuery(page));
              if (!Array.isArray(data)) {
                throw new Error(`Unexpected non-array MR list for ${scope.key}`);
              }
              lastTotalCount = totalCount;
              lastPageTailKey = mrPageTailKey(data);
              lastPageLength = data.length;
              if (
                !anchorVerified &&
                startPage > 1 &&
                page === startPage &&
                (data.length === 0 ||
                  (totalCount !== null && prevTotal !== null && totalCount < prevTotal))
              ) {
                rewoundOnShrink = true;
                this.repo.upsertAuditCursor(
                  'discovery_resume',
                  resumeKey,
                  {
                    status: 'pending',
                    nextPage: 1,
                    boundaryCursor,
                    startedAt,
                    ...(maxUpdatedMs > 0
                      ? { maxUpdatedAt: new Date(maxUpdatedMs).toISOString() }
                      : {}),
                    scannedCount: scopeScanned,
                    prevTotal: totalCount,
                    prevPageTailKey: null,
                  } satisfies DiscoveryResumeDetails,
                  now,
                  { monotonic: false },
                );
                this.repo.db
                  .prepare(
                    `INSERT INTO usage_and_audit_log(event_type, details_json, occurred_at)
                     VALUES ('discovery_resume_rewound', ?, ?)`,
                  )
                  .run(
                    JSON.stringify({
                      scope: scope.key,
                      fromPage: startPage,
                      toPage: 1,
                      prevTotal,
                      totalCount,
                      returnedCount: data.length,
                    }),
                    now.toISOString(),
                  );
                summary.truncatedScopes.push(scope.key);
                break;
              }

              await processScopeItems(data);
              const resolvedNext = resolveNextPage(page, nextPage, data.length);
              if (resolvedNext === null) {
                naturalEnd = true;
                break;
              }
              page = resolvedNext;
            }
          }

          if (rewoundOnShrink) {
            continue;
          }

          if (!naturalEnd) {
            const currentBoundaryMs = boundaryCursor ? Date.parse(boundaryCursor) : NaN;
            const watermarkAdvanced =
              Number.isFinite(pageMaxUpdatedMs) &&
              (pageMaxUpdatedMs > pageMinUpdatedMs ||
                (lastPageLength < 100 &&
                  Number.isFinite(currentBoundaryMs) &&
                  pageMaxUpdatedMs > currentBoundaryMs));
            const nextResumePage = watermarkAdvanced ? 1 : page;
            const nextBoundaryCursor = watermarkAdvanced
              ? new Date(pageMaxUpdatedMs).toISOString()
              : boundaryCursor;
            this.repo.upsertAuditCursor(
              'discovery_resume',
              resumeKey,
              {
                status: 'pending',
                nextPage: nextResumePage,
                boundaryCursor: nextBoundaryCursor,
                startedAt,
                ...(maxUpdatedMs > 0
                  ? { maxUpdatedAt: new Date(maxUpdatedMs).toISOString() }
                  : {}),
                scannedCount: scopeScanned,
                prevTotal: watermarkAdvanced ? null : lastTotalCount,
                prevPageTailKey: watermarkAdvanced ? null : lastPageTailKey,
              } satisfies DiscoveryResumeDetails,
              now,
              { monotonic: false },
            );
            this.repo.db
              .prepare(
                `INSERT INTO usage_and_audit_log(event_type, details_json, occurred_at)
                 VALUES ('discovery_pagination_truncated', ?, ?)`,
              )
              .run(
                JSON.stringify({
                  scope: scope.key,
                  maxPages: this.maxPages,
                  nextPage: nextResumePage,
                  boundaryCursor: nextBoundaryCursor,
                }),
                now.toISOString(),
              );
            summary.truncatedScopes.push(scope.key);
          } else {
            // Advance cursor ONLY when all pages completed naturally without truncation
            const nextUpdatedAfter =
              maxUpdatedMs > 0 ? new Date(maxUpdatedMs).toISOString() : startedAt;
            const cursorAt = monotonicNow(existingCursor?.occurredAt, now);
            this.repo.upsertAuditCursor(
              'discovery_cursor',
              scope.key,
              { updatedAfter: nextUpdatedAfter, scannedCount: scopeScanned },
              cursorAt,
            );
            this.repo.upsertAuditCursor(
              'discovery_resume',
              resumeKey,
              {
                status: 'done',
                completedAt: now.toISOString(),
              } satisfies DiscoveryResumeDetails,
              now,
              { monotonic: false },
            );
            summary.polledScopes.push(scope.key);
          }
        } catch (error) {
          // Mid-pagination failure: DO NOT advance cursor!
          summary.errors.push(
            `${scope.key}: ${error instanceof Error ? error.message : String(error)}`,
          );
        }
      }

      // Step 3: Poll notes for allowlisted open / active / pending-resume MRs
      const activeDbMrs = this.repo.db
        .prepare(
          `SELECT DISTINCT project_id, mr_iid FROM review_jobs
           WHERE execution_status IN ('RECEIVED','QUEUED','PREFLIGHT','RUNNING','VERIFYING')`,
        )
        .all() as Array<{ project_id: string; mr_iid: number }>;
      for (const row of activeDbMrs) {
        const pidNum = parsePositiveIntId(row.project_id);
        if (pidNum !== undefined && allowlist.allowedProjectIds.has(pidNum)) {
          openMrTargets.set(`${pidNum}:${row.mr_iid}`, { projectId: pidNum, mrIid: row.mr_iid });
        }
      }

      const pendingNoteResumes = this.repo.db
        .prepare(
          `SELECT event_key, details_json
           FROM usage_and_audit_log
           WHERE event_type = 'discovery_resume' AND event_key LIKE 'resume:notes:%'`,
        )
        .all() as Array<{ event_key: string; details_json: string | null }>;
      for (const row of pendingNoteResumes) {
        try {
          const details = JSON.parse(row.details_json ?? '{}') as DiscoveryResumeDetails;
          if (details.status !== 'pending') continue;
          const m = /^resume:notes:(\d+):(\d+)$/.exec(row.event_key);
          if (!m) continue;
          const pidNum = parsePositiveIntId(m[1]);
          const mrIidNum = parsePositiveIntId(m[2]);
          if (
            pidNum !== undefined &&
            mrIidNum !== undefined &&
            allowlist.allowedProjectIds.has(pidNum)
          ) {
            openMrTargets.set(`${pidNum}:${mrIidNum}`, { projectId: pidNum, mrIid: mrIidNum });
          }
        } catch {
          // Ignore malformed JSON
        }
      }

      let acceptedNewCommandReview = false;
      for (const target of openMrTargets.values()) {
        try {
          const noteOut = await this.pollNotesForMrInternal(
            target.projectId,
            target.mrIid,
            now,
          );
          if (noteOut.truncated) {
            summary.truncatedScopes.push(noteOut.scope);
          }
          if (
            noteOut.results.some((r) => r.status === 'accepted' && r.action === 'review')
          ) {
            acceptedNewCommandReview = true;
          }
        } catch (error) {
          summary.errors.push(
            `notes:${target.projectId}:${target.mrIid}: ${error instanceof Error ? error.message : String(error)}`,
          );
        }
      }

      if (acceptedNewCommandReview) {
        await this.consumePendingCommandReviews(now, summary);
      }
    }

    // Step 4: Recheck all in-flight and pending-outbox MRs
    await this.recheckInFlightMrs(undefined, now, summary.errors);

    return summary;
  }

  /**
   * Rechecks in-flight jobs and jobs with unsent outbox deliveries.
   * Filters against current effective allowlist BEFORE making any GitLab request,
   * isolates per-MR errors inside the loop, and revokes leases as `SUPERSEDED`
   * if an MR has been closed, merged, or turned into a draft.
   */
  async recheckInFlightMrs(
    fetchMrState?: (
      projectId: string,
      mrIid: number,
    ) => Promise<{ state: string; draft?: boolean; work_in_progress?: boolean; title?: string }>,
    now = this.clock(),
    errors?: string[],
  ): Promise<string[]> {
    const allowlist = this.getEffectiveAllowlist();
    const nowIso = now.toISOString();
    const candidates = this.repo.db
      .prepare(
        `SELECT DISTINCT j.run_id, j.project_id, j.mr_iid, j.fencing_token
         FROM review_jobs j
         WHERE j.execution_status IN ('RECEIVED','QUEUED','PREFLIGHT','RUNNING','VERIFYING')
            OR (j.execution_status NOT IN ('CANCELED','SUPERSEDED','SKIPPED')
                AND EXISTS (
                  SELECT 1 FROM publish_deliveries d
                  WHERE d.run_id = j.run_id AND d.delivery_status IN ('PENDING','RETRY_WAIT')
                ))`,
      )
      .all() as Array<{
      run_id: string;
      project_id: string;
      mr_iid: number;
      fencing_token: number;
    }>;

    const fetcher =
      fetchMrState ??
      (async (projectId: string, mrIid: number) => {
        const { data } = await this.gitlabGetJson<{
          state: string;
          draft?: boolean;
          work_in_progress?: boolean;
          title?: string;
        }>(
          `/api/v4/projects/${encodeURIComponent(projectId)}/merge_requests/${mrIid}`,
        );
        if (!data || typeof data !== 'object' || Array.isArray(data) || typeof data.state !== 'string') {
          throw new Error(`Unexpected MR state payload for ${projectId}!${mrIid}`);
        }
        return data;
      });

    const superseded: string[] = [];
    for (const row of candidates) {
      const pidNum = parsePositiveIntId(row.project_id);
      if (!allowlist.ok || pidNum === undefined || !allowlist.allowedProjectIds.has(pidNum)) {
        this.repo.db
          .prepare(
            `INSERT INTO usage_and_audit_log(run_id, event_type, details_json, occurred_at)
             VALUES (?, 'recheck_skipped_not_allowlisted', ?, ?)`,
          )
          .run(
            row.run_id,
            JSON.stringify({ projectId: row.project_id, mrIid: row.mr_iid }),
            nowIso,
          );
        continue;
      }

      try {
        const live = await fetcher(row.project_id, row.mr_iid);
        if (live.state !== 'opened' || isDraftMr(live)) {
          const nextToken = this.repo.revokeLease(row.run_id, row.fencing_token, 'SUPERSEDED', now);
          if (nextToken !== undefined) {
            superseded.push(row.run_id);
            await this.options.onPreempt?.(row.run_id, row.fencing_token);
          }
        }
      } catch (error) {
        const errMsg = error instanceof Error ? error.message : String(error);
        errors?.push(`recheck_in_flight:${row.project_id}!${row.mr_iid}: ${errMsg}`);
        this.repo.db
          .prepare(
            `INSERT INTO usage_and_audit_log(run_id, event_type, details_json, occurred_at)
             VALUES (?, 'recheck_mr_failed', ?, ?)`,
          )
          .run(
            row.run_id,
            JSON.stringify({
              projectId: row.project_id,
              mrIid: row.mr_iid,
              error: errMsg,
            }),
            nowIso,
          );
      }
    }
    return superseded;
  }

  private async pollNotesForMrInternal(
    projectId: number | string,
    mrIid: number,
    now: Date,
  ): Promise<{ results: ProcessNoteCommandResult[]; truncated: boolean; scope: string }> {
    const pid = String(projectId);
    const cursorKey = `notes:${pid}:${mrIid}`;
    const resumeKey = `resume:${cursorKey}`;
    const existing = this.repo.getAuditCursor<{ lastNoteId?: number }>('discovery_cursor', cursorKey);
    const resumeCursor = this.repo.getAuditCursor<DiscoveryResumeDetails>(
      'discovery_resume',
      resumeKey,
    );
    const isResuming =
      resumeCursor?.details?.status === 'pending' &&
      ((typeof resumeCursor.details.nextPage === 'number' &&
        resumeCursor.details.nextPage >= 1) ||
        typeof resumeCursor.details.boundaryCursor === 'string');

    const prevLastNoteId =
      isResuming &&
      typeof resumeCursor.details.boundaryCursor === 'string' &&
      /^\d+$/.test(resumeCursor.details.boundaryCursor)
        ? Number(resumeCursor.details.boundaryCursor)
        : (existing?.details?.lastNoteId ?? 0);
    const boundaryCursor = String(prevLastNoteId);
    const startPage =
      isResuming &&
      typeof resumeCursor.details.nextPage === 'number' &&
      resumeCursor.details.nextPage >= 1
        ? resumeCursor.details.nextPage
        : 1;
    const prevTotal =
      isResuming && typeof resumeCursor.details.prevTotal === 'number'
        ? resumeCursor.details.prevTotal
        : null;
    const prevPageTailKey =
      isResuming &&
      typeof resumeCursor.details.prevPageTailKey === 'string' &&
      resumeCursor.details.prevPageTailKey.length > 0
        ? resumeCursor.details.prevPageTailKey
        : null;
    const startedAt = isResuming
      ? (resumeCursor.details.startedAt ?? now.toISOString())
      : now.toISOString();
    let maxNoteId = Math.max(
      prevLastNoteId,
      isResuming ? (resumeCursor.details.maxNoteId ?? 0) : 0,
    );
    let lastTotalCount: number | null = null;
    let lastPageTailKey: string | null = null;
    const results: ProcessNoteCommandResult[] = [];
    let naturalEnd = false;
    let anchorVerified = false;
    let page = startPage;

    type RawGitLabNote = {
      id: number;
      body: string;
      system?: boolean;
      created_at?: string;
      author?: { id: number; username: string; bot?: boolean };
    };
    const buildNotesQuery = (p: number) =>
      `/api/v4/projects/${encodeURIComponent(pid)}/merge_requests/${mrIid}/notes?sort=asc&order_by=created_at&per_page=100&page=${p}`;

    const processNoteItems = async (items: readonly RawGitLabNote[]) => {
      for (const note of items) {
        if (note.id <= prevLastNoteId) continue;
        if (note.id > maxNoteId) maxNoteId = note.id;
        if (!note.author) continue;

        const createdDate = note.created_at ? new Date(note.created_at) : undefined;
        const validOccurredAt =
          createdDate && Number.isFinite(createdDate.getTime()) ? createdDate : undefined;

        const res = await processNoteCommand({
          repository: this.repo,
          note: {
            source: 'pull',
            eventId: `pull-note:${pid}:${mrIid}:${note.id}`,
            projectId: pid,
            mrIid,
            noteId: note.id,
            body: note.body ?? '',
            system: note.system,
            author: note.author,
            occurredAt: validOccurredAt,
          },
          gitlabBaseUrl: this.options.gitlabBaseUrl,
          gitlabReadToken: this.options.gitlabReadToken,
          botUsername: this.options.botUsername,
          gitlabFetch: this.fetchImpl,
          cooldownSec: this.policy.command_cooldown_sec,
          timeoutMs: this.timeoutMs,
          // NEVER pass polling `now` when note.created_at exists; only fallback if missing
          ...(validOccurredAt ? {} : { now }),
        });
        results.push(res);
      }
    };

    if (startPage > 1 && prevPageTailKey !== null) {
      const anchorPage = startPage - 1;
      const {
        data: anchorData,
        nextPage: anchorNextPage,
        totalCount: anchorTotalCount,
      } = await this.gitlabGetJson<RawGitLabNote[]>(buildNotesQuery(anchorPage));
      if (!Array.isArray(anchorData)) {
        throw new Error(`Unexpected non-array notes response for ${pid}!${mrIid}`);
      }
      const anchorTailKey =
        anchorData.length > 0 ? String(anchorData[anchorData.length - 1]!.id) : null;
      if (anchorTailKey === prevPageTailKey) {
        anchorVerified = true;
      } else if (anchorPage === 1) {
        await processNoteItems(anchorData);
        lastTotalCount = anchorTotalCount;
        lastPageTailKey = anchorTailKey;
        this.repo.db
          .prepare(
            `INSERT INTO usage_and_audit_log(event_type, details_json, occurred_at)
             VALUES ('discovery_resume_rewound', ?, ?)`,
          )
          .run(
            JSON.stringify({
              scope: cursorKey,
              reason: 'boundary_anchor_drifted',
              fromPage: startPage,
              toPage: 1,
              expectedTailKey: prevPageTailKey,
              actualTailKey: anchorTailKey,
              prevTotal,
              totalCount: anchorTotalCount,
              returnedCount: anchorData.length,
            }),
            now.toISOString(),
          );
        const resolvedNext = resolveNextPage(1, anchorNextPage, anchorData.length);
        if (resolvedNext === null) {
          naturalEnd = true;
        } else {
          this.repo.upsertAuditCursor(
            'discovery_resume',
            resumeKey,
            {
              status: 'pending',
              nextPage: resolvedNext,
              boundaryCursor,
              startedAt,
              maxNoteId,
              prevTotal: anchorTotalCount,
              prevPageTailKey: anchorTailKey,
            } satisfies DiscoveryResumeDetails,
            now,
            { monotonic: false },
          );
          return { results, truncated: true, scope: cursorKey };
        }
      } else {
        this.repo.upsertAuditCursor(
          'discovery_resume',
          resumeKey,
          {
            status: 'pending',
            nextPage: 1,
            boundaryCursor,
            startedAt,
            maxNoteId,
            prevTotal: anchorTotalCount,
            prevPageTailKey: null,
          } satisfies DiscoveryResumeDetails,
          now,
          { monotonic: false },
        );
        this.repo.db
          .prepare(
            `INSERT INTO usage_and_audit_log(event_type, details_json, occurred_at)
             VALUES ('discovery_resume_rewound', ?, ?)`,
          )
          .run(
            JSON.stringify({
              scope: cursorKey,
              reason: 'boundary_anchor_drifted',
              fromPage: startPage,
              toPage: 1,
              expectedTailKey: prevPageTailKey,
              actualTailKey: anchorTailKey,
              prevTotal,
              totalCount: anchorTotalCount,
              returnedCount: anchorData.length,
            }),
            now.toISOString(),
          );
        return { results, truncated: true, scope: cursorKey };
      }
    }

    if (!naturalEnd) {
      for (let pagesScanned = 0; pagesScanned < this.maxPages; pagesScanned++) {
        const { data, nextPage, totalCount } = await this.gitlabGetJson<RawGitLabNote[]>(
          buildNotesQuery(page),
        );
        if (!Array.isArray(data)) {
          throw new Error(`Unexpected non-array notes response for ${pid}!${mrIid}`);
        }
        lastTotalCount = totalCount;
        lastPageTailKey = data.length > 0 ? String(data[data.length - 1]!.id) : null;
        if (
          !anchorVerified &&
          startPage > 1 &&
          page === startPage &&
          (data.length === 0 ||
            (totalCount !== null && prevTotal !== null && totalCount < prevTotal))
        ) {
          const rewoundPage = Math.max(1, startPage - 1);
          this.repo.upsertAuditCursor(
            'discovery_resume',
            resumeKey,
            {
              status: 'pending',
              nextPage: rewoundPage,
              boundaryCursor,
              startedAt,
              maxNoteId,
              prevTotal: totalCount,
              prevPageTailKey: null,
            } satisfies DiscoveryResumeDetails,
            now,
            { monotonic: false },
          );
          this.repo.db
            .prepare(
              `INSERT INTO usage_and_audit_log(event_type, details_json, occurred_at)
               VALUES ('discovery_resume_rewound', ?, ?)`,
            )
            .run(
              JSON.stringify({
                scope: cursorKey,
                fromPage: startPage,
                toPage: rewoundPage,
                prevTotal,
                totalCount,
                returnedCount: data.length,
              }),
              now.toISOString(),
            );
          return { results, truncated: true, scope: cursorKey };
        }

        await processNoteItems(data);

        const resolvedNext = resolveNextPage(page, nextPage, data.length);
        if (resolvedNext === null) {
          naturalEnd = true;
          break;
        }
        page = resolvedNext;
      }
    }

    if (!naturalEnd) {
      this.repo.upsertAuditCursor(
        'discovery_resume',
        resumeKey,
        {
          status: 'pending',
          nextPage: page,
          boundaryCursor,
          startedAt,
          maxNoteId,
          prevTotal: lastTotalCount,
          prevPageTailKey: lastPageTailKey,
        } satisfies DiscoveryResumeDetails,
        now,
        { monotonic: false },
      );
      this.repo.db
        .prepare(
          `INSERT INTO usage_and_audit_log(event_type, details_json, occurred_at)
           VALUES ('discovery_pagination_truncated', ?, ?)`,
        )
        .run(
          JSON.stringify({ scope: cursorKey, maxPages: this.maxPages, nextPage: page }),
          now.toISOString(),
        );
      return { results, truncated: true, scope: cursorKey };
    }

    // Advance notes cursor only after natural pagination end
    const cursorAt = monotonicNow(existing?.occurredAt, now);
    this.repo.upsertAuditCursor(
      'discovery_cursor',
      cursorKey,
      { lastNoteId: maxNoteId },
      cursorAt,
    );
    this.repo.upsertAuditCursor(
      'discovery_resume',
      resumeKey,
      {
        status: 'done',
        completedAt: now.toISOString(),
      } satisfies DiscoveryResumeDetails,
      now,
      { monotonic: false },
    );

    return { results, truncated: false, scope: cursorKey };
  }

  /**
   * Incrementally polls MR notes using an independent `notes:<projectId>:<mrIid>` cursor
   * and feeds new notes to `processNoteCommand` (preserving `note.created_at`).
   */
  async pollNotesForMr(
    projectId: number | string,
    mrIid: number,
    now = this.clock(),
  ): Promise<ProcessNoteCommandResult[]> {
    const out = await this.pollNotesForMrInternal(projectId, mrIid, now);
    return out.results;
  }
}
