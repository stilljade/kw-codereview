import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { inTransaction } from '../storage/db.js';
import type { StorageRepository } from '../storage/repository.js';

export type ParsedKwcrCommand =
  | { type: 'review' }
  | { type: 'ignore'; findingId: string; reason: string };

export interface NoteAuthor {
  id: number;
  username: string;
  bot?: boolean;
}

export interface GitLabNoteEvent {
  source: 'webhook' | 'pull';
  eventId: string;
  projectId: string | number;
  mrIid: number;
  noteId: number;
  body: string;
  system?: boolean;
  author: NoteAuthor;
  occurredAt?: Date;
}

export interface ProcessNoteCommandOptions {
  repository: StorageRepository;
  note: GitLabNoteEvent;
  gitlabBaseUrl: string;
  gitlabReadToken: string;
  botUsername: string;
  gitlabFetch?: typeof fetch;
  cooldownSec?: number;
  timeoutMs?: number;
  now?: Date;
}

export type ProcessNoteCommandResult =
  | { status: 'ignored_bot' }
  | { status: 'no_command' }
  | { status: 'duplicate' }
  | {
      status: 'rejected';
      reason:
        | 'unauthorized_member'
        | 'cooldown_active'
        | 'missing_ignore_reason'
        | 'finding_not_in_mr';
      retryAfterSec?: number;
    }
  | {
      status: 'accepted';
      action: 'review';
      runId: string;
      reuseReviewKey: true;
      enforceGates: {
        draft: true;
        budget: true;
        publishSwitch: true;
      };
    }
  | {
      status: 'accepted';
      action: 'ignore';
      findingId: string;
      findingFingerprint: string;
    };

export interface DownvoteFeedbackInput {
  repository: StorageRepository;
  eventId: string;
  projectId: string | number;
  mrIid: number;
  actorId: number;
  findingId?: string;
  findingFingerprint?: string;
  gitlabBaseUrl: string;
  gitlabReadToken: string;
  gitlabFetch?: typeof fetch;
  timeoutMs?: number;
  now?: Date;
}

export interface DownvoteFeedbackResult {
  recorded: boolean;
  authorized: boolean;
  findingFingerprint?: string;
  reason?: string;
}

/**
 * Strips Markdown fenced code blocks (``` / ~~~) and blockquote lines (`>`) before
 * parsing whole-line `/kwcr` commands:
 * - `/kwcr review`
 * - `/kwcr ignore <findingId> <non-empty reason>`
 */
export function extractKwcrCommand(body: string): ParsedKwcrCommand | null {
  if (!body) return null;
  const lines = body.replace(/\r\n/g, '\n').split('\n');
  let activeFenceChar: '`' | '~' | null = null;
  let activeFenceLen = 0;

  for (const rawLine of lines) {
    const fenceMatch = /^\s*(`{3,}|~{3,})(.*)$/.exec(rawLine);
    if (activeFenceChar !== null) {
      if (
        fenceMatch &&
        fenceMatch[1]![0] === activeFenceChar &&
        fenceMatch[1]!.length >= activeFenceLen &&
        fenceMatch[2]!.trim() === ''
      ) {
        activeFenceChar = null;
        activeFenceLen = 0;
      }
      continue;
    }

    if (fenceMatch) {
      activeFenceChar = fenceMatch[1]![0] as '`' | '~';
      activeFenceLen = fenceMatch[1]!.length;
      continue;
    }

    // Ignore blockquote lines
    if (/^\s*>/.test(rawLine)) {
      continue;
    }

    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    if (/^\/kwcr\s+review$/i.test(trimmed)) {
      return { type: 'review' };
    }

    const ignoreMatch = /^\/kwcr\s+ignore\s+(\S+)\s+(.+)$/i.exec(trimmed);
    if (ignoreMatch) {
      const findingId = ignoreMatch[1]!.trim();
      const reason = ignoreMatch[2]!.trim();
      if (findingId.length > 0 && reason.length > 0) {
        return { type: 'ignore', findingId, reason };
      }
    }
  }

  return null;
}

export function isIgnoredNoteAuthor(
  note: Pick<GitLabNoteEvent, 'system' | 'author'>,
  botUsername: string,
): boolean {
  if (note.system === true) return true;
  if (note.author.bot === true) return true;
  if (botUsername && note.author.username.toLowerCase() === botUsername.toLowerCase()) {
    return true;
  }
  return false;
}

function normalizeBaseUrl(rawUrl: string): string {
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

const GitLabProjectMemberSchema = z.object({
  id: z.number().int().positive(),
  state: z.string().min(1),
  access_level: z.number().int().positive(),
  bot: z.boolean().optional(),
  username: z.string().min(1).optional(),
});

export async function verifyProjectMember(options: {
  projectId: string | number;
  userId: number;
  expectedUsername?: string;
  gitlabBaseUrl: string;
  gitlabReadToken: string;
  gitlabFetch?: typeof fetch;
  timeoutMs?: number;
}): Promise<{ authorized: boolean; reason?: string }> {
  if (!Number.isSafeInteger(options.userId) || options.userId <= 0) {
    return { authorized: false, reason: 'invalid_user_id' };
  }
  const token = options.gitlabReadToken?.trim();
  if (!token) {
    return { authorized: false, reason: 'missing_token' };
  }
  let baseUrl: string;
  try {
    baseUrl = normalizeBaseUrl(options.gitlabBaseUrl);
  } catch {
    return { authorized: false, reason: 'invalid_gitlab_url' };
  }

  const fetchImpl = options.gitlabFetch ?? fetch;
  const timeoutMs = options.timeoutMs ?? 5_000;
  const endpoint = `${baseUrl}/api/v4/projects/${encodeURIComponent(String(options.projectId))}/members/all/${options.userId}`;

  try {
    const res = await fetchImpl(endpoint, {
      method: 'GET',
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
      headers: { 'PRIVATE-TOKEN': token },
    });
    if (!res.ok) {
      void res.body?.cancel().catch(() => undefined);
      return { authorized: false, reason: `member_http_${res.status}` };
    }
    const rawPayload: unknown = await res.json();
    const parsed = GitLabProjectMemberSchema.safeParse(rawPayload);
    if (!parsed.success) {
      return { authorized: false, reason: 'invalid_member_payload' };
    }
    const member = parsed.data;
    if (member.id !== options.userId) {
      return { authorized: false, reason: 'member_identity_mismatch' };
    }
    if (member.bot === true) {
      return { authorized: false, reason: 'member_is_bot' };
    }
    if (member.state !== 'active') {
      return { authorized: false, reason: `member_state_${member.state}` };
    }
    if (member.access_level < 10) {
      return { authorized: false, reason: 'member_insufficient_access' };
    }
    if (
      options.expectedUsername !== undefined &&
      member.username !== undefined &&
      member.username !== options.expectedUsername
    ) {
      return { authorized: false, reason: 'member_username_mismatch' };
    }
    return { authorized: true };
  } catch {
    return { authorized: false, reason: 'member_api_error' };
  }
}

/**
 * Processes an MR note command (`/kwcr review` or `/kwcr ignore <findingId> <reason>`).
 * - Filters bot/system notes and strips fenced code blocks / blockquotes.
 * - Verifies human project membership via GitLab API (fail-closed) BEFORE opening SQLite tx.
 * - Deduplicates across Webhook & Pull via `webhook_events` + `webhook_note_once` inside one short tx.
 * - Enforces 5-minute per-MR cooldown on `/kwcr review`.
 * - Enforces non-empty reason + same-project/same-MR finding ownership on `/kwcr ignore`.
 */
export async function processNoteCommand(
  options: ProcessNoteCommandOptions,
): Promise<ProcessNoteCommandResult> {
  const { repository, note } = options;
  if (isIgnoredNoteAuthor(note, options.botUsername)) {
    return { status: 'ignored_bot' };
  }

  const command = extractKwcrCommand(note.body);
  if (!command) {
    return { status: 'no_command' };
  }

  const projectId = String(note.projectId);
  const actorId = String(note.author.id);
  const validNoteOccurredAt =
    note.occurredAt instanceof Date && Number.isFinite(note.occurredAt.getTime())
      ? note.occurredAt
      : undefined;
  const now = validNoteOccurredAt ?? options.now ?? new Date();
  const nowIso = now.toISOString();
  const cooldownMs = (options.cooldownSec ?? 300) * 1000;

  // Verify GitLab membership strictly outside SQLite transaction
  const membership = await verifyProjectMember({
    projectId,
    userId: note.author.id,
    expectedUsername: note.author.username || undefined,
    gitlabBaseUrl: options.gitlabBaseUrl,
    gitlabReadToken: options.gitlabReadToken,
    gitlabFetch: options.gitlabFetch,
    timeoutMs: options.timeoutMs,
  });

  return inTransaction(repository.db, (): ProcessNoteCommandResult => {
    const inserted = repository.db
      .prepare(
        `INSERT INTO webhook_events(
           source, event_id, project_id, mr_iid, note_id, actor_id, occurred_at, processing_result
         ) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending')
         ON CONFLICT DO NOTHING`,
      )
      .run(
        note.source,
        note.eventId,
        projectId,
        note.mrIid,
        note.noteId,
        actorId,
        nowIso,
      );

    if (inserted.changes === 0) {
      return { status: 'duplicate' };
    }

    const markResult = (resultLabel: string) => {
      repository.db
        .prepare(
          `UPDATE webhook_events SET processing_result = ?
           WHERE source = ? AND event_id = ?`,
        )
        .run(resultLabel, note.source, note.eventId);
    };

    if (!membership.authorized) {
      markResult('rejected_unauthorized');
      repository.db
        .prepare(
          `INSERT INTO usage_and_audit_log(event_type, details_json, occurred_at)
           VALUES ('command_unauthorized', ?, ?)`,
        )
        .run(
          JSON.stringify({
            projectId,
            mrIid: note.mrIid,
            noteId: note.noteId,
            reason: membership.reason,
          }),
          nowIso,
        );
      return { status: 'rejected', reason: 'unauthorized_member' };
    }

    if (command.type === 'review') {
      const mrScopeKey = `${projectId}:${note.mrIid}`;
      const cursor = repository.getAuditCursor<{
        runId?: string;
        noteId?: number;
        requestedAt?: string;
      }>('command_review_accepted', mrScopeKey);

      const parsedCursorMs = cursor?.occurredAt ? Date.parse(cursor.occurredAt) : NaN;
      const lastAcceptedMs = Number.isFinite(parsedCursorMs) ? parsedCursorMs : undefined;
      if (lastAcceptedMs !== undefined && now.getTime() - lastAcceptedMs < cooldownMs) {
        const remainingMs = cooldownMs - (now.getTime() - lastAcceptedMs);
        const retryAfterSec = Math.max(1, Math.ceil(remainingMs / 1000));
        markResult('rejected_cooldown');
        repository.db
          .prepare(
            `INSERT INTO usage_and_audit_log(event_type, details_json, occurred_at)
             VALUES ('command_review_cooldown_rejected', ?, ?)`,
          )
          .run(
            JSON.stringify({
              projectId,
              mrIid: note.mrIid,
              noteId: note.noteId,
              retryAfterSec,
            }),
            nowIso,
          );
        return { status: 'rejected', reason: 'cooldown_active', retryAfterSec };
      }

      const runId = `cmd-${randomUUID()}`;
      const pendingKey = `cmd_review:${projectId}:${note.mrIid}:${note.noteId}`;
      repository.upsertAuditCursor(
        'command_review_accepted',
        mrScopeKey,
        { runId, noteId: note.noteId, requestedAt: nowIso },
        now,
      );
      repository.upsertAuditCursor(
        'pending_command_review',
        pendingKey,
        {
          status: 'pending',
          runId,
          projectId,
          mrIid: note.mrIid,
          noteId: note.noteId,
          actorId,
          requestedAt: nowIso,
        },
        now,
      );
      markResult('accepted_review');
      return {
        status: 'accepted',
        action: 'review',
        runId,
        reuseReviewKey: true,
        enforceGates: {
          draft: true,
          budget: true,
          publishSwitch: true,
        },
      };
    }

    // command.type === 'ignore'
    const trimmedReason = command.reason.trim();
    if (!trimmedReason) {
      markResult('rejected_missing_reason');
      return { status: 'rejected', reason: 'missing_ignore_reason' };
    }

    const ownedFinding = repository.db
      .prepare(
        `SELECT finding_fingerprint FROM findings
         WHERE project_id = ? AND mr_iid = ? AND finding_id = ?
         LIMIT 1`,
      )
      .get(projectId, note.mrIid, command.findingId) as
      | { finding_fingerprint?: string }
      | undefined;

    if (!ownedFinding?.finding_fingerprint) {
      markResult('rejected_finding_not_in_mr');
      repository.db
        .prepare(
          `INSERT INTO usage_and_audit_log(event_type, details_json, occurred_at)
           VALUES ('command_ignore_finding_not_found', ?, ?)`,
        )
        .run(
          JSON.stringify({
            projectId,
            mrIid: note.mrIid,
            noteId: note.noteId,
            findingId: command.findingId,
          }),
          nowIso,
        );
      return { status: 'rejected', reason: 'finding_not_in_mr' };
    }

    const fingerprint = ownedFinding.finding_fingerprint;
    repository.recordFindingFeedback({
      eventId: `note:${projectId}:${note.mrIid}:${note.noteId}`,
      actorId,
      projectId,
      mrIid: note.mrIid,
      findingId: command.findingId,
      fingerprint,
      kind: 'ignore',
      authorized: true,
      reason: trimmedReason,
      occurredAt: now,
    });
    markResult('accepted_ignore');
    repository.db
      .prepare(
        `INSERT INTO usage_and_audit_log(event_type, details_json, occurred_at)
         VALUES ('command_ignore_accepted', ?, ?)`,
      )
      .run(
        JSON.stringify({
          projectId,
          mrIid: note.mrIid,
          noteId: note.noteId,
          findingId: command.findingId,
        }),
        nowIso,
      );

    return {
      status: 'accepted',
      action: 'ignore',
      findingId: command.findingId,
      findingFingerprint: fingerprint,
    };
  });
}

/**
 * Records a thumbs-down (👎) feedback event deduplicated by `eventId`.
 * NEVER inserts `kind='ignore'` — downvotes are tracked purely for metrics and never auto-suppress findings.
 */
export async function processDownvoteFeedback(
  options: DownvoteFeedbackInput,
): Promise<DownvoteFeedbackResult> {
  const projectId = String(options.projectId);
  const now = options.now ?? new Date();

  const membership = await verifyProjectMember({
    projectId,
    userId: options.actorId,
    gitlabBaseUrl: options.gitlabBaseUrl,
    gitlabReadToken: options.gitlabReadToken,
    gitlabFetch: options.gitlabFetch,
    timeoutMs: options.timeoutMs,
  });

  return inTransaction(options.repository.db, (): DownvoteFeedbackResult => {
    let fingerprint = options.findingFingerprint;
    if (options.findingId) {
      const row = options.repository.db
        .prepare(
          `SELECT finding_fingerprint FROM findings
           WHERE project_id = ? AND mr_iid = ? AND finding_id = ?
           LIMIT 1`,
        )
        .get(projectId, options.mrIid, options.findingId) as
        | { finding_fingerprint?: string }
        | undefined;
      if (!row?.finding_fingerprint) {
        return {
          recorded: false,
          authorized: membership.authorized,
          reason: 'finding_not_in_mr',
        };
      }
      fingerprint = row.finding_fingerprint;
    }

    if (!fingerprint) {
      return {
        recorded: false,
        authorized: membership.authorized,
        reason: 'missing_fingerprint',
      };
    }

    const recorded = options.repository.recordFindingFeedback({
      eventId: options.eventId,
      actorId: String(options.actorId),
      projectId,
      mrIid: options.mrIid,
      findingId: options.findingId,
      fingerprint,
      kind: 'downvote',
      authorized: membership.authorized,
      occurredAt: now,
    });

    return {
      recorded,
      authorized: membership.authorized,
      findingFingerprint: fingerprint,
    };
  });
}
