import { createHash } from 'node:crypto';
import { z } from 'zod';
import type { DeliveryStatus } from '../contracts/index.js';
import type { OutboxDelivery, StorageRepository } from '../storage/repository.js';
import { sanitizeGitLabInline, sanitizeGitLabSummary, SanitizationBlockedError } from './sanitizer.js';

export interface GitLabPublisherOptions {
  repository: StorageRepository;
  gitlabBaseUrl: string;
  gitlabToken: string;
  projectId: string;
  botUsername: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}
const positive = z.number().int().positive();
const severity = z.enum(['P0', 'P1', 'P2', 'NONE', 'UNKNOWN']);
const item = z.object({
  findingFingerprint: z.string().min(1), summary: z.string().min(1), severity: severity.optional(),
  path: z.string().optional(), placement: z.enum(['summary_only', 'inline']).optional(),
  verificationStatus: z.string().optional(),
  findingId: z.string().min(1).optional(), side: z.enum(['new', 'old']).optional(),
  lineRange: z.tuple([positive, positive]).optional(),
});
const inline = item.extend({
  body: z.string().optional(), path: z.string().min(1), side: z.enum(['new', 'old']), lineRange: z.tuple([positive, positive]),
  oldPath: z.string().optional(), newPath: z.string().optional(), recommendation: z.string().optional(),
});
const summary = z.object({
  summaryText: z.string().optional(), body: z.string().optional(), highestSeverity: severity.optional(),
  summaryOnly: z.array(item).optional(), findings: z.array(item).optional(),
});
export type GitLabInlinePayload = z.infer<typeof inline>;
export type GitLabSummaryPayload = z.infer<typeof summary>;
type Finding = z.infer<typeof item>;
type Job = {
  run_id: string; fencing_token: number; mr_iid: number; review_key: string; head_sha: string;
  target_branch: string; mr_author_username: string | null; head_commit_author_username: string | null;
  previous_summary_note_id: number | null;
};
type Row = OutboxDelivery & { receipt_json?: string | null };
type Receipt = { reason?: string; discussion_url?: string; note_id?: number; summary_note_id?: number;
  findingFingerprint?: string; summary?: string; phase?: 'append'; fingerprints?: string[] };
type Outcome = { status: Exclude<DeliveryStatus, 'PENDING'>; receipt: Receipt };
type Note = { id: number; body: string; author?: { username: string } };
type Refs = { base_sha: string; start_sha: string; head_sha: string };
type Current = { refs: Refs; url: string };
const demotion = 'inline_400_demoted_to_summary';
const outdated = '[旧版本已过时，请查看最新审查]';
const hex = /^[a-f0-9]+$/i;
const hash = (value: string) => createHash('sha256').update(value).digest('hex');
const tag = (fingerprint: string) => `<!-- kw-finding:${hash(fingerprint)} -->`;
function marker(key: string, sha: string) {
  if (!hex.test(key) || !hex.test(sha)) throw new Error('invalid_marker');
  return `<!-- kw-review:v1.3 key=${key} sha=${sha} -->`;
}
function receipt(row: Row): Receipt { return JSON.parse(row.receipt_json ?? 'null') ?? {}; }
function outcome(status: Outcome['status'], reason: string, extra: Receipt = {}): Outcome {
  return { status, receipt: { ...extra, reason } };
}
function notDelivered(error: unknown): boolean {
  if (error instanceof AggregateError) return error.errors.length > 0 && error.errors.every(notDelivered);
  if (!(error instanceof Error)) return false;
  const code = (error as NodeJS.ErrnoException).code;
  return code ? ['ECONNREFUSED', 'ENOTFOUND', 'EAI_AGAIN', 'ENETUNREACH', 'EHOSTUNREACH'].includes(code)
    : notDelivered(error.cause);
}
function noteId(row?: Row) {
  if (!row || row.delivery_status !== 'SENT') return;
  const r = receipt(row);
  const id = Number(/#note_(\d+)$/.exec(r.discussion_url ?? '')?.[1]);
  if (positive.safeParse(id).success && (!r.note_id || r.note_id === id) &&
      (!r.summary_note_id || r.summary_note_id === id)) return id;
}
function findingKey(f: Finding): string {
  return [f.findingFingerprint, f.findingId ?? '', f.path ?? '', f.side ?? '',
    f.lineRange ? `${f.lineRange[0]}-${f.lineRange[1]}` : ''].join('|');
}
function describe(f: Finding) {
  return [f.severity, f.path, f.summary].filter(Boolean).join(' · ');
}
function inlineFinding(row: Row) {
  const payload = JSON.parse(row.payload_json);
  const f = payload.finding ?? payload;
  return inline.parse({ ...f, summary: f.summary ?? f.body });
}
function fit(body: string) {
  if (Buffer.byteLength(body) > 24_000) throw new SanitizationBlockedError('byte_limit');
  return body;
}
class ReadFailure extends Error {
  constructor(readonly status: number) { super('gitlab_read_failed'); }
}

export class GitLabPublisher {
  private readonly repo: StorageRepository;
  private readonly base: string;
  private readonly fetchImpl: typeof fetch;
  constructor(private readonly options: GitLabPublisherOptions) {
    const base = new URL(options.gitlabBaseUrl);
    if (base.username || base.password || base.search || base.hash ||
        !(base.protocol === 'https:' || (base.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(base.hostname))) ||
        !options.gitlabToken.trim() || !options.botUsername.trim() || !options.projectId || /^\.{1,2}$/.test(options.projectId)) {
      throw new Error('invalid_gitlab_configuration');
    }
    this.base = base.href.replace(/\/+$/, '');
    this.repo = options.repository;
    this.fetchImpl = options.fetchImpl ?? fetch;
  }
  private request(job: Job, path: string, method = 'GET', data?: object) {
    const endpoint = `${this.base}/api/v4/projects/${encodeURIComponent(this.options.projectId)}/merge_requests/${job.mr_iid}`;
    return this.fetchImpl(endpoint + path, {
      method, redirect: 'error', signal: AbortSignal.timeout(this.options.timeoutMs ?? 5000),
      headers: { 'PRIVATE-TOKEN': this.options.gitlabToken, 'Content-Type': 'application/json' },
      body: data ? JSON.stringify(data) : undefined,
    });
  }
  private async get(job: Job, path: string) {
    try {
      const response = await this.request(job, path);
      if (!response.ok) {
        void response.body?.cancel().catch(() => {});
        throw new ReadFailure(response.status);
      }
      return { data: await response.json(), next: response.headers.get('x-next-page') };
    } catch (error) { throw error instanceof ReadFailure ? error : new ReadFailure(0); }
  }
  private async current(job: Job): Promise<Current | Outcome> {
    const { data: mr } = await this.get(job, '');
    const head = mr.head_sha ?? mr.sha;
    if (mr.state !== 'opened' || mr.draft || mr.work_in_progress || /^\s*(?:draft|wip)\s*:/i.test(mr.title ?? '') ||
        mr.target_branch !== job.target_branch || (head && head !== job.head_sha) || (mr.sha && mr.sha !== job.head_sha)) {
      return outcome('SUPERSEDED', 'mr_not_current');
    }
    const refs = mr.diff_refs;
    if (refs?.head_sha && refs.head_sha !== job.head_sha) return outcome('SUPERSEDED', 'diff_head_changed');
    if (!head || !refs?.head_sha || !refs.base_sha || !refs.start_sha ||
        ![refs.base_sha, refs.start_sha].every(value => typeof value === 'string' && hex.test(value))) {
      return outcome('RETRY_WAIT', 'diff_refs_not_ready');
    }
    const url = new URL(mr.web_url ?? `${this.base}/-/projects/${encodeURIComponent(this.options.projectId)}/merge_requests/${job.mr_iid}`);
    if (url.origin !== new URL(this.base).origin || url.username || url.password || url.search || url.hash) {
      return outcome('FAILED_FINAL', 'invalid_mr_url');
    }
    return { url: url.href, refs: { base_sha: refs.base_sha, start_sha: refs.start_sha, head_sha: refs.head_sha } };
  }
  private rows(job: Job, kind: string) {
    return this.repo.db.prepare(`SELECT * FROM publish_deliveries WHERE run_id=? AND fencing_token=?
      AND source_engine='kw_v1.3' AND channel='gitlab' AND item_type=? ORDER BY delivery_id`)
      .all(job.run_id, job.fencing_token, kind) as unknown as Row[];
  }
  private ack(row: Row, result: Outcome) {
    const delay = Math.min(300_000, 1000 * 2 ** Math.min(row.retry_count, 9));
    return this.repo.ackOutboxDelivery({ deliveryId: row.delivery_id, claimId: row.claim_id!, ...result,
      nextRetryAt: result.status === 'RETRY_WAIT' ? new Date(Date.now() + delay) : undefined });
  }
  private supersede(job: Job, reason: string) {
    // Include delayed retries and unstarted claims; never take over an in-flight send.
    // Preserve the repository's summary acknowledgement and Feishu cascade.
    const summaryRows = this.rows(job, 'summary');
    for (const row of summaryRows) {
      const reserved = this.repo.db.prepare(`UPDATE publish_deliveries SET claim_id=lower(hex(randomblob(16))),
        claim_expires_at=? WHERE delivery_id=? AND delivery_status IN ('PENDING','RETRY_WAIT')
        AND send_started_at IS NULL RETURNING *`).get(new Date(Date.now() + 60_000).toISOString(), row.delivery_id);
      if (reserved) this.ack(reserved as unknown as Row, outcome('SUPERSEDED', reason));
    }
    this.repo.db.prepare(`UPDATE publish_deliveries SET delivery_status='SUPERSEDED', receipt_json=?,
      claim_id=NULL, claim_expires_at=NULL, updated_at=? WHERE run_id=? AND fencing_token=? AND source_engine='kw_v1.3'
      AND channel='gitlab' AND item_type IN ('inline','previous_summary') AND delivery_status IN ('PENDING','RETRY_WAIT')
      AND send_started_at IS NULL`).run(JSON.stringify({ reason }), new Date().toISOString(), job.run_id, job.fencing_token);
  }
  private renderSummary(job: Job, row: Row, mark: string) {
    const payload = summary.parse(JSON.parse(row.payload_json));
    const verified = this.repo.db.prepare(`SELECT result_json, previous_findings_json, coverage_status FROM verified_results
      WHERE run_id=? AND fencing_token=?`).get(job.run_id, job.fencing_token);
    const stored = JSON.parse(String(verified?.result_json ?? '{}'));
    const previous = z.array(z.object({ fingerprint: z.string() })).nullish()
      .parse(JSON.parse(String(verified?.previous_findings_json ?? 'null')));
    const current = z.array(item).parse(stored.findings ?? []);
    const findings = new Map<string, Finding>();
    const summaryOnly = [...current, ...(payload.findings ?? [])].filter(f => f.placement === 'summary_only');
    for (const f of [...(payload.summaryOnly ?? []), ...summaryOnly]) {
      if (f.verificationStatus !== 'rejected') findings.set(findingKey(f), f);
    }
    for (const line of this.rows(job, 'inline')) {
      if (line.delivery_status !== 'SKIPPED' || receipt(line).reason !== demotion) continue;
      const f = inlineFinding(line);
      const key = findingKey(f);
      if (!findings.has(key)) findings.set(key, f);
    }
    const stats = this.repo.db.prepare(`SELECT resolution_status, count(DISTINCT finding_fingerprint) n FROM findings
      WHERE run_id=? AND verification_status!='rejected' GROUP BY resolution_status`).all(job.run_id);
    const counts = new Map(stats.map(r => [r.resolution_status, r.n]));
    const text = [payload.summaryText ?? payload.body ?? '代码审查摘要'];
    if (previous?.length || job.previous_summary_note_id || counts.has('persisted') || counts.has('resolved')) {
      const before = new Set(previous?.map(f => f.fingerprint));
      const now = new Set(current.filter(f => f.verificationStatus !== 'rejected').map(f => f.findingFingerprint));
      const persisted = [...before].filter(key => now.has(key)).length;
      // Missing fingerprints are not evidence of resolution under partial coverage.
      const resolved = counts.get('resolved') ?? (verified?.coverage_status === 'full_physical_coverage'
        ? before.size - persisted : '待确认');
      text.push(`上一轮问题：已解决 ${resolved} / 仍存在 ${counts.get('persisted') ?? persisted} / 本次新引入 ${counts.get('new') ?? now.size - persisted}`);
    }
    for (const f of findings.values()) text.push(`- ${describe(f)}`);
    const raw = text.join('\n\n');
    const clean = sanitizeGitLabSummary(raw, {
      highestSeverity: payload.highestSeverity, mrAuthorUsername: job.mr_author_username ?? undefined,
      headCommitAuthorUsername: job.head_commit_author_username ?? undefined, maxFieldBytes: 24_000,
      audit: event => this.repo.recordAudit(event),
    });
    const fingerprints = [...findings.keys()];
    return { body: fit([clean, ...fingerprints.map(tag), mark].join('\n')), fingerprints };
  }
  private async reconcile(job: Job, path: string, mark: string, expectedBody?: string, target?: number) {
    try {
      for (let page = 1; page <= 20; page++) {
        const { data, next } = await this.get(job, `${path}?per_page=100&page=${page}`);
        if (!Array.isArray(data)) return;
        for (const value of data) {
          const note: Note = path === '/discussions' ? value.notes?.[0] : value;
          if (note?.author?.username !== this.options.botUsername || !positive.safeParse(note.id).success) continue;
          if (target ? note.id === target && note.body === expectedBody : note.body?.includes(mark)) return note.id;
        }
        if (next === '' || (next === null && data.length < 100)) break;
      }
    } catch { /* Unconfirmed sends must never be automatically replayed. */ }
  }
  private async send(job: Job, row: Row, live: Current, path: '/notes' | '/discussions', body: string,
    mark: string, extra: Receipt = {}, position?: object, target?: number): Promise<Outcome | undefined> {
    const method = target ? 'PUT' : 'POST';
    const payload = { body, position };
    if (!this.repo.startOutboxSend([row], { method, path, target, ...payload })) return;
    let id: number | undefined;
    try {
      const res = await this.request(job, target ? `${path}/${target}` : path, method, payload);
      if (!res.ok) {
        void res.body?.cancel().catch(() => {});
        if (res.status === 429) return outcome('RETRY_WAIT', 'rate_limited', extra);
        if (res.status === 400 && path === '/discussions') return outcome('SKIPPED', demotion, extra);
        if (res.status === 404 && target) {
          this.repo.recordAudit('gitlab_note_missing');
          return outcome('AMBIGUOUS', 'note_missing', extra);
        }
        if (res.status < 500 && res.status !== 408) return outcome('FAILED_FINAL', `http_${res.status}`, extra);
      } else {
        const data = await res.json();
        const candidate = path === '/discussions' ? data.notes?.[0]?.id : data.id;
        if (positive.safeParse(candidate).success && (!target || candidate === target)) id = candidate;
      }
    } catch (error) {
      if (notDelivered(error)) return outcome('RETRY_WAIT', 'not_delivered', extra);
    }
    id ??= await this.reconcile(job, path, mark, body, target);
    if (!id) return outcome('AMBIGUOUS', 'write_unconfirmed', extra);
    if (extra.phase === 'append') return outcome('SKIPPED', demotion, extra);
    return { status: 'SENT', receipt: { ...extra, note_id: id, discussion_url: `${live.url}#note_${id}`,
      ...(row.item_type === 'summary' ? { summary_note_id: id } : {}) } };
  }
  private async update(job: Job, row: Row, summaryRow: Row, mark: string, append?: GitLabInlinePayload) {
    const currentId = noteId(summaryRow);
    const payloadId = append ? undefined : positive.optional().parse(JSON.parse(row.payload_json).noteId);
    const target = append ? currentId : job.previous_summary_note_id ?? payloadId;
    if (!append && payloadId && target !== payloadId) return outcome('SKIPPED', 'note_id_mismatch');
    const extra: Receipt = append ? { phase: 'append', findingFingerprint: append.findingFingerprint,
      summary: append.summary, summary_note_id: currentId } : {};
    if (!target || !currentId || (!append && target === currentId)) {
      return outcome(append ? 'AMBIGUOUS' : 'SKIPPED', 'invalid_note_target', extra);
    }
    let note: Note;
    try { note = (await this.get(job, `/notes/${target}`)).data; }
    catch (error) {
      if (!(error instanceof ReadFailure) || error.status !== 404) throw error;
      this.repo.recordAudit('gitlab_note_missing');
      return outcome(append ? 'AMBIGUOUS' : 'SKIPPED', 'note_missing', extra);
    }
    if (note.id !== target || note.author?.username !== this.options.botUsername || typeof note.body !== 'string' ||
        (append && !note.body.includes(mark))) {
      this.repo.recordAudit('gitlab_note_identity_mismatch');
      return outcome(append ? 'AMBIGUOUS' : 'SKIPPED', 'note_identity_mismatch', extra);
    }
    let body: string;
    if (append) {
      const key = findingKey(append);
      const findingTag = tag(key);
      if (note.body.includes(findingTag) || receipt(summaryRow).fingerprints?.includes(key)) {
        return outcome('SKIPPED', demotion, extra);
      }
      const addition = sanitizeGitLabInline(`- ${describe(append)}`);
      body = fit(`${note.body}\n\n${addition}\n${findingTag}`);
    } else {
      const original = note.body.replace(/@(?:[\p{L}\p{N}_.-]+(?:\/[\p{L}\p{N}_.-]+)*)?/gu, '').trimStart();
      body = fit(original.startsWith(outdated) ? original : `${outdated} ${original}`);
    }
    const live = await this.current(job);
    if ('status' in live) return { ...live, receipt: { ...extra, ...live.receipt } };
    return this.send(job, row, live, '/notes', body, mark, extra, undefined, target);
  }
  private async process(job: Job, row: Row, parent?: Row): Promise<Outcome | undefined> {
    const payload = JSON.parse(row.payload_json);
    if ((payload.projectId !== undefined && payload.projectId !== this.options.projectId) ||
        (payload.mrIid !== undefined && payload.mrIid !== job.mr_iid) ||
        (payload.headSha !== undefined && payload.headSha !== job.head_sha)) return outcome('FAILED_FINAL', 'payload_mismatch');
    const mark = marker(job.review_key, job.head_sha);
    if (row.item_type === 'previous_summary') return this.update(job, row, parent!, mark);
    if (receipt(row).phase === 'append') return this.update(job, row, parent!, mark, inlineFinding(row));
    const live = await this.current(job);
    if ('status' in live) return live;
    if (row.item_type === 'summary') {
      const { body, fingerprints } = this.renderSummary(job, row, mark);
      return this.send(job, row, live, '/notes', body, mark, { fingerprints });
    }
    const f = inlineFinding(row);
    const lineMark = marker(hash(row.delivery_key), job.head_sha);
    const text = f.body ?? [describe(f), f.recommendation].filter(Boolean).join('\n\n');
    const body = `${sanitizeGitLabInline(text, { audit: event => this.repo.recordAudit(event) })}\n${lineMark}`;
    const position = { ...live.refs, position_type: 'text', old_path: f.oldPath ?? f.path, new_path: f.newPath ?? f.path,
      [f.side === 'old' ? 'old_line' : 'new_line']: f.lineRange[0] };
    const result = await this.send(job, row, live, '/discussions', body, lineMark,
      { findingFingerprint: f.findingFingerprint, summary: f.summary }, position);
    if (result?.receipt.reason !== demotion || parent?.delivery_status !== 'SENT') return result;
    // Checkpoint the transition before a second network write. A retry after a
    // read failure or 429 must continue the append, not repeat the discussion.
    if (!this.repo.ackOutboxDelivery({ deliveryId: row.delivery_id, claimId: row.claim_id!, status: 'RETRY_WAIT',
      receipt: { ...result.receipt, phase: 'append' } })) return;
    const claimed = this.claim(row);
    if (!claimed) return;
    Object.assign(row, claimed);
    return this.update(job, row, parent, mark, f);
  }
  private claim(row: Row): Row | undefined {
    return this.repo.claimOutboxDeliveries({ channel: 'gitlab', deliveryIds: [row.delivery_id], leaseMs: 180_000 })[0];
  }
  private async deliver(job: Job, candidate: Row, parent?: Row) {
    const row = this.claim(candidate);
    if (!row) return;
    let result: Outcome | undefined;
    try { result = await this.process(job, row, parent); }
    catch (error) {
      if (error instanceof ReadFailure) {
        result = outcome('RETRY_WAIT', 'read_failed', receipt(row));
      } else if (error instanceof SanitizationBlockedError || error instanceof z.ZodError || error instanceof SyntaxError ||
          (error instanceof Error && error.message === 'invalid_marker')) {
        result = outcome('FAILED_FINAL', error instanceof SanitizationBlockedError ? 'sanitization_blocked' : 'invalid_payload');
      } else throw error;
    }
    if (!result) return;
    this.ack(row, result);
    if (result.status === 'SUPERSEDED') this.supersede(job, result.receipt.reason!);
    return result.status;
  }
  async publish(runId?: string): Promise<void> {
    this.repo.expireOutboxClaims(new Date(), 'gitlab');
    const jobs = this.repo.db.prepare(`SELECT j.* FROM review_jobs j WHERE j.project_id=? AND (? IS NULL OR j.run_id=?)
      AND j.execution_status NOT IN ('CANCELED','SUPERSEDED') AND EXISTS (
        SELECT 1 FROM publish_deliveries d WHERE d.run_id=j.run_id AND d.fencing_token=j.fencing_token
        AND d.source_engine='kw_v1.3' AND d.channel='gitlab' AND d.delivery_status IN ('PENDING','RETRY_WAIT'))
      ORDER BY j.created_at`).all(this.options.projectId, runId ?? null, runId ?? null) as unknown as Job[];
    for (const job of jobs) await this.publishJob(job);
  }
  private async publishJob(job: Job) {
    const parents = this.rows(job, 'summary');
    if (parents.length > 1) { this.repo.recordAudit('gitlab_duplicate_summary'); return; }
    const parent = parents[0];
    const unfinished = (row: Row) => row.delivery_status === 'PENDING' || row.delivery_status === 'RETRY_WAIT';
    for (const line of this.rows(job, 'inline').filter(unfinished)) {
      const status = await this.deliver(job, line, parent);
      if (status === 'SUPERSEDED') return;
      // Serialize late read/modify/write operations on the same summary note.
      if (parent?.delivery_status === 'SENT' && (!status || status === 'RETRY_WAIT')) return;
    }
    // A filtered queue omits active claims and future retries: check all rows.
    if (!parent || this.rows(job, 'inline').some(unfinished)) return;
    if (unfinished(parent)) await this.deliver(job, parent);
    const sent = this.rows(job, 'summary')[0];
    if (!noteId(sent)) return;
    for (const previous of this.rows(job, 'previous_summary').filter(unfinished)) await this.deliver(job, previous, sent);
  }
}
