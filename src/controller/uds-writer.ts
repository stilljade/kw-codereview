import { createHash, timingSafeEqual } from 'node:crypto';
import { once } from 'node:events';
import { chmodSync, lstatSync, mkdirSync, unlinkSync } from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { createConnection } from 'node:net';
import { dirname, resolve } from 'node:path';
import { z } from 'zod';
import {
  CoverageStatusSchema,
  DeliveryStatusSchema,
  ReportFindingVerdictSchema,
  VerifiedFindingSchema,
} from '../contracts/index.js';
import { createUdsFetch } from '../review/engine/uds-fetch.js';
import { inTransaction, withFileLock } from '../storage/db.js';
import type { OutboxDelivery, OutboxInput, StorageRepository } from '../storage/repository.js';

const sha256 = (value: string) => createHash('sha256').update(value, 'utf8').digest();

const AcquireLeaseSchema = z.strictObject({
  runId: z.string().min(1),
  attemptId: z.string().min(1),
  owner: z.string().min(1),
  leaseMs: z.number().int().positive(),
  now: z.iso.datetime({ offset: true }).optional(),
});

const RevokeLeaseSchema = z.strictObject({
  runId: z.string().min(1),
  fencingToken: z.number().int().nonnegative(),
  status: z.enum(['CANCELED', 'SUPERSEDED', 'QUEUED']),
  now: z.iso.datetime({ offset: true }).optional(),
});

const OutboxInputSchema = z.strictObject({
  deliveryKey: z.string().min(1),
  dependsOnDeliveryKey: z.string().min(1).optional(),
  sourceEngine: z.enum(['kw_v1.3', 'dsh_legacy']),
  channel: z.enum(['gitlab', 'feishu']),
  targetId: z.string().min(1),
  itemType: z.enum(['summary', 'inline', 'previous_summary', 'review', 'ops', 'weekly']),
  payload: z.unknown(),
});

const CommitVerifiedResultSchema = z.strictObject({
  runId: z.string().min(1),
  attemptId: z.string().min(1),
  fencingToken: z.number().int().nonnegative(),
  executionStatus: z.enum(['COMPLETED', 'PARTIAL', 'FAILED']),
  coverageStatus: CoverageStatusSchema,
  findingVerdict: ReportFindingVerdictSchema,
  evidencePackageDigest: z.string().min(1).optional(),
  limitations: z.array(z.string()).optional(),
  previousFindings: z.unknown().optional(),
  unresolved: z.unknown().optional(),
  result: z.unknown(),
  findings: z
    .array(
      VerifiedFindingSchema.extend({
        resolutionStatus: z.enum(['new', 'persisted', 'resolved', 'ignored']),
      }),
    )
    .optional(),
  deliveries: z.array(OutboxInputSchema).optional(),
  now: z.iso.datetime({ offset: true }).optional(),
});

const ClaimOutboxSchema = z.strictObject({
  channel: z.enum(['gitlab', 'feishu']),
  deliveryIds: z.array(z.number().int().positive()).optional(),
  limit: z.number().int().positive().max(500).optional(),
  leaseMs: z.number().int().positive().optional(),
  now: z.iso.datetime({ offset: true }).optional(),
});

const OutboxRowRefSchema = z.strictObject({
  delivery_id: z.number().int().positive(),
  claim_id: z.string().min(1),
});

const StartOutboxSendSchema = z.strictObject({
  rows: z.array(OutboxRowRefSchema).min(1),
  snapshot: z.unknown(),
  now: z.iso.datetime({ offset: true }).optional(),
});

const AckItemSchema = z.strictObject({
  deliveryId: z.number().int().positive(),
  claimId: z.string().min(1),
  status: DeliveryStatusSchema.exclude(['PENDING']),
  receipt: z.unknown().optional(),
  nextRetryAt: z.iso.datetime({ offset: true }).optional(),
  now: z.iso.datetime({ offset: true }).optional(),
});

const AckOutboxSchema = z.strictObject({
  items: z.array(AckItemSchema).min(1),
  now: z.iso.datetime({ offset: true }).optional(),
  audit: z
    .strictObject({
      eventType: z.string().min(1),
      key: z.string().min(1),
      now: z.iso.datetime({ offset: true }).optional(),
    })
    .optional(),
});

const RecordCommandSchema = z.strictObject({
  source: z.enum(['webhook', 'pull']),
  eventId: z.string().min(1),
  projectId: z.string().min(1),
  mrIid: z.number().int().positive().nullable().optional(),
  noteId: z.number().int().positive().nullable().optional(),
  actorId: z.string().min(1).nullable().optional(),
  processingResult: z.string().min(1),
  feedback: z
    .strictObject({
      eventId: z.string().min(1),
      actorId: z.string().min(1),
      projectId: z.string().min(1),
      mrIid: z.number().int().positive(),
      findingId: z.string().min(1).optional(),
      fingerprint: z.string().min(1),
      kind: z.enum(['ignore', 'downvote']),
      authorized: z.boolean(),
      reason: z.string().optional(),
    })
    .optional(),
  cursor: z
    .strictObject({
      eventType: z.string().min(1),
      key: z.string().min(1),
      details: z.unknown(),
    })
    .optional(),
  now: z.iso.datetime({ offset: true }).optional(),
});

const UpsertCursorSchema = z.strictObject({
  eventType: z.string().min(1),
  key: z.string().min(1),
  details: z.unknown(),
  now: z.iso.datetime({ offset: true }).optional(),
});

const GetCursorSchema = z.strictObject({
  eventType: z.string().min(1),
  key: z.string().min(1),
});

export interface UdsWriterServerOptions {
  socketPath: string;
  authSecret: string;
  repository: StorageRepository;
  clock?: () => Date;
  peerCredVerifier?: (request: IncomingMessage) => boolean | Promise<boolean>;
}

export interface UdsWriterHandle {
  socketPath: string;
  server: Server;
  close: () => Promise<void>;
}

function sendJson(response: ServerResponse, status: number, payload: unknown): void {
  response.writeHead(status, { 'content-type': 'application/json' });
  response.end(JSON.stringify(payload));
}

async function readJsonBody(request: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const part of request.iterator({ destroyOnReturn: false })) {
    const buf = Buffer.from(part);
    total += buf.length;
    if (total > 4 * 1024 * 1024) throw new Error('body_limit');
    chunks.push(buf);
  }
  return chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
}

function bearerToken(request: IncomingMessage): string | undefined {
  return /^Bearer ([^\s]+)$/i.exec(request.headers.authorization ?? '')?.[1];
}

function statOptional(path: string) {
  try {
    return lstatSync(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    return undefined;
  }
}

async function clearStaleSocket(path: string): Promise<void> {
  const original = statOptional(path);
  if (!original) return;
  if (!original.isSocket()) throw new Error('uds_writer_socket_path_occupied');
  const probeStatus = await new Promise<string>((done) => {
    const conn = createConnection(path);
    const finish = (code: string) => {
      conn.destroy();
      done(code);
    };
    conn.once('connect', () => finish('active'));
    conn.once('error', (err: NodeJS.ErrnoException) => finish(err.code ?? 'unknown'));
    conn.setTimeout(1000, () => finish('unknown'));
  });
  if (probeStatus !== 'ECONNREFUSED' && probeStatus !== 'ENOENT') {
    throw new Error('uds_writer_socket_in_use');
  }
  const current = statOptional(path);
  if (current?.isSocket() && current.ino === original.ino && current.dev === original.dev) {
    unlinkSync(path);
  }
}

/**
 * Starts the Path A single-writer SQLite UDS API server.
 * Security invariants:
 * - Parent directory strictly `0700` owned by current UID
 * - Socket file `0600` with `sun_path < 104` bytes
 * - Rejects non-UDS connections and validates `KW_INTERNAL_AUTH_SECRET` via constant-time `timingSafeEqual`
 * - Every route executes only short synchronous SQLite transactions (NEVER Git/HTTP/LLM)
 */
export async function startUdsWriterServer(
  options: UdsWriterServerOptions,
): Promise<UdsWriterHandle> {
  const authSecret = options.authSecret?.trim();
  if (!authSecret) throw new Error('uds_writer_auth_secret_required');

  const socketPath = resolve(options.socketPath);
  if (Buffer.byteLength(socketPath, 'utf8') >= 104) {
    throw new Error('uds_writer_socket_path_too_long');
  }

  const parent = dirname(socketPath);
  mkdirSync(parent, { recursive: true, mode: 0o700 });
  const parentStat = lstatSync(parent);
  if (
    !parentStat.isDirectory() ||
    (parentStat.mode & 0o777) !== 0o700 ||
    (process.getuid && parentStat.uid !== process.getuid())
  ) {
    throw new Error('uds_writer_requires_private_socket_directory');
  }

  const secretDigest = sha256(authSecret);
  const clock = options.clock ?? (() => new Date());
  const repo = options.repository;

  const server = createServer((request, response) => {
    void (async () => {
      if (
        request.socket.remoteAddress ||
        (options.peerCredVerifier && !(await options.peerCredVerifier(request)))
      ) {
        return sendJson(response, 401, { error: 'unauthorized' });
      }
      const token = bearerToken(request);
      if (!token || !timingSafeEqual(sha256(token), secretDigest)) {
        return sendJson(response, 401, { error: 'unauthorized' });
      }

      if (request.method === 'GET' && request.url === '/v1/health') {
        return sendJson(response, 200, { ok: true, now: clock().toISOString() });
      }

      if (request.method !== 'POST') {
        return sendJson(response, 404, { error: 'not_found' });
      }

      const body = await readJsonBody(request);

      if (request.url === '/v1/leases/acquire') {
        const input = AcquireLeaseSchema.parse(body);
        const fencingToken = repo.acquireLease({
          runId: input.runId,
          attemptId: input.attemptId,
          owner: input.owner,
          leaseMs: input.leaseMs,
          now: clock(),
        });
        if (fencingToken === undefined) {
          return sendJson(response, 409, { error: 'lease_unavailable' });
        }
        return sendJson(response, 200, { fencingToken });
      }

      if (request.url === '/v1/leases/revoke') {
        const input = RevokeLeaseSchema.parse(body);
        const nextFencingToken = repo.revokeLease(
          input.runId,
          input.fencingToken,
          input.status,
          clock(),
        );
        if (nextFencingToken === undefined) {
          return sendJson(response, 409, { error: 'lease_not_matched' });
        }
        return sendJson(response, 200, { nextFencingToken });
      }

      if (request.url === '/v1/results/commit') {
        const input = CommitVerifiedResultSchema.parse(body);
        const committed = repo.commitVerifiedResultWithOutbox({
          ...input,
          deliveries: input.deliveries as OutboxInput[] | undefined,
          now: clock(),
        });
        return sendJson(response, committed ? 200 : 409, { committed });
      }

      if (request.url === '/v1/outbox/claim') {
        const input = ClaimOutboxSchema.parse(body);
        const deliveries = repo.claimOutboxDeliveries({
          channel: input.channel,
          deliveryIds: input.deliveryIds,
          limit: input.limit,
          leaseMs: input.leaseMs,
          now: clock(),
        });
        return sendJson(response, 200, { deliveries });
      }

      if (request.url === '/v1/outbox/start-send') {
        const input = StartOutboxSendSchema.parse(body);
        const started = repo.startOutboxSend(
          input.rows as unknown as OutboxDelivery[],
          input.snapshot,
          clock(),
        );
        return sendJson(response, started ? 200 : 409, { started });
      }

      if (request.url === '/v1/outbox/ack') {
        const input = AckOutboxSchema.parse(body);
        const now = clock();
        const acked = repo.ackOutboxBatch(
          input.items.map((item) => ({
            ...item,
            nextRetryAt: item.nextRetryAt ? new Date(item.nextRetryAt) : undefined,
            now,
          })),
          input.audit ? { ...input.audit, now } : undefined,
        );
        return sendJson(response, acked ? 200 : 409, { acked });
      }

      if (request.url === '/v1/commands/record') {
        const input = RecordCommandSchema.parse(body);
        const now = clock();
        const result = inTransaction(repo.db, () => {
          const inserted = repo.db
            .prepare(
              `INSERT INTO webhook_events(
                 source, event_id, project_id, mr_iid, note_id, actor_id, occurred_at, processing_result
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT DO NOTHING`,
            )
            .run(
              input.source,
              input.eventId,
              input.projectId,
              input.mrIid ?? null,
              input.noteId ?? null,
              input.actorId ?? null,
              now.toISOString(),
              input.processingResult,
            );
          if (inserted.changes === 0) {
            return { duplicate: true, recorded: false };
          }
          if (input.feedback) {
            repo.recordFindingFeedback({
              ...input.feedback,
              occurredAt: now,
            });
          }
          if (input.cursor) {
            repo.upsertAuditCursor(input.cursor.eventType, input.cursor.key, input.cursor.details, now);
          }
          return { duplicate: false, recorded: true };
        });
        return sendJson(response, 200, result);
      }

      if (request.url === '/v1/cursors/upsert') {
        const input = UpsertCursorSchema.parse(body);
        repo.upsertAuditCursor(input.eventType, input.key, input.details, clock());
        return sendJson(response, 200, { ok: true });
      }

      if (request.url === '/v1/cursors/get') {
        const input = GetCursorSchema.parse(body);
        const cursor = repo.getAuditCursor(input.eventType, input.key);
        return sendJson(response, 200, { cursor: cursor ?? null });
      }

      return sendJson(response, 404, { error: 'not_found' });
    })().catch((error) => {
      if (response.destroyed) return;
      if (response.headersSent) {
        response.destroy();
        return;
      }
      const status =
        error instanceof z.ZodError || error instanceof SyntaxError ? 400 : 500;
      sendJson(response, status, { error: 'uds_writer_request_failed' });
    });
  });

  await withFileLock(`${socketPath}.lock`, async () => {
    await clearStaleSocket(socketPath);
    const prevUmask = process.umask(0o177);
    try {
      server.listen(socketPath);
      await once(server, 'listening');
      chmodSync(socketPath, 0o600);
    } finally {
      process.umask(prevUmask);
    }
  });

  return {
    socketPath,
    server,
    close: async () => {
      server.closeAllConnections();
      await new Promise<void>((done) => server.close(() => done()));
      const current = statOptional(socketPath);
      if (current?.isSocket()) {
        try {
          unlinkSync(socketPath);
        } catch {
          // Ignore already removed socket
        }
      }
    },
  };
}

export interface UdsWriterClientOptions {
  socketPath: string;
  authSecret: string;
  timeoutMs?: number;
  fetch?: typeof fetch;
}

export class UdsWriterClient {
  private readonly fetchImpl: typeof fetch;
  private readonly authSecret: string;
  private readonly timeoutMs: number;

  constructor(options: UdsWriterClientOptions) {
    this.authSecret = options.authSecret;
    this.timeoutMs = options.timeoutMs ?? 5_000;
    this.fetchImpl = options.fetch ?? createUdsFetch(options.socketPath);
  }

  private async requestJson<T>(
    method: 'GET' | 'POST',
    path: string,
    body?: unknown,
  ): Promise<{ status: number; data: T }> {
    const res = await this.fetchImpl(`http://kwcr-writer.local${path}`, {
      method,
      headers: {
        authorization: `Bearer ${this.authSecret}`,
        ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const data = (await res.json()) as T;
    return { status: res.status, data };
  }

  health() {
    return this.requestJson<{ ok: boolean; now: string }>('GET', '/v1/health');
  }

  acquireLease(input: z.input<typeof AcquireLeaseSchema>) {
    return this.requestJson<{ fencingToken?: number; error?: string }>(
      'POST',
      '/v1/leases/acquire',
      input,
    );
  }

  revokeLease(input: z.input<typeof RevokeLeaseSchema>) {
    return this.requestJson<{ nextFencingToken?: number; error?: string }>(
      'POST',
      '/v1/leases/revoke',
      input,
    );
  }

  commitVerifiedResult(input: z.input<typeof CommitVerifiedResultSchema>) {
    return this.requestJson<{ committed: boolean }>('POST', '/v1/results/commit', input);
  }

  claimOutbox(input: z.input<typeof ClaimOutboxSchema>) {
    return this.requestJson<{ deliveries: OutboxDelivery[] }>('POST', '/v1/outbox/claim', input);
  }

  startOutboxSend(input: z.input<typeof StartOutboxSendSchema>) {
    return this.requestJson<{ started: boolean }>('POST', '/v1/outbox/start-send', input);
  }

  ackOutbox(input: z.input<typeof AckOutboxSchema>) {
    return this.requestJson<{ acked: boolean }>('POST', '/v1/outbox/ack', input);
  }

  recordCommand(input: z.input<typeof RecordCommandSchema>) {
    return this.requestJson<{ duplicate: boolean; recorded: boolean }>(
      'POST',
      '/v1/commands/record',
      input,
    );
  }

  upsertCursor(input: z.input<typeof UpsertCursorSchema>) {
    return this.requestJson<{ ok: boolean }>('POST', '/v1/cursors/upsert', input);
  }

  getCursor<T = unknown>(input: z.input<typeof GetCursorSchema>) {
    return this.requestJson<{ cursor: { details: T; occurredAt: string } | null }>(
      'POST',
      '/v1/cursors/get',
      input,
    );
  }
}
