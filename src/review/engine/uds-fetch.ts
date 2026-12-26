import { request as httpRequest, type IncomingMessage } from 'node:http';
import type { Duplex } from 'node:stream';

const NULL_BODY_STATUSES = new Set([101, 204, 205, 304]);

export interface UdsFetchOptions {
  createConnection?: () => Duplex;
}

function getAbortReason(signal?: AbortSignal | null): unknown {
  if (signal?.reason !== undefined) return signal.reason;
  return new DOMException('The operation was aborted.', 'AbortError');
}

async function normalizeBody(body: BodyInit | null | undefined): Promise<Buffer | ReadableStream<Uint8Array> | undefined> {
  if (body === null || body === undefined) return undefined;
  if (typeof body === 'string') return Buffer.from(body, 'utf8');
  if (Buffer.isBuffer(body)) return body;
  if (body instanceof Uint8Array) return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  if (body instanceof ArrayBuffer) return Buffer.from(body);
  if (ArrayBuffer.isView(body)) return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
  if (body instanceof URLSearchParams) return Buffer.from(body.toString(), 'utf8');
  if (typeof Blob !== 'undefined' && body instanceof Blob) return Buffer.from(await body.arrayBuffer());
  if (body instanceof ReadableStream) return body as ReadableStream<Uint8Array>;
  return Buffer.from(String(body), 'utf8');
}

export function createUdsFetch(socketPath: string, options?: UdsFetchOptions): typeof fetch {
  if (!socketPath?.trim()) throw new Error('UDS socketPath is required');

  const udsFetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const isRequest = typeof Request !== 'undefined' && input instanceof Request;
    const rawUrl = isRequest ? input.url : String(input);
    const url = new URL(rawUrl, 'http://kwcr-gateway.local');
    const method = (init?.method ?? (isRequest ? input.method : 'GET')).toUpperCase();
    const mergedHeaders = new Headers(init?.headers ?? (isRequest ? input.headers : undefined));
    const signal = init?.signal ?? (isRequest ? input.signal : undefined);

    if (signal?.aborted) throw getAbortReason(signal);

    let bodySource: BodyInit | null | undefined = init?.body;
    if (bodySource === undefined && isRequest && input.body && !['GET', 'HEAD'].includes(method)) {
      bodySource = input.body;
    }
    const preparedBody = await normalizeBody(bodySource);
    if (signal?.aborted) throw getAbortReason(signal);

    const rawHeaders: Record<string, string> = {};
    mergedHeaders.forEach((value, key) => {
      rawHeaders[key] = value;
    });
    if (!mergedHeaders.has('host')) {
      rawHeaders.host = url.host || 'kwcr-gateway.local';
    }
    if (Buffer.isBuffer(preparedBody) && !mergedHeaders.has('content-length')) {
      rawHeaders['content-length'] = String(preparedBody.byteLength);
    }

    return new Promise<Response>((resolveResponse, rejectResponse) => {
      let settled = false;
      let incoming: IncomingMessage | undefined;
      let streamController: ReadableStreamDefaultController<Uint8Array> | undefined;
      let streamClosed = false;

      const detachAbort = () => {
        signal?.removeEventListener('abort', onAbort);
      };

      const closeStreamError = (reason: unknown) => {
        if (streamClosed || !streamController) return;
        streamClosed = true;
        try {
          streamController.error(reason);
        } catch {
          // Controller may already be closed.
        }
      };

      const onAbort = () => {
        const reason = getAbortReason(signal);
        detachAbort();
        incoming?.destroy();
        req.destroy();
        if (!settled) {
          settled = true;
          rejectResponse(reason);
        } else {
          closeStreamError(reason);
        }
      };

      const req = httpRequest(
        options?.createConnection
          ? {
              path: `${url.pathname}${url.search}`,
              method,
              headers: rawHeaders,
              createConnection: options.createConnection as never,
            }
          : {
              socketPath,
              path: `${url.pathname}${url.search}`,
              method,
              headers: rawHeaders,
              agent: false,
            },
        (res) => {
          incoming = res;
          if (signal?.aborted) {
            onAbort();
            return;
          }

          const responseHeaders = new Headers();
          for (const [key, value] of Object.entries(res.headers)) {
            if (value === undefined) continue;
            if (Array.isArray(value)) {
              for (const item of value) responseHeaders.append(key, item);
            } else {
              responseHeaders.set(key, value);
            }
          }

          const status = res.statusCode ?? 502;
          const statusText = res.statusMessage ?? '';

          if (NULL_BODY_STATUSES.has(status) || method === 'HEAD') {
            detachAbort();
            res.resume();
            settled = true;
            resolveResponse(new Response(null, { status, statusText, headers: responseHeaders }));
            return;
          }

          const stream = new ReadableStream<Uint8Array>({
            start(controller) {
              streamController = controller;
              res.on('data', (chunk: Buffer | Uint8Array) => {
                if (streamClosed) return;
                res.pause();
                const bytes = Buffer.isBuffer(chunk)
                  ? new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength)
                  : chunk;
                // Copy out of Node's shared 8KiB slab so downstream readers own an isolated buffer.
                controller.enqueue(bytes.slice());
                if ((controller.desiredSize ?? 1) > 0) res.resume();
              });
              res.on('end', () => {
                detachAbort();
                if (streamClosed) return;
                streamClosed = true;
                controller.close();
              });
              res.on('error', (err) => {
                detachAbort();
                closeStreamError(signal?.aborted ? getAbortReason(signal) : err);
              });
              res.on('close', () => {
                detachAbort();
                if (!streamClosed && !res.complete) {
                  closeStreamError(
                    signal?.aborted
                      ? getAbortReason(signal)
                      : new Error('UDS HTTP stream closed before response completion'),
                  );
                }
              });
            },
            pull() {
              if (incoming && !incoming.destroyed) incoming.resume();
            },
            cancel() {
              streamClosed = true;
              detachAbort();
              res.destroy();
              req.destroy();
            },
          });

          settled = true;
          resolveResponse(new Response(stream, { status, statusText, headers: responseHeaders }));
        },
      );

      req.on('error', (err) => {
        detachAbort();
        const reason = signal?.aborted ? getAbortReason(signal) : err;
        if (!settled) {
          settled = true;
          rejectResponse(reason);
        } else {
          closeStreamError(reason);
        }
      });

      signal?.addEventListener('abort', onAbort, { once: true });

      if (preparedBody === undefined) {
        req.end();
      } else if (Buffer.isBuffer(preparedBody)) {
        req.end(preparedBody);
      } else {
        void (async () => {
          const reader = preparedBody.getReader();
          try {
            for (;;) {
              const part = await reader.read();
              if (part.done) break;
              if (part.value.byteLength > 0) {
                const ok = req.write(Buffer.from(part.value.buffer, part.value.byteOffset, part.value.byteLength));
                if (!ok) await new Promise<void>((r) => req.once('drain', r));
              }
            }
            req.end();
          } catch (err) {
            req.destroy(err instanceof Error ? err : new Error(String(err)));
          } finally {
            reader.releaseLock();
          }
        })();
      }
    });
  };

  return udsFetch as typeof fetch;
}
