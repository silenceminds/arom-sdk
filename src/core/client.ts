import {
  AromClientOptions,
  AromInterceptorRequest,
  HttpMethod,
  RequestOptions,
  SseEvent,
} from '../types/index.js';
import {
  AromAuthError,
  AromError,
  AromForbiddenError,
  AromNetworkError,
  AromRateLimitError,
  AromTimeoutError,
  isRetryableError,
  mapHttpError,
  shouldTripCircuitBreaker,
} from './errors.js';
import { CircuitBreaker, CircuitBreakerStats, CircuitState } from './circuit.js';
import { TokenBucketRateLimiter } from './rate-limiter.js';
import {
  canonicalizeRequest,
  computeHmacSha256,
  generateNonce,
  isSafeHeaderName,
  normalizeEndpoint,
  sanitizeHeaderValue,
  sha256Hex,
  validateBaseUrl,
  verifyHmacSignature,
} from './security.js';
import { SDK_CLIENT_HEADER, SIGNATURE_VERSION } from './version.js';
import { hmacSha512Hex, sha512Hex } from './pqc.js';

const DEFAULT_BASE_URL = 'https://arom.adityaaadi.cv/api';
const DEFAULT_TIMEOUT_MS = 15_000;
const DEFAULT_MAX_RETRIES = 2;
const DEFAULT_MAX_RESPONSE_BYTES = 16 * 1024 * 1024;
const DEFAULT_MAX_ERROR_BYTES = 64 * 1024;
const DEFAULT_MAX_SSE_BUFFER_BYTES = 1 * 1024 * 1024;
const IDEMPOTENT_METHODS = new Set<HttpMethod>(['GET']);

async function readResponseTextBounded(response: Response, maxBytes: number): Promise<string> {
  const lenHeader = response.headers.get('content-length');
  if (lenHeader) {
    const declared = Number(lenHeader);
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw new AromError(
        `Response size (${declared} bytes) exceeds maxResponseBytes limit (${maxBytes}).`,
        'VALIDATION_FAILED',
        413,
      );
    }
  }
  if (!response.body) {
    const text = await response.text();
    if (text.length > maxBytes) {
      throw new AromError(
        `Response body exceeds maxResponseBytes limit (${maxBytes}).`,
        'VALIDATION_FAILED',
        413,
      );
    }
    return text;
  }

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let total = 0;
  let out = '';
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        out += decoder.decode();
        return out;
      }
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => undefined);
        throw new AromError(
          `Response stream exceeded maxResponseBytes limit (${maxBytes}).`,
          'VALIDATION_FAILED',
          413,
        );
      }
      out += decoder.decode(value, { stream: true });
    }
  } finally {
    reader.releaseLock();
  }
}

function readEnv(key: string): string | undefined {
  const proc = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process;
  return proc?.env?.[key];
}

function combineSignals(timeoutMs: number, external?: AbortSignal): { signal: AbortSignal; cleanup: () => void; didTimeout: () => boolean } {
  const controller = new AbortController();
  let timedOut = false;

  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort(new AromTimeoutError(timeoutMs));
  }, timeoutMs);

  const onExternalAbort = (): void => {
    controller.abort(external?.reason);
  };

  if (external) {
    if (external.aborted) {
      onExternalAbort();
    } else {
      external.addEventListener('abort', onExternalAbort, { once: true });
    }
  }

  return {
    signal: controller.signal,
    didTimeout: () => timedOut,
    cleanup: () => {
      clearTimeout(timer);
      external?.removeEventListener('abort', onExternalAbort);
    },
  };
}

function computeBackoffMs(attempt: number, retryAfterMs?: number): number {
  if (retryAfterMs !== undefined && retryAfterMs > 0) {
    return Math.min(retryAfterMs, 60_000);
  }
  const base = Math.min(500 * 2 ** (attempt - 1), 8_000);
  // Full jitter prevents synchronized retry storms across edge nodes
  return Math.round(base * (0.5 + Math.random() * 0.5));
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      reject(signal.reason ?? new AromNetworkError('Request aborted during retry backoff.'));
      return;
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener('abort', onAbort);
      resolve();
    }, ms);
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(signal?.reason ?? new AromNetworkError('Request aborted during retry backoff.'));
    };
    signal?.addEventListener('abort', onAbort, { once: true });
  });
}

export class AromBaseClient {
  protected readonly apiKey: string;
  protected readonly apiSecret: string;
  protected readonly baseUrl: string;
  protected readonly timeoutMs: number;
  protected readonly maxRetries: number;
  protected readonly defaultHeaders: Record<string, string>;
  protected readonly signingAlgorithm: 'hmac-sha256' | 'hmac-sha512';
  protected readonly redirectPolicy: 'error' | 'manual';
  protected readonly maxResponseBytes: number;
  protected readonly maxSseBufferBytes: number;
  protected readonly allowNonIdempotentRetry: boolean;
  protected readonly allowedHosts: ReadonlySet<string> | undefined;
  protected readonly fetchImpl: typeof globalThis.fetch;
  protected readonly circuit: CircuitBreaker;
  protected readonly rateLimiter: TokenBucketRateLimiter | undefined;
  private readonly onRequest: AromClientOptions['onRequest'];
  private readonly onResponse: AromClientOptions['onResponse'];
  private readonly onError: AromClientOptions['onError'];

  constructor(options: AromClientOptions = {}) {
    this.apiKey = options.apiKey ?? readEnv('AROM_API_KEY') ?? '';
    this.apiSecret = options.apiSecret ?? readEnv('AROM_API_SECRET') ?? '';
    this.baseUrl = validateBaseUrl(
      options.baseUrl ?? readEnv('AROM_BASE_URL') ?? DEFAULT_BASE_URL,
      options.allowInsecureHttp ?? false,
    );
    this.timeoutMs = Math.max(100, options.timeoutMs ?? DEFAULT_TIMEOUT_MS);
    this.maxRetries = Math.max(0, Math.min(10, Math.floor(options.maxRetries ?? DEFAULT_MAX_RETRIES)));
    this.defaultHeaders = { ...(options.defaultHeaders ?? {}) };
    this.signingAlgorithm = options.signingAlgorithm ?? 'hmac-sha256';
    this.redirectPolicy = options.redirectPolicy ?? 'error';
    this.maxResponseBytes = Math.max(1024, options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES);
    this.maxSseBufferBytes = Math.max(4096, options.maxSseBufferBytes ?? DEFAULT_MAX_SSE_BUFFER_BYTES);
    this.allowNonIdempotentRetry = options.allowNonIdempotentRetry ?? false;
    this.allowedHosts = options.allowedHosts
      ? new Set(options.allowedHosts.map(h => h.trim().toLowerCase()))
      : undefined;
    if (this.allowedHosts) {
      const host = new URL(this.baseUrl).hostname.toLowerCase();
      if (!this.allowedHosts.has(host)) {
        throw new AromForbiddenError(`Gateway host "${host}" is not in the configured allowedHosts allowlist.`);
      }
    }
    this.fetchImpl = options.fetch ?? globalThis.fetch;

    this.circuit = new CircuitBreaker({
      failureThreshold: options.circuitFailureThreshold,
      resetTimeoutMs: options.circuitResetTimeoutMs,
    });

    if (options.rateLimitPerSecond !== undefined && options.rateLimitPerSecond > 0) {
      this.rateLimiter = new TokenBucketRateLimiter({
        capacity: options.rateLimitBurst ?? Math.max(1, Math.ceil(options.rateLimitPerSecond)),
        refillPerSecond: options.rateLimitPerSecond,
      });
    }

    this.onRequest = options.onRequest;
    this.onResponse = options.onResponse;
    this.onError = options.onError;
  }

  public getBaseUrl(): string {
    return this.baseUrl;
  }

  public getCircuitState(): CircuitState {
    return this.circuit.getState();
  }

  public getCircuitStats(): CircuitBreakerStats {
    return this.circuit.getStats();
  }

  public resetCircuit(): void {
    this.circuit.reset();
  }

  public async verifyWebhookSignature(
    payload: string,
    timestamp: string,
    signature: string,
    toleranceMs = 300_000,
  ): Promise<boolean> {
    if (!this.apiSecret) {
      throw new AromAuthError('Cannot verify webhook signature without apiSecret configured.');
    }
    return verifyHmacSignature({
      secret: this.apiSecret,
      payload,
      timestamp,
      signature,
      toleranceMs,
    });
  }

  protected async buildHeaders(
    method: HttpMethod,
    pathAndQuery: string,
    serializedBody: string,
    accept: string,
    extraHeaders?: Record<string, string>,
    idempotencyKey?: string,
  ): Promise<Record<string, string>> {
    const timestamp = Date.now().toString();
    const nonce = generateNonce(16);

    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries(this.defaultHeaders)) {
      if (isSafeHeaderName(k)) headers[k] = sanitizeHeaderValue(v);
    }
    if (extraHeaders) {
      for (const [k, v] of Object.entries(extraHeaders)) {
        if (isSafeHeaderName(k)) headers[k] = sanitizeHeaderValue(v);
      }
    }

    headers['Accept'] = accept;
    headers['X-Arom-Client'] = SDK_CLIENT_HEADER;
    headers['X-Arom-Timestamp'] = timestamp;
    headers['X-Arom-Nonce'] = nonce;

    if (serializedBody) {
      headers['Content-Type'] = 'application/json';
      headers['X-Arom-Body-SHA256'] = await sha256Hex(serializedBody);
    }
    if (idempotencyKey) {
      headers['Idempotency-Key'] = sanitizeHeaderValue(idempotencyKey);
    }
    if (this.apiKey) {
      headers['Authorization'] = `Bearer ${sanitizeHeaderValue(this.apiKey)}`;
    }
    if (this.apiSecret) {
      // Fail closed: signing helpers throw if SubtleCrypto is missing
      if (this.signingAlgorithm === 'hmac-sha512') {
        const bodyHash512 = await sha512Hex(serializedBody);
        const canonical512 = `${method.toUpperCase()}\n${pathAndQuery}\n${timestamp}\n${nonce}\n${bodyHash512}`;
        headers['X-Arom-Signature-Version'] = 'v2-pq';
        headers['X-Arom-Signature'] = await hmacSha512Hex(this.apiSecret, canonical512);
      } else {
        const canonical = await canonicalizeRequest(method, pathAndQuery, timestamp, nonce, serializedBody);
        headers['X-Arom-Signature-Version'] = SIGNATURE_VERSION;
        headers['X-Arom-Signature'] = await computeHmacSha256(this.apiSecret, canonical);
      }
    }

    return headers;
  }

  /**
   * Executes a typed JSON HTTP request with circuit breaking, rate limiting,
   * HMAC-SHA256 v2 request signing, timeouts, and jittered retries.
   */
  public async request<T>(
    endpoint: string,
    method: HttpMethod = 'GET',
    body?: unknown,
    requireAuth = false,
    options: RequestOptions = {},
  ): Promise<T> {
    this.circuit.check();

    if (requireAuth && !options.skipAuth && !this.apiKey) {
      throw new AromAuthError();
    }

    if (this.rateLimiter && !this.rateLimiter.tryAcquire()) {
      throw new AromRateLimitError(
        'Client-side rate limit exceeded.',
        this.rateLimiter.timeUntilNextTokenMs(),
      );
    }

    const normalizedPath = normalizeEndpoint(endpoint);
    const targetUrl = `${this.baseUrl}${normalizedPath}`;
    const serializedBody = body !== undefined ? JSON.stringify(body) : '';
    const timeoutMs = options.timeoutMs ?? this.timeoutMs;
    const maxRetries = Math.max(0, options.maxRetries ?? this.maxRetries);

    let attempt = 0;
    while (attempt <= maxRetries) {
      const headers = await this.buildHeaders(
        method,
        normalizedPath,
        serializedBody,
        'application/json',
        options.headers,
        options.idempotencyKey,
      );

      const reqMeta: AromInterceptorRequest = {
        url: targetUrl,
        method,
        headers,
        body: serializedBody || undefined,
      };
      await this.onRequest?.(reqMeta);

      const { signal, cleanup, didTimeout } = combineSignals(timeoutMs, options.signal);
      const startMs = Date.now();

      try {
        const response = await this.fetchImpl(targetUrl, {
          method,
          headers,
          redirect: this.redirectPolicy,
          ...(serializedBody ? { body: serializedBody } : {}),
          signal,
        });
        cleanup();

        await this.onResponse?.({
          url: targetUrl,
          method,
          status: response.status,
          headers: response.headers,
          durationMs: Date.now() - startMs,
        });

        if (response.status >= 300 && response.status < 400) {
          throw new AromForbiddenError(
            `Blocked unexpected HTTP redirect (${response.status}) from "${targetUrl}".`,
          );
        }

        if (!response.ok) {
          const errText = await readResponseTextBounded(response, DEFAULT_MAX_ERROR_BYTES).catch(() => '');
          let rawError: unknown = null;
          if (errText) {
            try {
              rawError = JSON.parse(errText);
            } catch {
              rawError = { message: errText.slice(0, 512) };
            }
          }
          throw mapHttpError(response.status, rawError, response.headers);
        }

        this.circuit.recordSuccess();

        if (response.status === 204) {
          return undefined as T;
        }
        const text = await readResponseTextBounded(response, this.maxResponseBytes);
        const contentType = response.headers.get('content-type') ?? '';
        if (contentType.includes('application/json') || contentType === '') {
          return (text ? JSON.parse(text) : undefined) as T;
        }
        return text as unknown as T;
      } catch (rawErr: unknown) {
        cleanup();

        let err: unknown = rawErr;
        if (didTimeout()) {
          err = new AromTimeoutError(timeoutMs, { cause: rawErr });
        } else if (!(rawErr instanceof AromError)) {
          err = new AromNetworkError(
            rawErr instanceof Error ? rawErr.message : 'Network request failed.',
            { cause: rawErr },
          );
        }

        await this.onError?.(err, reqMeta);

        attempt++;
        const isSafeToRetryMethod =
          IDEMPOTENT_METHODS.has(method) ||
          Boolean(options.idempotencyKey) ||
          this.allowNonIdempotentRetry ||
          err instanceof AromRateLimitError;
        const canRetry =
          attempt <= maxRetries &&
          isSafeToRetryMethod &&
          isRetryableError(err) &&
          !options.signal?.aborted;
        if (!canRetry) {
          if (shouldTripCircuitBreaker(err)) {
            this.circuit.recordFailure();
          }
          throw err;
        }

        const retryAfterMs = err instanceof AromError ? err.retryAfterMs : undefined;
        await sleep(computeBackoffMs(attempt, retryAfterMs), options.signal);
      }
    }

    throw new AromError('Request failed after exhausting retries.', 'UPSTREAM_DEGRADED', 500);
  }

  /**
   * Executes a signed streaming request yielding decoded UTF-8 text chunks.
   */
  public async *stream(
    endpoint: string,
    method: 'GET' | 'POST' = 'POST',
    body?: unknown,
    requireAuth = false,
    options: RequestOptions = {},
  ): AsyncGenerator<string, void, unknown> {
    this.circuit.check();

    if (requireAuth && !options.skipAuth && !this.apiKey) {
      throw new AromAuthError();
    }

    if (this.rateLimiter && !this.rateLimiter.tryAcquire()) {
      throw new AromRateLimitError(
        'Client-side rate limit exceeded.',
        this.rateLimiter.timeUntilNextTokenMs(),
      );
    }

    const normalizedPath = normalizeEndpoint(endpoint);
    const targetUrl = `${this.baseUrl}${normalizedPath}`;
    const serializedBody = body !== undefined ? JSON.stringify(body) : '';
    const timeoutMs = options.timeoutMs ?? this.timeoutMs;
    const headers = await this.buildHeaders(
      method,
      normalizedPath,
      serializedBody,
      'text/event-stream',
      options.headers,
      options.idempotencyKey,
    );

    const { signal, cleanup, didTimeout } = combineSignals(timeoutMs, options.signal);
    let response: Response;

    try {
      response = await this.fetchImpl(targetUrl, {
        method,
        headers,
        redirect: this.redirectPolicy,
        ...(serializedBody ? { body: serializedBody } : {}),
        signal,
      });
    } catch (rawErr: unknown) {
      cleanup();
      const err = didTimeout()
        ? new AromTimeoutError(timeoutMs, { cause: rawErr })
        : rawErr instanceof AromError
          ? rawErr
          : new AromNetworkError(rawErr instanceof Error ? rawErr.message : 'Stream connection failed.', {
              cause: rawErr,
            });
      if (shouldTripCircuitBreaker(err)) this.circuit.recordFailure();
      throw err;
    }

    if (response.status >= 300 && response.status < 400) {
      cleanup();
      throw new AromForbiddenError(`Blocked unexpected HTTP redirect (${response.status}) on stream "${targetUrl}".`);
    }

    if (!response.ok || !response.body) {
      cleanup();
      const rawError = await response.json().catch(() => null);
      const err = mapHttpError(response.status, rawError, response.headers);
      if (shouldTripCircuitBreaker(err)) this.circuit.recordFailure();
      throw err;
    }

    this.circuit.recordSuccess();
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let streamCompleted = false;

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          streamCompleted = true;
          const tail = decoder.decode();
          if (tail) yield tail;
          break;
        }
        const chunk = decoder.decode(value, { stream: true });
        if (chunk) yield chunk;
      }
    } catch (rawErr: unknown) {
      const err = didTimeout() ? new AromTimeoutError(timeoutMs, { cause: rawErr }) : rawErr;
      if (shouldTripCircuitBreaker(err)) this.circuit.recordFailure();
      throw err;
    } finally {
      cleanup();
      if (!streamCompleted) {
        await reader.cancel().catch(() => undefined);
      }
      reader.releaseLock();
    }
  }

  /**
   * Executes a signed streaming request and parses Server-Sent Events (SSE) into structured objects.
   */
  public async *streamSse(
    endpoint: string,
    method: 'GET' | 'POST' = 'POST',
    body?: unknown,
    requireAuth = false,
    options: RequestOptions = {},
  ): AsyncGenerator<SseEvent, void, unknown> {
    let buffer = '';
    for await (const chunk of this.stream(endpoint, method, body, requireAuth, options)) {
      buffer += chunk.replace(/\r\n/g, '\n');
      if (buffer.length > this.maxSseBufferBytes) {
        throw new AromError(
          `SSE stream buffer exceeded maxSseBufferBytes limit (${this.maxSseBufferBytes}).`,
          'VALIDATION_FAILED',
          413,
        );
      }
      let boundary = buffer.indexOf('\n\n');
      while (boundary !== -1) {
        const rawBlock = buffer.slice(0, boundary);
        buffer = buffer.slice(boundary + 2);
        const parsed = parseSseBlock(rawBlock);
        if (parsed) yield parsed;
        boundary = buffer.indexOf('\n\n');
      }
    }
    const tail = parseSseBlock(buffer.trim());
    if (tail) yield tail;
  }

  /**
   * @deprecated Use `request()` instead. Kept for backwards compatibility.
   */
  protected executeRequest<T>(
    endpoint: string,
    method: 'GET' | 'POST' | 'PUT' | 'DELETE' = 'GET',
    body?: unknown,
    requireAuth = false,
  ): Promise<T> {
    return this.request<T>(endpoint, method, body, requireAuth);
  }

  /**
   * @deprecated Use `stream()` instead. Kept for backwards compatibility.
   */
  protected executeStream(
    endpoint: string,
    method: 'GET' | 'POST' = 'POST',
    body?: unknown,
    requireAuth = false,
  ): AsyncGenerator<string, void, unknown> {
    return this.stream(endpoint, method, body, requireAuth);
  }
}

function parseSseBlock(block: string): SseEvent | null {
  if (!block) return null;
  let event = 'message';
  let id: string | undefined;
  let retry: number | undefined;
  const dataLines: string[] = [];

  for (const line of block.split('\n')) {
    if (!line || line.startsWith(':')) continue;
    const colonIdx = line.indexOf(':');
    const field = colonIdx === -1 ? line : line.slice(0, colonIdx);
    const rawValue = colonIdx === -1 ? '' : line.slice(colonIdx + 1);
    const value = rawValue.startsWith(' ') ? rawValue.slice(1) : rawValue;

    if (field === 'event') event = value;
    else if (field === 'data') dataLines.push(value);
    else if (field === 'id') id = value;
    else if (field === 'retry') {
      const parsed = Number(value);
      if (Number.isInteger(parsed) && parsed >= 0) retry = parsed;
    }
  }

  if (dataLines.length === 0) return null;
  return { event, data: dataLines.join('\n'), id, retry };
}
