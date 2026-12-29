export type AromErrorCode =
  | 'AUTHENTICATION_REQUIRED'
  | 'INVALID_SIGNATURE'
  | 'RATE_LIMITED'
  | 'DETERMINISTIC_PROOF_VIOLATION'
  | 'AIRGAP_RESTRICTION'
  | 'RESOURCE_NOT_FOUND'
  | 'NETWORK_TIMEOUT'
  | 'NETWORK_ERROR'
  | 'UPSTREAM_DEGRADED'
  | 'CIRCUIT_OPEN'
  | 'CRYPTO_UNAVAILABLE'
  | 'CONFIGURATION_ERROR'
  | 'VALIDATION_FAILED';

export interface AromErrorOptions {
  details?: Record<string, unknown> | undefined;
  requestId?: string | undefined;
  retryAfterMs?: number | undefined;
  cause?: unknown;
}

export class AromError extends Error {
  public readonly code: AromErrorCode;
  public readonly status: number;
  public readonly details: Record<string, unknown> | undefined;
  public readonly requestId: string | undefined;
  public readonly retryAfterMs: number | undefined;

  constructor(
    message: string,
    code: AromErrorCode,
    status = 500,
    optionsOrDetails?: AromErrorOptions | Record<string, unknown>,
  ) {
    const isOptionsObject =
      optionsOrDetails !== undefined &&
      ('details' in optionsOrDetails ||
        'requestId' in optionsOrDetails ||
        'retryAfterMs' in optionsOrDetails ||
        'cause' in optionsOrDetails);

    const opts: AromErrorOptions = isOptionsObject
      ? (optionsOrDetails as AromErrorOptions)
      : { details: optionsOrDetails as Record<string, unknown> | undefined };

    super(message, opts.cause !== undefined ? { cause: opts.cause } : undefined);
    this.name = new.target.name;
    this.code = code;
    this.status = status;
    this.details = opts.details;
    this.requestId = opts.requestId;
    this.retryAfterMs = opts.retryAfterMs;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

export class AromAuthError extends AromError {
  constructor(message = 'Missing or invalid sovereign authorization credentials.', options?: AromErrorOptions) {
    super(message, 'AUTHENTICATION_REQUIRED', 401, options);
  }
}

export class AromSignatureError extends AromError {
  constructor(message = 'Cryptographic request or webhook signature verification failed.', options?: AromErrorOptions) {
    super(message, 'INVALID_SIGNATURE', 401, options);
  }
}

export class AromForbiddenError extends AromError {
  constructor(message = 'Access blocked by sovereign domain or airgap policy.', options?: AromErrorOptions) {
    super(message, 'AIRGAP_RESTRICTION', 403, options);
  }
}

export class AromNotFoundError extends AromError {
  constructor(message = 'Requested sovereign resource was not found.', options?: AromErrorOptions) {
    super(message, 'RESOURCE_NOT_FOUND', 404, options);
  }
}

export class AromValidationError extends AromError {
  constructor(message = 'Request payload failed validation.', options?: AromErrorOptions) {
    super(message, 'VALIDATION_FAILED', 400, options);
  }
}

export class AromRateLimitError extends AromError {
  constructor(message = 'Rate limit exceeded. Retry after cooldown.', retryAfterMs?: number, options?: AromErrorOptions) {
    super(message, 'RATE_LIMITED', 429, { ...options, retryAfterMs });
  }
}

export class AromTimeoutError extends AromError {
  constructor(timeoutMs: number, options?: AromErrorOptions) {
    super(`Sovereign call timed out after ${timeoutMs}ms.`, 'NETWORK_TIMEOUT', 408, options);
  }
}

export class AromNetworkError extends AromError {
  constructor(message = 'Network communication failure reaching AROM gateway.', options?: AromErrorOptions) {
    super(message, 'NETWORK_ERROR', 503, options);
  }
}

export class AromProofError extends AromError {
  constructor(message = 'Deterministic state proof validation failed at supervisor boundary.', options?: AromErrorOptions) {
    super(message, 'DETERMINISTIC_PROOF_VIOLATION', 422, options);
  }
}

export class AromCircuitOpenError extends AromError {
  constructor(retryAfterMs: number) {
    super(
      `AROM Circuit Breaker OPEN: Pausing requests for ${Math.ceil(retryAfterMs / 1000)}s to protect edge stability.`,
      'CIRCUIT_OPEN',
      503,
      { retryAfterMs },
    );
  }
}

export class AromCryptoUnavailableError extends AromError {
  constructor(message = 'Web Crypto SubtleCrypto API is unavailable; refusing to send unsigned request.') {
    super(message, 'CRYPTO_UNAVAILABLE', 500);
  }
}

export class AromConfigurationError extends AromError {
  constructor(message: string) {
    super(message, 'CONFIGURATION_ERROR', 500);
  }
}

export function isAromError(value: unknown): value is AromError {
  return value instanceof AromError;
}

export function parseRetryAfterMs(headerValue: string | null): number | undefined {
  if (!headerValue) return undefined;
  const trimmed = headerValue.trim();
  const seconds = Number(trimmed);
  if (Number.isFinite(seconds) && seconds >= 0) {
    return Math.min(Math.round(seconds * 1000), 60_000);
  }
  const dateMs = Date.parse(trimmed);
  if (Number.isFinite(dateMs)) {
    return Math.max(0, Math.min(dateMs - Date.now(), 60_000));
  }
  return undefined;
}

const VALID_ERROR_CODES = new Set<AromErrorCode>([
  'AUTHENTICATION_REQUIRED',
  'INVALID_SIGNATURE',
  'RATE_LIMITED',
  'DETERMINISTIC_PROOF_VIOLATION',
  'AIRGAP_RESTRICTION',
  'RESOURCE_NOT_FOUND',
  'NETWORK_TIMEOUT',
  'NETWORK_ERROR',
  'UPSTREAM_DEGRADED',
  'CIRCUIT_OPEN',
  'CRYPTO_UNAVAILABLE',
  'CONFIGURATION_ERROR',
  'VALIDATION_FAILED',
]);

export function mapHttpError(
  status: number,
  rawBody: unknown,
  headers?: Headers,
): AromError {
  const obj =
    rawBody !== null && typeof rawBody === 'object' && !Array.isArray(rawBody)
      ? (rawBody as Record<string, unknown>)
      : undefined;

  const message =
    typeof obj?.['error'] === 'string' && obj['error'].trim()
      ? obj['error']
      : typeof obj?.['message'] === 'string' && obj['message'].trim()
        ? obj['message']
        : `Gateway rejected request with status ${status}.`;

  const rawCode = obj?.['code'];
  const parsedCode: AromErrorCode | undefined =
    typeof rawCode === 'string' && VALID_ERROR_CODES.has(rawCode as AromErrorCode)
      ? (rawCode as AromErrorCode)
      : undefined;

  const requestId = headers?.get('x-arom-request-id') ?? headers?.get('x-request-id') ?? undefined;
  const retryAfterMs = parseRetryAfterMs(headers?.get('retry-after') ?? null);
  const options: AromErrorOptions = {
    details: obj,
    requestId,
    retryAfterMs,
  };

  if (parsedCode === 'INVALID_SIGNATURE') return new AromSignatureError(message, options);
  if (parsedCode === 'DETERMINISTIC_PROOF_VIOLATION') return new AromProofError(message, options);
  if (parsedCode === 'AIRGAP_RESTRICTION') return new AromForbiddenError(message, options);

  switch (status) {
    case 400:
      return new AromValidationError(message, options);
    case 401:
      return new AromAuthError(message, options);
    case 403:
      return new AromForbiddenError(message, options);
    case 404:
      return new AromNotFoundError(message, options);
    case 408:
      return new AromError(message, 'NETWORK_TIMEOUT', 408, options);
    case 422:
      return new AromProofError(message, options);
    case 429:
      return new AromRateLimitError(message, retryAfterMs, options);
    default:
      return new AromError(message, parsedCode ?? 'UPSTREAM_DEGRADED', status, options);
  }
}

export function isRetryableError(error: unknown): boolean {
  if (error instanceof AromCircuitOpenError) return false;
  if (error instanceof AromValidationError) return false;
  if (error instanceof AromAuthError) return false;
  if (error instanceof AromSignatureError) return false;
  if (error instanceof AromForbiddenError) return false;
  if (error instanceof AromNotFoundError) return false;
  if (error instanceof AromProofError) return false;
  if (error instanceof AromCryptoUnavailableError) return false;
  if (error instanceof AromConfigurationError) return false;
  if (error instanceof AromRateLimitError) return true;
  if (error instanceof AromTimeoutError) return true;
  if (error instanceof AromNetworkError) return true;
  if (error instanceof AromError) {
    return error.status === 429 || error.status === 502 || error.status === 503 || error.status === 504;
  }
  return true;
}

export function shouldTripCircuitBreaker(error: unknown): boolean {
  if (error instanceof AromCircuitOpenError) return false;
  if (error instanceof AromValidationError) return false;
  if (error instanceof AromAuthError) return false;
  if (error instanceof AromSignatureError) return false;
  if (error instanceof AromForbiddenError) return false;
  if (error instanceof AromNotFoundError) return false;
  if (error instanceof AromProofError) return false;
  if (error instanceof AromRateLimitError) return false;
  if (error instanceof AromConfigurationError) return false;
  if (error instanceof AromError) {
    return error.status >= 500 || error.status === 408 || error.code === 'NETWORK_ERROR';
  }
  return true;
}
