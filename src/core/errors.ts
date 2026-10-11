export type AromErrorCode =
  | 'AUTHENTICATION_REQUIRED'
  | 'INVALID_SIGNATURE'
  | 'RATE_LIMITED'
  | 'DETERMINISTIC_PROOF_VIOLATION'
  | 'AIRGAP_RESTRICTION'
  | 'NETWORK_TIMEOUT'
  | 'UPSTREAM_DEGRADED'
  | 'VALIDATION_FAILED';

export class AromError extends Error {
  public readonly code: AromErrorCode;
  public readonly status: number;
  public readonly details: Record<string, unknown> | undefined;

  constructor(message: string, code: AromErrorCode, status = 500, details?: Record<string, unknown>) {
    super(message);
    this.name = 'AromError';
    this.code = code;
    this.status = status;
    this.details = details;
    Object.setPrototypeOf(this, AromError.prototype);
  }
}

export class AromAuthError extends AromError {
  constructor(message = 'Missing or invalid sovereign authorization credentials.') {
    super(message, 'AUTHENTICATION_REQUIRED', 401);
    this.name = 'AromAuthError';
  }
}

export class AromTimeoutError extends AromError {
  constructor(timeoutMs: number) {
    super(`Sovereign call timed out after ${timeoutMs}ms.`, 'NETWORK_TIMEOUT', 408);
    this.name = 'AromTimeoutError';
  }
}

export class AromProofError extends AromError {
  constructor(message = 'Deterministic state proof validation failed at supervisor boundary.') {
    super(message, 'DETERMINISTIC_PROOF_VIOLATION', 422);
    this.name = 'AromProofError';
  }
}