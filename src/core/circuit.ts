import { AromCircuitOpenError } from './errors.js';

export type CircuitState = 'CLOSED' | 'OPEN' | 'HALF_OPEN';

export interface CircuitBreakerOptions {
  failureThreshold?: number | undefined;
  resetTimeoutMs?: number | undefined;
  halfOpenMaxProbes?: number | undefined;
  onStateChange?: ((from: CircuitState, to: CircuitState) => void) | undefined;
}

export interface CircuitBreakerStats {
  state: CircuitState;
  failures: number;
  consecutiveSuccesses: number;
  lastFailureTime: number;
  halfOpenInFlight: number;
}

export class CircuitBreaker {
  private state: CircuitState = 'CLOSED';
  private failures = 0;
  private consecutiveSuccesses = 0;
  private lastFailureTime = 0;
  private halfOpenInFlight = 0;

  private readonly failureThreshold: number;
  private readonly resetTimeoutMs: number;
  private readonly halfOpenMaxProbes: number;
  private readonly onStateChange: ((from: CircuitState, to: CircuitState) => void) | undefined;

  constructor(options: CircuitBreakerOptions = {}) {
    this.failureThreshold = Math.max(1, options.failureThreshold ?? 5);
    this.resetTimeoutMs = Math.max(100, options.resetTimeoutMs ?? 10_000);
    this.halfOpenMaxProbes = Math.max(1, options.halfOpenMaxProbes ?? 1);
    this.onStateChange = options.onStateChange;
  }

  private transition(next: CircuitState): void {
    if (this.state === next) return;
    const prev = this.state;
    this.state = next;
    this.onStateChange?.(prev, next);
  }

  public check(): void {
    if (this.state === 'CLOSED') return;

    if (this.state === 'OPEN') {
      const elapsed = Date.now() - this.lastFailureTime;
      if (elapsed >= this.resetTimeoutMs) {
        this.transition('HALF_OPEN');
        this.halfOpenInFlight = 1;
        return;
      }
      throw new AromCircuitOpenError(this.resetTimeoutMs - elapsed);
    }

    // HALF_OPEN: limit concurrent probe requests to avoid thundering herd
    if (this.halfOpenInFlight >= this.halfOpenMaxProbes) {
      throw new AromCircuitOpenError(Math.max(500, this.resetTimeoutMs / 4));
    }
    this.halfOpenInFlight++;
  }

  public recordFailure(): void {
    this.failures++;
    this.consecutiveSuccesses = 0;
    this.lastFailureTime = Date.now();

    if (this.state === 'HALF_OPEN') {
      this.halfOpenInFlight = Math.max(0, this.halfOpenInFlight - 1);
      this.transition('OPEN');
      return;
    }

    if (this.failures >= this.failureThreshold) {
      this.transition('OPEN');
    }
  }

  public recordSuccess(): void {
    if (this.state === 'HALF_OPEN') {
      this.halfOpenInFlight = Math.max(0, this.halfOpenInFlight - 1);
    }
    this.failures = 0;
    this.consecutiveSuccesses++;
    this.transition('CLOSED');
  }

  public getState(): CircuitState {
    if (this.state === 'OPEN' && Date.now() - this.lastFailureTime >= this.resetTimeoutMs) {
      return 'HALF_OPEN';
    }
    return this.state;
  }

  public getStats(): CircuitBreakerStats {
    return {
      state: this.getState(),
      failures: this.failures,
      consecutiveSuccesses: this.consecutiveSuccesses,
      lastFailureTime: this.lastFailureTime,
      halfOpenInFlight: this.halfOpenInFlight,
    };
  }

  public reset(): void {
    this.failures = 0;
    this.consecutiveSuccesses = 0;
    this.lastFailureTime = 0;
    this.halfOpenInFlight = 0;
    this.transition('CLOSED');
  }
}
