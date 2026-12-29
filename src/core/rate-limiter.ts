export interface RateLimiterOptions {
  /** Maximum number of tokens available in a burst. */
  capacity: number;
  /** Tokens refilled per second. */
  refillPerSecond: number;
}

/**
 * Lightweight edge-compatible token-bucket rate limiter.
 */
export class TokenBucketRateLimiter {
  private tokens: number;
  private lastRefill: number;
  private readonly capacity: number;
  private readonly refillPerSecond: number;

  constructor(options: RateLimiterOptions) {
    this.capacity = Math.max(1, options.capacity);
    this.refillPerSecond = Math.max(0.1, options.refillPerSecond);
    this.tokens = this.capacity;
    this.lastRefill = Date.now();
  }

  private refill(): void {
    const now = Date.now();
    const elapsedSeconds = (now - this.lastRefill) / 1000;
    if (elapsedSeconds > 0) {
      this.tokens = Math.min(this.capacity, this.tokens + elapsedSeconds * this.refillPerSecond);
      this.lastRefill = now;
    }
  }

  public tryAcquire(cost = 1): boolean {
    this.refill();
    if (this.tokens >= cost) {
      this.tokens -= cost;
      return true;
    }
    return false;
  }

  public timeUntilNextTokenMs(cost = 1): number {
    this.refill();
    if (this.tokens >= cost) return 0;
    return Math.ceil(((cost - this.tokens) / this.refillPerSecond) * 1000);
  }

  public getAvailableTokens(): number {
    this.refill();
    return this.tokens;
  }
}
