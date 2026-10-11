export class CircuitBreaker {
  private failures = 0;
  private lastFailureTime = 0;
  private readonly threshold = 5;
  private readonly resetTimeoutMs = 10000;

  public check(): void {
    if (this.failures >= this.threshold) {
      const timeSinceLastFailure = Date.now() - this.lastFailureTime;
      if (timeSinceLastFailure > this.resetTimeoutMs) {
        this.failures = 0; // Half-open state
      } else {
        throw new Error('AROM Circuit Breaker OPEN: Pausing requests to protect edge stability.');
      }
    }
  }

  public recordFailure(): void {
    this.failures++;
    this.lastFailureTime = Date.now();
  }

  public recordSuccess(): void {
    this.failures = 0;
  }
}