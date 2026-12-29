import { AromBaseClient } from '../core/client.js';
import { assertFiniteNumber, assertNonEmptyString, buildQueryString } from '../core/validators.js';
import { HealthReport, RequestOptions, TelemetryMetric } from '../types/index.js';

export class AromTelemetryModule {
  constructor(private readonly client: AromBaseClient) {}

  public recordMetric(
    metric: TelemetryMetric,
    options: RequestOptions = {},
  ): Promise<{ accepted: boolean }> {
    assertNonEmptyString(metric.name, 'name');
    assertFiniteNumber(metric.value, 'value');
    return this.client.request(
      '/v1/telemetry/metrics',
      'POST',
      {
        ...metric,
        timestamp: metric.timestamp ?? new Date().toISOString(),
      },
      true,
      options,
    );
  }

  public recordBatch(
    metrics: TelemetryMetric[],
    options: RequestOptions = {},
  ): Promise<{ acceptedCount: number }> {
    if (!Array.isArray(metrics) || metrics.length === 0) {
      throw new Error('"metrics" must be a non-empty array.');
    }
    return this.client.request('/v1/telemetry/metrics/batch', 'POST', { metrics }, true, options);
  }

  public queryMetrics(
    params: { name: string; from?: string; to?: string; interval?: string },
    options: RequestOptions = {},
  ): Promise<{ name: string; points: Array<{ timestamp: string; value: number }> }> {
    assertNonEmptyString(params.name, 'name');
    const qs = buildQueryString(params);
    return this.client.request(`/v1/telemetry/metrics${qs}`, 'GET', undefined, true, options);
  }

  public sendHeartbeat(
    serviceId: string,
    metadata?: Record<string, unknown>,
    options: RequestOptions = {},
  ): Promise<{ acknowledged: boolean; serverTime: string }> {
    assertNonEmptyString(serviceId, 'serviceId');
    return this.client.request(
      '/v1/telemetry/heartbeat',
      'POST',
      { serviceId, metadata, sentAt: new Date().toISOString() },
      true,
      options,
    );
  }

  public getHealth(options: RequestOptions = {}): Promise<HealthReport> {
    return this.client.request<HealthReport>('/health', 'GET', undefined, false, options);
  }
}
