import { AromBaseClient } from '../core/client.js';
import { assertNonEmptyString, buildQueryString } from '../core/validators.js';
import {
  AuditChainVerification,
  AuditEvent,
  AuditQueryOptions,
  PaginatedResponse,
  RequestOptions,
  SecurityClassification,
} from '../types/index.js';

export class AromAuditModule {
  constructor(private readonly client: AromBaseClient) {}

  public log(
    event: {
      action: string;
      resource: string;
      outcome: 'ALLOWED' | 'DENIED' | 'ERROR';
      securityDomain?: SecurityClassification | undefined;
      metadata?: Record<string, unknown> | undefined;
    },
    options: RequestOptions = {},
  ): Promise<AuditEvent> {
    assertNonEmptyString(event.action, 'action');
    assertNonEmptyString(event.resource, 'resource');
    return this.client.request(
      '/v1/audit/events',
      'POST',
      {
        ...event,
        securityDomain: event.securityDomain ?? 'RESTRICTED',
      },
      true,
      options,
    );
  }

  public query(options: AuditQueryOptions = {}): Promise<PaginatedResponse<AuditEvent>> {
    const qs = buildQueryString({
      limit: options.limit,
      cursor: options.cursor,
      action: options.action,
      actor: options.actor,
      outcome: options.outcome,
      from: options.from,
      to: options.to,
    });
    return this.client.request(`/v1/audit/events${qs}`, 'GET', undefined, true, options);
  }

  public getEvent(eventId: string, options: RequestOptions = {}): Promise<AuditEvent> {
    assertNonEmptyString(eventId, 'eventId');
    return this.client.request(
      `/v1/audit/events/${encodeURIComponent(eventId)}`,
      'GET',
      undefined,
      true,
      options,
    );
  }

  public verifyChain(
    params: { fromEventId?: string | undefined; limit?: number | undefined } = {},
    options: RequestOptions = {},
  ): Promise<AuditChainVerification> {
    return this.client.request('/v1/audit/verify', 'POST', params, true, options);
  }

  public exportBundle(
    params: { from: string; to: string; format?: 'json' | 'ndjson' },
    options: RequestOptions = {},
  ): Promise<{ bundleId: string; downloadUrl: string; sha256: string; expiresAt: string }> {
    assertNonEmptyString(params.from, 'from');
    assertNonEmptyString(params.to, 'to');
    return this.client.request('/v1/audit/export', 'POST', params, true, options);
  }
}
