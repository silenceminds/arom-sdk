import { AromBaseClient } from '../core/client.js';
import { assertSafeExternalUrl } from '../core/security.js';
import { assertNonEmptyString, assertStringArray, buildQueryString } from '../core/validators.js';
import {
  PaginatedResponse,
  PaginationOptions,
  RequestOptions,
  WebhookDelivery,
  WebhookSubscription,
} from '../types/index.js';

export class AromWebhooksModule {
  constructor(private readonly client: AromBaseClient) {}

  public async create(
    input: { url: string; events: string[]; description?: string | undefined },
    options: RequestOptions = {},
  ): Promise<WebhookSubscription> {
    // Strictly enforce HTTPS and block SSRF/private/metadata webhook destinations
    assertSafeExternalUrl(input.url);
    assertStringArray(input.events, 'events');
    if (input.events.length === 0) {
      throw new Error('"events" must contain at least one event type.');
    }
    return this.client.request('/v1/webhooks', 'POST', input, true, options);
  }

  public get(webhookId: string, options: RequestOptions = {}): Promise<WebhookSubscription> {
    assertNonEmptyString(webhookId, 'webhookId');
    return this.client.request(
      `/v1/webhooks/${encodeURIComponent(webhookId)}`,
      'GET',
      undefined,
      true,
      options,
    );
  }

  public list(
    pagination: PaginationOptions = {},
    options: RequestOptions = {},
  ): Promise<PaginatedResponse<WebhookSubscription>> {
    const qs = buildQueryString({ limit: pagination.limit, cursor: pagination.cursor });
    return this.client.request(`/v1/webhooks${qs}`, 'GET', undefined, true, options);
  }

  public async update(
    webhookId: string,
    patch: { url?: string; events?: string[]; active?: boolean },
    options: RequestOptions = {},
  ): Promise<WebhookSubscription> {
    assertNonEmptyString(webhookId, 'webhookId');
    if (patch.url !== undefined) {
      assertSafeExternalUrl(patch.url);
    }
    return this.client.request(
      `/v1/webhooks/${encodeURIComponent(webhookId)}`,
      'PATCH',
      patch,
      true,
      options,
    );
  }

  public delete(webhookId: string, options: RequestOptions = {}): Promise<{ deleted: boolean }> {
    assertNonEmptyString(webhookId, 'webhookId');
    return this.client.request(
      `/v1/webhooks/${encodeURIComponent(webhookId)}`,
      'DELETE',
      undefined,
      true,
      options,
    );
  }

  public test(webhookId: string, options: RequestOptions = {}): Promise<WebhookDelivery> {
    assertNonEmptyString(webhookId, 'webhookId');
    return this.client.request(
      `/v1/webhooks/${encodeURIComponent(webhookId)}/test`,
      'POST',
      undefined,
      true,
      options,
    );
  }

  public listDeliveries(
    webhookId: string,
    pagination: PaginationOptions = {},
    options: RequestOptions = {},
  ): Promise<PaginatedResponse<WebhookDelivery>> {
    assertNonEmptyString(webhookId, 'webhookId');
    const qs = buildQueryString({ limit: pagination.limit, cursor: pagination.cursor });
    return this.client.request(
      `/v1/webhooks/${encodeURIComponent(webhookId)}/deliveries${qs}`,
      'GET',
      undefined,
      true,
      options,
    );
  }

  /**
   * Verifies an incoming webhook event using the client's configured `apiSecret`.
   */
  public verifyEvent(
    rawBody: string,
    timestampHeader: string,
    signatureHeader: string,
    toleranceMs = 300_000,
  ): Promise<boolean> {
    return this.client.verifyWebhookSignature(rawBody, timestampHeader, signatureHeader, toleranceMs);
  }
}
