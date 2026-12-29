import { AromBaseClient } from '../core/client.js';
import { assertNonEmptyString, buildQueryString } from '../core/validators.js';
import {
  BatchJob,
  PaginatedResponse,
  PaginationOptions,
  RequestOptions,
} from '../types/index.js';

export class AromBatchModule {
  constructor(private readonly client: AromBaseClient) {}

  public create(
    input: {
      type: BatchJob['type'];
      items: unknown[];
      metadata?: Record<string, string> | undefined;
    },
    options: RequestOptions = {},
  ): Promise<BatchJob> {
    if (!Array.isArray(input.items) || input.items.length === 0) {
      throw new Error('"items" must be a non-empty array.');
    }
    return this.client.request('/v1/batch', 'POST', input, true, options);
  }

  public get(jobId: string, options: RequestOptions = {}): Promise<BatchJob> {
    assertNonEmptyString(jobId, 'jobId');
    return this.client.request(`/v1/batch/${encodeURIComponent(jobId)}`, 'GET', undefined, true, options);
  }

  public list(
    pagination: PaginationOptions = {},
    options: RequestOptions = {},
  ): Promise<PaginatedResponse<BatchJob>> {
    const qs = buildQueryString({ limit: pagination.limit, cursor: pagination.cursor });
    return this.client.request(`/v1/batch${qs}`, 'GET', undefined, true, options);
  }

  public cancel(jobId: string, options: RequestOptions = {}): Promise<BatchJob> {
    assertNonEmptyString(jobId, 'jobId');
    return this.client.request(
      `/v1/batch/${encodeURIComponent(jobId)}/cancel`,
      'POST',
      undefined,
      true,
      options,
    );
  }

  public getResults<T = unknown>(
    jobId: string,
    pagination: PaginationOptions = {},
    options: RequestOptions = {},
  ): Promise<PaginatedResponse<T>> {
    assertNonEmptyString(jobId, 'jobId');
    const qs = buildQueryString({ limit: pagination.limit, cursor: pagination.cursor });
    return this.client.request(`/v1/batch/${encodeURIComponent(jobId)}/results${qs}`, 'GET', undefined, true, options);
  }
}
