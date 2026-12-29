import { AromBaseClient } from '../core/client.js';
import { assertNonEmptyString, assertPositiveInt, buildQueryString } from '../core/validators.js';
import { MemoryEntry, MemorySearchResult, RequestOptions } from '../types/index.js';

export class AromMemoryModule {
  constructor(private readonly client: AromBaseClient) {}

  public store(
    input: {
      namespace: string;
      content: string;
      tags?: string[] | undefined;
      metadata?: Record<string, unknown> | undefined;
    },
    options: RequestOptions = {},
  ): Promise<MemoryEntry> {
    assertNonEmptyString(input.namespace, 'namespace');
    assertNonEmptyString(input.content, 'content');
    return this.client.request('/v1/memory', 'POST', input, true, options);
  }

  public retrieve(id: string, options: RequestOptions = {}): Promise<MemoryEntry> {
    assertNonEmptyString(id, 'id');
    return this.client.request(`/v1/memory/${encodeURIComponent(id)}`, 'GET', undefined, true, options);
  }

  public search(
    params: {
      namespace: string;
      query: string;
      limit?: number | undefined;
      tags?: string[] | undefined;
    },
    options: RequestOptions = {},
  ): Promise<{ results: MemorySearchResult[] }> {
    assertNonEmptyString(params.namespace, 'namespace');
    assertNonEmptyString(params.query, 'query');
    if (params.limit !== undefined) {
      assertPositiveInt(params.limit, 'limit', 100);
    }
    return this.client.request('/v1/memory/search', 'POST', params, true, options);
  }

  public update(
    id: string,
    patch: { content?: string; tags?: string[]; metadata?: Record<string, unknown> },
    options: RequestOptions = {},
  ): Promise<MemoryEntry> {
    assertNonEmptyString(id, 'id');
    return this.client.request(`/v1/memory/${encodeURIComponent(id)}`, 'PATCH', patch, true, options);
  }

  public delete(id: string, options: RequestOptions = {}): Promise<{ deleted: boolean }> {
    assertNonEmptyString(id, 'id');
    return this.client.request(`/v1/memory/${encodeURIComponent(id)}`, 'DELETE', undefined, true, options);
  }

  public listNamespaces(options: RequestOptions = {}): Promise<{ namespaces: string[] }> {
    return this.client.request('/v1/memory/namespaces', 'GET', undefined, true, options);
  }

  public purgeNamespace(namespace: string, options: RequestOptions = {}): Promise<{ purgedCount: number }> {
    assertNonEmptyString(namespace, 'namespace');
    const qs = buildQueryString({ namespace });
    return this.client.request(`/v1/memory${qs}`, 'DELETE', undefined, true, options);
  }
}
