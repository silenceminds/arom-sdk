import { AromBaseClient } from '../core/client.js';
import {
  assertNonEmptyString,
  assertPositiveInt,
  assertRange,
  buildQueryString,
} from '../core/validators.js';
import {
  RequestOptions,
  VssIndexDocumentInput,
  VssSearchOptions,
  VssSearchResponse,
  VssSourceVerification,
} from '../types/index.js';

export class AromSearchModule {
  constructor(private readonly client: AromBaseClient) {}

  public async query(term: string, options: VssSearchOptions = {}): Promise<VssSearchResponse> {
    assertNonEmptyString(term, 'term');
    if (options.limit !== undefined) {
      assertPositiveInt(options.limit, 'limit', 100);
    }
    if (options.minConfidence !== undefined) {
      assertRange(options.minConfidence, 0, 1, 'minConfidence');
    }
    return this.client.request<VssSearchResponse>(
      '/v1/search/query',
      'POST',
      {
        term,
        limit: options.limit ?? 10,
        offset: options.offset ?? 0,
        filterZeroAd: options.filterZeroAd ?? true,
        strictTruthGating: options.strictTruthGating ?? true,
        ...(options.minConfidence !== undefined ? { minConfidence: options.minConfidence } : {}),
        ...(options.domains ? { domains: options.domains } : {}),
        ...(options.since ? { since: options.since } : {}),
      },
      false,
      options,
    );
  }

  public async semanticQuery(term: string, options: VssSearchOptions = {}): Promise<VssSearchResponse> {
    assertNonEmptyString(term, 'term');
    return this.client.request<VssSearchResponse>(
      '/v1/search/semantic',
      'POST',
      {
        term,
        limit: options.limit ?? 10,
        filterZeroAd: options.filterZeroAd ?? true,
        strictTruthGating: options.strictTruthGating ?? true,
        ...(options.minConfidence !== undefined ? { minConfidence: options.minConfidence } : {}),
      },
      false,
      options,
    );
  }

  public async verifySource(url: string, options: RequestOptions = {}): Promise<VssSourceVerification> {
    assertNonEmptyString(url, 'url');
    return this.client.request<VssSourceVerification>(
      '/v1/search/verify',
      'POST',
      { url },
      false,
      options,
    );
  }

  public async suggest(prefix: string, limit = 8, options: RequestOptions = {}): Promise<{ suggestions: string[] }> {
    assertNonEmptyString(prefix, 'prefix');
    assertPositiveInt(limit, 'limit', 50);
    const qs = buildQueryString({ prefix, limit });
    return this.client.request(`/v1/search/suggest${qs}`, 'GET', undefined, false, options);
  }

  public async getDigest(documentId: string, options: RequestOptions = {}): Promise<{ id: string; digest: string; integrityHash: string }> {
    assertNonEmptyString(documentId, 'documentId');
    return this.client.request(
      `/v1/search/documents/${encodeURIComponent(documentId)}/digest`,
      'GET',
      undefined,
      false,
      options,
    );
  }

  public async indexDocument(
    document: VssIndexDocumentInput,
    options: RequestOptions = {},
  ): Promise<{ id: string; integrityHash: string; indexedAt: string }> {
    assertNonEmptyString(document.url, 'url');
    assertNonEmptyString(document.title, 'title');
    assertNonEmptyString(document.content, 'content');
    return this.client.request('/v1/search/documents', 'POST', document, true, options);
  }

  public async deleteDocument(documentId: string, options: RequestOptions = {}): Promise<{ deleted: boolean }> {
    assertNonEmptyString(documentId, 'documentId');
    return this.client.request(
      `/v1/search/documents/${encodeURIComponent(documentId)}`,
      'DELETE',
      undefined,
      true,
      options,
    );
  }

  public getStats(options: RequestOptions = {}): Promise<{
    indexedDocuments: number;
    verifiedSources: number;
    avgVerificationLatencyMs: number;
  }> {
    return this.client.request('/v1/search/stats', 'GET', undefined, false, options);
  }
}
