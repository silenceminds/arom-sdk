import { AromBaseClient } from '../core/client.js';
import { VssSearchOptions, VssSearchResponse } from '../types/index.js';

export class AromSearchModule {
  constructor(private readonly client: AromBaseClient) {}

  public async query(term: string, options: VssSearchOptions = {}): Promise<VssSearchResponse> {
    return (this.client as any).executeRequest(
      '/v1/search/query',
      'POST',
      {
        term,
        limit: options.limit ?? 10,
        filterZeroAd: options.filterZeroAd ?? true,
        strictTruthGating: options.strictTruthGating ?? true,
      },
      false
    );
  }
}