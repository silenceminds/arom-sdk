import { AromBaseClient } from '../core/client.js';
import { EdgeNodeTelemetry, EdgePingOptions, EdgePingResponse } from '../types/index.js';

export class AromNetworkModule {
  constructor(private readonly client: AromBaseClient) {}

  public async getNodes(): Promise<EdgeNodeTelemetry[]> {
    return (this.client as any).executeRequest('/nodes', 'GET', undefined, false);
  }

  public async ping(options: EdgePingOptions): Promise<EdgePingResponse> {
    return (this.client as any).executeRequest('/nodes/ping', 'POST', options, false);
  }
}