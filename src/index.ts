import { AromBaseClient } from './core/client.js';
import { AromIntelligenceModule } from './modules/intelligence.js';
import { AromNetworkModule } from './modules/network.js';
import { AromSearchModule } from './modules/search.js';
import { AromClientOptions } from './types/index.js';

export class AromClient extends AromBaseClient {
  public readonly intelligence: AromIntelligenceModule;
  public readonly network: AromNetworkModule;
  public readonly search: AromSearchModule;

  constructor(options: AromClientOptions = {}) {
    super(options);
    this.intelligence = new AromIntelligenceModule(this);
    this.network = new AromNetworkModule(this);
    this.search = new AromSearchModule(this);
  }
}

export * from './types/index.js';
export * from './core/errors.js';
export { AromBaseClient };
export default AromClient;