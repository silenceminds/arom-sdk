import { AromBaseClient } from './core/client.js';
import { AromIntelligenceModule } from './modules/intelligence.js';
import { AromNetworkModule } from './modules/network.js';
import { AromSearchModule } from './modules/search.js';
import { AromCryptoModule } from './modules/crypto.js';
import { AromVaultModule } from './modules/vault.js';
import { AromAgentsModule } from './modules/agents.js';
import { AromWorkflowsModule } from './modules/workflows.js';
import { AromAuditModule } from './modules/audit.js';
import { AromTelemetryModule } from './modules/telemetry.js';
import { AromMemoryModule } from './modules/memory.js';
import { AromGovernanceModule } from './modules/governance.js';
import { AromWebhooksModule } from './modules/webhooks.js';
import { AromBatchModule } from './modules/batch.js';
import { AromKernelModule } from './modules/kernel.js';
import { AromEnclaveModule } from './modules/enclave.js';
import { AromSignumModule } from './modules/signum.js';
import { AromDockerModule } from './modules/docker.js';
import { AromAppsModule } from './modules/apps.js';
import { AromAnvilModule } from './modules/anvil.js';
import { AromApexModule } from './modules/apex.js';
import { AromRoiModule } from './modules/roi.js';
import { AromValenceModule } from './modules/valence.js';
import { AromQuantumModule } from './modules/quantum.js';
import {
  resolveAutoClientOptions,
  type AutoBackendPlan,
  type AutoSetupOptions,
} from './core/runtime.js';
import { AromClientOptions } from './types/index.js';

export class AromClient extends AromBaseClient {
  public readonly intelligence: AromIntelligenceModule;
  public readonly network: AromNetworkModule;
  public readonly search: AromSearchModule;
  public readonly crypto: AromCryptoModule;
  public readonly vault: AromVaultModule;
  public readonly agents: AromAgentsModule;
  public readonly workflows: AromWorkflowsModule;
  public readonly audit: AromAuditModule;
  public readonly telemetry: AromTelemetryModule;
  public readonly memory: AromMemoryModule;
  public readonly governance: AromGovernanceModule;
  public readonly webhooks: AromWebhooksModule;
  public readonly batch: AromBatchModule;
  public readonly kernel: AromKernelModule;
  public readonly enclave: AromEnclaveModule;
  public readonly signum: AromSignumModule;
  public readonly docker: AromDockerModule;
  public readonly apps: AromAppsModule;
  public readonly anvil: AromAnvilModule;
  public readonly apex: AromApexModule;
  public readonly roi: AromRoiModule;
  public readonly valence: AromValenceModule;
  public readonly quantum: AromQuantumModule;
  public readonly runtimePlan: AutoBackendPlan | undefined;

  constructor(options: AromClientOptions = {}, runtimePlan?: AutoBackendPlan) {
    super(options);
    this.runtimePlan = runtimePlan;
    this.intelligence = new AromIntelligenceModule(this);
    this.network = new AromNetworkModule(this);
    this.search = new AromSearchModule(this);
    this.crypto = new AromCryptoModule(this);
    this.vault = new AromVaultModule(this);
    this.agents = new AromAgentsModule(this);
    this.workflows = new AromWorkflowsModule(this);
    this.audit = new AromAuditModule(this);
    this.telemetry = new AromTelemetryModule(this);
    this.memory = new AromMemoryModule(this);
    this.governance = new AromGovernanceModule(this);
    this.webhooks = new AromWebhooksModule(this);
    this.batch = new AromBatchModule(this);
    this.kernel = new AromKernelModule(this);
    this.enclave = new AromEnclaveModule(this);
    this.signum = new AromSignumModule(this);
    this.docker = new AromDockerModule(this);
    this.apps = new AromAppsModule(this);
    this.anvil = new AromAnvilModule(this);
    this.apex = new AromApexModule(this);
    this.roi = new AromRoiModule(this);
    this.valence = new AromValenceModule(this);
    this.quantum = new AromQuantumModule(this);
  }

  /**
   * Auto-detects the platform (`arkm-x`, `linux`, `windows-nt`, `darwin`, `browser`, or `edge`)
   * and self-configures the backend (gateway or independent standalone mode).
   */
  public static auto(options: AutoSetupOptions = {}): AromClient {
    const { plan, clientOptions } = resolveAutoClientOptions(options);
    return new AromClient(clientOptions, plan);
  }
}

/** One-line auto-detecting, self-configuring AROM client factory. */
export function createAutoClient(options: AutoSetupOptions = {}): AromClient {
  return AromClient.auto(options);
}

export * from './types/index.js';
export * from './core/errors.js';
export * from './core/version.js';
export {
  CircuitBreaker,
  type CircuitBreakerOptions,
  type CircuitBreakerStats,
  type CircuitState,
} from './core/circuit.js';
export { TokenBucketRateLimiter, type RateLimiterOptions } from './core/rate-limiter.js';
export {
  assertSafeExternalUrl,
  canonicalizeRequest,
  computeHmacSha256,
  constantTimeEqual,
  generateNonce,
  isPrivateOrReservedHost,
  isSafeHeaderName,
  normalizeEndpoint,
  redactSecret,
  sanitizeHeaderValue,
  sha256Hex,
  validateBaseUrl,
  verifyHmacSignature,
} from './core/security.js';
export {
  AromBaseClient,
  AromIntelligenceModule,
  AromNetworkModule,
  AromSearchModule,
  AromCryptoModule,
  AromVaultModule,
  AromAgentsModule,
  AromWorkflowsModule,
  AromAuditModule,
  AromTelemetryModule,
  AromMemoryModule,
  AromGovernanceModule,
  AromWebhooksModule,
  AromBatchModule,
  AromKernelModule,
  AromEnclaveModule,
  AromSignumModule,
  AromDockerModule,
  AromAppsModule,
  AromAnvilModule,
  AromApexModule,
  AromRoiModule,
  AromValenceModule,
  AromQuantumModule,
};
export * from './core/pqc.js';
export * from './core/runtime.js';
export * from './modules/kernel.js';
export * from './modules/enclave.js';
export * from './modules/signum.js';
export * from './modules/docker.js';
export * from './modules/apps.js';
export * from './modules/anvil.js';
export * from './modules/apex.js';
export * from './modules/roi.js';
export * from './modules/valence.js';
export * from './modules/quantum.js';
export default AromClient;
