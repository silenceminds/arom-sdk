export interface AromClientOptions {
  apiKey?: string;
  apiSecret?: string;
  baseUrl?: string;
  timeoutMs?: number;
  maxRetries?: number;
}

export type SecurityClassification = 'UNRESTRICTED' | 'RESTRICTED' | 'CRITICAL_INFRASTRUCTURE';

export interface EulerInferenceOptions {
  model?: 'euler-one-900b' | 'euler-3b.1' | 'quarks-700b' | 'inn-1';
  strictDeterminism?: boolean;
  temperature?: number;
  maxTokens?: number;
  securityDomain?: SecurityClassification;
}

export interface EulerInferenceResult {
  executionId: string;
  model: string;
  output: string;
  deterministicProofValid: boolean;
  cyclesElapsed: number;
  latencyMs: number;
}

export interface EdgeNodeTelemetry {
  nodeId: string;
  nodeName: string;
  city: string;
  country: string;
  status: 'ONLINE' | 'DEGRADED' | 'OFFLINE';
  packetLatencyMs: number;
  uptimePct: number;
  lastHeartbeat: string;
}

export interface EdgePingOptions {
  nodeId: string;
  measuredLatencyMs: number;
  uptimePct?: number;
}

export interface EdgePingResponse {
  acknowledged: boolean;
  consensusMeshTime: string;
  nodeStatus: 'ONLINE' | 'DEGRADED';
}

export interface VssSearchOptions {
  limit?: number;
  filterZeroAd?: boolean;
  strictTruthGating?: boolean;
}

export interface VssSearchResultItem {
  title: string;
  url: string;
  digest: string;
  integrityHash: string;
  confidenceScore: number;
}

export interface VssSearchResponse {
  query: string;
  results: VssSearchResultItem[];
  verificationLatencyMs: number;
  immutableSourcesCount: number;
}