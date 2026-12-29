// ============================================================================
// Core Client & Security Types
// ============================================================================

export type SecurityClassification = 'UNRESTRICTED' | 'RESTRICTED' | 'CRITICAL_INFRASTRUCTURE';

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';

export interface AromInterceptorRequest {
  url: string;
  method: HttpMethod;
  headers: Record<string, string>;
  body?: string | undefined;
}

export interface AromInterceptorResponse {
  url: string;
  method: HttpMethod;
  status: number;
  headers: Headers;
  durationMs: number;
}

export interface AromClientOptions {
  /** Bearer API key. Falls back to `AROM_API_KEY` env var if available. */
  apiKey?: string | undefined;
  /**
   * Server-side HMAC-SHA256 signing secret. Falls back to `AROM_API_SECRET` env var.
   * WARNING: Never expose `apiSecret` in browser or client-side bundles.
   */
  apiSecret?: string | undefined;
  /** Gateway base URL. Defaults to `https://arom.adityaaadi.cv/api`. */
  baseUrl?: string | undefined;
  /** Per-request timeout in milliseconds. Defaults to `15000`. */
  timeoutMs?: number | undefined;
  /** Maximum retry attempts for transient errors. Defaults to `2`. */
  maxRetries?: number | undefined;
  /** Allow plain `http://` for non-localhost URLs (development only). Defaults to `false`. */
  allowInsecureHttp?: boolean | undefined;
  /** Pin exact allowed egress hostnames (airgap / strict network mode). */
  allowedHosts?: string[] | undefined;
  /** Redirect handling policy. Defaults to `'error'` to prevent SSRF & credential leaks on redirects. */
  redirectPolicy?: 'error' | 'manual' | undefined;
  /** Maximum accepted JSON/text response body size in bytes. Defaults to 16 MiB. */
  maxResponseBytes?: number | undefined;
  /** Maximum SSE parser buffer size in bytes. Defaults to 1 MiB. */
  maxSseBufferBytes?: number | undefined;
  /** Allow retrying non-idempotent POST/PUT/PATCH/DELETE on 5xx without an Idempotency-Key. Defaults to `false`. */
  allowNonIdempotentRetry?: boolean | undefined;
  /** Request HMAC signing algorithm. Use `'hmac-sha512'` for Grover-resistant `v2-pq` signatures. Defaults to `'hmac-sha256'`. */
  signingAlgorithm?: 'hmac-sha256' | 'hmac-sha512' | undefined;
  /** Circuit breaker failure threshold. Defaults to `5`. */
  circuitFailureThreshold?: number | undefined;
  /** Circuit breaker cooldown in ms before half-open probe. Defaults to `10000`. */
  circuitResetTimeoutMs?: number | undefined;
  /** Optional client-side rate limit (requests per second). */
  rateLimitPerSecond?: number | undefined;
  /** Optional burst capacity for client-side rate limiter. */
  rateLimitBurst?: number | undefined;
  /** Optional default headers added to every request. */
  defaultHeaders?: Record<string, string> | undefined;
  /** Custom fetch implementation (useful for testing or custom runtimes). */
  fetch?: typeof globalThis.fetch | undefined;
  /** Optional request hook invoked before sending. */
  onRequest?: ((req: AromInterceptorRequest) => void | Promise<void>) | undefined;
  /** Optional response hook invoked after receiving a response. */
  onResponse?: ((res: AromInterceptorResponse) => void | Promise<void>) | undefined;
  /** Optional error hook invoked when a request throws. */
  onError?: ((error: unknown, req: AromInterceptorRequest) => void | Promise<void>) | undefined;
}

export interface RequestOptions {
  signal?: AbortSignal | undefined;
  timeoutMs?: number | undefined;
  headers?: Record<string, string> | undefined;
  idempotencyKey?: string | undefined;
  maxRetries?: number | undefined;
  skipAuth?: boolean | undefined;
}

export interface SseEvent {
  event: string;
  data: string;
  id?: string | undefined;
  retry?: number | undefined;
}

export interface PaginatedResponse<T> {
  items: T[];
  total: number;
  nextCursor?: string | undefined;
  hasMore: boolean;
}

export interface PaginationOptions {
  limit?: number | undefined;
  cursor?: string | undefined;
}

// ============================================================================
// Intelligence Module Types (Euler / Quarks / INN)
// ============================================================================

export type AromModelId =
  | 'euler-one-900b'
  | 'euler-3b.1'
  | 'euler-mini-8b'
  | 'quarks-700b'
  | 'quarks-70b'
  | 'inn-1'
  | 'arom-embed-v2'
  | (string & {});

export interface EulerInferenceOptions extends RequestOptions {
  model?: AromModelId | undefined;
  strictDeterminism?: boolean | undefined;
  temperature?: number | undefined;
  topP?: number | undefined;
  maxTokens?: number | undefined;
  stopSequences?: string[] | undefined;
  seed?: number | undefined;
  systemPrompt?: string | undefined;
  securityDomain?: SecurityClassification | undefined;
  metadata?: Record<string, string> | undefined;
}

export interface EulerInferenceResult {
  executionId: string;
  model: string;
  output: string;
  deterministicProofValid: boolean;
  proofDigest?: string | undefined;
  cyclesElapsed: number;
  latencyMs: number;
  usage?: {
    promptTokens: number;
    completionTokens: number;
    totalTokens: number;
  } | undefined;
}

export interface ProofVerificationResult {
  valid: boolean;
  proofTree: string;
  verificationLatencyMs?: number | undefined;
  violatedRules?: string[] | undefined;
}

export interface EmbeddingOptions extends RequestOptions {
  model?: AromModelId | undefined;
  dimensions?: number | undefined;
  normalize?: boolean | undefined;
}

export interface EmbeddingResult {
  model: string;
  embeddings: number[][];
  dimensions: number;
  latencyMs: number;
}

export interface ModelDescriptor {
  id: string;
  family: 'euler' | 'quarks' | 'inn' | 'embedding' | (string & {});
  contextWindow: number;
  supportsStreaming: boolean;
  supportsDeterministicProofs: boolean;
  maxSecurityDomain: SecurityClassification;
  status: 'AVAILABLE' | 'DEGRADED' | 'DEPRECATED';
}

export interface TokenCountResult {
  model: string;
  tokens: number;
  characters: number;
}

export interface SafetyClassificationResult {
  safe: boolean;
  score: number;
  categories: Record<string, number>;
  recommendedDomain: SecurityClassification;
}

// ============================================================================
// Network Module Types
// ============================================================================

export type NodeStatus = 'ONLINE' | 'DEGRADED' | 'OFFLINE' | 'DRAINING';

export interface EdgeNodeTelemetry {
  nodeId: string;
  nodeName: string;
  city: string;
  country: string;
  region?: string | undefined;
  status: NodeStatus;
  packetLatencyMs: number;
  uptimePct: number;
  cpuLoadPct?: number | undefined;
  memoryLoadPct?: number | undefined;
  lastHeartbeat: string;
}

export interface EdgePingOptions extends RequestOptions {
  nodeId: string;
  measuredLatencyMs: number;
  uptimePct?: number | undefined;
}

export interface EdgePingResponse {
  acknowledged: boolean;
  consensusMeshTime: string;
  nodeStatus: 'ONLINE' | 'DEGRADED';
}

export interface MeshTopology {
  totalNodes: number;
  onlineNodes: number;
  edges: Array<{
    fromNodeId: string;
    toNodeId: string;
    rttMs: number;
    encrypted: boolean;
  }>;
  updatedAt: string;
}

export interface ConsensusState {
  epoch: number;
  leaderNodeId: string;
  quorumSize: number;
  healthyVotes: number;
  synchronized: boolean;
  merkleRoot: string;
  timestamp: string;
}

export interface NodeIncidentReport {
  nodeId: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  summary: string;
  details?: Record<string, unknown> | undefined;
}

// ============================================================================
// Vertex Silence Search (VSS) Module Types
// ============================================================================

export interface VssSearchOptions extends RequestOptions {
  limit?: number | undefined;
  offset?: number | undefined;
  filterZeroAd?: boolean | undefined;
  strictTruthGating?: boolean | undefined;
  minConfidence?: number | undefined;
  domains?: string[] | undefined;
  since?: string | undefined;
}

export interface VssSearchResultItem {
  id?: string | undefined;
  title: string;
  url: string;
  digest: string;
  integrityHash: string;
  confidenceScore: number;
  verifiedAt?: string | undefined;
}

export interface VssSearchResponse {
  query: string;
  results: VssSearchResultItem[];
  verificationLatencyMs: number;
  immutableSourcesCount: number;
}

export interface VssIndexDocumentInput {
  url: string;
  title: string;
  content: string;
  sourceDomain?: string | undefined;
  tags?: string[] | undefined;
  metadata?: Record<string, string> | undefined;
}

export interface VssSourceVerification {
  url: string;
  verified: boolean;
  integrityHash: string;
  confidenceScore: number;
  checkedAt: string;
}

// ============================================================================
// Crypto Module Types
// ============================================================================

export interface KeyDescriptor {
  keyId: string;
  algorithm: 'HMAC-SHA256' | 'ED25519' | 'ECDSA-P256';
  status: 'ACTIVE' | 'ROTATING' | 'REVOKED';
  createdAt: string;
  expiresAt?: string | undefined;
}

// ============================================================================
// Vault Module Types
// ============================================================================

export interface VaultSecretMetadata {
  key: string;
  version: number;
  contentHash: string;
  securityDomain: SecurityClassification;
  createdAt: string;
  updatedAt: string;
  expiresAt?: string | undefined;
}

export interface VaultSecretValue extends VaultSecretMetadata {
  value: string;
}

export interface VaultPutOptions extends RequestOptions {
  securityDomain?: SecurityClassification | undefined;
  ttlSeconds?: number | undefined;
  metadata?: Record<string, string> | undefined;
}

export interface VaultSnapshot {
  snapshotId: string;
  merkleRoot: string;
  entryCount: number;
  createdAt: string;
}

// ============================================================================
// Agents Module Types
// ============================================================================

export interface AgentConfig {
  id: string;
  name: string;
  description?: string | undefined;
  model: AromModelId;
  instructions: string;
  tools?: string[] | undefined;
  securityDomain: SecurityClassification;
  strictDeterminism: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface CreateAgentInput {
  name: string;
  description?: string | undefined;
  model?: AromModelId | undefined;
  instructions: string;
  tools?: string[] | undefined;
  securityDomain?: SecurityClassification | undefined;
  strictDeterminism?: boolean | undefined;
}

export type AgentRunStatus = 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'FAILED' | 'CANCELLED';

export interface AgentRun {
  runId: string;
  agentId: string;
  status: AgentRunStatus;
  input: string;
  output?: string | undefined;
  proofDigest?: string | undefined;
  error?: string | undefined;
  createdAt: string;
  completedAt?: string | undefined;
}

// ============================================================================
// Workflows Module Types
// ============================================================================

export interface WorkflowStep {
  id: string;
  name: string;
  type: 'INFER' | 'SEARCH' | 'PROVE' | 'TOOL' | 'GATE' | 'HTTP';
  config: Record<string, unknown>;
  dependsOn?: string[] | undefined;
  timeoutMs?: number | undefined;
}

export interface WorkflowDefinition {
  id: string;
  name: string;
  description?: string | undefined;
  steps: WorkflowStep[];
  securityDomain: SecurityClassification;
  createdAt: string;
  updatedAt: string;
}

export interface WorkflowExecution {
  executionId: string;
  workflowId: string;
  status: 'PENDING' | 'RUNNING' | 'SUCCEEDED' | 'FAILED' | 'CANCELLED';
  stepResults: Record<string, unknown>;
  startedAt: string;
  completedAt?: string | undefined;
}

// ============================================================================
// Audit Module Types
// ============================================================================

export interface AuditEvent {
  eventId: string;
  action: string;
  actor: string;
  resource: string;
  securityDomain: SecurityClassification;
  outcome: 'ALLOWED' | 'DENIED' | 'ERROR';
  prevHash: string;
  hash: string;
  timestamp: string;
  metadata?: Record<string, unknown> | undefined;
}

export interface AuditQueryOptions extends PaginationOptions, RequestOptions {
  action?: string | undefined;
  actor?: string | undefined;
  outcome?: 'ALLOWED' | 'DENIED' | 'ERROR' | undefined;
  from?: string | undefined;
  to?: string | undefined;
}

export interface AuditChainVerification {
  valid: boolean;
  checkedEvents: number;
  brokenAtEventId?: string | undefined;
  verifiedAt: string;
}

// ============================================================================
// Telemetry Module Types
// ============================================================================

export interface TelemetryMetric {
  name: string;
  value: number;
  unit?: string | undefined;
  tags?: Record<string, string> | undefined;
  timestamp?: string | undefined;
}

export interface HealthReport {
  status: 'HEALTHY' | 'DEGRADED' | 'UNHEALTHY';
  version: string;
  uptimeSeconds: number;
  services: Record<string, { status: 'UP' | 'DEGRADED' | 'DOWN'; latencyMs?: number | undefined }>;
  timestamp: string;
}

// ============================================================================
// Memory Module Types
// ============================================================================

export interface MemoryEntry {
  id: string;
  namespace: string;
  content: string;
  tags: string[];
  integrityHash: string;
  metadata?: Record<string, unknown> | undefined;
  createdAt: string;
  updatedAt: string;
}

export interface MemorySearchResult {
  entry: MemoryEntry;
  score: number;
}

// ============================================================================
// Governance Module Types
// ============================================================================

export interface GovernancePolicy {
  id: string;
  name: string;
  description?: string | undefined;
  rules: string[];
  securityDomain: SecurityClassification;
  enabled: boolean;
  updatedAt: string;
}

export interface PolicyEvaluationResult {
  allowed: boolean;
  matchedPolicyIds: string[];
  reasons: string[];
  evaluatedAt: string;
}

export interface AirgapStatus {
  enabled: boolean;
  securityDomain: SecurityClassification;
  allowedEgressDomains: string[];
  lastVerifiedAt: string;
}

// ============================================================================
// Webhooks Module Types
// ============================================================================

export interface WebhookSubscription {
  id: string;
  url: string;
  events: string[];
  active: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface WebhookDelivery {
  deliveryId: string;
  webhookId: string;
  event: string;
  statusCode: number;
  success: boolean;
  attempt: number;
  timestamp: string;
}

// ============================================================================
// Batch Module Types
// ============================================================================

export type BatchJobStatus = 'VALIDATING' | 'QUEUED' | 'IN_PROGRESS' | 'COMPLETED' | 'FAILED' | 'CANCELLED';

export interface BatchJob {
  id: string;
  type: 'INFER' | 'EMBED' | 'PROVE' | 'SEARCH';
  status: BatchJobStatus;
  totalItems: number;
  completedItems: number;
  failedItems: number;
  createdAt: string;
  completedAt?: string | undefined;
}
