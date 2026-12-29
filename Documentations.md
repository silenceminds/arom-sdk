# `@arom-sys/sdk` (`v2.0.0`) — Complete Technical Documentation

This document covers the architecture, core runtime, security defenses, post-quantum cryptography boundaries, all **23 SDK modules**, React hooks, configuration options, error hierarchy, and build/test workflows for **`@arom-sys/sdk`**.

- **Package**: `@arom-sys/sdk` (`2.0.0`)
- **Default Gateway**: `https://arom.adityaaadi.cv/api`
- **Runtime Dependencies**: `0` (Web Standards only: `fetch`, `AbortController`, `URL`, `SubtleCrypto`, `TextEncoder`/`TextDecoder`)
- **Supported Runtimes**: Node.js `>=22.18.0`, Next.js, Vercel Edge, Cloudflare Workers, modern browsers
- **Ecosystem Note**: **ARKM** is the native `x86_64` operating system kernel (with Linux and Windows NT host bridges). **Edge** is the AI transformer — not a kernel.
- **License**: Apache-2.0 — Copyright © Aditya "Aadi" (AROM).

---

## Table of Contents

1. [Architecture Overview](#1-architecture-overview)
2. [Installation & Exports](#2-installation--exports)
3. [Platform Auto-Detection & Independent Standalone Backend](#3-platform-auto-detection--independent-standalone-backend)
4. [Client Configuration Options](#4-client-configuration-options)
5. [Core Security & Network Hardening](#5-core-security--network-hardening)
6. [Post-Quantum Security: Scope, Boundaries & Integration](#6-post-quantum-security-scope-boundaries--integration)
7. [Resilience Layer: Retries, Circuit Breaker & Rate Limiter](#7-resilience-layer-retries-circuit-breaker--rate-limiter)
8. [Error Hierarchy](#8-error-hierarchy)
9. [Complete Module Reference (23 Modules)](#9-complete-module-reference-23-modules)
10. [React Integration (`@arom-sys/sdk/react`)](#10-react-integration-arom-syssdkreact)
11. [Examples](#11-examples)
12. [Development, Build & Test Scripts](#12-development-build--test-scripts)

---

## 1. Architecture Overview

```text
src/
├── index.ts                 # Main entry: AromClient, createAutoClient(), all modules, core exports
├── react.ts                 # Browser-safe React entry: <AromProvider> & hooks (no apiSecret)
├── types/index.ts           # Strict TypeScript interfaces & options
├── core/
│   ├── version.ts           # Single source of truth (SDK_NAME, SDK_VERSION, SIGNATURE_VERSION)
│   ├── errors.ts            # Typed error algebra, HTTP mapping, retry & circuit classification
│   ├── security.ts          # URL/endpoint validation, SSRF/IP blocking, header guard, HMAC/SHA-256
│   ├── pqc.ts               # PQC algorithm registry, HKDF-SHA512, AES-256-GCM+HMAC-SHA512, hybrid combiner, Merkle, ReplayGuard, policy auditor
│   ├── circuit.ts           # 3-state circuit breaker (CLOSED / OPEN / HALF_OPEN)
│   ├── rate-limiter.ts      # Token-bucket client-side rate limiter
│   ├── validators.ts        # Runtime input validators & query string builder
│   ├── runtime.ts           # Platform auto-detection & zero-dependency standalone backend
│   └── client.ts            # AromBaseClient (signing, bounded reads, redirects, retries, SSE)
└── modules/
    ├── intelligence.ts      # Euler / Quarks / INN / Edge AI transformer inference, SSE, proofs, embeddings
    ├── search.ts            # Vertex Silence Search (VSS)
    ├── network.ts           # Mesh telemetry, nodes, topology, consensus, incidents
    ├── crypto.ts            # Local Web Crypto utilities + remote key lifecycle
    ├── vault.ts             # Secrets CRUD, snapshots, integrity verification
    ├── agents.ts            # Sovereign agents, runs, SSE run streaming
    ├── workflows.ts         # Deterministic DAG workflows
    ├── audit.ts             # Hash-chained audit ledger & exports
    ├── telemetry.ts         # Metrics, heartbeats, health reports
    ├── memory.ts            # Namespaced semantic/verifiable memory
    ├── governance.ts        # Policies, evaluation, airgap status
    ├── webhooks.ts          # HTTPS/SSRF-guarded webhooks & signature verification
    ├── batch.ts             # Bulk job orchestration
    ├── kernel.ts            # ARKM-X, Linux & Windows NT kernel/host integration + SEROW + in-kernel DOCKER CLI
    ├── enclave.ts           # Enclave Ring-3 runtime (Decks, .enc, caps, secret wipe, VFS, netd, compose, cluster)
    ├── signum.ts            # Signum SMPv2 header codec + Layer 21 512-bit keys + tunnel ctl
    ├── docker.ts            # Docker/OCI containers, images, networks, volumes + toEnclaveDeckSpec()
    ├── apps.ts              # Multi-target AROM App Builder (manifest, scaffold, deploy plan, registry)
    ├── anvil.ts             # ANVIL 500-layer AppSec, AnBot, Aegis-Sector MTD, SBOM, WAF, FIM, valves
    ├── apex.ts              # AROM APEX Console (AAC 2.1.0) modes, Viscousity 1, Skills, MCP, memory
    ├── roi.ts               # ROI Terminal GPU BSP-tiling snapshots, themes, alerts, RAMDisk VFS
    ├── valence.ts           # Valence Lang (.vl) scaffold, static analyzer, compile, JIT run, optimizer
    └── quantum.ts           # Quantum & PQC layer module + remote ML-KEM / ML-DSA / SLH-DSA / QRNG endpoints
```

---

## 2. Installation & Exports

```bash
npm install @arom-sys/sdk
# or
pnpm add @arom-sys/sdk
```

Package entry points (`package.json`):

- `@arom-sys/sdk` → ESM (`dist/index.js`, `dist/index.d.ts`) and CJS (`dist/index.cjs`, `dist/index.d.cts`)
- `@arom-sys/sdk/react` → ESM (`dist/react.js`, `dist/react.d.ts`) and CJS (`dist/react.cjs`, `dist/react.d.cts`)

---

## 3. Platform Auto-Detection & Independent Standalone Backend

File: `src/core/runtime.ts`

Calling `createAutoClient(options)` (or `AromClient.auto(options)`) inspects the execution environment and configures the SDK automatically:

| Detected Platform | `signingAlgorithm` | Default Timeout | Notes |
|---|---|---|---|
| `arkm-x` | `hmac-sha512` (`v2-pq`) | `15000ms` | Uses `int 0x80` / ARKM IPC / `ARKM_VM_LOCKED` profile |
| `linux` | `hmac-sha512` (`v2-pq`) | `15000ms` | Uses `syscall` / Unix socket (`/tmp/signum.sock`) / `mlock` / `prctl + seccomp` |
| `windows-nt` | `hmac-sha512` (`v2-pq`) | `15000ms` | Uses Win32 / Named Pipe (`\\.\pipe\signum-ctl`) / `VirtualLock` / Job Object |
| `darwin` | `hmac-sha512` (`v2-pq`) | `15000ms` | Uses BSD/Mach / Unix socket / `mlock` |
| `browser` | `hmac-sha256` (`v2`) | `10000ms` | **Never** auto-loads `apiSecret` from `process.env` |
| `edge` | `hmac-sha256` (`v2`) | `10000ms` | Web Standards fetch/crypto isolate |

### `backendMode`

- `'auto'` *(default)*: uses the remote gateway when `apiKey`, `AROM_API_KEY`, or `baseUrl` is present; otherwise activates the built-in **standalone backend**.
- `'standalone'`: always runs locally/independently without any external server.
- `'gateway'`: always targets the gateway URL; combine with `offlineFallback: true` to fall back to the standalone backend on network failure.

### Endpoints Served by the Standalone Backend

`/health`, `/nodes`, `/v1/kernel/info`, `/v1/kernel/serow`, `/v1/kernel/bridge/{linux|windows-nt|arkm-x}`, `/v1/quantum/attestation`, `/v1/signum/status`, `/v1/enclave/decks` (`GET`), `/v1/docker/ping`, `/v1/anvil/doctor`.

---

## 4. Client Configuration Options

| Option | Type | Default | Description |
|---|---|---|---|
| `apiKey` | `string` | `AROM_API_KEY` | Bearer API key |
| `apiSecret` | `string` | `AROM_API_SECRET` | **Server-side only** HMAC signing secret |
| `baseUrl` | `string` | `https://arom.adityaaadi.cv/api` | Gateway URL (HTTPS enforced except localhost) |
| `signingAlgorithm` | `'hmac-sha256' \| 'hmac-sha512'` | `'hmac-sha256'` (`'hmac-sha512'` on server `createAutoClient`) | Wire signing algorithm (`v2` vs `v2-pq`) |
| `timeoutMs` | `number` | `15000` | Per-request timeout (ms) |
| `maxRetries` | `number` | `2` | Retries for safe transient errors (`0`–`10`) |
| `allowInsecureHttp` | `boolean` | `false` | Permit `http://` for non-localhost dev URLs |
| `allowedHosts` | `string[]` | `undefined` | Optional strict egress host allowlist |
| `redirectPolicy` | `'error' \| 'manual'` | `'error'` | Rejects `3xx` redirects to stop SSRF & credential leaks |
| `maxResponseBytes` | `number` | `16 MiB` | Hard cap on JSON/text responses (error bodies capped at `64 KiB`) |
| `maxSseBufferBytes` | `number` | `1 MiB` | Hard cap on SSE line buffer |
| `allowNonIdempotentRetry` | `boolean` | `false` | Allow retrying `POST`/`PUT`/`PATCH`/`DELETE` on `5xx` without an `Idempotency-Key` |
| `circuitFailureThreshold` | `number` | `5` | Consecutive infrastructure failures before opening circuit |
| `circuitResetTimeoutMs` | `number` | `10000` | Cooldown before `HALF_OPEN` probe |
| `rateLimitPerSecond` | `number` | `undefined` | Optional token-bucket refill rate |
| `rateLimitBurst` | `number` | `ceil(rate)` | Optional token-bucket burst capacity |
| `defaultHeaders` | `Record<string, string>` | `{}` | Default headers (filtered through `isSafeHeaderName()`) |
| `fetch` | `typeof fetch` | `globalThis.fetch` | Custom `fetch` implementation |
| `onRequest` / `onResponse` / `onError` | callbacks | `undefined` | Lifecycle interceptors |

Per-request options (`RequestOptions`): `signal`, `timeoutMs`, `headers`, `idempotencyKey`, `maxRetries`, `skipAuth`.

---

## 5. Core Security & Network Hardening

Files: `src/core/security.ts`, `src/core/client.ts`

1. **Base URL & Endpoint Validation**
   - `validateBaseUrl()` requires `https:` (except `localhost`/`127.0.0.1`/`[::1]` or `allowInsecureHttp: true`), strips trailing slashes, and rejects embedded credentials (`user:pass@`), query strings, and fragments.
   - `normalizeEndpoint()` rejects absolute URLs, scheme-relative URLs (`//evil.com`), backslashes, `..` path traversal, and `\r`/`\n`/`\0`.
2. **SSRF & Reserved-IP Blocking (`assertSafeExternalUrl` / `isPrivateOrReservedHost`)**
   - Enforced on external URLs in `webhooks`, `anvil`, and `apex`.
   - Blocks cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`, `metadata.goog`, `metadata.azure.internal`, `100.100.100.200`), RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64/10`), loopback (`127/8`, `::1`, `localhost`, `*.local`), link-local (`169.254/16`, `fe80::/10`), IPv6 ULA (`fc00::/7`), `::ffff:` mapped IPv4, and obfuscated decimal/hex numeric IPs.
3. **Header Smuggling & Prototype-Pollution Guard (`isSafeHeaderName`)**
   - Blocks `__proto__`, `constructor`, `prototype`, `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `Upgrade`, `TE`, `Trailer`.
   - `sanitizeHeaderValue()` strips CR, LF, and NUL bytes.
4. **Redirect Blocking**
   - Default `redirect: 'error'` and explicit `3xx` rejection with `AromForbiddenError`.
5. **Bounded Reads & SSE Safety**
   - `readResponseTextBounded()` cancels oversized streams immediately.
   - `streamSse()` enforces `maxSseBufferBytes`, flushes trailing UTF-8 bytes (`decoder.decode()`), and cancels unread readers in `finally`.
6. **Fail-Closed Request Signing (`v2` and `v2-pq`)**
   - Signs **every** HTTP method (`GET`, `POST`, `PUT`, `PATCH`, `DELETE`, and streaming calls).
   - Canonical string: `METHOD\nPATH_AND_QUERY\nTIMESTAMP\nNONCE\nBODY_HASH`.
   - Attaches `X-Arom-Timestamp`, `X-Arom-Nonce`, `X-Arom-Body-SHA256` (when body present), `X-Arom-Signature-Version` (`v2` for HMAC-SHA256, `v2-pq` for HMAC-SHA512), and `X-Arom-Signature`.
   - Throws `AromCryptoUnavailableError` if Web Crypto `SubtleCrypto` is unavailable (never silently sends unsigned requests).
7. **Timing-Safe Webhook Verification**
   - `verifyHmacSignature()` checks timestamp replay tolerance (`toleranceMs`, default 5 min) and compares digests with `constantTimeEqual()`.
8. **Client-Side Secret Safety**
   - `apiSecret` is excluded from React's `AromProviderProps` type.
   - `createAutoClient()` refuses to auto-load `apiSecret` from `process.env` in browser environments.

---

## 6. Post-Quantum Security: Scope, Boundaries & Integration

Files: `src/core/pqc.ts`, `src/modules/quantum.ts`

### Important Distinction: Symmetric/Hash Primitives vs. PQ Key Exchange

> **Read this carefully:**  
> **`AES-256-GCM`, `HKDF-SHA512`, and `HMAC-SHA512` are NOT post-quantum key-exchange or signature algorithms.**  
> They are classical symmetric and hash primitives chosen because their larger key/output sizes provide strong **Grover-resistance** margins (e.g., `AES-256` retains ~128-bit effective symmetric security; `SHA-512` retains ~256-bit collision resistance).
>
> **Actual post-quantum protection against Shor's algorithm (asymmetric key exchange and digital signatures) depends on:**
> 1. **Which PQ algorithm supplies the shared secret or signature** (e.g. **FIPS 203 `ML-KEM-768/1024`**, **FIPS 204 `ML-DSA-65/87`**, **FIPS 205 `SLH-DSA`**, or TLS 1.3 hybrid **`X25519MLKEM768`**).
> 2. **How the classical and PQ shared secrets are combined** (e.g. concatenating `classicalSecret || pqSecret` inside `HKDF-SHA512` with explicit salt and domain-separation `info`, so the session key remains secure as long as *at least one* of the two schemes holds).

### What `arom.quantum` Provides Locally (Zero Dependencies)

| Component | Purpose |
|---|---|
| `PQC_ALGORITHMS` | Catalog of NIST FIPS 203 (`ML-KEM`), FIPS 204 (`ML-DSA`), FIPS 205 (`SLH-DSA`), hybrid suites, and Grover-resistant symmetric/hash specs |
| `combineHybridSecrets(classical, pq, salt, context)` | Domain-separated `HKDF-SHA512(classical \|\| pq, salt, "AROM-PQC-HYBRID-v1\|" + context)` combiner |
| `sealPqcEnvelope()` / `openPqcEnvelope()` | Encrypt-then-MAC envelope: `HKDF-SHA512` subkey separation → `AES-256-GCM` AEAD with SHA-512 AAD binding → outer `HMAC-SHA512` MAC + replay window + `zeroizeBytes()` |
| `generateQuantumSafeKey(256\|384\|512)` | CSPRNG symmetric key generation |
| `sha384Hex()`, `sha512Hex()`, `hmacSha512Hex()`, `hkdfSha512()` | Web Crypto Grover-resistant hash/MAC/KDF primitives |
| `computeMerkleRootSha512(leaves)` | Hash-based SHA-512 Merkle tree root |
| `ReplayGuard` | Bounded TTL nonce cache preventing replay attacks |
| `evaluatePqcPolicy(input)` | Flags quantum-vulnerable algorithms (`RSA`, `ECDSA`, `DH`, `X25519`, `Ed25519`, `MD5`, `SHA-1`, `AES-128`, TLS `< 1.3`), computes NIST level & HNDL risk (`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`) |
| `detectPqcCapabilities(provider?)` | Honestly reports Web Crypto availability vs. whether a native PQ provider is registered |

### Plugging In a Real PQ Key-Exchange / Signature Backend (`PqcProvider`)

Because Web Crypto in Node/browsers does not universally expose native `ML-KEM`/`ML-DSA`/`SLH-DSA` yet, the SDK defines a `PqcProvider` interface rather than faking lattice math in JavaScript:

```ts
import { AromClient, type PqcProvider } from '@arom-sys/sdk';

const nativeProvider: PqcProvider = {
  name: 'liboqs-node',
  supportedKems: ['ML-KEM-768', 'ML-KEM-1024', 'X25519MLKEM768'],
  supportedSignatures: ['ML-DSA-65', 'ML-DSA-87'],
  async encapsulate(algorithm, publicKey) { /* call native binding */ },
  async decapsulate(algorithm, ciphertext, secretKey) { /* call native binding */ },
  async sign(algorithm, message, secretKey) { /* call native binding */ },
  async verify(algorithm, message, signature, publicKey) { /* call native binding */ },
};

const arom = new AromClient({ apiKey: process.env.AROM_API_KEY });
arom.quantum.setProvider(nativeProvider);
```

Remote PQ gateway endpoints are also available: `encapsulateRemote()`, `signRemote()`, `verifyRemote()`, `fetchEntropy()`, and `getAttestation()`.

---

## 7. Resilience Layer: Retries, Circuit Breaker & Rate Limiter

- **Smart Retries**:
  - `GET` retries on `429`, `502`, `503`, `504`, timeouts, and network errors with exponential backoff + full jitter (honors `Retry-After`).
  - `POST`/`PUT`/`PATCH`/`DELETE` retry **only** on `429`, when `idempotencyKey` is provided, or when `allowNonIdempotentRetry: true`.
  - Non-retryable `4xx` errors (`400`, `401`, `403`, `404`, `422`) fail immediately.
- **3-State `CircuitBreaker` (`src/core/circuit.ts`)**:
  - Transitions `CLOSED` → `OPEN` → `HALF_OPEN` → `CLOSED`.
  - Limits concurrent probes in `HALF_OPEN` (`halfOpenMaxProbes`, default `1`).
  - `4xx` client errors **do not** trip the circuit breaker.
  - Exposes `getCircuitState()`, `getCircuitStats()`, `resetCircuit()`.
- **`TokenBucketRateLimiter` (`src/core/rate-limiter.ts`)**:
  - Optional client-side rate limiting via `rateLimitPerSecond` and `rateLimitBurst`.

---

## 8. Error Hierarchy

File: `src/core/errors.ts`

All errors extend `AromError` with `code`, `status`, `details`, `requestId`, `retryAfterMs`, and properly preserved prototype chains (`Object.setPrototypeOf(this, new.target.prototype)`):

| Class | Code | Status |
|---|---|---|
| `AromValidationError` | `VALIDATION_FAILED` | `400` |
| `AromAuthError` | `AUTHENTICATION_REQUIRED` | `401` |
| `AromSignatureError` | `INVALID_SIGNATURE` | `401` |
| `AromForbiddenError` | `AIRGAP_RESTRICTION` | `403` |
| `AromNotFoundError` | `RESOURCE_NOT_FOUND` | `404` |
| `AromTimeoutError` | `NETWORK_TIMEOUT` | `408` |
| `AromProofError` | `DETERMINISTIC_PROOF_VIOLATION` | `422` |
| `AromRateLimitError` | `RATE_LIMITED` | `429` |
| `AromCircuitOpenError` | `CIRCUIT_OPEN` | `503` |
| `AromNetworkError` | `NETWORK_ERROR` | `503` |
| `AromCryptoUnavailableError` | `CRYPTO_UNAVAILABLE` | `500` |
| `AromConfigurationError` | `CONFIGURATION_ERROR` | `500` |
| `AromError` (base) | `UPSTREAM_DEGRADED` / mapped | varies |

Use `isAromError(err)` as a type guard.

---

## 9. Complete Module Reference (23 Modules)

| Property | Class | File | Key Methods & Helpers |
|---|---|---|---|
| `arom.intelligence` | `AromIntelligenceModule` | `src/modules/intelligence.ts` | `infer`, `streamInfer`, `streamInferEvents`, `batchInfer`, `verifyProof`, `embed`, `cosineSimilarity`, `listModels`, `getModel`, `countTokens`, `classifySafety` |
| `arom.search` | `AromSearchModule` | `src/modules/search.ts` | `query`, `semanticQuery`, `verifySource`, `suggest`, `getDigest`, `indexDocument`, `deleteDocument`, `getStats` |
| `arom.network` | `AromNetworkModule` | `src/modules/network.ts` | `getNodes`, `getNode`, `ping`, `getTopology`, `getConsensusState`, `getMetrics`, `reportIncident`, `drainNode` |
| `arom.crypto` | `AromCryptoModule` | `src/modules/crypto.ts` | `hashSha256`, `signHmac`, `safeEqual`, `nonce`, `verifyWebhook`, `listKeys`, `rotateKey`, `revokeKey` |
| `arom.vault` | `AromVaultModule` | `src/modules/vault.ts` | `putSecret`, `getSecret`, `deleteSecret`, `listSecrets`, `createSnapshot`, `verifyIntegrity` |
| `arom.agents` | `AromAgentsModule` | `src/modules/agents.ts` | `create`, `get`, `list`, `update`, `delete`, `run`, `streamRun`, `getRun`, `listRuns`, `cancelRun` |
| `arom.workflows` | `AromWorkflowsModule` | `src/modules/workflows.ts` | `create`, `get`, `list`, `validate`, `execute`, `getExecution`, `cancelExecution` |
| `arom.audit` | `AromAuditModule` | `src/modules/audit.ts` | `log`, `query`, `getEvent`, `verifyChain`, `exportBundle` |
| `arom.telemetry` | `AromTelemetryModule` | `src/modules/telemetry.ts` | `recordMetric`, `recordBatch`, `queryMetrics`, `sendHeartbeat`, `getHealth` |
| `arom.memory` | `AromMemoryModule` | `src/modules/memory.ts` | `store`, `retrieve`, `search`, `update`, `delete`, `listNamespaces`, `purgeNamespace` |
| `arom.governance` | `AromGovernanceModule` | `src/modules/governance.ts` | `listPolicies`, `getPolicy`, `createPolicy`, `updatePolicy`, `evaluate`, `getAirgapStatus` |
| `arom.webhooks` | `AromWebhooksModule` | `src/modules/webhooks.ts` | `create`, `get`, `list`, `update`, `delete`, `test`, `listDeliveries`, `verifyEvent` |
| `arom.batch` | `AromBatchModule` | `src/modules/batch.ts` | `create`, `get`, `list`, `cancel`, `getResults` |
| `arom.kernel` | `AromKernelModule` | `src/modules/kernel.ts` | `detectPlatform`, `getPlatformProfile`, `planSerowTopology`, `buildDockerCommand`, `getInfo`, `getAbmStatus`, `getNmpMode`, `getSerowStatus`, `getAegisStatus`, `getAhemEnvelope`, `getFilesystemStatus`, `invokeSyscall`, `sendIpc`, `recvIpc`, `getHostBridgeStatus` |
| `arom.enclave` | `AromEnclaveModule` | `src/modules/enclave.ts` | `buildEnclavefile`, `runDeck`, `listDecks`, `getDeck`, `controlDeck`, `pauseDeck`, `unpauseDeck`, `stopDeck`, `removeDeck`, `getDeckLogs`, `execInDeck`, `grantCapability`, `revokeCapability`, `registerSecret`, `wipeSecrets`, `buildImage`, `verifyImage`, `listImages`, `listVolumes`, `createVolume`, `createVolumeSnapshot`, `listNetworks`, `createNetwork`, `deployStack`, `getClusterStatus` |
| `arom.signum` | `AromSignumModule` | `src/modules/signum.ts` | `generateKey512`, `verifyKey512`, `signAuth512`, `buildLayer21Headers`, `computePaddedLength`, `encodeHeader`, `decodeHeader`, `getStatus`, `listTunnels`, `getRingEntries`, `replayRequest`, `rotateSessionKey`, `sendKillSwitch` |
| `arom.docker` | `AromDockerModule` | `src/modules/docker.ts` | `toEnclaveDeckSpec`, `getInfo`, `ping`, `listContainers`, `getContainer`, `createContainer`, `startContainer`, `stopContainer`, `restartContainer`, `removeContainer`, `getLogs`, `exec`, `listImages`, `pullImage`, `removeImage`, `listNetworks`, `createNetwork`, `listVolumes`, `createVolume` |
| `arom.apps` | `AromAppsModule` | `src/modules/apps.ts` | `createManifest`, `validateManifest`, `scaffold`, `toEnclaveDeckSpec`, `toDockerContainerInput`, `buildDeploymentPlan`, `register`, `get`, `list`, `delete`, `publish`, `deploy`, `getDeployment`, `rollback`, `listReleases` |
| `arom.anvil` | `AromAnvilModule` | `src/modules/anvil.ts` | `auditUrl`, `runSwarmAudit`, `auditRules`, `getAegisStatus`, `rotateAegisPort`, `blockIp`, `generateSbom`, `generateWafConfig`, `verifyFim`, `verifyAuditLedger`, `getDoctorReport`, `setValveMode`, `emergencyFreeze` |
| `arom.apex` | `AromApexModule` | `src/modules/apex.ts` | `buildSkillMarkdown`, `listModes`, `runAgent`, `streamAgent`, `getFleetStatus`, `getViscousityStatus`, `startViscousity`, `stopViscousity`, `searchSkills`, `listMcpServers`, `registerMcpServer`, `callMcpTool`, `readMemory`, `getUsageStats` |
| `arom.roi` | `AromRoiModule` | `src/modules/roi.ts` | `createDefaultTheme`, `createBspSplit`, `executeCommand`, `getSnapshot`, `setTheme`, `setAlertPatterns`, `pushTelemetrySample`, `readRamDisk`, `writeRamDisk` |
| `arom.valence` | `AromValenceModule` | `src/modules/valence.ts` | `analyze`, `scaffold`, `compile`, `run`, `optimize`, `runRegressionSuite` |
| `arom.quantum` | `AromQuantumModule` | `src/modules/quantum.ts` | `setProvider`, `getAlgorithms`, `getCapabilities`, `generateKey`, `sha384`, `sha512`, `hmacSha512`, `hkdfSha512`, `combineHybridSecrets`, `sealEnvelope`, `openEnvelope`, `merkleRootSha512`, `auditPolicy`, `zeroize`, `replayGuard`, `encapsulateRemote`, `signRemote`, `verifyRemote`, `fetchEntropy`, `getAttestation` |

---

## 10. React Integration (`@arom-sys/sdk/react`)

File: `src/react.ts`

- `<AromProvider>`: accepts `Omit<AromClientOptions, 'apiSecret'>` so signing secrets cannot be passed into client bundles. Memoizes the client instance cleanly across all option props.
- `useArom()`: returns the active `AromClient` instance.
- `useAromSearch()`: `{ data, error, loading, search }`.
- `useAromInference()`: `{ data, error, loading, infer }`.
- `useAromNodes()`: `{ data, error, loading, refresh }`.
- `useAromHealth()`: `{ data, error, loading, check }`.

---

## 11. Examples

Run the bundled runnable showcase directly after building:

```bash
node test.js
# Optional live gateway check:
AROM_LIVE_TEST=1 node test.js
```

### Multi-Target App Creation

```ts
import { AromClient } from '@arom-sys/sdk';

const arom = new AromClient({ apiKey: process.env.AROM_API_KEY });

const manifest = arom.apps.createManifest({
  id: 'my-arom-app',
  name: 'My AROM App',
  version: '1.0.0',
  entry: 'dist/index.js',
  targets: ['enclave-deck', 'docker-container', 'valence-vl', 'apex-extension', 'signum-web'],
  ports: [{ host: 8080, internal: 3000 }],
  signum: { enabled: true, requireKey512: true },
});

const files = arom.apps.scaffold(manifest);
const plan = arom.apps.buildDeploymentPlan(manifest);
```

### Hybrid Secret Combination (with a Native PQ Provider)

```ts
import { combineHybridSecrets, zeroizeBytes } from '@arom-sys/sdk';

// classicalSecret from X25519/ECDH, pqSecret from ML-KEM-768/1024 via your PqcProvider
const salt = crypto.getRandomValues(new Uint8Array(32));
const sessionKey = await combineHybridSecrets(classicalSecret, pqSecret, salt, 'arom-session-v1');

// Always wipe raw secrets after deriving session keys
zeroizeBytes(classicalSecret);
zeroizeBytes(pqSecret);
```

---

## 12. Development, Build & Test Scripts

```bash
npm run typecheck   # Strict TypeScript checking (tsc --noEmit)
npm run build       # Builds ESM, CJS, and .d.ts/.d.cts via tsup v9
npm test            # Runs node --test test/sdk.test.mjs (29/29 tests passing)
npm run clean       # Cross-platform removal of dist/
```

---

*Apache-2.0 — Copyright © Aditya "Aadi" (AROM).*
