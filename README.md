# @arom-sys/sdk (`v2.0.0`)

**The official, strictly-typed, zero-dependency sovereign client SDK for the AROM Ecosystem.**  
Built for **Next.js**, **Vercel Edge**, **Cloudflare Workers**, and **Node.js (`>=22.18.0`)**.

[![Version](https://img.shields.io/badge/version-2.0.0-blue)](https://www.npmjs.com/package/@arom-sys/sdk)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](https://github.com/silenceminds/arom-sdk)
[![Dependencies](https://img.shields.io/badge/runtime%20deps-0-brightgreen)](#)
[![GitHub Repository](https://img.shields.io/badge/github-silenceminds%2Farom--sdk-blue?logo=github)](https://github.com/silenceminds/arom-sdk)

---

## What Does `@arom-sys/sdk` Do?

`@arom-sys/sdk` is the unified, zero-dependency TypeScript/JavaScript SDK for building, securing, and running software across the **AROM Sovereign AI & ARKM Kernel Ecosystem** — where **ARKM** is the native `x86_64` operating system kernel (with Linux and Windows NT host bridges) and **Edge** is the AI transformer.

Instead of writing raw `fetch` calls, signing logic, retry loops, platform adapters, and ad-hoc error parsing in every app, this SDK gives you a single hardened client (`AromClient` or zero-config `createAutoClient()`) with **23 modules** that handle:

- **Auto-detecting platform & independent standalone backend** (`createAutoClient()`) — detects `arkm-x`, `linux`, `windows-nt`, `darwin`, `browser`, or `edge`, configures optimal signing/timeout defaults, and can run completely independently with an offline standalone backend (`offlineFallback: true`)
- **App creation & multi-target deployment (`apps`)** — create manifests, validate, scaffold (`arom.app.json`, `Enclavefile`, `Dockerfile`, `main.vl`, `SKILL.md`, `src/index.ts`), and deploy apps directly onto the AROM ecosystem
- **Direct ARKM Kernel, Linux & Windows NT integration (`kernel`)** — `int $0x80` syscall ABI, `SEROW` core-role planning (up to 64 cores), `ABM` UEFI A/B boot status, `LUNA FS` / `EFILE`, `Aegis`, `AHEM`, IPC, and in-kernel `DOCKER` CLI command builder
- **Container & isolation runtimes (`enclave`, `docker`)** — Enclave Ring-3 Decks (`.enc` archives, capabilities, volatile secret wiping, VFS snapshots, virtual networks, compose, cluster) and Docker/OCI containers with one-call `toEnclaveDeckSpec()` conversion
- **Encrypted tunneling & security tooling (`signum`, `anvil`)** — Signum **SMPv2** 32-byte wire header codec + **Layer 21** 512-bit keys (`X-Signum-Key-512` / `X-Signum-Auth-512`) + `0x0A KILL_SWITCH`, and ANVIL 500-layer security (AnBot audits, Aegis-Sector MTD, CycloneDX SBOM, WAF, FIM, valves, emergency freeze)
- **Quantum & Post-Quantum security layer (`quantum`)** — `HKDF-SHA512` + `AES-256-GCM` + `HMAC-SHA512` Encrypt-then-MAC envelopes, hybrid classical+PQ secret combiner, SHA-512 Merkle trees, `ReplayGuard`, buffer zeroization, NIST FIPS 203/204/205 policy & HNDL risk auditing, opt-in `v2-pq` `HMAC-SHA512` wire signing, and pluggable `PqcProvider` support
- **Developer ecosystem tools (`apex`, `roi`, `valence`)** — AROM APEX Console (AAC 2.1.0) agent modes, Viscousity 1 controls, Skills (`SKILL.md`), and MCP connectors; ROI Terminal GPU BSP-tiling snapshots, themes, and RAMDisk VFS; Valence Lang (`.vl`) scaffolding, static analysis, compilation, and JIT execution
- **Sovereign AI, search, orchestration & governance (`intelligence`, `search`, `network`, `agents`, `workflows`, `memory`, `vault`, `audit`, `telemetry`, `governance`, `webhooks`, `batch`, `crypto`)** — Euler / Quarks / INN / Edge AI transformer inference & SSE streaming, deterministic proofs, Vertex Silence Search (VSS), mesh telemetry, agents, DAG workflows, verifiable memory, vault secrets, hash-chained audit logs, and HTTPS-enforced webhooks
- **Browser-safe React integration (`@arom-sys/sdk/react`)** — `<AromProvider>` (with `apiSecret` excluded from client props) and hooks (`useArom`, `useAromSearch`, `useAromInference`, `useAromNodes`, `useAromHealth`)

---

## What's New in `v2.0.0`

`v2.0.0` expands the SDK from **3 modules** to **23 modules**, adds the **Quantum & Post-Quantum Security Layer** (`quantum` + `core/pqc.ts` with opt-in `v2-pq` `HMAC-SHA512` wire signing), the **AROM App Builder** (`apps`), plus direct **ARKM-X / Linux / Windows NT**, **Enclave**, **Signum (SMPv2 + Layer 21)**, **Docker**, **ANVIL (500-layer security)**, **APEX Console (AAC 2.1.0)**, **ROI Terminal**, and **Valence Lang (`.vl`)** support, hardens the transport and cryptography layers, adds React hooks, updates dev dependencies, and introduces an automated test suite.

### New & Expanded Modules

| Module | Status | Capabilities |
|---|---|---|
| `intelligence` | Expanded | `infer()`, `streamInfer()`, `streamInferEvents()` (parsed SSE), `batchInfer()`, `verifyProof()`, `embed()`, `cosineSimilarity()`, `listModels()`, `getModel()`, `countTokens()`, `classifySafety()` |
| `search` | Expanded | `query()`, `semanticQuery()`, `verifySource()`, `suggest()`, `getDigest()`, `indexDocument()`, `deleteDocument()`, `getStats()` |
| `network` | Expanded | `getNodes()`, `getNode()`, `ping()`, `getTopology()`, `getConsensusState()`, `getMetrics()`, `reportIncident()`, `drainNode()` |
| `crypto` | **New** | Local `hashSha256()`, `signHmac()`, `safeEqual()`, `nonce()`, `verifyWebhook()`, plus remote `listKeys()`, `rotateKey()`, `revokeKey()` |
| `vault` | **New** | `putSecret()`, `getSecret()`, `deleteSecret()`, `listSecrets()`, `createSnapshot()`, `verifyIntegrity()` |
| `agents` | **New** | `create()`, `get()`, `list()`, `update()`, `delete()`, `run()`, `streamRun()`, `getRun()`, `listRuns()`, `cancelRun()` |
| `workflows` | **New** | `create()`, `get()`, `list()`, `validate()`, `execute()`, `getExecution()`, `cancelExecution()` |
| `audit` | **New** | `log()`, `query()`, `getEvent()`, `verifyChain()`, `exportBundle()` |
| `telemetry` | **New** | `recordMetric()`, `recordBatch()`, `queryMetrics()`, `sendHeartbeat()`, `getHealth()` |
| `memory` | **New** | `store()`, `retrieve()`, `search()`, `update()`, `delete()`, `listNamespaces()`, `purgeNamespace()` |
| `governance` | **New** | `listPolicies()`, `getPolicy()`, `createPolicy()`, `updatePolicy()`, `evaluate()`, `getAirgapStatus()` |
| `webhooks` | **New** | `create()`, `get()`, `list()`, `update()`, `delete()`, `test()`, `listDeliveries()`, `verifyEvent()` |
| `batch` | **New** | `create()`, `get()`, `list()`, `cancel()`, `getResults()` |
| `kernel` | **New** | Direct **ARKM-X**, **Linux**, and **Windows NT** integration: `detectPlatform()`, `getPlatformProfile()`, `planSerowTopology()`, `getInfo()`, `getAbmStatus()`, `getNmpMode()`, `getSerowStatus()`, `getAegisStatus()`, `getAhemEnvelope()`, `getFilesystemStatus()`, `invokeSyscall()`, `sendIpc()`, `recvIpc()`, `getHostBridgeStatus()` |
| `enclave` | **New** | Direct **Enclave** Ring-3 runtime (`enclave-ctld`, `enclave-vfs`, `enclave-netd`, `enclave-builder`, `enclave-shim`): Decks CRUD/pause/unpause/stop/logs/exec, capabilities, volatile secret wipe, `.enc` image build/verify, volumes/snapshots, virtual networks, compose, cluster, `buildEnclavefile()` |
| `signum` | **New** | Direct **Signum** (`signum-edge`, `signum-agent`, `signum-ctl`): pure-TS **SMPv2** 32-byte header encoder/decoder, 256-byte bucket padding, **Layer 21** 512-bit key generation/verification & `HMAC-SHA512` (`X-Signum-Auth-512`) signing, tunnel status, ring-buffer replay, key rotation, `0x0A KILL_SWITCH` |
| `docker` | **New** | Direct **Docker / OCI** container, image, network, and volume management plus `toEnclaveDeckSpec()` least-privilege converter |
| `apps` | **New** | Build, validate, scaffold, publish, and deploy apps across the AROM ecosystem (`arkm-elf`, `enclave-deck`, `docker-container`, `valence-vl`, `signum-web`, `apex-extension`, `edge-web`) |
| `anvil` | **New** | Direct **ANVIL** 500-layer security platform: AnBot URL/swarm audits, rule catalog audits, Aegis-Sector MTD port rotation/IP drop map, CycloneDX SBOM, WAF configs, FIM, audit ledger verification, Doctor report, valves & emergency freeze |
| `apex` | **New** | Direct **AROM APEX Console (AAC 2.1.0)**: agent modes (`build`/`cyber`/`freehand`/`vibe`/`plan`/`debug`/`ask`), Viscousity 1 EC2 studio controls, 512-slot fleet, Skills (`SKILL.md` builder/search), MCP connectors, `.apex-memory`, usage stats |
| `roi` | **New** | Direct **ROI Terminal**: GPU BSP-tiling snapshots, theme presets, alert patterns, telemetry samples, command execution, RAMDisk VFS read/write |
| `valence` | **New** | Direct **Valence Lang (`.vl`)**: source analyzer, brace/indent program scaffolding, 16/32/64-bit compile, JIT/interpreter run, optimizer, regression suite |
| `quantum` | **New** | **Quantum & Post-Quantum Security Layer**: `HKDF-SHA512`, `AES-256-GCM` + `HMAC-SHA512` Encrypt-then-MAC envelopes, hybrid classical+PQ secret combiner, SHA-512 Merkle tree, `ReplayGuard`, buffer zeroization, NIST FIPS 203/204/205 policy & HNDL risk auditor, pluggable `PqcProvider` (for `liboqs`/OpenSSL 3.5+/HSM), plus remote ML-KEM / ML-DSA / SLH-DSA / QRNG endpoints |

### New Core Utilities & React Hooks

- **3-state `CircuitBreaker`** (`CLOSED` → `OPEN` → `HALF_OPEN`) with configurable `failureThreshold`, `resetTimeoutMs`, `halfOpenMaxProbes`, `onStateChange`, `getState()`, `getStats()`, and `reset()`.
- **`TokenBucketRateLimiter`** for optional client-side burst/refill rate limiting (`rateLimitPerSecond`, `rateLimitBurst`).
- **Typed Error Hierarchy**: `AromError`, `AromAuthError`, `AromSignatureError`, `AromForbiddenError`, `AromNotFoundError`, `AromValidationError`, `AromRateLimitError`, `AromTimeoutError`, `AromNetworkError`, `AromProofError`, `AromCircuitOpenError`, `AromCryptoUnavailableError`, `AromConfigurationError`, plus `isAromError()`.
- **Interceptors & Custom `fetch`**: `onRequest`, `onResponse`, `onError`, and `fetch` injection for logging, metrics, and testing.
- **Per-Request Options**: `signal`, `timeoutMs`, `headers`, `idempotencyKey`, `maxRetries`, `skipAuth`.
- **New React Hooks** (`@arom-sys/sdk/react`): `useArom()`, `useAromSearch()`, `useAromInference()`, `useAromNodes()`, `useAromHealth()`.
- **Automated Test Suite**: `npm test` runs `node --test test/sdk.test.mjs` with zero extra test dependencies.

### Dependency & Build Updates

- `@types/node`: `^26.6.5` → `^26.6.12`
- `@types/react`: `^19.3.0` → `^19.3.4`
- `tsup`: `^8.5.1` → `^9.0.0`
- `typescript`: `^5.9.3` (kept on 5.x for bundler/DTS compatibility)
- Cross-platform `clean` script replacing POSIX `rm -rf dist`
- Centralized `SDK_VERSION` constant (`2.0.0`) so `X-Arom-Client` always matches `package.json`

---

## Security Fixes & Hardening in `v2.0.0`

| Area | Issue in `v1.0.2` | Fix / Addition in `v2.0.0` |
|---|---|---|
| **URL & Trailing Slash Sanitization** | Escaped regex `/\/+\$/` failed to strip trailing slashes from `baseUrl` | Proper `validateBaseUrl()` using `new URL()` and `/\/+$/` |
| **Endpoint Interpolation** | Escaped template literal `` `/\${endpoint}` `` produced literal `/${endpoint}` paths | Replaced with `normalizeEndpoint()` |
| **HTTPS, SSRF & Traversal** | No scheme validation, credential stripping, or path traversal checks | Enforces `https:` (`localhost`/`127.0.0.1`/`[::1]` allowed for dev; override with `allowInsecureHttp: true`). Rejects embedded credentials, query/hash in `baseUrl`, absolute/scheme-relative endpoints (`://`, `//`), `..`, `\`, and `\r\n\0` |
| **HMAC-SHA256 Signing Coverage** | Skipped signing on `GET`, `DELETE`, empty bodies, and **all streaming calls**; bound only to `timestamp.body` | **v2 Canonical Signing** on **every** HTTP method including streams: `METHOD\nPATH\nTIMESTAMP\nNONCE\nSHA256(BODY)` with `X-Arom-Signature-Version: v2` and CSPRNG `X-Arom-Nonce` |
| **Fail-Open Crypto** | Returned `''` silently if `globalThis.crypto.subtle` was unavailable | **Fail-closed**: throws `AromCryptoUnavailableError` instead of sending unsigned requests |
| **Webhook Verification** | No helper for incoming signature checks | Added timing-safe `constantTimeEqual()` and `verifyHmacSignature()` with replay-window tolerance (`toleranceMs`, default 5 min) |
| **Browser Secret Exposure** | `<AromProvider>` accepted `apiSecret` in client-side React props | Removed `apiSecret` from `AromProviderProps` type so server signing secrets are never encouraged in browser bundles |
| **Header Injection** | Raw header values forwarded unsanitized | `sanitizeHeaderValue()` strips CR, LF, and NUL bytes |
| **Smart Retries & Circuit Breaker** | Retried non-retryable `4xx` responses; circuit breaker tripped on `4xx` and threw plain `Error` | Retries only `429`, `502`, `503`, `504`, timeouts, and network errors with full jitter and `Retry-After`. `4xx` errors never trip the breaker; open breaker throws `AromCircuitOpenError` |
| **Stream Safety** | No timeout/abort, no trailing UTF-8 flush, potential dangling readers | Added `AbortSignal` + timeout composition, final `decoder.decode()` flush, and `reader.cancel()` in `finally` |
| **Input & Error Safety** | No runtime input validation; unchecked `rawError` JSON shape; incomplete subclass prototypes | Added runtime validators returning rejected Promises, safe error-body parsing in `mapHttpError()`, and `Object.setPrototypeOf(this, new.target.prototype)` |

> **Security Note:** Never expose `apiSecret` in client-side React/Next.js code (`NEXT_PUBLIC_*`). Keep `apiSecret` strictly on the server (API routes, Server Actions, Edge Functions, or Node.js services).

> **Post-Quantum Cryptography (PQC) Clarification:** `AES-256-GCM`, `HKDF-SHA512`, and `HMAC-SHA512` are **Grover-resistant symmetric and hash primitives** — they are **not** post-quantum key-exchange or signature algorithms on their own. Actual post-quantum key-exchange/signature security depends on which PQ algorithm supplies the shared secret or signature (e.g. **FIPS 203 `ML-KEM`**, **FIPS 204 `ML-DSA`**, **FIPS 205 `SLH-DSA`**, or TLS 1.3 hybrid **`X25519MLKEM768`**) and how it is combined with a classical secret. Plug in a native PQ backend via `arom.quantum.setProvider(...)` (e.g. OpenSSL 3.5+, `liboqs`, or HSM) or use remote gateway PQ endpoints. See [Documentations.md](./Documentations.md) for the full technical reference.

---

## Installation

```bash
npm install @arom-sys/sdk
# or
pnpm add @arom-sys/sdk
# or
yarn add @arom-sys/sdk
```

Requires **Node.js `>=22.18.0`** (or any Web Standard edge runtime with `fetch` and `SubtleCrypto`).

---

## Quick Start

### Zero-Config Auto-Setup & Independent Standalone Backend

If you call `createAutoClient()` (or `AromClient.auto()`), the SDK detects the platform (`arkm-x`, `linux`, `windows-nt`, `darwin`, `browser`, or `edge`), picks the best signing/timeout/security defaults, and automatically runs with either the gateway or its built-in **independent standalone backend** (no external server required):

```ts
import { createAutoClient } from '@arom-sys/sdk';

// Auto-detects platform; runs standalone if no apiKey/baseUrl is configured
const arom = createAutoClient({ offlineFallback: true });

console.log(arom.runtimePlan); // platform, mode ('gateway' | 'standalone'), signingAlgorithm, notes
const health = await arom.telemetry.getHealth();
const info = await arom.kernel.getInfo();
const attestation = await arom.quantum.getAttestation();
```

### Server-Side (Node.js / API Routes / Edge)

```ts
import { AromClient } from '@arom-sys/sdk';

const arom = new AromClient({
  apiKey: process.env.AROM_API_KEY,
  apiSecret: process.env.AROM_API_SECRET, // Server-side only!
  signingAlgorithm: 'hmac-sha512',        // Grover-resistant v2-pq wire signing
  timeoutMs: 15_000,
  maxRetries: 2,
  circuitFailureThreshold: 5,
  circuitResetTimeoutMs: 10_000,
  rateLimitPerSecond: 20,
  rateLimitBurst: 40,
});

// 1. Create & scaffold an app for the entire AROM ecosystem
const manifest = arom.apps.createManifest({
  id: 'my-arom-app',
  name: 'My AROM App',
  version: '1.0.0',
  entry: 'dist/index.js',
  targets: ['enclave-deck', 'docker-container', 'valence-vl', 'apex-extension', 'signum-web'],
  ports: [{ host: 8080, internal: 3000 }],
  signum: { enabled: true, requireKey512: true },
});
const files = arom.apps.scaffold(manifest); // arom.app.json, Enclavefile, Dockerfile, main.vl, SKILL.md, src/index.ts

// 2. ARKM-X / Linux / Windows NT kernel profile + SEROW + in-kernel Docker CLI
const profile = arom.kernel.getPlatformProfile();
const serow = arom.kernel.planSerowTopology(8);
const dockerCmd = arom.kernel.buildDockerCommand('ps', ['-a']);

// 3. Docker -> least-privilege Enclave Deck conversion
const deckSpec = arom.docker.toEnclaveDeckSpec({
  name: 'edge-api',
  image: 'registry.arom.local/edge-api:1.0.0',
  memoryBytes: 64 * 1024 * 1024,
  ports: [{ host: 8443, container: 3000 }],
});

// 4. Signum SMPv2 header + Layer 21 512-bit key
const header = arom.signum.encodeHeader({ opcode: 0x05, streamId: 1, sequence: 1n, actualLen: 300 });
const key512 = arom.signum.generateKey512();

// 5. Quantum / Post-Quantum envelope encryption & NIST policy audit
const masterKey = arom.quantum.generateKey(512);
const env = await arom.quantum.sealEnvelope({ plaintext: 'secret', masterKeyHex: masterKey, aadContext: 'prod' });
const plaintext = await arom.quantum.openEnvelope({ envelope: env, masterKeyHex: masterKey, aadContext: 'prod' });
const audit = arom.quantum.auditPolicy({
  tlsVersion: 'TLS 1.3',
  kem: 'X25519MLKEM768',
  signature: 'ML-DSA-65',
  symmetric: 'AES-256-GCM',
  hash: 'SHA-512',
});

// 6. Valence Lang (.vl), APEX Console & ROI Terminal helpers
const vlCode = arom.valence.scaffold({ name: 'demo', targetBits: 64, includeTensorExample: true });
const vlInfo = arom.valence.analyze(vlCode);
const skillMd = arom.apex.buildSkillMarkdown({ name: 'helper', description: 'AROM helper', instructions: 'Use AromClient.' });
const roiSplit = arom.roi.createBspSplit(0, 1, true, 0.6);

// 7. Gateway calls (VSS search, AI inference, SSE streaming, ANVIL scan)
const searchRes = await arom.search.query('Euler Microkernel Determinism');
for await (const event of arom.intelligence.streamInferEvents('Summarize IPC invariants')) {
  process.stdout.write(event.data);
}
```

### Next.js / React (Browser-Safe)

Wrap your client tree with `<AromProvider>` (notice: no `apiSecret`):

```tsx
// app/layout.tsx
import { AromProvider } from '@arom-sys/sdk/react';

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <AromProvider apiKey={process.env.NEXT_PUBLIC_AROM_KEY} maxRetries={3}>
      <html lang="en">
        <body>{children}</body>
      </html>
    </AromProvider>
  );
}
```

Consume hooks inside client components:

```tsx
// components/SearchWidget.tsx
'use client';
import { useAromSearch } from '@arom-sys/sdk/react';

export function SearchWidget() {
  const { data, loading, error, search } = useAromSearch();

  return (
    <div>
      <button disabled={loading} onClick={() => search('Euler Microkernel Determinism')}>
        {loading ? 'Searching...' : 'Secure Search'}
      </button>
      {error && <p>{error.message}</p>}
      {data && <pre>{JSON.stringify(data.results, null, 2)}</pre>}
    </div>
  );
}
```

Available React hooks: `useArom()`, `useAromSearch()`, `useAromInference()`, `useAromNodes()`, `useAromHealth()`.

### Incoming Webhook Verification

```ts
import { AromClient } from '@arom-sys/sdk';

const arom = new AromClient({ apiSecret: process.env.AROM_API_SECRET });

const isValid = await arom.webhooks.verifyEvent(
  rawBody,
  request.headers.get('x-arom-timestamp') ?? '',
  request.headers.get('x-arom-signature') ?? '',
  300_000, // 5-minute replay tolerance
);

if (!isValid) {
  return new Response('Invalid signature', { status: 401 });
}
```

### Error Handling

```ts
import {
  AromAuthError,
  AromCircuitOpenError,
  AromRateLimitError,
  AromTimeoutError,
  isAromError,
} from '@arom-sys/sdk';

try {
  await arom.vault.getSecret('edge-token');
} catch (err) {
  if (err instanceof AromRateLimitError) {
    console.warn(`Rate limited. Retry after ${err.retryAfterMs}ms`);
  } else if (err instanceof AromCircuitOpenError) {
    console.warn(`Circuit open. Retry after ${err.retryAfterMs}ms`);
  } else if (err instanceof AromAuthError) {
    console.error('Missing or invalid API key');
  } else if (err instanceof AromTimeoutError) {
    console.error('Gateway timed out');
  } else if (isAromError(err)) {
    console.error(`[${err.code}] HTTP ${err.status}: ${err.message}`);
  } else {
    throw err;
  }
}
```

---

## Configuration Options

| Option | Default | Description |
|---|---|---|
| `apiKey` | `AROM_API_KEY` | Bearer API key |
| `apiSecret` | `AROM_API_SECRET` | Server-side HMAC-SHA256 signing secret |
| `baseUrl` | `https://arom.adityaaadi.cv/api` | Gateway URL (HTTPS enforced except localhost) |
| `timeoutMs` | `15000` | Per-request timeout in milliseconds |
| `maxRetries` | `2` | Retries for transient errors (`0`–`10`) |
| `allowInsecureHttp` | `false` | Allow `http://` for non-localhost dev URLs |
| `circuitFailureThreshold` | `5` | Consecutive infrastructure failures before opening circuit |
| `circuitResetTimeoutMs` | `10000` | Cooldown before `HALF_OPEN` probe |
| `rateLimitPerSecond` | `undefined` | Optional client-side token-bucket refill rate |
| `rateLimitBurst` | `ceil(rate)` | Optional token-bucket burst capacity |
| `defaultHeaders` | `{}` | Default headers attached to every request |
| `fetch` | `globalThis.fetch` | Custom `fetch` implementation |
| `onRequest` / `onResponse` / `onError` | `undefined` | Lifecycle interceptors |

---

## Scripts

```bash
npm run typecheck   # Strict TypeScript check (tsc --noEmit)
npm run build       # Build ESM, CJS, and .d.ts/.d.cts bundles via tsup v9
npm test            # Run node:test suite (test/sdk.test.mjs)
npm run clean       # Cross-platform removal of dist/
```

---

## License

Apache-2.0 — Copyright © Aditya "Aadi" (AROM).
