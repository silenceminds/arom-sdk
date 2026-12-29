import type { AromClientOptions } from '../types/index.js';
import {
  computeSerowCorePlan,
  detectHostPlatform,
  getPlatformProfile,
  type HostPlatformId,
  type PlatformProfile,
} from '../modules/kernel.js';
import { PQC_ALGORITHMS } from './pqc.js';
import { SDK_VERSION } from './version.js';

export type RuntimeEnvironment = HostPlatformId | 'browser';

export type BackendMode = 'gateway' | 'standalone' | 'auto';

export interface AutoBackendPlan {
  platform: RuntimeEnvironment;
  profile: PlatformProfile;
  mode: 'gateway' | 'standalone';
  baseUrl: string;
  signingAlgorithm: 'hmac-sha256' | 'hmac-sha512';
  timeoutMs: number;
  maxRetries: number;
  circuitFailureThreshold: number;
  circuitResetTimeoutMs: number;
  capabilities: {
    hasFetch: boolean;
    hasSubtleCrypto: boolean;
    hasRandomValues: boolean;
    hasAbortController: boolean;
    isBrowser: boolean;
    isServer: boolean;
  };
  notes: string[];
}

export interface AutoSetupOptions extends AromClientOptions {
  /**
   * `'gateway'` talks directly to the AROM API.
   * `'standalone'` runs fully independently using the built-in local backend adapter.
   * `'auto'` uses the gateway when an `apiKey` or `baseUrl` is configured, otherwise switches to `'standalone'`.
   */
  backendMode?: BackendMode | undefined;
  /** Automatically fall back to the local standalone backend if the gateway throws a network error. */
  offlineFallback?: boolean | undefined;
}

const DEFAULT_GATEWAY_URL = 'https://arom.adityaaadi.cv/api';

function isBrowserLike(): boolean {
  const g = globalThis as { window?: unknown; document?: unknown };
  return typeof g.window !== 'undefined' && typeof g.document !== 'undefined';
}

function readEnv(key: string): string | undefined {
  const g = globalThis as { process?: { env?: Record<string, string | undefined> } };
  return g.process?.env?.[key];
}

/** Detects the exact execution environment including browser vs edge vs OS kernel. */
export function detectRuntimeEnvironment(): RuntimeEnvironment {
  if (isBrowserLike()) return 'browser';
  return detectHostPlatform();
}

/**
 * Inspects the current platform and produces an optimal, self-configured backend plan.
 */
export function buildAutoBackendPlan(options: AutoSetupOptions = {}): AutoBackendPlan {
  const platform = detectRuntimeEnvironment();
  const isBrowser = platform === 'browser';
  const isServer = platform === 'arkm-x' || platform === 'linux' || platform === 'windows-nt' || platform === 'darwin';
  const profilePlatform: HostPlatformId = isBrowser ? 'edge' : platform;
  const profile = getPlatformProfile(profilePlatform);

  const hasFetch = typeof globalThis.fetch === 'function';
  const hasSubtleCrypto = Boolean(globalThis.crypto?.subtle);
  const hasRandomValues = Boolean(globalThis.crypto?.getRandomValues);
  const hasAbortController = typeof globalThis.AbortController === 'function';

  const envKey = isBrowser ? undefined : readEnv('AROM_API_KEY');
  const hasAuthOrExplicitUrl = Boolean(options.apiKey ?? envKey ?? options.baseUrl);
  const requestedMode: BackendMode = options.backendMode ?? 'auto';
  const mode: 'gateway' | 'standalone' =
    requestedMode === 'standalone'
      ? 'standalone'
      : requestedMode === 'gateway'
        ? 'gateway'
        : hasAuthOrExplicitUrl && hasFetch
          ? 'gateway'
          : 'standalone';

  const baseUrl =
    options.baseUrl ??
    (isBrowser ? undefined : readEnv('AROM_BASE_URL')) ??
    DEFAULT_GATEWAY_URL;

  const signingAlgorithm: 'hmac-sha256' | 'hmac-sha512' =
    options.signingAlgorithm ?? (isServer ? 'hmac-sha512' : 'hmac-sha256');

  const notes: string[] = [
    `Detected platform: ${platform} (${profile.syscallMechanism})`,
    `Selected backend mode: ${mode}`,
    `Signing algorithm: ${signingAlgorithm}`,
  ];
  if (isBrowser) {
    notes.push('Browser environment detected: server-side apiSecret auto-loading disabled.');
  }
  if (mode === 'standalone') {
    notes.push('Independent standalone backend active: serving health, topology, kernel, and PQC endpoints locally.');
  }

  return {
    platform,
    profile,
    mode,
    baseUrl,
    signingAlgorithm,
    timeoutMs: options.timeoutMs ?? (isServer ? 15_000 : 10_000),
    maxRetries: options.maxRetries ?? (mode === 'standalone' ? 0 : 2),
    circuitFailureThreshold: options.circuitFailureThreshold ?? 5,
    circuitResetTimeoutMs: options.circuitResetTimeoutMs ?? 10_000,
    capabilities: {
      hasFetch,
      hasSubtleCrypto,
      hasRandomValues,
      hasAbortController,
      isBrowser,
      isServer,
    },
    notes,
  };
}

function makeJsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', 'x-arom-backend': 'standalone' },
  });
}

/**
 * Zero-dependency standalone local backend adapter so the SDK works completely independently
 * on any platform (ARKM-X, Linux, Windows NT, macOS, Browser, Edge) without an external server.
 */
export function createStandaloneFetch(plan: AutoBackendPlan): typeof globalThis.fetch {
  const startedAt = Date.now();
  const coreCount = (() => {
    const g = globalThis as { navigator?: { hardwareConcurrency?: number } };
    return Math.max(1, Math.min(64, g.navigator?.hardwareConcurrency ?? 4));
  })();

  const handleStandalone = (urlStr: string, method: string): Response => {
    let pathname = '/';
    try {
      pathname = new URL(urlStr).pathname;
    } catch {
      pathname = urlStr;
    }
    const cleanPath = pathname.replace(/^\/api(?=\/|$)/, '') || '/';

    if (cleanPath === '/health') {
      return makeJsonResponse({
        status: 'HEALTHY',
        version: SDK_VERSION,
        mode: 'standalone',
        platform: plan.platform,
        uptimeSeconds: Math.floor((Date.now() - startedAt) / 1000),
        services: {
          kernel: { status: 'UP', latencyMs: 0 },
          crypto: { status: plan.capabilities.hasSubtleCrypto ? 'UP' : 'DEGRADED', latencyMs: 0 },
          standalone: { status: 'UP', latencyMs: 0 },
        },
        timestamp: new Date().toISOString(),
      });
    }

    if (cleanPath === '/nodes') {
      return makeJsonResponse([
        {
          nodeId: `local-${plan.platform}`,
          nodeName: `arom-local-${plan.platform}`,
          city: 'Local',
          country: 'LOCAL',
          status: 'ONLINE',
          packetLatencyMs: 0,
          uptimePct: 100,
          lastHeartbeat: new Date().toISOString(),
        },
      ]);
    }

    if (cleanPath === '/v1/kernel/info') {
      return makeJsonResponse({
        kernel: plan.platform === 'arkm-x' ? 'ARKM-X' : plan.platform,
        version: SDK_VERSION,
        arch: 'x86_64',
        bootManager: 'ABM',
        activeSlot: 'A',
        tpmPcr9Measured: false,
        computeMode: coreCount >= 8 ? 'SEROW' : 'SMP',
        coreCount,
        hardwareProfile: computeSerowCorePlan(coreCount).profile,
        platform: plan.profile.platform,
        uptimeSeconds: Math.floor((Date.now() - startedAt) / 1000),
      });
    }

    if (cleanPath === '/v1/kernel/serow') {
      return makeJsonResponse(computeSerowCorePlan(coreCount));
    }

    if (cleanPath === '/v1/kernel/bridge/linux' || cleanPath === '/v1/kernel/bridge/windows-nt' || cleanPath === '/v1/kernel/bridge/arkm-x') {
      const target = cleanPath.split('/').pop() as 'linux' | 'windows-nt' | 'arkm-x';
      return makeJsonResponse({
        platform: target,
        connected: target === plan.profile.platform,
        profile: getPlatformProfile(target),
      });
    }

    if (cleanPath === '/v1/quantum/attestation') {
      return makeJsonResponse({
        tlsProtocol: 'TLS 1.3',
        kem: 'X25519MLKEM768',
        signature: 'ML-DSA-65',
        fipsReady: plan.capabilities.hasSubtleCrypto,
        algorithms: Object.keys(PQC_ALGORITHMS.kem),
        verifiedAt: new Date().toISOString(),
      });
    }

    if (cleanPath === '/v1/signum/status') {
      return makeJsonResponse({
        connected: false,
        edgeHost: '127.0.0.1',
        edgePort: 4443,
        subdomain: 'local.signum',
        localPort: 3000,
        spkiPinned: true,
        tlsProtocol: 'TLS 1.3',
        keyExchange: 'X25519MLKEM768',
        activeStreams: 0,
        bytesIn: 0,
        bytesOut: 0,
        lastHeartbeatMs: Date.now(),
      });
    }

    if (cleanPath === '/v1/enclave/decks' && method === 'GET') {
      return makeJsonResponse({ decks: [] });
    }

    if (cleanPath === '/v1/docker/ping') {
      return makeJsonResponse({ ok: true, apiVersion: 'standalone-1.0' });
    }

    if (cleanPath === '/v1/anvil/doctor') {
      return makeJsonResponse({
        layersTotal: 500,
        layersBuilt: 500,
        failedLayers: 0,
        valveMode: 'strict',
        rulesLoaded: 0,
        optionalBinaries: { subtleCrypto: plan.capabilities.hasSubtleCrypto },
      });
    }

    return makeJsonResponse(
      {
        error: `Endpoint "${cleanPath}" is not implemented by the standalone offline backend.`,
        code: 'RESOURCE_NOT_FOUND',
        mode: 'standalone',
      },
      404,
    );
  };

  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const urlStr = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const method = (init?.method ?? 'GET').toUpperCase();
    return handleStandalone(urlStr, method);
  };
}

/**
 * Resolves final `AromClientOptions` with automatic platform detection,
 * optimal security defaults, and independent standalone backend support.
 */
export function resolveAutoClientOptions(options: AutoSetupOptions = {}): {
  plan: AutoBackendPlan;
  clientOptions: AromClientOptions;
} {
  const plan = buildAutoBackendPlan(options);
  const standaloneFetch = createStandaloneFetch(plan);
  const baseFetch = options.fetch ?? globalThis.fetch;

  let resolvedFetch: typeof globalThis.fetch;
  if (plan.mode === 'standalone') {
    resolvedFetch = standaloneFetch;
  } else if (options.offlineFallback && typeof baseFetch === 'function') {
    resolvedFetch = async (input, init) => {
      try {
        return await baseFetch(input, init);
      } catch {
        return standaloneFetch(input, init);
      }
    };
  } else {
    resolvedFetch = baseFetch;
  }

  const clientOptions: AromClientOptions = {
    ...options,
    apiKey: options.apiKey ?? (plan.mode === 'standalone' ? 'standalone-local' : undefined),
    baseUrl: plan.baseUrl,
    signingAlgorithm: plan.signingAlgorithm,
    timeoutMs: plan.timeoutMs,
    maxRetries: plan.maxRetries,
    circuitFailureThreshold: plan.circuitFailureThreshold,
    circuitResetTimeoutMs: plan.circuitResetTimeoutMs,
    fetch: resolvedFetch,
  };

  return { plan, clientOptions };
}
