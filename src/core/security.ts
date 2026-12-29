import { AromConfigurationError, AromCryptoUnavailableError } from './errors.js';

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);
const METADATA_HOSTS = new Set([
  '169.254.169.254',
  'metadata.google.internal',
  'metadata.goog',
  'metadata.azure.internal',
  '100.100.100.200', // Alibaba Cloud metadata
]);
const BLOCKED_HEADER_NAMES = new Set([
  '__proto__',
  'constructor',
  'prototype',
  'host',
  'content-length',
  'transfer-encoding',
  'connection',
  'keep-alive',
  'upgrade',
  'te',
  'trailer',
]);
const TEXT_ENCODER = new TextEncoder();

function isPrivateOrReservedIpv4(host: string): boolean {
  const parts = host.split('.');
  if (parts.length !== 4) return false;
  const nums = parts.map(p => (/^\d{1,3}$/.test(p) ? Number(p) : -1));
  if (nums.some(n => n < 0 || n > 255)) return false;
  const [a, b] = nums as [number, number, number, number];
  if (a === 0) return true;                          // 0.0.0.0/8
  if (a === 10) return true;                         // 10.0.0.0/8 (RFC1918)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true;                        // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true;           // 169.254.0.0/16 (link-local / metadata)
  if (a === 172 && b >= 16 && b <= 31) return true;  // 172.16.0.0/12 (RFC1918)
  if (a === 192 && b === 168) return true;           // 192.168.0.0/16 (RFC1918)
  if (a >= 224) return true;                         // multicast / reserved
  return false;
}

/** Detects private, loopback, link-local, metadata, or obfuscated numeric IP literals. */
export function isPrivateOrReservedHost(hostname: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return true;
  if (LOCAL_HOSTS.has(h) || h.endsWith('.localhost') || h.endsWith('.local')) return true;
  if (METADATA_HOSTS.has(h)) return true;
  if (/^\d+$/.test(h) || /^0x[0-9a-f]+$/i.test(h)) return true; // obfuscated decimal/hex IPv4
  if (isPrivateOrReservedIpv4(h)) return true;
  if (h === '::' || h === '::1' || h.startsWith('fe80:') || h.startsWith('fc') || h.startsWith('fd')) return true;
  if (h.startsWith('::ffff:')) {
    const mapped = h.slice(7);
    if (isPrivateOrReservedIpv4(mapped)) return true;
  }
  return false;
}

/** Returns true if a header name is safe to set from caller-supplied maps (blocks smuggling & prototype pollution). */
export function isSafeHeaderName(name: string): boolean {
  if (!name || typeof name !== 'string') return false;
  if (/[\r\n\0\s:]/.test(name)) return false;
  return !BLOCKED_HEADER_NAMES.has(name.trim().toLowerCase());
}

/**
 * Strictly validates an external HTTPS URL (for webhooks, ANVIL URL audits, MCP connectors).
 * Blocks non-HTTPS schemes, embedded credentials, loopback, RFC1918, link-local, metadata, and obfuscated IPs.
 */
export function assertSafeExternalUrl(rawUrl: string): string {
  const normalized = validateBaseUrl(rawUrl, false);
  const parsed = new URL(normalized);
  if (isPrivateOrReservedHost(parsed.hostname)) {
    throw new AromConfigurationError(
      `Blocked SSRF-risk destination host "${parsed.hostname}". Private, loopback, link-local, and metadata hosts are not allowed.`,
    );
  }
  return normalized;
}

function getSubtleCrypto(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new AromCryptoUnavailableError();
  }
  return subtle;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

/**
 * Validates and normalizes the gateway base URL.
 * Rejects non-HTTPS schemes (except localhost when allowInsecureHttp is false/unset or any host when true),
 * strips embedded credentials, fragments, queries, and trailing slashes.
 */
export function validateBaseUrl(rawUrl: string, allowInsecureHttp = false): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new AromConfigurationError(`Invalid baseUrl: "${rawUrl}".`);
  }

  const isLocal = LOCAL_HOSTS.has(parsed.hostname.toLowerCase());
  if (parsed.protocol !== 'https:' && !(parsed.protocol === 'http:' && (allowInsecureHttp || isLocal))) {
    throw new AromConfigurationError(
      `Insecure or unsupported baseUrl protocol "${parsed.protocol}". Use HTTPS (or pass allowInsecureHttp: true for trusted dev environments).`,
    );
  }

  if (parsed.username || parsed.password) {
    throw new AromConfigurationError('baseUrl must not contain embedded credentials.');
  }

  if (parsed.search || parsed.hash) {
    throw new AromConfigurationError('baseUrl must not contain query strings or URL fragments.');
  }

  const pathname = parsed.pathname.replace(/\/+$/, '');
  return `${parsed.origin}${pathname}`;
}

/**
 * Normalizes and validates an API endpoint path to prevent SSRF, open redirects,
 * CRLF injection, null bytes, and path traversal.
 */
export function normalizeEndpoint(rawEndpoint: string): string {
  if (!rawEndpoint || typeof rawEndpoint !== 'string') {
    throw new AromConfigurationError('Endpoint must be a non-empty string.');
  }
  if (/[\r\n\0]/.test(rawEndpoint)) {
    throw new AromConfigurationError('Endpoint contains illegal control characters.');
  }
  if (/^https?:\/\//i.test(rawEndpoint) || rawEndpoint.startsWith('//') || rawEndpoint.includes('://')) {
    throw new AromConfigurationError(`Endpoint must be a relative path, got "${rawEndpoint}".`);
  }
  if (rawEndpoint.includes('\\')) {
    throw new AromConfigurationError('Endpoint must not contain backslashes.');
  }

  const normalized = rawEndpoint.startsWith('/') ? rawEndpoint : `/${rawEndpoint}`;
  const pathPart = normalized.split('?')[0] ?? '';
  const segments = pathPart.split('/');
  for (const seg of segments) {
    if (seg === '..') {
      throw new AromConfigurationError(`Endpoint contains disallowed path traversal segment: "${rawEndpoint}".`);
    }
  }
  return normalized;
}

/**
 * Strips CR and LF characters to prevent header injection attacks.
 */
export function sanitizeHeaderValue(value: string): string {
  return value.replace(/[\r\n\0]+/g, '');
}

/**
 * Computes a SHA-256 hex digest using Web Crypto. Fails closed if unavailable.
 */
export async function sha256Hex(data: string): Promise<string> {
  const subtle = getSubtleCrypto();
  const digest = await subtle.digest('SHA-256', TEXT_ENCODER.encode(data));
  return bytesToHex(new Uint8Array(digest));
}

/**
 * Computes an HMAC-SHA256 hex signature using Web Crypto. Fails closed if unavailable.
 */
export async function computeHmacSha256(secret: string, message: string): Promise<string> {
  if (!secret) {
    throw new AromConfigurationError('Cannot compute HMAC signature with an empty secret.');
  }
  const subtle = getSubtleCrypto();
  const key = await subtle.importKey(
    'raw',
    TEXT_ENCODER.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const signature = await subtle.sign('HMAC', key, TEXT_ENCODER.encode(message));
  return bytesToHex(new Uint8Array(signature));
}

/**
 * Builds the v2 canonical request string bound to method, path, timestamp, nonce, and body digest.
 */
export async function canonicalizeRequest(
  method: string,
  pathAndQuery: string,
  timestamp: string,
  nonce: string,
  serializedBody: string,
): Promise<string> {
  const bodyHash = await sha256Hex(serializedBody);
  return `${method.toUpperCase()}\n${pathAndQuery}\n${timestamp}\n${nonce}\n${bodyHash}`;
}

/**
 * Generates a cryptographically secure random hex nonce.
 */
export function generateNonce(byteLength = 16): string {
  if (!globalThis.crypto?.getRandomValues) {
    throw new AromCryptoUnavailableError('crypto.getRandomValues is unavailable; cannot generate request nonce.');
  }
  const bytes = new Uint8Array(byteLength);
  globalThis.crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

/**
 * Constant-time string comparison to prevent timing side-channels when verifying signatures.
 */
export function constantTimeEqual(a: string, b: string): boolean {
  const encA = TEXT_ENCODER.encode(a);
  const encB = TEXT_ENCODER.encode(b);
  const maxLen = Math.max(encA.length, encB.length);
  let diff = encA.length ^ encB.length;
  for (let i = 0; i < maxLen; i++) {
    diff |= (encA[i] ?? 0) ^ (encB[i] ?? 0);
  }
  return diff === 0;
}

/**
 * Verifies an incoming webhook HMAC-SHA256 signature with timestamp replay protection.
 */
export async function verifyHmacSignature(params: {
  secret: string;
  payload: string;
  timestamp: string;
  signature: string;
  toleranceMs?: number;
  nowMs?: number;
}): Promise<boolean> {
  const { secret, payload, timestamp, signature, toleranceMs = 300_000, nowMs = Date.now() } = params;
  if (!secret || !timestamp || !signature) return false;

  const tsNum = Number(timestamp);
  if (!Number.isFinite(tsNum)) return false;
  if (Math.abs(nowMs - tsNum) > toleranceMs) return false;

  const expected = await computeHmacSha256(secret, `${timestamp}.${payload}`);
  return constantTimeEqual(expected, signature.trim().toLowerCase());
}

/**
 * Masks sensitive credentials for safe logging.
 */
export function redactSecret(secret: string): string {
  if (!secret) return '<empty>';
  if (secret.length <= 6) return '***';
  return `${secret.slice(0, 3)}***${secret.slice(-2)}`;
}
