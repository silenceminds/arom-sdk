import { AromCryptoUnavailableError, AromSignatureError, AromValidationError } from './errors.js';
import { constantTimeEqual } from './security.js';

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

/**
 * NIST Post-Quantum Cryptography (PQC) standardized algorithm catalog
 * (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA, plus hybrid & Grover-resistant primitives).
 */
export const PQC_ALGORITHMS = {
  kem: {
    'ML-KEM-512': { standard: 'FIPS 203', nistLevel: 1, quantumSafe: true, hybrid: false },
    'ML-KEM-768': { standard: 'FIPS 203', nistLevel: 3, quantumSafe: true, hybrid: false },
    'ML-KEM-1024': { standard: 'FIPS 203', nistLevel: 5, quantumSafe: true, hybrid: false },
    'X25519MLKEM768': { standard: 'IETF Draft / Hybrid', nistLevel: 3, quantumSafe: true, hybrid: true },
    'X25519MLKEM1024': { standard: 'Hybrid', nistLevel: 5, quantumSafe: true, hybrid: true },
  },
  signature: {
    'ML-DSA-44': { standard: 'FIPS 204', nistLevel: 2, quantumSafe: true, hybrid: false },
    'ML-DSA-65': { standard: 'FIPS 204', nistLevel: 3, quantumSafe: true, hybrid: false },
    'ML-DSA-87': { standard: 'FIPS 204', nistLevel: 5, quantumSafe: true, hybrid: false },
    'SLH-DSA-SHA2-128s': { standard: 'FIPS 205', nistLevel: 1, quantumSafe: true, hybrid: false },
    'SLH-DSA-SHA2-192s': { standard: 'FIPS 205', nistLevel: 3, quantumSafe: true, hybrid: false },
    'SLH-DSA-SHA2-256f': { standard: 'FIPS 205', nistLevel: 5, quantumSafe: true, hybrid: false },
    'Ed25519+ML-DSA-65': { standard: 'Hybrid', nistLevel: 3, quantumSafe: true, hybrid: true },
  },
  symmetric: {
    'AES-256-GCM': { effectiveQuantumBits: 128, quantumSafe: true },
    'ChaCha20-Poly1305': { effectiveQuantumBits: 128, quantumSafe: true },
  },
  hash: {
    'SHA-384': { effectiveQuantumBits: 192, quantumSafe: true },
    'SHA-512': { effectiveQuantumBits: 256, quantumSafe: true },
    'SHA3-256': { effectiveQuantumBits: 128, quantumSafe: true },
    'SHA3-512': { effectiveQuantumBits: 256, quantumSafe: true },
  },
} as const;

export type PqcKemAlgorithm = keyof typeof PQC_ALGORITHMS.kem;
export type PqcSignatureAlgorithm = keyof typeof PQC_ALGORITHMS.signature;

/** Algorithms vulnerable to Shor's algorithm or reduced below safe margins by Grover's algorithm. */
const QUANTUM_VULNERABLE_ALGOS = new Set([
  'rsa',
  'rsa-1024',
  'rsa-2048',
  'rsa-3072',
  'rsa-4096',
  'dsa',
  'dh',
  'dh-2048',
  'ecdsa',
  'ecdsa-p256',
  'ecdsa-p384',
  'ecdh',
  'x25519',
  'ed25519',
  'md5',
  'sha1',
  'sha-1',
  'hmac-sha1',
  'aes-128',
  'aes-128-gcm',
  'aes-128-cbc',
  '3des',
  'des',
  'rc4',
]);

export interface PqcProvider {
  readonly name: string;
  readonly supportedKems: readonly PqcKemAlgorithm[];
  readonly supportedSignatures: readonly PqcSignatureAlgorithm[];
  encapsulate?(algorithm: PqcKemAlgorithm, publicKey: Uint8Array): Promise<{ ciphertext: Uint8Array; sharedSecret: Uint8Array }>;
  decapsulate?(algorithm: PqcKemAlgorithm, ciphertext: Uint8Array, secretKey: Uint8Array): Promise<Uint8Array>;
  sign?(algorithm: PqcSignatureAlgorithm, message: Uint8Array, secretKey: Uint8Array): Promise<Uint8Array>;
  verify?(algorithm: PqcSignatureAlgorithm, message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): Promise<boolean>;
}

export interface PqcEnvelope {
  version: 'arom-pq-env-v1';
  suite: 'HKDF-SHA512+AES-256-GCM+HMAC-SHA512';
  keyId: string;
  timestamp: string;
  nonce: string;
  salt: string;
  iv: string;
  ciphertext: string;
  mac: string;
  aadDigest: string;
}

export interface PqcPolicyInput {
  tlsVersion?: string | undefined;
  kem?: string | undefined;
  signature?: string | undefined;
  symmetric?: string | undefined;
  hash?: string | undefined;
  dataRetentionYears?: number | undefined;
}

export interface PqcPolicyEvaluation {
  compliant: boolean;
  score: number;
  nistLevel: 0 | 1 | 2 | 3 | 5;
  hndlRisk: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  findings: string[];
  recommendations: string[];
}

function requireSubtle(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new AromCryptoUnavailableError('Web Crypto SubtleCrypto is required for the AROM PQC security layer.');
  }
  return subtle;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || !/^[a-f0-9]*$/i.test(hex)) {
    throw new AromValidationError('Invalid hexadecimal string.');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/** Overwrites sensitive byte arrays in place to reduce memory exposure. */
export function zeroizeBytes(bytes: Uint8Array): void {
  bytes.fill(0);
}

/** Generates a CSPRNG quantum-safe symmetric key (256, 384, or 512 bits). */
export function generateQuantumSafeKey(bits: 256 | 384 | 512 = 512): string {
  if (!globalThis.crypto?.getRandomValues) {
    throw new AromCryptoUnavailableError('crypto.getRandomValues is unavailable.');
  }
  const bytes = new Uint8Array(bits / 8);
  globalThis.crypto.getRandomValues(bytes);
  try {
    return bytesToHex(bytes);
  } finally {
    zeroizeBytes(bytes);
  }
}

/** Computes a Grover-resistant SHA-384 hex digest. */
export async function sha384Hex(data: string | Uint8Array): Promise<string> {
  const subtle = requireSubtle();
  const input = typeof data === 'string' ? TEXT_ENCODER.encode(data) : data;
  const digest = await subtle.digest('SHA-384', toArrayBuffer(input));
  return bytesToHex(new Uint8Array(digest));
}

/** Computes a Grover-resistant SHA-512 hex digest (256-bit post-quantum collision resistance). */
export async function sha512Hex(data: string | Uint8Array): Promise<string> {
  const subtle = requireSubtle();
  const input = typeof data === 'string' ? TEXT_ENCODER.encode(data) : data;
  const digest = await subtle.digest('SHA-512', toArrayBuffer(input));
  return bytesToHex(new Uint8Array(digest));
}

/** Computes an HMAC-SHA512 hex tag (fails closed if SubtleCrypto is missing). */
export async function hmacSha512Hex(secret: string | Uint8Array, message: string | Uint8Array): Promise<string> {
  const subtle = requireSubtle();
  const secretBytes = typeof secret === 'string' ? TEXT_ENCODER.encode(secret) : secret;
  if (secretBytes.length === 0) {
    throw new AromValidationError('HMAC-SHA512 secret must not be empty.');
  }
  const msgBytes = typeof message === 'string' ? TEXT_ENCODER.encode(message) : message;
  const key = await subtle.importKey(
    'raw',
    toArrayBuffer(secretBytes),
    { name: 'HMAC', hash: 'SHA-512' },
    false,
    ['sign'],
  );
  const sig = await subtle.sign('HMAC', key, toArrayBuffer(msgBytes));
  return bytesToHex(new Uint8Array(sig));
}

/**
 * Derives key material via HKDF-SHA512 with explicit salt and domain-separation `info`.
 */
export async function hkdfSha512(
  ikm: Uint8Array,
  salt: Uint8Array,
  info: string,
  lengthBytes = 64,
): Promise<Uint8Array> {
  const subtle = requireSubtle();
  const baseKey = await subtle.importKey('raw', toArrayBuffer(ikm), 'HKDF', false, ['deriveBits']);
  const derived = await subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-512',
      salt: toArrayBuffer(salt),
      info: toArrayBuffer(TEXT_ENCODER.encode(info)),
    },
    baseKey,
    lengthBytes * 8,
  );
  return new Uint8Array(derived);
}

/**
 * Hybrid Key Combiner: combines a classical shared secret (e.g. X25519) and a post-quantum
 * shared secret (e.g. ML-KEM-768/1024) using HKDF-SHA512 with context binding.
 * Remains secure as long as *at least one* constituent secret remains unbroken.
 */
export async function combineHybridSecrets(
  classicalSecret: Uint8Array,
  pqSecret: Uint8Array,
  salt: Uint8Array,
  context = 'arom-hybrid-session',
): Promise<Uint8Array> {
  if (classicalSecret.length < 16 || pqSecret.length < 16) {
    throw new AromValidationError('Both classical and post-quantum secrets must be at least 16 bytes.');
  }
  const combined = new Uint8Array(classicalSecret.length + pqSecret.length);
  combined.set(classicalSecret, 0);
  combined.set(pqSecret, classicalSecret.length);
  try {
    return await hkdfSha512(combined, salt, `AROM-PQC-HYBRID-v1|${context}`, 64);
  } finally {
    zeroizeBytes(combined);
  }
}

/**
 * Multi-layer authenticated envelope encryption:
 * `HKDF-SHA512` (subkey separation) -> `AES-256-GCM` (AEAD with AAD) -> `HMAC-SHA512` (outer Encrypt-then-MAC).
 */
export async function sealPqcEnvelope(params: {
  plaintext: string;
  masterKeyHex: string;
  keyId?: string | undefined;
  aadContext?: string | undefined;
}): Promise<PqcEnvelope> {
  const subtle = requireSubtle();
  const masterKey = hexToBytes(params.masterKeyHex);
  if (masterKey.length < 32) {
    zeroizeBytes(masterKey);
    throw new AromValidationError('masterKeyHex must be at least 256 bits (64 hex characters).');
  }

  const salt = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const nonceBytes = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const nonce = bytesToHex(nonceBytes);
  const timestamp = Date.now().toString();
  const keyId = params.keyId ?? 'default';
  const suite = 'HKDF-SHA512+AES-256-GCM+HMAC-SHA512' as const;
  const version = 'arom-pq-env-v1' as const;
  const aadDigest = await sha512Hex(`${version}|${suite}|${keyId}|${timestamp}|${nonce}|${params.aadContext ?? ''}`);
  const aadBytes = TEXT_ENCODER.encode(aadDigest);

  // Derive separate encryption (32B) and MAC (64B) subkeys
  const keyMaterial = await hkdfSha512(masterKey, salt, `${version}|${suite}|${keyId}`, 96);
  const encKeyBytes = keyMaterial.slice(0, 32);
  const macKeyBytes = keyMaterial.slice(32, 96);

  try {
    const aesKey = await subtle.importKey('raw', toArrayBuffer(encKeyBytes), 'AES-GCM', false, ['encrypt']);
    const ctBuf = await subtle.encrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: toArrayBuffer(aadBytes), tagLength: 128 },
      aesKey,
      toArrayBuffer(TEXT_ENCODER.encode(params.plaintext)),
    );
    const ciphertext = bytesToBase64(new Uint8Array(ctBuf));
    const saltB64 = bytesToBase64(salt);
    const ivB64 = bytesToBase64(iv);
    const mac = await hmacSha512Hex(
      macKeyBytes,
      `${version}\n${suite}\n${keyId}\n${timestamp}\n${nonce}\n${saltB64}\n${ivB64}\n${aadDigest}\n${ciphertext}`,
    );

    return { version, suite, keyId, timestamp, nonce, salt: saltB64, iv: ivB64, ciphertext, mac, aadDigest };
  } finally {
    zeroizeBytes(masterKey);
    zeroizeBytes(keyMaterial);
    zeroizeBytes(encKeyBytes);
    zeroizeBytes(macKeyBytes);
  }
}

/**
 * Verifies outer `HMAC-SHA512` (constant-time), replay tolerance, and AAD digest before decrypting `AES-256-GCM`.
 */
export async function openPqcEnvelope(params: {
  envelope: PqcEnvelope;
  masterKeyHex: string;
  aadContext?: string | undefined;
  maxAgeMs?: number | undefined;
  nowMs?: number | undefined;
}): Promise<string> {
  const { envelope, maxAgeMs, nowMs = Date.now() } = params;
  if (envelope.version !== 'arom-pq-env-v1' || envelope.suite !== 'HKDF-SHA512+AES-256-GCM+HMAC-SHA512') {
    throw new AromSignatureError('Unsupported PQC envelope version or cipher suite.');
  }

  if (maxAgeMs !== undefined) {
    const ts = Number(envelope.timestamp);
    if (!Number.isFinite(ts) || Math.abs(nowMs - ts) > maxAgeMs) {
      throw new AromSignatureError('PQC envelope timestamp outside allowed replay window.');
    }
  }

  const expectedAad = await sha512Hex(
    `${envelope.version}|${envelope.suite}|${envelope.keyId}|${envelope.timestamp}|${envelope.nonce}|${params.aadContext ?? ''}`,
  );
  if (!constantTimeEqual(expectedAad, envelope.aadDigest)) {
    throw new AromSignatureError('PQC envelope AAD context mismatch.');
  }

  const masterKey = hexToBytes(params.masterKeyHex);
  const salt = base64ToBytes(envelope.salt);
  const iv = base64ToBytes(envelope.iv);
  const keyMaterial = await hkdfSha512(masterKey, salt, `${envelope.version}|${envelope.suite}|${envelope.keyId}`, 96);
  const encKeyBytes = keyMaterial.slice(0, 32);
  const macKeyBytes = keyMaterial.slice(32, 96);

  try {
    const expectedMac = await hmacSha512Hex(
      macKeyBytes,
      `${envelope.version}\n${envelope.suite}\n${envelope.keyId}\n${envelope.timestamp}\n${envelope.nonce}\n${envelope.salt}\n${envelope.iv}\n${envelope.aadDigest}\n${envelope.ciphertext}`,
    );
    if (!constantTimeEqual(expectedMac, envelope.mac.toLowerCase())) {
      throw new AromSignatureError('PQC envelope HMAC-SHA512 integrity check failed.');
    }

    const subtle = requireSubtle();
    const aesKey = await subtle.importKey('raw', toArrayBuffer(encKeyBytes), 'AES-GCM', false, ['decrypt']);
    const ptBuf = await subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(TEXT_ENCODER.encode(envelope.aadDigest)),
        tagLength: 128,
      },
      aesKey,
      toArrayBuffer(base64ToBytes(envelope.ciphertext)),
    );
    return TEXT_DECODER.decode(ptBuf);
  } finally {
    zeroizeBytes(masterKey);
    zeroizeBytes(keyMaterial);
    zeroizeBytes(encKeyBytes);
    zeroizeBytes(macKeyBytes);
  }
}

/**
 * Bounded TTL nonce cache to prevent replay attacks on signed envelopes and requests.
 */
export class ReplayGuard {
  private readonly seen = new Map<string, number>();
  private readonly ttlMs: number;
  private readonly maxEntries: number;

  constructor(ttlMs = 300_000, maxEntries = 10_000) {
    this.ttlMs = Math.max(1_000, ttlMs);
    this.maxEntries = Math.max(100, maxEntries);
  }

  public checkAndRecord(nonce: string, nowMs = Date.now()): boolean {
    this.prune(nowMs);
    if (!nonce || this.seen.has(nonce)) {
      return false;
    }
    if (this.seen.size >= this.maxEntries) {
      const oldest = this.seen.keys().next().value;
      if (oldest !== undefined) this.seen.delete(oldest);
    }
    this.seen.set(nonce, nowMs + this.ttlMs);
    return true;
  }

  public size(): number {
    return this.seen.size;
  }

  private prune(nowMs: number): void {
    for (const [key, expiresAt] of this.seen) {
      if (expiresAt <= nowMs) this.seen.delete(key);
      else break;
    }
  }
}

/** Computes a quantum-resistant SHA-512 Merkle tree root over an array of leaves. */
export async function computeMerkleRootSha512(leaves: string[]): Promise<string> {
  if (leaves.length === 0) {
    throw new AromValidationError('Merkle tree requires at least one leaf.');
  }
  let level = await Promise.all(leaves.map(l => sha512Hex(`leaf:${l}`)));
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i]!;
      const right = level[i + 1] ?? left;
      next.push(await sha512Hex(`node:${left}:${right}`));
    }
    level = next;
  }
  return level[0]!;
}

/**
 * Evaluates a system's cryptographic configuration against NIST PQC & Harvest-Now-Decrypt-Later (HNDL) criteria.
 */
export function evaluatePqcPolicy(input: PqcPolicyInput): PqcPolicyEvaluation {
  const findings: string[] = [];
  const recommendations: string[] = [];
  let score = 100;
  let nistLevel: 0 | 1 | 2 | 3 | 5 = 5;

  const tls = (input.tlsVersion ?? '').toUpperCase();
  if (tls && !tls.includes('1.3')) {
    score -= 25;
    nistLevel = 0;
    findings.push(`TLS version "${input.tlsVersion}" is below TLS 1.3.`);
    recommendations.push('Upgrade transport to TLS 1.3 with hybrid X25519MLKEM768 key exchange.');
  }

  const checkField = (label: string, value: string | undefined, rec: string, penalty: number): void => {
    if (!value) return;
    if (QUANTUM_VULNERABLE_ALGOS.has(value.toLowerCase())) {
      score -= penalty;
      nistLevel = 0;
      findings.push(`${label} algorithm "${value}" is vulnerable to quantum attacks (Shor/Grover).`);
      recommendations.push(rec);
    }
  };

  checkField('KEM', input.kem, 'Migrate to hybrid X25519MLKEM768 or ML-KEM-1024 (FIPS 203).', 35);
  checkField('Signature', input.signature, 'Migrate to ML-DSA-65/87 (FIPS 204) or SLH-DSA-SHA2-256f (FIPS 205).', 30);
  checkField('Symmetric', input.symmetric, 'Upgrade symmetric encryption to AES-256-GCM or ChaCha20-Poly1305.', 20);
  checkField('Hash', input.hash, 'Upgrade hashing to SHA-384, SHA-512, or SHA3-512.', 15);

  if (input.kem && input.kem in PQC_ALGORITHMS.kem) {
    const lvl = PQC_ALGORITHMS.kem[input.kem as PqcKemAlgorithm].nistLevel;
    nistLevel = Math.min(nistLevel, lvl) as 0 | 1 | 2 | 3 | 5;
  }
  if (input.signature && input.signature in PQC_ALGORITHMS.signature) {
    const lvl = PQC_ALGORITHMS.signature[input.signature as PqcSignatureAlgorithm].nistLevel;
    nistLevel = Math.min(nistLevel, lvl) as 0 | 1 | 2 | 3 | 5;
  }

  const retention = input.dataRetentionYears ?? 5;
  const clamped = Math.max(0, Math.min(100, score));
  const hndlRisk: PqcPolicyEvaluation['hndlRisk'] =
    clamped < 40 || (retention >= 10 && clamped < 70)
      ? 'CRITICAL'
      : clamped < 70
        ? 'HIGH'
        : clamped < 90
          ? 'MEDIUM'
          : 'LOW';

  return {
    compliant: clamped >= 85 && findings.length === 0,
    score: clamped,
    nistLevel,
    hndlRisk,
    findings,
    recommendations,
  };
}

/** Reports honest runtime capabilities for native Web Crypto vs optional external PQC providers. */
export function detectPqcCapabilities(provider?: PqcProvider): {
  webCryptoAvailable: boolean;
  groverResistantHashAvailable: boolean;
  aes256GcmAvailable: boolean;
  hkdfSha512Available: boolean;
  nativePqcProvider: string | null;
  supportedKems: readonly string[];
  supportedSignatures: readonly string[];
} {
  const webCryptoAvailable = Boolean(globalThis.crypto?.subtle && globalThis.crypto?.getRandomValues);
  return {
    webCryptoAvailable,
    groverResistantHashAvailable: webCryptoAvailable,
    aes256GcmAvailable: webCryptoAvailable,
    hkdfSha512Available: webCryptoAvailable,
    nativePqcProvider: provider?.name ?? null,
    supportedKems: provider?.supportedKems ?? [],
    supportedSignatures: provider?.supportedSignatures ?? [],
  };
}
