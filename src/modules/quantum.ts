import { AromBaseClient } from '../core/client.js';
import {
  PQC_ALGORITHMS,
  ReplayGuard,
  combineHybridSecrets,
  computeMerkleRootSha512,
  detectPqcCapabilities,
  evaluatePqcPolicy,
  generateQuantumSafeKey,
  hkdfSha512,
  hmacSha512Hex,
  openPqcEnvelope,
  sealPqcEnvelope,
  sha384Hex,
  sha512Hex,
  zeroizeBytes,
  type PqcEnvelope,
  type PqcKemAlgorithm,
  type PqcPolicyEvaluation,
  type PqcPolicyInput,
  type PqcProvider,
  type PqcSignatureAlgorithm,
} from '../core/pqc.js';
import { assertNonEmptyString, assertPositiveInt } from '../core/validators.js';
import type { RequestOptions } from '../types/index.js';

/**
 * Quantum & Post-Quantum Cryptography (PQC) security layer (`arom.quantum`).
 *
 * Provides real, standards-aligned Web Crypto protections locally (HKDF-SHA512, AES-256-GCM AEAD,
 * HMAC-SHA512 Encrypt-then-MAC envelopes, hybrid secret combiner, SHA-512 Merkle trees, replay guard,
 * buffer zeroization, NIST FIPS 203/204/205 policy auditing, and pluggable `PqcProvider` support)
 * plus remote AROM gateway endpoints for ML-KEM, ML-DSA, SLH-DSA, and QRNG entropy.
 */
export class AromQuantumModule {
  private provider: PqcProvider | undefined;
  public readonly replayGuard = new ReplayGuard();

  constructor(private readonly client: AromBaseClient) {}

  /** Registers an optional native PQC backend (e.g., OpenSSL 3.5+, liboqs, or HSM). */
  public setProvider(provider: PqcProvider): void {
    this.provider = provider;
  }

  public getAlgorithms() {
    return PQC_ALGORITHMS;
  }

  public getCapabilities() {
    return detectPqcCapabilities(this.provider);
  }

  public generateKey(bits: 256 | 384 | 512 = 512): string {
    return generateQuantumSafeKey(bits);
  }

  public sha384(data: string | Uint8Array): Promise<string> {
    return sha384Hex(data);
  }

  public sha512(data: string | Uint8Array): Promise<string> {
    return sha512Hex(data);
  }

  public hmacSha512(secret: string | Uint8Array, message: string | Uint8Array): Promise<string> {
    return hmacSha512Hex(secret, message);
  }

  public hkdfSha512(ikm: Uint8Array, salt: Uint8Array, info: string, lengthBytes = 64): Promise<Uint8Array> {
    return hkdfSha512(ikm, salt, info, lengthBytes);
  }

  public combineHybridSecrets(
    classicalSecret: Uint8Array,
    pqSecret: Uint8Array,
    salt: Uint8Array,
    context?: string,
  ): Promise<Uint8Array> {
    return combineHybridSecrets(classicalSecret, pqSecret, salt, context);
  }

  public sealEnvelope(params: {
    plaintext: string;
    masterKeyHex: string;
    keyId?: string;
    aadContext?: string;
  }): Promise<PqcEnvelope> {
    return sealPqcEnvelope(params);
  }

  public openEnvelope(params: {
    envelope: PqcEnvelope;
    masterKeyHex: string;
    aadContext?: string;
    maxAgeMs?: number;
  }): Promise<string> {
    return openPqcEnvelope(params);
  }

  public merkleRootSha512(leaves: string[]): Promise<string> {
    return computeMerkleRootSha512(leaves);
  }

  public auditPolicy(input: PqcPolicyInput): PqcPolicyEvaluation {
    return evaluatePqcPolicy(input);
  }

  public zeroize(bytes: Uint8Array): void {
    zeroizeBytes(bytes);
  }

  // ---- Remote PQC Gateway Endpoints (ML-KEM / ML-DSA / SLH-DSA / QRNG) ----

  public async encapsulateRemote(
    algorithm: PqcKemAlgorithm = 'X25519MLKEM768',
    publicKeyBase64: string,
    options: RequestOptions = {},
  ): Promise<{ algorithm: PqcKemAlgorithm; ciphertextBase64: string; keyId: string }> {
    assertNonEmptyString(publicKeyBase64, 'publicKeyBase64');
    return this.client.request(
      '/v1/quantum/kem/encapsulate',
      'POST',
      { algorithm, publicKey: publicKeyBase64 },
      true,
      options,
    );
  }

  public async signRemote(
    algorithm: PqcSignatureAlgorithm = 'ML-DSA-65',
    payloadBase64: string,
    keyId: string,
    options: RequestOptions = {},
  ): Promise<{ algorithm: PqcSignatureAlgorithm; signatureBase64: string; keyId: string }> {
    assertNonEmptyString(payloadBase64, 'payloadBase64');
    assertNonEmptyString(keyId, 'keyId');
    return this.client.request(
      '/v1/quantum/sign',
      'POST',
      { algorithm, payload: payloadBase64, keyId },
      true,
      options,
    );
  }

  public async verifyRemote(
    algorithm: PqcSignatureAlgorithm,
    payloadBase64: string,
    signatureBase64: string,
    publicKeyBase64: string,
    options: RequestOptions = {},
  ): Promise<{ valid: boolean; algorithm: PqcSignatureAlgorithm }> {
    assertNonEmptyString(payloadBase64, 'payloadBase64');
    assertNonEmptyString(signatureBase64, 'signatureBase64');
    assertNonEmptyString(publicKeyBase64, 'publicKeyBase64');
    return this.client.request(
      '/v1/quantum/verify',
      'POST',
      { algorithm, payload: payloadBase64, signature: signatureBase64, publicKey: publicKeyBase64 },
      true,
      options,
    );
  }

  public async fetchEntropy(
    bytes = 64,
    options: RequestOptions = {},
  ): Promise<{ entropyHex: string; source: 'QRNG' | 'CSPRNG-HYBRID'; bytes: number }> {
    assertPositiveInt(bytes, 'bytes', 4096);
    return this.client.request(`/v1/quantum/entropy?bytes=${bytes}`, 'GET', undefined, true, options);
  }

  public getAttestation(options: RequestOptions = {}): Promise<{
    tlsProtocol: string;
    kem: PqcKemAlgorithm;
    signature: PqcSignatureAlgorithm;
    fipsReady: boolean;
    verifiedAt: string;
  }> {
    return this.client.request('/v1/quantum/attestation', 'GET', undefined, true, options);
  }
}
