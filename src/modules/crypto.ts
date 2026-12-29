import { AromBaseClient } from '../core/client.js';
import {
  computeHmacSha256,
  constantTimeEqual,
  generateNonce,
  sha256Hex,
  verifyHmacSignature,
} from '../core/security.js';
import { assertNonEmptyString } from '../core/validators.js';
import { KeyDescriptor, RequestOptions } from '../types/index.js';

export class AromCryptoModule {
  constructor(private readonly client: AromBaseClient) {}

  /** Computes a local SHA-256 hex digest using Web Crypto. */
  public hashSha256(data: string): Promise<string> {
    return sha256Hex(data);
  }

  /** Signs a message locally with HMAC-SHA256 using Web Crypto (fails closed). */
  public signHmac(secret: string, message: string): Promise<string> {
    return computeHmacSha256(secret, message);
  }

  /** Constant-time string comparison to prevent timing side-channels. */
  public safeEqual(a: string, b: string): boolean {
    return constantTimeEqual(a, b);
  }

  /** Generates a cryptographically secure random hex nonce. */
  public nonce(byteLength = 16): string {
    return generateNonce(byteLength);
  }

  /** Verifies a timestamped HMAC-SHA256 webhook signature locally. */
  public verifyWebhook(params: {
    secret: string;
    payload: string;
    timestamp: string;
    signature: string;
    toleranceMs?: number;
  }): Promise<boolean> {
    return verifyHmacSignature(params);
  }

  public listKeys(options: RequestOptions = {}): Promise<{ keys: KeyDescriptor[] }> {
    return this.client.request('/v1/crypto/keys', 'GET', undefined, true, options);
  }

  public rotateKey(
    keyId: string,
    options: RequestOptions = {},
  ): Promise<{ oldKeyId: string; newKey: KeyDescriptor }> {
    assertNonEmptyString(keyId, 'keyId');
    return this.client.request(
      `/v1/crypto/keys/${encodeURIComponent(keyId)}/rotate`,
      'POST',
      undefined,
      true,
      options,
    );
  }

  public revokeKey(keyId: string, options: RequestOptions = {}): Promise<{ revoked: boolean; keyId: string }> {
    assertNonEmptyString(keyId, 'keyId');
    return this.client.request(
      `/v1/crypto/keys/${encodeURIComponent(keyId)}/revoke`,
      'POST',
      undefined,
      true,
      options,
    );
  }
}
