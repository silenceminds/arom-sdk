import { AromBaseClient } from '../core/client.js';
import { assertNonEmptyString, buildQueryString } from '../core/validators.js';
import {
  PaginatedResponse,
  PaginationOptions,
  RequestOptions,
  VaultPutOptions,
  VaultSecretMetadata,
  VaultSecretValue,
  VaultSnapshot,
} from '../types/index.js';

export class AromVaultModule {
  constructor(private readonly client: AromBaseClient) {}

  public putSecret(
    key: string,
    value: string,
    options: VaultPutOptions = {},
  ): Promise<VaultSecretMetadata> {
    assertNonEmptyString(key, 'key');
    if (typeof value !== 'string') {
      throw new Error('"value" must be a string.');
    }
    return this.client.request<VaultSecretMetadata>(
      `/v1/vault/secrets/${encodeURIComponent(key)}`,
      'PUT',
      {
        value,
        securityDomain: options.securityDomain ?? 'RESTRICTED',
        ...(options.ttlSeconds !== undefined ? { ttlSeconds: options.ttlSeconds } : {}),
        ...(options.metadata ? { metadata: options.metadata } : {}),
      },
      true,
      options,
    );
  }

  public getSecret(key: string, options: RequestOptions = {}): Promise<VaultSecretValue> {
    assertNonEmptyString(key, 'key');
    return this.client.request<VaultSecretValue>(
      `/v1/vault/secrets/${encodeURIComponent(key)}`,
      'GET',
      undefined,
      true,
      options,
    );
  }

  public deleteSecret(key: string, options: RequestOptions = {}): Promise<{ deleted: boolean }> {
    assertNonEmptyString(key, 'key');
    return this.client.request(
      `/v1/vault/secrets/${encodeURIComponent(key)}`,
      'DELETE',
      undefined,
      true,
      options,
    );
  }

  public listSecrets(
    pagination: PaginationOptions = {},
    options: RequestOptions = {},
  ): Promise<PaginatedResponse<VaultSecretMetadata>> {
    const qs = buildQueryString({ limit: pagination.limit, cursor: pagination.cursor });
    return this.client.request(`/v1/vault/secrets${qs}`, 'GET', undefined, true, options);
  }

  public createSnapshot(options: RequestOptions = {}): Promise<VaultSnapshot> {
    return this.client.request<VaultSnapshot>('/v1/vault/snapshots', 'POST', undefined, true, options);
  }

  public verifyIntegrity(
    key: string,
    expectedHash: string,
    options: RequestOptions = {},
  ): Promise<{ valid: boolean; actualHash: string }> {
    assertNonEmptyString(key, 'key');
    assertNonEmptyString(expectedHash, 'expectedHash');
    return this.client.request(
      `/v1/vault/secrets/${encodeURIComponent(key)}/verify`,
      'POST',
      { expectedHash },
      true,
      options,
    );
  }
}
