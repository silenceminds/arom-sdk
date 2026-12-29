import { AromBaseClient } from '../core/client.js';
import { assertNonEmptyString, assertPositiveInt, buildQueryString } from '../core/validators.js';
import type { RequestOptions } from '../types/index.js';

/** Matches `ARKM_ENCLAVE_CTL_*` in `Enclave/shim/include/arkm_syscall.h`. */
export const ENCLAVE_CTL_OPS = {
  READY: 1,
  PAUSE: 2,
  UNPAUSE: 3,
  STOP: 4,
  FAIL: 5,
  CAP_GRANT: 6,
  CAP_REVOKE: 7,
  BIND_SHM: 8,
  BIND_SHIM_PID: 9,
  DESTROY: 10,
} as const;

export type EnclaveCtlOp = (typeof ENCLAVE_CTL_OPS)[keyof typeof ENCLAVE_CTL_OPS];

/** Matches `ARKM_ENCLAVE_SECRET_*` in `Enclave/shim/include/arkm_syscall.h`. */
export const ENCLAVE_SECRET_OPS = {
  REGISTER: 1,
  WIPE: 2,
  WIPE_ALL: 3,
} as const;

export type EnclaveCapability =
  | 'CAP_VFS_READ'
  | 'CAP_VFS_WRITE'
  | 'CAP_NET_BIND'
  | 'CAP_NET_CONNECT'
  | 'CAP_SHM_CHANNEL';

export type EnclaveDeckState = 'CREATED' | 'RUNNING' | 'PAUSED' | 'STOPPED' | 'FAILED' | 'DESTROYED';

export interface EnclaveDeckSpec {
  name: string;
  image: string;
  publicKey?: string | undefined;
  cpuMask?: string | undefined;
  memPages?: number | undefined;
  ioBpsLimit?: number | undefined;
  netBpsLimit?: number | undefined;
  capabilities?: EnclaveCapability[] | undefined;
  env?: Record<string, string> | undefined;
  network?: string | undefined;
  ports?: Array<{ host: number; deck: number; protocol?: 'tcp' | 'udp' }> | undefined;
}

export interface EnclaveDeck {
  deckId: number;
  domainId: number;
  name: string;
  image: string;
  state: EnclaveDeckState;
  cpuMask: string;
  memPages: number;
  capabilities: EnclaveCapability[];
  shimPid?: number | undefined;
  createdAt: string;
  updatedAt: string;
}

export interface EnclaveImage {
  ref: string;
  archivePath: string;
  sha256: string;
  ed25519Verified: boolean;
  pageAligned: boolean;
  sizeBytes: number;
  createdAt: string;
}

export interface EnclaveVolume {
  name: string;
  mountPath: string;
  sizeBytes: number;
  snapshots: string[];
  createdAt: string;
}

export interface EnclaveNetwork {
  name: string;
  subnet: string;
  dnsEnabled: boolean;
  allowedPorts: number[];
  attachedDecks: string[];
}

export interface EnclaveClusterStatus {
  nodeId: string;
  role: 'LEADER' | 'FOLLOWER';
  peers: Array<{ nodeId: string; address: string; authenticated: boolean; healthy: boolean }>;
  totalDecks: number;
  runningDecks: number;
}

export interface EnclavefileSpec {
  from: string;
  workdir?: string | undefined;
  copy?: Array<{ src: string; dest: string }> | undefined;
  run?: string[] | undefined;
  env?: Record<string, string> | undefined;
  expose?: number[] | undefined;
  cmd: string[];
}

/**
 * Generates a deterministic `Enclavefile` manifest string for `enclave-builder`.
 */
export function buildEnclavefile(spec: EnclavefileSpec): string {
  const lines: string[] = [`FROM ${spec.from}`];
  if (spec.workdir) lines.push(`WORKDIR ${spec.workdir}`);
  if (spec.copy) {
    for (const entry of spec.copy) {
      lines.push(`COPY ${entry.src} ${entry.dest}`);
    }
  }
  if (spec.env) {
    for (const [k, v] of Object.entries(spec.env)) {
      lines.push(`ENV ${k}=${v}`);
    }
  }
  if (spec.run) {
    for (const cmd of spec.run) {
      lines.push(`RUN ${cmd}`);
    }
  }
  if (spec.expose) {
    for (const port of spec.expose) {
      lines.push(`EXPOSE ${port}`);
    }
  }
  lines.push(`CMD ${JSON.stringify(spec.cmd)}`);
  return `${lines.join('\n')}\n`;
}

/**
 * Direct SDK client for the **Enclave** Ring-3 multi-process runtime
 * (`enclave-ctld`, `enclave-vfs`, `enclave-netd`, `enclave-builder`, `enclave-shim`).
 */
export class AromEnclaveModule {
  constructor(private readonly client: AromBaseClient) {}

  /** Renders an `Enclavefile` manifest string locally. */
  public buildEnclavefile(spec: EnclavefileSpec): string {
    return buildEnclavefile(spec);
  }

  // ---- Decks ----

  public async runDeck(spec: EnclaveDeckSpec, options: RequestOptions = {}): Promise<EnclaveDeck> {
    assertNonEmptyString(spec.name, 'name');
    assertNonEmptyString(spec.image, 'image');
    if (spec.memPages !== undefined) {
      assertPositiveInt(spec.memPages, 'memPages');
    }
    return this.client.request('/v1/enclave/decks', 'POST', spec, true, options);
  }

  public listDecks(all = false, options: RequestOptions = {}): Promise<{ decks: EnclaveDeck[] }> {
    const qs = buildQueryString({ all });
    return this.client.request(`/v1/enclave/decks${qs}`, 'GET', undefined, true, options);
  }

  public async getDeck(deckIdOrName: string | number, options: RequestOptions = {}): Promise<EnclaveDeck> {
    const id = String(deckIdOrName);
    assertNonEmptyString(id, 'deckIdOrName');
    return this.client.request(`/v1/enclave/decks/${encodeURIComponent(id)}`, 'GET', undefined, true, options);
  }

  public async controlDeck(
    deckId: number,
    op: EnclaveCtlOp,
    arg0 = 0,
    arg1 = 0,
    options: RequestOptions = {},
  ): Promise<{ deckId: number; op: EnclaveCtlOp; status: number }> {
    return this.client.request(
      `/v1/enclave/decks/${encodeURIComponent(String(deckId))}/ctl`,
      'POST',
      { op, arg0, arg1 },
      true,
      options,
    );
  }

  public pauseDeck(deckId: number, options: RequestOptions = {}) {
    return this.controlDeck(deckId, ENCLAVE_CTL_OPS.PAUSE, 0, 0, options);
  }

  public unpauseDeck(deckId: number, options: RequestOptions = {}) {
    return this.controlDeck(deckId, ENCLAVE_CTL_OPS.UNPAUSE, 0, 0, options);
  }

  public stopDeck(deckId: number, options: RequestOptions = {}) {
    return this.controlDeck(deckId, ENCLAVE_CTL_OPS.STOP, 0, 0, options);
  }

  public async removeDeck(deckIdOrName: string | number, force = false, options: RequestOptions = {}): Promise<{ removed: boolean }> {
    const id = String(deckIdOrName);
    assertNonEmptyString(id, 'deckIdOrName');
    const qs = buildQueryString({ force });
    return this.client.request(`/v1/enclave/decks/${encodeURIComponent(id)}${qs}`, 'DELETE', undefined, true, options);
  }

  public async getDeckLogs(
    deckIdOrName: string | number,
    tail = 200,
    options: RequestOptions = {},
  ): Promise<{ logs: string }> {
    const id = String(deckIdOrName);
    assertNonEmptyString(id, 'deckIdOrName');
    const qs = buildQueryString({ tail });
    return this.client.request(`/v1/enclave/decks/${encodeURIComponent(id)}/logs${qs}`, 'GET', undefined, true, options);
  }

  public async execInDeck(
    deckIdOrName: string | number,
    command: string[],
    options: RequestOptions = {},
  ): Promise<{ exitCode: number; stdout: string; stderr: string }> {
    const id = String(deckIdOrName);
    assertNonEmptyString(id, 'deckIdOrName');
    if (!Array.isArray(command) || command.length === 0) {
      throw new Error('"command" must be a non-empty string array.');
    }
    return this.client.request(
      `/v1/enclave/decks/${encodeURIComponent(id)}/exec`,
      'POST',
      { command },
      true,
      options,
    );
  }

  // ---- Capabilities & Volatile Secrets ----

  public async grantCapability(
    deckId: number,
    capability: EnclaveCapability,
    options: RequestOptions = {},
  ): Promise<{ granted: boolean; capabilities: EnclaveCapability[] }> {
    return this.client.request(
      `/v1/enclave/decks/${encodeURIComponent(String(deckId))}/caps`,
      'POST',
      { capability, op: ENCLAVE_CTL_OPS.CAP_GRANT },
      true,
      options,
    );
  }

  public async revokeCapability(
    deckId: number,
    capability: EnclaveCapability,
    options: RequestOptions = {},
  ): Promise<{ revoked: boolean; capabilities: EnclaveCapability[] }> {
    return this.client.request(
      `/v1/enclave/decks/${encodeURIComponent(String(deckId))}/caps/${encodeURIComponent(capability)}`,
      'DELETE',
      undefined,
      true,
      options,
    );
  }

  public async registerSecret(
    deckId: number,
    key: string,
    value: string,
    options: RequestOptions = {},
  ): Promise<{ registered: boolean; pageAlignedBytes: number }> {
    assertNonEmptyString(key, 'key');
    return this.client.request(
      `/v1/enclave/decks/${encodeURIComponent(String(deckId))}/secrets`,
      'POST',
      { op: ENCLAVE_SECRET_OPS.REGISTER, key, value },
      true,
      options,
    );
  }

  public async wipeSecrets(
    deckId: number,
    wipeAll = true,
    options: RequestOptions = {},
  ): Promise<{ wipedPages: number }> {
    return this.client.request(
      `/v1/enclave/decks/${encodeURIComponent(String(deckId))}/secrets/wipe`,
      'POST',
      { op: wipeAll ? ENCLAVE_SECRET_OPS.WIPE_ALL : ENCLAVE_SECRET_OPS.WIPE },
      true,
      options,
    );
  }

  // ---- Images (.enc archives) ----

  public async buildImage(
    input: { enclavefile: string; tag: string; outputPath?: string; signingKeyId?: string },
    options: RequestOptions = {},
  ): Promise<EnclaveImage> {
    assertNonEmptyString(input.enclavefile, 'enclavefile');
    assertNonEmptyString(input.tag, 'tag');
    return this.client.request('/v1/enclave/images/build', 'POST', input, true, options);
  }

  public async verifyImage(
    archiveRef: string,
    publicKey?: string,
    options: RequestOptions = {},
  ): Promise<{ valid: boolean; ed25519Verified: boolean; sha256: string; edirEntries: number }> {
    assertNonEmptyString(archiveRef, 'archiveRef');
    return this.client.request('/v1/enclave/images/verify', 'POST', { archiveRef, publicKey }, true, options);
  }

  public listImages(options: RequestOptions = {}): Promise<{ images: EnclaveImage[] }> {
    return this.client.request('/v1/enclave/images', 'GET', undefined, true, options);
  }

  // ---- Volumes & Snapshots (enclave-vfs) ----

  public listVolumes(options: RequestOptions = {}): Promise<{ volumes: EnclaveVolume[] }> {
    return this.client.request('/v1/enclave/volumes', 'GET', undefined, true, options);
  }

  public async createVolume(
    name: string,
    maxBytes?: number,
    options: RequestOptions = {},
  ): Promise<EnclaveVolume> {
    assertNonEmptyString(name, 'name');
    return this.client.request('/v1/enclave/volumes', 'POST', { name, maxBytes }, true, options);
  }

  public async createVolumeSnapshot(
    volumeName: string,
    snapshotName: string,
    options: RequestOptions = {},
  ): Promise<{ snapshotId: string; blockCount: number; createdAt: string }> {
    assertNonEmptyString(volumeName, 'volumeName');
    assertNonEmptyString(snapshotName, 'snapshotName');
    return this.client.request(
      `/v1/enclave/volumes/${encodeURIComponent(volumeName)}/snapshots`,
      'POST',
      { snapshotName },
      true,
      options,
    );
  }

  // ---- Virtual Networks (enclave-netd) ----

  public listNetworks(options: RequestOptions = {}): Promise<{ networks: EnclaveNetwork[] }> {
    return this.client.request('/v1/enclave/networks', 'GET', undefined, true, options);
  }

  public async createNetwork(
    input: { name: string; subnet?: string; dnsEnabled?: boolean; allowedPorts?: number[] },
    options: RequestOptions = {},
  ): Promise<EnclaveNetwork> {
    assertNonEmptyString(input.name, 'name');
    return this.client.request('/v1/enclave/networks', 'POST', input, true, options);
  }

  // ---- Compose & Cluster ----

  public async deployStack(
    stackToml: string,
    options: RequestOptions = {},
  ): Promise<{ stackId: string; decks: EnclaveDeck[] }> {
    assertNonEmptyString(stackToml, 'stackToml');
    return this.client.request('/v1/enclave/compose', 'POST', { stackToml }, true, options);
  }

  public getClusterStatus(options: RequestOptions = {}): Promise<EnclaveClusterStatus> {
    return this.client.request('/v1/enclave/cluster', 'GET', undefined, true, options);
  }
}
