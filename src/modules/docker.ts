import { AromBaseClient } from '../core/client.js';
import { assertNonEmptyString, buildQueryString } from '../core/validators.js';
import type { RequestOptions } from '../types/index.js';
import type { EnclaveDeckSpec } from './enclave.js';

export interface DockerContainer {
  id: string;
  name: string;
  image: string;
  state: 'created' | 'running' | 'paused' | 'restarting' | 'exited' | 'dead';
  status: string;
  ports: Array<{ privatePort: number; publicPort?: number; type: 'tcp' | 'udp' }>;
  networks: string[];
  labels: Record<string, string>;
  createdAt: string;
}

export interface DockerCreateContainerInput {
  name: string;
  image: string;
  cmd?: string[] | undefined;
  env?: Record<string, string> | undefined;
  ports?: Array<{ host: number; container: number; protocol?: 'tcp' | 'udp' }> | undefined;
  volumes?: string[] | undefined;
  network?: string | undefined;
  memoryBytes?: number | undefined;
  nanoCpus?: number | undefined;
  restartPolicy?: 'no' | 'always' | 'unless-stopped' | 'on-failure' | undefined;
  labels?: Record<string, string> | undefined;
}

export interface DockerImage {
  id: string;
  repoTags: string[];
  sizeBytes: number;
  createdAt: string;
}

export interface DockerNetwork {
  id: string;
  name: string;
  driver: string;
  subnet?: string | undefined;
  internal: boolean;
}

export interface DockerVolume {
  name: string;
  driver: string;
  mountpoint: string;
  createdAt: string;
}

export interface DockerSystemInfo {
  serverVersion: string;
  os: string;
  arch: string;
  containersRunning: number;
  containersStopped: number;
  images: number;
  cpus: number;
  memTotalBytes: number;
}

/**
 * Direct Docker & OCI container integration with one-call conversion to **Enclave** Decks.
 */
export class AromDockerModule {
  constructor(private readonly client: AromBaseClient) {}

  /** Converts a Docker container configuration into a least-privilege Enclave Deck spec. */
  public toEnclaveDeckSpec(
    input: DockerCreateContainerInput,
    options: { memPages?: number } = {},
  ): EnclaveDeckSpec {
    const memPages =
      options.memPages ??
      (input.memoryBytes ? Math.max(1, Math.ceil(input.memoryBytes / 4096)) : 16_384);
    return {
      name: input.name,
      image: input.image,
      memPages,
      env: input.env,
      network: input.network,
      ports: input.ports?.map(p => ({
        host: p.host,
        deck: p.container,
        protocol: p.protocol ?? 'tcp',
      })),
      capabilities: [],
    };
  }

  public getInfo(options: RequestOptions = {}): Promise<DockerSystemInfo> {
    return this.client.request('/v1/docker/info', 'GET', undefined, true, options);
  }

  public ping(options: RequestOptions = {}): Promise<{ ok: boolean; apiVersion: string }> {
    return this.client.request('/v1/docker/ping', 'GET', undefined, true, options);
  }

  // ---- Containers ----

  public listContainers(
    all = false,
    options: RequestOptions = {},
  ): Promise<{ containers: DockerContainer[] }> {
    const qs = buildQueryString({ all });
    return this.client.request(`/v1/docker/containers${qs}`, 'GET', undefined, true, options);
  }

  public async getContainer(idOrName: string, options: RequestOptions = {}): Promise<DockerContainer> {
    assertNonEmptyString(idOrName, 'idOrName');
    return this.client.request(
      `/v1/docker/containers/${encodeURIComponent(idOrName)}`,
      'GET',
      undefined,
      true,
      options,
    );
  }

  public async createContainer(
    input: DockerCreateContainerInput,
    options: RequestOptions = {},
  ): Promise<DockerContainer> {
    assertNonEmptyString(input.name, 'name');
    assertNonEmptyString(input.image, 'image');
    return this.client.request('/v1/docker/containers', 'POST', input, true, options);
  }

  public async startContainer(idOrName: string, options: RequestOptions = {}): Promise<{ started: boolean }> {
    assertNonEmptyString(idOrName, 'idOrName');
    return this.client.request(
      `/v1/docker/containers/${encodeURIComponent(idOrName)}/start`,
      'POST',
      undefined,
      true,
      options,
    );
  }

  public async stopContainer(
    idOrName: string,
    timeoutSeconds = 10,
    options: RequestOptions = {},
  ): Promise<{ stopped: boolean }> {
    assertNonEmptyString(idOrName, 'idOrName');
    return this.client.request(
      `/v1/docker/containers/${encodeURIComponent(idOrName)}/stop`,
      'POST',
      { timeoutSeconds },
      true,
      options,
    );
  }

  public async restartContainer(idOrName: string, options: RequestOptions = {}): Promise<{ restarted: boolean }> {
    assertNonEmptyString(idOrName, 'idOrName');
    return this.client.request(
      `/v1/docker/containers/${encodeURIComponent(idOrName)}/restart`,
      'POST',
      undefined,
      true,
      options,
    );
  }

  public async removeContainer(
    idOrName: string,
    force = false,
    options: RequestOptions = {},
  ): Promise<{ removed: boolean }> {
    assertNonEmptyString(idOrName, 'idOrName');
    const qs = buildQueryString({ force });
    return this.client.request(
      `/v1/docker/containers/${encodeURIComponent(idOrName)}${qs}`,
      'DELETE',
      undefined,
      true,
      options,
    );
  }

  public async getLogs(
    idOrName: string,
    tail = 200,
    options: RequestOptions = {},
  ): Promise<{ logs: string }> {
    assertNonEmptyString(idOrName, 'idOrName');
    const qs = buildQueryString({ tail });
    return this.client.request(
      `/v1/docker/containers/${encodeURIComponent(idOrName)}/logs${qs}`,
      'GET',
      undefined,
      true,
      options,
    );
  }

  public async exec(
    idOrName: string,
    command: string[],
    options: RequestOptions = {},
  ): Promise<{ exitCode: number; stdout: string; stderr: string }> {
    assertNonEmptyString(idOrName, 'idOrName');
    if (!Array.isArray(command) || command.length === 0) {
      throw new Error('"command" must be a non-empty string array.');
    }
    return this.client.request(
      `/v1/docker/containers/${encodeURIComponent(idOrName)}/exec`,
      'POST',
      { command },
      true,
      options,
    );
  }

  // ---- Images, Networks & Volumes ----

  public listImages(options: RequestOptions = {}): Promise<{ images: DockerImage[] }> {
    return this.client.request('/v1/docker/images', 'GET', undefined, true, options);
  }

  public async pullImage(
    reference: string,
    options: RequestOptions = {},
  ): Promise<{ pulled: boolean; digest: string }> {
    assertNonEmptyString(reference, 'reference');
    return this.client.request('/v1/docker/images/pull', 'POST', { reference }, true, options);
  }

  public async removeImage(reference: string, force = false, options: RequestOptions = {}): Promise<{ removed: boolean }> {
    assertNonEmptyString(reference, 'reference');
    const qs = buildQueryString({ force });
    return this.client.request(`/v1/docker/images/${encodeURIComponent(reference)}${qs}`, 'DELETE', undefined, true, options);
  }

  public listNetworks(options: RequestOptions = {}): Promise<{ networks: DockerNetwork[] }> {
    return this.client.request('/v1/docker/networks', 'GET', undefined, true, options);
  }

  public async createNetwork(
    input: { name: string; driver?: string; subnet?: string; internal?: boolean },
    options: RequestOptions = {},
  ): Promise<DockerNetwork> {
    assertNonEmptyString(input.name, 'name');
    return this.client.request('/v1/docker/networks', 'POST', input, true, options);
  }

  public listVolumes(options: RequestOptions = {}): Promise<{ volumes: DockerVolume[] }> {
    return this.client.request('/v1/docker/volumes', 'GET', undefined, true, options);
  }

  public async createVolume(
    input: { name: string; driver?: string },
    options: RequestOptions = {},
  ): Promise<DockerVolume> {
    assertNonEmptyString(input.name, 'name');
    return this.client.request('/v1/docker/volumes', 'POST', input, true, options);
  }
}
