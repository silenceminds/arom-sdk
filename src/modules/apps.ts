import { AromBaseClient } from '../core/client.js';
import { AromValidationError } from '../core/errors.js';
import { assertNonEmptyString, assertPositiveInt, buildQueryString } from '../core/validators.js';
import type { RequestOptions, SecurityClassification } from '../types/index.js';
import { buildEnclavefile, type EnclaveCapability, type EnclaveDeckSpec } from './enclave.js';
import type { DockerCreateContainerInput } from './docker.js';

export type AromAppTarget =
  | 'arkm-elf'
  | 'enclave-deck'
  | 'docker-container'
  | 'valence-vl'
  | 'signum-web'
  | 'apex-extension'
  | 'edge-web';

export interface AromAppManifest {
  id: string;
  name: string;
  version: string;
  description?: string | undefined;
  entry: string;
  targets: AromAppTarget[];
  securityDomain: SecurityClassification;
  capabilities: EnclaveCapability[];
  ports: Array<{ host: number; internal: number; protocol?: 'tcp' | 'udp' }>;
  env: Record<string, string>;
  resources: {
    cpuCores: number;
    memoryMb: number;
    diskMb?: number | undefined;
  };
  signum?: {
    enabled: boolean;
    subdomain?: string | undefined;
    requireKey512?: boolean | undefined;
  } | undefined;
  tags?: string[] | undefined;
}

export interface AromAppScaffoldFile {
  path: string;
  content: string;
}

export interface AromAppDeployment {
  deploymentId: string;
  appId: string;
  version: string;
  targets: AromAppTarget[];
  status: 'QUEUED' | 'BUILDING' | 'SCANNING' | 'DEPLOYING' | 'RUNNING' | 'FAILED';
  endpoints: Record<string, string>;
  createdAt: string;
  updatedAt: string;
}

const APP_ID_RE = /^[a-z0-9][a-z0-9._-]{1,62}[a-z0-9]$/;
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$/;

export function createAppManifest(
  input: Omit<AromAppManifest, 'securityDomain' | 'capabilities' | 'ports' | 'env' | 'resources'> &
    Partial<Pick<AromAppManifest, 'securityDomain' | 'capabilities' | 'ports' | 'env' | 'resources'>>,
): AromAppManifest {
  const manifest: AromAppManifest = {
    id: input.id.trim().toLowerCase(),
    name: input.name.trim(),
    version: input.version.trim(),
    description: input.description,
    entry: input.entry.trim(),
    targets: [...new Set(input.targets)],
    securityDomain: input.securityDomain ?? 'RESTRICTED',
    capabilities: input.capabilities ? [...new Set(input.capabilities)] : [],
    ports: input.ports ?? [],
    env: input.env ?? {},
    resources: {
      cpuCores: input.resources?.cpuCores ?? 1,
      memoryMb: input.resources?.memoryMb ?? 64,
      diskMb: input.resources?.diskMb,
    },
    signum: input.signum,
    tags: input.tags,
  };
  const validation = validateAppManifest(manifest);
  if (!validation.valid) {
    throw new AromValidationError(`Invalid AROM app manifest: ${validation.errors.join('; ')}`);
  }
  return manifest;
}

export function validateAppManifest(manifest: AromAppManifest): { valid: boolean; errors: string[] } {
  const errors: string[] = [];
  if (!APP_ID_RE.test(manifest.id)) {
    errors.push('"id" must be 3-64 lowercase alphanumeric/._- chars.');
  }
  if (!manifest.name || manifest.name.trim().length < 2) {
    errors.push('"name" must be at least 2 characters.');
  }
  if (!SEMVER_RE.test(manifest.version)) {
    errors.push('"version" must be valid semver (e.g. 1.0.0).');
  }
  if (!manifest.entry || manifest.entry.trim().length === 0) {
    errors.push('"entry" must be a non-empty entrypoint path.');
  }
  if (!Array.isArray(manifest.targets) || manifest.targets.length === 0) {
    errors.push('"targets" must include at least one AROM target.');
  }
  if (!Number.isFinite(manifest.resources.cpuCores) || manifest.resources.cpuCores < 0.1 || manifest.resources.cpuCores > 64) {
    errors.push('"resources.cpuCores" must be between 0.1 and 64.');
  }
  if (!Number.isInteger(manifest.resources.memoryMb) || manifest.resources.memoryMb < 1 || manifest.resources.memoryMb > 262_144) {
    errors.push('"resources.memoryMb" must be an integer between 1 and 262144.');
  }
  for (const p of manifest.ports) {
    if (!Number.isInteger(p.host) || p.host < 1 || p.host > 65535 || !Number.isInteger(p.internal) || p.internal < 1 || p.internal > 65535) {
      errors.push(`Invalid port mapping ${p.host}:${p.internal}.`);
    }
  }
  return { valid: errors.length === 0, errors };
}

/**
 * Generates ready-to-run starter files for an AROM ecosystem app across its selected targets.
 */
export function scaffoldAromApp(manifest: AromAppManifest): AromAppScaffoldFile[] {
  const check = validateAppManifest(manifest);
  if (!check.valid) {
    throw new AromValidationError(`Cannot scaffold invalid manifest: ${check.errors.join('; ')}`);
  }

  const files: AromAppScaffoldFile[] = [
    {
      path: 'arom.app.json',
      content: `${JSON.stringify(manifest, null, 2)}\n`,
    },
  ];

  const primaryPort = manifest.ports[0]?.internal ?? 8080;

  if (manifest.targets.includes('enclave-deck')) {
    files.push({
      path: 'Enclavefile',
      content: buildEnclavefile({
        from: 'arkm/minimal:1',
        workdir: '/app',
        copy: [{ src: '.', dest: '/app' }],
        env: manifest.env,
        expose: manifest.ports.map(p => p.internal),
        cmd: [manifest.entry],
      }),
    });
  }

  if (manifest.targets.includes('docker-container')) {
    const exposeLines = manifest.ports.map(p => `EXPOSE ${p.internal}`).join('\n');
    files.push({
      path: 'Dockerfile',
      content: [
        'FROM node:22-alpine',
        'RUN addgroup -S arom && adduser -S arom -G arom',
        'WORKDIR /app',
        'COPY --chown=arom:arom . .',
        'USER arom',
        ...(exposeLines ? [exposeLines] : []),
        `CMD ["node", "${manifest.entry}"]`,
        '',
      ].join('\n'),
    });
  }

  if (manifest.targets.includes('valence-vl')) {
    files.push({
      path: 'main.vl',
      content: [
        'target(64)',
        `# ${manifest.name} (${manifest.id}@${manifest.version})`,
        'region app_buf = arena.scope()',
        'with app_buf:',
        `    print "AROM App Ready: ${manifest.id}"`,
        '',
      ].join('\n'),
    });
  }

  if (manifest.targets.includes('apex-extension')) {
    files.push({
      path: 'SKILL.md',
      content: [
        '---',
        `name: ${manifest.id}`,
        `description: ${manifest.description ?? manifest.name}`,
        '---',
        '',
        `# ${manifest.name}`,
        '',
        `Version: \`${manifest.version}\``,
        '',
        'Run inside AROM Apex Console or any MCP-compatible agent harness.',
        '',
      ].join('\n'),
    });
  }

  if (manifest.targets.includes('edge-web') || manifest.targets.includes('signum-web')) {
    files.push({
      path: 'src/index.ts',
      content: [
        "import { AromClient } from '@arom-sys/sdk';",
        '',
        'export const arom = new AromClient({',
        '  apiKey: process.env.AROM_API_KEY,',
        '  apiSecret: process.env.AROM_API_SECRET,',
        '});',
        '',
        `export const APP_META = { id: '${manifest.id}', version: '${manifest.version}', port: ${primaryPort} };`,
        '',
        'export async function health() {',
        '  return arom.telemetry.getHealth();',
        '}',
        '',
      ].join('\n'),
    });
  }

  return files;
}

/**
 * Unified App Builder & Publisher module so anyone using `@arom-sys/sdk`
 * can scaffold, validate, package, security-scan, and deploy apps directly onto the AROM ecosystem.
 */
export class AromAppsModule {
  constructor(private readonly client: AromBaseClient) {}

  public createManifest(
    input: Parameters<typeof createAppManifest>[0],
  ): AromAppManifest {
    return createAppManifest(input);
  }

  public validateManifest(manifest: AromAppManifest): { valid: boolean; errors: string[] } {
    return validateAppManifest(manifest);
  }

  public scaffold(manifest: AromAppManifest): AromAppScaffoldFile[] {
    return scaffoldAromApp(manifest);
  }

  public toEnclaveDeckSpec(manifest: AromAppManifest, imageRef: string): EnclaveDeckSpec {
    return {
      name: manifest.id,
      image: imageRef,
      memPages: Math.max(1, Math.ceil((manifest.resources.memoryMb * 1024 * 1024) / 4096)),
      capabilities: manifest.capabilities,
      env: manifest.env,
      ports: manifest.ports.map(p => ({ host: p.host, deck: p.internal, protocol: p.protocol ?? 'tcp' })),
    };
  }

  public toDockerContainerInput(manifest: AromAppManifest, imageRef: string): DockerCreateContainerInput {
    return {
      name: manifest.id,
      image: imageRef,
      env: manifest.env,
      memoryBytes: manifest.resources.memoryMb * 1024 * 1024,
      nanoCpus: Math.round(manifest.resources.cpuCores * 1_000_000_000),
      ports: manifest.ports.map(p => ({ host: p.host, container: p.internal, protocol: p.protocol ?? 'tcp' })),
      labels: {
        'arom.app.id': manifest.id,
        'arom.app.version': manifest.version,
        'arom.security.domain': manifest.securityDomain,
      },
    };
  }

  public buildDeploymentPlan(manifest: AromAppManifest): { appId: string; steps: string[] } {
    const check = validateAppManifest(manifest);
    if (!check.valid) {
      throw new AromValidationError(`Invalid manifest: ${check.errors.join('; ')}`);
    }
    const steps: string[] = [
      'validate-manifest',
      'anvil-static-security-scan',
      'sign-artifact-hmac-or-ed25519',
    ];
    for (const target of manifest.targets) {
      steps.push(`deploy:${target}`);
    }
    if (manifest.signum?.enabled) {
      steps.push('signum-bind-tunnel');
    }
    steps.push('register-telemetry-healthcheck');
    return { appId: manifest.id, steps };
  }

  // ---- Remote AROM App Registry & Deployment APIs ----

  public async register(manifest: AromAppManifest, options: RequestOptions = {}): Promise<AromAppManifest> {
    const check = validateAppManifest(manifest);
    if (!check.valid) {
      throw new AromValidationError(`Invalid manifest: ${check.errors.join('; ')}`);
    }
    return this.client.request('/v1/apps', 'POST', manifest, true, options);
  }

  public async get(appId: string, options: RequestOptions = {}): Promise<AromAppManifest> {
    assertNonEmptyString(appId, 'appId');
    return this.client.request(`/v1/apps/${encodeURIComponent(appId)}`, 'GET', undefined, true, options);
  }

  public list(
    params: { target?: AromAppTarget; limit?: number } = {},
    options: RequestOptions = {},
  ): Promise<{ apps: AromAppManifest[] }> {
    const qs = buildQueryString(params);
    return this.client.request(`/v1/apps${qs}`, 'GET', undefined, true, options);
  }

  public async delete(appId: string, options: RequestOptions = {}): Promise<{ deleted: boolean }> {
    assertNonEmptyString(appId, 'appId');
    return this.client.request(`/v1/apps/${encodeURIComponent(appId)}`, 'DELETE', undefined, true, options);
  }

  public async publish(
    appId: string,
    artifact: { version: string; sha256: string; signature?: string; targets?: AromAppTarget[] },
    options: RequestOptions = {},
  ): Promise<{ published: boolean; releaseId: string }> {
    assertNonEmptyString(appId, 'appId');
    assertNonEmptyString(artifact.version, 'version');
    assertNonEmptyString(artifact.sha256, 'sha256');
    return this.client.request(`/v1/apps/${encodeURIComponent(appId)}/releases`, 'POST', artifact, true, options);
  }

  public async deploy(
    appId: string,
    params: { version?: string; targets?: AromAppTarget[]; dryRun?: boolean } = {},
    options: RequestOptions = {},
  ): Promise<AromAppDeployment> {
    assertNonEmptyString(appId, 'appId');
    return this.client.request(`/v1/apps/${encodeURIComponent(appId)}/deploy`, 'POST', params, true, options);
  }

  public async getDeployment(
    appId: string,
    deploymentId: string,
    options: RequestOptions = {},
  ): Promise<AromAppDeployment> {
    assertNonEmptyString(appId, 'appId');
    assertNonEmptyString(deploymentId, 'deploymentId');
    return this.client.request(
      `/v1/apps/${encodeURIComponent(appId)}/deployments/${encodeURIComponent(deploymentId)}`,
      'GET',
      undefined,
      true,
      options,
    );
  }

  public async rollback(
    appId: string,
    targetVersion: string,
    options: RequestOptions = {},
  ): Promise<AromAppDeployment> {
    assertNonEmptyString(appId, 'appId');
    assertNonEmptyString(targetVersion, 'targetVersion');
    return this.client.request(
      `/v1/apps/${encodeURIComponent(appId)}/rollback`,
      'POST',
      { targetVersion },
      true,
      options,
    );
  }

  public async listReleases(
    appId: string,
    limit = 20,
    options: RequestOptions = {},
  ): Promise<{ releases: Array<{ releaseId: string; version: string; sha256: string; createdAt: string }> }> {
    assertNonEmptyString(appId, 'appId');
    assertPositiveInt(limit, 'limit', 100);
    const qs = buildQueryString({ limit });
    return this.client.request(`/v1/apps/${encodeURIComponent(appId)}/releases${qs}`, 'GET', undefined, true, options);
  }
}
