import { AromBaseClient } from '../core/client.js';
import { assertSafeExternalUrl } from '../core/security.js';
import { assertNonEmptyString, buildQueryString } from '../core/validators.js';
import type { RequestOptions, SseEvent } from '../types/index.js';

export const APEX_AGENT_MODES = ['build', 'cyber', 'freehand', 'vibe', 'plan', 'debug', 'ask'] as const;
export type ApexAgentMode = (typeof APEX_AGENT_MODES)[number];

export interface ApexSkillMetadata {
  id: string;
  name: string;
  description: string;
  pinned?: boolean | undefined;
  score?: number | undefined;
}

export interface ApexMcpServer {
  id: string;
  name: string;
  url: string;
  transport: 'stdio' | 'http';
  tools: string[];
  connected: boolean;
}

export interface ApexUsageStats {
  totalTokens: number;
  estimatedCostUsd: number;
  avgTokensPerSec: number;
  byModel: Record<string, { tokens: number; costUsd: number }>;
}

/**
 * Generates a valid `SKILL.md` file compatible with AROM APEX Console (`src/main/agent/skillLibrary.js`).
 */
export function buildApexSkillMarkdown(spec: {
  name: string;
  description: string;
  instructions: string;
}): string {
  return [
    '---',
    `name: ${spec.name.trim()}`,
    `description: ${spec.description.trim()}`,
    '---',
    '',
    spec.instructions.trim(),
    '',
  ].join('\n');
}

/**
 * Direct SDK client for **AROM APEX Console (AAC 2.1.0)**:
 * Agent modes (`build`, `cyber`, `freehand`, `vibe`, `plan`, `debug`, `ask`),
 * Viscousity 1 Cyber EC2 bridge, 512-slot agent fleet, Skills (`SKILL.md`), MCP connectors, and `.apex-memory`.
 */
export class AromApexModule {
  constructor(private readonly client: AromBaseClient) {}

  public buildSkillMarkdown(spec: Parameters<typeof buildApexSkillMarkdown>[0]): string {
    return buildApexSkillMarkdown(spec);
  }

  public listModes(): readonly ApexAgentMode[] {
    return APEX_AGENT_MODES;
  }

  public async runAgent(
    input: {
      message: string;
      mode?: ApexAgentMode | undefined;
      projectPath?: string | undefined;
      skills?: string[] | undefined;
      mcpServers?: string[] | undefined;
      sessionId?: string | undefined;
    },
    options: RequestOptions = {},
  ): Promise<{ sessionId: string; reply: string; toolsUsed: string[]; artifacts: string[] }> {
    assertNonEmptyString(input.message, 'message');
    return this.client.request(
      '/v1/apex/agent/run',
      'POST',
      { ...input, mode: input.mode ?? 'build' },
      true,
      options,
    );
  }

  public async *streamAgent(
    input: { message: string; mode?: ApexAgentMode; sessionId?: string },
    options: RequestOptions = {},
  ): AsyncGenerator<SseEvent, void, unknown> {
    assertNonEmptyString(input.message, 'message');
    yield* this.client.streamSse(
      '/v1/apex/agent/stream',
      'POST',
      { ...input, mode: input.mode ?? 'build' },
      true,
      options,
    );
  }

  public getFleetStatus(options: RequestOptions = {}): Promise<{
    maxSlots: number;
    activeSlots: number;
    providersConnected: string[];
  }> {
    return this.client.request('/v1/apex/fleet', 'GET', undefined, true, options);
  }

  // ---- Viscousity 1 (Cyber Mode EC2 Studio) ----

  public getViscousityStatus(options: RequestOptions = {}): Promise<{
    state: 'stopped' | 'starting' | 'running' | 'stopping';
    instanceId?: string | undefined;
    region?: string | undefined;
    studioReady: boolean;
  }> {
    return this.client.request('/v1/apex/viscousity/status', 'GET', undefined, true, options);
  }

  public startViscousity(options: RequestOptions = {}): Promise<{ starting: boolean; state: string }> {
    return this.client.request('/v1/apex/viscousity/start', 'POST', undefined, true, options);
  }

  public stopViscousity(options: RequestOptions = {}): Promise<{ stopping: boolean; state: string }> {
    return this.client.request('/v1/apex/viscousity/stop', 'POST', undefined, true, options);
  }

  // ---- Skills & MCP Connectors ----

  public async searchSkills(
    query: string,
    limit = 12,
    options: RequestOptions = {},
  ): Promise<{ skills: ApexSkillMetadata[] }> {
    assertNonEmptyString(query, 'query');
    const qs = buildQueryString({ query, limit });
    return this.client.request(`/v1/apex/skills/search${qs}`, 'GET', undefined, true, options);
  }

  public listMcpServers(options: RequestOptions = {}): Promise<{ servers: ApexMcpServer[] }> {
    return this.client.request('/v1/apex/mcp', 'GET', undefined, true, options);
  }

  public async registerMcpServer(
    input: { name: string; url: string; transport?: 'stdio' | 'http' },
    options: RequestOptions = {},
  ): Promise<ApexMcpServer> {
    assertNonEmptyString(input.name, 'name');
    assertSafeExternalUrl(input.url);
    return this.client.request('/v1/apex/mcp', 'POST', input, true, options);
  }

  public async callMcpTool(
    serverId: string,
    toolName: string,
    args: Record<string, unknown> = {},
    options: RequestOptions = {},
  ): Promise<{ result: unknown }> {
    assertNonEmptyString(serverId, 'serverId');
    assertNonEmptyString(toolName, 'toolName');
    return this.client.request(
      `/v1/apex/mcp/${encodeURIComponent(serverId)}/tools/${encodeURIComponent(toolName)}`,
      'POST',
      { arguments: args },
      true,
      options,
    );
  }

  // ---- Branch-Aware Memory & Usage ----

  public readMemory(
    scope: string,
    bucket: 'past' | 'present' | 'future' = 'present',
    options: RequestOptions = {},
  ): Promise<{ scope: string; bucket: string; entries: string[] }> {
    const qs = buildQueryString({ scope, bucket });
    return this.client.request(`/v1/apex/memory${qs}`, 'GET', undefined, true, options);
  }

  public getUsageStats(options: RequestOptions = {}): Promise<ApexUsageStats> {
    return this.client.request('/v1/apex/usage', 'GET', undefined, true, options);
  }
}
