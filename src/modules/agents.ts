import { AromBaseClient } from '../core/client.js';
import { assertNonEmptyString, buildQueryString } from '../core/validators.js';
import {
  AgentConfig,
  AgentRun,
  CreateAgentInput,
  PaginatedResponse,
  PaginationOptions,
  RequestOptions,
  SseEvent,
} from '../types/index.js';

export class AromAgentsModule {
  constructor(private readonly client: AromBaseClient) {}

  public create(input: CreateAgentInput, options: RequestOptions = {}): Promise<AgentConfig> {
    assertNonEmptyString(input.name, 'name');
    assertNonEmptyString(input.instructions, 'instructions');
    return this.client.request<AgentConfig>(
      '/v1/agents',
      'POST',
      {
        ...input,
        model: input.model ?? 'euler-one-900b',
        securityDomain: input.securityDomain ?? 'RESTRICTED',
        strictDeterminism: input.strictDeterminism ?? true,
      },
      true,
      options,
    );
  }

  public get(agentId: string, options: RequestOptions = {}): Promise<AgentConfig> {
    assertNonEmptyString(agentId, 'agentId');
    return this.client.request(`/v1/agents/${encodeURIComponent(agentId)}`, 'GET', undefined, true, options);
  }

  public list(
    pagination: PaginationOptions = {},
    options: RequestOptions = {},
  ): Promise<PaginatedResponse<AgentConfig>> {
    const qs = buildQueryString({ limit: pagination.limit, cursor: pagination.cursor });
    return this.client.request(`/v1/agents${qs}`, 'GET', undefined, true, options);
  }

  public update(
    agentId: string,
    patch: Partial<CreateAgentInput>,
    options: RequestOptions = {},
  ): Promise<AgentConfig> {
    assertNonEmptyString(agentId, 'agentId');
    return this.client.request(
      `/v1/agents/${encodeURIComponent(agentId)}`,
      'PATCH',
      patch,
      true,
      options,
    );
  }

  public delete(agentId: string, options: RequestOptions = {}): Promise<{ deleted: boolean }> {
    assertNonEmptyString(agentId, 'agentId');
    return this.client.request(`/v1/agents/${encodeURIComponent(agentId)}`, 'DELETE', undefined, true, options);
  }

  public run(
    agentId: string,
    input: string,
    options: RequestOptions = {},
  ): Promise<AgentRun> {
    assertNonEmptyString(agentId, 'agentId');
    assertNonEmptyString(input, 'input');
    return this.client.request(
      `/v1/agents/${encodeURIComponent(agentId)}/runs`,
      'POST',
      { input },
      true,
      options,
    );
  }

  public async *streamRun(
    agentId: string,
    input: string,
    options: RequestOptions = {},
  ): AsyncGenerator<SseEvent, void, unknown> {
    assertNonEmptyString(agentId, 'agentId');
    assertNonEmptyString(input, 'input');
    yield* this.client.streamSse(
      `/v1/agents/${encodeURIComponent(agentId)}/runs/stream`,
      'POST',
      { input },
      true,
      options,
    );
  }

  public getRun(agentId: string, runId: string, options: RequestOptions = {}): Promise<AgentRun> {
    assertNonEmptyString(agentId, 'agentId');
    assertNonEmptyString(runId, 'runId');
    return this.client.request(
      `/v1/agents/${encodeURIComponent(agentId)}/runs/${encodeURIComponent(runId)}`,
      'GET',
      undefined,
      true,
      options,
    );
  }

  public listRuns(
    agentId: string,
    pagination: PaginationOptions = {},
    options: RequestOptions = {},
  ): Promise<PaginatedResponse<AgentRun>> {
    assertNonEmptyString(agentId, 'agentId');
    const qs = buildQueryString({ limit: pagination.limit, cursor: pagination.cursor });
    return this.client.request(
      `/v1/agents/${encodeURIComponent(agentId)}/runs${qs}`,
      'GET',
      undefined,
      true,
      options,
    );
  }

  public cancelRun(agentId: string, runId: string, options: RequestOptions = {}): Promise<AgentRun> {
    assertNonEmptyString(agentId, 'agentId');
    assertNonEmptyString(runId, 'runId');
    return this.client.request(
      `/v1/agents/${encodeURIComponent(agentId)}/runs/${encodeURIComponent(runId)}/cancel`,
      'POST',
      undefined,
      true,
      options,
    );
  }
}
