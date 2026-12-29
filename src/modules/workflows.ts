import { AromBaseClient } from '../core/client.js';
import { assertNonEmptyString, buildQueryString } from '../core/validators.js';
import {
  PaginatedResponse,
  PaginationOptions,
  RequestOptions,
  SecurityClassification,
  WorkflowDefinition,
  WorkflowExecution,
  WorkflowStep,
} from '../types/index.js';

export class AromWorkflowsModule {
  constructor(private readonly client: AromBaseClient) {}

  public create(
    input: {
      name: string;
      description?: string | undefined;
      steps: WorkflowStep[];
      securityDomain?: SecurityClassification | undefined;
    },
    options: RequestOptions = {},
  ): Promise<WorkflowDefinition> {
    assertNonEmptyString(input.name, 'name');
    if (!Array.isArray(input.steps) || input.steps.length === 0) {
      throw new Error('"steps" must be a non-empty array.');
    }
    return this.client.request(
      '/v1/workflows',
      'POST',
      {
        ...input,
        securityDomain: input.securityDomain ?? 'RESTRICTED',
      },
      true,
      options,
    );
  }

  public get(workflowId: string, options: RequestOptions = {}): Promise<WorkflowDefinition> {
    assertNonEmptyString(workflowId, 'workflowId');
    return this.client.request(
      `/v1/workflows/${encodeURIComponent(workflowId)}`,
      'GET',
      undefined,
      true,
      options,
    );
  }

  public list(
    pagination: PaginationOptions = {},
    options: RequestOptions = {},
  ): Promise<PaginatedResponse<WorkflowDefinition>> {
    const qs = buildQueryString({ limit: pagination.limit, cursor: pagination.cursor });
    return this.client.request(`/v1/workflows${qs}`, 'GET', undefined, true, options);
  }

  public validate(
    steps: WorkflowStep[],
    options: RequestOptions = {},
  ): Promise<{ valid: boolean; errors: string[] }> {
    return this.client.request('/v1/workflows/validate', 'POST', { steps }, true, options);
  }

  public execute(
    workflowId: string,
    input: Record<string, unknown> = {},
    options: RequestOptions = {},
  ): Promise<WorkflowExecution> {
    assertNonEmptyString(workflowId, 'workflowId');
    return this.client.request(
      `/v1/workflows/${encodeURIComponent(workflowId)}/execute`,
      'POST',
      { input },
      true,
      options,
    );
  }

  public getExecution(executionId: string, options: RequestOptions = {}): Promise<WorkflowExecution> {
    assertNonEmptyString(executionId, 'executionId');
    return this.client.request(
      `/v1/workflows/executions/${encodeURIComponent(executionId)}`,
      'GET',
      undefined,
      true,
      options,
    );
  }

  public cancelExecution(executionId: string, options: RequestOptions = {}): Promise<WorkflowExecution> {
    assertNonEmptyString(executionId, 'executionId');
    return this.client.request(
      `/v1/workflows/executions/${encodeURIComponent(executionId)}/cancel`,
      'POST',
      undefined,
      true,
      options,
    );
  }
}
