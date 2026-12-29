import { AromBaseClient } from '../core/client.js';
import { assertNonEmptyString, assertStringArray } from '../core/validators.js';
import {
  AirgapStatus,
  GovernancePolicy,
  PolicyEvaluationResult,
  RequestOptions,
  SecurityClassification,
} from '../types/index.js';

export class AromGovernanceModule {
  constructor(private readonly client: AromBaseClient) {}

  public listPolicies(options: RequestOptions = {}): Promise<{ policies: GovernancePolicy[] }> {
    return this.client.request('/v1/governance/policies', 'GET', undefined, true, options);
  }

  public getPolicy(policyId: string, options: RequestOptions = {}): Promise<GovernancePolicy> {
    assertNonEmptyString(policyId, 'policyId');
    return this.client.request(
      `/v1/governance/policies/${encodeURIComponent(policyId)}`,
      'GET',
      undefined,
      true,
      options,
    );
  }

  public createPolicy(
    input: {
      name: string;
      description?: string | undefined;
      rules: string[];
      securityDomain?: SecurityClassification | undefined;
      enabled?: boolean | undefined;
    },
    options: RequestOptions = {},
  ): Promise<GovernancePolicy> {
    assertNonEmptyString(input.name, 'name');
    assertStringArray(input.rules, 'rules');
    return this.client.request(
      '/v1/governance/policies',
      'POST',
      {
        ...input,
        securityDomain: input.securityDomain ?? 'RESTRICTED',
        enabled: input.enabled ?? true,
      },
      true,
      options,
    );
  }

  public updatePolicy(
    policyId: string,
    patch: Partial<{ name: string; description: string; rules: string[]; enabled: boolean }>,
    options: RequestOptions = {},
  ): Promise<GovernancePolicy> {
    assertNonEmptyString(policyId, 'policyId');
    return this.client.request(
      `/v1/governance/policies/${encodeURIComponent(policyId)}`,
      'PATCH',
      patch,
      true,
      options,
    );
  }

  public evaluate(
    input: {
      action: string;
      resource: string;
      securityDomain?: SecurityClassification | undefined;
      context?: Record<string, unknown> | undefined;
    },
    options: RequestOptions = {},
  ): Promise<PolicyEvaluationResult> {
    assertNonEmptyString(input.action, 'action');
    assertNonEmptyString(input.resource, 'resource');
    return this.client.request('/v1/governance/evaluate', 'POST', input, true, options);
  }

  public getAirgapStatus(options: RequestOptions = {}): Promise<AirgapStatus> {
    return this.client.request('/v1/governance/airgap', 'GET', undefined, true, options);
  }
}
