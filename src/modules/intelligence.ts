import { AromBaseClient } from '../core/client.js';
import { EulerInferenceOptions, EulerInferenceResult } from '../types/index.js';

export class AromIntelligenceModule {
  constructor(private readonly client: AromBaseClient) {}

  public async infer(prompt: string, options: EulerInferenceOptions = {}): Promise<EulerInferenceResult> {
    return (this.client as any).executeRequest(
      '/v1/intelligence/infer',
      'POST',
      {
        prompt,
        model: options.model ?? 'euler-one-900b',
        strictDeterminism: options.strictDeterminism ?? true,
        temperature: options.temperature ?? 0.0,
        maxTokens: options.maxTokens ?? 4096,
        securityDomain: options.securityDomain ?? 'RESTRICTED',
      },
      true
    );
  }

  public async *streamInfer(prompt: string, options: EulerInferenceOptions = {}): AsyncGenerator<string, void, unknown> {
    yield* (this.client as any).executeStream(
      '/v1/intelligence/infer/stream',
      'POST',
      {
        prompt,
        model: options.model ?? 'euler-one-900b',
        strictDeterminism: options.strictDeterminism ?? true,
        temperature: options.temperature ?? 0.0,
        maxTokens: options.maxTokens ?? 4096,
        securityDomain: options.securityDomain ?? 'RESTRICTED',
      },
      true
    );
  }

  public async verifyProof(hypothesis: string, contextRules: string[]): Promise<{ valid: boolean; proofTree: string }> {
    return (this.client as any).executeRequest(
      '/v1/intelligence/prove',
      'POST',
      { hypothesis, contextRules },
      true
    );
  }
}