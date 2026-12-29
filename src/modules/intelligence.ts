import { AromBaseClient } from '../core/client.js';
import {
  assertNonEmptyString,
  assertPositiveInt,
  assertRange,
  assertStringArray,
} from '../core/validators.js';
import {
  EmbeddingOptions,
  EmbeddingResult,
  EulerInferenceOptions,
  EulerInferenceResult,
  ModelDescriptor,
  ProofVerificationResult,
  RequestOptions,
  SafetyClassificationResult,
  SseEvent,
  TokenCountResult,
} from '../types/index.js';

function buildInferencePayload(prompt: string, options: EulerInferenceOptions) {
  assertNonEmptyString(prompt, 'prompt');
  if (options.temperature !== undefined) {
    assertRange(options.temperature, 0, 2, 'temperature');
  }
  if (options.topP !== undefined) {
    assertRange(options.topP, 0, 1, 'topP');
  }
  if (options.maxTokens !== undefined) {
    assertPositiveInt(options.maxTokens, 'maxTokens', 1_000_000);
  }
  return {
    prompt,
    model: options.model ?? 'euler-one-900b',
    strictDeterminism: options.strictDeterminism ?? true,
    temperature: options.temperature ?? 0.0,
    maxTokens: options.maxTokens ?? 4096,
    securityDomain: options.securityDomain ?? 'RESTRICTED',
    ...(options.topP !== undefined ? { topP: options.topP } : {}),
    ...(options.stopSequences ? { stopSequences: options.stopSequences } : {}),
    ...(options.seed !== undefined ? { seed: options.seed } : {}),
    ...(options.systemPrompt ? { systemPrompt: options.systemPrompt } : {}),
    ...(options.metadata ? { metadata: options.metadata } : {}),
  };
}

export class AromIntelligenceModule {
  constructor(private readonly client: AromBaseClient) {}

  public async infer(prompt: string, options: EulerInferenceOptions = {}): Promise<EulerInferenceResult> {
    return this.client.request<EulerInferenceResult>(
      '/v1/intelligence/infer',
      'POST',
      buildInferencePayload(prompt, options),
      true,
      options,
    );
  }

  public async *streamInfer(
    prompt: string,
    options: EulerInferenceOptions = {},
  ): AsyncGenerator<string, void, unknown> {
    yield* this.client.stream(
      '/v1/intelligence/infer/stream',
      'POST',
      buildInferencePayload(prompt, options),
      true,
      options,
    );
  }

  public async *streamInferEvents(
    prompt: string,
    options: EulerInferenceOptions = {},
  ): AsyncGenerator<SseEvent, void, unknown> {
    yield* this.client.streamSse(
      '/v1/intelligence/infer/stream',
      'POST',
      buildInferencePayload(prompt, options),
      true,
      options,
    );
  }

  public async batchInfer(
    prompts: string[],
    options: EulerInferenceOptions = {},
  ): Promise<{ results: EulerInferenceResult[]; totalLatencyMs: number }> {
    assertStringArray(prompts, 'prompts');
    if (prompts.length === 0) {
      throw new Error('"prompts" must contain at least one prompt.');
    }
    return this.client.request(
      '/v1/intelligence/infer/batch',
      'POST',
      {
        prompts,
        model: options.model ?? 'euler-one-900b',
        strictDeterminism: options.strictDeterminism ?? true,
        temperature: options.temperature ?? 0.0,
        maxTokens: options.maxTokens ?? 4096,
        securityDomain: options.securityDomain ?? 'RESTRICTED',
      },
      true,
      options,
    );
  }

  public async verifyProof(
    hypothesis: string,
    contextRules: string[],
    options: RequestOptions = {},
  ): Promise<ProofVerificationResult> {
    assertNonEmptyString(hypothesis, 'hypothesis');
    assertStringArray(contextRules, 'contextRules');
    return this.client.request<ProofVerificationResult>(
      '/v1/intelligence/prove',
      'POST',
      { hypothesis, contextRules },
      true,
      options,
    );
  }

  public async embed(input: string | string[], options: EmbeddingOptions = {}): Promise<EmbeddingResult> {
    const inputs = Array.isArray(input) ? input : [input];
    assertStringArray(inputs, 'input');
    return this.client.request<EmbeddingResult>(
      '/v1/intelligence/embed',
      'POST',
      {
        input: inputs,
        model: options.model ?? 'arom-embed-v2',
        ...(options.dimensions !== undefined ? { dimensions: options.dimensions } : {}),
        normalize: options.normalize ?? true,
      },
      true,
      options,
    );
  }

  public cosineSimilarity(a: number[], b: number[]): number {
    if (a.length !== b.length || a.length === 0) {
      throw new Error('Embeddings must be non-empty arrays of equal length.');
    }
    let dot = 0;
    let normA = 0;
    let normB = 0;
    for (let i = 0; i < a.length; i++) {
      const av = a[i]!;
      const bv = b[i]!;
      dot += av * bv;
      normA += av * av;
      normB += bv * bv;
    }
    const denom = Math.sqrt(normA) * Math.sqrt(normB);
    return denom === 0 ? 0 : dot / denom;
  }

  public listModels(options: RequestOptions = {}): Promise<{ models: ModelDescriptor[] }> {
    return this.client.request('/v1/intelligence/models', 'GET', undefined, false, options);
  }

  public getModel(modelId: string, options: RequestOptions = {}): Promise<ModelDescriptor> {
    assertNonEmptyString(modelId, 'modelId');
    return this.client.request(
      `/v1/intelligence/models/${encodeURIComponent(modelId)}`,
      'GET',
      undefined,
      false,
      options,
    );
  }

  public async countTokens(
    text: string,
    model = 'euler-one-900b',
    options: RequestOptions = {},
  ): Promise<TokenCountResult> {
    assertNonEmptyString(text, 'text');
    return this.client.request('/v1/intelligence/tokens', 'POST', { text, model }, true, options);
  }

  public async classifySafety(text: string, options: RequestOptions = {}): Promise<SafetyClassificationResult> {
    assertNonEmptyString(text, 'text');
    return this.client.request('/v1/intelligence/safety', 'POST', { text }, true, options);
  }
}
