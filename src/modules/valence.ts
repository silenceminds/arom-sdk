import { AromBaseClient } from '../core/client.js';
import { assertNonEmptyString } from '../core/validators.js';
import type { RequestOptions } from '../types/index.js';

export type ValenceTargetBits = 16 | 32 | 64;

export const VALENCE_TENSOR_BUILTINS = [
  'relu',
  'relu6',
  'vadd',
  'vsub',
  'vmul',
  'vmin',
  'vmax',
  'vsum',
  'dot',
  'argmax',
  'argmin',
] as const;

export interface ValenceAnalysisResult {
  targetBits: ValenceTargetBits | null;
  functions: string[];
  structs: string[];
  regions: string[];
  tensorBuiltinsUsed: string[];
  usesMmio: boolean;
  usesSyscall: boolean;
  lineCount: number;
}

export interface ValenceCompileResult {
  artifactId: string;
  targetBits: ValenceTargetBits;
  format: 'floppy-img' | 'elf32' | 'elf64' | 'sector16';
  sizeBytes: number;
  sha256: string;
  optimizationsApplied: string[];
}

export function analyzeValenceSource(source: string): ValenceAnalysisResult {
  const targetMatch = source.match(/\btarget\s*\(\s*(16|32|64)\s*\)/);
  const targetBits = targetMatch ? (Number(targetMatch[1]) as ValenceTargetBits) : null;
  const functions = [...source.matchAll(/\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/g)].map(m => m[1]!);
  const structs = [...source.matchAll(/\bstruct\s+([A-Za-z_][A-Za-z0-9_]*)\s*[:{]/g)].map(m => m[1]!);
  const regions = [...source.matchAll(/\bregion\s+([A-Za-z_][A-Za-z0-9_]*)\s*=/g)].map(m => m[1]!);
  const tensorBuiltinsUsed = VALENCE_TENSOR_BUILTINS.filter(b => new RegExp(`\\b${b}\\s*\\(`).test(source));
  return {
    targetBits,
    functions,
    structs,
    regions,
    tensorBuiltinsUsed,
    usesMmio: /\bmmio_(read|write)\d*\s*\(/.test(source),
    usesSyscall: /\bsyscall\s*\(/.test(source),
    lineCount: source.split(/\r?\n/).length,
  };
}

export function scaffoldValenceProgram(spec: {
  name: string;
  targetBits?: ValenceTargetBits | undefined;
  style?: 'braces' | 'indent' | undefined;
  includeTensorExample?: boolean | undefined;
}): string {
  const bits = spec.targetBits ?? 64;
  const style = spec.style ?? 'indent';

  if (style === 'braces') {
    const lines = [
      `target(${bits})`,
      `// ${spec.name}`,
      'fn main_task(x) { return x }',
    ];
    if (spec.includeTensorExample) {
      lines.push('let a = [2, -3, 4, 1]', 'printt relu(a)');
    } else {
      lines.push(`print "${spec.name}"`);
    }
    return `${lines.join('\n')}\n`;
  }

  const lines = [
    `target(${bits})`,
    `# ${spec.name}`,
    'region scratch = arena.scope()',
    'with scratch:',
  ];
  if (spec.includeTensorExample) {
    lines.push('    let a = [2, -3, 4, 1]', '    printt relu(a)');
  } else {
    lines.push(`    print "${spec.name}"`);
  }
  return `${lines.join('\n')}\n`;
}

/**
 * Direct SDK client for **Valence Lang (`.vl`)**:
 * Bare-metal arena-memory language with native SIMD tensors, 16/32/64-bit targets,
 * optimizer, native x86-32/x86-64 JITs, and self-hosted compiler.
 */
export class AromValenceModule {
  constructor(private readonly client: AromBaseClient) {}

  public analyze(source: string): ValenceAnalysisResult {
    return analyzeValenceSource(source);
  }

  public scaffold(spec: Parameters<typeof scaffoldValenceProgram>[0]): string {
    return scaffoldValenceProgram(spec);
  }

  public async compile(
    source: string,
    params: { targetBits?: ValenceTargetBits; format?: ValenceCompileResult['format']; optimize?: boolean } = {},
    options: RequestOptions = {},
  ): Promise<ValenceCompileResult> {
    assertNonEmptyString(source, 'source');
    return this.client.request(
      '/v1/valence/compile',
      'POST',
      {
        source,
        targetBits: params.targetBits ?? 64,
        format: params.format ?? 'elf64',
        optimize: params.optimize ?? true,
      },
      true,
      options,
    );
  }

  public async run(
    source: string,
    params: { targetBits?: ValenceTargetBits; useJit?: boolean } = {},
    options: RequestOptions = {},
  ): Promise<{ output: string; engine: 'jit32' | 'jit64' | 'interpreter'; elapsedMs: number }> {
    assertNonEmptyString(source, 'source');
    return this.client.request(
      '/v1/valence/run',
      'POST',
      {
        source,
        targetBits: params.targetBits ?? 64,
        useJit: params.useJit ?? true,
      },
      true,
      options,
    );
  }

  public async optimize(
    source: string,
    options: RequestOptions = {},
  ): Promise<{ optimizedSource: string; passesApplied: string[] }> {
    assertNonEmptyString(source, 'source');
    return this.client.request('/v1/valence/optimize', 'POST', { source }, true, options);
  }

  public runRegressionSuite(options: RequestOptions = {}): Promise<{
    passed: number;
    failed: number;
    total: number;
  }> {
    return this.client.request('/v1/valence/tests', 'POST', undefined, true, options);
  }
}
