import { AromClientOptions } from '../types/index.js';
import { AromAuthError, AromError } from './errors.js';
import { CircuitBreaker } from './circuit.js';

export class AromBaseClient {
  protected readonly apiKey: string;
  protected readonly apiSecret: string;
  protected readonly baseUrl: string;
  protected readonly timeoutMs: number;
  protected readonly maxRetries: number;
  protected readonly circuit = new CircuitBreaker();

  constructor(options: AromClientOptions = {}) {
    const envKey = typeof process !== 'undefined' ? process.env?.['AROM_API_KEY'] : undefined;
    const envSecret = typeof process !== 'undefined' ? process.env?.['AROM_API_SECRET'] : undefined;

    this.apiKey = options.apiKey ?? envKey ?? '';
    this.apiSecret = options.apiSecret ?? envSecret ?? '';
    this.baseUrl = (options.baseUrl ?? 'https://arom-one.vercel.app/api').replace(/\/+\$/, '');
    this.timeoutMs = options.timeoutMs ?? 15000;
    this.maxRetries = Math.max(0, options.maxRetries ?? 2);
  }

  protected async computeHmacSignature(timestamp: string, payload: string): Promise<string> {
    if (!this.apiSecret) return '';
    const message = `${timestamp}.${payload}`;
    const encoder = new TextEncoder();
    const key = await globalThis.crypto?.subtle.importKey(
      'raw',
      encoder.encode(this.apiSecret),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );
    if (!key) return '';
    const signature = await globalThis.crypto.subtle.sign('HMAC', key, encoder.encode(message));
    return Array.from(new Uint8Array(signature)).map(b => b.toString(16).padStart(2, '0')).join('');
  }

  protected async executeRequest<T>(
    endpoint: string,
    method: 'GET' | 'POST' | 'PUT' | 'DELETE' = 'GET',
    body?: unknown,
    requireAuth = false
  ): Promise<T> {
    this.circuit.check();

    if (requireAuth && !this.apiKey) throw new AromAuthError();

    const targetUrl = `${this.baseUrl}${endpoint.startsWith('/') ? endpoint : `/\${endpoint}`}`;
    const serializedBody = body !== undefined ? JSON.stringify(body) : '';
    const timestamp = Date.now().toString();
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      'X-Arom-Client': 'arom-sdk-ts/1.1.0',
      'X-Arom-Timestamp': timestamp,
    };

    if (this.apiKey) headers['Authorization'] = `Bearer ${this.apiKey}`;
    if (this.apiSecret && serializedBody) {
      const sig = await this.computeHmacSignature(timestamp, serializedBody);
      if (sig) headers['X-Arom-Signature'] = sig;
    }

    let attempt = 0;
    while (attempt <= this.maxRetries) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);

      try {
        const response = await fetch(targetUrl, {
          method,
          headers,
          ...(serializedBody ? { body: serializedBody } : {}),
          signal: controller.signal,
        });
        clearTimeout(timer);

        if (!response.ok) {
          const rawError = await response.json().catch(() => ({}));
          throw new AromError(rawError.error ?? `Gateway rejected with status ${response.status}.`, rawError.code ?? 'UPSTREAM_DEGRADED', response.status, rawError);
        }

        this.circuit.recordSuccess();
        return (await response.json()) as T;
      } catch (err: unknown) {
        clearTimeout(timer);
        attempt++;
        if (attempt > this.maxRetries) {
          this.circuit.recordFailure();
          throw err;
        }
        await new Promise(res => setTimeout(res, Math.min(1000 * Math.pow(2, attempt), 8000)));
      }
    }
    throw new AromError('Unreachable', 'UPSTREAM_DEGRADED', 500);
  }

  protected async *executeStream(
    endpoint: string,
    method: 'GET' | 'POST' = 'POST',
    body?: unknown,
    requireAuth = false
  ): AsyncGenerator<string, void, unknown> {
    this.circuit.check();

    if (requireAuth && !this.apiKey) throw new AromAuthError();

    const targetUrl = `${this.baseUrl}${endpoint.startsWith('/') ? endpoint : `/\${endpoint}`}`;
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      'Accept': 'text/event-stream',
      'X-Arom-Client': 'arom-sdk-ts/1.1.0',
    };
    if (this.apiKey) headers['Authorization'] = `Bearer ${this.apiKey}`;

    const response = await fetch(targetUrl, {
      method,
      headers,
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });

    if (!response.ok || !response.body) {
      this.circuit.recordFailure();
      throw new AromError('Stream connection failed.', 'UPSTREAM_DEGRADED', response.status);
    }

    this.circuit.recordSuccess();
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        yield decoder.decode(value, { stream: true });
      }
    } finally {
      reader.releaseLock();
    }
  }
}