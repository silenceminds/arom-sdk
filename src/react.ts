import React, { createContext, useCallback, useContext, useMemo, useState } from 'react';
import { AromClient } from './index.js';
import type {
  AromClientOptions,
  EdgeNodeTelemetry,
  EulerInferenceOptions,
  EulerInferenceResult,
  HealthReport,
  VssSearchOptions,
  VssSearchResponse,
} from './types/index.js';

const AromContext = createContext<AromClient | null>(null);

/**
 * Browser-safe options for `<AromProvider>`.
 * `apiSecret` is intentionally excluded to prevent leaking HMAC signing secrets to client bundles.
 * Route signed/privileged calls through your backend API or Server Actions.
 */
export interface AromProviderProps extends Omit<AromClientOptions, 'apiSecret'> {
  children: React.ReactNode;
}

export const AromProvider: React.FC<AromProviderProps> = ({
  children,
  apiKey,
  baseUrl,
  timeoutMs,
  maxRetries,
  allowInsecureHttp,
  circuitFailureThreshold,
  circuitResetTimeoutMs,
  rateLimitPerSecond,
  rateLimitBurst,
  defaultHeaders,
  fetch: customFetch,
  onRequest,
  onResponse,
  onError,
}) => {
  const client = useMemo(
    () =>
      new AromClient({
        apiKey,
        baseUrl,
        timeoutMs,
        maxRetries,
        allowInsecureHttp,
        circuitFailureThreshold,
        circuitResetTimeoutMs,
        rateLimitPerSecond,
        rateLimitBurst,
        defaultHeaders,
        fetch: customFetch,
        onRequest,
        onResponse,
        onError,
      }),
    [
      apiKey,
      baseUrl,
      timeoutMs,
      maxRetries,
      allowInsecureHttp,
      circuitFailureThreshold,
      circuitResetTimeoutMs,
      rateLimitPerSecond,
      rateLimitBurst,
      defaultHeaders,
      customFetch,
      onRequest,
      onResponse,
      onError,
    ],
  );
  return React.createElement(AromContext.Provider, { value: client }, children);
};

export const useArom = (): AromClient => {
  const context = useContext(AromContext);
  if (!context) {
    throw new Error('useArom must be used within an <AromProvider>.');
  }
  return context;
};

export interface AsyncHookState<T> {
  data: T | null;
  error: Error | null;
  loading: boolean;
}

export function useAromSearch() {
  const arom = useArom();
  const [state, setState] = useState<AsyncHookState<VssSearchResponse>>({
    data: null,
    error: null,
    loading: false,
  });

  const search = useCallback(
    async (term: string, options?: VssSearchOptions): Promise<VssSearchResponse> => {
      setState(prev => ({ ...prev, loading: true, error: null }));
      try {
        const res = await arom.search.query(term, options);
        setState({ data: res, error: null, loading: false });
        return res;
      } catch (err) {
        const error = err instanceof Error ? err : new Error(String(err));
        setState({ data: null, error, loading: false });
        throw error;
      }
    },
    [arom],
  );

  return { ...state, search };
}

export function useAromInference() {
  const arom = useArom();
  const [state, setState] = useState<AsyncHookState<EulerInferenceResult>>({
    data: null,
    error: null,
    loading: false,
  });

  const infer = useCallback(
    async (prompt: string, options?: EulerInferenceOptions): Promise<EulerInferenceResult> => {
      setState(prev => ({ ...prev, loading: true, error: null }));
      try {
        const res = await arom.intelligence.infer(prompt, options);
        setState({ data: res, error: null, loading: false });
        return res;
      } catch (err) {
        const error = err instanceof Error ? err : new Error(String(err));
        setState({ data: null, error, loading: false });
        throw error;
      }
    },
    [arom],
  );

  return { ...state, infer };
}

export function useAromNodes() {
  const arom = useArom();
  const [state, setState] = useState<AsyncHookState<EdgeNodeTelemetry[]>>({
    data: null,
    error: null,
    loading: false,
  });

  const refresh = useCallback(async (): Promise<EdgeNodeTelemetry[]> => {
    setState(prev => ({ ...prev, loading: true, error: null }));
    try {
      const nodes = await arom.network.getNodes();
      setState({ data: nodes, error: null, loading: false });
      return nodes;
    } catch (err) {
      const error = err instanceof Error ? err : new Error(String(err));
      setState({ data: null, error, loading: false });
      throw error;
    }
  }, [arom]);

  return { ...state, refresh };
}

export function useAromHealth() {
  const arom = useArom();
  const [state, setState] = useState<AsyncHookState<HealthReport>>({
    data: null,
    error: null,
    loading: false,
  });

  const check = useCallback(async (): Promise<HealthReport> => {
    setState(prev => ({ ...prev, loading: true, error: null }));
    try {
      const report = await arom.telemetry.getHealth();
      setState({ data: report, error: null, loading: false });
      return report;
    } catch (err) {
      const error = err instanceof Error ? err : new Error(String(err));
      setState({ data: null, error, loading: false });
      throw error;
    }
  }, [arom]);

  return { ...state, check };
}
