import React, { createContext, useContext, useMemo } from 'react';
import { AromClient } from './index.js';
import { AromClientOptions } from './types/index.js';

const AromContext = createContext<AromClient | null>(null);

export interface AromProviderProps extends AromClientOptions {
  children: React.ReactNode;
}

export const AromProvider: React.FC<AromProviderProps> = ({ children, ...options }) => {
  const client = useMemo(() => new AromClient(options), [options.apiKey, options.apiSecret, options.baseUrl]);
  return React.createElement(AromContext.Provider, { value: client }, children);
};

export const useArom = (): AromClient => {
  const context = useContext(AromContext);
  if (!context) {
    throw new Error('useArom must be used within an <AromProvider>.');
  }
  return context;
};