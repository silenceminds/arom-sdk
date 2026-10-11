# @arom-sys/sdk

The official, strictly-typed sovereign client SDK for the AROM Ecosystem. Built for Next.js, Vercel Edge, and Node.js environments.

[![npm version](https://img.shields.io/npm/v/@arom-sys/sdk.svg)](https://www.npmjs.com/package/@arom-sys/sdk)
[![License](https://img.shields.io/npm/l/@arom-sys/sdk.svg)](https://github.com/silenceminds/arom-sdk)
[![GitHub Repository](https://img.shields.io/badge/github-silenceminds%2Farom--sdk-blue?logo=github)](https://github.com/silenceminds/arom-sdk)

`@arom-sys/sdk` provides a secure, fail-safe interface to the AROM architecture, featuring real-time AI streaming, edge network telemetry, and built-in circuit breakers to guarantee deterministic execution and high availability.

## Features

- ⚡️ **Edge-Native**: Built on the native `fetch` API for zero-overhead compatibility with Vercel Edge and Cloudflare Workers.
- 🛡️ **Fail-Safe Circuit Breakers**: Built-in memory circuit breakers automatically halt requests during edge node degradation to protect application stability.
- 📡 **Real-Time Streaming**: Asynchronous generators for streaming massive neuro-symbolic AI responses (Euler One) in real-time.
- ⚛️ **Zero-Config React Hooks**: Ships with a native `<AromProvider>` and `useArom()` hooks for seamless Next.js integration.
- 🔒 **Cryptographic Security**: Automatic HMAC-SHA256 request signing for restricted infrastructural domains.

## Installation

```bash
npm install @arom-sys/sdk
# or
pnpm add @arom-sys/sdk
# or
yarn add @arom-sys/sdk
```

Quick Start (Next.js / React)
Wrap your application in the AromProvider to initialize the client globally:

TypeScript
// app/layout.tsx
import { AromProvider } from '@arom-sys/sdk/react';

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <AromProvider apiKey="{process.env.NEXT_PUBLIC_AROM_KEY}" maxRetries="{3}">
      <html lang="en">
        <body>{children}</body>
      </html>
    </AromProvider>
  );
}


Consume the SDK from any client component using the useArom hook:

TypeScript
// components/SearchWidget.tsx
'use client';
import { useArom } from '@arom-sys/sdk/react';
import { useState } from 'react';

export function SearchWidget() {
  const arom = useArom();
  const [results, setResults] = useState([]);

  const handleSearch = async () => {
    // Queries the Vertex Silence Search engine
    const response = await arom.search.query('Euler Microkernel Determinism');
    setResults(response.results);
  };

  return <button onClick={handleSearch}>Secure Search</button>;
}

Streaming AI Inference
Stream responses directly from Euler One using asynchronous generators:

TypeScript
const stream = arom.intelligence.streamInfer('Validate Ring-0 IPC boundaries', {
  model: 'euler-one-900b',
  strictDeterminism: true,
  temperature: 0.1
});

for await (const chunk of stream) {
  process.stdout.write(chunk);
}


Security & Sovereignty
All requests routed through @arom-sys/sdk enforce AROM's sovereign data policies. When instantiated with an apiSecret, the SDK automatically attaches deterministic X-Arom-Signature HMAC headers based on the payload and timestamp to prevent replay attacks and ensure cryptographic integrity at the edge.

License
Apache 2.0 License.
