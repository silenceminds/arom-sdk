import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  AromClient,
  AromAuthError,
  AromCircuitOpenError,
  AromConfigurationError,
  AromNotFoundError,
  AromRateLimitError,
  AromTimeoutError,
  AromValidationError,
  CircuitBreaker,
  SDK_VERSION,
  TokenBucketRateLimiter,
  computeHmacSha256,
  constantTimeEqual,
  normalizeEndpoint,
  redactSecret,
  sanitizeHeaderValue,
  validateBaseUrl,
  ARKM_SYSCALLS,
  ENCLAVE_CTL_OPS,
  SMPV2_OPCODES,
  computeSerowCorePlan,
  decodeSmpv2Header,
  encodeSmpv2Header,
  getPlatformProfile,
  buildArkmDockerCommand,
  analyzeValenceSource,
  createAppManifest,
  scaffoldAromApp,
  createDefaultRoiTheme,
  createRoiBspSplit,
  buildApexSkillMarkdown,
  PQC_ALGORITHMS,
  ReplayGuard,
  combineHybridSecrets,
  computeMerkleRootSha512,
  evaluatePqcPolicy,
  generateQuantumSafeKey,
  openPqcEnvelope,
  sealPqcEnvelope,
  createAutoClient,
  buildAutoBackendPlan,
  assertSafeExternalUrl,
  isPrivateOrReservedHost,
  isSafeHeaderName,
  AromForbiddenError,
  verifyHmacSignature,
} from '../dist/index.js';

function jsonResponse(body, status = 200, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });
}

describe('Security primitives', () => {
  it('validates baseUrl and strips trailing slashes properly', () => {
    assert.equal(validateBaseUrl('https://arom.adityaaadi.cv/api///'), 'https://arom.adityaaadi.cv/api');
    assert.equal(validateBaseUrl('http://localhost:3000/api/'), 'http://localhost:3000/api');
    assert.throws(() => validateBaseUrl('http://evil.example.com/api'), AromConfigurationError);
    assert.equal(validateBaseUrl('http://dev.internal/api/', true), 'http://dev.internal/api');
    assert.throws(() => validateBaseUrl('ftp://example.com'), AromConfigurationError);
    assert.throws(() => validateBaseUrl('https://user:pass@example.com/api'), AromConfigurationError);
    assert.throws(() => validateBaseUrl('https://example.com/api?token=leak'), AromConfigurationError);
  });

  it('normalizes endpoints and blocks SSRF/traversal/CRLF', () => {
    assert.equal(normalizeEndpoint('v1/search/query'), '/v1/search/query');
    assert.equal(normalizeEndpoint('/v1/search/query'), '/v1/search/query');
    assert.throws(() => normalizeEndpoint('https://evil.com/steal'), AromConfigurationError);
    assert.throws(() => normalizeEndpoint('//evil.com/steal'), AromConfigurationError);
    assert.throws(() => normalizeEndpoint('/v1/../admin'), AromConfigurationError);
    assert.throws(() => normalizeEndpoint('/v1/foo\\bar'), AromConfigurationError);
    assert.throws(() => normalizeEndpoint('/v1/foo\r\nX-Evil: 1'), AromConfigurationError);
  });

  it('sanitizes header values and redacts secrets', () => {
    assert.equal(sanitizeHeaderValue('abc\r\nInjected: 1'), 'abcInjected: 1');
    assert.equal(redactSecret(''), '<empty>');
    assert.equal(redactSecret('12345'), '***');
    assert.equal(redactSecret('sk_live_secret99'), 'sk_***99');
  });

  it('computes and verifies HMAC-SHA256 signatures with replay protection', async () => {
    const secret = 'super-secret-key';
    const payload = JSON.stringify({ event: 'proof.verified' });
    const now = 1_700_000_000_000;
    const timestamp = String(now);
    const sig = await computeHmacSha256(secret, `${timestamp}.${payload}`);

    assert.equal(constantTimeEqual(sig, sig), true);
    assert.equal(constantTimeEqual(sig, sig.slice(0, -1) + (sig.endsWith('0') ? '1' : '0')), false);

    assert.equal(
      await verifyHmacSignature({ secret, payload, timestamp, signature: sig, nowMs: now + 1000 }),
      true,
    );
    // Expired timestamp should fail
    assert.equal(
      await verifyHmacSignature({ secret, payload, timestamp, signature: sig, nowMs: now + 600_000 }),
      false,
    );
    // Tampered payload should fail
    assert.equal(
      await verifyHmacSignature({ secret, payload: '{"event":"tampered"}', timestamp, signature: sig, nowMs: now }),
      false,
    );
  });
});

describe('CircuitBreaker & TokenBucketRateLimiter', () => {
  it('transitions CLOSED -> OPEN -> HALF_OPEN -> CLOSED', async () => {
    const states = [];
    const cb = new CircuitBreaker({
      failureThreshold: 2,
      resetTimeoutMs: 120,
      onStateChange: (from, to) => states.push(`${from}->${to}`),
    });

    cb.check();
    cb.recordFailure();
    assert.equal(cb.getState(), 'CLOSED');
    cb.recordFailure();
    assert.equal(cb.getState(), 'OPEN');
    assert.throws(() => cb.check(), AromCircuitOpenError);

    await new Promise(r => setTimeout(r, 140));
    assert.equal(cb.getState(), 'HALF_OPEN');
    cb.check();
    cb.recordSuccess();
    assert.equal(cb.getState(), 'CLOSED');
    assert.deepEqual(states, ['CLOSED->OPEN', 'OPEN->HALF_OPEN', 'HALF_OPEN->CLOSED']);
  });

  it('enforces token bucket burst and refill', () => {
    const limiter = new TokenBucketRateLimiter({ capacity: 2, refillPerSecond: 10 });
    assert.equal(limiter.tryAcquire(), true);
    assert.equal(limiter.tryAcquire(), true);
    assert.equal(limiter.tryAcquire(), false);
    assert.ok(limiter.timeUntilNextTokenMs() > 0);
  });
});

describe('AromClient transport & modules', () => {
  it('signs GET, POST, and streaming requests with v2 HMAC headers', async () => {
    const calls = [];
    const client = new AromClient({
      apiKey: 'ak_test',
      apiSecret: 'sec_test',
      baseUrl: 'https://api.arom.test/api/',
      fetch: async (url, init) => {
        calls.push({ url: String(url), method: init?.method, headers: init?.headers });
        if (String(url).includes('/stream')) {
          const stream = new ReadableStream({
            start(controller) {
              controller.enqueue(new TextEncoder().encode('event: token\ndata: hello\n\n'));
              controller.enqueue(new TextEncoder().encode('event: token\ndata: world\n\n'));
              controller.close();
            },
          });
          return new Response(stream, { status: 200, headers: { 'content-type': 'text/event-stream' } });
        }
        return jsonResponse({ ok: true });
      },
    });

    await client.network.getNodes();
    assert.equal(calls[0].url, 'https://api.arom.test/api/nodes');
    assert.equal(calls[0].headers['X-Arom-Client'], `arom-sdk-ts/${SDK_VERSION}`);
    assert.equal(calls[0].headers['X-Arom-Signature-Version'], 'v2');
    assert.match(calls[0].headers['X-Arom-Signature'], /^[a-f0-9]{64}$/);
    assert.match(calls[0].headers['X-Arom-Nonce'], /^[a-f0-9]{32}$/);

    const events = [];
    for await (const ev of client.intelligence.streamInferEvents('ping')) {
      events.push(ev);
    }
    assert.equal(events.length, 2);
    assert.equal(events[0].event, 'token');
    assert.equal(events[0].data, 'hello');
    assert.equal(events[1].data, 'world');
    assert.match(calls[1].headers['X-Arom-Signature'], /^[a-f0-9]{64}$/);
  });

  it('does NOT retry non-retryable 4xx errors and does NOT trip circuit breaker', async () => {
    let attempts = 0;
    const client = new AromClient({
      apiKey: 'ak_test',
      baseUrl: 'https://api.arom.test/api',
      maxRetries: 3,
      circuitFailureThreshold: 1,
      fetch: async () => {
        attempts++;
        return jsonResponse({ error: 'missing resource' }, 404);
      },
    });

    await assert.rejects(() => client.network.getNode('missing'), AromNotFoundError);
    assert.equal(attempts, 1);
    assert.equal(client.getCircuitState(), 'CLOSED');
  });

  it('retries 429 and 503 with typed errors', async () => {
    let attempts = 0;
    const client = new AromClient({
      apiKey: 'ak_test',
      baseUrl: 'https://api.arom.test/api',
      maxRetries: 2,
      fetch: async () => {
        attempts++;
        if (attempts === 1) return jsonResponse({ error: 'slow down' }, 429, { 'retry-after': '0' });
        if (attempts === 2) return jsonResponse({ error: 'temp down' }, 503);
        return jsonResponse({ status: 'HEALTHY', version: '2.0.0', uptimeSeconds: 100, services: {}, timestamp: '' });
      },
    });

    const health = await client.telemetry.getHealth();
    assert.equal(health.status, 'HEALTHY');
    assert.equal(attempts, 3);
  });

  it('handles timeouts with AromTimeoutError', async () => {
    const client = new AromClient({
      apiKey: 'ak_test',
      baseUrl: 'https://api.arom.test/api',
      timeoutMs: 100,
      maxRetries: 0,
      fetch: (_url, init) =>
        new Promise((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => reject(init.signal.reason));
        }),
    });

    await assert.rejects(() => client.network.getNodes(), AromTimeoutError);
  });

  it('enforces client-side validation across modules', async () => {
    const client = new AromClient({ baseUrl: 'https://api.arom.test/api', fetch: async () => jsonResponse({}) });
    await assert.rejects(() => client.intelligence.infer(''), AromValidationError);
    await assert.rejects(() => client.intelligence.infer('hi', { temperature: 5 }), AromValidationError);
    await assert.rejects(() => client.search.query('   '), AromValidationError);
    await assert.rejects(() => client.search.query('test', { limit: 999 }), AromValidationError);
    await assert.rejects(() => client.vault.getSecret('k'), AromAuthError);
    await assert.rejects(() => client.webhooks.create({ url: 'http://insecure.example/hook', events: ['x'] }), AromConfigurationError);
  });

  it('enforces client-side rate limiter', async () => {
    const client = new AromClient({
      baseUrl: 'https://api.arom.test/api',
      rateLimitPerSecond: 1,
      rateLimitBurst: 1,
      maxRetries: 0,
      fetch: async () => jsonResponse([]),
    });
    await client.network.getNodes();
    await assert.rejects(() => client.network.getNodes(), AromRateLimitError);
  });

  it('computes cosine similarity accurately', () => {
    const client = new AromClient({ baseUrl: 'https://api.arom.test/api' });
    assert.equal(Math.round(client.intelligence.cosineSimilarity([1, 0, 0], [1, 0, 0]) * 1000) / 1000, 1);
    assert.equal(client.intelligence.cosineSimilarity([1, 0], [0, 1]), 0);
  });
});

describe('ARKM Kernel, Enclave, Signum & Docker modules', () => {
  it('plans SEROW topology and exposes ARKM-X, Linux, and Windows NT profiles', () => {
    assert.equal(ARKM_SYSCALLS.ENCLAVE_CREATE, 92);
    assert.equal(getPlatformProfile('arkm-x').syscallMechanism, 'int 0x80');
    assert.equal(getPlatformProfile('linux').memoryLockApi, 'mlock');
    assert.equal(getPlatformProfile('windows-nt').memoryLockApi, 'VirtualLock');

    const plan = computeSerowCorePlan(8);
    assert.equal(plan.profile, 'SERVER-AMP/SMP');
    assert.equal(plan.assignments.length, 8);
    assert.equal(plan.assignments[0].role, 'KERNEL/BSP/IRQ');
    assert.equal(plan.assignments[5].role, 'ENCLAVE');
    assert.equal(plan.assignments[6].role, 'AMP-SERVICE/COMPUTE-WORKER');
  });

  it('builds Enclavefile manifests and sends Enclave control ops', async () => {
    const seen = [];
    const client = new AromClient({
      apiKey: 'ak_test',
      baseUrl: 'https://api.arom.test/api',
      fetch: async (url, init) => {
        seen.push({ url: String(url), method: init?.method, body: init?.body });
        return jsonResponse({ deckId: 7, op: ENCLAVE_CTL_OPS.PAUSE, status: 0 });
      },
    });

    const manifest = client.enclave.buildEnclavefile({
      from: 'arkm/minimal:1',
      workdir: '/app',
      expose: [8080],
      cmd: ['/app/server'],
    });
    assert.match(manifest, /FROM arkm\/minimal:1/);
    assert.match(manifest, /CMD \["\/app\/server"\]/);

    await client.enclave.pauseDeck(7);
    assert.equal(seen[0].url, 'https://api.arom.test/api/v1/enclave/decks/7/ctl');
    assert.deepEqual(JSON.parse(seen[0].body), { op: 2, arg0: 0, arg1: 0 });
  });

  it('encodes/decodes SMPv2 headers and validates Layer 21 512-bit keys', async () => {
    const client = new AromClient({
      apiKey: 'ak_test',
      baseUrl: 'https://api.arom.test/api',
    });

    const raw = encodeSmpv2Header({
      opcode: SMPV2_OPCODES.DATA,
      streamId: 42,
      sequence: 9001n,
      actualLen: 300,
    });
    assert.equal(raw.length, 32);
    const decoded = decodeSmpv2Header(raw);
    assert.equal(decoded.opcode, SMPV2_OPCODES.DATA);
    assert.equal(decoded.streamId, 42);
    assert.equal(decoded.sequence, 9001n);
    assert.equal(decoded.actualLen, 300);
    assert.equal(decoded.paddedLen, 512);

    const key = client.signum.generateKey512();
    assert.match(key, /^[a-f0-9]{128}$/);
    assert.equal(client.signum.verifyKey512(key, [key]), true);
    assert.equal(client.signum.verifyKey512('bad-key', [key]), false);

    const headers = await client.signum.buildLayer21Headers({
      key512: key,
      masterSecret: 'edge-master-secret',
      host: 'app.signum.local',
      headers: { Accept: 'application/json' },
    });
    assert.equal(headers['X-Signum-Key-512'], key);
    assert.match(headers['X-Signum-Auth-512'], /^[a-f0-9]{128}$/);
  });

  it('converts Docker container specs to least-privilege Enclave Decks', () => {
    const client = new AromClient({ baseUrl: 'https://api.arom.test/api' });
    const deck = client.docker.toEnclaveDeckSpec({
      name: 'web-api',
      image: 'registry.arom.local/web:1.0',
      memoryBytes: 8192,
      ports: [{ host: 8080, container: 3000 }],
    });
    assert.equal(deck.name, 'web-api');
    assert.equal(deck.memPages, 2);
    assert.deepEqual(deck.capabilities, []);
    assert.deepEqual(deck.ports, [{ host: 8080, deck: 3000, protocol: 'tcp' }]);
  });
});

describe('Apps, ANVIL, APEX, ROI & Valence modules', () => {
  it('builds, validates, scaffolds, and plans multi-target AROM apps', () => {
    const client = new AromClient({ baseUrl: 'https://api.arom.test/api' });
    const manifest = createAppManifest({
      id: 'hello-arom',
      name: 'Hello AROM',
      version: '1.0.0',
      entry: 'dist/index.js',
      targets: ['enclave-deck', 'docker-container', 'valence-vl', 'apex-extension', 'edge-web'],
      ports: [{ host: 8080, internal: 3000 }],
      signum: { enabled: true, requireKey512: true },
    });

    const files = scaffoldAromApp(manifest);
    const paths = files.map(f => f.path);
    assert.ok(paths.includes('arom.app.json'));
    assert.ok(paths.includes('Enclavefile'));
    assert.ok(paths.includes('Dockerfile'));
    assert.ok(paths.includes('main.vl'));
    assert.ok(paths.includes('SKILL.md'));
    assert.ok(paths.includes('src/index.ts'));

    const plan = client.apps.buildDeploymentPlan(manifest);
    assert.ok(plan.steps.includes('anvil-static-security-scan'));
    assert.ok(plan.steps.includes('signum-bind-tunnel'));
    assert.throws(() => createAppManifest({ id: 'BAD!', name: 'x', version: 'nope', entry: '', targets: [] }), AromValidationError);
  });

  it('builds ARKM in-kernel DOCKER CLI commands', () => {
    assert.equal(buildArkmDockerCommand('run', ['--name web', 'alpine:latest']), 'DOCKER run --name web alpine:latest');
  });

  it('supports ANVIL SSRF checks, APEX SKILL.md, ROI themes/BSP, and Valence analysis', async () => {
    const client = new AromClient({
      apiKey: 'ak_test',
      baseUrl: 'https://api.arom.test/api',
      fetch: async () => jsonResponse({ ok: true }),
    });

    await assert.rejects(() => client.anvil.auditUrl('http://insecure.example.com'), AromConfigurationError);

    const skill = buildApexSkillMarkdown({
      name: 'arom-helper',
      description: 'Helper skill',
      instructions: 'Use AromClient.',
    });
    assert.match(skill, /name: arom-helper/);
    assert.deepEqual(client.apex.listModes(), ['build', 'cyber', 'freehand', 'vibe', 'plan', 'debug', 'ask']);

    const theme = createDefaultRoiTheme();
    assert.ok(theme.background.r < theme.textNormal.r);
    const split = createRoiBspSplit(0, 1, true, 0.6);
    assert.equal(split.ratio, 0.6);
    assert.equal(split.right.tabIndex, 1);

    const vl = client.valence.scaffold({ name: 'demo', targetBits: 64, includeTensorExample: true });
    const analysis = analyzeValenceSource(vl);
    assert.equal(analysis.targetBits, 64);
    assert.ok(analysis.regions.includes('scratch'));
    assert.ok(analysis.tensorBuiltinsUsed.includes('relu'));
  });
});

describe('Quantum & Post-Quantum (PQC) security layer', () => {
  it('seals and opens HKDF-SHA512 + AES-256-GCM + HMAC-SHA512 envelopes and detects tampering', async () => {
    const key = generateQuantumSafeKey(512);
    assert.match(key, /^[a-f0-9]{128}$/);

    const env = await sealPqcEnvelope({
      plaintext: 'sovereign-ring0-secret',
      masterKeyHex: key,
      keyId: 'pq-key-1',
      aadContext: 'tenant-42',
    });
    assert.equal(env.version, 'arom-pq-env-v1');
    assert.equal(env.suite, 'HKDF-SHA512+AES-256-GCM+HMAC-SHA512');

    const pt = await openPqcEnvelope({ envelope: env, masterKeyHex: key, aadContext: 'tenant-42', maxAgeMs: 60_000 });
    assert.equal(pt, 'sovereign-ring0-secret');

    // Wrong AAD context must fail
    await assert.rejects(() => openPqcEnvelope({ envelope: env, masterKeyHex: key, aadContext: 'wrong' }));

    // Tampered MAC must fail
    const tampered = { ...env, mac: env.mac.slice(0, -1) + (env.mac.endsWith('0') ? '1' : '0') };
    await assert.rejects(() => openPqcEnvelope({ envelope: tampered, masterKeyHex: key, aadContext: 'tenant-42' }));
  });

  it('combines hybrid classical + PQ secrets, computes SHA-512 Merkle roots, and enforces ReplayGuard', async () => {
    const classical = new Uint8Array(32).fill(0x11);
    const pq = new Uint8Array(32).fill(0x22);
    const salt = new Uint8Array(32).fill(0x33);
    const hybrid = await combineHybridSecrets(classical, pq, salt, 'session-1');
    assert.equal(hybrid.length, 64);

    const root1 = await computeMerkleRootSha512(['a', 'b', 'c']);
    const root2 = await computeMerkleRootSha512(['a', 'b', 'd']);
    assert.match(root1, /^[a-f0-9]{128}$/);
    assert.notEqual(root1, root2);

    const guard = new ReplayGuard(10_000, 100);
    assert.equal(guard.checkAndRecord('nonce-1', 1000), true);
    assert.equal(guard.checkAndRecord('nonce-1', 1001), false);
    assert.equal(guard.checkAndRecord('nonce-2', 1002), true);
  });

  it('audits NIST PQC policies and flags quantum-vulnerable algorithms', () => {
    assert.equal(PQC_ALGORITHMS.kem['ML-KEM-1024'].standard, 'FIPS 203');
    const good = evaluatePqcPolicy({
      tlsVersion: 'TLS 1.3',
      kem: 'X25519MLKEM768',
      signature: 'ML-DSA-65',
      symmetric: 'AES-256-GCM',
      hash: 'SHA-512',
      dataRetentionYears: 15,
    });
    assert.equal(good.compliant, true);
    assert.equal(good.hndlRisk, 'LOW');

    const bad = evaluatePqcPolicy({
      tlsVersion: 'TLS 1.2',
      kem: 'RSA-2048',
      signature: 'ECDSA-P256',
      symmetric: 'AES-128-GCM',
      hash: 'SHA-1',
      dataRetentionYears: 15,
    });
    assert.equal(bad.compliant, false);
    assert.equal(bad.hndlRisk, 'CRITICAL');
    assert.ok(bad.findings.length >= 4);
  });

  it('supports v2-pq HMAC-SHA512 request signing in AromClient', async () => {
    let capturedHeaders;
    const client = new AromClient({
      apiKey: 'ak_pq',
      apiSecret: 'pq_secret',
      signingAlgorithm: 'hmac-sha512',
      baseUrl: 'https://api.arom.test/api',
      fetch: async (_url, init) => {
        capturedHeaders = init?.headers;
        return jsonResponse({ ok: true });
      },
    });
    await client.network.getNodes();
    assert.equal(capturedHeaders['X-Arom-Signature-Version'], 'v2-pq');
    assert.match(capturedHeaders['X-Arom-Signature'], /^[a-f0-9]{128}$/);
  });
});

describe('Platform auto-detection & independent standalone backend', () => {
  it('auto-detects platform and runs independently without any external server', async () => {
    const plan = buildAutoBackendPlan({ backendMode: 'auto' });
    assert.ok(['windows-nt', 'linux', 'darwin', 'arkm-x', 'edge', 'browser'].includes(plan.platform));
    assert.equal(plan.mode, 'standalone');

    const arom = createAutoClient({ backendMode: 'standalone' });
    assert.equal(arom.runtimePlan?.mode, 'standalone');

    const health = await arom.telemetry.getHealth();
    assert.equal(health.status, 'HEALTHY');

    const nodes = await arom.network.getNodes();
    assert.equal(nodes.length, 1);
    assert.equal(nodes[0].status, 'ONLINE');

    const info = await arom.kernel.getInfo();
    assert.ok(info.coreCount >= 1);

    const attestation = await arom.quantum.getAttestation();
    assert.equal(attestation.tlsProtocol, 'TLS 1.3');
    assert.equal(attestation.kem, 'X25519MLKEM768');

    const doctor = await arom.anvil.getDoctorReport();
    assert.equal(doctor.layersTotal, 500);
  });

  it('automatically falls back to standalone backend when gateway is unreachable', async () => {
    const arom = createAutoClient({
      apiKey: 'ak_test',
      baseUrl: 'https://offline.arom.test/api',
      backendMode: 'gateway',
      offlineFallback: true,
      maxRetries: 0,
      fetch: async () => {
        throw new TypeError('fetch failed');
      },
    });

    const health = await arom.telemetry.getHealth();
    assert.equal(health.status, 'HEALTHY');
  });
});

describe('Strict network security defenses', () => {
  it('blocks SSRF targets: private IPs, metadata endpoints, loopback, and obfuscated IPs', () => {
    assert.equal(isPrivateOrReservedHost('169.254.169.254'), true);
    assert.equal(isPrivateOrReservedHost('metadata.google.internal'), true);
    assert.equal(isPrivateOrReservedHost('10.0.0.1'), true);
    assert.equal(isPrivateOrReservedHost('172.16.5.4'), true);
    assert.equal(isPrivateOrReservedHost('192.168.1.1'), true);
    assert.equal(isPrivateOrReservedHost('100.64.0.1'), true);
    assert.equal(isPrivateOrReservedHost('2130706433'), true);
    assert.equal(isPrivateOrReservedHost('0x7f000001'), true);
    assert.equal(isPrivateOrReservedHost('arom.adityaaadi.cv'), false);

    assert.throws(() => assertSafeExternalUrl('https://169.254.169.254/latest/meta-data'), AromConfigurationError);
    assert.throws(() => assertSafeExternalUrl('https://10.0.0.5/hook'), AromConfigurationError);
    assert.equal(assertSafeExternalUrl('https://hooks.example.com/arom/'), 'https://hooks.example.com/arom');
  });

  it('blocks header smuggling / prototype pollution and enforces allowedHosts allowlist', async () => {
    assert.equal(isSafeHeaderName('Host'), false);
    assert.equal(isSafeHeaderName('Transfer-Encoding'), false);
    assert.equal(isSafeHeaderName('__proto__'), false);
    assert.equal(isSafeHeaderName('X-Custom-Trace'), true);

    assert.throws(
      () => new AromClient({ baseUrl: 'https://evil.example.com/api', allowedHosts: ['arom.adityaaadi.cv'] }),
      AromForbiddenError,
    );

    let captured;
    const client = new AromClient({
      baseUrl: 'https://arom.adityaaadi.cv/api',
      allowedHosts: ['arom.adityaaadi.cv'],
      fetch: async (_url, init) => {
        captured = init?.headers;
        return jsonResponse({ ok: true });
      },
    });
    await client.request('/health', 'GET', undefined, false, {
      headers: { Host: 'evil.com', 'Transfer-Encoding': 'chunked', 'X-Safe': 'ok' },
    });
    assert.equal(captured['Host'], undefined);
    assert.equal(captured['Transfer-Encoding'], undefined);
    assert.equal(captured['X-Safe'], 'ok');
  });

  it('blocks HTTP redirects, enforces maxResponseBytes, and refuses unsafe POST retries', async () => {
    const redirectClient = new AromClient({
      baseUrl: 'https://arom.adityaaadi.cv/api',
      maxRetries: 0,
      fetch: async () => new Response(null, { status: 302, headers: { location: 'https://evil.com' } }),
    });
    await assert.rejects(() => redirectClient.network.getNodes(), AromForbiddenError);

    const bigClient = new AromClient({
      baseUrl: 'https://arom.adityaaadi.cv/api',
      maxResponseBytes: 1024,
      maxRetries: 0,
      fetch: async () => new Response('x'.repeat(2048), { status: 200, headers: { 'content-type': 'text/plain' } }),
    });
    await assert.rejects(() => bigClient.request('/big', 'GET'), /maxResponseBytes/);

    let postAttempts = 0;
    const postClient = new AromClient({
      apiKey: 'ak_test',
      baseUrl: 'https://arom.adityaaadi.cv/api',
      maxRetries: 3,
      fetch: async () => {
        postAttempts++;
        return jsonResponse({ error: 'bad gateway' }, 502);
      },
    });
    await assert.rejects(() => postClient.request('/v1/vault/secrets/x', 'POST', { value: '1' }, true));
    assert.equal(postAttempts, 1);
  });
});
