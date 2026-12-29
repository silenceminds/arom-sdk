import {
  AromClient,
  ARKM_SYSCALLS,
  ENCLAVE_CTL_OPS,
  SMPV2_OPCODES,
  buildArkmDockerCommand,
  combineHybridSecrets,
  computeMerkleRootSha512,
  decodeSmpv2Header,
  encodeSmpv2Header,
  evaluatePqcPolicy,
  generateQuantumSafeKey,
  openPqcEnvelope,
  sealPqcEnvelope,
} from './dist/index.js';

// Defaults to https://arom.adityaaadi.cv/api
const arom = new AromClient({
  apiKey: process.env.AROM_API_KEY ?? 'test-sovereign-key',
  signingAlgorithm: 'hmac-sha512', // Grover-resistant v2-pq request signing
  timeoutMs: 5000,
  maxRetries: 2,
});

async function runExamples() {
  console.log('=== @arom-sys/sdk v2.0.0 Examples ===\n');

  // 1. Cross-platform ARKM-X / Linux / Windows NT Kernel module
  const platform = arom.kernel.detectPlatform();
  const profile = arom.kernel.getPlatformProfile(platform);
  const serow = arom.kernel.planSerowTopology(8);
  console.log('[Kernel]', platform, '| syscall:', profile.syscallMechanism, '| lock:', profile.memoryLockApi);
  console.log('[Kernel] ARKM ENCLAVE_CREATE syscall #:', ARKM_SYSCALLS.ENCLAVE_CREATE);
  console.log('[Kernel] SEROW 8-core profile:', serow.profile, '->', serow.assignments.map(a => a.role).join(', '));
  console.log('[Kernel] In-kernel Docker cmd:', buildArkmDockerCommand('ps', ['-a']));

  // 2. App Builder (create manifest, scaffold multi-target files, build deploy plan)
  const manifest = arom.apps.createManifest({
    id: 'demo-arom-app',
    name: 'Demo AROM App',
    version: '1.0.0',
    entry: 'dist/index.js',
    targets: ['enclave-deck', 'docker-container', 'valence-vl', 'apex-extension', 'signum-web'],
    ports: [{ host: 8080, internal: 3000 }],
    signum: { enabled: true, requireKey512: true },
  });
  const scaffold = arom.apps.scaffold(manifest);
  const deployPlan = arom.apps.buildDeploymentPlan(manifest);
  console.log('[Apps] Scaffolded files:', scaffold.map(f => f.path).join(', '));
  console.log('[Apps] Deploy plan:', deployPlan.steps.join(' -> '));

  // 3. Enclave & Docker bridge
  const deckSpec = arom.docker.toEnclaveDeckSpec({
    name: 'edge-api',
    image: 'registry.arom.local/edge-api:1.0.0',
    memoryBytes: 64 * 1024 * 1024,
    ports: [{ host: 8443, container: 3000 }],
  });
  console.log('[Enclave] Converted Docker -> Deck:', deckSpec.name, '| memPages:', deckSpec.memPages, '| PAUSE op:', ENCLAVE_CTL_OPS.PAUSE);

  // 4. Signum SMPv2 wire header codec + Layer 21 512-bit key
  const rawHeader = encodeSmpv2Header({
    opcode: SMPV2_OPCODES.DATA,
    streamId: 1,
    sequence: 1n,
    actualLen: 300,
  });
  const decoded = decodeSmpv2Header(rawHeader);
  const key512 = arom.signum.generateKey512();
  console.log('[Signum] SMPv2 paddedLen:', decoded.paddedLen, '| Layer 21 key valid:', arom.signum.verifyKey512(key512, [key512]));

  // 5. Valence Lang (.vl) scaffold + static analyzer
  const vlSource = arom.valence.scaffold({ name: 'arom_demo', targetBits: 64, includeTensorExample: true });
  const vlAnalysis = arom.valence.analyze(vlSource);
  console.log('[Valence] target:', vlAnalysis.targetBits, '| tensors:', vlAnalysis.tensorBuiltinsUsed.join(', '));

  // 6. APEX Console skill builder + ROI Terminal BSP/theme helpers
  const skillMd = arom.apex.buildSkillMarkdown({
    name: 'arom-sdk-helper',
    description: 'Builds apps using @arom-sys/sdk v2.0.0',
    instructions: 'Use AromClient from @arom-sys/sdk.',
  });
  const roiSplit = arom.roi.createBspSplit(0, 1, true, 0.6);
  console.log('[APEX] Modes:', arom.apex.listModes().join(', '), '| SKILL.md bytes:', skillMd.length);
  console.log('[ROI] BSP split ratio:', roiSplit.ratio);

  // 7. Quantum & Post-Quantum Cryptography (PQC) layer
  const masterKey = generateQuantumSafeKey(512);
  const envelope = await sealPqcEnvelope({
    plaintext: 'sovereign-payload',
    masterKeyHex: masterKey,
    keyId: 'pq-demo-1',
    aadContext: 'arom-example',
  });
  const decrypted = await openPqcEnvelope({
    envelope,
    masterKeyHex: masterKey,
    aadContext: 'arom-example',
    maxAgeMs: 60_000,
  });
  const hybrid = await combineHybridSecrets(
    new Uint8Array(32).fill(1),
    new Uint8Array(32).fill(2),
    new Uint8Array(32).fill(3),
  );
  const merkle = await computeMerkleRootSha512(['arkm', 'enclave', 'signum', 'anvil']);
  const policy = evaluatePqcPolicy({
    tlsVersion: 'TLS 1.3',
    kem: 'X25519MLKEM768',
    signature: 'ML-DSA-65',
    symmetric: 'AES-256-GCM',
    hash: 'SHA-512',
    dataRetentionYears: 15,
  });
  console.log('[Quantum] Envelope ok:', decrypted === 'sovereign-payload', '| hybrid bytes:', hybrid.length);
  console.log('[Quantum] SHA-512 Merkle prefix:', merkle.slice(0, 16) + '...', '| HNDL risk:', policy.hndlRisk);

  // 8. Optional live gateway call (VSS search)
  if (process.env.AROM_LIVE_TEST === '1') {
    try {
      const searchResult = await arom.search.query('Euler One Microkernel Determinism');
      console.log('[Live Search]', searchResult);
    } catch (error) {
      console.warn('[Live Search] Gateway call failed (expected without valid API key):', error.message, '-> HTTP', error.status);
    }
  } else {
    console.log('\nTip: set AROM_LIVE_TEST=1 to also query https://arom.adityaaadi.cv/api');
  }
}

runExamples().catch(err => {
  console.error(err);
  process.exit(1);
});
