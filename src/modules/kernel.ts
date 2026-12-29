import { AromBaseClient } from '../core/client.js';
import { assertFiniteNumber, assertNonEmptyString, assertPositiveInt, buildQueryString } from '../core/validators.js';
import type { RequestOptions } from '../types/index.js';

export type HostPlatformId = 'arkm-x' | 'linux' | 'windows-nt' | 'darwin' | 'edge' | 'unknown';

export type ComputeMode = 'SMP' | 'AMP' | 'NMP' | 'SEROW';

export type ArkmFilesystemType = 'LUNA' | 'FAT32' | 'EXT4' | 'NIOS' | 'HSWM' | 'VECTORDB';

export type ArkmHardwareProfile =
  | 'COMPACT-EDGE'
  | 'LAPTOP-ACPI'
  | 'WORKSTATION'
  | 'SERVER-AMP/SMP'
  | 'SERVER-16+';

export type SerowCoreRole =
  | 'KERNEL/BSP/IRQ'
  | 'NET/E1000/IO'
  | 'STORAGE/LUNA-FS'
  | 'SECURITY/AEGIS'
  | 'AI/N2/AHEM'
  | 'ENCLAVE'
  | 'AMP-SERVICE/COMPUTE-WORKER';

/** Native ARKM-X `int $0x80` syscall numbers (verified against arkm_abi.h & arkm_syscall.h). */
export const ARKM_SYSCALLS = {
  ALLOC_PAGES: 1,
  DISK_WRITE: 2,
  DISK_READ: 3,
  RUN_APP: 4,
  IPC_SEND: 5,
  IPC_RECV: 6,
  EXIT: 7,
  NET_SEND: 8,
  LUNA6_VM: 59,
  LUNA6_SCHED_POLICY: 64,
  ARKM6_IPC_ENDPOINT_CREATE: 72,
  ENCLAVE_CREATE: 92,
  ENCLAVE_CTL: 93,
  ENCLAVE_SECRET: 94,
  ENCLAVE_QUERY: 95,
} as const;

export const ARKM_VM_OPS = {
  MAP: 1,
  UNMAP: 2,
  PROTECT: 3,
} as const;

export const ARKM_PROT = {
  READ: 1,
  WRITE: 2,
  EXEC: 4,
  LOCKED: 0x10,
} as const;

export interface PlatformProfile {
  platform: HostPlatformId;
  syscallMechanism: string;
  ipcMechanism: string;
  defaultCtlPath: string;
  memoryLockApi: string;
  sandboxMechanism: string;
  executableFormat: 'ELF64' | 'PE32+' | 'MACH-O' | 'WASM' | 'UNKNOWN';
  supportsDirectSyscalls: boolean;
}

export interface ArkmIpcMessage {
  senderId: number;
  receiverId: number;
  type: number;
  payload: string;
}

export interface ArkmKernelInfo {
  kernel: string;
  version: string;
  arch: 'x86_64';
  bootManager: 'ABM';
  activeSlot: 'A' | 'B';
  tpmPcr9Measured: boolean;
  computeMode: ComputeMode;
  coreCount: number;
  hardwareProfile: ArkmHardwareProfile;
  platform: HostPlatformId;
  uptimeSeconds: number;
}

export interface AbmBootStatus {
  bootloader: 'ABM.EFI';
  secureBootEnabled: boolean;
  activeSlot: 'A' | 'B';
  fallbackSlot: 'A' | 'B';
  slotAHash: string;
  slotBHash: string;
  tpm2Present: boolean;
  pcr9Digest?: string | undefined;
}

export interface SerowCorePlan {
  coreCount: number;
  profile: ArkmHardwareProfile;
  assignments: Array<{ coreId: number; role: SerowCoreRole }>;
}

export interface AhemEnvelopeStatus {
  powerWatts: number;
  powerLimitWatts: number;
  thermalCelsius: number;
  thermalLimitCelsius: number;
  throttled: boolean;
  pciGuardActive: boolean;
}

const PLATFORM_PROFILES: Record<HostPlatformId, PlatformProfile> = {
  'arkm-x': {
    platform: 'arkm-x',
    syscallMechanism: 'int 0x80',
    ipcMechanism: 'ARKM IPC (ARKM_SYS_IPC_SEND/RECV)',
    defaultCtlPath: 'ipc://0x53470001',
    memoryLockApi: 'ARKM_VM_LOCKED',
    sandboxMechanism: 'Aegis Capabilities + Enclave Deck',
    executableFormat: 'ELF64',
    supportsDirectSyscalls: true,
  },
  linux: {
    platform: 'linux',
    syscallMechanism: 'syscall',
    ipcMechanism: 'Unix Domain Socket',
    defaultCtlPath: '/tmp/signum.sock',
    memoryLockApi: 'mlock',
    sandboxMechanism: 'prctl + seccomp',
    executableFormat: 'ELF64',
    supportsDirectSyscalls: true,
  },
  'windows-nt': {
    platform: 'windows-nt',
    syscallMechanism: 'ntdll / Win32 API',
    ipcMechanism: 'Named Pipe',
    defaultCtlPath: '\\\\.\\pipe\\signum-ctl',
    memoryLockApi: 'VirtualLock',
    sandboxMechanism: 'Windows Job Object',
    executableFormat: 'PE32+',
    supportsDirectSyscalls: true,
  },
  darwin: {
    platform: 'darwin',
    syscallMechanism: 'BSD/Mach syscall',
    ipcMechanism: 'Unix Domain Socket',
    defaultCtlPath: '/tmp/signum.sock',
    memoryLockApi: 'mlock',
    sandboxMechanism: 'sandbox_init',
    executableFormat: 'MACH-O',
    supportsDirectSyscalls: false,
  },
  edge: {
    platform: 'edge',
    syscallMechanism: 'Web Standards Fetch/Crypto',
    ipcMechanism: 'HTTPS / SSE',
    defaultCtlPath: 'https://arom.adityaaadi.cv/api',
    memoryLockApi: 'N/A (Isolate)',
    sandboxMechanism: 'V8 Isolate',
    executableFormat: 'WASM',
    supportsDirectSyscalls: false,
  },
  unknown: {
    platform: 'unknown',
    syscallMechanism: 'Unknown',
    ipcMechanism: 'HTTPS / SSE',
    defaultCtlPath: 'https://arom.adityaaadi.cv/api',
    memoryLockApi: 'Unknown',
    sandboxMechanism: 'Unknown',
    executableFormat: 'UNKNOWN',
    supportsDirectSyscalls: false,
  },
};

export function detectHostPlatform(): HostPlatformId {
  const g = globalThis as {
    process?: { platform?: string; env?: Record<string, string | undefined> };
    __ARKM__?: boolean;
  };
  if (g.__ARKM__ || g.process?.env?.['ARKM_KERNEL'] === '1') return 'arkm-x';
  const plat = g.process?.platform;
  if (plat === 'linux') return 'linux';
  if (plat === 'win32') return 'windows-nt';
  if (plat === 'darwin') return 'darwin';
  if (!g.process) return 'edge';
  return 'unknown';
}

export function getPlatformProfile(platform: HostPlatformId = detectHostPlatform()): PlatformProfile {
  return PLATFORM_PROFILES[platform];
}

export function computeSerowCorePlan(coreCount: number): SerowCorePlan {
  assertPositiveInt(coreCount, 'coreCount', 64);

  const profile: ArkmHardwareProfile =
    coreCount <= 2
      ? 'COMPACT-EDGE'
      : coreCount <= 4
        ? 'LAPTOP-ACPI'
        : coreCount <= 6
          ? 'WORKSTATION'
          : coreCount >= 16
            ? 'SERVER-16+'
            : 'SERVER-AMP/SMP';

  const baseRoles: SerowCoreRole[] = [
    'KERNEL/BSP/IRQ',
    'NET/E1000/IO',
    'STORAGE/LUNA-FS',
    'SECURITY/AEGIS',
    'AI/N2/AHEM',
    'ENCLAVE',
  ];

  const assignments: Array<{ coreId: number; role: SerowCoreRole }> = [];
  for (let i = 0; i < coreCount; i++) {
    assignments.push({
      coreId: i,
      role: i < baseRoles.length ? baseRoles[i]! : 'AMP-SERVICE/COMPUTE-WORKER',
    });
  }
  return { coreCount, profile, assignments };
}

export const ARKM_DOCKER_COMMANDS = [
  'help',
  'version',
  'info',
  'images',
  'ps',
  'load',
  'build',
  'create',
  'start',
  'stop',
  'kill',
  'run',
  'rm',
  'inspect',
  'logs',
  'exec',
  'commit',
  'tag',
  'rmi',
] as const;

export type ArkmDockerCommand = (typeof ARKM_DOCKER_COMMANDS)[number];

/** Builds a safe ARKM-X in-kernel `DOCKER` console command (`C:\Projects\ARKM-Kernel`). */
export function buildArkmDockerCommand(cmd: ArkmDockerCommand, args: string[] = []): string {
  const safeArgs = args.map(a => a.replace(/[\r\n\0]+/g, ' ').trim()).filter(Boolean);
  return ['DOCKER', cmd, ...safeArgs].join(' ');
}

/**
 * Unified SDK module for ARKM-X microkernel, Linux, and Windows NT host integration.
 */
export class AromKernelModule {
  constructor(private readonly client: AromBaseClient) {}

  /** Builds a console command string for the ARKM-X in-kernel Docker engine. */
  public buildDockerCommand(cmd: ArkmDockerCommand, args: string[] = []): string {
    return buildArkmDockerCommand(cmd, args);
  }

  /** Detects the current host runtime (`arkm-x`, `linux`, `windows-nt`, `darwin`, or `edge`). */
  public detectPlatform(): HostPlatformId {
    return detectHostPlatform();
  }

  /** Returns normalized OS capability metadata for syscall, IPC, memory locking, and sandboxing. */
  public getPlatformProfile(platform?: HostPlatformId): PlatformProfile {
    return getPlatformProfile(platform);
  }

  /** Computes deterministic SEROW core-to-role assignments (up to 64 cores). */
  public planSerowTopology(coreCount: number): SerowCorePlan {
    return computeSerowCorePlan(coreCount);
  }

  public getInfo(options: RequestOptions = {}): Promise<ArkmKernelInfo> {
    return this.client.request('/v1/kernel/info', 'GET', undefined, true, options);
  }

  public getAbmStatus(options: RequestOptions = {}): Promise<AbmBootStatus> {
    return this.client.request('/v1/kernel/abm/status', 'GET', undefined, true, options);
  }

  public getNmpMode(options: RequestOptions = {}): Promise<{
    mode: ComputeMode;
    activeBase: 'SMP' | 'AMP';
    workloadIntensity: number;
  }> {
    return this.client.request('/v1/kernel/nmp', 'GET', undefined, true, options);
  }

  public getSerowStatus(options: RequestOptions = {}): Promise<SerowCorePlan> {
    return this.client.request('/v1/kernel/serow', 'GET', undefined, true, options);
  }

  public getAegisStatus(options: RequestOptions = {}): Promise<{
    enabled: boolean;
    syscallsEnforced: number;
    blockedViolations: number;
  }> {
    return this.client.request('/v1/kernel/aegis', 'GET', undefined, true, options);
  }

  public getAhemEnvelope(options: RequestOptions = {}): Promise<AhemEnvelopeStatus> {
    return this.client.request('/v1/kernel/ahem', 'GET', undefined, true, options);
  }

  public getFilesystemStatus(
    fsType?: ArkmFilesystemType,
    options: RequestOptions = {},
  ): Promise<{ filesystems: Array<{ type: ArkmFilesystemType; mountPoint: string; usedBytes: number; totalBytes: number }> }> {
    const qs = buildQueryString({ type: fsType });
    return this.client.request(`/v1/kernel/fs${qs}`, 'GET', undefined, true, options);
  }

  public async invokeSyscall(
    syscallNumber: number,
    param = 0,
    targetPlatform: HostPlatformId = detectHostPlatform(),
    options: RequestOptions = {},
  ): Promise<{ result: number; platform: HostPlatformId; elapsedUs: number }> {
    assertFiniteNumber(syscallNumber, 'syscallNumber');
    assertFiniteNumber(param, 'param');
    return this.client.request(
      '/v1/kernel/syscall',
      'POST',
      { syscallNumber, param, targetPlatform },
      true,
      options,
    );
  }

  public async sendIpc(
    message: ArkmIpcMessage,
    options: RequestOptions = {},
  ): Promise<{ delivered: boolean; messageId: string }> {
    assertFiniteNumber(message.senderId, 'senderId');
    assertFiniteNumber(message.receiverId, 'receiverId');
    assertFiniteNumber(message.type, 'type');
    if (message.payload.length > 128) {
      throw new Error('ARKM IPC message payload exceeds maximum 128-byte ABI limit.');
    }
    return this.client.request('/v1/kernel/ipc/send', 'POST', message, true, options);
  }

  public recvIpc(
    receiverId: number,
    timeoutMs = 5_000,
    options: RequestOptions = {},
  ): Promise<ArkmIpcMessage | null> {
    assertFiniteNumber(receiverId, 'receiverId');
    const qs = buildQueryString({ receiverId, timeoutMs });
    return this.client.request(`/v1/kernel/ipc/recv${qs}`, 'GET', undefined, true, options);
  }

  public async getHostBridgeStatus(
    platform: 'linux' | 'windows-nt' | 'arkm-x',
    options: RequestOptions = {},
  ): Promise<{
    platform: 'linux' | 'windows-nt' | 'arkm-x';
    connected: boolean;
    profile: PlatformProfile;
    kernelRelease?: string | undefined;
  }> {
    assertNonEmptyString(platform, 'platform');
    return this.client.request(`/v1/kernel/bridge/${encodeURIComponent(platform)}`, 'GET', undefined, true, options);
  }
}
