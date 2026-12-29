import { AromBaseClient } from '../core/client.js';
import { AromCryptoUnavailableError, AromValidationError } from '../core/errors.js';
import { constantTimeEqual, generateNonce } from '../core/security.js';
import { assertNonEmptyString, assertPositiveInt } from '../core/validators.js';
import type { RequestOptions } from '../types/index.js';

/** Wire protocol constants matching `signum/signum-agent/include/smpv2.h`. */
export const SMPV2_MAGIC_0 = 0x53; // 'S'
export const SMPV2_MAGIC_1 = 0x47; // 'G'
export const SMPV2_VERSION = 0x02;
export const SMPV2_HEADER_LEN = 32;
export const SMPV2_TAG_LEN = 16;
export const SMPV2_PAD_BOUNDARY = 256;
export const SMPV2_MAX_PAYLOAD = 65535;
export const ARKM_SIGNUM_CTL_CHAN = 0x53470001;

export const SMPV2_OPCODES = {
  CHALLENGE: 0x01,
  AUTH_PROOF: 0x02,
  SESSION_GRANT: 0x03,
  OPEN_STREAM: 0x04,
  DATA: 0x05,
  WINDOW_UPDATE: 0x06,
  KEY_ROTATE: 0x07,
  PING_PONG: 0x08,
  CLOSE_STREAM: 0x09,
  KILL_SWITCH: 0x0a,
} as const;

export type Smpv2Opcode = (typeof SMPV2_OPCODES)[keyof typeof SMPV2_OPCODES];

export interface Smpv2Header {
  opcode: Smpv2Opcode;
  streamId: number;
  sequence: bigint;
  actualLen: number;
  paddedLen: number;
  authTagPrefix: Uint8Array;
}

export interface SignumTunnelStatus {
  connected: boolean;
  edgeHost: string;
  edgePort: number;
  subdomain: string;
  localPort: number;
  spkiPinned: boolean;
  tlsProtocol: 'TLS 1.3';
  keyExchange: 'X25519MLKEM768' | string;
  activeStreams: number;
  bytesIn: number;
  bytesOut: number;
  lastHeartbeatMs: number;
}

export interface SignumRingEntry {
  id: number;
  targetPort: number;
  length: number;
  method?: string | undefined;
  path?: string | undefined;
  capturedAt?: string | undefined;
}

/**
 * Computes SMPv2 256-byte bucket padded payload length (Layer 8 traffic-analysis padding).
 */
export function computeSmpv2PaddedLength(actualLen: number): number {
  if (!Number.isInteger(actualLen) || actualLen < 0 || actualLen > SMPV2_MAX_PAYLOAD) {
    throw new AromValidationError(`SMPv2 actualLen must be an integer between 0 and ${SMPV2_MAX_PAYLOAD}.`);
  }
  if (actualLen === 0) return SMPV2_PAD_BOUNDARY;
  return Math.ceil(actualLen / SMPV2_PAD_BOUNDARY) * SMPV2_PAD_BOUNDARY;
}

/**
 * Encodes a 32-byte big-endian SMPv2 wire header matching `signum-edge` and `signum-agent`.
 */
export function encodeSmpv2Header(header: Omit<Smpv2Header, 'paddedLen' | 'authTagPrefix'> & {
  paddedLen?: number | undefined;
  authTagPrefix?: Uint8Array | undefined;
}): Uint8Array {
  const paddedLen = header.paddedLen ?? computeSmpv2PaddedLength(header.actualLen);
  if (paddedLen < header.actualLen || paddedLen > 65536) {
    throw new AromValidationError(`Invalid SMPv2 paddedLen: ${paddedLen}.`);
  }

  const out = new Uint8Array(SMPV2_HEADER_LEN);
  const view = new DataView(out.buffer);
  out[0] = SMPV2_MAGIC_0;
  out[1] = SMPV2_MAGIC_1;
  out[2] = SMPV2_VERSION;
  out[3] = header.opcode;
  view.setUint32(4, header.streamId >>> 0, false);
  view.setBigUint64(8, header.sequence, false);
  view.setUint16(16, header.actualLen, false);
  view.setUint16(18, Math.min(paddedLen, 65535), false);
  if (header.authTagPrefix) {
    if (header.authTagPrefix.length > 12) {
      throw new AromValidationError('authTagPrefix must be at most 12 bytes.');
    }
    out.set(header.authTagPrefix, 20);
  }
  return out;
}

/**
 * Decodes and strictly validates a 32-byte big-endian SMPv2 wire header.
 */
export function decodeSmpv2Header(bytes: Uint8Array): Smpv2Header {
  if (bytes.length < SMPV2_HEADER_LEN) {
    throw new AromValidationError(`SMPv2 header must be ${SMPV2_HEADER_LEN} bytes, got ${bytes.length}.`);
  }
  if (bytes[0] !== SMPV2_MAGIC_0 || bytes[1] !== SMPV2_MAGIC_1) {
    throw new AromValidationError('Invalid SMPv2 magic bytes (expected "SG").');
  }
  if (bytes[2] !== SMPV2_VERSION) {
    throw new AromValidationError(`Unsupported SMPv2 version: ${bytes[2]}.`);
  }
  const opcode = bytes[3]!;
  if (opcode < SMPV2_OPCODES.CHALLENGE || opcode > SMPV2_OPCODES.KILL_SWITCH) {
    throw new AromValidationError(`Unknown SMPv2 opcode: 0x${opcode.toString(16)}.`);
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, SMPV2_HEADER_LEN);
  return {
    opcode: opcode as Smpv2Opcode,
    streamId: view.getUint32(4, false),
    sequence: view.getBigUint64(8, false),
    actualLen: view.getUint16(16, false),
    paddedLen: view.getUint16(18, false),
    authTagPrefix: bytes.slice(20, 32),
  };
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

/**
 * Generates a Layer 21 512-bit (64-byte / 128-hex-char) Signum access key using CSPRNG.
 */
export function generateSignumKey512(): string {
  return generateNonce(64);
}

/**
 * Computes Layer 21 `X-Signum-Auth-512` HMAC-SHA512 request tag (fails closed if SubtleCrypto is missing).
 */
export async function signSignumAuth512(
  masterSecret: string,
  host: string,
  headers: Record<string, string>,
): Promise<string> {
  if (!masterSecret) {
    throw new AromValidationError('masterSecret must be non-empty.');
  }
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new AromCryptoUnavailableError();
  }
  const encoder = new TextEncoder();
  const canonicalHeaders = Object.keys(headers)
    .sort((a, b) => a.toLowerCase().localeCompare(b.toLowerCase()))
    .map(k => `${k.toLowerCase()}:${headers[k]}`)
    .join('\n');
  const message = `${host}|${canonicalHeaders}`;
  const key = await subtle.importKey(
    'raw',
    encoder.encode(masterSecret),
    { name: 'HMAC', hash: 'SHA-512' },
    false,
    ['sign'],
  );
  const mac = await subtle.sign('HMAC', key, encoder.encode(message));
  return bytesToHex(new Uint8Array(mac));
}

/**
 * Direct SDK client for **Signum** (`signum-edge`, `signum-agent`, `signum-ctl`),
 * including pure-TS SMPv2 wire-header codec and Layer 21 512-bit key verification/signing.
 */
export class AromSignumModule {
  constructor(private readonly client: AromBaseClient) {}

  public generateKey512(): string {
    return generateSignumKey512();
  }

  public verifyKey512(providedKey: string, allowedKeys: string[]): boolean {
    if (!/^[a-f0-9]{128}$/i.test(providedKey)) return false;
    const normalized = providedKey.toLowerCase();
    let matched = false;
    for (const candidate of allowedKeys) {
      if (constantTimeEqual(normalized, candidate.toLowerCase())) {
        matched = true;
      }
    }
    return matched;
  }

  public signAuth512(masterSecret: string, host: string, headers: Record<string, string>): Promise<string> {
    return signSignumAuth512(masterSecret, host, headers);
  }

  public async buildLayer21Headers(params: {
    key512: string;
    masterSecret?: string | undefined;
    host?: string | undefined;
    headers?: Record<string, string> | undefined;
  }): Promise<Record<string, string>> {
    assertNonEmptyString(params.key512, 'key512');
    const out: Record<string, string> = {
      'X-Signum-Key-512': params.key512,
    };
    if (params.masterSecret) {
      const host = params.host ?? new URL(this.client.getBaseUrl()).host;
      out['X-Signum-Auth-512'] = await signSignumAuth512(params.masterSecret, host, params.headers ?? {});
    }
    return out;
  }

  public computePaddedLength(actualLen: number): number {
    return computeSmpv2PaddedLength(actualLen);
  }

  public encodeHeader(header: Parameters<typeof encodeSmpv2Header>[0]): Uint8Array {
    return encodeSmpv2Header(header);
  }

  public decodeHeader(bytes: Uint8Array): Smpv2Header {
    return decodeSmpv2Header(bytes);
  }

  // ---- Control Plane (`signum-ctl` / `signum-edge`) ----

  public getStatus(options: RequestOptions = {}): Promise<SignumTunnelStatus> {
    return this.client.request('/v1/signum/status', 'GET', undefined, true, options);
  }

  public listTunnels(options: RequestOptions = {}): Promise<{ tunnels: SignumTunnelStatus[] }> {
    return this.client.request('/v1/signum/tunnels', 'GET', undefined, true, options);
  }

  public getRingEntries(options: RequestOptions = {}): Promise<{ entries: SignumRingEntry[] }> {
    return this.client.request('/v1/signum/ring', 'GET', undefined, true, options);
  }

  public async replayRequest(
    entryId: number,
    options: RequestOptions = {},
  ): Promise<{ replayed: boolean; statusCode: number; targetPort: number }> {
    assertPositiveInt(entryId, 'entryId');
    return this.client.request(
      `/v1/signum/ring/${encodeURIComponent(String(entryId))}/replay`,
      'POST',
      undefined,
      true,
      options,
    );
  }

  public rotateSessionKey(options: RequestOptions = {}): Promise<{ rotated: boolean; opcode: typeof SMPV2_OPCODES.KEY_ROTATE }> {
    return this.client.request(
      '/v1/signum/keys/rotate',
      'POST',
      { opcode: SMPV2_OPCODES.KEY_ROTATE },
      true,
      options,
    );
  }

  /** Triggers SMPv2 `0x0A KILL_SWITCH` teardown and RAM zeroization. */
  public sendKillSwitch(
    reason = 'operator-kill-switch',
    options: RequestOptions = {},
  ): Promise<{ terminated: boolean; memoryWiped: boolean; opcode: typeof SMPV2_OPCODES.KILL_SWITCH }> {
    return this.client.request(
      '/v1/signum/kill',
      'POST',
      { opcode: SMPV2_OPCODES.KILL_SWITCH, reason },
      true,
      options,
    );
  }
}
