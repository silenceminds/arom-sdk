import { AromBaseClient } from '../core/client.js';
import { assertSafeExternalUrl } from '../core/security.js';
import { assertNonEmptyString, buildQueryString } from '../core/validators.js';
import type { RequestOptions } from '../types/index.js';

export const ANVIL_SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as const;
export type AnvilSeverity = (typeof ANVIL_SEVERITIES)[number];

export const ANVIL_VALVE_MODES = ['strict', 'balanced', 'monitor'] as const;
export type AnvilValveMode = (typeof ANVIL_VALVE_MODES)[number];

export interface AnvilFinding {
  id: string;
  ruleId: string;
  category: string;
  severity: AnvilSeverity;
  title: string;
  file?: string | undefined;
  line?: number | undefined;
  remediation: string;
}

export interface AnvilScanReport {
  scanId: string;
  target: string;
  findings: AnvilFinding[];
  summary: Record<AnvilSeverity, number>;
  layersEvaluated: number;
  durationMs: number;
  sarifUrl?: string | undefined;
}

export interface AnvilDoctorReport {
  layersTotal: number;
  layersBuilt: number;
  failedLayers: number;
  valveMode: AnvilValveMode;
  rulesLoaded: number;
  optionalBinaries: Record<string, boolean>;
}

/**
 * Direct SDK client for **ANVIL** (Automated Network & Vulnerability Intensity Laboratory):
 * 500-layer AppSec, AnBot SSRF-safe auditor/swarm, Aegis-Sector MTD, valves/RASP, SBOM, FIM, and WAF.
 */
export class AromAnvilModule {
  constructor(private readonly client: AromBaseClient) {}

  public async auditUrl(
    url: string,
    options: RequestOptions = {},
  ): Promise<AnvilScanReport> {
    // Strictly reject non-HTTPS, private, loopback, metadata, and obfuscated IP targets
    assertSafeExternalUrl(url);
    return this.client.request('/v1/anvil/anbot/url', 'POST', { url }, true, options);
  }

  public async runSwarmAudit(
    params: { repoPath?: string; targetUrl?: string; maxWorkers?: number } = {},
    options: RequestOptions = {},
  ): Promise<AnvilScanReport> {
    if (params.targetUrl) assertSafeExternalUrl(params.targetUrl);
    return this.client.request('/v1/anvil/anbot/swarm', 'POST', params, true, options);
  }

  public auditRules(options: RequestOptions = {}): Promise<{
    totalRules: number;
    duplicates: string[];
    redosWarnings: string[];
  }> {
    return this.client.request('/v1/anvil/rules/audit', 'GET', undefined, true, options);
  }

  public getAegisStatus(options: RequestOptions = {}): Promise<{
    activePort: number;
    blockedIps: number;
    canariesActive: number;
    ebpfAttached: boolean;
    redisConnected: boolean;
  }> {
    return this.client.request('/v1/anvil/aegis/status', 'GET', undefined, true, options);
  }

  public rotateAegisPort(options: RequestOptions = {}): Promise<{
    previousPort: number;
    newPort: number;
    checkpointPath?: string | undefined;
  }> {
    return this.client.request('/v1/anvil/aegis/rotate', 'POST', undefined, true, options);
  }

  public async blockIp(
    ip: string,
    ttlSeconds = 3600,
    reason = 'manual-block',
    options: RequestOptions = {},
  ): Promise<{ blocked: boolean; ip: string; ttlSeconds: number }> {
    assertNonEmptyString(ip, 'ip');
    return this.client.request('/v1/anvil/aegis/drop', 'POST', { ip, ttlSeconds, reason }, true, options);
  }

  public generateSbom(
    format: 'cyclonedx-1.5' | 'spdx-2.3' = 'cyclonedx-1.5',
    options: RequestOptions = {},
  ): Promise<{ format: string; componentsCount: number; bom: Record<string, unknown> }> {
    const qs = buildQueryString({ format });
    return this.client.request(`/v1/anvil/sbom${qs}`, 'GET', undefined, true, options);
  }

  public async generateWafConfig(
    domain: string,
    provider: 'nginx' | 'caddy' | 'cloudflare' = 'nginx',
    options: RequestOptions = {},
  ): Promise<{ domain: string; provider: string; config: string }> {
    assertNonEmptyString(domain, 'domain');
    const qs = buildQueryString({ domain, provider });
    return this.client.request(`/v1/anvil/waf${qs}`, 'GET', undefined, true, options);
  }

  public verifyFim(options: RequestOptions = {}): Promise<{ valid: boolean; modifiedFiles: string[]; missingFiles: string[] }> {
    return this.client.request('/v1/anvil/fim/verify', 'POST', undefined, true, options);
  }

  public verifyAuditLedger(options: RequestOptions = {}): Promise<{ valid: boolean; entriesChecked: number }> {
    return this.client.request('/v1/anvil/audit/verify', 'POST', undefined, true, options);
  }

  public getDoctorReport(
    includeMatrix500 = false,
    options: RequestOptions = {},
  ): Promise<AnvilDoctorReport> {
    const qs = buildQueryString({ matrix500: includeMatrix500 });
    return this.client.request(`/v1/anvil/doctor${qs}`, 'GET', undefined, true, options);
  }

  public setValveMode(
    mode: AnvilValveMode,
    options: RequestOptions = {},
  ): Promise<{ mode: AnvilValveMode; updatedAt: string }> {
    return this.client.request('/v1/anvil/valves/mode', 'POST', { mode }, true, options);
  }

  public emergencyFreeze(
    reason = 'operator-freeze',
    options: RequestOptions = {},
  ): Promise<{ frozen: boolean; timestamp: string }> {
    return this.client.request('/v1/anvil/valves/freeze', 'POST', { reason }, true, options);
  }
}
