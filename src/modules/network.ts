import { AromBaseClient } from '../core/client.js';
import { assertFiniteNumber, assertNonEmptyString, assertRange } from '../core/validators.js';
import {
  ConsensusState,
  EdgeNodeTelemetry,
  EdgePingOptions,
  EdgePingResponse,
  MeshTopology,
  NodeIncidentReport,
  RequestOptions,
} from '../types/index.js';

export class AromNetworkModule {
  constructor(private readonly client: AromBaseClient) {}

  public getNodes(options: RequestOptions = {}): Promise<EdgeNodeTelemetry[]> {
    return this.client.request<EdgeNodeTelemetry[]>('/nodes', 'GET', undefined, false, options);
  }

  public getNode(nodeId: string, options: RequestOptions = {}): Promise<EdgeNodeTelemetry> {
    assertNonEmptyString(nodeId, 'nodeId');
    return this.client.request<EdgeNodeTelemetry>(
      `/nodes/${encodeURIComponent(nodeId)}`,
      'GET',
      undefined,
      false,
      options,
    );
  }

  public ping(options: EdgePingOptions): Promise<EdgePingResponse> {
    assertNonEmptyString(options.nodeId, 'nodeId');
    assertFiniteNumber(options.measuredLatencyMs, 'measuredLatencyMs');
    if (options.measuredLatencyMs < 0) {
      throw new Error('"measuredLatencyMs" must be non-negative.');
    }
    if (options.uptimePct !== undefined) {
      assertRange(options.uptimePct, 0, 100, 'uptimePct');
    }
    return this.client.request<EdgePingResponse>(
      '/nodes/ping',
      'POST',
      {
        nodeId: options.nodeId,
        measuredLatencyMs: options.measuredLatencyMs,
        ...(options.uptimePct !== undefined ? { uptimePct: options.uptimePct } : {}),
      },
      false,
      options,
    );
  }

  public getTopology(options: RequestOptions = {}): Promise<MeshTopology> {
    return this.client.request<MeshTopology>('/v1/network/topology', 'GET', undefined, false, options);
  }

  public getConsensusState(options: RequestOptions = {}): Promise<ConsensusState> {
    return this.client.request<ConsensusState>('/v1/network/consensus', 'GET', undefined, false, options);
  }

  public getMetrics(
    nodeId?: string,
    options: RequestOptions = {},
  ): Promise<{ nodeId?: string; metrics: Record<string, number>; collectedAt: string }> {
    const endpoint = nodeId
      ? `/v1/network/nodes/${encodeURIComponent(nodeId)}/metrics`
      : '/v1/network/metrics';
    return this.client.request(endpoint, 'GET', undefined, true, options);
  }

  public reportIncident(
    report: NodeIncidentReport,
    options: RequestOptions = {},
  ): Promise<{ incidentId: string; acknowledged: boolean }> {
    assertNonEmptyString(report.nodeId, 'nodeId');
    assertNonEmptyString(report.summary, 'summary');
    return this.client.request('/v1/network/incidents', 'POST', report, true, options);
  }

  public drainNode(
    nodeId: string,
    reason?: string,
    options: RequestOptions = {},
  ): Promise<{ nodeId: string; status: 'DRAINING' }> {
    assertNonEmptyString(nodeId, 'nodeId');
    return this.client.request(
      `/v1/network/nodes/${encodeURIComponent(nodeId)}/drain`,
      'POST',
      { reason },
      true,
      options,
    );
  }
}
