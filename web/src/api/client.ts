import type {
  ClusterKernelAuditReport,
  ClusterNetworkOverview,
  ClusterRouteAuditReport,
  CompareSourcesResponse,
  EnrichedFlow,
  GlobalHealthReport,
  HTTPProbeResponse,
  IPAMSnapshot,
  IncidentSnapshot,
  PMTUDProbeRequest,
  PMTUDProbeResult,
  PodBrief,
  PodNetworkDetail,
  SearchResultItem,
  ServiceBrief,
  ServiceInspectResponse,
  TCPHandshakeResponse,
  TopologyGraph,
  TraceFlowRequest,
  TraceFlowResult,
} from './types';

type ApiStatusListener = (ok: boolean, errMsg?: string) => void;
const statusListeners = new Set<ApiStatusListener>();

export function subscribeApiStatus(fn: ApiStatusListener): () => void {
  statusListeners.add(fn);
  return () => {
    statusListeners.delete(fn);
  };
}

function notifyApiStatus(ok: boolean, errMsg?: string) {
  statusListeners.forEach((fn) => fn(ok, errMsg));
}

async function fetchJSON<T>(url: string, init?: RequestInit, timeoutMs = 10000): Promise<T> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...init, signal: init?.signal || controller.signal });
    if (!res.ok) {
      let msg = `HTTP ${res.status}`;
      try {
        const body = await res.json();
        if (body.error) msg = body.error;
      } catch {
        // ignore
      }
      if (res.status >= 500) {
        notifyApiStatus(false, msg);
      }
      throw new Error(msg);
    }
    notifyApiStatus(true);
    return res.json();
  } catch (err: unknown) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      const tMsg = `请求超时 (${Math.round(timeoutMs / 1000)}s)`;
      notifyApiStatus(false, tMsg);
      throw new Error(tMsg);
    }
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.includes('Failed to fetch') || msg.includes('NetworkError') || msg.startsWith('HTTP 5')) {
      notifyApiStatus(false, msg);
    }
    throw err;
  } finally {
    window.clearTimeout(timer);
  }
}

export const api = {
  getOverview: () => fetchJSON<ClusterNetworkOverview>('/api/v1/overview'),

  getNamespaces: () =>
    fetchJSON<{ namespaces: string[] }>('/api/v1/namespaces').then((r) => r.namespaces || []),

  getIPAM: () => fetchJSON<IPAMSnapshot>('/api/v1/ipam'),

  search: (q: string, namespace = '', kind = '', limit = 80) => {
    const p = new URLSearchParams();
    if (q) p.set('q', q);
    if (namespace) p.set('namespace', namespace);
    if (kind) p.set('kind', kind);
    p.set('limit', String(limit));
    return fetchJSON<{ total: number; results: SearchResultItem[] }>(`/api/v1/search?${p}`);
  },

  listPods: (namespace = '') => {
    const p = namespace ? `?namespace=${encodeURIComponent(namespace)}` : '';
    return fetchJSON<{ total: number; pods: PodBrief[] }>(`/api/v1/pods${p}`).then((r) => r.pods || []);
  },

  listServices: (namespace = '') => {
    const p = namespace ? `?namespace=${encodeURIComponent(namespace)}` : '';
    return fetchJSON<{ services: ServiceBrief[] }>(`/api/v1/services${p}`).then((r) => r.services || []);
  },

  getPodDetail: (namespace: string, name: string) =>
    fetchJSON<PodNetworkDetail>(
      `/api/v1/pods/detail?namespace=${encodeURIComponent(namespace)}&name=${encodeURIComponent(name)}`,
    ),

  getTopology: (params: {
    granularity: string;
    window: number;
    namespaces?: string[];
    search?: string;
    protocol?: string;
  }) => {
    const p = new URLSearchParams();
    p.set('granularity', params.granularity);
    p.set('window', String(params.window));
    if (params.namespaces && params.namespaces.length > 0) p.set('namespaces', params.namespaces.join(','));
    if (params.search) p.set('search', params.search);
    if (params.protocol) p.set('protocol', params.protocol);
    return fetchJSON<TopologyGraph>(`/api/v1/topology?${p}`);
  },

  getFlows: (params: { window: number; namespace?: string; search?: string; protocol?: string; limit?: number }) => {
    const p = new URLSearchParams();
    p.set('window', String(params.window));
    if (params.namespace) p.set('namespace', params.namespace);
    if (params.search) p.set('search', params.search);
    if (params.protocol) p.set('protocol', params.protocol);
    if (params.limit) p.set('limit', String(params.limit));
    return fetchJSON<{ total: number; flows: EnrichedFlow[] }>(`/api/v1/flows?${p}`);
  },

  runTraceFlow: (req: TraceFlowRequest) =>
    fetchJSON<TraceFlowResult>(
      '/api/v1/traceflow',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(req),
      },
      25000,
    ),

  getTraceFlowHistory: () =>
    fetchJSON<{ history: TraceFlowResult[] }>('/api/v1/traceflow/history').then((r) => r.history || []),

  runTCPHandshake: (req: {
    srcNamespace: string;
    srcPod: string;
    targetHost: string;
    targetPort: number;
    count: number;
    timeoutMs: number;
  }) =>
    fetchJSON<TCPHandshakeResponse>('/api/v1/diag/tcp-handshake', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(req),
    }),

  runHTTPProbe: (req: {
    srcNamespace: string;
    srcPod: string;
    url: string;
    method: string;
    hostHeader?: string;
    headers?: Record<string, string>;
    insecureSkipTLS: boolean;
    followRedirects: boolean;
    timeoutMs: number;
  }) =>
    fetchJSON<HTTPProbeResponse>('/api/v1/diag/http-probe', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(req),
    }),

  getHealth: () => fetchJSON<GlobalHealthReport>('/api/v1/health', undefined, 28000),

  runHealthNow: (mode: 'full' | 'passive' = 'full') =>
    fetchJSON<GlobalHealthReport>(
      `/api/v1/health/run?mode=${encodeURIComponent(mode)}`,
      {
        method: 'POST',
      },
      30000,
    ),

  recheckService: (namespace: string, name: string, sourceNode?: string) =>
    fetchJSON<GlobalHealthReport>(
      '/api/v1/health/recheck-service',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ namespace, name, sourceNode }),
      },
      18000,
    ),

  getTCPDumpWSUrl: () => {
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    return `${proto}//${window.location.host}/api/v1/diag/tcpdump/ws`;
  },

  getPcapDownloadUrl: (nodeName: string, captureId: string) =>
    `/api/v1/diag/pcap?node=${encodeURIComponent(nodeName)}&id=${encodeURIComponent(captureId)}`,

  getKernelAudit: () => fetchJSON<ClusterKernelAuditReport>('/api/v1/audit/kernel'),

  getRouteAudit: () => fetchJSON<ClusterRouteAuditReport>('/api/v1/audit/routes'),

  runPMTUD: (req: PMTUDProbeRequest) =>
    fetchJSON<PMTUDProbeResult>('/api/v1/diag/pmtud', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(req),
    }),

  inspectService: (namespace: string, name: string, port?: number) => {
    const p = new URLSearchParams({ namespace, name });
    if (port && port > 0) p.set('port', String(port));
    return fetchJSON<ServiceInspectResponse>(`/api/v1/diag/service-inspect?${p}`);
  },

  compareSources: (req: {
    srcNamespace: string;
    srcPod: string;
    targetNamespace: string;
    targetService: string;
    targetPort?: number;
    protocol?: string;
  }) =>
    fetchJSON<CompareSourcesResponse>('/api/v1/diag/compare-sources', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(req),
    }),

  listIncidents: () =>
    fetchJSON<{ total: number; incidents: IncidentSnapshot[] }>('/api/v1/incidents').then((r) => r.incidents || []),

  createIncident: (req: {
    title?: string;
    kind?: string;
    srcNamespace?: string;
    srcPod?: string;
    srcNode?: string;
    srcIP?: string;
    srcPort?: number;
    targetNamespace?: string;
    targetService?: string;
    targetClusterIP?: string;
    targetBackendPod?: string;
    targetBackendIP?: string;
    targetBackendNode?: string;
    servicePort?: number;
    backendPort?: number;
    protocol?: string;
    selectionReason?: string;
    failureKind?: string;
    failureSummary: string;
    initialLatencyMs?: number;
  }) =>
    fetchJSON<IncidentSnapshot>('/api/v1/incidents', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(req),
    }),

  retestIncident: (id: string) =>
    fetchJSON<IncidentSnapshot>(`/api/v1/incidents/retest?id=${encodeURIComponent(id)}`, {
      method: 'POST',
    }),

  getBundleExportUrl: (opts?: { traceId?: string; pod?: string }) => {
    const p = new URLSearchParams();
    if (opts?.traceId) p.set('traceId', opts.traceId);
    if (opts?.pod) p.set('pod', opts.pod);
    const qs = p.toString();
    return qs ? `/api/v1/bundle/export?${qs}` : '/api/v1/bundle/export';
  },
};
