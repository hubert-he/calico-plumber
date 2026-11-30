import React, { useEffect, useRef, useState } from 'react';
import {
  RefreshCw,
  ChevronDown,
  ChevronRight,
  Route,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  ArrowDownRight,
  BookmarkPlus,
  History,
  Play,
  Radio,
  Layers,
  GitCompare,
  Clock,
} from 'lucide-react';
import { api } from '../api/client';
import type {
  GlobalHealthReport,
  HealthFilterKey,
  IncidentSnapshot,
  ServiceHealthItem,
  ServicePortHealth,
  TraceFlowRequest,
} from '../api/types';
import { SectionCard, StatusPill } from '../components/common/Badges';
import { ServiceDiagDrawer, type ServiceDiagMode } from '../components/health/ServiceDiagDrawer';

type SvcFilterKey = HealthFilterKey;

function matchesSvcFilter(s: ServiceHealthItem, filter: SvcFilterKey): boolean {
  switch (filter) {
    case 'all':
      return true;
    case 'abnormal':
      return (
        s.status === 'broken' ||
        s.status === 'degraded' ||
        (s.healthCategory === 'passive_ready' && (s.lastActiveStatus === 'broken' || s.lastActiveStatus === 'degraded'))
      );
    case 'verified_healthy':
      return s.healthCategory ? s.healthCategory === 'verified_healthy' : s.status === 'healthy' && (s.untestedPorts || 0) === 0 && (s.testedPorts || 0) > 0;
    case 'partial_untested':
      return s.healthCategory ? s.healthCategory === 'partial_untested' : s.status === 'healthy' && (s.testedPorts || 0) > 0 && (s.untestedPorts || 0) > 0;
    case 'passive_ready':
      return s.healthCategory ? s.healthCategory === 'passive_ready' : s.statusLabel === '仅后端就绪';
    default:
      return s.status === filter;
  }
}

interface HealthPageProps {
  onLaunchTrace: (req: Partial<TraceFlowRequest>) => void;
  initialFilterIntent?: { filter: SvcFilterKey; ts: number } | null;
}

export function HealthPage({ onLaunchTrace, initialFilterIntent }: HealthPageProps) {
  const [report, setReport] = useState<GlobalHealthReport | null>(null);
  const [incidents, setIncidents] = useState<IncidentSnapshot[]>([]);
  const [loading, setLoading] = useState(true);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [svcFilter, setSvcFilter] = useState<SvcFilterKey>(initialFilterIntent?.filter || 'all');
  const [svcSearch, setSvcSearch] = useState('');
  const [expandedSvc, setExpandedSvc] = useState<string | null>(null);
  const [highlightSection, setHighlightSection] = useState<'matrix' | 'infra' | 'services' | 'incidents' | null>(null);
  const handledIntentTsRef = useRef<number>(0);

  // Evidence-driven Service Diagnostic Drawer
  const [diagDrawer, setDiagDrawer] = useState<{
    namespace: string;
    serviceName: string;
    focusPort?: number;
    mode: ServiceDiagMode;
  } | null>(null);

  // Incident retest, single-service recheck & timeline states
  const [retestingId, setRetestingId] = useState<string | null>(null);
  const [recheckingSvcKey, setRecheckingSvcKey] = useState<string | null>(null);
  const [expandedIncidentId, setExpandedIncidentId] = useState<string | null>(null);
  const [showOtherEventsById, setShowOtherEventsById] = useState<Record<string, boolean>>({});
  const [savedNotice, setSavedNotice] = useState<string | null>(null);

  const matrixSectionRef = useRef<HTMLDivElement>(null);
  const infraSectionRef = useRef<HTMLDivElement>(null);
  const svcSectionRef = useRef<HTMLDivElement>(null);
  const incSectionRef = useRef<HTMLDivElement>(null);

  const scrollToSection = (section: 'matrix' | 'infra' | 'services' | 'incidents') => {
    const ref =
      section === 'matrix'
        ? matrixSectionRef
        : section === 'infra'
          ? infraSectionRef
          : section === 'incidents'
            ? incSectionRef
            : svcSectionRef;
    ref.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    setHighlightSection(section);
    window.setTimeout(() => {
      setHighlightSection((cur) => (cur === section ? null : cur));
    }, 1800);
  };

  const jumpToServiceIssues = (filter: SvcFilterKey = 'abnormal') => {
    setSvcFilter(filter);
    setSvcSearch('');
    const list = report?.serviceBackends.services || [];
    const target = list.find((s) => matchesSvcFilter(s, filter));
    if (target) {
      setExpandedSvc(`${target.namespace}/${target.name}`);
    }
    scrollToSection('services');
  };

  const load = () => {
    setLoading(true);
    setError(null);
    Promise.all([api.getHealth(), api.listIncidents().catch(() => [])])
      .then(([rep, incs]) => {
        setReport(rep);
        setIncidents(incs);
        setError(null);
      })
      .catch((e: unknown) => {
        setError(e instanceof Error ? e.message : String(e));
      })
      .finally(() => setLoading(false));
  };

  const runNow = (mode: 'full' | 'passive' = 'full') => {
    setRunning(true);
    setError(null);
    api
      .runHealthNow(mode)
      .then(async (rep) => {
        setReport(rep);
        setError(null);
        const incs = await api.listIncidents().catch(() => []);
        setIncidents(incs);
      })
      .catch((e: unknown) => {
        setError(e instanceof Error ? e.message : String(e));
      })
      .finally(() => setRunning(false));
  };

  useEffect(() => {
    load();
  }, []);

  // Auto-jump to target service filter when navigated from Overview first-row summary banner
  useEffect(() => {
    if (!initialFilterIntent || !report) return;
    if (handledIntentTsRef.current === initialFilterIntent.ts) return;
    handledIntentTsRef.current = initialFilterIntent.ts;
    jumpToServiceIssues(initialFilterIntent.filter);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialFilterIntent, report]);

  const handleSavePortIncident = async (svc: ServiceHealthItem, pc: ServicePortHealth) => {
    const failedBackend = pc.backends.find((b) => !b.probeOk) || pc.backends[0];
    const [srcNs, srcPod] = (pc.probeSourcePod || '').includes('/')
      ? (pc.probeSourcePod || '').split('/', 2)
      : ['', pc.probeSourcePod || ''];
    try {
      const created = await api.createIncident({
        title: `${svc.namespace}/${svc.name}:${pc.servicePort}/${pc.protocol} ${pc.failureSummary}`,
        kind: 'service_port',
        srcNamespace: srcNs,
        srcPod,
        targetNamespace: svc.namespace,
        targetService: svc.name,
        targetClusterIP: svc.clusterIP,
        targetBackendPod: failedBackend?.podName,
        targetBackendIP: failedBackend?.podIP,
        servicePort: pc.servicePort,
        backendPort: pc.resolvedTargetPort,
        protocol: pc.protocol,
        failureKind: pc.failureKind,
        failureSummary: pc.failureSummary,
        initialLatencyMs: pc.clusterIPLatencyMs || failedBackend?.latencyMs || 0,
      });
      setIncidents((prev) => [created, ...prev.filter((i) => i.id !== created.id)]);
      setExpandedIncidentId(created.id);
      setSavedNotice(`已保存现场 ${created.id}，可在下方点击「用相同条件复测」`);
      setTimeout(() => setSavedNotice(null), 4000);
      scrollToSection('incidents');
    } catch {
      // ignore
    }
  };

  const handleRecheckSingleService = async (namespace: string, name: string, sourceNode?: string) => {
    const k = `${namespace}/${name}`;
    setRecheckingSvcKey(k);
    try {
      const updatedRep = await api.recheckService(namespace, name, sourceNode);
      setReport(updatedRep);
      setExpandedSvc(k);
      const incs = await api.listIncidents().catch(() => []);
      setIncidents(incs);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setRecheckingSvcKey(null);
    }
  };

  const handleRetestIncident = async (id: string) => {
    setRetestingId(id);
    try {
      const updated = await api.retestIncident(id);
      setIncidents((prev) => prev.map((it) => (it.id === id ? updated : it)));
      setExpandedIncidentId(id);
    } finally {
      setRetestingId(null);
    }
  };

  const triggerEvidenceAction = (
    action: ServicePortHealth['recommendedAction'] | undefined,
    svc: ServiceHealthItem,
    focusPort?: number,
    probeSourcePod?: string,
  ) => {
    const port = focusPort || svc.portChecks?.[0]?.servicePort || 0;
    switch (action) {
      case 'inspect_empty_backends':
        setDiagDrawer({ namespace: svc.namespace, serviceName: svc.name, focusPort: port, mode: 'empty' });
        return;
      case 'check_port_listening':
        setDiagDrawer({ namespace: svc.namespace, serviceName: svc.name, focusPort: port, mode: 'listening' });
        return;
      case 'compare_policy_sources':
        setDiagDrawer({ namespace: svc.namespace, serviceName: svc.name, focusPort: port, mode: 'compare' });
        return;
      case 'trace_service_dnat':
      default: {
        const [srcNs, srcPod] = (probeSourcePod || svc.probeSourcePod || '').includes('/')
          ? (probeSourcePod || svc.probeSourcePod || '').split('/', 2)
          : ['', ''];
        onLaunchTrace({
          ...(srcNs && srcPod ? { srcNamespace: srcNs, srcPod } : {}),
          targetType: 'service',
          dstNamespace: svc.namespace,
          dstName: svc.name,
          protocol: 'TCP',
          dstPort: port || undefined,
        });
      }
    }
  };

  if (loading && !report) {
    return (
      <div className="p-8 text-sm text-[#8C7F73]">
        正在执行集群全维度网络健康检查（跨节点探针 / Pod-Node / CoreDNS / 全量 Service 逐端口探测）...
      </div>
    );
  }
  if (!report) {
    return (
      <div className="p-8 max-w-[1200px] mx-auto">
        <div className="p-5 rounded-2xl bg-rose-50 dark:bg-rose-950/35 border border-rose-200 dark:border-rose-900 flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <XCircle className="w-5 h-5 text-rose-600 dark:text-rose-400 mt-0.5 shrink-0" />
            <div className="space-y-1">
              <div className="text-sm font-bold text-rose-800 dark:text-rose-200">
                全局网络健康数据拉取失败{error ? `：${error}` : ''}
              </div>
              <p className="text-xs text-rose-700/90 dark:text-rose-300/80">
                请确认本机浏览器代理已绕行集群域名（如 *.lab）且 calico-netdiag-server 服务在线。
              </p>
            </div>
          </div>
          <button
            onClick={load}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-rose-600 hover:bg-rose-700 text-white text-xs font-semibold shadow-sm transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            重新加载
          </button>
        </div>
      </div>
    );
  }

  const scoreColor =
    report.overallStatus === 'healthy'
      ? 'text-emerald-600 dark:text-emerald-400 border-emerald-500'
      : report.overallStatus === 'degraded'
        ? 'text-[#D9720B] dark:text-[#FBB040] border-[#F08C18]'
        : 'text-rose-600 dark:text-rose-400 border-rose-500';

  const filteredSvcs = (report.serviceBackends.services || []).filter((s) => {
    if (!matchesSvcFilter(s, svcFilter)) return false;
    if (svcSearch) {
      const q = svcSearch.toLowerCase();
      return (
        s.name.toLowerCase().includes(q) ||
        s.namespace.toLowerCase().includes(q) ||
        (s.clusterIP || '').includes(q)
      );
    }
    return true;
  });

  const verifiedCount = report.serviceBackends.verifiedHealthyServices ?? 0;
  const partialUntestedCount = report.serviceBackends.partialUntestedServices ?? 0;
  const passiveReadyCount = report.serviceBackends.passiveReadyServices ?? 0;
  const priorFailedPassiveCount = (report.serviceBackends.services || []).filter(
    (s) => s.healthCategory === 'passive_ready' && (s.lastActiveStatus === 'broken' || s.lastActiveStatus === 'degraded'),
  ).length;
  const abnormalSvcCount =
    report.serviceBackends.brokenServices +
    report.serviceBackends.degradedServices +
    priorFailedPassiveCount;

  const cellMap = new Map((report.podToPod.cells || []).map((c) => [`${c.srcNode}|${c.dstNode}`, c]));
  const matrixNodes = report.podToPod.nodes || [];
  const infraChecks = report.infrastructure.checks || [];
  const svcChecks = report.podToService.checks || [];

  const crossTotal = report.podToPod.crossNodeTotal ?? Math.max(0, report.podToPod.totalPairs - matrixNodes.length);
  const crossHealthy =
    report.podToPod.crossNodeHealthy ??
    (report.podToPod.cells || []).filter((c) => !c.selfCheck && c.srcIP !== c.dstIP && c.reachable).length;
  const crossFailed = report.podToPod.crossNodeFailed ?? Math.max(0, crossTotal - crossHealthy);
  const needsAttention =
    crossFailed > 0 || report.serviceBackends.brokenServices > 0 || report.serviceBackends.degradedServices > 0;

  return (
    <div className="p-6 space-y-6 max-w-[1600px] mx-auto">
      {/* Page Title + Actions */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-xl font-bold tracking-tight text-[#201B18] dark:text-[#F5F0EA]">
              全局网络健康体检中心
            </h1>
            <span
              className={`px-2 py-0.5 rounded-full text-[11px] font-semibold border ${
                report.checkMode === 'passive'
                  ? 'bg-[#FAF6F1] text-[#6C4824] border-[#E5D8C8] dark:bg-[#25201C] dark:text-[#D5C9BC] dark:border-[#3A322A]'
                  : 'bg-[#FFF4E4] text-[#9E4A05] border-[#FAD4A1] dark:bg-[#F08C18]/20 dark:text-[#FBB040] dark:border-[#F08C18]/40'
              }`}
            >
              {report.checkMode === 'passive' ? '轻量被动巡检（零业务端口建连）' : '全量主动拨测'}
            </span>
          </div>
          <p className="text-xs text-[#8C7F73] dark:text-[#A39587] mt-0.5">
            最近巡检：{new Date(report.checkedAt).toLocaleString()}（耗时 {report.durationMs} ms）
            {report.checkMode === 'passive' ? ' · 定时默认仅拨测系统组件，业务端口核对 EndpointSlice 就绪态' : ''}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => scrollToSection('incidents')}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-white dark:bg-[#1C1815] border border-[#E9E1D6] dark:border-[#2E2721] hover:border-[#F08C18] text-xs font-semibold text-[#574D44] dark:text-[#D5C9BC] transition"
          >
            <History className="w-3.5 h-3.5 text-[#F08C18]" />
            <span>故障现场与复测</span>
            <span className="px-1.5 py-0.2 rounded-full text-[10px] font-mono bg-[#FFF4E4] text-[#9E4A05] dark:bg-[#F08C18]/20 dark:text-[#FBB040]">
              {incidents.length}
            </span>
          </button>
          <button
            onClick={() => runNow('passive')}
            disabled={running}
            title="不主动连接业务 Service 端口，仅核对控制面 EndpointSlice 与基础设施状态"
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-white dark:bg-[#1C1815] border border-[#E9E1D6] dark:border-[#2E2721] hover:border-[#F08C18] disabled:opacity-50 text-xs font-semibold text-[#574D44] dark:text-[#D5C9BC] transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-[#8C7F73] ${running ? 'animate-spin' : ''}`} />
            <span>刷新被动巡检</span>
          </button>
          <button
            onClick={() => runNow('full')}
            disabled={running}
            title="按需对全集群 TCP Service 端口执行真实连接拨测（结果保留 5 分钟不被后台覆盖）"
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[#F08C18] hover:bg-[#D9720B] disabled:opacity-50 text-white text-xs font-semibold shadow-sm transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${running ? 'animate-spin' : ''}`} />
            {running ? '拨测执行中...' : '全量主动拨测'}
          </button>
        </div>
      </div>

      {/* 1. Plain-Language Clickable Executive Verdict Banner (Instant On-Call Decision) */}
      <div
        className={`p-4 rounded-2xl border flex flex-wrap items-center justify-between gap-4 shadow-xs ${
          needsAttention
            ? 'bg-gradient-to-r from-[#FFF7EC] via-white to-[#FFF3F3] dark:from-[#2A1D12] dark:via-[#1C1815] dark:to-[#291516] border-[#FAD4A1] dark:border-[#F08C18]/50'
            : 'bg-gradient-to-r from-emerald-50/80 to-white dark:from-emerald-950/30 dark:to-[#1C1815] border-emerald-200 dark:border-emerald-900/60'
        }`}
      >
        <div className="flex items-start gap-3 min-w-0 flex-1">
          {needsAttention ? (
            <AlertTriangle className="w-5 h-5 text-[#D9720B] dark:text-[#FBB040] mt-0.5 shrink-0" />
          ) : (
            <CheckCircle2 className="w-5 h-5 text-emerald-600 dark:text-emerald-400 mt-0.5 shrink-0" />
          )}
          <div className="space-y-1.5 min-w-0">
            <div className="flex flex-wrap items-center gap-1.5 text-sm font-semibold text-[#201B18] dark:text-[#F5F0EA] leading-relaxed">
              <button
                type="button"
                onClick={() => scrollToSection('matrix')}
                className={`underline decoration-dotted underline-offset-4 hover:text-[#D9720B] ${
                  crossFailed > 0 ? 'text-rose-600 dark:text-rose-400' : ''
                }`}
              >
                {matrixNodes.length} 个节点的跨节点探针
                {crossTotal > 0
                  ? crossFailed === 0
                    ? `双向连通（${crossHealthy}/${crossTotal}）`
                    : `存在异常（${crossHealthy}/${crossTotal} 可达）`
                  : '在线'}
              </button>
              <span>。</span>
              <button
                type="button"
                onClick={() => jumpToServiceIssues('all')}
                className="underline decoration-dotted underline-offset-4 hover:text-[#D9720B]"
              >
                {report.serviceBackends.totalServices} 个服务
              </button>
              <span>：</span>
              <button
                type="button"
                onClick={() => jumpToServiceIssues('verified_healthy')}
                className="px-1.5 py-0.2 rounded font-bold bg-emerald-50 text-emerald-700 hover:bg-emerald-100 dark:bg-emerald-950/40 dark:text-emerald-400 transition"
              >
                {verifiedCount} 个端口全通
              </button>
              {partialUntestedCount > 0 && (
                <>
                  <span>，</span>
                  <button
                    type="button"
                    onClick={() => jumpToServiceIssues('partial_untested')}
                    className="px-1.5 py-0.2 rounded font-semibold bg-[#FFF4E4] text-[#9E4A05] hover:bg-[#FDE6C4] dark:bg-[#F08C18]/20 dark:text-[#FBB040] transition"
                  >
                    {partialUntestedCount} 个部分未测
                  </button>
                </>
              )}
              <span>，</span>
              <button
                type="button"
                onClick={() => jumpToServiceIssues(report.serviceBackends.brokenServices > 0 ? 'broken' : 'abnormal')}
                className={`px-1.5 py-0.2 rounded font-bold transition ${
                  report.serviceBackends.brokenServices > 0 || report.serviceBackends.degradedServices > 0
                    ? 'bg-rose-100 text-rose-700 hover:bg-rose-200 dark:bg-rose-950/70 dark:text-rose-300'
                    : 'text-[#574D44] dark:text-[#A39587] hover:underline'
                }`}
              >
                {report.serviceBackends.brokenServices + report.serviceBackends.degradedServices} 个异常
              </button>
              {passiveReadyCount > 0 && (
                <>
                  <span>，</span>
                  <button
                    type="button"
                    onClick={() => jumpToServiceIssues('passive_ready')}
                    className="px-1.5 py-0.2 rounded font-semibold bg-[#FAF6F1] dark:bg-[#25201C] border border-[#E5D8C8] dark:border-[#3A322A] text-[#574D44] dark:text-[#D5C9BC] hover:bg-[#EFE7DD]"
                  >
                    {passiveReadyCount} 个仅确认后端就绪
                  </button>
                </>
              )}
              <span>，</span>
              <button
                type="button"
                onClick={() => jumpToServiceIssues('no-endpoints')}
                className="px-1.5 py-0.2 rounded font-semibold bg-[#F7F3EE] dark:bg-[#25201C] text-[#574D44] dark:text-[#D5C9BC] hover:bg-[#EFE7DD]"
              >
                {report.serviceBackends.noEndpointServices} 个无后端
              </button>
              <span>。</span>
            </div>
            <div className="text-[11px] text-[#8C7F73] dark:text-[#A39587]">
              {report.serviceBackends.sourceCoverageNote ? `${report.serviceBackends.sourceCoverageNote} · ` : ''}
              {needsAttention
                ? '存在需要确认的 Service 端口探测异常：点击右侧按钮直接定位到具体端口、探测来源与失败表现。'
                : priorFailedPassiveCount > 0
                  ? `本轮轻量巡检有 ${priorFailedPassiveCount} 个服务在上一轮主动拨测中曾失败，可在下方点击「再次检查此服务」单独验证。`
                  : '跨节点连通性与本轮已实测的 Service 端口均正常。'}
            </div>
          </div>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          {(report.serviceBackends.brokenServices > 0 || report.serviceBackends.degradedServices > 0 || priorFailedPassiveCount > 0) && (
            <button
              onClick={() =>
                jumpToServiceIssues(
                  report.serviceBackends.brokenServices > 0
                    ? 'broken'
                    : report.serviceBackends.degradedServices > 0
                      ? 'degraded'
                      : 'abnormal',
                )
              }
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-[#F08C18] hover:bg-[#D9720B] text-white text-xs font-bold shadow-sm transition"
            >
              <span>{priorFailedPassiveCount > 0 && report.serviceBackends.brokenServices === 0 ? '查看待再次检查服务' : '查看失败服务'}</span>
              <ArrowDownRight className="w-3.5 h-3.5" />
            </button>
          )}
          <div className="flex items-center gap-2.5 pl-3 border-l border-[#E9E1D6] dark:border-[#2E2721]">
            <div className={`w-12 h-12 rounded-full border-[3px] flex flex-col items-center justify-center shrink-0 ${scoreColor}`}>
              <span className="text-base font-bold leading-none">{report.overallScore}</span>
              <span className="text-[8px] uppercase font-semibold mt-0.5">Score</span>
            </div>
            <StatusPill status={report.overallStatus} />
          </div>
        </div>
      </div>

      {/* 5 Focused Dimension KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3.5">
        <HealthMiniCard
          title="跨节点探针双向连通"
          value={crossTotal > 0 ? `${crossHealthy}/${crossTotal}` : `${report.podToPod.healthyPairs}/${report.podToPod.totalPairs}`}
          sub={`跨节点均值 ${report.podToPod.avgLatencyMs}ms · 对角格为探针自身检查`}
          ok={crossFailed === 0}
          onClick={() => scrollToSection('matrix')}
          hint={crossFailed > 0 ? '查看跨节点失败明细' : undefined}
        />
        <HealthMiniCard
          title="Pod → Node 连通"
          value={`${report.podToNode.healthyChecks}/${report.podToNode.totalChecks}`}
          sub={`均值延迟 ${report.podToNode.avgLatencyMs} ms`}
          ok={report.podToNode.healthyChecks === report.podToNode.totalChecks}
          onClick={() => scrollToSection('infra')}
        />
        <HealthMiniCard
          title="Pod → 核心 SVC & DNS"
          value={`${report.podToService.healthyChecks}/${report.podToService.totalChecks}`}
          sub={`CoreDNS 解析均值 ${report.podToService.dnsAvgMs} ms`}
          ok={report.podToService.healthyChecks === report.podToService.totalChecks}
          onClick={() => scrollToSection('infra')}
        />
        <HealthMiniCard
          title="Service 实测与就绪"
          value={`${verifiedCount} 全通 / ${report.serviceBackends.totalServices}`}
          sub={`仅就绪 ${passiveReadyCount} · 部分未测 ${partialUntestedCount} · 异常 ${report.serviceBackends.brokenServices + report.serviceBackends.degradedServices}`}
          ok={report.serviceBackends.brokenServices === 0 && report.serviceBackends.degradedServices === 0}
          onClick={() => jumpToServiceIssues(abnormalSvcCount > 0 ? 'abnormal' : 'all')}
          hint={
            report.serviceBackends.brokenServices > 0
              ? `点击展开 ${report.serviceBackends.brokenServices} 个失败服务`
              : priorFailedPassiveCount > 0
                ? `${priorFailedPassiveCount} 个服务待再次检查`
                : undefined
          }
          subNode={
            <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[11px]">
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  jumpToServiceIssues('verified_healthy');
                }}
                className="text-emerald-700 dark:text-emerald-400 font-semibold hover:underline"
              >
                全通 {verifiedCount}
              </button>
              <span className="text-[#D5C9BC] dark:text-[#3E352D]">·</span>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  jumpToServiceIssues('passive_ready');
                }}
                className="text-[#574D44] dark:text-[#D5C9BC] hover:underline"
              >
                仅就绪 {passiveReadyCount}
              </button>
              <span className="text-[#D5C9BC] dark:text-[#3E352D]">·</span>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  jumpToServiceIssues('broken');
                }}
                className={`hover:underline ${report.serviceBackends.brokenServices > 0 ? 'text-rose-600 dark:text-rose-400 font-semibold' : 'text-[#8C7F73]'}`}
              >
                失败 {report.serviceBackends.brokenServices}
              </button>
              <span className="text-[#D5C9BC] dark:text-[#3E352D]">·</span>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  jumpToServiceIssues('no-endpoints');
                }}
                className="text-[#8C7F73] hover:underline"
              >
                无后端 {report.serviceBackends.noEndpointServices}
              </button>
            </div>
          }
        />
        <HealthMiniCard
          title="Calico / BGP 底座"
          value={`${report.infrastructure.calicoNodesReady}/${report.infrastructure.calicoNodesTotal} Node`}
          sub={`BGP ${report.infrastructure.bgpEstablished}/${report.infrastructure.bgpTotal} · 孤儿 IP ${report.infrastructure.orphanIPCount}`}
          ok={
            report.infrastructure.calicoNodesReady === report.infrastructure.calicoNodesTotal &&
            report.infrastructure.bgpEstablished === report.infrastructure.bgpTotal
          }
          onClick={() => scrollToSection('infra')}
        />
      </div>

      {/* Middle Row: Pod Probe Matrix (Self-Check clearly separated from Cross-Node) + Infra Checklist */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        <div
          ref={matrixSectionRef}
          className={`scroll-mt-20 rounded-xl transition ${highlightSection === 'matrix' ? 'ring-2 ring-[#F08C18]' : ''}`}
        >
          <SectionCard
            title="跨节点探针矩阵"
            badge={`${crossHealthy}/${crossTotal}`}
            subtitle={
              report.podToPod.samplingMode === 'ring_hub' || matrixNodes.length > 12
                ? `大规模集群（${matrixNodes.length} 节点）已自动启用 O(N) 双向环 + 控制面中枢抽样（共 ${crossTotal} 条跨节点路径），避免 N² 探测风暴`
                : '非对角格为跨节点实测；对角格为探针自身检查（同节点两 Pod 互通请在 TraceFlow 中实测）'
            }
          >
            <div className="p-4 overflow-x-auto">
              {matrixNodes.length > 12 || report.podToPod.samplingMode === 'ring_hub' ? (
                <div className="space-y-2.5 max-h-[360px] overflow-y-auto pr-1">
                  {(report.podToPod.cells || [])
                    .filter((c) => !c.selfCheck && !(c.sameNode && c.srcIP === c.dstIP))
                    .sort((a, b) => Number(a.reachable) - Number(b.reachable) || b.latencyMs - a.latencyMs)
                    .map((cell, idx) => (
                      <div
                        key={`${cell.srcNode}-${cell.dstNode}-${idx}`}
                        className={`flex items-center justify-between gap-3 px-3 py-2 rounded-lg border text-xs font-mono ${
                          !cell.reachable
                            ? 'bg-rose-50 text-rose-800 border-rose-200 dark:bg-rose-950/50 dark:text-rose-200 dark:border-rose-900'
                            : cell.latencyMs > 15
                              ? 'bg-[#FFF4E4] text-[#9E4A05] border-[#FAD4A1] dark:bg-[#F08C18]/15 dark:text-[#FBB040] dark:border-[#F08C18]/40'
                              : 'bg-[#FAF6F1] text-[#201B18] border-[#E9E1D6] dark:bg-[#14110F] dark:text-[#F5F0EA] dark:border-[#2E2721]'
                        }`}
                      >
                        <span className="truncate">
                          {cell.srcNode} → {cell.dstNode}
                        </span>
                        <div className="flex items-center gap-2 shrink-0">
                          <span className="font-bold">
                            {cell.reachable ? `${cell.latencyMs} ms` : `FAIL (${cell.error || '不可达'})`}
                          </span>
                          <button
                            type="button"
                            onClick={() =>
                              onLaunchTrace({
                                srcNamespace: 'calico-netdiag',
                                srcPod: cell.srcPod,
                                targetType: 'pod',
                                dstNamespace: 'calico-netdiag',
                                dstName: cell.dstPod,
                                protocol: 'TCP',
                                dstPort: 8099,
                              })
                            }
                            className="px-2 py-0.5 rounded bg-white dark:bg-[#25201C] border border-[#E9E1D6] dark:border-[#3A322A] text-[10px] font-sans font-semibold text-[#9E4A05] dark:text-[#FBB040] hover:border-[#F08C18]"
                          >
                            TraceFlow
                          </button>
                        </div>
                      </div>
                    ))}
                </div>
              ) : matrixNodes.length > 0 ? (
                <table className="w-full text-xs font-mono border-collapse">
                  <thead>
                    <tr>
                      <th className="p-2 text-left text-[11px] text-[#8C7F73]">Src \ Dst</th>
                      {matrixNodes.map((dn) => (
                        <th key={dn} className="p-2 text-center text-[11px] text-[#574D44] dark:text-[#D5C9BC] truncate max-w-[160px]">
                          {dn}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {matrixNodes.map((sn) => (
                      <tr key={sn}>
                        <td className="p-2 font-semibold text-[#201B18] dark:text-[#F5F0EA] truncate max-w-[160px]">{sn}</td>
                        {matrixNodes.map((dn) => {
                          const cell = cellMap.get(`${sn}|${dn}`);
                          if (!cell) {
                            return <td key={dn} className="p-1.5 text-center text-[#8C7F73]">—</td>;
                          }
                          const isSelf = Boolean(cell.selfCheck || (cell.sameNode && cell.srcIP === cell.dstIP));
                          if (isSelf) {
                            return (
                              <td key={dn} className="p-1.5">
                                <div
                                  title={`源与目标为同一探针 Pod (${cell.srcIP})，仅代表探针进程自身检查`}
                                  className="w-full py-2.5 px-2 rounded-lg border border-dashed border-[#DFCFC0] dark:border-[#3A322A] bg-[#FAF6F1] dark:bg-[#25201C]/70 text-center text-[#574D44] dark:text-[#A39587]"
                                >
                                  <div className="font-sans font-semibold text-[11px]">探针自身检查</div>
                                  <div className="text-[10px] opacity-80 mt-0.5">
                                    {cell.reachable ? `在线 (${cell.latencyMs} ms)` : '异常'}
                                  </div>
                                </div>
                              </td>
                            );
                          }
                          const bg = !cell.reachable
                            ? 'bg-rose-100 text-rose-800 border-rose-300 dark:bg-rose-950/70 dark:text-rose-200 dark:border-rose-800'
                            : cell.latencyMs > 15
                              ? 'bg-[#FFF4E4] text-[#9E4A05] border-[#FAD4A1] dark:bg-[#F08C18]/20 dark:text-[#FBB040] dark:border-[#F08C18]/40'
                              : 'bg-emerald-100/90 text-emerald-800 border-emerald-300 dark:bg-emerald-950/60 dark:text-emerald-200 dark:border-emerald-800';
                          return (
                            <td key={dn} className="p-1.5">
                              <button
                                onClick={() =>
                                  onLaunchTrace({
                                    srcNamespace: 'calico-netdiag',
                                    srcPod: cell.srcPod,
                                    targetType: 'pod',
                                    dstNamespace: 'calico-netdiag',
                                    dstName: cell.dstPod,
                                    protocol: 'TCP',
                                    dstPort: 8099,
                                  })
                                }
                                title={`跨节点 ${cell.srcIP} → ${cell.dstIP}，点击发起 TraceFlow`}
                                className={`w-full py-2.5 px-2 rounded-lg border text-center transition hover:scale-[1.02] ${bg}`}
                              >
                                <div className="font-bold text-xs">{cell.reachable ? `${cell.latencyMs} ms` : 'FAIL'}</div>
                                <div className="text-[9px] font-sans opacity-80 mt-0.5">跨节点双向</div>
                              </button>
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <div className="p-6 text-center text-xs text-[#8C7F73]">暂无 Probe Pod 数据</div>
              )}
            </div>
          </SectionCard>
        </div>

        <div
          ref={infraSectionRef}
          className={`scroll-mt-20 rounded-xl transition ${highlightSection === 'infra' ? 'ring-2 ring-[#F08C18]' : ''}`}
        >
          <SectionCard title="基础设施与 CoreDNS">
            <div className="p-4 space-y-4">
              <div className="space-y-2">
                {infraChecks.map((c, idx) => (
                  <div
                    key={idx}
                    className="flex items-start justify-between gap-3 p-2.5 rounded-lg bg-[#FAF6F1] dark:bg-[#14110F] border border-[#E9E1D6] dark:border-[#2E2721] text-xs"
                  >
                    <div className="flex items-start gap-2">
                      {c.status === 'pass' ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-500 mt-0.5 shrink-0" />
                      ) : c.status === 'warn' ? (
                        <AlertTriangle className="w-4 h-4 text-[#F08C18] mt-0.5 shrink-0" />
                      ) : (
                        <XCircle className="w-4 h-4 text-rose-500 mt-0.5 shrink-0" />
                      )}
                      <div>
                        <span className="font-semibold text-[#201B18] dark:text-[#F5F0EA]">{c.name}</span>
                        <p className="text-[11px] text-[#8C7F73] mt-0.5">{c.detail}</p>
                      </div>
                    </div>
                    <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-white dark:bg-[#25201C] border border-[#E9E1D6] dark:border-[#2E2721] text-[#574D44] dark:text-[#D5C9BC]">
                      {c.category}
                    </span>
                  </div>
                ))}
              </div>

              <div className="rounded-lg border border-[#E9E1D6] dark:border-[#2E2721] overflow-hidden">
                <table className="w-full text-[11px] font-mono">
                  <thead className="bg-[#FAF6F1] dark:bg-[#25201C] text-[#8C7F73]">
                    <tr>
                      <th className="text-left px-3 py-1.5">源节点</th>
                      <th className="text-left px-3 py-1.5">检测项</th>
                      <th className="text-left px-3 py-1.5">结果</th>
                      <th className="text-right px-3 py-1.5">延迟</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#F2ECE4] dark:divide-[#2E2721]">
                    {svcChecks.map((ch, idx) => (
                      <tr key={idx}>
                        <td className="px-3 py-1.5 text-[#574D44] dark:text-[#D5C9BC]">{ch.srcNode}</td>
                        <td className="px-3 py-1.5">
                          {ch.targetName} <span className="text-[#8C7F73]">({ch.detail || ch.targetAddr})</span>
                        </td>
                        <td className="px-3 py-1.5">
                          <StatusPill status={ch.reachable ? 'pass' : 'fail'} label={ch.reachable ? 'OK' : 'FAIL'} />
                        </td>
                        <td className="px-3 py-1.5 text-right">{ch.latencyMs} ms</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </SectionCard>
        </div>
      </div>

      {/* 2. Per-Port Service Health Audit Table with Evidence-Driven Next-Step Action */}
      <div
        ref={svcSectionRef}
        className={`scroll-mt-20 rounded-xl transition ${highlightSection === 'services' ? 'ring-2 ring-[#F08C18]/70' : ''}`}
      >
        <SectionCard
          title="集群 Service 检测"
          badge={report.serviceBackends.totalServices}
          subtitle={
            report.serviceBackends.sourceCoverageNote
              ? `${report.serviceBackends.sourceCoverageNote} · 点击任意 Service 查看逐端口明细或再次检查`
              : '点击任意 Service 查看逐端口明细与对应核验入口'
          }
          action={
            <div className="flex flex-wrap items-center gap-2">
              <input
                value={svcSearch}
                onChange={(e) => setSvcSearch(e.target.value)}
                placeholder="搜索 Service / IP..."
                className="px-2.5 py-1 text-xs rounded-lg bg-[#F7F3EE] dark:bg-[#25201C] border border-[#E9E1D6] dark:border-[#2E2721] outline-none"
              />
              <div className="inline-flex flex-wrap rounded-lg bg-[#F7F3EE] dark:bg-[#25201C] p-0.5 text-[11px] border border-[#E9E1D6] dark:border-[#2E2721]">
                {(
                  [
                    'all',
                    'abnormal',
                    'verified_healthy',
                    'partial_untested',
                    'passive_ready',
                    'no-endpoints',
                  ] as const
                ).map((f) => (
                  <button
                    key={f}
                    onClick={() => setSvcFilter(f)}
                    className={`px-2 py-0.5 rounded font-medium ${
                      svcFilter === f
                        ? 'bg-[#FFF4E4] dark:bg-[#F08C18]/20 text-[#9E4A05] dark:text-[#FBB040] font-semibold shadow-sm'
                        : 'text-[#8C7F73]'
                    }`}
                  >
                    {f === 'all'
                      ? '全部'
                      : f === 'abnormal'
                        ? `异常/待再次检查 (${abnormalSvcCount})`
                        : f === 'verified_healthy'
                          ? `端口全通 (${verifiedCount})`
                          : f === 'partial_untested'
                            ? `部分未测 (${partialUntestedCount})`
                            : f === 'passive_ready'
                              ? `仅后端就绪 (${passiveReadyCount})`
                              : `无后端 (${report.serviceBackends.noEndpointServices})`}
                  </button>
                ))}
              </div>
            </div>
          }
        >
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="bg-[#FAF6F1] dark:bg-[#25201C]/70 text-[#8C7F73] border-b border-[#F2ECE4] dark:border-[#2E2721]">
                <tr>
                  <th className="text-left px-4 py-2.5 font-medium whitespace-nowrap">目标 Service</th>
                  <th className="text-left px-4 py-2.5 font-medium whitespace-nowrap">ClusterIP</th>
                  <th className="text-left px-4 py-2.5 font-medium whitespace-nowrap">逐端口检测结果</th>
                  <th className="text-right px-4 py-2.5 font-medium whitespace-nowrap">下一步</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F2ECE4] dark:divide-[#2E2721]">
                {filteredSvcs.map((svc) => {
                  const key = `${svc.namespace}/${svc.name}`;
                  const isExp = expandedSvc === key;
                  const portChecks = svc.portChecks || [];
                  const brokenPort = portChecks.find((pc) => pc.status === 'broken' || pc.status === 'degraded');
                  const focusPort = brokenPort?.servicePort || portChecks[0]?.servicePort;
                  const btnMeta = getActionButtonMeta(svc.recommendedAction, svc.status);

                  return (
                    <React.Fragment key={key}>
                      <tr className={`hover:bg-[#FDF8F2] dark:hover:bg-[#25201C]/40 ${isExp ? 'bg-[#FFFBF5] dark:bg-[#221C16]' : ''}`}>
                        <td className="px-4 py-3 align-top">
                          <button
                            onClick={() => setExpandedSvc(isExp ? null : key)}
                            className="flex items-start gap-2 text-left group"
                          >
                            <span className="mt-1 shrink-0">
                              {isExp ? (
                                <ChevronDown className="w-3.5 h-3.5 text-[#D9720B]" />
                              ) : (
                                <ChevronRight className="w-3.5 h-3.5 text-[#8C7F73] group-hover:text-[#D9720B]" />
                              )}
                            </span>
                            <span className="min-w-0">
                              <span className="block font-mono text-[11px] text-[#8C7F73] leading-tight">
                                {svc.namespace}
                              </span>
                              <span className="block font-mono text-xs font-bold text-[#201B18] dark:text-[#F5F0EA] group-hover:text-[#D9720B] mt-0.5 whitespace-nowrap">
                                {svc.name}
                              </span>
                            </span>
                          </button>
                        </td>
                        <td className="px-4 py-3 font-mono text-[11px] align-top whitespace-nowrap">
                          <div className="text-[#201B18] dark:text-[#F5F0EA]">
                            {svc.clusterIP && svc.clusterIP !== 'None' ? svc.clusterIP : 'Headless'}
                          </div>
                          <div className="text-[10px] text-[#8C7F73] mt-0.5">
                            {portChecks.length} 个声明端口
                          </div>
                        </td>
                        <td className="px-4 py-3 align-top">
                          <div className="space-y-1.5">
                            <div className="flex flex-wrap items-center gap-2">
                              {svc.statusLabel === '仅后端就绪' ? (
                                <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-[#FAF6F1] text-[#6C4824] border border-[#E5D8C8] dark:bg-[#25201C] dark:text-[#D5C9BC] dark:border-[#3A322A]">
                                  仅后端就绪
                                </span>
                              ) : (
                                <StatusPill
                                  status={
                                    svc.statusLabel === '部分未测' || svc.statusLabel === '未测'
                                      ? 'warn'
                                      : svc.statusLabel === '部分端口异常'
                                        ? 'broken'
                                        : svc.status
                                  }
                                  label={svc.statusLabel || svc.status}
                                  compact
                                />
                              )}
                              {svc.portSummary && (
                                <span className="text-xs font-semibold text-[#201B18] dark:text-[#F5F0EA]">
                                  {svc.portSummary}
                                </span>
                              )}
                              {svc.lastActiveSummary && (
                                <span
                                  title={svc.lastActiveCheckedAt ? `上次实测时间：${new Date(svc.lastActiveCheckedAt).toLocaleTimeString()}` : undefined}
                                  className={`px-2 py-0.5 rounded-md text-[10px] font-semibold border ${
                                    svc.lastActiveStatus === 'broken'
                                      ? 'bg-rose-50 text-rose-700 border-rose-200 dark:bg-rose-950/60 dark:text-rose-300 dark:border-rose-800'
                                      : svc.lastActiveStatus === 'degraded'
                                        ? 'bg-[#FFF4E4] text-[#9E4A05] border-[#FAD4A1] dark:bg-[#F08C18]/20 dark:text-[#FBB040]'
                                        : 'bg-emerald-50/80 text-emerald-700 border-emerald-200 dark:bg-emerald-950/40 dark:text-emerald-300'
                                  }`}
                                >
                                  {svc.lastActiveSummary}
                                </span>
                              )}
                            </div>
                            <div className="flex flex-wrap items-center gap-1.5">
                              {portChecks.map((pc, pi) => {
                                const shortLbl =
                                  pc.shortOutcome ||
                                  (pc.status === 'healthy'
                                    ? '通'
                                    : pc.status === 'expected_closed'
                                      ? '默认关闭'
                                      : pc.status === 'broken'
                                        ? pc.failureKind === 'connection_refused'
                                          ? '拒绝'
                                          : pc.failureKind === 'timeout'
                                            ? '超时'
                                            : '失败'
                                        : pc.status === 'degraded'
                                          ? '降级'
                                          : pc.status === 'no-endpoints'
                                            ? '无后端'
                                            : '未测');
                                return (
                                  <span
                                    key={pi}
                                    className={`px-2 py-0.5 rounded font-mono text-[10px] border whitespace-nowrap ${
                                      pc.status === 'broken'
                                        ? 'bg-rose-50 text-rose-700 border-rose-200 dark:bg-rose-950/50 dark:text-rose-300 dark:border-rose-900'
                                        : pc.status === 'degraded'
                                          ? 'bg-[#FFF4E4] text-[#9E4A05] border-[#FAD4A1] dark:bg-[#F08C18]/20 dark:text-[#FBB040]'
                                          : pc.status === 'untested' || pc.status === 'no-endpoints' || pc.status === 'expected_closed'
                                            ? 'bg-[#F7F3EE] text-[#8C7F73] border-[#E9E1D6] dark:bg-[#25201C] dark:text-[#A39587]'
                                            : 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-950/40 dark:text-emerald-300'
                                    }`}
                                  >
                                    {pc.servicePort}/{pc.protocol}: {shortLbl}
                                    {pc.status === 'healthy' && pc.testedBackends > 0 ? ` (${pc.reachableBackends}/${pc.testedBackends})` : ''}
                                  </span>
                                );
                              })}
                            </div>
                          </div>
                        </td>
                        <td className="px-4 py-3 text-right align-top whitespace-nowrap">
                          <div className="inline-flex items-center gap-1.5">
                            {svc.status !== 'no-endpoints' && (
                              <button
                                type="button"
                                disabled={recheckingSvcKey === key}
                                onClick={() => handleRecheckSingleService(svc.namespace, svc.name)}
                                title="仅针对该 Service 执行一次真实端口连接拨测（不扫描其他服务）"
                                className={`inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-[11px] font-semibold border transition disabled:opacity-50 ${
                                  svc.lastActiveStatus === 'broken' || svc.lastActiveStatus === 'degraded'
                                    ? 'bg-[#FFF4E4] text-[#9E4A05] border-[#F08C18] hover:bg-[#FDE6C4] dark:bg-[#F08C18]/20 dark:text-[#FBB040]'
                                    : 'bg-white dark:bg-[#1C1815] text-[#574D44] dark:text-[#D5C9BC] border-[#E9E1D6] dark:border-[#2E2721] hover:border-[#F08C18]'
                                }`}
                              >
                                <RefreshCw className={`w-3 h-3 ${recheckingSvcKey === key ? 'animate-spin' : ''}`} />
                                <span>{recheckingSvcKey === key ? '检查中...' : '再次检查此服务'}</span>
                              </button>
                            )}
                            <button
                              onClick={() => triggerEvidenceAction(svc.recommendedAction, svc, focusPort)}
                              className={`inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-[11px] font-semibold transition ${btnMeta.cls}`}
                            >
                              {btnMeta.icon}
                              <span>{btnMeta.label}</span>
                            </button>
                          </div>
                        </td>
                      </tr>

                      {/* Expanded Per-Port Exact Diagnosis Table */}
                      {isExp && (
                        <tr className="bg-[#FAF6F1] dark:bg-[#14110F]">
                          <td colSpan={4} className="px-5 py-3.5">
                            <div className="rounded-xl border border-[#E5D8C8] dark:border-[#342B22] bg-white dark:bg-[#1C1815] overflow-hidden shadow-xs">
                              <div className="px-4 py-2 bg-[#FFF8EE] dark:bg-[#251E17] border-b border-[#F2E2CC] dark:border-[#342B22] flex flex-wrap items-center justify-between gap-2 text-[11px]">
                                <div className="flex items-center gap-2">
                                  <span className="font-mono font-bold text-[#6C4824] dark:text-[#FBB040]">
                                    {svc.namespace}/{svc.name}
                                  </span>
                                  <span className="text-[#8C7F73]">
                                    · 逐端口实测明细（{portChecks.length} 个端口）
                                  </span>
                                </div>
                                <span
                                  className="text-[10px] text-[#8C7F73] font-mono"
                                  title={svc.probeSource || ''}
                                >
                                  探测发起节点：{svc.probeSourceNode || '集群探针'}
                                </span>
                              </div>
                              <div className="overflow-x-auto">
                                <table className="w-full text-[11px]">
                                  <thead className="bg-[#FAF6F1] dark:bg-[#25201C]/50 text-[#8C7F73] border-b border-[#F2ECE4] dark:border-[#2E2721]">
                                    <tr>
                                      <th className="text-left px-4 py-2 font-medium whitespace-nowrap">端口映射</th>
                                      <th className="text-left px-4 py-2 font-medium whitespace-nowrap">ClusterIP</th>
                                      <th className="text-left px-4 py-2 font-medium whitespace-nowrap">后端 Pod 直连</th>
                                      <th className="text-left px-4 py-2 font-medium whitespace-nowrap">检测结论</th>
                                      <th className="text-right px-4 py-2 font-medium whitespace-nowrap">操作</th>
                                    </tr>
                                  </thead>
                                  <tbody className="divide-y divide-[#F2ECE4] dark:divide-[#2E2721]">
                                    {portChecks.map((pc, pi) => {
                                      const pBtn = getActionButtonMeta(pc.recommendedAction, pc.status);
                                      const targetStr =
                                        pc.resolvedTargetPort > 0 ? String(pc.resolvedTargetPort) : pc.targetPort;
                                      return (
                                        <tr key={pi} className="hover:bg-[#FDF8F2] dark:hover:bg-[#25201C]/30 align-top">
                                          <td className="px-4 py-2.5 font-mono whitespace-nowrap">
                                            <div className="font-semibold text-[#201B18] dark:text-[#F5F0EA]">
                                              {pc.servicePort}/{pc.protocol}
                                              <span className="text-[#8C7F73] font-normal mx-1">→</span>
                                              {targetStr}
                                            </div>
                                            {pc.portName && (
                                              <div className="text-[10px] text-[#8C7F73] mt-0.5">{pc.portName}</div>
                                            )}
                                          </td>
                                          <td className="px-4 py-2.5 font-mono whitespace-nowrap">
                                            {pc.clusterIPState === 'ok' ? (
                                              <span className="text-emerald-600 dark:text-emerald-400 font-semibold">
                                                可达 ({pc.clusterIPLatencyMs}ms)
                                              </span>
                                            ) : pc.clusterIPState === 'failed' ? (
                                              <span className="text-rose-600 dark:text-rose-400 font-semibold" title={pc.clusterIPError}>
                                                失败
                                              </span>
                                            ) : pc.clusterIPState === 'headless' ? (
                                              <span className="text-[#8C7F73]">Headless</span>
                                            ) : (
                                              <span className="text-[#8C7F73]">未测</span>
                                            )}
                                          </td>
                                          <td className="px-4 py-2.5 font-mono">
                                            <div>
                                              {pc.totalBackends === 0 ? (
                                                <span className="text-[#8C7F73]">0 个后端</span>
                                              ) : pc.probeState === 'untested' ? (
                                                <span className="text-[#8C7F73]">未测（Ready {pc.readyBackends}/{pc.totalBackends}）</span>
                                              ) : (
                                                <span
                                                  className={
                                                    pc.reachableBackends === 0
                                                      ? 'text-rose-600 dark:text-rose-400 font-semibold'
                                                      : pc.reachableBackends < pc.testedBackends
                                                        ? 'text-[#D9720B] font-semibold'
                                                        : 'text-emerald-600 dark:text-emerald-400 font-semibold'
                                                  }
                                                >
                                                  {pc.reachableBackends}/{pc.testedBackends} 可达（Ready {pc.readyBackends}/{pc.totalBackends}）
                                                </span>
                                              )}
                                            </div>
                                            {pc.backends.length > 0 && (
                                              <div className="mt-1.5 space-y-1">
                                                {pc.backends.map((be, bi) => (
                                                  <div
                                                    key={`${be.podIP}-${be.targetPort}-${bi}`}
                                                    className="inline-flex flex-wrap items-center gap-1.5 px-2 py-0.5 rounded-md bg-[#FAF6F1] dark:bg-[#14110F] border border-[#EAE0D5] dark:border-[#2E2721] text-[10px] mr-1.5"
                                                  >
                                                    <span className="font-semibold text-[#201B18] dark:text-[#F5F0EA]">
                                                      {be.podName || be.podIP}
                                                    </span>
                                                    <span className="text-[#8C7F73]">
                                                      {be.podIP}:{be.targetPort}
                                                    </span>
                                                    <StatusPill status={be.k8sReady ? 'Ready' : 'NotReady'} compact />
                                                    {be.probeState === 'untested' ? (
                                                      <span className="text-[#8C7F73]">未测</span>
                                                    ) : be.probeOk ? (
                                                      <span className="text-emerald-600 dark:text-emerald-400 font-semibold">
                                                        ✓ {be.latencyMs}ms
                                                      </span>
                                                    ) : (
                                                      <span className="text-rose-600 dark:text-rose-400 font-semibold" title={be.error}>
                                                        ✕ 失败
                                                      </span>
                                                    )}
                                                  </div>
                                                ))}
                                              </div>
                                            )}
                                          </td>
                                          <td className="px-4 py-2.5 whitespace-nowrap">
                                            <span
                                              className={
                                                pc.status === 'broken'
                                                  ? 'text-rose-700 dark:text-rose-300 font-semibold'
                                                  : pc.status === 'degraded'
                                                    ? 'text-[#9E4A05] dark:text-[#FBB040] font-semibold'
                                                    : pc.status === 'untested'
                                                      ? 'text-[#8C7F73]'
                                                      : 'text-emerald-700 dark:text-emerald-400 font-medium'
                                              }
                                            >
                                              {pc.failureSummary || '—'}
                                            </span>
                                          </td>
                                          <td className="px-4 py-2.5 text-right whitespace-nowrap">
                                            <div className="inline-flex items-center gap-1.5">
                                              <button
                                                onClick={() => triggerEvidenceAction(pc.recommendedAction, svc, pc.servicePort, pc.probeSourcePod)}
                                                className={`inline-flex items-center gap-1 px-2 py-1 rounded-md text-[10px] font-semibold transition ${pBtn.cls}`}
                                              >
                                                {pBtn.label}
                                              </button>
                                              {(pc.status === 'broken' || pc.status === 'degraded') && (
                                                <button
                                                  onClick={() => handleSavePortIncident(svc, pc)}
                                                  className="inline-flex items-center gap-0.5 px-2 py-1 rounded-md text-[10px] font-medium bg-[#F7F3EE] dark:bg-[#25201C] text-[#574D44] dark:text-[#D5C9BC] border border-[#E9E1D6] dark:border-[#2E2721] hover:border-[#F08C18]"
                                                  title="保存为可复测故障现场"
                                                >
                                                  <BookmarkPlus className="w-3 h-3" /> 留存
                                                </button>
                                              )}
                                            </div>
                                          </td>
                                        </tr>
                                      );
                                    })}
                                  </tbody>
                                </table>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        </SectionCard>
      </div>

      {/* 3. Intermittent Incident Snapshots, Correlated Timeline & One-Click Retest Diff */}
      <div
        ref={incSectionRef}
        className={`scroll-mt-20 rounded-xl transition ${highlightSection === 'incidents' ? 'ring-2 ring-[#F08C18]' : ''}`}
      >
        <SectionCard
          title="偶发故障概览"
          badge={incidents.length}
          subtitle="自动记录失败端口与周边变更时间轴，支持同条件复测"
          action={
            savedNotice ? (
              <span className="text-xs font-semibold text-emerald-600 dark:text-emerald-400">{savedNotice}</span>
            ) : null
          }
        >
          {incidents.length === 0 ? (
            <div className="p-6 text-center text-xs text-[#8C7F73]">
              当前暂无留存的故障现场；巡检检测到失败端口时会自动记录，也可在任意异常端口行点击「留存现场」保存。
            </div>
          ) : (
            <div className="divide-y divide-[#F2ECE4] dark:divide-[#2E2721]">
              {incidents.map((inc) => {
                const isOpen = expandedIncidentId === inc.id;
                const latestRetest = inc.retests?.[0];
                const relCount = inc.timeline?.length || 0;
                const otherCount = inc.otherTimeline?.length || 0;
                const showOther = Boolean(showOtherEventsById[inc.id]);
                const srcDisplay = inc.srcPod
                  ? `${inc.srcNamespace}/${inc.srcPod}`
                  : inc.srcNode
                    ? `${inc.srcNode}${inc.srcIP ? ` (${inc.srcIP})` : ''}`
                    : inc.srcIP || '';
                const dstDisplay = inc.targetService
                  ? `${inc.targetNamespace}/${inc.targetService}:${inc.servicePort}/${inc.protocol}`
                  : `${inc.targetBackendPod || inc.targetBackendIP || '—'}:${inc.backendPort || inc.servicePort}/${inc.protocol}`;
                return (
                  <div key={inc.id} className="p-4 space-y-3">
                    <div className="flex flex-wrap items-center justify-between gap-3">
                      <div className="space-y-1.5 min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span
                            className={`px-2 py-0.5 rounded-full text-[10px] font-bold border ${
                              inc.status === 'active'
                                ? 'bg-rose-50 text-rose-700 border-rose-200 dark:bg-rose-950/60 dark:text-rose-300'
                                : inc.status === 'pending_verify' || inc.status === 'intermittent'
                                  ? 'bg-[#FFF4E4] text-[#9E4A05] border-[#FAD4A1] dark:bg-[#F08C18]/20 dark:text-[#FBB040]'
                                  : 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-950/50 dark:text-emerald-300'
                            }`}
                          >
                            {inc.status === 'active'
                              ? '持续异常'
                              : inc.status === 'pending_verify'
                                ? '后端就绪 · 端口待再次检查'
                                : inc.status === 'intermittent'
                                  ? '偶发已恢复'
                                  : '已恢复'}
                          </span>
                          <span className="font-mono text-xs font-bold text-[#201B18] dark:text-[#F5F0EA]">{inc.title}</span>
                          <span className="font-mono text-[10px] text-[#8C7F73]">({inc.id})</span>
                          {inc.selectionReason && (
                            <span className="px-2 py-0.5 rounded bg-[#FFF8EE] dark:bg-[#251E17] border border-[#FAD4A1] dark:border-[#F08C18]/40 text-[10px] font-semibold text-[#9E4A05] dark:text-[#FBB040]">
                              {inc.selectionReason}
                            </span>
                          )}
                        </div>

                        {/* Separate Initial Observation vs Current Status Narrative */}
                        {inc.recoveryNarrative ? (
                          <div
                            className={`px-2.5 py-1.5 rounded-lg border text-xs ${
                              inc.status === 'pending_verify'
                                ? 'bg-[#FFF8EE] dark:bg-[#251E17] border-[#FAD4A1] dark:border-[#F08C18]/40 text-[#9E4A05] dark:text-[#FBB040]'
                                : 'bg-emerald-50/70 dark:bg-emerald-950/20 border-emerald-200/80 dark:border-emerald-900/60 text-emerald-900 dark:text-emerald-200'
                            }`}
                          >
                            {inc.recoveryNarrative}
                          </div>
                        ) : (
                          <div className="text-xs text-[#574D44] dark:text-[#D5C9BC]">
                            <span className="font-semibold text-[#9E4A05] dark:text-[#FBB040]">首次异常：</span>
                            {inc.initialFailureSummary && inc.initialFailureSummary !== '正常'
                              ? inc.initialFailureSummary
                              : inc.failureSummary && inc.failureSummary !== '正常'
                                ? inc.failureSummary
                                : '原因待确认'}
                          </div>
                        )}

                        <div className="flex flex-wrap items-center gap-3 text-[11px] text-[#8C7F73] font-mono">
                          <span className="inline-flex items-center gap-1">
                            <Clock className="w-3 h-3" /> 首次: {new Date(inc.firstSeenAt).toLocaleTimeString()}
                          </span>
                          <span>最近: {new Date(inc.lastSeenAt).toLocaleTimeString()}</span>
                          {inc.recoveredAt && inc.status !== 'pending_verify' && (
                            <span className="text-emerald-700 dark:text-emerald-400">
                              恢复: {new Date(inc.recoveredAt).toLocaleTimeString()}
                            </span>
                          )}
                          <span>累计异常 {inc.failureCount} 次</span>
                          {inc.initialBackendState && (
                            <span className="px-1.5 py-0.2 rounded bg-[#FAF6F1] dark:bg-[#25201C] border border-[#E9E1D6] dark:border-[#2E2721] text-[#574D44] dark:text-[#D5C9BC]">
                              当时现场：{inc.initialBackendState}
                            </span>
                          )}
                          {srcDisplay && <span>源: {srcDisplay}</span>}
                          <span>目标: {dstDisplay}</span>
                          {inc.targetBackendIP && <span>后端: {inc.targetBackendPod || inc.targetBackendIP}:{inc.backendPort || inc.servicePort}</span>}
                        </div>
                      </div>

                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          onClick={() => setExpandedIncidentId(isOpen ? null : inc.id)}
                          className="px-2.5 py-1.5 rounded-lg text-xs font-medium bg-[#F7F3EE] dark:bg-[#25201C] text-[#574D44] dark:text-[#D5C9BC] border border-[#E9E1D6] dark:border-[#2E2721] hover:border-[#F08C18]"
                        >
                          {isOpen ? '收起时间轴' : `关联事件 (${relCount})${otherCount > 0 ? ` · 其余 ${otherCount}` : ''}`}
                        </button>
                        <button
                          onClick={() => handleRetestIncident(inc.id)}
                          disabled={retestingId === inc.id}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-[#F08C18] hover:bg-[#D9720B] disabled:opacity-50 text-white shadow-xs transition"
                        >
                          {retestingId === inc.id ? (
                            <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                          ) : (
                            <Play className="w-3.5 h-3.5" />
                          )}
                          <span>{retestingId === inc.id ? '复测中...' : '用相同条件复测'}</span>
                        </button>
                      </div>
                    </div>

                    {/* Latest Retest Before vs After Diff Card */}
                    {latestRetest && (
                      <div
                        className={`p-3 rounded-xl border text-xs space-y-2 ${
                          latestRetest.verdict === 'recovered'
                            ? 'bg-emerald-50/70 dark:bg-emerald-950/20 border-emerald-200 dark:border-emerald-900'
                            : 'bg-[#FFF4E4]/60 dark:bg-[#F08C18]/10 border-[#FAD4A1] dark:border-[#F08C18]/40'
                        }`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-bold text-[#201B18] dark:text-[#F5F0EA]">
                            最近复测结果：{latestRetest.verdictText}
                          </span>
                          <span className="font-mono text-[10px] text-[#8C7F73]">
                            {new Date(latestRetest.testedAt).toLocaleTimeString()} · 来源: {latestRetest.probeSource}
                          </span>
                        </div>
                        <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px] font-mono">
                          <div className="p-2 rounded-lg bg-white/80 dark:bg-[#1C1815] border border-[#E9E1D6] dark:border-[#2E2721]">
                            <div className="text-[10px] font-sans text-[#8C7F73]">故障当时 (Before)</div>
                            <div className="text-rose-700 dark:text-rose-300 font-semibold mt-0.5">
                              {latestRetest.diff.failureBefore}
                            </div>
                          </div>
                          <div className="p-2 rounded-lg bg-white/80 dark:bg-[#1C1815] border border-[#E9E1D6] dark:border-[#2E2721]">
                            <div className="text-[10px] font-sans text-[#8C7F73]">复测现在 (After)</div>
                            <div
                              className={`font-semibold mt-0.5 ${
                                latestRetest.verdict === 'recovered' ? 'text-emerald-700 dark:text-emerald-300' : 'text-rose-700 dark:text-rose-300'
                              }`}
                            >
                              {latestRetest.diff.failureAfter}
                              {latestRetest.diff.latencyAfter > 0 ? ` (${latestRetest.diff.latencyAfter} ms)` : ''}
                            </div>
                          </div>
                        </div>
                        <ul className="list-disc pl-4 text-[11px] text-[#574D44] dark:text-[#D5C9BC] space-y-0.5">
                          {latestRetest.diff.changesSummary.map((line, li) => (
                            <li key={li}>{line}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {/* Expanded Correlated Cluster Change Timeline (Relevant Events First, Coincident Events Collapsed) */}
                    {isOpen && (
                      <div className="p-3 rounded-xl bg-[#FAF6F1] dark:bg-[#14110F] border border-[#E9E1D6] dark:border-[#2E2721] space-y-2.5">
                        <div className="text-[11px] font-bold text-[#574D44] dark:text-[#D5C9BC]">
                          与源 / 目标 / 所在节点直接相关的变更事件（{relCount}）
                        </div>
                        {relCount === 0 ? (
                          <div className="text-[11px] text-[#8C7F73]">
                            该故障前后 10 分钟内未观测到与源端、目标服务或所在节点直接相关的 Pod 重建、EndpointSlice 变更、策略变更或 BGP 抖动。
                          </div>
                        ) : (
                          <div className="space-y-1.5 max-h-[220px] overflow-y-auto">
                            {(inc.timeline || []).map((ev, ei) => (
                              <div
                                key={ei}
                                className="flex flex-wrap items-center gap-2 px-2.5 py-1.5 rounded-lg bg-white dark:bg-[#1C1815] border border-[#FAD4A1] dark:border-[#F08C18]/40 text-[11px]"
                              >
                                <span className="font-mono text-[10px] text-[#8C7F73]">
                                  {new Date(ev.timestamp).toLocaleTimeString()}
                                </span>
                                <span className="px-1.5 py-0.2 rounded text-[10px] font-semibold bg-[#FFF4E4] text-[#9E4A05] border border-[#FAD4A1] dark:bg-[#F08C18]/20 dark:text-[#FBB040] dark:border-[#F08C18]/40">
                                  {ev.category === 'pod_rebuild'
                                    ? 'Pod 变更'
                                    : ev.category === 'endpoint_change'
                                      ? '后端更替'
                                      : ev.category === 'policy_change'
                                        ? '策略变更'
                                        : ev.category === 'bgp_change'
                                          ? 'BGP 变化'
                                          : 'K8s Event'}
                                </span>
                                <span className="font-mono font-semibold text-[#201B18] dark:text-[#F5F0EA]">{ev.object}</span>
                                <span className="text-[#574D44] dark:text-[#D5C9BC]">{ev.summary}</span>
                              </div>
                            ))}
                          </div>
                        )}

                        {otherCount > 0 && (
                          <div className="pt-2 border-t border-[#EAE0D5] dark:border-[#2E2721] space-y-1.5">
                            <button
                              type="button"
                              onClick={() => setShowOtherEventsById((prev) => ({ ...prev, [inc.id]: !showOther }))}
                              className="text-[11px] font-medium text-[#8C7F73] hover:text-[#9E4A05] dark:hover:text-[#FBB040] transition"
                            >
                              {showOther ? `收起其余 ${otherCount} 条同期其他命名空间/节点事件 ▲` : `展开其余 ${otherCount} 条同期其他命名空间/节点事件 ▼`}
                            </button>
                            {showOther && (
                              <div className="space-y-1 max-h-[180px] overflow-y-auto opacity-85">
                                {(inc.otherTimeline || []).map((ev, oi) => (
                                  <div
                                    key={oi}
                                    className="flex flex-wrap items-center gap-2 px-2.5 py-1 rounded-lg bg-white/70 dark:bg-[#1C1815]/70 border border-[#E9E1D6] dark:border-[#2E2721] text-[10px]"
                                  >
                                    <span className="font-mono text-[#8C7F73]">
                                      {new Date(ev.timestamp).toLocaleTimeString()}
                                    </span>
                                    <span className="font-mono font-semibold text-[#574D44] dark:text-[#D5C9BC]">{ev.object}</span>
                                    <span className="text-[#8C7F73]">{ev.summary}</span>
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </SectionCard>
      </div>

      {/* Evidence-Driven Service Diagnosis Slide-Over Drawer */}
      {diagDrawer && (
        <ServiceDiagDrawer
          namespace={diagDrawer.namespace}
          serviceName={diagDrawer.serviceName}
          focusPort={diagDrawer.focusPort}
          initialMode={diagDrawer.mode}
          onClose={() => setDiagDrawer(null)}
          onLaunchTrace={onLaunchTrace}
        />
      )}
    </div>
  );
}

function getActionButtonMeta(
  action: ServicePortHealth['recommendedAction'] | undefined,
  status: string,
): { label: string; cls: string; icon: React.ReactNode } {
  if (action === 'inspect_empty_backends' || status === 'no-endpoints') {
    return {
      label: '查看后端为什么为空',
      cls: 'bg-[#F6EFE8] text-[#6C4824] border border-[#DFCFC0] hover:bg-[#EBE0D3] dark:bg-[#6C4824]/30 dark:text-[#DFC4A6] dark:border-[#6C4824]/60',
      icon: <Layers className="w-3 h-3" />,
    };
  }
  if (action === 'check_port_listening') {
    return {
      label: '核对目标端口与监听状态',
      cls: 'bg-[#F08C18] text-white hover:bg-[#D9720B] shadow-xs',
      icon: <Radio className="w-3 h-3" />,
    };
  }
  if (action === 'trace_service_dnat') {
    return {
      label: '追踪这次 Service 转发',
      cls: 'bg-rose-600 text-white hover:bg-rose-700 shadow-xs',
      icon: <Route className="w-3 h-3" />,
    };
  }
  if (action === 'compare_policy_sources') {
    return {
      label: '对比双来源路径与策略',
      cls: 'bg-[#FFF4E4] text-[#9E4A05] border border-[#FAD4A1] hover:bg-[#FDE6C4] dark:bg-[#F08C18]/20 dark:text-[#FBB040] dark:border-[#F08C18]/40',
      icon: <GitCompare className="w-3 h-3" />,
    };
  }
  return {
    label: 'TraceFlow',
    cls: 'bg-[#FFF4E4] text-[#9E4A05] border border-[#FAD4A1] hover:bg-[#FDE6C4] dark:bg-[#F08C18]/15 dark:text-[#FBB040]',
    icon: <Route className="w-3 h-3" />,
  };
}

function HealthMiniCard({
  title,
  value,
  sub,
  ok,
  onClick,
  hint,
  subNode,
}: {
  title: string;
  value: string;
  sub: string;
  ok: boolean;
  onClick?: () => void;
  hint?: string;
  subNode?: React.ReactNode;
}) {
  return (
    <div
      onClick={onClick}
      className={`p-4 rounded-xl bg-white dark:bg-[#1C1815] border transition ${
        !ok
          ? 'border-rose-200 dark:border-rose-900/70 hover:border-rose-400 dark:hover:border-rose-600'
          : 'border-[#E9E1D6] dark:border-[#2E2721] hover:border-[#F08C18] dark:hover:border-[#F08C18]/70'
      } ${onClick ? 'cursor-pointer hover:shadow-sm' : ''}`}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs text-[#8C7F73]">{title}</span>
        <span className={`w-2 h-2 rounded-full ${ok ? 'bg-emerald-500' : 'bg-rose-500 animate-pulse'}`} />
      </div>
      <div className="mt-1.5 text-lg font-bold font-mono text-[#201B18] dark:text-[#F5F0EA]">{value}</div>
      {subNode || (
        <div className="mt-1 text-[11px] text-[#8C7F73] truncate" title={sub}>
          {sub}
        </div>
      )}
      {hint && (
        <div
          className={`mt-1.5 inline-flex items-center gap-0.5 text-[10px] font-semibold ${
            ok ? 'text-[#D97706] dark:text-[#FBB040]' : 'text-rose-600 dark:text-rose-400'
          }`}
        >
          <span>{hint}</span>
          <ArrowDownRight className="w-3 h-3" />
        </div>
      )}
    </div>
  );
}
