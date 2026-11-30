import React, { useEffect, useState } from 'react';
import {
  Activity,
  Cpu,
  Globe,
  Layers,
  Network,
  RefreshCw,
  ArrowRight,
  GitBranch,
  AlertTriangle,
  CheckCircle2,
  Clock,
} from 'lucide-react';
import { api } from '../api/client';
import type { ClusterNetworkOverview, GlobalHealthReport, HealthFilterKey } from '../api/types';
import { EncapBadge, EngineBadge, SectionCard, StatusPill } from '../components/common/Badges';
import { formatBps, formatLatency, formatRelTime } from '../utils/format';

export function OverviewPage({
  overviewData,
  onRefreshOverview,
  onNavigate,
  onOpenHealth,
}: {
  overviewData?: ClusterNetworkOverview | null;
  onRefreshOverview?: () => Promise<ClusterNetworkOverview>;
  onNavigate: (tab: string) => void;
  onOpenHealth?: (filter?: HealthFilterKey) => void;
}) {
  const [localData, setLocalData] = useState<ClusterNetworkOverview | null>(overviewData || null);
  const [health, setHealth] = useState<GlobalHealthReport | null>(null);
  const [loading, setLoading] = useState(!overviewData);
  const [error, setError] = useState('');

  const data = overviewData || localData;

  useEffect(() => {
    if (overviewData) {
      setLocalData(overviewData);
      setLoading(false);
    }
  }, [overviewData]);

  const load = async () => {
    setLoading(true);
    try {
      const ovPromise = onRefreshOverview ? onRefreshOverview() : api.getOverview();
      const [d, h] = await Promise.all([ovPromise, api.getHealth().catch(() => null)]);
      setLocalData(d);
      if (h) setHealth(h);
      setError('');
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  };

  // Sequential visibility-aware health summary refresh (avoids duplicate overview polling & connection pool pile-up)
  useEffect(() => {
    let cancelled = false;
    let timerId: number | undefined;

    const pollHealth = async () => {
      if (cancelled) return;
      if (!document.hidden) {
        try {
          if (!overviewData && !onRefreshOverview) {
            const d = await api.getOverview();
            if (!cancelled) setLocalData(d);
          }
          const h = await api.getHealth().catch(() => null);
          if (!cancelled && h) setHealth(h);
          if (!cancelled) setError('');
        } catch (e: unknown) {
          if (!cancelled) setError(e instanceof Error ? e.message : String(e));
        } finally {
          if (!cancelled) setLoading(false);
        }
      }
      if (!cancelled) {
        timerId = window.setTimeout(pollHealth, 15000);
      }
    };

    pollHealth();
    return () => {
      cancelled = true;
      window.clearTimeout(timerId);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  if (loading && !data) {
    return <div className="p-8 text-sm text-slate-500">正在加载 Calico 集群网络全景...</div>;
  }
  if (error && !data) {
    return (
      <div className="p-8 space-y-3">
        <div className="p-4 rounded-xl bg-rose-50 dark:bg-rose-950/40 border border-rose-200 dark:border-rose-900 text-sm text-rose-700 dark:text-rose-300 flex items-center justify-between gap-4">
          <span>集群总览数据拉取失败：{error}</span>
          <button
            onClick={load}
            className="px-3 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-700 text-white text-xs font-semibold transition"
          >
            立即重试
          </button>
        </div>
      </div>
    );
  }
  if (!data) return null;

  return (
    <div className="p-6 space-y-6 max-w-[1600px] mx-auto">
      {/* Header Row */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-xl font-bold tracking-tight text-[#201B18] dark:text-[#F5F0EA]">
            Calico 集群总览
          </h1>
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-medium bg-white dark:bg-[#1C1815] border border-[#E9E1D6] dark:border-[#2E2721] shadow-[0_1px_2px_rgba(32,27,24,0.03)] text-[#201B18] dark:text-[#F5F0EA]">
              <span className="w-2 h-2 rounded-full bg-[#F08C18]" />
              <span className="text-[#8C7F73] dark:text-[#A39587]">Kubernetes</span>
              <span className="font-mono font-semibold">{data.k8sVersion}</span>
            </span>
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs font-medium bg-white dark:bg-[#1C1815] border border-[#E9E1D6] dark:border-[#2E2721] shadow-[0_1px_2px_rgba(32,27,24,0.03)] text-[#201B18] dark:text-[#F5F0EA]">
              <span className="w-2 h-2 rounded-full bg-[#F08C18]" />
              <span className="text-[#8C7F73] dark:text-[#A39587]">{data.calicoVariant}</span>
              <span className="font-mono font-semibold">{data.calicoVersion || '—'}</span>
            </span>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <EncapBadge mode={data.primaryEncapMode} />
          <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-xs font-medium bg-[#F6EFE8] dark:bg-[#6C4824]/25 text-[#6C4824] dark:text-[#DFC4A6] border border-[#DFCFC0] dark:border-[#6C4824]/50 font-mono">
            kube-proxy: {data.kubeProxyMode}
          </span>
          <button
            onClick={load}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-white dark:bg-[#1C1815] border border-[#E9E1D6] dark:border-[#2E2721] text-[#574D44] dark:text-[#D5C9BC] hover:bg-[#FFF4E4] hover:text-[#9E4A05] hover:border-[#FAD4A1] dark:hover:bg-[#25201C] dark:hover:text-[#FBB040] transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            刷新
          </button>
        </div>
      </div>

      {/* First-Row Actionable Health Verdict Banner */}
      {health && (() => {
        const crossTotal = health.podToPod.crossNodeTotal ?? Math.max(0, health.podToPod.totalPairs - health.podToPod.nodes.length);
        const crossHealthy = health.podToPod.crossNodeHealthy ?? crossTotal;
        const crossFailed = health.podToPod.crossNodeFailed ?? Math.max(0, crossTotal - crossHealthy);
        const broken = health.serviceBackends.brokenServices;
        const degraded = health.serviceBackends.degradedServices;
        const noEp = health.serviceBackends.noEndpointServices;
        const totalSvcs = health.serviceBackends.totalServices;
        const verified = health.serviceBackends.verifiedHealthyServices ?? 0;
        const partialUntested = health.serviceBackends.partialUntestedServices ?? 0;
        const passiveReady = health.serviceBackends.passiveReadyServices ?? 0;
        const abnormalCount = broken + degraded;
        const hasIssue = crossFailed > 0 || abnormalCount > 0;
        const openHealth = (f?: HealthFilterKey) => {
          if (onOpenHealth) onOpenHealth(f);
          else onNavigate('health');
        };
        return (
          <div
            className={`px-4 py-3.5 rounded-2xl border flex flex-wrap items-center justify-between gap-3 shadow-xs ${
              hasIssue
                ? 'bg-gradient-to-r from-[#FFF6E8] via-white to-[#FFF4F4] dark:from-[#2A1D12] dark:via-[#1C1815] dark:to-[#281617] border-[#FAD4A1] dark:border-[#F08C18]/45'
                : 'bg-gradient-to-r from-emerald-50/80 to-white dark:from-emerald-950/30 dark:to-[#1C1815] border-emerald-200 dark:border-emerald-900/60'
            }`}
          >
            <div className="flex items-start gap-3 min-w-0 flex-1">
              {hasIssue ? (
                <AlertTriangle className="w-5 h-5 text-[#D9720B] dark:text-[#FBB040] mt-0.5 shrink-0" />
              ) : (
                <CheckCircle2 className="w-5 h-5 text-emerald-600 dark:text-emerald-400 mt-0.5 shrink-0" />
              )}
              <div className="space-y-1 min-w-0">
                <div className="flex flex-wrap items-center gap-1 text-sm font-semibold text-[#201B18] dark:text-[#F5F0EA] leading-relaxed">
                  <span>
                    {health.podToPod.nodes.length} 个节点的跨节点探针
                    {crossTotal > 0
                      ? crossFailed === 0
                        ? `双向连通（${crossHealthy}/${crossTotal}）`
                        : `存在异常（${crossHealthy}/${crossTotal} 可达）`
                      : '在线'}
                    。
                  </span>
                  <span>{totalSvcs} 个服务：</span>
                  <button
                    type="button"
                    onClick={() => openHealth('verified_healthy')}
                    className="px-1.5 py-0.2 rounded font-bold text-emerald-700 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-950/40 hover:underline transition"
                  >
                    {verified} 个端口全通
                  </button>
                  {partialUntested > 0 && (
                    <>
                      <span>，</span>
                      <button
                        type="button"
                        onClick={() => openHealth('partial_untested')}
                        className="px-1.5 py-0.2 rounded font-semibold text-[#6C4824] dark:text-[#FBB040] bg-[#FFF4E4] dark:bg-[#F08C18]/15 hover:underline transition"
                      >
                        {partialUntested} 个部分未测
                      </button>
                    </>
                  )}
                  <span>，</span>
                  <button
                    type="button"
                    onClick={() => openHealth(broken > 0 ? 'broken' : degraded > 0 ? 'degraded' : 'abnormal')}
                    className={`px-1.5 py-0.2 rounded font-bold transition ${
                      abnormalCount > 0
                        ? 'bg-rose-100 text-rose-700 hover:bg-rose-200 dark:bg-rose-950/70 dark:text-rose-300'
                        : 'text-[#574D44] dark:text-[#A39587] hover:underline'
                    }`}
                  >
                    {abnormalCount} 个异常
                  </button>
                  {passiveReady > 0 && (
                    <>
                      <span>，</span>
                      <button
                        type="button"
                        onClick={() => openHealth('passive_ready')}
                        className="px-1.5 py-0.2 rounded font-semibold bg-[#FAF6F1] text-[#574D44] border border-[#E5D8C8] hover:bg-[#EFE7DD] dark:bg-[#25201C] dark:text-[#D5C9BC] dark:border-[#3A322A] transition"
                      >
                        {passiveReady} 个仅确认后端就绪
                      </button>
                    </>
                  )}
                  {noEp > 0 && (
                    <>
                      <span>，</span>
                      <button
                        type="button"
                        onClick={() => openHealth('no-endpoints')}
                        className="px-1.5 py-0.2 rounded font-semibold bg-[#F7F3EE] text-[#574D44] hover:bg-[#EFE7DD] dark:bg-[#25201C] dark:text-[#D5C9BC] transition"
                      >
                        {noEp} 个无后端
                      </button>
                    </>
                  )}
                  <span>。</span>
                </div>
                <div className="flex flex-wrap items-center gap-3 text-[11px] text-[#7A6A5B] dark:text-[#A39587] font-mono">
                  <span className="inline-flex items-center gap-1">
                    <Clock className="w-3 h-3" />
                    最近巡检：{new Date(health.checkedAt).toLocaleTimeString()}（耗时 {health.durationMs} ms）
                  </span>
                  {health.serviceBackends.sourceCoverageNote && (
                    <span>{health.serviceBackends.sourceCoverageNote}</span>
                  )}
                  <span>综合评分：{health.overallScore}</span>
                </div>
              </div>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              {broken > 0 ? (
                <button
                  onClick={() => openHealth('broken')}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-rose-600 hover:bg-rose-700 text-white text-xs font-semibold shadow-sm transition"
                >
                  <span>查看 {broken} 个失败服务</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              ) : degraded > 0 ? (
                <button
                  onClick={() => openHealth('degraded')}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-[#F08C18] hover:bg-[#D9720B] text-white text-xs font-semibold shadow-sm transition"
                >
                  <span>查看 {degraded} 个降级服务</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              ) : (
                <button
                  onClick={() => openHealth('all')}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-xl bg-[#FFF4E4] text-[#9E4A05] border border-[#FAD4A1] hover:bg-[#FDE6C4] dark:bg-[#F08C18]/20 dark:text-[#FBB040] dark:border-[#F08C18]/40 text-xs font-semibold transition"
                >
                  <span>查看全局巡检</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          </div>
        );
      })()}

      {/* Primary KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
        <KpiCard
          icon={<Layers className="w-4 h-4 text-[#D9720B] dark:text-[#FBB040]" />}
          iconBg="bg-[#FFF4E4] border-[#FAD4A1] dark:bg-[#F08C18]/20 dark:border-[#F08C18]/40"
          label="Calico 网络模式"
          value={data.primaryEncapMode}
          sub={`Dataplane: ${data.linuxDataplane} · MTU ${data.mtu}`}
          onClick={() => onNavigate('ipam')}
        />
        <KpiCard
          icon={<Network className="w-4 h-4 text-[#6C4824] dark:text-[#DFC4A6]" />}
          iconBg="bg-[#F6EFE8] border-[#DFCFC0] dark:bg-[#6C4824]/25 dark:border-[#6C4824]/50"
          label="kube-proxy 数据面"
          value={data.kubeProxyMode.toUpperCase()}
          sub={`Services: ${data.serviceCount} · Policies: ${data.networkPolicyCount}`}
          onClick={() => onNavigate('health')}
        />
        <KpiCard
          icon={<Activity className="w-4 h-4 text-[#047857] dark:text-emerald-400" />}
          iconBg="bg-emerald-50 border-emerald-200/80 dark:bg-emerald-950/50 dark:border-emerald-800/60"
          label="节点实时活跃流"
          value={String(data.globalTraffic.activeFlows)}
          sub={
            data.globalTraffic.windowFlows && data.globalTraffic.windowFlows !== data.globalTraffic.activeFlows
              ? `60s 五元组 ${data.globalTraffic.windowFlows} · ${formatBps(data.globalTraffic.totalBytesPerSec)}`
              : `吞吐 ${formatBps(data.globalTraffic.totalBytesPerSec)}`
          }
          onClick={() => onNavigate('topology')}
        />
        <KpiCard
          icon={<Globe className="w-4 h-4 text-[#D9720B] dark:text-[#FBB040]" />}
          iconBg="bg-[#FFF4E4] border-[#FAD4A1] dark:bg-[#F08C18]/20 dark:border-[#F08C18]/40"
          label="平均连接延迟 (RTT)"
          value={formatLatency(data.globalTraffic.avgLatencyMs)}
          sub={
            data.globalTraffic.retransmitsPerMin > 0 &&
            (data.globalTraffic.synRetransmitsPerMin !== undefined || data.globalTraffic.dataRetransmitsPerMin !== undefined)
              ? `重传 ${data.globalTraffic.retransmitsPerMin}/m (建连 ${data.globalTraffic.synRetransmitsPerMin || 0} · 丢包 ${data.globalTraffic.dataRetransmitsPerMin || 0})`
              : `重传 ${data.globalTraffic.retransmitsPerMin} /min`
          }
          onClick={() => onNavigate('topology')}
        />
        <KpiCard
          icon={<Cpu className="w-4 h-4 text-[#D9720B] dark:text-[#FBB040]" />}
          iconBg="bg-[#FFF4E4] border-[#FAD4A1] dark:bg-[#F08C18]/20 dark:border-[#F08C18]/40"
          label="节点遥测引擎分布"
          value={`${data.globalTraffic.ebpfNodes} eBPF · ${data.globalTraffic.conntrackNodes} Legacy`}
          sub={`总节点 ${data.nodes.length} · 总 Pod ${data.podCount}`}
        />
      </div>

      {/* Node Dataplane & Adaptive Telemetry Matrix */}
      <SectionCard title="节点与采集引擎">
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead className="bg-[#FAF6F1] dark:bg-[#25201C]/70 text-[#8C7F73] dark:text-[#A39587] border-b border-[#F2ECE4] dark:border-[#2E2721]">
              <tr>
                <th className="text-left px-4 py-2.5 font-medium">节点 / 角色</th>
                <th className="text-left px-4 py-2.5 font-medium">IP / 内核版本</th>
                <th className="text-left px-4 py-2.5 font-medium">活跃采集引擎</th>
                <th className="text-left px-4 py-2.5 font-medium">kube-proxy</th>
                <th className="text-left px-4 py-2.5 font-medium">物理 / 隧道网卡</th>
                <th className="text-left px-4 py-2.5 font-medium">Pod / IPAM Block</th>
                <th className="text-left px-4 py-2.5 font-medium">活跃流 / 心跳</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#F2ECE4] dark:divide-[#2E2721]">
              {data.nodes.map((n) => (
                <tr key={n.name} className="hover:bg-[#FDF8F2] dark:hover:bg-[#25201C]/50 transition-colors">
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <span className={`w-2 h-2 rounded-full ${n.ready && n.agentReady ? 'bg-emerald-500' : 'bg-[#F08C18]'}`} />
                      <div>
                        <div className="font-semibold font-mono text-[#201B18] dark:text-[#F5F0EA]">{n.name}</div>
                        <div className="text-[11px] text-[#8C7F73] dark:text-[#A39587]">{n.roles.join(', ')} · {n.architecture}</div>
                      </div>
                    </div>
                  </td>
                  <td className="px-4 py-3 font-mono">
                    <div className="text-[#201B18] dark:text-[#F5F0EA]">{n.internalIP}</div>
                    <div className="text-[11px] text-[#8C7F73] dark:text-[#A39587] truncate max-w-[210px]" title={n.kernelVersion}>
                      {n.kernelVersion}
                    </div>
                  </td>
                  <td className="px-4 py-3">
                    <div className="space-y-1">
                      <EngineBadge engine={n.telemetryEngine} reason={n.telemetryReason} />
                      <div className="text-[10px] text-[#8C7F73] dark:text-[#A39587] max-w-[230px] truncate" title={n.telemetryReason}>
                        BTF: {n.btfAvailable ? 'Yes' : 'No'} · {n.telemetryReason || '—'}
                      </div>
                    </div>
                  </td>
                  <td className="px-4 py-3 font-mono text-[#574D44] dark:text-[#D5C9BC]">
                    {n.kubeProxyMode}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap gap-1">
                      {(n.tunnelInterfaces || []).map((tif) => {
                        const isTunnel = tif.type === 'vxlan' || tif.type === 'ipip' || tif.type === 'wireguard';
                        const speedLabel =
                          tif.speedMbps && tif.speedMbps >= 1000
                            ? ` · ${Math.round(tif.speedMbps / 1000)}G`
                            : tif.speedMbps
                              ? ` · ${tif.speedMbps}M`
                              : '';
                        return (
                          <span
                            key={tif.name}
                            title={`类型: ${tif.type} | 状态: ${tif.state} | MTU: ${tif.mtu}${tif.ip ? ` | IP: ${tif.ip}` : ''}`}
                            className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[10px] font-mono border ${
                              isTunnel
                                ? 'bg-[#FFF4E4] text-[#9E4A05] border-[#FAD4A1] dark:bg-[#F08C18]/15 dark:text-[#FBB040] dark:border-[#F08C18]/40'
                                : 'bg-[#F7F3EE] text-[#201B18] border-[#E9E1D6] dark:bg-[#25201C] dark:text-[#E5DDD5] dark:border-[#362E27]'
                            }`}
                          >
                            <span>
                              {tif.name} ({tif.mtu}{speedLabel})
                            </span>
                          </span>
                        );
                      })}
                      {(!n.tunnelInterfaces || n.tunnelInterfaces.length === 0) && (
                        <span className="text-[#8C7F73] font-mono">{n.primaryNIC || '—'}</span>
                      )}
                    </div>
                  </td>
                  <td className="px-4 py-3 font-mono">
                    <div className="text-[#201B18] dark:text-[#F5F0EA]">{n.podCount} Pods</div>
                    <div className="text-[11px] text-[#8C7F73] dark:text-[#A39587]">{n.blockCount} Blocks · {n.allocatedIPs} IPs</div>
                  </td>
                  <td className="px-4 py-3 font-mono">
                    <div className="text-[#201B18] dark:text-[#F5F0EA]">{n.activeFlowsCount} flows</div>
                    <div className="text-[11px] text-[#8C7F73] dark:text-[#A39587]">{formatRelTime(n.lastHeartbeat, data.updatedAt)}</div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </SectionCard>

      {/* Bottom 2-column Grid: IPPools & BGP Mesh */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <SectionCard
          title="IPPool 分配"
          action={
            <button
              onClick={() => onNavigate('ipam')}
              className="inline-flex items-center gap-1 text-xs font-semibold text-[#D9720B] dark:text-[#FBB040] hover:underline"
            >
              进入 IPAM <ArrowRight className="w-3.5 h-3.5" />
            </button>
          }
        >
          <div className="p-4 space-y-3">
            {data.ipPools.map((pool) => (
              <div
                key={pool.name}
                className="p-3.5 rounded-xl bg-gradient-to-b from-[#FCF9F4] to-[#F7F1E9] dark:from-[#25201C] dark:to-[#1C1815] border border-[#E9E1D6] dark:border-[#2E2721]"
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-sm text-[#201B18] dark:text-[#F5F0EA]">{pool.name}</span>
                    <span className="font-mono text-xs text-[#8C7F73] dark:text-[#A39587]">{pool.cidr} (/{pool.blockSize})</span>
                  </div>
                  <EncapBadge mode={pool.encapMode} />
                </div>
                <div className="mt-3">
                  <div className="flex justify-between text-[11px] text-[#574D44] dark:text-[#A39587] mb-1.5">
                    <span>已分配 {pool.allocatedIPs} / {pool.totalIPs} IPs ({pool.allocatedBlocks}/{pool.totalBlocks} Blocks)</span>
                    <span className="font-mono font-bold text-[#9E4A05] dark:text-[#FBB040]">{pool.utilizationPercent}%</span>
                  </div>
                  <div className="h-2 rounded-full bg-[#ECE3D7] dark:bg-[#2E2721] overflow-hidden">
                    <div
                      className={`h-full rounded-full transition-all ${
                        pool.utilizationPercent > 85
                          ? 'bg-rose-500'
                          : pool.utilizationPercent > 65
                            ? 'bg-amber-500'
                            : 'bg-gradient-to-r from-[#F08C18] to-[#D9720B]'
                      }`}
                      style={{ width: `${Math.max(pool.utilizationPercent, 2)}%` }}
                    />
                  </div>
                </div>
                <div className="mt-2.5 flex flex-wrap gap-3 text-[11px] text-[#574D44] dark:text-[#A39587]">
                  <span>活跃 Pod: <b className="text-emerald-600 dark:text-emerald-400">{pool.activePodIPs}</b></span>
                  <span>隧道 IP: <b className="text-[#9E4A05] dark:text-[#FBB040]">{pool.tunnelIPs}</b></span>
                  <span>借用 IP: <b className="text-[#D9720B] dark:text-[#FBB040]">{pool.borrowedIPs}</b></span>
                  <span>孤儿 IP: <b className="text-rose-600 dark:text-rose-400">{pool.orphanIPs}</b></span>
                  <span>NAT Outgoing: <b className="text-[#201B18] dark:text-[#F5F0EA]">{pool.natOutgoing ? 'Enabled' : 'Disabled'}</b></span>
                </div>
              </div>
            ))}
          </div>
        </SectionCard>

        <SectionCard
          title="BIRD BGP 邻居"
          action={
            <div className="flex flex-wrap items-center justify-end gap-1.5">
              <span
                className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md text-[11px] font-medium border ${
                  data.bgpEnabled
                    ? 'bg-emerald-50 text-emerald-700 border-emerald-200 dark:bg-emerald-950/40 dark:text-emerald-300 dark:border-emerald-800'
                    : 'bg-[#F7F3EE] text-[#8C7F73] border-[#E9E1D6] dark:bg-[#25201C] dark:text-[#A39587] dark:border-[#2E2721]'
                }`}
              >
                <span className={`w-1.5 h-1.5 rounded-full ${data.bgpEnabled ? 'bg-emerald-500' : 'bg-slate-400'}`} />
                BGP {data.bgpEnabled ? 'Enabled' : 'Disabled'}
              </span>
              <span className="inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-mono font-semibold bg-[#FFF4E4] text-[#9E4A05] border border-[#FAD4A1] dark:bg-[#F08C18]/20 dark:text-[#FBB040] dark:border-[#F08C18]/40">
                AS {data.bgpAsNumber || 64512}
              </span>
              <span
                className={`inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-medium border ${
                  data.nodeToNodeMesh
                    ? 'bg-[#FFF4E4] text-[#9E4A05] border-[#FAD4A1] dark:bg-[#F08C18]/15 dark:text-[#FBB040] dark:border-[#F08C18]/40'
                    : 'bg-[#F7F3EE] text-[#574D44] border-[#E9E1D6] dark:bg-[#25201C] dark:text-[#A39587] dark:border-[#2E2721]'
                }`}
              >
                Mesh: {data.nodeToNodeMesh ? 'On' : 'Off'}
              </span>
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-[11px] font-mono bg-[#F6EFE8] dark:bg-[#6C4824]/25 text-[#6C4824] dark:text-[#DFC4A6] border border-[#DFCFC0] dark:border-[#6C4824]/50">
                <GitBranch className="w-3 h-3" /> {data.bgpPeers?.length || 0} 会话
              </span>
            </div>
          }
        >
          <div className="overflow-x-auto">
            {data.bgpPeers && data.bgpPeers.length > 0 ? (
              <table className="w-full text-xs">
                <thead className="bg-[#FAF6F1] dark:bg-[#25201C]/70 text-[#8C7F73] dark:text-[#A39587] border-b border-[#F2ECE4] dark:border-[#2E2721]">
                  <tr>
                    <th className="text-left px-4 py-2 font-medium">源节点</th>
                    <th className="text-left px-4 py-2 font-medium">Peer / 对端节点</th>
                    <th className="text-left px-4 py-2 font-medium">类型 / AS</th>
                    <th className="text-left px-4 py-2 font-medium">收/发路由</th>
                    <th className="text-left px-4 py-2 font-medium">状态</th>
                    <th className="text-left px-4 py-2 font-medium">建立时间</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#F2ECE4] dark:divide-[#2E2721]">
                  {data.bgpPeers.map((peer, idx) => {
                    const isEBGP = Boolean(peer.asNumber && data.bgpAsNumber && peer.asNumber !== data.bgpAsNumber);
                    const hasRouteCounts = peer.importedRoutes !== undefined || peer.exportedRoutes !== undefined;
                    return (
                      <tr key={`${peer.sourceNode}-${peer.name}-${idx}`} className="hover:bg-[#FDF8F2] dark:hover:bg-[#25201C]/40">
                        <td className="px-4 py-2.5 font-mono text-[#201B18] dark:text-[#F5F0EA]">{peer.sourceNode}</td>
                        <td className="px-4 py-2.5 font-mono">
                          <div className="text-[#201B18] dark:text-[#F5F0EA]">{peer.peerIP || peer.name}</div>
                          {peer.peerNode && <div className="text-[10px] text-[#8C7F73] dark:text-[#A39587]">{peer.peerNode}</div>}
                        </td>
                        <td className="px-4 py-2.5">
                          <div className="text-[#574D44] dark:text-[#A39587]">{peer.scope}</div>
                          {peer.asNumber ? (
                            <div className={`text-[10px] font-mono ${isEBGP ? 'text-[#D9720B] dark:text-[#FBB040] font-semibold' : 'text-[#8C7F73]'}`}>
                              AS {peer.asNumber}{isEBGP ? ' (eBGP)' : ''}
                            </div>
                          ) : null}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-[11px]">
                          {hasRouteCounts ? (
                            <span
                              title={`Imported: ${peer.importedRoutes || 0} prefixes | Exported: ${peer.exportedRoutes || 0} prefixes`}
                              className={
                                peer.state.toLowerCase().includes('established') && (peer.importedRoutes || 0) === 0 && (peer.exportedRoutes || 0) === 0
                                  ? 'text-amber-600 dark:text-amber-400 font-semibold'
                                  : 'text-[#201B18] dark:text-[#E5DDD5]'
                              }
                            >
                              ↓{peer.importedRoutes || 0} / ↑{peer.exportedRoutes || 0}
                            </span>
                          ) : (
                            <span className="text-[#8C7F73]">—</span>
                          )}
                        </td>
                        <td className="px-4 py-2.5">
                          <StatusPill status={peer.state} />
                          {peer.lastError && !peer.state.toLowerCase().includes('established') && (
                            <div className="text-[10px] text-rose-600 dark:text-rose-400 mt-0.5 max-w-[160px] truncate" title={peer.lastError}>
                              {peer.lastError}
                            </div>
                          )}
                        </td>
                        <td className="px-4 py-2.5 font-mono text-[#8C7F73] dark:text-[#A39587]">{peer.since || '—'}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            ) : (
              <div className="p-8 text-center text-xs text-[#8C7F73]">
                当前未检测到活跃 BIRD BGP 会话（VXLAN 纯隧道模式或单节点集群下无需 BGP Mesh）
              </div>
            )}
          </div>
        </SectionCard>
      </div>
    </div>
  );
}

function KpiCard({
  icon,
  iconBg,
  label,
  value,
  sub,
  onClick,
}: {
  icon: React.ReactNode;
  iconBg: string;
  label: string;
  value: string;
  sub: string;
  onClick?: () => void;
}) {
  return (
    <div
      onClick={onClick}
      className={`p-4 rounded-xl bg-white dark:bg-[#1C1815] border border-[#E9E1D6] dark:border-[#2E2721] shadow-[0_1px_2px_rgba(32,27,24,0.03)] ${
        onClick ? 'cursor-pointer hover:border-[#F08C18] dark:hover:border-[#F08C18]/70 hover:shadow-[0_4px_14px_rgba(240,140,24,0.10)] transition' : ''
      }`}
    >
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium text-[#8C7F73] dark:text-[#A39587]">{label}</span>
        <div className={`w-7 h-7 rounded-lg border flex items-center justify-center ${iconBg}`}>{icon}</div>
      </div>
      <div className="mt-2 text-lg font-bold tracking-tight text-[#201B18] dark:text-[#F5F0EA] truncate">{value}</div>
      <div className="mt-1 text-[11px] text-[#8C7F73] dark:text-[#A39587] truncate">{sub}</div>
    </div>
  );
}
