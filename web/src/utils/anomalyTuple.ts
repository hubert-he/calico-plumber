import type { EnrichedFlow, TopologyEdge } from '../api/types';

export interface SelectedAnomalyTuple {
  flow: EnrichedFlow;
  port: number;
  protocol: 'TCP' | 'UDP' | 'ICMP';
  reason: string;
  summaryLabel: string;
}

/**
 * Deterministically selects ONE canonical 5-tuple for an anomalous topology edge
 * (or honors an explicit user-pinned flow ID if still present on the edge) so that
 * TraceFlow, Save Incident, and Retest ALWAYS point to the exact same connection.
 */
export function selectCanonicalEdgeTuple(
  edge: TopologyEdge,
  pinnedFlowId?: string | null,
): SelectedAnomalyTuple | null {
  const tuples = edge.fiveTuples || [];
  if (tuples.length === 0) {
    return null;
  }

  let chosen: EnrichedFlow | undefined;
  let manuallyPinned = false;
  if (pinnedFlowId) {
    chosen = tuples.find((t) => t.id === pinnedFlowId);
    if (chosen) {
      manuallyPinned = true;
    }
  }

  if (!chosen) {
    const sorted = [...tuples].sort((a, b) => {
      // 1. Prioritize any tuple with real packet errors (retransmits or TCP resets) over clean tuples!
      const errA = (a.retransmits || 0) * 2 + (a.resets || 0);
      const errB = (b.retransmits || 0) * 2 + (b.resets || 0);
      if ((errB > 0) !== (errA > 0)) return errB > 0 ? 1 : -1;
      if (errB !== errA) return errB - errA;
      if ((b.retransmits || 0) !== (a.retransmits || 0)) return (b.retransmits || 0) - (a.retransmits || 0);
      if ((b.resets || 0) !== (a.resets || 0)) return (b.resets || 0) - (a.resets || 0);
      if ((b.latencyMaxMs || 0) !== (a.latencyMaxMs || 0)) return (b.latencyMaxMs || 0) - (a.latencyMaxMs || 0);
      if ((b.bytesTotal || 0) !== (a.bytesTotal || 0)) return (b.bytesTotal || 0) - (a.bytesTotal || 0);
      return a.id.localeCompare(b.id);
    });
    chosen = sorted[0];
  }

  const protoRaw = (chosen.protocol || 'TCP').toUpperCase();
  const protocol: 'TCP' | 'UDP' | 'ICMP' =
    protoRaw === 'UDP' ? 'UDP' : protoRaw === 'ICMP' ? 'ICMP' : 'TCP';
  const port = chosen.viaService?.port || chosen.dstPort || edge.dstPorts?.[0] || 80;

  let reason: string;
  const ret = chosen.retransmits || 0;
  const rst = chosen.resets || 0;
  if (ret > 0 && rst > 0) {
    reason = `选中 ${port}/${protocol}，本窗口观测到 ${ret} 次重传、${rst} 次 RST`;
  } else if (rst > 0) {
    reason = `选中 ${port}/${protocol}，本窗口观测到 ${rst} 次 RST`;
  } else if (ret > 0) {
    reason = `选中 ${port}/${protocol}，本窗口观测到 ${ret} 次重传`;
  } else if ((chosen.latencyMaxMs || 0) > 0) {
    reason = `选中 ${port}/${protocol}，本窗口峰值延迟 ${chosen.latencyMaxMs.toFixed(1)} ms`;
  } else {
    reason = `选中 ${port}/${protocol}${manuallyPinned ? '（手动指定）' : ''}`;
  }
  if (manuallyPinned && !reason.includes('手动')) {
    reason += '（已手动锁定）';
  }

  const srcDisp = chosen.src.podName
    ? `${chosen.src.namespace}/${chosen.src.podName}`
    : chosen.src.nodeName
      ? `${chosen.src.nodeName} (${chosen.src.ip})`
      : chosen.src.ip;
  const dstDisp = chosen.viaService?.serviceName
    ? `${chosen.viaService.namespace}/${chosen.viaService.serviceName}`
    : chosen.dst.podName
      ? `${chosen.dst.namespace}/${chosen.dst.podName}`
      : chosen.dst.ip;

  return {
    flow: chosen,
    port,
    protocol,
    reason,
    summaryLabel: `${srcDisp} → ${dstDisp}:${port}/${protocol}`,
  };
}
