package flowstore

import (
	"fmt"
	"testing"
	"time"

	"calico-netdiag/pkg/k8s"
	"calico-netdiag/pkg/model"
)

func TestGlobalTrafficSummary_LiveActiveFlowsAndSplitRetransmits(t *testing.T) {
	kStore := k8s.NewStore(nil)
	s := NewStore(kStore, 10*time.Minute)

	now := time.Now()
	// Simulate 2,250 distinct ephemeral 5-tuples over several heartbeats, while the latest live batch has 120 active flows.
	for b := 0; b < 10; b++ {
		samples := make([]model.AgentFlowSample, 0, 225)
		for i := 0; i < 225; i++ {
			port := uint16(35000 + b*250 + i)
			samples = append(samples, model.AgentFlowSample{
				NodeName:       "node-1",
				Engine:         model.TelemetryEBPF,
				SrcIP:          "172.31.224.10",
				DstIP:          "172.31.225.20",
				SrcPort:        port,
				DstPort:        8080,
				Protocol:       "TCP",
				TxBytes:        1000,
				RxBytes:        2000,
				TxPackets:      10,
				RxPackets:      10,
				RTTAvgUs:       850,
				Retransmits:    3,
				SynRetransmits: 2,
				Timestamp:      now.Add(-time.Duration(10-b) * time.Second),
			})
		}
		s.Ingest(model.AgentFlowBatch{
			NodeName:      fmt.Sprintf("node-%d", (b%2)+1),
			Engine:        model.TelemetryEBPF,
			BTFAvailable:  true,
			Timestamp:     now.Add(-time.Duration(10-b) * time.Second),
			Flows:         samples,
		})
	}

	// Final heartbeat on each of the 2 nodes has 27 and 263 active flows respectively
	s.Ingest(model.AgentFlowBatch{
		NodeName:  "node-1",
		Engine:    model.TelemetryEBPF,
		Timestamp: now,
		Flows:     make([]model.AgentFlowSample, 27),
	})
	s.Ingest(model.AgentFlowBatch{
		NodeName:  "node-2",
		Engine:    model.TelemetryEBPF,
		Timestamp: now,
		Flows:     make([]model.AgentFlowSample, 263),
	})

	sum := s.GlobalTrafficSummary()
	if sum.ActiveFlows != 290 {
		t.Fatalf("expected ActiveFlows=290 (27+263 live node sum), got %d", sum.ActiveFlows)
	}
	if sum.WindowFlows < 2250 {
		t.Fatalf("expected un-truncated WindowFlows >= 2250, got %d", sum.WindowFlows)
	}
	if sum.SynRetransmitsPerMin == 0 || sum.DataRetransmitsPerMin == 0 {
		t.Fatalf("expected non-zero split SYN (%d) and Data (%d) retransmits", sum.SynRetransmitsPerMin, sum.DataRetransmitsPerMin)
	}
	if sum.SynRetransmitsPerMin+sum.DataRetransmitsPerMin != sum.RetransmitsPerMin {
		t.Fatalf("expected syn+data == total retransmits (%d + %d != %d)", sum.SynRetransmitsPerMin, sum.DataRetransmitsPerMin, sum.RetransmitsPerMin)
	}
}
