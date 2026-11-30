package incident

import (
	"context"
	"strings"
	"testing"
	"time"

	"calico-netdiag/pkg/model"
)

func TestIncidentAutoIngestAndRecoveryDiff(t *testing.T) {
	st := NewStore("calico-netdiag", nil, nil, nil)
	t1 := time.Now().Add(-2 * time.Minute)
	repFail := &model.GlobalHealthReport{
		CheckedAt: t1,
		ServiceBackends: model.ServiceBackendSummary{
			Services: []model.ServiceHealthDetail{
				{
					Namespace: "everoute-lb-adapter",
					Name:      "lb-adapter-service",
					ClusterIP: "10.250.252.80",
					Status:    "broken",
					PortChecks: []model.ServicePortHealth{
						{
							ServicePort:        80,
							Protocol:           "TCP",
							ResolvedTargetPort: 80,
							Status:             "broken",
							FailureKind:        "connection_refused",
							FailureSummary:     "连接被拒绝 (Connection Refused)",
							ProbeSourcePod:     "calico-netdiag/calico-netdiag-probe-zs7qc",
							ProbeSourceNode:    "mw-worker",
							Backends: []model.BackendEndpointHealth{
								{PodNamespace: "everoute-lb-adapter", PodName: "lb-0", PodIP: "172.31.226.10", ProbeOK: false},
							},
						},
					},
				},
			},
		},
	}

	st.IngestHealthReport(repFail)
	list := st.List(context.Background())
	if len(list) != 1 || list[0].Status != "active" || list[0].FailureCount != 1 {
		t.Fatalf("expected 1 active incident, got %+v", list)
	}

	// Second failure increments count
	repFail.CheckedAt = time.Now().Add(-1 * time.Minute)
	st.IngestHealthReport(repFail)
	list = st.List(context.Background())
	if list[0].FailureCount != 2 {
		t.Fatalf("expected FailureCount=2, got %d", list[0].FailureCount)
	}

	// Recovery marks intermittent
	repOK := &model.GlobalHealthReport{
		CheckedAt: time.Now(),
		ServiceBackends: model.ServiceBackendSummary{
			Services: []model.ServiceHealthDetail{
				{
					Namespace: "everoute-lb-adapter",
					Name:      "lb-adapter-service",
					Status:    "healthy",
					PortChecks: []model.ServicePortHealth{
						{ServicePort: 80, Protocol: "TCP", Status: "healthy"},
					},
				},
			},
		},
	}
	st.IngestHealthReport(repOK)
	list = st.List(context.Background())
	if list[0].Status != "intermittent" {
		t.Fatalf("expected intermittent status after multi-fail recovery, got %s", list[0].Status)
	}

	// Verify Diff builder
	diff := BuildIncidentDiff(list[0], model.IncidentRetestRecord{
		ClusterIPOK:     true,
		ClusterIPLatMs:  0.82,
		DirectBackendOK: true,
		DirectLatMs:     0.65,
		CurrentBackends: []string{"everoute-lb-adapter/lb-1 (172.31.226.11)"},
	}, true, true)
	if diff.StatusAfter != "recovered" || len(diff.BackendsAdded) != 1 || len(diff.BackendsRemoved) != 1 {
		t.Fatalf("unexpected diff: %+v", diff)
	}
}

func TestDegradedIncidentNeverSaysNormalAndBuildsRecoveryNarrative(t *testing.T) {
	st := NewStore("calico-netdiag", nil, nil, nil)
	t1 := time.Now().Add(-3 * time.Minute)
	// Even if upstream mistakenly passes FailureSummary="正常" on a degraded port, Store must sanitize it.
	st.IngestHealthReport(&model.GlobalHealthReport{
		CheckedAt: t1,
		ServiceBackends: model.ServiceBackendSummary{
			Services: []model.ServiceHealthDetail{
				{
					Namespace: "calico-netdiag",
					Name:      "calico-netdiag-server",
					ClusterIP: "10.250.253.88",
					Status:    "degraded",
					PortChecks: []model.ServicePortHealth{
						{
							ServicePort:        8080,
							Protocol:           "TCP",
							ResolvedTargetPort: 8080,
							Status:             "degraded",
							FailureSummary:     "正常",
							TotalBackends:      2,
							ReadyBackends:      1,
							TestedBackends:     1,
							ReachableBackends:  1,
							Backends: []model.BackendEndpointHealth{
								{PodNamespace: "calico-netdiag", PodName: "server-new", PodIP: "172.31.226.40", K8sReady: false},
							},
						},
					},
				},
			},
		},
	})

	list := st.List(context.Background())
	if len(list) != 1 {
		t.Fatalf("expected 1 incident, got %d", len(list))
	}
	if list[0].InitialFailureSummary == "正常" || strings.Contains(list[0].Title, "正常") {
		t.Fatalf("incident title/summary must never say 正常: title=%q initSummary=%q", list[0].Title, list[0].InitialFailureSummary)
	}
	if !strings.Contains(list[0].InitialBackendState, "Ready 1/2") {
		t.Fatalf("expected InitialBackendState to capture Ready 1/2, got %q", list[0].InitialBackendState)
	}

	// Simulate recovery + Ready=false -> Ready=true timeline event
	st.IngestHealthReport(&model.GlobalHealthReport{
		CheckedAt: time.Now(),
		ServiceBackends: model.ServiceBackendSummary{
			Services: []model.ServiceHealthDetail{
				{
					Namespace: "calico-netdiag",
					Name:      "calico-netdiag-server",
					Status:    "healthy",
					PortChecks: []model.ServicePortHealth{
						{ServicePort: 8080, Protocol: "TCP", Status: "healthy"},
					},
				},
			},
		},
	})
	inc := st.List(context.Background())[0]
	inc.Timeline = []model.ClusterChangeEvent{
		{Timestamp: time.Now(), Category: "pod_rebuild", Summary: "Pod 状态变化：Ready=false → Ready=true"},
	}
	narrative := BuildRecoveryNarrative(inc)
	if !strings.Contains(narrative, "首次巡检记录为降级") || !strings.Contains(narrative, "恢复 Ready") || !strings.Contains(narrative, "当前已恢复") {
		t.Fatalf("unexpected recovery narrative: %q", narrative)
	}

	// Missing evidence fallback -> "原因待确认"
	noEv := model.IncidentSnapshot{InitialStatus: "degraded", Status: "recovered"}
	noEvNarr := BuildRecoveryNarrative(noEv)
	if !strings.Contains(noEvNarr, "原因待确认") {
		t.Fatalf("expected 原因待确认 fallback, got %q", noEvNarr)
	}
}

func TestLbAdapter80_PassiveReadyStaysPendingVerifyUntilActivePortConnects(t *testing.T) {
	st := NewStore("calico-netdiag", nil, nil, nil)
	t1 := time.Now().Add(-2 * time.Minute)

	// 1. Initial failure: backend Ready 1/1, TCP 80 connection refused
	st.IngestHealthReport(&model.GlobalHealthReport{
		CheckedAt: t1,
		CheckMode: "full",
		ServiceBackends: model.ServiceBackendSummary{
			Services: []model.ServiceHealthDetail{
				{
					Namespace: "everoute-lb-adapter",
					Name:      "lb-adapter-service",
					ClusterIP: "10.250.255.248",
					Status:    "broken",
					PortChecks: []model.ServicePortHealth{
						{
							ServicePort:        80,
							Protocol:           "TCP",
							ResolvedTargetPort: 80,
							ProbeState:         "tested",
							ProbeSource:        "探针 Pod calico-netdiag-probe-zs7qc (mw-worker)",
							ProbeSourcePod:     "calico-netdiag/calico-netdiag-probe-zs7qc",
							ProbeSourceNode:    "mw-worker",
							Status:             "broken",
							FailureKind:        "connection_refused",
							FailureSummary:     "连接被拒绝 (Connection Refused)",
							TotalBackends:      1,
							ReadyBackends:      1,
							TestedBackends:     1,
							ReachableBackends:  0,
							Backends: []model.BackendEndpointHealth{
								{PodNamespace: "everoute-lb-adapter", PodName: "er-lb-adapter-0", PodIP: "172.31.226.111", K8sReady: true, ProbeOK: false},
							},
						},
					},
				},
			},
		},
	})

	// 2. Less than 1s later, passive patrol runs and sees Ready 1/1, ProbeState="untested" -> MUST NOT mark recovered!
	st.IngestHealthReport(&model.GlobalHealthReport{
		CheckedAt: t1.Add(800 * time.Millisecond),
		CheckMode: "passive",
		ServiceBackends: model.ServiceBackendSummary{
			Services: []model.ServiceHealthDetail{
				{
					Namespace:      "everoute-lb-adapter",
					Name:           "lb-adapter-service",
					ClusterIP:      "10.250.255.248",
					Status:         "healthy",
					HealthCategory: "passive_ready",
					PortChecks: []model.ServicePortHealth{
						{
							ServicePort:   80,
							Protocol:      "TCP",
							ProbeState:    "untested",
							Status:        "untested",
							FailureKind:   "passive_skipped",
							TotalBackends: 1,
							ReadyBackends: 1,
						},
					},
				},
			},
		},
	})

	list := st.List(context.Background())
	if len(list) != 1 {
		t.Fatalf("expected 1 incident, got %d", len(list))
	}
	if list[0].Status != "pending_verify" {
		t.Fatalf("expected status=pending_verify on passive-only Ready, got %q (narrative=%q)", list[0].Status, list[0].RecoveryNarrative)
	}
	if strings.Contains(list[0].RecoveryNarrative, "当前已恢复") || !strings.Contains(list[0].RecoveryNarrative, "端口待再次检查") {
		t.Fatalf("passive Ready must never claim 当前已恢复; got %q", list[0].RecoveryNarrative)
	}

	// 3. Single-Service active recheck succeeds on port 80 -> now recovered with exact source + port + latency proof, and NO fake "后端恢复 Ready"
	tRec := time.Now()
	st.IngestHealthReport(&model.GlobalHealthReport{
		CheckedAt: tRec,
		CheckMode: "single_recheck",
		ServiceBackends: model.ServiceBackendSummary{
			Services: []model.ServiceHealthDetail{
				{
					Namespace:      "everoute-lb-adapter",
					Name:           "lb-adapter-service",
					ClusterIP:      "10.250.255.248",
					Status:         "healthy",
					HealthCategory: "verified_healthy",
					PortChecks: []model.ServicePortHealth{
						{
							ServicePort:        80,
							Protocol:           "TCP",
							ProbeState:         "tested",
							ProbeSource:        "探针 Pod calico-netdiag-probe-zs7qc (mw-worker)",
							ProbeSourcePod:     "calico-netdiag/calico-netdiag-probe-zs7qc",
							ProbeSourceNode:    "mw-worker",
							ClusterIPState:     "ok",
							ClusterIPLatencyMs: 0.64,
							Status:             "healthy",
							TotalBackends:      1,
							ReadyBackends:      1,
							TestedBackends:     1,
							ReachableBackends:  1,
						},
					},
				},
			},
		},
	})

	list = st.List(context.Background())
	if list[0].Status != "recovered" {
		t.Fatalf("expected recovered after active TCP 80 success, got %q", list[0].Status)
	}
	narr := list[0].RecoveryNarrative
	if strings.Contains(narr, "恢复 Ready") {
		t.Fatalf("backend was already Ready 1/1 initially; narrative must NOT claim 恢复 Ready: %q", narr)
	}
	if !strings.Contains(narr, "calico-netdiag-probe-zs7qc") || !strings.Contains(narr, "10.250.255.248:80/TCP") || !strings.Contains(narr, "连接成功") {
		t.Fatalf("expected recovery narrative to state exact source, target:port, and connection success: %q", narr)
	}
}
