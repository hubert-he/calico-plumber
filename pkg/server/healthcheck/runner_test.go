package healthcheck

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"calico-netdiag/pkg/model"
	"calico-netdiag/pkg/server/agentclient"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func boolPtr(b bool) *bool         { return &b }
func int32Ptr(v int32) *int32      { return &v }
func strPtr(s string) *string      { return &s }
func protoPtr(p corev1.Protocol) *corev1.Protocol { return &p }

func TestEvaluateServicesPerPort_MultiPortAndHeadlessZeroReachable(t *testing.T) {
	r := &Runner{}

	// 1. Dual-port Service: 80/TCP refused, 443/TCP OK
	dualSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "everoute-lb-adapter", Name: "lb-adapter-service"},
		Spec: corev1.ServiceSpec{
			Type:      corev1.ServiceTypeClusterIP,
			ClusterIP: "10.250.252.80",
			Selector:  map[string]string{"app": "lb-adapter"},
			Ports: []corev1.ServicePort{
				{Name: "http", Port: 80, TargetPort: intstr.FromInt(80), Protocol: corev1.ProtocolTCP},
				{Name: "https", Port: 443, TargetPort: intstr.FromInt(443), Protocol: corev1.ProtocolTCP},
			},
		},
	}
	dualSlice := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Namespace: "everoute-lb-adapter", Name: "lb-adapter-service-abc"},
		Ports: []discoveryv1.EndpointPort{
			{Name: strPtr("http"), Port: int32Ptr(80), Protocol: protoPtr(corev1.ProtocolTCP)},
			{Name: strPtr("https"), Port: int32Ptr(443), Protocol: protoPtr(corev1.ProtocolTCP)},
		},
		Endpoints: []discoveryv1.Endpoint{
			{
				Addresses:  []string{"172.31.226.10"},
				Conditions: discoveryv1.EndpointConditions{Ready: boolPtr(true)},
				TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "everoute-lb-adapter", Name: "lb-adapter-0"},
			},
		},
	}

	// 2. Headless Service with 0/2 reachable -> must say "本次探测的 2 个后端" and status "broken"
	headlessSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "kubelet"},
		Spec: corev1.ServiceSpec{
			Type:      corev1.ServiceTypeClusterIP,
			ClusterIP: "None",
			Ports: []corev1.ServicePort{
				{Name: "https-metrics", Port: 10250, TargetPort: intstr.FromInt(10250), Protocol: corev1.ProtocolTCP},
			},
		},
	}
	headlessSlice := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "kubelet-xyz"},
		Ports: []discoveryv1.EndpointPort{
			{Name: strPtr("https-metrics"), Port: int32Ptr(10250), Protocol: protoPtr(corev1.ProtocolTCP)},
		},
		Endpoints: []discoveryv1.Endpoint{
			{Addresses: []string{"192.168.118.206"}, Conditions: discoveryv1.EndpointConditions{Ready: boolPtr(true)}},
			{Addresses: []string{"192.168.118.202"}, Conditions: discoveryv1.EndpointConditions{Ready: boolPtr(true)}},
		},
	}

	// 3. No-endpoints Service -> recommended action must be inspect_empty_backends
	emptySvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "demo", Name: "empty-svc"},
		Spec: corev1.ServiceSpec{
			Type:      corev1.ServiceTypeClusterIP,
			ClusterIP: "10.250.252.99",
			Selector:  map[string]string{"app": "missing"},
			Ports:     []corev1.ServicePort{{Name: "http", Port: 8080, Protocol: corev1.ProtocolTCP}},
		},
	}

	epMap := map[string][]*discoveryv1.EndpointSlice{
		"everoute-lb-adapter/lb-adapter-service": {dualSlice},
		"kube-system/kubelet":                    {headlessSlice},
	}

	sum := r.evaluateServicesPerPort(
		context.Background(),
		[]*corev1.Service{dualSvc, headlessSvc, emptySvc},
		epMap,
		"探针 Pod calico-netdiag-probe-zs7qc (mw-worker)",
		"calico-netdiag/calico-netdiag-probe-zs7qc",
		"mw-worker",
		func(targets []agentclient.HostTCPTarget) map[string]agentclient.HostTCPResult {
			res := make(map[string]agentclient.HostTCPResult)
			for _, tgt := range targets {
				switch tgt.Address {
				case "10.250.252.80:80", "172.31.226.10:80":
					res[tgt.ID] = agentclient.HostTCPResult{ID: tgt.ID, OK: false, LatencyMs: 0.4, Error: "dial tcp4: connect: connection refused"}
				case "10.250.252.80:443", "172.31.226.10:443":
					res[tgt.ID] = agentclient.HostTCPResult{ID: tgt.ID, OK: true, LatencyMs: 0.9}
				case "192.168.118.206:10250", "192.168.118.202:10250":
					res[tgt.ID] = agentclient.HostTCPResult{ID: tgt.ID, OK: false, LatencyMs: 1000, Error: "dial tcp4: i/o timeout"}
				}
			}
			return res
		},
	)

	if sum.BrokenServices != 2 || sum.NoEndpointSvcs != 1 {
		t.Fatalf("expected 2 broken + 1 no-endpoints, got broken=%d degraded=%d no-ep=%d", sum.BrokenServices, sum.DegradedServices, sum.NoEndpointSvcs)
	}

	byKey := make(map[string]model.ServiceHealthDetail)
	for _, s := range sum.Services {
		byKey[s.Namespace+"/"+s.Name] = s
	}

	dual := byKey["everoute-lb-adapter/lb-adapter-service"]
	if len(dual.PortChecks) != 2 {
		t.Fatalf("expected 2 port checks for dual-port service, got %d", len(dual.PortChecks))
	}
	if dual.PortChecks[0].ServicePort != 80 || dual.PortChecks[0].Status != "broken" || dual.PortChecks[0].FailureKind != "connection_refused" {
		t.Fatalf("unexpected port 80 verdict: %+v", dual.PortChecks[0])
	}
	if dual.PortChecks[1].ServicePort != 443 || dual.PortChecks[1].Status != "healthy" || dual.PortChecks[1].ClusterIPState != "ok" {
		t.Fatalf("unexpected port 443 verdict: %+v", dual.PortChecks[1])
	}
	if dual.RecommendedAction != "check_port_listening" {
		t.Fatalf("expected check_port_listening, got %s", dual.RecommendedAction)
	}

	hl := byKey["kube-system/kubelet"]
	if hl.Status != "broken" {
		t.Fatalf("expected kubelet 0/2 status=broken, got %s", hl.Status)
	}
	if !strings.Contains(hl.Diagnosis, "本次探测的 2 个后端") || strings.Contains(hl.Diagnosis, "部分后端") {
		t.Fatalf("expected accurate 0/2 wording, got %q", hl.Diagnosis)
	}
	if hl.PortChecks[0].FailureKind != "timeout" {
		t.Fatalf("expected timeout failure kind, got %s", hl.PortChecks[0].FailureKind)
	}

	em := byKey["demo/empty-svc"]
	if em.RecommendedAction != "inspect_empty_backends" {
		t.Fatalf("expected inspect_empty_backends for empty svc, got %s", em.RecommendedAction)
	}

	// Verify overall score/status never reports 100/healthy when broken services exist
	mesh := model.PodMeshHealth{CrossNodeTotal: 2, CrossNodeHealthy: 2, SelfCheckTotal: 2, SelfCheckHealthy: 2, TotalPairs: 4, HealthyPairs: 4}
	pn := model.PodNodeHealth{TotalChecks: 4, HealthyChecks: 4}
	ps := model.PodServiceHealth{TotalChecks: 6, HealthyChecks: 6}
	score, status := computeOverallScoreAndStatus(mesh, pn, ps, sum, model.InfraHealthSummary{})
	if status == "healthy" || score >= 90 {
		t.Fatalf("expected degraded and score <= 89 when broken services exist, got score=%d status=%s", score, status)
	}
}

func TestBuildServicePortSummary_KubeletAndKubeDNSAndDegradedNotNormal(t *testing.T) {
	// 1. kube-system/kubelet: 10250 OK, 10255 refused, 4194 refused
	summary, label, total, tested, healthy, failed, degraded, untested := BuildServicePortSummary([]model.ServicePortHealth{
		{ServicePort: 10250, Protocol: "TCP", Status: "healthy"},
		{ServicePort: 10255, Protocol: "TCP", Status: "broken", FailureKind: "connection_refused"},
		{ServicePort: 4194, Protocol: "TCP", Status: "broken", FailureKind: "connection_refused"},
	})
	if summary != "3 个端口：1 通、2 拒绝" || label != "部分端口异常" || total != 3 || tested != 3 || healthy != 1 || failed != 2 || degraded != 0 || untested != 0 {
		t.Fatalf("unexpected kubelet summary: summary=%q label=%q counts=%d/%d/%d/%d/%d/%d", summary, label, total, tested, healthy, failed, degraded, untested)
	}

	// 2. kube-system/kube-dns: 53/UDP untested, 53/TCP OK, 9153/TCP OK
	summary, label, total, tested, healthy, failed, _, untested = BuildServicePortSummary([]model.ServicePortHealth{
		{ServicePort: 53, Protocol: "UDP", Status: "untested"},
		{ServicePort: 53, Protocol: "TCP", Status: "healthy"},
		{ServicePort: 9153, Protocol: "TCP", Status: "healthy"},
	})
	if summary != "2 个 TCP 端口通过，1 个 UDP 端口未测" || label != "部分未测" || total != 3 || tested != 2 || healthy != 2 || failed != 0 || untested != 1 {
		t.Fatalf("unexpected kube-dns summary: summary=%q label=%q counts=%d/%d/%d/%d/%d", summary, label, total, tested, healthy, failed, untested)
	}

	// 3. Degraded Service during rolling restart (Ready 1/2, tested 1/1 OK) must NEVER record FailureSummary == "正常"
	r := &Runner{}
	rollSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "calico-netdiag", Name: "calico-netdiag-server"},
		Spec: corev1.ServiceSpec{
			Type:      corev1.ServiceTypeClusterIP,
			ClusterIP: "10.250.253.88",
			Ports:     []corev1.ServicePort{{Name: "http", Port: 8080, TargetPort: intstr.FromInt(8080), Protocol: corev1.ProtocolTCP}},
		},
	}
	rollSlice := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Namespace: "calico-netdiag", Name: "calico-netdiag-server-abc"},
		Ports:      []discoveryv1.EndpointPort{{Name: strPtr("http"), Port: int32Ptr(8080), Protocol: protoPtr(corev1.ProtocolTCP)}},
		Endpoints: []discoveryv1.Endpoint{
			{Addresses: []string{"172.31.226.1"}, Conditions: discoveryv1.EndpointConditions{Ready: boolPtr(true)}},
			{Addresses: []string{"172.31.226.2"}, Conditions: discoveryv1.EndpointConditions{Ready: boolPtr(false)}},
		},
	}
	sum := r.evaluateServicesPerPort(
		context.Background(),
		[]*corev1.Service{rollSvc},
		map[string][]*discoveryv1.EndpointSlice{"calico-netdiag/calico-netdiag-server": {rollSlice}},
		"探针 Pod probe-0", "calico-netdiag/probe-0", "mw-worker",
		func(targets []agentclient.HostTCPTarget) map[string]agentclient.HostTCPResult {
			out := make(map[string]agentclient.HostTCPResult)
			for _, tgt := range targets {
				out[tgt.ID] = agentclient.HostTCPResult{ID: tgt.ID, OK: true, LatencyMs: 0.5}
			}
			return out
		},
	)
	if len(sum.Services) != 1 || sum.Services[0].Status != "degraded" {
		t.Fatalf("expected degraded rolling-update svc, got %+v", sum.Services)
	}
	pc := sum.Services[0].PortChecks[0]
	if pc.FailureSummary == "正常" || pc.FailureSummary == "" || !strings.Contains(pc.FailureSummary, "未就绪") {
		t.Fatalf("degraded port must never have FailureSummary='正常', got %q", pc.FailureSummary)
	}
}

func TestSelectMeshTargetNodes_50NodesLinearScaleAndFullCoverage(t *testing.T) {
	nodes := make([]*corev1.Node, 50)
	for i := 0; i < 50; i++ {
		lbls := map[string]string{}
		if i == 0 {
			lbls["node-role.kubernetes.io/control-plane"] = ""
		}
		nodes[i] = &corev1.Node{
			ObjectMeta: metav1.ObjectMeta{
				Name:   fmt.Sprintf("node-%02d", i),
				Labels: lbls,
			},
		}
	}

	totalProbes := 0
	inboundSeen := make(map[string]int, 50)
	for srcIdx, srcNode := range nodes {
		targets, mode := SelectMeshTargetNodes(nodes, srcIdx, 12)
		if mode != "ring_hub" {
			t.Fatalf("expected ring_hub sampling mode for 50 nodes, got %q", mode)
		}
		if len(targets) < 4 || len(targets) > 5 {
			t.Fatalf("node %s expected 4..5 sampled targets, got %d", srcNode.Name, len(targets))
		}
		totalProbes += len(targets)
		for _, dst := range targets {
			if dst.Name != srcNode.Name {
				inboundSeen[dst.Name]++
			}
		}
	}

	// 50 nodes full mesh would be 2,500 probes; ring_hub must stay <= 250 (< 10% overhead)
	if totalProbes > 250 {
		t.Fatalf("expected <= 250 total probes for 50 nodes, got %d", totalProbes)
	}
	// Every single one of the 50 nodes must be verified as a cross-node destination at least twice
	for _, nd := range nodes {
		if inboundSeen[nd.Name] < 2 {
			t.Fatalf("node %s had insufficient cross-node inbound coverage: %d", nd.Name, inboundSeen[nd.Name])
		}
	}
}

func TestEvaluateServicesPerPortWithMode_PassiveSkipsBusinessPorts(t *testing.T) {
	r := &Runner{
		namespace: "calico-netdiag",
		activeNamespaces: map[string]bool{
			"kube-system":    true,
			"calico-netdiag": true,
		},
	}

	sysSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "kube-dns"},
		Spec: corev1.ServiceSpec{
			Type:      corev1.ServiceTypeClusterIP,
			ClusterIP: "10.250.0.10",
			Ports:     []corev1.ServicePort{{Name: "dns-tcp", Port: 53, TargetPort: intstr.FromInt(53), Protocol: corev1.ProtocolTCP}},
		},
	}
	sysSlice := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "kube-dns-slice"},
		Ports:      []discoveryv1.EndpointPort{{Name: strPtr("dns-tcp"), Port: int32Ptr(53), Protocol: protoPtr(corev1.ProtocolTCP)}},
		Endpoints:  []discoveryv1.Endpoint{{Addresses: []string{"172.31.224.2"}, Conditions: discoveryv1.EndpointConditions{Ready: boolPtr(true)}}},
	}

	bizReadySvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod-mysql", Name: "mysql-primary"},
		Spec: corev1.ServiceSpec{
			Type:      corev1.ServiceTypeClusterIP,
			ClusterIP: "10.250.10.33",
			Ports:     []corev1.ServicePort{{Name: "mysql", Port: 3306, TargetPort: intstr.FromInt(3306), Protocol: corev1.ProtocolTCP}},
		},
	}
	bizReadySlice := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod-mysql", Name: "mysql-slice"},
		Ports:      []discoveryv1.EndpointPort{{Name: strPtr("mysql"), Port: int32Ptr(3306), Protocol: protoPtr(corev1.ProtocolTCP)}},
		Endpoints:  []discoveryv1.Endpoint{{Addresses: []string{"172.31.225.88"}, Conditions: discoveryv1.EndpointConditions{Ready: boolPtr(true)}}},
	}

	bizDegradedSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod-order", Name: "order-api"},
		Spec: corev1.ServiceSpec{
			Type:      corev1.ServiceTypeClusterIP,
			ClusterIP: "10.250.10.44",
			Ports:     []corev1.ServicePort{{Name: "http", Port: 8080, TargetPort: intstr.FromInt(8080), Protocol: corev1.ProtocolTCP}},
		},
	}
	bizDegradedSlice := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Namespace: "prod-order", Name: "order-slice"},
		Ports:      []discoveryv1.EndpointPort{{Name: strPtr("http"), Port: int32Ptr(8080), Protocol: protoPtr(corev1.ProtocolTCP)}},
		Endpoints: []discoveryv1.Endpoint{
			{Addresses: []string{"172.31.225.90"}, Conditions: discoveryv1.EndpointConditions{Ready: boolPtr(true)}},
			{Addresses: []string{"172.31.225.91"}, Conditions: discoveryv1.EndpointConditions{Ready: boolPtr(false)}},
		},
	}

	var dialedAddrs []string
	sum := r.evaluateServicesPerPortWithMode(
		context.Background(),
		[]*corev1.Service{sysSvc, bizReadySvc, bizDegradedSvc},
		map[string][]*discoveryv1.EndpointSlice{
			"kube-system/kube-dns":     {sysSlice},
			"prod-mysql/mysql-primary": {bizReadySlice},
			"prod-order/order-api":     {bizDegradedSlice},
		},
		"探针 Pod probe-0", "calico-netdiag/probe-0", "mw-worker",
		"passive",
		func(targets []agentclient.HostTCPTarget) map[string]agentclient.HostTCPResult {
			out := make(map[string]agentclient.HostTCPResult)
			for _, tgt := range targets {
				dialedAddrs = append(dialedAddrs, tgt.Address)
				out[tgt.ID] = agentclient.HostTCPResult{ID: tgt.ID, OK: true, LatencyMs: 0.4}
			}
			return out
		},
	)

	// Must NEVER dial MySQL (3306) or order-api (8080) in passive mode!
	for _, addr := range dialedAddrs {
		if strings.Contains(addr, "3306") || strings.Contains(addr, "8080") {
			t.Fatalf("passive mode unexpectedly dialed business port: %s", addr)
		}
	}
	if len(dialedAddrs) != 2 { // kube-dns ClusterIP:53 + endpoint:53
		t.Fatalf("expected 2 system TCP targets dialed, got %d (%v)", len(dialedAddrs), dialedAddrs)
	}

	byName := make(map[string]model.ServiceHealthDetail)
	for _, s := range sum.Services {
		byName[s.Namespace+"/"+s.Name] = s
	}
	mysql := byName["prod-mysql/mysql-primary"]
	if mysql.Status != "healthy" || mysql.StatusLabel != "仅后端就绪" || mysql.HealthCategory != "passive_ready" {
		t.Fatalf("expected prod-mysql healthy/仅后端就绪/passive_ready, got status=%q label=%q cat=%q summary=%q", mysql.Status, mysql.StatusLabel, mysql.HealthCategory, mysql.PortSummary)
	}
	order := byName["prod-order/order-api"]
	if order.Status != "degraded" {
		t.Fatalf("expected prod-order degraded on NotReady endpoint even in passive mode, got %q", order.Status)
	}
	if sum.VerifiedHealthyServices != 1 || sum.PassiveReadyServices != 1 || sum.DegradedServices != 1 {
		t.Fatalf("expected exact split verified=1 passive=1 degraded=1, got %+v", sum)
	}
}

func TestKubeletCompatibilityPortsAndLastActiveRetention(t *testing.T) {
	r := &Runner{
		namespace:  "calico-netdiag",
		lastActive: make(map[string]lastActiveSvcRecord),
		activeNamespaces: map[string]bool{
			"kube-system": true,
		},
	}

	kubeletSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "kube-system",
			Name:      "kubelet",
			Labels:    map[string]string{"k8s-app": "kubelet"},
		},
		Spec: corev1.ServiceSpec{
			Type:      corev1.ServiceTypeClusterIP,
			ClusterIP: "None",
			Ports: []corev1.ServicePort{
				{Name: "https-metrics", Port: 10250, TargetPort: intstr.FromInt(10250), Protocol: corev1.ProtocolTCP},
				{Name: "http-metrics", Port: 10255, TargetPort: intstr.FromInt(10255), Protocol: corev1.ProtocolTCP},
				{Name: "cadvisor", Port: 4194, TargetPort: intstr.FromInt(4194), Protocol: corev1.ProtocolTCP},
			},
		},
	}
	kubeletSlice := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "kubelet-slice"},
		Ports: []discoveryv1.EndpointPort{
			{Name: strPtr("https-metrics"), Port: int32Ptr(10250), Protocol: protoPtr(corev1.ProtocolTCP)},
			{Name: strPtr("http-metrics"), Port: int32Ptr(10255), Protocol: protoPtr(corev1.ProtocolTCP)},
			{Name: strPtr("cadvisor"), Port: int32Ptr(4194), Protocol: protoPtr(corev1.ProtocolTCP)},
		},
		Endpoints: []discoveryv1.Endpoint{
			{Addresses: []string{"192.168.118.206"}, Conditions: discoveryv1.EndpointConditions{Ready: boolPtr(true)}},
			{Addresses: []string{"192.168.118.202"}, Conditions: discoveryv1.EndpointConditions{Ready: boolPtr(true)}},
		},
	}

	lbSvc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: "everoute-lb-adapter", Name: "lb-adapter-service"},
		Spec: corev1.ServiceSpec{
			Type:      corev1.ServiceTypeClusterIP,
			ClusterIP: "10.250.255.248",
			Ports: []corev1.ServicePort{
				{Name: "http", Port: 80, TargetPort: intstr.FromInt(80), Protocol: corev1.ProtocolTCP},
				{Name: "https", Port: 443, TargetPort: intstr.FromInt(443), Protocol: corev1.ProtocolTCP},
			},
		},
	}
	lbSlice := &discoveryv1.EndpointSlice{
		ObjectMeta: metav1.ObjectMeta{Namespace: "everoute-lb-adapter", Name: "lb-slice"},
		Ports: []discoveryv1.EndpointPort{
			{Name: strPtr("http"), Port: int32Ptr(80), Protocol: protoPtr(corev1.ProtocolTCP)},
			{Name: strPtr("https"), Port: int32Ptr(443), Protocol: protoPtr(corev1.ProtocolTCP)},
		},
		Endpoints: []discoveryv1.Endpoint{
			{Addresses: []string{"172.31.226.111"}, Conditions: discoveryv1.EndpointConditions{Ready: boolPtr(true)}},
		},
	}

	epMap := map[string][]*discoveryv1.EndpointSlice{
		"kube-system/kubelet":                    {kubeletSlice},
		"everoute-lb-adapter/lb-adapter-service": {lbSlice},
	}

	// 1. Full active run: kubelet 10250 OK + 10255/4194 refused -> kubelet must be healthy/主端口正常 (NOT broken!); lb-adapter 80 & 443 refused -> broken
	fullSum := r.evaluateServicesPerPortWithMode(
		context.Background(),
		[]*corev1.Service{kubeletSvc, lbSvc},
		epMap,
		"探针 Pod probe-0", "calico-netdiag/probe-0", "mw-worker",
		"full",
		func(targets []agentclient.HostTCPTarget) map[string]agentclient.HostTCPResult {
			out := make(map[string]agentclient.HostTCPResult)
			for _, tgt := range targets {
				if strings.HasSuffix(tgt.Address, ":10250") {
					out[tgt.ID] = agentclient.HostTCPResult{ID: tgt.ID, OK: true, LatencyMs: 0.5}
				} else {
					out[tgt.ID] = agentclient.HostTCPResult{ID: tgt.ID, OK: false, Error: "connect: connection refused"}
				}
			}
			return out
		},
	)
	if fullSum.BrokenServices != 1 || fullSum.VerifiedHealthyServices != 1 {
		t.Fatalf("expected 1 broken (lb-adapter) and 1 verified healthy (kubelet), got %+v", fullSum)
	}
	for _, s := range fullSum.Services {
		if s.Name == "kubelet" {
			if s.Status != "healthy" || s.StatusLabel != "主端口正常" || !strings.Contains(s.PortSummary, "1 个核心端口通过") {
				t.Fatalf("unexpected kubelet rollup: status=%q label=%q summary=%q", s.Status, s.StatusLabel, s.PortSummary)
			}
		}
	}

	// 2. Subsequent passive run: lb-adapter is passive_ready, AND retains LastActiveSummary ("上次 80、443 实测被拒绝")
	passSum := r.evaluateServicesPerPortWithMode(
		context.Background(),
		[]*corev1.Service{kubeletSvc, lbSvc},
		epMap,
		"探针 Pod probe-0", "calico-netdiag/probe-0", "mw-worker",
		"passive",
		func(targets []agentclient.HostTCPTarget) map[string]agentclient.HostTCPResult {
			out := make(map[string]agentclient.HostTCPResult)
			for _, tgt := range targets {
				if strings.HasSuffix(tgt.Address, ":10250") {
					out[tgt.ID] = agentclient.HostTCPResult{ID: tgt.ID, OK: true, LatencyMs: 0.5}
				} else {
					out[tgt.ID] = agentclient.HostTCPResult{ID: tgt.ID, OK: false, Error: "connect: connection refused"}
				}
			}
			return out
		},
	)
	for _, s := range passSum.Services {
		if s.Name == "lb-adapter-service" {
			if s.HealthCategory != "passive_ready" || s.LastActiveStatus != "broken" || s.LastActiveSummary != "上次 80、443 实测被拒绝" {
				t.Fatalf("expected lb-adapter passive_ready with retained lastActiveSummary, got cat=%q lastStatus=%q lastSum=%q",
					s.HealthCategory, s.LastActiveStatus, s.LastActiveSummary)
			}
		}
	}
}
