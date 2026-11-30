package healthcheck

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"calico-netdiag/pkg/k8s"
	"calico-netdiag/pkg/model"
	"calico-netdiag/pkg/server/agentclient"
	"calico-netdiag/pkg/server/flowstore"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
)

const maxFullMeshNodes = 12

type lastActiveSvcRecord struct {
	checkedAt time.Time
	status    string
	summary   string
}

// Runner orchestrates periodic and on-demand cluster-wide network health checks.
type Runner struct {
	namespace        string
	defaultMode      string          // passive (default), full, off
	activeNamespaces map[string]bool // namespaces actively probed in passive mode
	activeAllNS      bool
	k8sStore         *k8s.Store
	flows            *flowstore.Store
	agents           *agentclient.Client
	httpClient       *http.Client

	mu              sync.RWMutex
	latest          *model.GlobalHealthReport
	lastFullCheckAt time.Time
	onReport        func(*model.GlobalHealthReport)

	activeMu   sync.RWMutex
	lastActive map[string]lastActiveSvcRecord
}

// NewRunner constructs a global network health check runner.
func NewRunner(namespace string, k8sStore *k8s.Store, flows *flowstore.Store, agents *agentclient.Client) *Runner {
	if namespace == "" {
		namespace = "calico-netdiag"
	}
	defMode := strings.ToLower(strings.TrimSpace(os.Getenv("HEALTH_CHECK_MODE")))
	switch defMode {
	case "full", "passive", "off":
	default:
		defMode = "passive"
	}

	rawNS := strings.TrimSpace(os.Getenv("HEALTH_ACTIVE_NAMESPACES"))
	if rawNS == "" {
		rawNS = "kube-system,calico-system,tigera-operator," + namespace
	}
	activeNS := make(map[string]bool)
	activeAll := false
	if strings.EqualFold(rawNS, "none") {
		// empty set: zero periodic active Service probes
	} else if rawNS == "*" || strings.EqualFold(rawNS, "all") {
		activeAll = true
	} else {
		for _, item := range strings.Split(rawNS, ",") {
			ns := strings.TrimSpace(item)
			if ns != "" {
				activeNS[ns] = true
			}
		}
	}

	return &Runner{
		namespace:        namespace,
		defaultMode:      defMode,
		activeNamespaces: activeNS,
		activeAllNS:      activeAll,
		k8sStore:         k8sStore,
		flows:            flows,
		agents:           agents,
		lastActive:       make(map[string]lastActiveSvcRecord),
		httpClient: &http.Client{
			Timeout: 8 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:        32,
				MaxIdleConnsPerHost: 4,
				IdleConnTimeout:     90 * time.Second,
			},
		},
	}
}

// SetOnReport registers a callback invoked whenever a new GlobalHealthReport completes.
func (r *Runner) SetOnReport(fn func(*model.GlobalHealthReport)) {
	r.mu.Lock()
	r.onReport = fn
	r.mu.Unlock()
}

// Start runs an initial check shortly after boot and schedules periodic checks.
func (r *Runner) Start(ctx context.Context, interval time.Duration) {
	if r.defaultMode == "off" {
		log.Printf("[healthcheck] periodic background health check disabled (HEALTH_CHECK_MODE=off)")
		return
	}
	if interval <= 0 {
		interval = 60 * time.Second
	}
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(4 * time.Second):
		}
		if _, err := r.RunWithMode(ctx, r.defaultMode); err != nil {
			log.Printf("[healthcheck] initial run warning: %v", err)
		}
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				// Preserve a manual full active report for 5 minutes so operators inspecting port results don't lose them.
				if r.defaultMode == "passive" {
					r.mu.RLock()
					recentFull := !r.lastFullCheckAt.IsZero() && time.Since(r.lastFullCheckAt) < 5*time.Minute
					r.mu.RUnlock()
					if recentFull {
						continue
					}
				}
				if _, err := r.RunWithMode(ctx, r.defaultMode); err != nil {
					log.Printf("[healthcheck] periodic run warning: %v", err)
				}
			}
		}
	}()
}

// Latest returns the most recent cached GlobalHealthReport (running one if none cached).
func (r *Runner) Latest(ctx context.Context) (*model.GlobalHealthReport, error) {
	r.mu.RLock()
	rep := r.latest
	r.mu.RUnlock()
	if rep != nil {
		return rep, nil
	}
	mode := r.defaultMode
	if mode == "" || mode == "off" {
		mode = "passive"
	}
	return r.RunWithMode(ctx, mode)
}

type probeTask struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Target    string `json:"target"`
	TimeoutMs int    `json:"timeoutMs"`
}

type probeResp struct {
	NodeName string `json:"nodeName"`
	PodName  string `json:"podName"`
	PodIP    string `json:"podIP"`
	Results  []struct {
		ID        string  `json:"id"`
		OK        bool    `json:"ok"`
		LatencyMs float64 `json:"latencyMs"`
		Detail    string  `json:"detail"`
		Error     string  `json:"error"`
	} `json:"results"`
}

// RunNow executes the full active 5-dimension cluster network health check on demand.
func (r *Runner) RunNow(ctx context.Context) (*model.GlobalHealthReport, error) {
	return r.RunWithMode(ctx, "full")
}

// RunWithMode executes the cluster network health check in either "passive" (business-safe) or "full" (active TCP dial) mode.
func (r *Runner) RunWithMode(ctx context.Context, mode string) (*model.GlobalHealthReport, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "passive" {
		mode = "full"
	}
	start := time.Now()
	cctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()

	nodes := r.k8sStore.ListNodes()
	probePods := r.k8sStore.ListComponentPods(r.namespace, "app.kubernetes.io/component", "probe")

	// Map nodeName -> ready probe Pod
	probeByNode := make(map[string]*corev1.Pod)
	for _, p := range probePods {
		if p.Status.PodIP != "" && p.Spec.NodeName != "" && p.Status.Phase == corev1.PodRunning {
			probeByNode[p.Spec.NodeName] = p
		}
	}

	var (
		podMesh  model.PodMeshHealth
		podNode  model.PodNodeHealth
		podSvc   model.PodServiceHealth
		svcAudit model.ServiceBackendSummary
		infraSum model.InfraHealthSummary
		wg       sync.WaitGroup
	)

	// 1. Run Pod-Pod, Pod-Node, and Pod-SVC/DNS probes concurrently via each node's Probe Pod
	wg.Add(1)
	go func() {
		defer wg.Done()
		podMesh, podNode, podSvc = r.runProbeMatrix(cctx, nodes, probeByNode)
	}()

	// 2. Run Cluster Per-Port Service & Backend Endpoint Audit (passive-safe or full active)
	wg.Add(1)
	go func() {
		defer wg.Done()
		svcAudit = r.auditServiceBackendsWithMode(cctx, nodes, probeByNode, mode)
	}()

	// 3. Run Calico Infrastructure Health Checks
	wg.Add(1)
	go func() {
		defer wg.Done()
		infraSum = r.auditInfrastructure(nodes)
	}()

	wg.Wait()

	score, status := computeOverallScoreAndStatus(podMesh, podNode, podSvc, svcAudit, infraSum)
	headline := buildSummaryHeadline(len(nodes), podMesh, svcAudit)

	report := &model.GlobalHealthReport{
		CheckedAt:       time.Now(),
		DurationMs:      time.Since(start).Milliseconds(),
		CheckMode:       mode,
		OverallScore:    score,
		OverallStatus:   status,
		SummaryHeadline: headline,
		PodToPod:        podMesh,
		PodToNode:       podNode,
		PodToService:    podSvc,
		ServiceBackends: svcAudit,
		Infrastructure:  infraSum,
	}

	r.mu.Lock()
	r.latest = report
	if mode == "full" {
		r.lastFullCheckAt = report.CheckedAt
	}
	cb := r.onReport
	r.mu.Unlock()

	if cb != nil {
		cb(report)
	}
	return report, nil
}

// SelectMeshTargetNodes returns all nodes when len(sortedNodes) <= maxFullNodes ("full"),
// or an O(N) deterministic Ring + Control-Plane Hub subset when len(sortedNodes) > maxFullNodes ("ring_hub")
// so a 50-node cluster runs ~220 checks instead of 5,000 while verifying every node bidirectionally.
func SelectMeshTargetNodes(sortedNodes []*corev1.Node, srcIdx int, maxFullNodes int) ([]*corev1.Node, string) {
	n := len(sortedNodes)
	if n == 0 {
		return nil, "full"
	}
	if maxFullNodes <= 0 {
		maxFullNodes = maxFullMeshNodes
	}
	if n <= maxFullNodes {
		return sortedNodes, "full"
	}

	cpIdx := 0
	for i, nd := range sortedNodes {
		if nd != nil {
			if _, ok := nd.Labels["node-role.kubernetes.io/control-plane"]; ok {
				cpIdx = i
				break
			}
			if _, ok := nd.Labels["node-role.kubernetes.io/master"]; ok {
				cpIdx = i
				break
			}
		}
	}

	candidates := []int{
		srcIdx,
		(srcIdx + 1) % n,
		(srcIdx - 1 + n) % n,
		(srcIdx + n/2) % n,
		cpIdx,
	}
	seen := make(map[int]bool, len(candidates))
	out := make([]*corev1.Node, 0, len(candidates))
	for _, idx := range candidates {
		if idx >= 0 && idx < n && !seen[idx] {
			seen[idx] = true
			out = append(out, sortedNodes[idx])
		}
	}
	return out, "ring_hub"
}

func (r *Runner) runProbeMatrix(ctx context.Context, nodes []*corev1.Node, probeByNode map[string]*corev1.Pod) (model.PodMeshHealth, model.PodNodeHealth, model.PodServiceHealth) {
	sortedNodes := make([]*corev1.Node, len(nodes))
	copy(sortedNodes, nodes)
	sort.Slice(sortedNodes, func(i, j int) bool {
		return sortedNodes[i].Name < sortedNodes[j].Name
	})

	nodeNames := make([]string, 0, len(sortedNodes))
	for _, n := range sortedNodes {
		nodeNames = append(nodeNames, n.Name)
	}

	samplingMode := "full"
	if len(sortedNodes) > maxFullMeshNodes {
		samplingMode = "ring_hub"
	}

	mesh := model.PodMeshHealth{
		SamplingMode: samplingMode,
		TotalNodes:   len(sortedNodes),
		Nodes:        nodeNames,
	}
	pn := model.PodNodeHealth{}
	ps := model.PodServiceHealth{}

	kubeAPIIP := ""
	if svc, _, ok := r.k8sStore.GetService("default", "kubernetes"); ok {
		kubeAPIIP = svc.Spec.ClusterIP
	}
	kubeDNSIP := ""
	if svc, _, ok := r.k8sStore.GetService("kube-system", "kube-dns"); ok {
		kubeDNSIP = svc.Spec.ClusterIP
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	probeSem := make(chan struct{}, 10)
	var crossLatSum, allLatSum, pnLatSum, dnsLatSum float64
	var crossLatCnt, allLatCnt, pnLatCnt, dnsLatCnt int

	for srcIdx, srcNode := range sortedNodes {
		srcProbe := probeByNode[srcNode.Name]
		if srcProbe == nil {
			continue
		}

		targetNodes, _ := SelectMeshTargetNodes(sortedNodes, srcIdx, maxFullMeshNodes)

		var tasks []probeTask
		for _, dstNode := range targetNodes {
			if dstProbe := probeByNode[dstNode.Name]; dstProbe != nil {
				tasks = append(tasks, probeTask{
					ID:        "p2p|" + dstNode.Name,
					Kind:      "http",
					Target:    fmt.Sprintf("http://%s:8099/ping", dstProbe.Status.PodIP),
					TimeoutMs: 2000,
				})
			}
			dstIP := k8s.NodeInternalIP(dstNode)
			if dstIP != "" {
				tasks = append(tasks, probeTask{
					ID:        "p2n|" + dstNode.Name,
					Kind:      "tcp",
					Target:    fmt.Sprintf("%s:9191", dstIP),
					TimeoutMs: 2000,
				})
			}
		}
		tasks = append(tasks, probeTask{
			ID:        "svc|dns",
			Kind:      "dns",
			Target:    "kubernetes.default.svc.cluster.local",
			TimeoutMs: 2000,
		})
		if kubeAPIIP != "" {
			tasks = append(tasks, probeTask{
				ID:        "svc|k8s-api",
				Kind:      "tcp",
				Target:    fmt.Sprintf("%s:443", kubeAPIIP),
				TimeoutMs: 2000,
			})
		}
		if kubeDNSIP != "" {
			tasks = append(tasks, probeTask{
				ID:        "svc|coredns-tcp",
				Kind:      "tcp",
				Target:    fmt.Sprintf("%s:53", kubeDNSIP),
				TimeoutMs: 2000,
			})
		}

		wg.Add(1)
		go func(sNode *corev1.Node, sProbe *corev1.Pod, tNodes []*corev1.Node, tList []probeTask) {
			defer wg.Done()
			select {
			case probeSem <- struct{}{}:
				defer func() { <-probeSem }()
			case <-ctx.Done():
				return
			}
			resp, err := r.callProbePod(ctx, sProbe.Status.PodIP, tList)
			if err != nil {
				return
			}
			resMap := make(map[string]struct {
				OK        bool
				LatencyMs float64
				Detail    string
				Error     string
			})
			for _, item := range resp.Results {
				resMap[item.ID] = struct {
					OK        bool
					LatencyMs float64
					Detail    string
					Error     string
				}{item.OK, item.LatencyMs, item.Detail, item.Error}
			}

			mu.Lock()
			defer mu.Unlock()

			for _, dNode := range tNodes {
				if dProbe := probeByNode[dNode.Name]; dProbe != nil {
					rItem := resMap["p2p|"+dNode.Name]
					sameNode := sNode.Name == dNode.Name
					selfCheck := sameNode && sProbe.Status.PodIP == dProbe.Status.PodIP
					cell := model.PodMeshCell{
						SrcNode:   sNode.Name,
						SrcPod:    sProbe.Name,
						SrcIP:     sProbe.Status.PodIP,
						DstNode:   dNode.Name,
						DstPod:    dProbe.Name,
						DstIP:     dProbe.Status.PodIP,
						SameNode:  sameNode,
						SelfCheck: selfCheck,
						Reachable: rItem.OK,
						LatencyMs: rItem.LatencyMs,
						Error:     rItem.Error,
					}
					mesh.Cells = append(mesh.Cells, cell)
					mesh.TotalPairs++
					if cell.Reachable {
						mesh.HealthyPairs++
						allLatSum += cell.LatencyMs
						allLatCnt++
						if cell.LatencyMs > mesh.MaxLatencyMs {
							mesh.MaxLatencyMs = cell.LatencyMs
						}
					} else {
						mesh.FailedPairs++
					}
					if selfCheck {
						mesh.SelfCheckTotal++
						if cell.Reachable {
							mesh.SelfCheckHealthy++
						}
					} else {
						mesh.CrossNodeTotal++
						if cell.Reachable {
							mesh.CrossNodeHealthy++
							crossLatSum += cell.LatencyMs
							crossLatCnt++
						} else {
							mesh.CrossNodeFailed++
						}
					}
				}

				if dstIP := k8s.NodeInternalIP(dNode); dstIP != "" {
					rItem := resMap["p2n|"+dNode.Name]
					pn.Checks = append(pn.Checks, model.PodNodeCheckItem{
						SrcNode:    sNode.Name,
						SrcPod:     sProbe.Name,
						DstNode:    dNode.Name,
						DstNodeIP:  dstIP,
						TargetPort: 9191,
						Reachable:  rItem.OK,
						LatencyMs:  rItem.LatencyMs,
						Error:      rItem.Error,
					})
					pn.TotalChecks++
					if rItem.OK {
						pn.HealthyChecks++
						pnLatSum += rItem.LatencyMs
						pnLatCnt++
					}
				}
			}

			if dItem, ok := resMap["svc|dns"]; ok {
				ps.Checks = append(ps.Checks, model.PodServiceCheckItem{
					SrcNode:    sNode.Name,
					SrcPod:     sProbe.Name,
					TargetType: "dns",
					TargetName: "CoreDNS Resolution",
					TargetAddr: "kubernetes.default.svc.cluster.local",
					Reachable:  dItem.OK,
					LatencyMs:  dItem.LatencyMs,
					Detail:     dItem.Detail,
					Error:      dItem.Error,
				})
				ps.TotalChecks++
				if dItem.OK {
					ps.HealthyChecks++
					dnsLatSum += dItem.LatencyMs
					dnsLatCnt++
				}
			}
			if aItem, ok := resMap["svc|k8s-api"]; ok {
				ps.Checks = append(ps.Checks, model.PodServiceCheckItem{
					SrcNode:    sNode.Name,
					SrcPod:     sProbe.Name,
					TargetType: "clusterip",
					TargetName: "default/kubernetes",
					TargetAddr: kubeAPIIP + ":443",
					Reachable:  aItem.OK,
					LatencyMs:  aItem.LatencyMs,
					Detail:     aItem.Detail,
					Error:      aItem.Error,
				})
				ps.TotalChecks++
				if aItem.OK {
					ps.HealthyChecks++
				}
			}
			if cItem, ok := resMap["svc|coredns-tcp"]; ok {
				ps.Checks = append(ps.Checks, model.PodServiceCheckItem{
					SrcNode:    sNode.Name,
					SrcPod:     sProbe.Name,
					TargetType: "clusterip",
					TargetName: "kube-system/kube-dns",
					TargetAddr: kubeDNSIP + ":53",
					Reachable:  cItem.OK,
					LatencyMs:  cItem.LatencyMs,
					Detail:     cItem.Detail,
					Error:      cItem.Error,
				})
				ps.TotalChecks++
				if cItem.OK {
					ps.HealthyChecks++
				}
			}
		}(srcNode, srcProbe, targetNodes, tasks)
	}

	wg.Wait()

	if crossLatCnt > 0 {
		mesh.AvgLatencyMs = round2(crossLatSum / float64(crossLatCnt))
	} else if allLatCnt > 0 {
		mesh.AvgLatencyMs = round2(allLatSum / float64(allLatCnt))
	}
	if pnLatCnt > 0 {
		pn.AvgLatencyMs = round2(pnLatSum / float64(pnLatCnt))
	}
	if dnsLatCnt > 0 {
		ps.DNSAvgMs = round2(dnsLatSum / float64(dnsLatCnt))
	}
	return mesh, pn, ps
}

func (r *Runner) callProbePod(ctx context.Context, podIP string, tasks []probeTask) (*probeResp, error) {
	b, _ := json.Marshal(map[string]interface{}{"tasks": tasks})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("http://%s:8099/probe", podIP), bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out probeResp
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// callProbePodChunked runs large TCP target batches against a Probe Pod in safe chunks of 32 concurrent probes.
func (r *Runner) callProbePodChunked(ctx context.Context, podIP string, targets []agentclient.HostTCPTarget, timeoutMs int) (map[string]agentclient.HostTCPResult, error) {
	out := make(map[string]agentclient.HostTCPResult, len(targets))
	const chunkSize = 32
	for i := 0; i < len(targets); i += chunkSize {
		end := i + chunkSize
		if end > len(targets) {
			end = len(targets)
		}
		chunk := make([]probeTask, 0, end-i)
		for _, t := range targets[i:end] {
			chunk = append(chunk, probeTask{
				ID:        t.ID,
				Kind:      "tcp",
				Target:    t.Address,
				TimeoutMs: timeoutMs,
			})
		}
		resp, err := r.callProbePod(ctx, podIP, chunk)
		if err != nil {
			return out, err
		}
		for _, item := range resp.Results {
			out[item.ID] = agentclient.HostTCPResult{
				ID:        item.ID,
				OK:        item.OK,
				LatencyMs: item.LatencyMs,
				Error:     item.Error,
			}
		}
	}
	return out, nil
}

// ClassifyProbeError maps raw Go/Linux socket error strings into crisp operator-readable failure classes.
func ClassifyProbeError(errStr string) (kind string, label string) {
	lo := strings.ToLower(strings.TrimSpace(errStr))
	switch {
	case lo == "":
		return "", ""
	case strings.Contains(lo, "connection refused"):
		return "connection_refused", "连接被拒绝 (Connection Refused)"
	case strings.Contains(lo, "i/o timeout") || strings.Contains(lo, "deadline exceeded") || strings.Contains(lo, "timed out"):
		return "timeout", "等待超时 (Timeout)"
	case strings.Contains(lo, "no route to host") || strings.Contains(lo, "network is unreachable"):
		return "no_route", "路由/网络不可达"
	case strings.Contains(lo, "connection reset"):
		return "connection_reset", "连接被重置 (TCP RST)"
	case strings.Contains(lo, "no such host") || strings.Contains(lo, "dns"):
		return "dns_error", "DNS 解析失败"
	default:
		return "other", errStr
	}
}

func resolveEndpointSlicePort(sp corev1.ServicePort, svcPortCount int, sl *discoveryv1.EndpointSlice) (int, string) {
	proto := string(sp.Protocol)
	if proto == "" {
		proto = "TCP"
	}
	// 1. Exact match by port name + protocol
	if sp.Name != "" {
		for _, epPort := range sl.Ports {
			if epPort.Port == nil {
				continue
			}
			epProto := "TCP"
			if epPort.Protocol != nil {
				epProto = string(*epPort.Protocol)
			}
			if epPort.Name != nil && *epPort.Name == sp.Name && strings.EqualFold(epProto, proto) {
				return int(*epPort.Port), epProto
			}
		}
	}
	// 2. Single-port service matching single-port EndpointSlice
	if svcPortCount == 1 && len(sl.Ports) == 1 && sl.Ports[0].Port != nil {
		epProto := proto
		if sl.Ports[0].Protocol != nil {
			epProto = string(*sl.Ports[0].Protocol)
		}
		return int(*sl.Ports[0].Port), epProto
	}
	// 3. Match by numeric targetPort or servicePort
	targetNum := int(sp.TargetPort.IntVal)
	if targetNum <= 0 {
		targetNum = int(sp.Port)
	}
	for _, epPort := range sl.Ports {
		if epPort.Port == nil {
			continue
		}
		epProto := "TCP"
		if epPort.Protocol != nil {
			epProto = string(*epPort.Protocol)
		}
		if int(*epPort.Port) == targetNum && strings.EqualFold(epProto, proto) {
			return int(*epPort.Port), epProto
		}
	}
	// 4. Fallback to declared numeric targetPort or service port
	if targetNum > 0 {
		return targetNum, proto
	}
	return int(sp.Port), proto
}

func (r *Runner) setLastActive(key string, rec lastActiveSvcRecord) {
	r.activeMu.Lock()
	if r.lastActive == nil {
		r.lastActive = make(map[string]lastActiveSvcRecord)
	}
	r.lastActive[key] = rec
	r.activeMu.Unlock()
}

func (r *Runner) getLastActive(key string) (lastActiveSvcRecord, bool) {
	r.activeMu.RLock()
	defer r.activeMu.RUnlock()
	if r.lastActive == nil {
		return lastActiveSvcRecord{}, false
	}
	rec, ok := r.lastActive[key]
	return rec, ok
}

func isServiceHealthIgnored(svc *corev1.Service) bool {
	if svc == nil || svc.Annotations == nil {
		return false
	}
	v := strings.ToLower(strings.TrimSpace(svc.Annotations["calico-plumber.io/ignore-healthcheck"]))
	return v == "true" || v == "1" || v == "yes"
}

// isOptionalCompatibilityPort identifies K8s historical compatibility ports (such as kubelet 10255/http-metrics and 4194/cadvisor)
// or user-annotated optional ports (calico-plumber.io/optional-ports: "10255,4194").
func isOptionalCompatibilityPort(svc *corev1.Service, sp corev1.ServicePort) bool {
	if svc == nil {
		return false
	}
	isKubelet := (svc.Namespace == "kube-system" && svc.Name == "kubelet") ||
		svc.Labels["k8s-app"] == "kubelet" ||
		svc.Labels["app.kubernetes.io/name"] == "kubelet"
	if isKubelet {
		if sp.Port == 10255 || sp.Port == 4194 || sp.Name == "http-metrics" || sp.Name == "cadvisor" {
			return true
		}
	}
	if svc.Annotations != nil {
		raw := strings.TrimSpace(svc.Annotations["calico-plumber.io/optional-ports"])
		if raw != "" {
			portNum := strconv.Itoa(int(sp.Port))
			for _, tok := range strings.Split(raw, ",") {
				t := strings.TrimSpace(tok)
				if t != "" && (t == portNum || strings.EqualFold(t, sp.Name)) {
					return true
				}
			}
		}
	}
	return false
}

func formatLastActiveSummary(d model.ServiceHealthDetail) string {
	switch d.Status {
	case "broken", "degraded":
		var refusedPorts, timeoutPorts, otherItems []string
		for _, pc := range d.PortChecks {
			if pc.Status != "broken" && pc.Status != "degraded" {
				continue
			}
			pStr := strconv.Itoa(pc.ServicePort)
			switch pc.FailureKind {
			case "connection_refused":
				refusedPorts = append(refusedPorts, pStr)
			case "timeout":
				timeoutPorts = append(timeoutPorts, pStr)
			default:
				otherItems = append(otherItems, fmt.Sprintf("%s %s", pStr, pc.ShortOutcome))
			}
		}
		var parts []string
		if len(refusedPorts) > 0 {
			parts = append(parts, fmt.Sprintf("%s 实测被拒绝", strings.Join(refusedPorts, "、")))
		}
		if len(timeoutPorts) > 0 {
			parts = append(parts, fmt.Sprintf("%s 实测超时", strings.Join(timeoutPorts, "、")))
		}
		if len(otherItems) > 0 {
			parts = append(parts, strings.Join(otherItems, "、"))
		}
		if len(parts) > 0 {
			return "上次 " + strings.Join(parts, "；")
		}
		return "上次实测异常"
	default:
		return "上次实测端口通过"
	}
}

func (r *Runner) shouldActiveProbeService(svc *corev1.Service, mode string) bool {
	if isServiceHealthIgnored(svc) {
		return false
	}
	if mode != "passive" || r.activeAllNS {
		return true
	}
	if r.activeNamespaces != nil && r.activeNamespaces[svc.Namespace] {
		return true
	}
	// Core kubernetes apiserver VIP in default namespace when kube-system is enabled
	if svc.Namespace == "default" && svc.Name == "kubernetes" && r.activeNamespaces != nil && r.activeNamespaces["kube-system"] {
		return true
	}
	return false
}

func (r *Runner) auditServiceBackendsWithMode(ctx context.Context, nodes []*corev1.Node, probeByNode map[string]*corev1.Pod, mode string) model.ServiceBackendSummary {
	svcs, epMap := r.k8sStore.ListAllServices()

	// Pick preferred Probe Pod (prefer worker node so Service traffic tests realistic worker path)
	var chosenProbe *corev1.Pod
	var fallbackNode string
	readyNodesCount := 0
	for _, n := range nodes {
		if !k8s.IsNodeReady(n) {
			continue
		}
		readyNodesCount++
		isCP := false
		if _, ok := n.Labels["node-role.kubernetes.io/control-plane"]; ok {
			isCP = true
		}
		if p := probeByNode[n.Name]; p != nil {
			if chosenProbe == nil || !isCP {
				chosenProbe = p
			}
		}
		if fallbackNode == "" || !isCP {
			fallbackNode = n.Name
		}
	}

	probeSourceLabel := ""
	probeSourcePod := ""
	probeSourceNode := ""
	if chosenProbe != nil {
		probeSourcePod = chosenProbe.Namespace + "/" + chosenProbe.Name
		probeSourceNode = chosenProbe.Spec.NodeName
		probeSourceLabel = fmt.Sprintf("探针 Pod %s (%s)", chosenProbe.Name, chosenProbe.Spec.NodeName)
	} else if fallbackNode != "" {
		probeSourceNode = fallbackNode
		probeSourceLabel = fmt.Sprintf("节点 Agent (%s hostNetns)", fallbackNode)
	} else {
		probeSourceLabel = "无可用探针来源"
	}

	sum := r.evaluateServicesPerPortWithMode(ctx, svcs, epMap, probeSourceLabel, probeSourcePod, probeSourceNode, mode, func(targets []agentclient.HostTCPTarget) map[string]agentclient.HostTCPResult {
		if len(targets) == 0 {
			return map[string]agentclient.HostTCPResult{}
		}
		if chosenProbe != nil {
			res, err := r.callProbePodChunked(ctx, chosenProbe.Status.PodIP, targets, 1000)
			if err == nil && len(res) > 0 {
				return res
			}
		}
		out := make(map[string]agentclient.HostTCPResult, len(targets))
		if fallbackNode != "" {
			if results, err := r.agents.HostTCPCheck(ctx, fallbackNode, 1000, targets); err == nil {
				for _, res := range results {
					out[res.ID] = res
				}
			}
		}
		return out
	})

	testedAny := 0
	for _, s := range sum.Services {
		if s.TestedPorts > 0 {
			testedAny++
		}
	}
	sum.TotalReadyNodes = readyNodesCount
	sum.ProbeSourceNode = probeSourceNode
	sum.ProbeSourcePod = probeSourcePod
	if testedAny > 0 && probeSourceNode != "" {
		sum.ProbeSourceNodes = 1
		sum.SourceCoverageNote = fmt.Sprintf("本轮 Service 拨测来源覆盖 %d/%d 节点（%s）", 1, readyNodesCount, probeSourceNode)
	} else {
		sum.ProbeSourceNodes = 0
		sum.SourceCoverageNote = fmt.Sprintf("本轮未执行主动端口拨测（就绪节点 %d 个）", readyNodesCount)
	}
	return sum
}

// RecheckService actively probes a single Service on demand (optionally from a specified sourceNode)
// and updates the cached GlobalHealthReport + Incident store without scanning all other cluster Services.
func (r *Runner) RecheckService(ctx context.Context, namespace, name, sourceNode string) (*model.GlobalHealthReport, error) {
	base, err := r.Latest(ctx)
	if err != nil {
		return nil, err
	}

	cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	svcs, epMap := r.k8sStore.ListAllServices()
	var targetSvc *corev1.Service
	for _, s := range svcs {
		if s.Namespace == namespace && s.Name == name {
			targetSvc = s
			break
		}
	}
	if targetSvc == nil {
		return nil, fmt.Errorf("service %s/%s not found", namespace, name)
	}

	nodes := r.k8sStore.ListNodes()
	probePods := r.k8sStore.ListComponentPods(r.namespace, "app.kubernetes.io/component", "probe")
	probeByNode := make(map[string]*corev1.Pod)
	for _, p := range probePods {
		if p.Status.PodIP != "" && p.Spec.NodeName != "" && p.Status.Phase == corev1.PodRunning {
			probeByNode[p.Spec.NodeName] = p
		}
	}

	var chosenProbe *corev1.Pod
	var fallbackNode string
	if sourceNode != "" {
		chosenProbe = probeByNode[sourceNode]
		fallbackNode = sourceNode
	} else {
		for _, n := range nodes {
			if !k8s.IsNodeReady(n) {
				continue
			}
			isCP := false
			if _, ok := n.Labels["node-role.kubernetes.io/control-plane"]; ok {
				isCP = true
			}
			if p := probeByNode[n.Name]; p != nil && (chosenProbe == nil || !isCP) {
				chosenProbe = p
			}
			if fallbackNode == "" || !isCP {
				fallbackNode = n.Name
			}
		}
	}

	probeSourceLabel := ""
	probeSourcePod := ""
	probeSourceNode := ""
	if chosenProbe != nil {
		probeSourcePod = chosenProbe.Namespace + "/" + chosenProbe.Name
		probeSourceNode = chosenProbe.Spec.NodeName
		probeSourceLabel = fmt.Sprintf("探针 Pod %s (%s)", chosenProbe.Name, chosenProbe.Spec.NodeName)
	} else if fallbackNode != "" {
		probeSourceNode = fallbackNode
		probeSourceLabel = fmt.Sprintf("节点 Agent (%s hostNetns)", fallbackNode)
	} else {
		probeSourceLabel = "无可用探针来源"
	}

	singleSum := r.evaluateServicesPerPortWithMode(
		cctx,
		[]*corev1.Service{targetSvc},
		epMap,
		probeSourceLabel, probeSourcePod, probeSourceNode,
		"full",
		func(targets []agentclient.HostTCPTarget) map[string]agentclient.HostTCPResult {
			if len(targets) == 0 {
				return map[string]agentclient.HostTCPResult{}
			}
			if chosenProbe != nil {
				if res, err := r.callProbePodChunked(cctx, chosenProbe.Status.PodIP, targets, 1200); err == nil && len(res) > 0 {
					return res
				}
			}
			out := make(map[string]agentclient.HostTCPResult, len(targets))
			if fallbackNode != "" {
				if results, err := r.agents.HostTCPCheck(cctx, fallbackNode, 1200, targets); err == nil {
					for _, res := range results {
						out[res.ID] = res
					}
				}
			}
			return out
		},
	)
	if len(singleSum.Services) == 0 {
		return base, nil
	}
	updatedItem := singleSum.Services[0]

	// Clone and splice into latest report
	r.mu.Lock()
	rep := *base
	newSvcs := make([]model.ServiceHealthDetail, len(rep.ServiceBackends.Services))
	copy(newSvcs, rep.ServiceBackends.Services)
	replaced := false
	for i := range newSvcs {
		if newSvcs[i].Namespace == namespace && newSvcs[i].Name == name {
			newSvcs[i] = updatedItem
			replaced = true
			break
		}
	}
	if !replaced {
		newSvcs = append(newSvcs, updatedItem)
	}
	rep.ServiceBackends.Services = newSvcs
	recomputeServiceSummaryCounts(&rep.ServiceBackends)
	rep.OverallScore, rep.OverallStatus = computeOverallScoreAndStatus(rep.PodToPod, rep.PodToNode, rep.PodToService, rep.ServiceBackends, rep.Infrastructure)
	rep.SummaryHeadline = buildSummaryHeadline(len(nodes), rep.PodToPod, rep.ServiceBackends)
	rep.CheckedAt = time.Now()
	r.latest = &rep
	cb := r.onReport
	r.mu.Unlock()

	if cb != nil {
		// Pass single-Service active report so Incident store updates only this actively verified Service!
		cb(&model.GlobalHealthReport{
			CheckedAt:       rep.CheckedAt,
			CheckMode:       "single_recheck",
			ServiceBackends: singleSum,
		})
	}
	return &rep, nil
}

// evaluateServicesPerPort is separated from network transport for deterministic unit testing (full active mode).
func (r *Runner) evaluateServicesPerPort(
	ctx context.Context,
	svcs []*corev1.Service,
	epMap map[string][]*discoveryv1.EndpointSlice,
	probeSourceLabel, probeSourcePod, probeSourceNode string,
	runTCPBatch func([]agentclient.HostTCPTarget) map[string]agentclient.HostTCPResult,
) model.ServiceBackendSummary {
	return r.evaluateServicesPerPortWithMode(ctx, svcs, epMap, probeSourceLabel, probeSourcePod, probeSourceNode, "full", runTCPBatch)
}

func (r *Runner) evaluateServicesPerPortWithMode(
	_ context.Context,
	svcs []*corev1.Service,
	epMap map[string][]*discoveryv1.EndpointSlice,
	probeSourceLabel, probeSourcePod, probeSourceNode string,
	mode string,
	runTCPBatch func([]agentclient.HostTCPTarget) map[string]agentclient.HostTCPResult,
) model.ServiceBackendSummary {
	const maxTCPTargetsBudget = 600
	sum := model.ServiceBackendSummary{TotalServices: len(svcs)}

	type portBuild struct {
		ph             model.ServicePortHealth
		cipTargetID    string
		backendTarget  []string
		budgetCapped   bool
		passiveSkipped bool
		optionalCompat bool
		ignoredByAnno  bool
	}
	type svcBuild struct {
		svc    *corev1.Service
		detail model.ServiceHealthDetail
		ports  []*portBuild
	}

	var tcpTargets []agentclient.HostTCPTarget
	builds := make([]*svcBuild, 0, len(svcs))

	for _, svc := range svcs {
		key := svc.Namespace + "/" + svc.Name
		slices := epMap[key]
		portLabels := make([]string, 0, len(svc.Spec.Ports))
		for _, p := range svc.Spec.Ports {
			proto := string(p.Protocol)
			if proto == "" {
				proto = "TCP"
			}
			portLabels = append(portLabels, fmt.Sprintf("%d/%s", p.Port, proto))
		}

		sb := &svcBuild{
			svc: svc,
			detail: model.ServiceHealthDetail{
				Namespace:       svc.Namespace,
				Name:            svc.Name,
				Type:            string(svc.Spec.Type),
				ClusterIP:       svc.Spec.ClusterIP,
				Ports:           portLabels,
				Selector:        svc.Spec.Selector,
				ProbeSource:     probeSourceLabel,
				ProbeSourcePod:  probeSourcePod,
				ProbeSourceNode: probeSourceNode,
				PortChecks:      []model.ServicePortHealth{},
				Backends:        []model.BackendEndpointHealth{},
			},
		}

		// Ensure even a 0-port Service (e.g., ExternalName or special headless) gets represented
		specPorts := svc.Spec.Ports
		if len(specPorts) == 0 {
			specPorts = []corev1.ServicePort{{Port: 0, Protocol: corev1.ProtocolTCP}}
		}

		for pIdx, sp := range specPorts {
			proto := string(sp.Protocol)
			if proto == "" {
				proto = "TCP"
			}
			targetPortDecl := sp.TargetPort.String()
			if targetPortDecl == "" || targetPortDecl == "0" {
				if sp.Port > 0 {
					targetPortDecl = fmt.Sprintf("%d", sp.Port)
				} else {
					targetPortDecl = "—"
				}
			}

			pb := &portBuild{
				ph: model.ServicePortHealth{
					PortName:        sp.Name,
					ServicePort:     int(sp.Port),
					Protocol:        proto,
					TargetPort:      targetPortDecl,
					ProbeSource:     probeSourceLabel,
					ProbeSourcePod:  probeSourcePod,
					ProbeSourceNode: probeSourceNode,
					Backends:        []model.BackendEndpointHealth{},
				},
			}

			isTCP := strings.EqualFold(proto, "TCP") && sp.Port > 0
			isHeadless := svc.Spec.ClusterIP == "" || svc.Spec.ClusterIP == "None"
			pb.optionalCompat = isOptionalCompatibilityPort(svc, sp)
			pb.ignoredByAnno = isServiceHealthIgnored(svc)
			allowActive := r.shouldActiveProbeService(svc, mode)
			if isTCP && !allowActive {
				pb.passiveSkipped = true
				if pb.ignoredByAnno {
					pb.ph.ProbeSource = "已通过注解忽略主动拨测"
				} else {
					pb.ph.ProbeSource = "被动巡检（EndpointSlice 就绪核对，未发包）"
				}
				pb.ph.ProbeSourcePod = ""
				pb.ph.ProbeSourceNode = ""
			}

			// Collect backend endpoints for this specific Service port
			seenEP := make(map[string]bool)
			resolvedTargetPort := int(sp.TargetPort.IntVal)
			if resolvedTargetPort <= 0 {
				resolvedTargetPort = int(sp.Port)
			}
			for _, sl := range slices {
				epPort, epProto := resolveEndpointSlicePort(sp, len(svc.Spec.Ports), sl)
				if epPort > 0 {
					resolvedTargetPort = epPort
				}
				for _, ep := range sl.Endpoints {
					ready := ep.Conditions.Ready == nil || *ep.Conditions.Ready
					podNS, podName, nodeName := "", "", ""
					if ep.TargetRef != nil && ep.TargetRef.Kind == "Pod" {
						podNS = ep.TargetRef.Namespace
						podName = ep.TargetRef.Name
					}
					if ep.NodeName != nil {
						nodeName = *ep.NodeName
					}
					for _, addr := range ep.Addresses {
						ek := fmt.Sprintf("%s:%d", addr, epPort)
						if seenEP[ek] {
							continue
						}
						seenEP[ek] = true
						be := model.BackendEndpointHealth{
							PodNamespace: podNS,
							PodName:      podName,
							PodIP:        addr,
							NodeName:     nodeName,
							ServicePort:  int(sp.Port),
							TargetPort:   epPort,
							Protocol:     epProto,
							K8sReady:     ready,
							ProbeSource:  probeSourceLabel,
							ProbeState:   "untested",
						}
						pb.ph.Backends = append(pb.ph.Backends, be)
						tid := ""
						if isTCP && epPort > 0 && allowActive {
							if len(tcpTargets) < maxTCPTargetsBudget {
								tid = fmt.Sprintf("ep|%s|%d|%s", key, pIdx, ek)
								tcpTargets = append(tcpTargets, agentclient.HostTCPTarget{
									ID:      tid,
									Address: ek,
								})
							} else {
								pb.budgetCapped = true
							}
						}
						pb.backendTarget = append(pb.backendTarget, tid)
					}
				}
			}
			pb.ph.ResolvedTargetPort = resolvedTargetPort

			// Enqueue ClusterIP:ServicePort TCP check for every TCP port (when active probing is enabled for this Service)
			if isHeadless {
				pb.ph.ClusterIPState = "headless"
			} else if !isTCP || !allowActive {
				pb.ph.ClusterIPState = "untested"
			} else if len(pb.ph.Backends) == 0 {
				pb.ph.ClusterIPState = "untested"
			} else if len(tcpTargets) < maxTCPTargetsBudget {
				tid := fmt.Sprintf("cip|%s|%d|%d", key, pIdx, sp.Port)
				pb.cipTargetID = tid
				tcpTargets = append(tcpTargets, agentclient.HostTCPTarget{
					ID:      tid,
					Address: fmt.Sprintf("%s:%d", svc.Spec.ClusterIP, sp.Port),
				})
			} else {
				pb.ph.ClusterIPState = "untested"
				pb.budgetCapped = true
			}

			sb.ports = append(sb.ports, pb)
		}

		builds = append(builds, sb)
	}

	// Execute all TCP checks in parallel batch
	tcpResMap := runTCPBatch(tcpTargets)

	// Evaluate per-port and per-Service verdicts
	for _, sb := range builds {
		d := &sb.detail
		uniqueBackendSeen := make(map[string]bool)

		var portVerdicts []string
		hasBrokenPort := false
		hasDegradedPort := false
		hasHealthyPort := false
		allNoEndpoints := true
		allUntested := true
		firstCIPSet := false

		for _, pb := range sb.ports {
			ph := &pb.ph
			ph.TotalBackends = len(ph.Backends)
			failReasons := make([]string, 0)
			failReasonSet := make(map[string]bool)
			firstFailKind := ""

			for i := range ph.Backends {
				be := &ph.Backends[i]
				if be.K8sReady {
					ph.ReadyBackends++
				}
				tid := pb.backendTarget[i]
				if tid != "" {
					if tr, ok := tcpResMap[tid]; ok {
						be.ProbeState = "tested"
						be.ProbeOK = tr.OK
						be.LatencyMs = tr.LatencyMs
						be.Error = tr.Error
						ph.TestedBackends++
						if tr.OK {
							ph.ReachableBackends++
						} else {
							fk, fl := ClassifyProbeError(tr.Error)
							be.FailureKind = fk
							be.FailureLabel = fl
							if firstFailKind == "" {
								firstFailKind = fk
							}
							if fl != "" && !failReasonSet[fl] {
								failReasonSet[fl] = true
								failReasons = append(failReasons, fl)
							}
						}
					}
				}

				// Aggregate flat backends list (deduplicated by podIP:targetPort)
				bk := fmt.Sprintf("%s:%d/%s", be.PodIP, be.TargetPort, be.Protocol)
				if !uniqueBackendSeen[bk] {
					uniqueBackendSeen[bk] = true
					d.Backends = append(d.Backends, *be)
					d.TotalBackends++
					if be.K8sReady {
						d.ReadyBackends++
					}
					if be.ProbeOK {
						d.ReachableBackends++
					}
				}
			}

			// Evaluate ClusterIP result for this port
			if pb.cipTargetID != "" {
				if tr, ok := tcpResMap[pb.cipTargetID]; ok {
					ph.ClusterIPLatencyMs = tr.LatencyMs
					ph.ClusterIPError = tr.Error
					if tr.OK {
						ph.ClusterIPState = "ok"
					} else {
						ph.ClusterIPState = "failed"
						fk, fl := ClassifyProbeError(tr.Error)
						ph.ClusterIPFailure = fk
						if firstFailKind == "" {
							firstFailKind = fk
						}
						if fl != "" && !failReasonSet[fl] {
							failReasonSet[fl] = true
							failReasons = append(failReasons, fl)
						}
					}
					if !firstCIPSet {
						firstCIPSet = true
						okCopy := tr.OK
						d.ClusterIPReachable = &okCopy
						d.ClusterIPLatencyMs = tr.LatencyMs
						d.ClusterIPError = tr.Error
					} else if !tr.OK && d.ClusterIPReachable != nil && *d.ClusterIPReachable {
						// Surface failure if any port's ClusterIP failed
						okCopy := false
						d.ClusterIPReachable = &okCopy
						d.ClusterIPError = tr.Error
					}
				} else {
					ph.ClusterIPState = "untested"
				}
			}

			// Determine ProbeState & port-level status/diagnosis
			isTCP := strings.EqualFold(ph.Protocol, "TCP") && ph.ServicePort > 0
			if ph.TotalBackends == 0 {
				ph.ProbeState = "untested"
				ph.UntestedReason = "无后端 Endpoint，未发起连接探测"
				ph.Status = "no-endpoints"
				ph.ShortOutcome = "无后端"
				ph.FailureKind = "untested"
				ph.FailureSummary = "无后端（未测）"
				ph.Diagnosis = fmt.Sprintf("端口 %d/%s 无后端 Endpoint（Selector 未匹配或 Pod 未 Ready）", ph.ServicePort, ph.Protocol)
				ph.RecommendedAction = "inspect_empty_backends"
			} else if !isTCP {
				allNoEndpoints = false
				ph.ProbeState = "untested"
				ph.UntestedReason = fmt.Sprintf("%s 协议暂未执行主动拨测", ph.Protocol)
				ph.Status = "untested"
				ph.ShortOutcome = "未测"
				ph.FailureKind = "untested"
				ph.FailureSummary = fmt.Sprintf("未测（%s 协议）", ph.Protocol)
				ph.Diagnosis = fmt.Sprintf("端口 %d/%s 存在 %d 个后端（%s 端口未测）", ph.ServicePort, ph.Protocol, ph.TotalBackends, ph.Protocol)
				ph.RecommendedAction = "trace_normal"
			} else if pb.passiveSkipped {
				allNoEndpoints = false
				ph.ProbeState = "untested"
				if ph.ReadyBackends < ph.TotalBackends {
					ph.Status = "degraded"
					ph.ShortOutcome = "降级"
					ph.FailureKind = "not_ready_backends"
					ph.FailureSummary = fmt.Sprintf("部分后端未就绪（Ready %d/%d，被动巡检未拨测）", ph.ReadyBackends, ph.TotalBackends)
					ph.Diagnosis = fmt.Sprintf("部分后端未就绪：Ready %d/%d（定时被动巡检跳过主动建连）", ph.ReadyBackends, ph.TotalBackends)
					ph.RecommendedAction = "check_port_listening"
					hasDegradedPort = true
				} else {
					ph.UntestedReason = "定时被动巡检默认跳过业务端口建连；点击「全量主动拨测」可按需实测"
					ph.Status = "untested"
					ph.ShortOutcome = "被动就绪"
					ph.FailureKind = "passive_skipped"
					ph.FailureSummary = fmt.Sprintf("后端就绪 %d/%d（未主动拨测）", ph.ReadyBackends, ph.TotalBackends)
					ph.Diagnosis = fmt.Sprintf("端口 %d/%s 全部 %d 个后端 Ready（定时被动巡检不主动连接业务端口）", ph.ServicePort, ph.Protocol, ph.TotalBackends)
					ph.RecommendedAction = "trace_normal"
				}
			} else if pb.budgetCapped && ph.TestedBackends == 0 && ph.ClusterIPState == "untested" {
				allNoEndpoints = false
				ph.ProbeState = "untested"
				ph.UntestedReason = "超出单次巡检配额，本端口未测"
				ph.Status = "untested"
				ph.ShortOutcome = "未测"
				ph.FailureKind = "untested"
				ph.FailureSummary = "未测（超出配额）"
				ph.Diagnosis = fmt.Sprintf("端口 %d/%s 超出单次巡检配额，状态未知", ph.ServicePort, ph.Protocol)
				ph.RecommendedAction = "trace_normal"
			} else {
				allNoEndpoints = false
				allUntested = false
				ph.ProbeState = "tested"
				failText := strings.Join(failReasons, " / ")

				switch {
				case ph.ClusterIPState == "failed" && ph.ReachableBackends > 0:
					if failText == "" {
						failText = "ClusterIP 转发探测失败（原因待确认）"
					}
					ph.Status = "broken"
					ph.FailureKind = firstFailKind
					ph.FailureSummary = failText
					ph.ShortOutcome = shortFailureOutcome(firstFailKind)
					ph.Diagnosis = fmt.Sprintf("直连后端成功（%d/%d），但访问 ClusterIP:%d 失败（%s）— 疑似 kube-proxy 转发异常", ph.ReachableBackends, ph.TestedBackends, ph.ServicePort, failText)
					ph.RecommendedAction = "trace_service_dnat"
					hasBrokenPort = true
				case ph.TestedBackends > 0 && ph.ReachableBackends == 0:
					if failText == "" {
						failText = "后端探测失败（原因待确认）"
					}
					ph.Status = "broken"
					ph.FailureKind = firstFailKind
					ph.FailureSummary = failText
					ph.ShortOutcome = shortFailureOutcome(firstFailKind)
					ph.Diagnosis = fmt.Sprintf("本次探测的 %d 个后端（端口 %d/%s）均未连通：%s", ph.TestedBackends, ph.ResolvedTargetPort, ph.Protocol, failText)
					ph.RecommendedAction = "check_port_listening"
					hasBrokenPort = true
				case ph.ReachableBackends < ph.TestedBackends || ph.ReadyBackends < ph.TotalBackends:
					ph.Status = "degraded"
					ph.ShortOutcome = "降级"
					if ph.ReachableBackends < ph.TestedBackends && failText != "" {
						ph.FailureKind = firstFailKind
						ph.FailureSummary = fmt.Sprintf("部分后端失败（%d/%d 可达：%s）", ph.ReachableBackends, ph.TestedBackends, failText)
						ph.Diagnosis = fmt.Sprintf("部分后端未连通：Ready %d/%d，实测可达 %d/%d（%s）", ph.ReadyBackends, ph.TotalBackends, ph.ReachableBackends, ph.TestedBackends, failText)
					} else if ph.ReadyBackends < ph.TotalBackends {
						ph.FailureKind = "not_ready_backends"
						ph.FailureSummary = fmt.Sprintf("部分后端未就绪（Ready %d/%d，已测 %d/%d 可达）", ph.ReadyBackends, ph.TotalBackends, ph.ReachableBackends, ph.TestedBackends)
						ph.Diagnosis = fmt.Sprintf("部分后端未就绪：Ready %d/%d，已测后端可达 %d/%d", ph.ReadyBackends, ph.TotalBackends, ph.ReachableBackends, ph.TestedBackends)
					} else {
						ph.FailureKind = "unknown"
						ph.FailureSummary = "降级（原因待确认）"
						ph.Diagnosis = fmt.Sprintf("端口 %d/%s 标记为降级（原因待确认；Ready %d/%d，可达 %d/%d）", ph.ServicePort, ph.Protocol, ph.ReadyBackends, ph.TotalBackends, ph.ReachableBackends, ph.TestedBackends)
					}
					ph.RecommendedAction = "check_port_listening"
					hasDegradedPort = true
				default:
					ph.Status = "healthy"
					ph.ShortOutcome = "通"
					ph.FailureSummary = "正常"
					if ph.ClusterIPState == "headless" {
						ph.Diagnosis = fmt.Sprintf("Headless 端口 %d/%s 全部 %d 个后端实测可达", ph.ServicePort, ph.Protocol, ph.ReachableBackends)
					} else {
						ph.Diagnosis = fmt.Sprintf("端口 %d/%s 的 ClusterIP 与全部 %d 个后端实测可达", ph.ServicePort, ph.Protocol, ph.ReachableBackends)
					}
					ph.RecommendedAction = "compare_policy_sources"
					hasHealthyPort = true
				}
			}

			d.PortChecks = append(d.PortChecks, *ph)
		}

		// Promote known K8s historical compatibility / user-optional ports (e.g. kubelet 10255 & 4194 returning TCP RST)
		// to "expected_closed" ONLY when at least one required core port on the same Service is actively verified healthy.
		if hasHealthyPort {
			for i := range d.PortChecks {
				if i < len(sb.ports) && sb.ports[i].optionalCompat &&
					d.PortChecks[i].Status == "broken" && d.PortChecks[i].FailureKind == "connection_refused" {
					d.PortChecks[i].Status = "expected_closed"
					d.PortChecks[i].ShortOutcome = "默认关闭"
					d.PortChecks[i].FailureKind = "expected_closed"
					d.PortChecks[i].FailureSummary = "默认关闭（收到 TCP RST，历史兼容端口未监听属正常安全基线）"
					d.PortChecks[i].Diagnosis = fmt.Sprintf("端口 %d/%s 收到 TCP RST（现代 K8s 默认关闭该历史兼容端口，核心端口已实测连通）", d.PortChecks[i].ServicePort, d.PortChecks[i].Protocol)
					d.PortChecks[i].RecommendedAction = "trace_normal"
				}
			}
		}

		// Recompute rollup flags & per-port verdict strings after compatibility-port promotion
		hasBrokenPort = false
		hasDegradedPort = false
		portVerdicts = portVerdicts[:0]
		for _, pc := range d.PortChecks {
			portTag := fmt.Sprintf("%d/%s", pc.ServicePort, pc.Protocol)
			if pc.ServicePort == 0 {
				portTag = "无端口"
			}
			switch pc.Status {
			case "broken":
				hasBrokenPort = true
				portVerdicts = append(portVerdicts, fmt.Sprintf("%s %s", portTag, pc.ShortOutcome))
			case "degraded":
				hasDegradedPort = true
				portVerdicts = append(portVerdicts, fmt.Sprintf("%s 降级（%s）", portTag, pc.FailureSummary))
			case "expected_closed":
				portVerdicts = append(portVerdicts, fmt.Sprintf("%s 默认关闭(兼容)", portTag))
			case "untested":
				if pc.FailureKind == "passive_skipped" {
					portVerdicts = append(portVerdicts, fmt.Sprintf("%s 后端就绪(未拨测)", portTag))
				} else {
					portVerdicts = append(portVerdicts, fmt.Sprintf("%s 未测", portTag))
				}
			case "healthy":
				portVerdicts = append(portVerdicts, fmt.Sprintf("%s 通（%d/%d）", portTag, pc.ReachableBackends, pc.TestedBackends))
			}
		}

		// Compute explicit port coverage & outcome summary (never hide port differences behind a single rollup status)
		d.PortSummary, d.StatusLabel, d.TotalPorts, d.TestedPorts, d.HealthyPorts, d.FailedPorts, d.DegradedPorts, d.UntestedPorts = BuildServicePortSummary(d.PortChecks)

		svcKey := d.Namespace + "/" + d.Name
		nowEval := time.Now()

		// Service-level rollup & 6-bucket mutually-exclusive HealthCategory
		switch {
		case allNoEndpoints || d.TotalBackends == 0:
			d.Status = "no-endpoints"
			d.HealthCategory = "no-endpoints"
			d.StatusLabel = "无后端"
			if d.PortSummary == "" {
				d.PortSummary = fmt.Sprintf("%d 个端口无后端", len(d.PortChecks))
			}
			d.Diagnosis = "Selector 未匹配到任何后端 Pod 或 EndpointSlice 为空"
			d.RecommendedAction = "inspect_empty_backends"
		case hasBrokenPort:
			d.Status = "broken"
			d.HealthCategory = "broken"
			d.RecommendedAction = "check_port_listening"
			for _, pc := range d.PortChecks {
				if pc.Status == "broken" {
					d.RecommendedAction = pc.RecommendedAction
					break
				}
			}
			if len(d.PortChecks) == 1 {
				d.Diagnosis = d.PortChecks[0].Diagnosis
			} else {
				d.Diagnosis = strings.Join(portVerdicts, "；")
			}
		case hasDegradedPort:
			d.Status = "degraded"
			d.HealthCategory = "degraded"
			d.RecommendedAction = "check_port_listening"
			if len(d.PortChecks) == 1 {
				d.Diagnosis = d.PortChecks[0].Diagnosis
			} else {
				d.Diagnosis = strings.Join(portVerdicts, "；")
			}
		case allUntested && !hasHealthyPort:
			d.Status = "healthy"
			d.HealthCategory = "passive_ready"
			d.RecommendedAction = "trace_normal"
			d.Diagnosis = strings.Join(portVerdicts, "；")
		case d.UntestedPorts > 0:
			d.Status = "healthy"
			d.HealthCategory = "partial_untested"
			d.RecommendedAction = "compare_policy_sources"
			d.Diagnosis = strings.Join(portVerdicts, "；")
		default:
			d.Status = "healthy"
			d.HealthCategory = "verified_healthy"
			d.RecommendedAction = "compare_policy_sources"
			if len(d.PortChecks) == 1 {
				d.Diagnosis = d.PortChecks[0].Diagnosis
			} else {
				d.Diagnosis = strings.Join(portVerdicts, "；")
			}
		}

		// Record or attach last active probe outcome so passive patrol never erases prior active failure memory
		if d.TestedPorts > 0 {
			rec := lastActiveSvcRecord{
				checkedAt: nowEval,
				status:    d.Status,
				summary:   formatLastActiveSummary(*d),
			}
			r.setLastActive(svcKey, rec)
		} else if prev, ok := r.getLastActive(svcKey); ok {
			ts := prev.checkedAt
			d.LastActiveCheckedAt = &ts
			d.LastActiveStatus = prev.status
			d.LastActiveSummary = prev.summary
		}

		sum.Services = append(sum.Services, *d)
	}

	recomputeServiceSummaryCounts(&sum)

	// Sort broken/degraded first, then passive_ready services that failed last active probe, then no-endpoints, then healthy
	svcSortRank := func(s model.ServiceHealthDetail) int {
		switch s.HealthCategory {
		case "broken":
			return 0
		case "degraded":
			return 1
		case "passive_ready":
			if s.LastActiveStatus == "broken" || s.LastActiveStatus == "degraded" {
				return 2
			}
			return 5
		case "no-endpoints":
			return 3
		case "partial_untested":
			return 4
		default:
			return 6
		}
	}
	sort.Slice(sum.Services, func(i, j int) bool {
		oi, oj := svcSortRank(sum.Services[i]), svcSortRank(sum.Services[j])
		if oi != oj {
			return oi < oj
		}
		return sum.Services[i].Namespace+"/"+sum.Services[i].Name < sum.Services[j].Namespace+"/"+sum.Services[j].Name
	})

	return sum
}

func recomputeServiceSummaryCounts(sum *model.ServiceBackendSummary) {
	sum.TotalServices = len(sum.Services)
	sum.HealthyServices = 0
	sum.VerifiedHealthyServices = 0
	sum.PartialUntestedServices = 0
	sum.PassiveReadyServices = 0
	sum.BrokenServices = 0
	sum.DegradedServices = 0
	sum.NoEndpointSvcs = 0
	for _, s := range sum.Services {
		switch s.HealthCategory {
		case "no-endpoints":
			sum.NoEndpointSvcs++
		case "broken":
			sum.BrokenServices++
		case "degraded":
			sum.DegradedServices++
		case "passive_ready":
			sum.HealthyServices++
			sum.PassiveReadyServices++
		case "partial_untested":
			sum.HealthyServices++
			sum.PartialUntestedServices++
		default:
			sum.HealthyServices++
			sum.VerifiedHealthyServices++
		}
	}
}

func (r *Runner) auditInfrastructure(nodes []*corev1.Node) model.InfraHealthSummary {
	infra := model.InfraHealthSummary{MTUConsistent: true}

	calicoPods := r.k8sStore.ListPods("calico-system")
	for _, p := range calicoPods {
		if strings.HasPrefix(p.Name, "calico-node-") {
			infra.CalicoNodesTotal++
			if p.Ready {
				infra.CalicoNodesReady++
			}
		}
	}
	if infra.CalicoNodesTotal > 0 {
		st := "pass"
		if infra.CalicoNodesReady < infra.CalicoNodesTotal {
			st = "fail"
		}
		infra.Checks = append(infra.Checks, model.InfraCheckItem{
			Category: "Calico",
			Name:     "calico-node DaemonSet",
			Status:   st,
			Detail:   fmt.Sprintf("%d/%d calico-node pods Ready", infra.CalicoNodesReady, infra.CalicoNodesTotal),
		})
	}

	snaps := r.flows.ListNodeSnapshots()
	mtus := make(map[int]bool)
	for _, sn := range snaps {
		if sn.NICMTU > 0 {
			mtus[sn.NICMTU] = true
		}
		for _, bp := range sn.BGPProtocols {
			if strings.EqualFold(bp.Proto, "BGP") {
				infra.BGPTotal++
				if strings.Contains(strings.ToLower(bp.Info), "established") || strings.EqualFold(bp.State, "up") {
					infra.BGPEstablished++
				}
			}
		}
	}
	if infra.BGPTotal > 0 {
		st := "pass"
		if infra.BGPEstablished < infra.BGPTotal {
			st = "fail"
		}
		infra.Checks = append(infra.Checks, model.InfraCheckItem{
			Category: "BGP",
			Name:     "BIRD BGP Peer Sessions",
			Status:   st,
			Detail:   fmt.Sprintf("%d/%d BGP sessions Established", infra.BGPEstablished, infra.BGPTotal),
		})
	}
	if len(mtus) > 1 {
		infra.MTUConsistent = false
		infra.Checks = append(infra.Checks, model.InfraCheckItem{
			Category: "MTU",
			Name:     "Node Primary NIC MTU Consistency",
			Status:   "warn",
			Detail:   fmt.Sprintf("Detected inconsistent node NIC MTUs across cluster (%d distinct values)", len(mtus)),
		})
	} else {
		infra.Checks = append(infra.Checks, model.InfraCheckItem{
			Category: "MTU",
			Name:     "Node Primary NIC MTU Consistency",
			Status:   "pass",
			Detail:   "All reporting nodes share consistent primary NIC MTU",
		})
	}

	ipam := r.k8sStore.GetIPAMSnapshot()
	for _, p := range ipam.Pools {
		if p.UtilizationPercent > infra.MaxPoolUsagePct {
			infra.MaxPoolUsagePct = p.UtilizationPercent
		}
		infra.OrphanIPCount += p.OrphanIPs
		infra.BorrowedIPCount += p.BorrowedIPs
	}
	poolSt := "pass"
	if infra.MaxPoolUsagePct >= 90 {
		poolSt = "fail"
	} else if infra.MaxPoolUsagePct >= 75 {
		poolSt = "warn"
	}
	infra.Checks = append(infra.Checks, model.InfraCheckItem{
		Category: "IPAM",
		Name:     "IPPool Capacity & Utilization",
		Status:   poolSt,
		Detail:   fmt.Sprintf("Peak pool utilization %.2f%%, Borrowed IPs: %d, Orphan IPs: %d", infra.MaxPoolUsagePct, infra.BorrowedIPCount, infra.OrphanIPCount),
	})

	onlineAgents := 0
	ebpfCnt := 0
	for _, n := range nodes {
		if sn, ok := snaps[n.Name]; ok && time.Since(sn.LastHeartbeat) < 30*time.Second {
			onlineAgents++
			if sn.Engine == model.TelemetryEBPF {
				ebpfCnt++
			}
		}
	}
	agSt := "pass"
	if onlineAgents < len(nodes) {
		agSt = "warn"
	}
	infra.Checks = append(infra.Checks, model.InfraCheckItem{
		Category: "Telemetry",
		Name:     "Diagnostic Agent Coverage",
		Status:   agSt,
		Detail:   fmt.Sprintf("%d/%d nodes reporting (%d eBPF, %d Legacy)", onlineAgents, len(nodes), ebpfCnt, onlineAgents-ebpfCnt),
	})

	return infra
}

func buildSummaryHeadline(nodeCount int, mesh model.PodMeshHealth, svc model.ServiceBackendSummary) model.HealthSummaryHeadline {
	crossOK := mesh.CrossNodeTotal == 0 || mesh.CrossNodeFailed == 0
	meshPart := ""
	if mesh.CrossNodeTotal > 0 {
		if crossOK {
			meshPart = fmt.Sprintf("%d 个节点的跨节点探针双向连通", nodeCount)
		} else {
			meshPart = fmt.Sprintf("%d 个节点的跨节点探针存在异常（%d/%d 可达）", nodeCount, mesh.CrossNodeHealthy, mesh.CrossNodeTotal)
		}
	} else {
		meshPart = fmt.Sprintf("%d 个节点探针在线", nodeCount)
	}

	var buckets []string
	buckets = append(buckets, fmt.Sprintf("%d 个端口全通", svc.VerifiedHealthyServices))
	if svc.PartialUntestedServices > 0 {
		buckets = append(buckets, fmt.Sprintf("%d 个部分未测", svc.PartialUntestedServices))
	}
	if svc.BrokenServices > 0 {
		buckets = append(buckets, fmt.Sprintf("%d 个探测失败", svc.BrokenServices))
	}
	if svc.DegradedServices > 0 {
		buckets = append(buckets, fmt.Sprintf("%d 个降级", svc.DegradedServices))
	}
	if svc.PassiveReadyServices > 0 {
		buckets = append(buckets, fmt.Sprintf("%d 个仅确认后端就绪", svc.PassiveReadyServices))
	}
	if svc.NoEndpointSvcs > 0 {
		buckets = append(buckets, fmt.Sprintf("%d 个无后端", svc.NoEndpointSvcs))
	}
	svcPart := fmt.Sprintf("%d 个服务：%s", svc.TotalServices, strings.Join(buckets, "，"))

	return model.HealthSummaryHeadline{
		NodeCount:               nodeCount,
		CrossNodeHealthy:        mesh.CrossNodeHealthy,
		CrossNodeTotal:          mesh.CrossNodeTotal,
		CrossNodeConnected:      crossOK,
		TotalServices:           svc.TotalServices,
		VerifiedHealthyServices: svc.VerifiedHealthyServices,
		PartialUntestedServices: svc.PartialUntestedServices,
		PassiveReadyServices:    svc.PassiveReadyServices,
		BrokenServices:          svc.BrokenServices,
		DegradedServices:        svc.DegradedServices,
		NoEndpointServices:      svc.NoEndpointSvcs,
		NeedsAttention:          !crossOK || svc.BrokenServices > 0 || svc.DegradedServices > 0,
		HeadlineText:            meshPart + "。" + svcPart + "。",
	}
}

func computeOverallScoreAndStatus(mesh model.PodMeshHealth, pn model.PodNodeHealth, ps model.PodServiceHealth, svc model.ServiceBackendSummary, infra model.InfraHealthSummary) (int, string) {
	score := 100.0
	if mesh.CrossNodeTotal > 0 && mesh.CrossNodeFailed > 0 {
		score -= 35.0 * float64(mesh.CrossNodeFailed) / float64(mesh.CrossNodeTotal)
	} else if mesh.TotalPairs > 0 && mesh.FailedPairs > 0 {
		score -= 35.0 * float64(mesh.FailedPairs) / float64(mesh.TotalPairs)
	}
	if pn.TotalChecks > 0 && pn.HealthyChecks < pn.TotalChecks {
		score -= 20.0 * float64(pn.TotalChecks-pn.HealthyChecks) / float64(pn.TotalChecks)
	}
	if ps.TotalChecks > 0 && ps.HealthyChecks < ps.TotalChecks {
		score -= 20.0 * float64(ps.TotalChecks-ps.HealthyChecks) / float64(ps.TotalChecks)
	}
	// Meaningful per-Service deductions so broken/degraded Services never hide behind "100 / healthy"
	brokenPen := float64(svc.BrokenServices) * 6.0
	if brokenPen > 18.0 {
		brokenPen = 18.0
	}
	degradedPen := float64(svc.DegradedServices) * 3.0
	if degradedPen > 9.0 {
		degradedPen = 9.0
	}
	score -= (brokenPen + degradedPen)

	for _, c := range infra.Checks {
		if c.Status == "fail" {
			score -= 10
		} else if c.Status == "warn" {
			score -= 3
		}
	}
	if score < 0 {
		score = 0
	}
	intScore := int(math.Round(score))

	// Enforce hard status & score ceiling whenever real probe failures exist
	if svc.BrokenServices > 0 && intScore > 89 {
		intScore = 89
	}

	status := "healthy"
	if intScore < 70 || mesh.CrossNodeFailed > 0 {
		status = "critical"
	} else if intScore < 90 || svc.BrokenServices > 0 || svc.DegradedServices > 0 {
		status = "degraded"
	}
	return intScore, status
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func shortFailureOutcome(kind string) string {
	switch kind {
	case "connection_refused":
		return "拒绝"
	case "timeout":
		return "超时"
	case "no_route":
		return "不可达"
	default:
		return "失败"
	}
}

// BuildServicePortSummary computes a concise human-readable port outcome & coverage summary
// (e.g. "3 个端口：1 通、2 拒绝" or "2 个 TCP 端口通过，1 个 UDP 端口未测") and accurate status label.
func BuildServicePortSummary(portChecks []model.ServicePortHealth) (summary, statusLabel string, total, tested, healthy, failed, degraded, untested int) {
	total = len(portChecks)
	if total == 0 {
		return "未声明端口", "无后端", 0, 0, 0, 0, 0, 0
	}

	var refused, timedOut, otherFail, noEp, expectedClosed int
	var healthyTCP, untestedUDP, passiveReady, untestedOther int
	for _, pc := range portChecks {
		proto := strings.ToUpper(pc.Protocol)
		switch pc.Status {
		case "healthy":
			tested++
			healthy++
			if proto == "TCP" {
				healthyTCP++
			}
		case "expected_closed":
			tested++
			expectedClosed++
		case "broken":
			tested++
			failed++
			switch pc.FailureKind {
			case "connection_refused":
				refused++
			case "timeout":
				timedOut++
			default:
				otherFail++
			}
		case "degraded":
			tested++
			degraded++
		case "no-endpoints":
			noEp++
			untested++
		default: // untested
			untested++
			if proto == "UDP" {
				untestedUDP++
			} else if pc.FailureKind == "passive_skipped" {
				passiveReady++
			} else {
				untestedOther++
			}
		}
	}

	if noEp == total {
		return fmt.Sprintf("%d 个端口无后端", total), "无后端", total, tested, healthy, failed, degraded, untested
	}

	// Healthy core port(s) + expected-closed K8s compatibility port(s) (e.g. kube-system/kubelet: 10250 OK, 10255/4194 closed)
	if failed == 0 && degraded == 0 && expectedClosed > 0 && healthy > 0 {
		parts := []string{
			fmt.Sprintf("%d 个核心端口通过", healthy),
			fmt.Sprintf("%d 个历史兼容端口默认关闭", expectedClosed),
		}
		if untestedUDP > 0 {
			parts = append(parts, fmt.Sprintf("%d 个 UDP 端口未测", untestedUDP))
		}
		if untestedOther > 0 {
			parts = append(parts, fmt.Sprintf("%d 个端口未测", untestedOther))
		}
		return strings.Join(parts, "，"), "主端口正常", total, tested, healthy, failed, degraded, untested
	}

	// Pure healthy + untested coverage case (e.g. kube-dns: 2 TCP ok, 1 UDP untested, or passive-ready business Service)
	if failed == 0 && degraded == 0 && untested > 0 {
		var parts []string
		if healthy > 0 {
			if healthyTCP == healthy {
				parts = append(parts, fmt.Sprintf("%d 个 TCP 端口通过", healthy))
			} else {
				parts = append(parts, fmt.Sprintf("%d 个端口通过", healthy))
			}
		}
		if passiveReady > 0 {
			parts = append(parts, fmt.Sprintf("本轮后端 Ready（%d 个端口未拨测）", passiveReady))
		}
		if untestedUDP > 0 {
			parts = append(parts, fmt.Sprintf("%d 个 UDP 端口未测", untestedUDP))
		}
		if untestedOther > 0 {
			parts = append(parts, fmt.Sprintf("%d 个端口未测", untestedOther))
		}
		if noEp > 0 {
			parts = append(parts, fmt.Sprintf("%d 个无后端", noEp))
		}
		lbl := "部分未测"
		if healthy == 0 {
			if passiveReady > 0 && untestedOther == 0 {
				lbl = "仅后端就绪"
			} else {
				lbl = "未测"
			}
		}
		return strings.Join(parts, "，"), lbl, total, tested, healthy, failed, degraded, untested
	}

	// All tested and healthy
	if failed == 0 && degraded == 0 && untested == 0 {
		if total == 1 && healthyTCP == 1 {
			return "1 个 TCP 端口通过", "全部通过", total, tested, healthy, failed, degraded, untested
		}
		return fmt.Sprintf("%d 个端口全部通过", total), "全部通过", total, tested, healthy, failed, degraded, untested
	}

	// Mixed or failed/degraded ports: show exact counts (e.g. "3 个端口：1 通、2 拒绝")
	var items []string
	if healthy > 0 {
		items = append(items, fmt.Sprintf("%d 通", healthy))
	}
	if degraded > 0 {
		items = append(items, fmt.Sprintf("%d 降级", degraded))
	}
	if refused > 0 {
		items = append(items, fmt.Sprintf("%d 拒绝", refused))
	}
	if timedOut > 0 {
		items = append(items, fmt.Sprintf("%d 超时", timedOut))
	}
	if otherFail > 0 {
		items = append(items, fmt.Sprintf("%d 失败", otherFail))
	}
	if untested > 0 {
		items = append(items, fmt.Sprintf("%d 未测", untested))
	}

	if failed > 0 && healthy > 0 {
		statusLabel = "部分端口异常"
	} else if failed > 0 {
		statusLabel = "全部端口失败"
	} else {
		statusLabel = "降级"
	}
	return fmt.Sprintf("%d 个端口：%s", total, strings.Join(items, "、")), statusLabel, total, tested, healthy, failed, degraded, untested
}
