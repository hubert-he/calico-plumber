package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"calico-netdiag/pkg/k8s"
	"calico-netdiag/pkg/model"
	"calico-netdiag/pkg/server/agentclient"
	"calico-netdiag/pkg/server/audit"
	"calico-netdiag/pkg/server/bundle"
	"calico-netdiag/pkg/server/flowstore"
	"calico-netdiag/pkg/server/healthcheck"
	"calico-netdiag/pkg/server/incident"
	"calico-netdiag/pkg/server/traceflow"

	"github.com/gorilla/websocket"
)

// Router serves all REST, WebSocket, internal Agent ingestion, Hugo docs, and SPA Web UI routes.
type Router struct {
	namespace  string
	authToken  string
	k8sStore   *k8s.Store
	flows      *flowstore.Store
	agents     *agentclient.Client
	tracer     *traceflow.Orchestrator
	health     *healthcheck.Runner
	auditor    *audit.Auditor
	incidents  *incident.Store
	staticFS   fs.FS
	docsFS     fs.FS
	upgrader   websocket.Upgrader
}

// NewRouter constructs the HTTP router.
func NewRouter(
	namespace string,
	k8sStore *k8s.Store,
	flows *flowstore.Store,
	agents *agentclient.Client,
	tracer *traceflow.Orchestrator,
	health *healthcheck.Runner,
	staticFS fs.FS,
	docsFS fs.FS,
) http.Handler {
	incStore := incident.NewStore(namespace, k8sStore, flows, agents)
	if health != nil {
		health.SetOnReport(incStore.IngestHealthReport)
	}

	r := &Router{
		namespace: namespace,
		authToken: strings.TrimSpace(os.Getenv("AGENT_AUTH_TOKEN")),
		k8sStore:  k8sStore,
		flows:     flows,
		agents:    agents,
		tracer:    tracer,
		health:    health,
		auditor:   audit.NewAuditor(k8sStore, flows, agents),
		incidents: incStore,
		staticFS:  staticFS,
		docsFS:    docsFS,
		upgrader: websocket.Upgrader{
			CheckOrigin: isAllowedWSOrigin,
		},
	}

	mux := http.NewServeMux()
	// Internal agent ingestion & Prometheus metrics
	mux.HandleFunc("/api/internal/agent/report", r.handleAgentReport)
	mux.HandleFunc("/metrics", r.handleMetrics)

	// Public REST API v1
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("/api/v1/overview", r.handleOverview)
	mux.HandleFunc("/api/v1/namespaces", r.handleNamespaces)
	mux.HandleFunc("/api/v1/ipam", r.handleIPAM)
	mux.HandleFunc("/api/v1/search", r.handleSearch)
	mux.HandleFunc("/api/v1/pods", r.handleListPods)
	mux.HandleFunc("/api/v1/pods/detail", r.handlePodDetail)
	mux.HandleFunc("/api/v1/services", r.handleListServices)
	mux.HandleFunc("/api/v1/topology", r.handleTopology)
	mux.HandleFunc("/api/v1/flows", r.handleFlows)
	mux.HandleFunc("/api/v1/traceflow", r.handleTraceFlow)
	mux.HandleFunc("/api/v1/traceflow/history", r.handleTraceFlowHistory)
	mux.HandleFunc("/api/v1/diag/tcp-handshake", r.handleTCPHandshake)
	mux.HandleFunc("/api/v1/diag/http-probe", r.handleHTTPProbe)
	mux.HandleFunc("/api/v1/diag/pmtud", r.handlePMTUD)
	mux.HandleFunc("/api/v1/diag/service-inspect", r.handleServiceInspect)
	mux.HandleFunc("/api/v1/diag/compare-sources", r.handleCompareSources)
	mux.HandleFunc("/api/v1/diag/tcpdump/ws", r.handleTCPDumpWS)
	mux.HandleFunc("/api/v1/diag/pcap", r.handlePcapDownload)
	mux.HandleFunc("/api/v1/health", r.handleHealth)
	mux.HandleFunc("/api/v1/health/run", r.handleHealthRun)
	mux.HandleFunc("/api/v1/health/recheck-service", r.handleHealthRecheckService)
	mux.HandleFunc("/api/v1/incidents", r.handleIncidents)
	mux.HandleFunc("/api/v1/incidents/retest", r.handleIncidentRetest)
	mux.HandleFunc("/api/v1/audit/kernel", r.handleKernelAudit)
	mux.HandleFunc("/api/v1/audit/routes", r.handleRouteAudit)
	mux.HandleFunc("/api/v1/bundle/export", r.handleBundleExport)

	// Embedded Hugo Documentation Site (/docs/)
	mux.HandleFunc("/docs", func(w http.ResponseWriter, req *http.Request) {
		http.Redirect(w, req, "/docs/", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/docs/", r.handleDocs)

	// Embedded React SPA
	mux.HandleFunc("/", r.handleSPA)

	return withCORS(mux)
}

func (r *Router) handleAgentReport(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.authToken != "" {
		got := strings.TrimSpace(req.Header.Get("X-Calico-Plumber-Token"))
		if subtle.ConstantTimeCompare([]byte(got), []byte(r.authToken)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized agent report"})
			return
		}
	}
	var batch model.AgentFlowBatch
	if err := json.NewDecoder(req.Body).Decode(&batch); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	r.flows.Ingest(batch)
	writeJSON(w, http.StatusOK, map[string]string{"status": "accepted"})
}

func (r *Router) handleOverview(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, r.buildOverview())
}

func (r *Router) buildOverview() model.ClusterNetworkOverview {
	k8sVer, inst, felix, bgpCfg, rawPeers, kpMode, clusterCIDR, podCnt, svcCnt, nsCnt, polCnt := r.k8sStore.GetClusterMetadata()
	ipam := r.k8sStore.GetIPAMSnapshot()
	snaps := r.flows.ListNodeSnapshots()
	nodes := r.k8sStore.ListNodes()
	allPods := r.k8sStore.ListPods("")
	probePods := r.k8sStore.ListComponentPods(r.namespace, "app.kubernetes.io/component", "probe")

	probeIPByNode := make(map[string]string)
	for _, p := range probePods {
		if p.Spec.NodeName != "" && p.Status.PodIP != "" {
			probeIPByNode[p.Spec.NodeName] = p.Status.PodIP
		}
	}
	podCntByNode := make(map[string]int)
	for _, p := range allPods {
		if p.NodeName != "" {
			podCntByNode[p.NodeName]++
		}
	}
	blockCntByNode := make(map[string]int)
	allocByNode := make(map[string]int)
	for _, b := range ipam.Blocks {
		if b.AffinityNode != "" {
			blockCntByNode[b.AffinityNode]++
			allocByNode[b.AffinityNode] += b.AllocatedSlots
		}
	}

	nodeIPToName := make(map[string]string)
	for _, n := range nodes {
		if ip := k8s.NodeInternalIP(n); ip != "" {
			nodeIPToName[ip] = n.Name
		}
	}

	var nodeStatuses []model.NodeNetworkStatus
	var bgpPeersOut []model.BGPPeerSummary
	detectedKP := kpMode

	for _, n := range nodes {
		ns := model.NodeNetworkStatus{
			Name:             n.Name,
			Roles:            k8s.NodeRoles(n),
			Ready:            k8s.IsNodeReady(n),
			InternalIP:       k8s.NodeInternalIP(n),
			OSImage:          n.Status.NodeInfo.OSImage,
			KernelVersion:    n.Status.NodeInfo.KernelVersion,
			ContainerRuntime: n.Status.NodeInfo.ContainerRuntimeVersion,
			Architecture:     n.Status.NodeInfo.Architecture,
			PodCIDR:          n.Spec.PodCIDR,
			IPIPTunnelIP:     n.Annotations["projectcalico.org/IPv4IPIPTunnelAddr"],
			VXLANTunnelIP:    n.Annotations["projectcalico.org/IPv4VXLANTunnelAddr"],
			VXLANTunnelMAC:   n.Annotations["projectcalico.org/IPv4VXLANTunnelMACAddr"],
			PodCount:         podCntByNode[n.Name],
			BlockCount:       blockCntByNode[n.Name],
			AllocatedIPs:     allocByNode[n.Name],
			ProbePodIP:       probeIPByNode[n.Name],
			KubeProxyMode:    kpMode,
			TelemetryEngine:  model.TelemetryConntrack,
		}
		if sn, ok := snaps[n.Name]; ok {
			ns.AgentReady = time.Since(sn.LastHeartbeat) < 30*time.Second
			ns.AgentPodIP = sn.AgentPodIP
			ns.KubeProxyMode = sn.KubeProxyMode
			if detectedKP == model.KubeProxyUnknown || detectedKP == "" {
				detectedKP = sn.KubeProxyMode
			}
			ns.TelemetryEngine = sn.Engine
			ns.TelemetryReason = sn.EngineReason
			ns.BTFAvailable = sn.BTFAvailable
			ns.ConntrackAcct = sn.ConntrackAcct
			ns.PrimaryNIC = sn.PrimaryNIC
			ns.NICMTU = sn.NICMTU
			ns.TunnelInterfaces = sn.TunnelIfaces
			ns.BGPProtocols = sn.BGPProtocols
			ns.ActiveFlowsCount = sn.ActiveFlows
			ns.LastHeartbeat = sn.LastHeartbeat

			for _, bp := range sn.BGPProtocols {
				if !strings.EqualFold(bp.Proto, "BGP") {
					continue
				}
				scope := "Global"
				if strings.HasPrefix(bp.Name, "Mesh_") {
					scope = "Mesh"
				} else if strings.HasPrefix(bp.Name, "Node_") {
					scope = "Node"
				}
				state := bp.Info
				if state == "" {
					state = bp.State
				}
				peerASN := bgpCfg.ASNumber
				if bp.PeerASN > 0 {
					peerASN = bp.PeerASN
				}
				bgpPeersOut = append(bgpPeersOut, model.BGPPeerSummary{
					Name:           bp.Name,
					SourceNode:     n.Name,
					PeerIP:         bp.PeerIP,
					PeerNode:       nodeIPToName[bp.PeerIP],
					ASNumber:       peerASN,
					Scope:          scope,
					State:          state,
					Since:          bp.Since,
					RouteCount:     bp.ImportedRoutes,
					ImportedRoutes: bp.ImportedRoutes,
					ExportedRoutes: bp.ExportedRoutes,
					LastError:      bp.LastError,
				})
			}
		}
		nodeStatuses = append(nodeStatuses, ns)
	}

	// Include configured external BGPPeer CRDs if not already listed
	for _, rp := range rawPeers {
		bgpPeersOut = append(bgpPeersOut, model.BGPPeerSummary{
			Name:       rp.Name,
			SourceNode: rp.Node,
			PeerIP:     rp.PeerIP,
			ASNumber:   rp.ASNumber,
			Scope:      "CRD Peer",
			State:      "Configured",
		})
	}

	linuxDP := inst.LinuxDataplane
	if felix.BPFEnabled {
		linuxDP = "eBPF"
	} else if strings.EqualFold(felix.NFTablesMode, "Enabled") {
		linuxDP = "NFTables"
	}

	// Derive Service CIDR hint from kubernetes service IP if available
	svcCIDR := ""
	if svc, _, ok := r.k8sStore.GetService("default", "kubernetes"); ok && svc.Spec.ClusterIP != "" {
		parts := strings.Split(svc.Spec.ClusterIP, ".")
		if len(parts) == 4 {
			svcCIDR = fmt.Sprintf("%s.%s.0.0/16 (approx, API=%s)", parts[0], parts[1], svc.Spec.ClusterIP)
		}
	}

	overview := model.ClusterNetworkOverview{
		UpdatedAt:        time.Now(),
		K8sVersion:       k8sVer,
		CalicoVersion:    inst.Version,
		CalicoVariant:    inst.Variant,
		PrimaryEncapMode: r.k8sStore.PrimaryEncapMode(),
		LinuxDataplane:   linuxDP,
		BGPEnabled:       inst.BGPEnabled,
		BGPASNumber:      bgpCfg.ASNumber,
		NodeToNodeMesh:   bgpCfg.NodeToNodeMesh,
		KubeProxyMode:    detectedKP,
		ClusterCIDR:      clusterCIDR,
		ServiceCIDR:      svcCIDR,
		MTU:              inst.MTU,
		VXLANVNI:         felix.VXLANVNI,
		VXLANPort:        felix.VXLANPort,
		PodCount:         podCnt,
		ServiceCount:     svcCnt,
		NamespaceCount:   nsCnt,
		NetworkPolicyCnt: polCnt,
		IPPools:          ipam.Pools,
		Nodes:            nodeStatuses,
		BGPPeers:         bgpPeersOut,
		GlobalTraffic:    r.flows.GlobalTrafficSummary(),
	}
	return overview
}

func (r *Router) handleNamespaces(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"namespaces": r.k8sStore.GetNamespaces(),
	})
}

func (r *Router) handleIPAM(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, r.k8sStore.GetIPAMSnapshot())
}

func (r *Router) handleSearch(w http.ResponseWriter, req *http.Request) {
	q := req.URL.Query().Get("q")
	ns := req.URL.Query().Get("namespace")
	kind := req.URL.Query().Get("kind")
	limit, _ := strconv.Atoi(req.URL.Query().Get("limit"))
	items := r.k8sStore.Search(q, ns, kind, limit)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"query":   q,
		"total":   len(items),
		"results": items,
	})
}

func (r *Router) handleListPods(w http.ResponseWriter, req *http.Request) {
	ns := req.URL.Query().Get("namespace")
	pods := r.k8sStore.ListPods(ns)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"total": len(pods),
		"pods":  pods,
	})
}

func (r *Router) handleListServices(w http.ResponseWriter, req *http.Request) {
	nsFilter := req.URL.Query().Get("namespace")
	svcs, _ := r.k8sStore.ListAllServices()
	type svcBrief struct {
		Namespace string   `json:"namespace"`
		Name      string   `json:"name"`
		Type      string   `json:"type"`
		ClusterIP string   `json:"clusterIP"`
		Ports     []int32  `json:"ports"`
		PortDesc  []string `json:"portDesc"`
	}
	out := make([]svcBrief, 0, len(svcs))
	for _, s := range svcs {
		if nsFilter != "" && s.Namespace != nsFilter {
			continue
		}
		var ps []int32
		var pd []string
		for _, p := range s.Spec.Ports {
			ps = append(ps, p.Port)
			pd = append(pd, fmt.Sprintf("%d/%s", p.Port, p.Protocol))
		}
		out = append(out, svcBrief{
			Namespace: s.Namespace,
			Name:      s.Name,
			Type:      string(s.Spec.Type),
			ClusterIP: s.Spec.ClusterIP,
			Ports:     ps,
			PortDesc:  pd,
		})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"services": out})
}

func (r *Router) handlePodDetail(w http.ResponseWriter, req *http.Request) {
	ns := req.URL.Query().Get("namespace")
	name := req.URL.Query().Get("name")
	detail, ok := r.buildPodDetail(req.Context(), ns, name)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": fmt.Sprintf("pod %s/%s not found", ns, name)})
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (r *Router) buildPodDetail(ctx context.Context, ns, name string) (*model.PodNetworkDetail, bool) {
	pod, brief, ok := r.k8sStore.GetPod(ns, name)
	if !ok {
		return nil, false
	}

	svcRefs, pols := r.k8sStore.GetPodServicesAndPolicies(ns, name)
	containers := make([]string, 0, len(pod.Spec.Containers))
	for _, c := range pod.Spec.Containers {
		containers = append(containers, c.Name)
	}
	encap := r.k8sStore.PrimaryEncapMode()
	if meta, ok := r.k8sStore.GetIPMeta(brief.IP); ok {
		encap = meta.EncapMode
	}

	detail := model.PodNetworkDetail{
		Pod:             brief,
		UID:             string(pod.UID),
		CreatedAt:       pod.CreationTimestamp.Time,
		Labels:          pod.Labels,
		Containers:      containers,
		EncapMode:       encap,
		Services:        svcRefs,
		NetworkPolicies: pols,
	}

	if brief.NodeName != "" {
		dp, err := r.agents.GetPodDataplane(ctx, brief.NodeName, string(pod.UID), brief.IP)
		if err != nil {
			detail.DataplaneError = err.Error()
		} else {
			detail.HostVeth = dp.HostVeth
			detail.PodIface = dp.PodIface
			detail.PodMAC = dp.PodMAC
			detail.PodMTU = dp.PodMTU
			detail.PodRoutes = dp.PodRoutes
			detail.HostRouteToPod = dp.HostRouteToPod
			if dp.Error != "" {
				detail.DataplaneError = dp.Error
			}
		}
	}

	return &detail, true
}

func (r *Router) handleTopology(w http.ResponseWriter, req *http.Request) {
	q := req.URL.Query()
	gran := q.Get("granularity")
	win, _ := strconv.Atoi(q.Get("window"))
	nsRaw := q.Get("namespaces")
	var nsList []string
	if nsRaw != "" {
		nsList = strings.Split(nsRaw, ",")
	}
	graph := r.flows.BuildTopology(gran, win, nsList, q.Get("search"), q.Get("protocol"))
	writeJSON(w, http.StatusOK, graph)
}

func (r *Router) handleFlows(w http.ResponseWriter, req *http.Request) {
	q := req.URL.Query()
	win, _ := strconv.Atoi(q.Get("window"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	flows := r.flows.QueryFlows(win, q.Get("namespace"), q.Get("search"), q.Get("protocol"), limit)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"total": len(flows),
		"flows": flows,
	})
}

func (r *Router) handleTraceFlow(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var treq model.TraceFlowRequest
	if err := json.NewDecoder(req.Body).Decode(&treq); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	res, err := r.tracer.Run(req.Context(), treq)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (r *Router) handleTraceFlowHistory(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"history": r.tracer.History(),
	})
}

func (r *Router) handleTCPHandshake(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var hreq model.TCPHandshakeRequest
	if err := json.NewDecoder(req.Body).Decode(&hreq); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	pod, brief, ok := r.k8sStore.GetPod(hreq.SrcNamespace, hreq.SrcPod)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": fmt.Sprintf("pod %s/%s not found", hreq.SrcNamespace, hreq.SrcPod)})
		return
	}
	res, err := r.agents.RunTCPHandshake(req.Context(), brief.NodeName, string(pod.UID), brief.IP, brief.Namespace+"/"+brief.Name, hreq)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (r *Router) handleHTTPProbe(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var preq model.HTTPProbeRequest
	if err := json.NewDecoder(req.Body).Decode(&preq); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	pod, brief, ok := r.k8sStore.GetPod(preq.SrcNamespace, preq.SrcPod)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": fmt.Sprintf("pod %s/%s not found", preq.SrcNamespace, preq.SrcPod)})
		return
	}
	res, err := r.agents.RunHTTPProbe(req.Context(), brief.NodeName, string(pod.UID), brief.IP, brief.Namespace+"/"+brief.Name, preq)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func isTCPDumpDisabledEnv() bool {
	for _, k := range []string{"DISABLE_TCPDUMP", "DIAG_LITE_MODE"} {
		v := strings.ToLower(strings.TrimSpace(os.Getenv(k)))
		if v == "1" || v == "true" || v == "yes" {
			return true
		}
	}
	return false
}

func (r *Router) handleTCPDumpWS(w http.ResponseWriter, req *http.Request) {
	conn, err := r.upgrader.Upgrade(w, req, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	if isTCPDumpDisabledEnv() {
		_ = conn.WriteJSON(model.TCPDumpControlMessage{
			Type:    "error",
			Message: "当前集群已开启安全只读模式（DISABLE_TCPDUMP=true），在线抓包已禁用",
		})
		return
	}

	var dreq model.TCPDumpRequest
	if err := conn.ReadJSON(&dreq); err != nil {
		_ = conn.WriteJSON(model.TCPDumpControlMessage{Type: "error", Message: "invalid tcpdump request: " + err.Error()})
		return
	}

	nodeName := dreq.NodeName
	podUID := ""
	podIP := ""
	if dreq.Namespace != "" && dreq.PodName != "" {
		pod, brief, ok := r.k8sStore.GetPod(dreq.Namespace, dreq.PodName)
		if !ok {
			_ = conn.WriteJSON(model.TCPDumpControlMessage{Type: "error", Message: fmt.Sprintf("pod %s/%s not found", dreq.Namespace, dreq.PodName)})
			return
		}
		nodeName = brief.NodeName
		podUID = string(pod.UID)
		podIP = brief.IP
	}
	if nodeName == "" {
		_ = conn.WriteJSON(model.TCPDumpControlMessage{Type: "error", Message: "node or pod must be specified"})
		return
	}

	if err := r.agents.ProxyTCPDumpWS(conn, nodeName, podUID, podIP, dreq); err != nil {
		_ = conn.WriteJSON(model.TCPDumpControlMessage{Type: "error", Message: err.Error()})
	}
}

func (r *Router) handlePcapDownload(w http.ResponseWriter, req *http.Request) {
	if isTCPDumpDisabledEnv() {
		http.Error(w, "packet capture disabled in read-only mode", http.StatusForbidden)
		return
	}
	nodeName := req.URL.Query().Get("node")
	captureID := req.URL.Query().Get("id")
	if nodeName == "" || captureID == "" {
		http.Error(w, "missing node or id query param", http.StatusBadRequest)
		return
	}
	if err := r.agents.ProxyPcapDownload(w, req, nodeName, captureID); err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
	}
}

func (r *Router) handleHealth(w http.ResponseWriter, req *http.Request) {
	rep, err := r.health.Latest(req.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (r *Router) handleHealthRun(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	mode := strings.TrimSpace(req.URL.Query().Get("mode"))
	if mode == "" {
		mode = "full"
	}
	rep, err := r.health.RunWithMode(req.Context(), mode)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (r *Router) handleHealthRecheckService(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		Namespace  string `json:"namespace"`
		Name       string `json:"name"`
		SourceNode string `json:"sourceNode,omitempty"`
	}
	_ = json.NewDecoder(req.Body).Decode(&body)
	if body.Namespace == "" {
		body.Namespace = strings.TrimSpace(req.URL.Query().Get("namespace"))
	}
	if body.Name == "" {
		body.Name = strings.TrimSpace(req.URL.Query().Get("name"))
	}
	if body.SourceNode == "" {
		body.SourceNode = strings.TrimSpace(req.URL.Query().Get("sourceNode"))
	}
	if body.Namespace == "" || body.Name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "namespace and name are required"})
		return
	}
	rep, err := r.health.RecheckService(req.Context(), body.Namespace, body.Name, body.SourceNode)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (r *Router) handleKernelAudit(w http.ResponseWriter, req *http.Request) {
	rep := r.auditor.RunKernelAudit(req.Context())
	writeJSON(w, http.StatusOK, rep)
}

func (r *Router) handleRouteAudit(w http.ResponseWriter, req *http.Request) {
	rep := r.auditor.RunRouteAudit(req.Context())
	writeJSON(w, http.StatusOK, rep)
}

func (r *Router) handlePMTUD(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var preq model.PMTUDProbeRequest
	if err := json.NewDecoder(req.Body).Decode(&preq); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if strings.TrimSpace(preq.TargetIP) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "targetIP is required"})
		return
	}
	pod, brief, ok := r.k8sStore.GetPod(preq.SrcNamespace, preq.SrcPod)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": fmt.Sprintf("pod %s/%s not found", preq.SrcNamespace, preq.SrcPod)})
		return
	}
	res, err := r.agents.RunPMTUD(req.Context(), brief.NodeName, string(pod.UID), brief.IP, brief.Namespace+"/"+brief.Name, preq)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (r *Router) handleBundleExport(w http.ResponseWriter, req *http.Request) {
	ctx := req.Context()
	traceID := strings.TrimSpace(req.URL.Query().Get("traceId"))
	podParam := strings.TrimSpace(req.URL.Query().Get("pod"))

	var (
		wg          sync.WaitGroup
		kernelAudit *model.ClusterKernelAuditReport
		routeAudit  *model.ClusterRouteAuditReport
		healthRep   *model.GlobalHealthReport
		focusPod    *model.PodNetworkDetail
	)

	wg.Add(3)
	go func() {
		defer wg.Done()
		kernelAudit = r.auditor.RunKernelAudit(ctx)
	}()
	go func() {
		defer wg.Done()
		routeAudit = r.auditor.RunRouteAudit(ctx)
	}()
	go func() {
		defer wg.Done()
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		if rep, err := r.health.Latest(cctx); err == nil {
			healthRep = rep
		}
	}()

	if podParam != "" {
		parts := strings.SplitN(podParam, "/", 2)
		if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
			wg.Add(1)
			go func() {
				defer wg.Done()
				cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
				defer cancel()
				if det, ok := r.buildPodDetail(cctx, parts[0], parts[1]); ok {
					focusPod = det
				}
			}()
		}
	}
	wg.Wait()

	history := r.tracer.History()
	var focusTrace *model.TraceFlowResult
	if traceID != "" {
		for i := range history {
			if history[i].ID == traceID {
				copyItem := history[i]
				focusTrace = &copyItem
				break
			}
		}
	}

	zipBytes, filename, err := bundle.BuildDiagnosticBundleZip(bundle.BundleInput{
		GeneratedAt:      time.Now(),
		Overview:         r.buildOverview(),
		KernelAudit:      kernelAudit,
		RouteAudit:       routeAudit,
		IPAM:             r.k8sStore.GetIPAMSnapshot(),
		Health:           healthRep,
		TraceFlowHistory: history,
		FocusTrace:       focusTrace,
		FocusPod:         focusPod,
		Incidents:        r.incidents.List(ctx),
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Content-Length", strconv.Itoa(len(zipBytes)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(zipBytes)
}

func (r *Router) handleDocs(w http.ResponseWriter, req *http.Request) {
	if r.docsFS == nil {
		http.NotFound(w, req)
		return
	}
	http.StripPrefix("/docs/", http.FileServer(http.FS(r.docsFS))).ServeHTTP(w, req)
}

func (r *Router) handleSPA(w http.ResponseWriter, req *http.Request) {
	if r.staticFS == nil {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("calico-plumber API Server running (Web UI static bundle not embedded)."))
		return
	}

	cleanPath := strings.TrimPrefix(req.URL.Path, "/")
	if cleanPath == "" {
		cleanPath = "index.html"
	}
	if f, err := r.staticFS.Open(cleanPath); err == nil {
		_ = f.Close()
		http.FileServer(http.FS(r.staticFS)).ServeHTTP(w, req)
		return
	}

	// SPA fallback to index.html for client-side React routes
	data, err := fs.ReadFile(r.staticFS, "index.html")
	if err != nil {
		http.NotFound(w, req)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(data)
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func isAllowedWSOrigin(req *http.Request) bool {
	origin := strings.TrimSpace(req.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if strings.EqualFold(u.Host, req.Host) {
		return true
	}
	hostOnly := strings.Split(u.Host, ":")[0]
	return hostOnly == "localhost" || hostOnly == "127.0.0.1"
}

// handleMetrics exposes key cluster network telemetry & health metrics in standard Prometheus text format.
func (r *Router) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	ov := r.buildOverview()
	var sb strings.Builder
	sb.WriteString("# HELP calico_plumber_node_ready Kubernetes node & agent readiness (1=both ready, 0=unready).\n")
	sb.WriteString("# TYPE calico_plumber_node_ready gauge\n")
	for _, n := range ov.Nodes {
		val := 0
		if n.Ready && n.AgentReady {
			val = 1
		}
		sb.WriteString(fmt.Sprintf("calico_plumber_node_ready{node=%q,ip=%q,engine=%q} %d\n", n.Name, n.InternalIP, n.TelemetryEngine, val))
	}

	sb.WriteString("# HELP calico_plumber_bgp_peer_up BIRD BGP session established status (1=Established, 0=other).\n")
	sb.WriteString("# TYPE calico_plumber_bgp_peer_up gauge\n")
	sb.WriteString("# HELP calico_plumber_bgp_routes_imported Number of routes imported from BGP neighbor.\n")
	sb.WriteString("# TYPE calico_plumber_bgp_routes_imported gauge\n")
	for _, p := range ov.BGPPeers {
		if p.Scope == "CRD Peer" {
			continue
		}
		up := 0
		if strings.Contains(strings.ToLower(p.State), "established") {
			up = 1
		}
		sb.WriteString(fmt.Sprintf("calico_plumber_bgp_peer_up{source_node=%q,peer_ip=%q,peer_node=%q,scope=%q} %d\n", p.SourceNode, p.PeerIP, p.PeerNode, p.Scope, up))
		sb.WriteString(fmt.Sprintf("calico_plumber_bgp_routes_imported{source_node=%q,peer_ip=%q} %d\n", p.SourceNode, p.PeerIP, p.ImportedRoutes))
	}

	sb.WriteString("# HELP calico_plumber_ippool_utilization_percent IPPool allocation percentage.\n")
	sb.WriteString("# TYPE calico_plumber_ippool_utilization_percent gauge\n")
	for _, pool := range ov.IPPools {
		sb.WriteString(fmt.Sprintf("calico_plumber_ippool_utilization_percent{pool=%q,cidr=%q,encap=%q} %.2f\n", pool.Name, pool.CIDR, pool.EncapMode, pool.UtilizationPercent))
	}

	sb.WriteString("# HELP calico_plumber_active_flows Live concurrent flows across ready node agents.\n")
	sb.WriteString("# TYPE calico_plumber_active_flows gauge\n")
	sb.WriteString(fmt.Sprintf("calico_plumber_active_flows %d\n", ov.GlobalTraffic.ActiveFlows))
	sb.WriteString("# HELP calico_plumber_window_flows Unique 5-tuples observed in the last 60s window.\n")
	sb.WriteString("# TYPE calico_plumber_window_flows gauge\n")
	sb.WriteString(fmt.Sprintf("calico_plumber_window_flows %d\n", ov.GlobalTraffic.WindowFlows))
	sb.WriteString("# HELP calico_plumber_retransmits_per_min TCP retransmissions over the last 60s by phase.\n")
	sb.WriteString("# TYPE calico_plumber_retransmits_per_min gauge\n")
	sb.WriteString(fmt.Sprintf("calico_plumber_retransmits_per_min{phase=\"syn\"} %d\n", ov.GlobalTraffic.SynRetransmitsPerMin))
	sb.WriteString(fmt.Sprintf("calico_plumber_retransmits_per_min{phase=\"established\"} %d\n", ov.GlobalTraffic.DataRetransmitsPerMin))
	sb.WriteString("# HELP calico_plumber_avg_rtt_ms Cluster average TCP smoothed RTT in milliseconds.\n")
	sb.WriteString("# TYPE calico_plumber_avg_rtt_ms gauge\n")
	sb.WriteString(fmt.Sprintf("calico_plumber_avg_rtt_ms %.2f\n", ov.GlobalTraffic.AvgLatencyMs))

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(sb.String()))
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
