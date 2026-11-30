<p align="center">
  <img src="web/public/logo.png" alt="calico-plumber logo" width="148" />
</p>

<h1 align="center">calico-plumber</h1>

<p align="center">
  <strong>Zero-Intrusion Kubernetes Calico Network Diagnostics &amp; Live Flow Observability Platform</strong><br />
  BGP / IPIP / VXLAN aware · Adaptive eBPF / Legacy telemetry · Layered TraceFlow · Zero-intrusion Pod TCPdump &amp; probes · Global health audit
</p>

<p align="center">
  <strong>English</strong> · <a href="README_ZH.md">简体中文</a>
</p>

<p align="center">
  <a href="https://hub.docker.com/u/lammw12"><img src="https://img.shields.io/badge/Docker%20Hub-lammw12%2Fcalico--netdiag-2496ED?logo=docker&logoColor=white" alt="Docker Hub" /></a>
  <img src="https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white" alt="Go 1.26" />
  <img src="https://img.shields.io/badge/React-19%20%2B%20TypeScript-61DAFB?logo=react&logoColor=black" alt="React 19" />
  <img src="https://img.shields.io/badge/Kubernetes-Calico%20CNI-326CE5?logo=kubernetes&logoColor=white" alt="Kubernetes Calico" />
  <img src="https://img.shields.io/badge/Telemetry-eBPF%20%2F%20Legacy-10B981" alt="eBPF / Legacy" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache%202.0-blue.svg" alt="License" /></a>
</p>

<p align="center">
  <a href="#1-overview--quick-deployment">Overview &amp; Deployment</a> ·
  <a href="#2-capabilities">Capabilities</a> ·
  <a href="#3-architecture--technical-principles">Architecture &amp; Principles</a> ·
  <a href="#4-system-resource-consumption--safety">Resource Footprint</a> ·
  <a href="#5-documentation--fault-injection-lab">Docs &amp; Fault Lab</a>
</p>

---

## 1. Overview & Quick Deployment

### Overview

**calico-plumber** is an open-source, zero-intrusion network diagnostics and live flow observability platform built specifically for **Kubernetes + Calico** clusters (`BGP`, `IPIP`, `VXLAN`). Without modifying workload container images, injecting sidecars, or intercepting business traffic paths, it consolidates scattered CLI workflows (`calicoctl`, `birdcl`, `tcpdump`, `conntrack`, `iptables`/`ipvs`) into a single Web console covering live 5-tuple traffic topology, IPAM heatmaps, layered multi-hop TraceFlow, host-side Pod packet capture and handshake probing, route/ARP consistency audits, and global network health checks.

### Quick Deployment

Prerequisites: Kubernetes `v1.22+` with **Calico CNI** (`linux/amd64`, both BTF-enabled modern kernels and older non-BTF kernels are supported automatically).

Deploy the all-in-one manifest directly with `kubectl apply`:

```bash
kubectl apply -f https://raw.githubusercontent.com/sdnmw/calico-plumber/main/deploy/k8s-dockerhub.yaml
```

Verify all Pods are `Running (1/1)`:

```bash
kubectl -n calico-netdiag get pods -o wide
```

Access the Web UI and built-in documentation (`/docs/`):

```bash
# Option A: NodePort (enabled on 31880 by default)
# Web UI: http://<any-node-ip>:31880   |   Docs: http://<any-node-ip>:31880/docs/

# Option B: Local port-forward
kubectl -n calico-netdiag port-forward svc/calico-netdiag-server 8080:8080
```

> For custom Ingress rules, see [deploy/k8s/05-ingress-optional.yaml.example](deploy/k8s/05-ingress-optional.yaml.example) (ensure WebSocket pass-through is enabled for live TCPdump `/api/v1/diag/tcpdump/ws`). To uninstall cleanly:
> `kubectl delete -f https://raw.githubusercontent.com/sdnmw/calico-plumber/main/deploy/k8s-dockerhub.yaml --ignore-not-found`

---

## 2. Capabilities

### 1. Cluster Overview

Provides a single-pane cluster networking snapshot: Kubernetes & Calico versions, auto-detected **Calico encapsulation mode** (`BGP` / `IPIP` / `VXLAN` / `CrossSubnet`) and **`kube-proxy` dataplane mode** (`iptables` / `IPVS` / `nftables`), active 5-tuple counts, average RTT, retransmit/RST rates, per-node telemetry engine status (`eBPF` vs. `Legacy`), live **BIRD BGP peer sessions**, IPPool utilization, dark/light theme toggle, and `⌘K` global search.

![01-Cluster Overview](docs/assets/01-overview.gif)

---

### 2. Live Traffic Topology

Renders active cluster connections as an interactive directed graph across **Cluster-Wide** or per-**Namespace** scope, with real-time granularity switching across **Namespace / Workload / Pod / Node**. Opens in **Anomalous Connections** (1-hop focal view) by default to avoid graph clutter and lets you toggle to **Full Panorama** or filter by time window (`1m` / `5m` / `15m`), protocol, IP, port, or name.

Edges and the **Live 5-Tuple Flows** table display **source/destination endpoints** (`Src Pod/IP:Port → Via SVC → Dst Pod/IP:Port`), **protocol**, **live bandwidth & total bytes**, **avg/P95/max RTT**, **retransmits & estimated rate**, **TCP RSTs**, and baseline comparisons against the prior window. Click any edge to inspect all underlying 5-tuples in the detail drawer, pin the exact anomalous 5-tuple with its selection rationale, and launch **TraceFlow** or **Save Incident** targeting that exact flow.

![02-Live Traffic Topology](docs/assets/02-topology.gif)

---

### 3. IPAM Heatmap & Omni-Search

Visualizes cluster `IPPool` capacity alongside per-node `IPAMBlock` allocation bitmaps (e.g. `/26` CIDR blocks), paired with `⌘K` global search across Pod IPs, ClusterIPs, Pods, Deployments, Services, Nodes, and labels. Each IP slot is color-coded as **Active Pod** (green), **Tunnel IP** (purple), **Cross-Node Borrowed** (amber), **Orphan** (red), or **Free** (gray) with hover tooltips.

Useful for diagnosing IP exhaustion, cross-node block borrowing, orphan IP leaks, or reverse-looking up an unfamiliar IP. Clicking any allocated slot opens the **Pod Inspector Drawer** showing its host `cali*` veth, MTU, in-Pod routing table, associated Services, and matched NetworkPolicies, with direct shortcuts to **TraceFlow**, **TCPdump**, **TCP Handshake**, and **HTTP Probe**.

![03-IPAM Heatmap and Omni-Search](docs/assets/03-ipam-search.gif)

---

### 4. Layered Multi-Hop TraceFlow

Performs packet-level path tracing across TCP, UDP, and ICMP toward a **Pod**, **Service (ClusterIP)**, **Node**, or **External IP / Domain**, with 3 one-click presets (Cross-Node Pod → Pod, Pod → Service DNAT, Pod → Node ICMP). It injects a uniquely tagged probe packet from the source Pod's netns and synchronously captures on every dataplane interface across participating nodes.

Results display a clear verdict (`REACHABLE` / `DROPPED`), encapsulation mode, RTT, and a realistic **vertical host-stack diagram** (**Container `eth0` → OS Kernel / `cali*` veth / Policy / Route Lookup → Tunnel → Physical NIC → Fabric / External**) with hop-by-hop animated playback, return-path observations, outer IPIP/VXLAN decoding, and explicit `kube-proxy` DNAT or Calico `natOutgoing` SNAT translations. Click any hop for captured packet headers and rule details, or export the trace bundle in one click.

![04-Multi-Hop TraceFlow](docs/assets/04-traceflow.gif)

---

### 5. Zero-Intrusion Pod Troubleshoot Suite

Enters any target Pod's Network Namespace directly from the host Agent — requiring **zero container tools** (`tcpdump`, `curl`, `sh`) and zero sidecars — and provides both **Symptom-First Diagnosis** (*Service access failed*, *Cross-node failure*) and **Packet Capture & Probe Tools**:
- **Live TCPdump**: Capture on Pod `eth0`, host `cali*` veth, `tunl0`, `vxlan.calico`, or host primary NIC with BPF filters, per-frame **Hex / ASCII payload inspection**, and **`.pcap` download**;
- **TCP 3-Way Handshake Probe**: Measures multi-round success rates, min/avg/max `SYN → SYN-ACK` RTT, and exact packet ladders to separate `RST_REFUSED` from silent `SYN_TIMEOUT`;
- **HTTP / HTTPS Waterfall Probe**: Breaks down **DNS → TCP Connect → TLS Handshake → TTFB → Content Transfer** latency and response codes.

![05-Zero-Intrusion Pod Troubleshoot Suite](docs/assets/05-pod-troubleshoot.gif)

---

### 6. Route / ARP Audit & Offline Diagnostic Bundle

Organizes low-level dataplane checks into three tabs — **Network Mode, MTU & NAT**, **Calico BGP Peers & L3 Route Diff**, and **L2 MAC & ARP Neighbor Table** — plus one-click **`.zip` Offline Diagnostic Bundle** export (zero-external-link `report.html` + structured JSON snapshots).

Surfaces encapsulation overhead (BGP `0B` / IPIP `20B` / VXLAN `50B`), interactive Pod-netns **DF Binary-Search Path MTU** probing, Expected vs. Actual Linux kernel route diffs (missing routes, ghost `/32` routes, asymmetric paths), BIRD BGP peer state & route counts, gateway ARP, `cali*` Proxy ARP status, `FAILED` ARP neighbors, and expandable Conntrack/Sysctl kernel evidence.

![07-Route and ARP Audit](docs/assets/07-route-arp-audit.gif)

---

### 7. Global Network Health Audit

Supports **Lightweight Passive Patrol** (default, zero active connections to workload Service ports) and **Full Active Probe** modes with an overall health score across five dimensions: **Cross-Node Probe Latency Matrix**, **Pod → Node Reachability**, **Pod → Core SVC & DNS**, **Cluster-Wide Service Audit** (strictly separating *All Ports Verified*, *Partial Untested*, *Abnormal*, *Passive Backend Ready*, and *No Endpoints* alongside source-node coverage), and **Calico / BGP Infrastructure**.

Click any cross-node matrix cell to jump to **TraceFlow**, filter and expand any Service to inspect per-port results, run single-service **Recheck This Service**, inspect live **Pod `/proc/net/tcp` LISTEN sockets** from the host, or verify intermittent incident recovery with evidence-matched **Retest with Same Conditions**.

![06-Global Network Health Audit](docs/assets/06-global-health.gif)

---

## 3. Architecture & Technical Principles

![calico-plumber Architecture](docs/assets/arch-calico-plumber-en.png)

### Three Component Pods

1. **`calico-netdiag-server` (1-Replica Deployment)**: Control plane and single-binary Web server embedding the React UI and Hugo docs (`/docs/`). Uses strictly read-only RBAC `SharedInformer` watches to index Kubernetes & Calico CRDs, aggregates flow batches in an in-memory ring store, orchestrates multi-node TraceFlow captures, and runs periodic passive health checks.
2. **`calico-netdiag-agent` (Per-Node DaemonSet, `hostNetwork` / `hostPID`)**: Node-level collector and host-side Netns executor. Queries `/var/run/calico/bird.ctl`, inspects routes/ARP/iptables/IPVS/nftables/conntrack, collects flow telemetry, and executes `setns` into target Pod namespaces for zero-intrusion capture and probing.
3. **`calico-netdiag-probe` (Per-Node DaemonSet)**: Ultra-lightweight Pod running in the standard Pod network, acting as the benchmark endpoint for cross-node RTT matrices, DNS/APIServer checks, and on-demand single-Service probes.

### Core Technical Mechanisms

- **Adaptive `eBPF CO-RE` / `Legacy` Dual Telemetry**: Probes `/sys/kernel/btf/vmlinux` at startup. Modern kernels load CO-RE eBPF `kprobe` programs for zero-copy flow, byte, `srtt_us` latency, TCP retransmit, and RST tracking; older kernels without BTF automatically fall back to **Netlink Conntrack + Pod Netns `INET_DIAG` (`tcp_info`)**.
- **Lockless LRU Map Design for Virtualized Kernels**: Avoids `BPF_MAP_TYPE_LRU_PERCPU_HASH` (which allocates/iterates slots for every *possible* CPU — up to `0–239` on KVM VMs with only 16 online cores), using a single-slot lockless `BPF_MAP_TYPE_LRU_HASH` with idle entry eviction and cached host-state lookups (`InspectHostCached`, `nft`, conntrack NAT).
- **Host-Side Netns Execution (`nsenter` / `setns`)**: Enters Pod network namespaces via host `/proc/<pid>/ns/net` without `kubectl exec` or sidecars, supporting `distroless` and `scratch` containers transparently.
- **Deterministic Multi-Hop TraceFlow Stitching**: Injects uniquely flagged probes (`srcPort`, TCP `seq`/payload marker or ICMP `id/seq`), correlates synchronized captures across source/destination `eth0`, `cali*` veth, `tunl0`/`vxlan.calico`, and physical NICs, and matches `MASQUERADE --random-fully` SNAT / `kube-proxy` DNAT translations.

---

## 4. System Resource Consumption & Safety

Measured live on a running Kubernetes + Calico cluster (`eBPF` mode):

| Component | Steady-State CPU | Steady-State Memory | K8s Resource Limits | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **`calico-netdiag-agent`** | **`1m – 6m`** | `76Mi – 101Mi` | `500m` CPU / `256Mi` RAM | Lockless LRU BPF map + cached BGP/route/conntrack |
| **`calico-netdiag-server`** | **`~23m`** | `~114Mi` | `500m` CPU / `256Mi` RAM | Streaming `SharedInformer` + lazy batch compaction |
| **`calico-netdiag-probe`** | **`~0m`** | `~10Mi` | `100m` CPU / `64Mi` RAM | Lightweight idle probe Pod |

Key non-intrusiveness and production safety controls:
- **Zero Inline Forwarding Impact**: Read-only `kprobe` telemetry never modifies, delays, or drops packets; if the Agent stops or restarts, workload traffic is completely unaffected.
- **Passive Patrol by Default**: Scheduled health checks inspect `EndpointSlice` readiness for business Services without opening TCP connections to application ports (`Recheck Service` probes only the user-selected Service on demand).
- **Large-Cluster Scaling**: When cluster size exceeds 12 nodes, the Pod-to-Pod matrix automatically switches from $O(N^2)$ full mesh to $O(N)$ `ring_hub` sampling.
- **Least-Privilege & Preemption Protection**: Server RBAC is strictly read-only (`get` / `list` / `watch`), Agent-Server reporting supports `AGENT_AUTH_TOKEN`, `PriorityClass` sets `preemptionPolicy: Never` (never evicts workload Pods), and `DISABLE_TCPDUMP=true` disables live packet capture completely when security policy requires read-only observability.

---

## 5. Documentation & Fault Injection Lab

### Built-in Technical Documentation (`/docs/`)

Accessible via **Docs (`文档`)** in the top-right corner of the Web UI, or directly in the repository:

- **Architecture & Internals**: [docs-hugo/content/principles.md](docs-hugo/content/principles.md)
- **Performance & Network Impact Evaluation**: [docs-hugo/content/performance.md](docs-hugo/content/performance.md)
- **Practical Troubleshooting Runbooks**: [docs-hugo/content/tutorials.md](docs-hugo/content/tutorials.md)

### Chaos Mesh & Calico Fault Injection Lab

Reproducible troubleshooting handbook with ready-to-apply YAML manifests and step-by-step UI screenshots:

- 📖 **Full Lab Guide**: [docs/chaos-network-lab.md](docs/chaos-network-lab.md)
- 🧪 **Manifests & Screenshots Directory**: [docs/lab/](docs/lab/)

Covers **6 classic scenarios**:
1. Cross-Node Latency & Jitter (`NetworkChaos: delay`)
2. High Packet Loss & TCP Retransmission Storm (`NetworkChaos: loss`)
3. Bidirectional Network Partition (`NetworkChaos: partition`)
4. Misconfigured `NetworkPolicy` Port Drop (`Calico Ingress Policy`)
5. Service `targetPort` Mismatch (`Connection Refused` / `RST`)
6. External Legacy Kernel `net.ipv4.tcp_tw_recycle=1` + Calico SNAT (`PAWS TSval SYN Drop`)

---

## License

Licensed under the [Apache License 2.0](LICENSE).
