<p align="center">
  <img src="web/public/logo.png" alt="calico-plumber logo" width="148" />
</p>

<h1 align="center">calico-plumber</h1>

<p align="center">
  <strong>零侵入 Kubernetes Calico 网络诊断与流量可视化平台</strong><br />
  BGP / IPIP / VXLAN 全模式感知 · 自适应 eBPF / Legacy 双引擎 · 分层 TraceFlow · 免边车 Pod 抓包与握手探测 · 全局网络体检
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong>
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
  <a href="#一概述与快速部署">概述与快速部署</a> ·
  <a href="#二核心功能与实机演示">核心功能（含 GIF）</a> ·
  <a href="#三技术原理与架构设计">技术原理与架构</a> ·
  <a href="#四系统资源消耗与安全性">系统资源消耗</a> ·
  <a href="#五技术文档与故障注入实验">文档与故障注入</a>
</p>

---

## 一、概述与快速部署

### Overview

**calico-plumber** 是一款面向 Kubernetes **Calico** 集群的开源零侵入网络诊断与流量可视化平台，自动感知 BGP、IPIP、VXLAN 等网络模式以及 iptables/IPVS/nftables 数据面实现。在不修改业务容器镜像、不注入 Sidecar、不拦截业务转发路径的前提下，它将分散在 `calicoctl`、`birdcl`、`tcpdump`、`conntrack`、`iptables` 中的排障操作整合为一套开箱即用的 Web 控制台，一站式覆盖实时五元组流量拓扑、IPAM 热力图与检索、分层多跳 TraceFlow、单 Pod 实时抓包与探测、路由/ARP 一致性审计以及全局健康巡检。

### 快速部署（`kubectl apply`）

前置要求：Kubernetes `v1.22+` + **Calico CNI**（`linux/amd64`，支持 BTF 现代内核自动启用 `eBPF`，无 BTF 旧内核自动降级为 `Legacy`）。

一键部署（包含命名空间、只读 RBAC、Server、Agent DaemonSet 与 Probe DaemonSet）：

```bash
kubectl apply -f https://raw.githubusercontent.com/sdnmw/calico-plumber/main/deploy/k8s-dockerhub.yaml
```

检查所有组件就绪（期望均为 `Running 1/1`）：

```bash
kubectl -n calico-netdiag get pods -o wide
```

访问 Web 控制台与内置技术文档（`/docs/`）：

```bash
# 方式 1：NodePort（默认开启 31880）
# 控制台: http://<任意节点IP>:31880   |   技术文档: http://<任意节点IP>:31880/docs/

# 方式 2：本地 port-forward
kubectl -n calico-netdiag port-forward svc/calico-netdiag-server 8080:8080
```

> 如需通过 Ingress 暴露，可参考模板 [deploy/k8s/05-ingress-optional.yaml.example](deploy/k8s/05-ingress-optional.yaml.example)（需开启 WebSocket 透传以支持在线抓包 `/api/v1/diag/tcpdump/ws`）。如需卸载清理：
> `kubectl delete -f https://raw.githubusercontent.com/sdnmw/calico-plumber/main/deploy/k8s-dockerhub.yaml --ignore-not-found`

---

## 二、核心功能与实机演示

### 1. 集群总览（Cluster Overview）

提供整个集群 Calico 网络状态的全局视图：展示 Kubernetes 与 Calico 版本、自动识别的 **Calico 封装模式**（BGP / IPIP / VXLAN / CrossSubnet）与 **`kube-proxy` 数据面模式**（iptables / IPVS / nftables）、实时活跃流总数、平均延迟（RTT）、各节点遥测引擎分布（`eBPF` vs `Legacy`）、**BIRD BGP 邻居会话**、IPPool 分配水位与顶部最新健康巡检概要，并支持明暗主题切换与全局 `⌘K` 检索。

![01-集群总览](docs/assets/01-overview.gif)

---

### 2. 流量拓扑（Live Traffic Topology）

将集群内实时活跃流量渲染为有向调用图，支持查看全集群或指定命名空间流量，并在 **Namespace / Workload / Pod / Node** 四级粒度间实时切换；提供「看异常连接」（只展开选中异常连线及上下游 1 跳）和「全景视图」两种视角，支持按时间窗口（`1m` / `5m` / `15m`）、协议及 IP/端口/名称过滤。

连线与底部实时五元组流表直接展示 **源/目的端点**、**协议**、**实时带宽与总流量**、**平均/P95/最大 RTT**、**TCP 重传次数与估算重传率**、**TCP RST 次数**及前窗基线对比，一眼即可定位高延迟、重传或 RST 链路。点击任意连线可展开该边下的所有五元组明细，并锁定触发异常的唯一五元组及选取原因，一键发起 **TraceFlow** 或 **留存现场**。

![02-全局流量拓扑](docs/assets/02-topology.gif)

---

### 3. IPAM 热力图与全局检索（IPAM Heatmap & Omni-Search）

解析 Calico `IPPool`、`IPAMBlock` 与 `BlockAffinity` CRD，展示总 IP 容量、节点 Block 分配进度以及每个 CIDR 槽位的位图热力图——按颜色区分 **活跃 Pod**（绿）、**隧道 IP**（紫）、**跨节点借用**（黄）、**孤儿残留**（红）与 **空闲**（灰），同时提供 `⌘K` 全局搜索（按 Pod IP / ClusterIP / 工作负载 / Service / Node / 标签毫秒反查）。

日常可用于排查 IP 耗尽、跨节点借用或孤儿 IP 泄漏。悬停 IP 格可查看归属对象，点击任意已分配格即可滑出 **Pod 数据面详情抽屉**，直接查看宿主机 `cali*` veth、MTU、Pod 内部路由表、关联 Service 与命中的 NetworkPolicy，并一键跳转发起 **TraceFlow、TCPdump、TCP 握手或 HTTP 探测**。

![03-IPAM 与全局搜索](docs/assets/03-ipam-search.gif)

---

### 4. 分层多跳 TraceFlow（Live TraceFlow）

提供真实报文级端到端路径追踪，支持 TCP / UDP / ICMP 协议与 **Pod / Service / Node / 外部 IP 或域名** 四类目标，内置 3 个一键快速场景（跨节点 Pod → Pod、Pod → Service DNAT、Pod → 节点 ICMP）。追踪时从源 Pod Netns 注入唯一特征报文，并在源/目节点关键接口同步抓包观测。

结果展示明确结论（`REACHABLE` / `DROPPED`）、封装模式与 RTT，并按宿主机真实分层栈（**容器 `eth0` → OS 内核 / `cali*` veth / 策略 / 路由 → 隧道口 → 物理网卡**）呈现逐跳观测、耗时增量、反向回包路径，以及 IPIP/VXLAN 解包、DNAT 和 Calico `natOutgoing` SNAT 转换细节。可用于快速定界丢包发生在源端策略、内核路由、跨节点链路、目标端策略还是外部网络；点击任意跳点可看捕获报文与规则详情，并支持一键导出诊断包。

![04-多跳路径追踪](docs/assets/04-traceflow.gif)

---

### 5. 单 Pod 免边车排障工作台（Pod Troubleshoot Suite）

无需修改业务容器镜像或注入临时边车容器，选定任意 Pod 后即可由宿主机 Agent 直接切入其网络命名空间，提供 **「按症状排查」**（访问服务失败 / 跨节点不通）与 **「抓包与探测工具」** 两种模式：
- **TCPdump 实时抓包**：支持切换 Pod `eth0`、宿主机 `cali*` veth、隧道口或物理主网卡，支持 BPF 过滤、点击单帧查看 **Hex / ASCII 原始载荷**及下载 **`.pcap` 文件**；
- **TCP 三次握手检测**：输出多轮探测成功率、min/avg/max `SYN → SYN-ACK` RTT 及报文交互时序，精准区分 `RST_REFUSED` 与 `SYN_TIMEOUT`；
- **HTTP / HTTPS 瀑布流探测**：拆分 DNS 解析、TCP 建连、TLS 握手、TTFB 首字节与内容传输耗时及响应状态码。

![05-单 Pod 零侵入排障](docs/assets/05-pod-troubleshoot.gif)

---

### 6. 路由 / ARP 状态审计与诊断包导出（Route / ARP Audit & Bundle）

面向 MTU 黑洞、路由不一致、ARP 解析失败等底层问题，划分为 **「网络模式、MTU、NAT 体检」「Calico BGP 邻居与三层路由」「二层 MAC 与 ARP 邻居表」** 三个页签。

展示当前封装头开销（BGP `0B` / IPIP `20B` / VXLAN `50B`）、物理口到容器 veth 的 MTU 对齐链路、BIRD BGP 邻居状态与路由数、Calico 期望路由与各节点 Linux 主路由表的逐条对比（识别缺失路由、幽灵 `/32` 路由），以及默认网关 ARP、`cali*` Proxy ARP 开关与 `FAILED` 邻居项。支持在 Pod Netns 内运行 **DF 二分 Path MTU 探测**、展开底层 Conntrack / Sysctl 内核证据，并一键导出离线 **`.zip` 诊断包**（含零外链 `report.html` 与全量 JSON）。

![07-路由与ARP状态审计](docs/assets/07-route-arp-audit.gif)

---

### 7. 全局网络健康体检（Global Health Audit）

用于变更前后基线验证与日常巡检，支持 **「轻量被动巡检」**（默认，不主动拨测普通业务端口）与 **「全量主动拨测」** 两种模式并给出综合健康评分。聚合展示 **跨节点探针双向延迟矩阵**、**Pod → Node 连通**、**Pod → 核心 SVC & DNS**、**全集群 Service 实测与就绪明细**（严格区分端口全通 / 部分未测 / 异常 / 仅后端就绪 / 无后端，并标注拨测来源节点覆盖）以及 **Calico / BGP 基础设施状态**。

点击延迟矩阵任意格可直接带参发起 **TraceFlow**；展开任意 Service 可看逐端口明细，支持对单个 Service 点击 **「再次检查此服务」** 按需实测、直读容器 `/proc/net/tcp` 核对真实 **LISTEN Socket**，并对故障记录执行同条件复测验证恢复。

![06-全局网络健康检查](docs/assets/06-global-health.gif)

---

## 三、技术原理与架构设计

![calico-plumber 组件结构](docs/assets/arch-calico-plumber.png)

### 三类 Pod 与职责分工

1. **`calico-netdiag-server`（Deployment · 1 副本）**：控制面与控制台。单 Go 二进制静态嵌入了前端 React SPA 与 Hugo 离线文档（`/docs/`），通过只读 RBAC `SharedInformer` 同步 K8s 与 Calico CRD 元数据，负责在内存环形缓冲区聚合五元组流量、编排跨节点 TraceFlow 与执行健康巡检。
2. **`calico-netdiag-agent`（DaemonSet · 每节点 1 个，`hostNetwork` / `hostPID`）**：节点级数据采集与宿主机排障执行器。负责读取 `/var/run/calico/bird.ctl`、采集路由/ARP/iptables/IPVS/nftables/conntrack、上报流量遥测，并在排障时从宿主机侧直接进入 Pod Netns 执行抓包与探测。
3. **`calico-netdiag-probe`（DaemonSet · 每节点 1 个）**：运行在标准 Pod 网络中的轻量探针，用于跨节点 Pod ↔ Pod 延迟互测、CoreDNS / APIServer 连通检查与单 Service 按需复测。

### 关键技术实现

- **自适应 `eBPF CO-RE` / `Legacy` 双采集引擎**：启动时检测 `/sys/kernel/btf/vmlinux`。现代内核自动挂载只读 eBPF `kprobe` 统计五元组流量、内核 `srtt_us` 延迟、TCP 重传与 RST；无 BTF 的旧内核自动降级为 **Netlink Conntrack + Pod Netns `INET_DIAG` (`tcp_info`)**，支持异构内核集群无缝混部。
- **针对虚拟化内核的无锁 LRU BPF Map 优化**：规避 KVM 虚机上 `possible CPUs (0–239)` 远大于 `online CPUs` 时 Per-CPU BPF Map 带来的 240 倍内存与轮询 CPU 放大效应，改用单槽位无锁 `BPF_MAP_TYPE_LRU_HASH` + 空闲流主动清理，并对 BGP/路由/`nft`/Conntrack NAT 映射做分级缓存。
- **宿主机侧零侵入 Netns 切入（`setns`）**：直接通过宿主机 `/proc/<pid>/ns/net` 切入目标容器网络命名空间执行抓包、握手、HTTP 与 `/proc/net/tcp` 读取，完全兼容 `distroless` / `scratch` 容器，不注入任何边车。
- **多跳 TraceFlow 协同与 NAT 关联**：在源 Pod Netns 注入带唯一标记的探测报文，多节点同步在 `eth0`、`cali*` veth、`tunl0` / `vxlan.calico` 与物理网卡抓包，自动识别 `MASQUERADE --random-fully` SNAT 与 `kube-proxy` DNAT。

---

## 四、系统资源消耗与安全性

以下为开启 `eBPF` 模式在测试集群上的实测稳态资源占用：

| 组件 Pod | 实测稳态 CPU | 实测稳态内存 | 默认 Limits | 优化与说明 |
| :--- | :--- | :--- | :--- | :--- |
| **`calico-netdiag-agent`** | **`1m – 6m`** | `76Mi – 101Mi` | `500m` CPU / `256Mi` RAM | 无锁 LRU BPF Map + 宿主机 BGP/路由/NAT 缓存 |
| **`calico-netdiag-server`** | **`~23m`** | `~114Mi` | `500m` CPU / `256Mi` RAM | 流式 `SharedInformer` + 环形流表惰性压缩 |
| **`calico-netdiag-probe`** | **`~0m`** | `~10Mi` | `100m` CPU / `64Mi` RAM | 极简空闲探针容器 |

生产环境关键防护设计：
- **零转发路径侵入**：eBPF 仅挂在只读 `kprobe` 上统计计数，不修改、不延迟也不丢弃业务数据包；Agent 异常重启不影响业务网络转发。
- **默认轻量被动巡检**：定时健康巡检仅核对普通业务 Service 的 `EndpointSlice` 就绪状态，不对业务端口主动建连；仅人工点击「再次检查此服务」时才单点验证。
- **大规模集群扩展性**：当集群节点数超过 12 个时，跨节点探针矩阵自动从全互联降采样为环形拓扑，探测开销随节点数保持 $O(N)$ 线性增长。
- **最小权限与只读开关**：Server ClusterRole 严格限制为只读（`get` / `list` / `watch`）；Agent 上报支持 `AGENT_AUTH_TOKEN` 鉴权；`PriorityClass` 配置 `preemptionPolicy: Never`（绝不抢占业务 Pod）；如生产规范禁止在线抓包，可通过 `DISABLE_TCPDUMP=true` 彻底关闭实时 TCPdump 功能。

---

## 五、技术文档与故障注入实验

### 内置技术文档（`/docs/`）

点击控制台右上角 **「文档」** 即可在线阅读，也可直接在仓库源码中查看：

- **核心实现原理**：[docs-hugo/content/principles.md](docs-hugo/content/principles.md)
- **性能与网络影响评估**：[docs-hugo/content/performance.md](docs-hugo/content/performance.md)
- **常用使用教程与实战**：[docs-hugo/content/tutorials.md](docs-hugo/content/tutorials.md)

### Chaos Mesh 与 Calico 故障注入实验手册

仓库提供了一套可在集群一键复现的故障注入实验清单，附完整排查步骤与双视角实机截图：

- 📖 **完整实验手册**：[docs/chaos-network-lab.md](docs/chaos-network-lab.md)
- 🧪 **实验 YAML 与截图目录**：[docs/lab/](docs/lab/)

实验覆盖 **6 大经典生产故障**：
1. 跨节点高延迟与抖动（`NetworkChaos: delay`）
2. 35% 高丢包与 TCP 重传风暴（`NetworkChaos: loss`）
3. 跨节点双向网络分区（`NetworkChaos: partition`）
4. `NetworkPolicy` 误配精确端口阻断（`Ingress Policy Drop`）
5. Service `targetPort` 错配秒回 `RST`（`Connection Refused`）
6. 外部旧内核服务端 `net.ipv4.tcp_tw_recycle=1` + Calico SNAT 引发“Pod 能通、同节点 Node 不通”（PAWS `TSval` 静默丢包）

---

## License

本项目采用 [Apache License 2.0](LICENSE) 协议开源。
