# 出网网络策略

Cube Sandbox 的出网控制是由 **API 校验、模板合并、Cubelet 内置 network runtime 下发、CubeVS eBPF 数据面、CubeEgress 透明代理** 共同完成的一条链路。理解这条链路后，配置 `allow_out`、`deny_out` 和 `rules` 时会更容易判断：某个包会被直接转发、被拒绝，还是按端口牵引进入 CubeEgress 执行 HTTP/HTTPS/TLS 检查。

本文重点说明：

- 用户在 SDK / API 中如何配置出网策略。
- `allow_out`、`deny_out`、`rules` 如何被合并和下发。
- CubeVS 在 `from_cube` 方向逐步如何判断、转发、SNAT 或拒绝。
- 基于静态端口牵引与 CubeEgress 自主域名解析/TLS 透传的工作机制。
- 哪些流量会进入 CubeEgress，哪些不会。
- 常见场景配置示例和排障方法。

请求级的 L7 行为，例如完整的 HTTP/HTTPS 规则匹配、审计日志、header 注入、TLS CA 等，请继续参考 [出网安全代理（过滤与凭证注入）](./security-proxy.md)。本文只解释“网络层如何把该进代理的流量送进代理”。

## 总体架构

出网流量从沙箱发出后，大致经过下面几层：

```mermaid
flowchart LR
    A[Sandbox process] --> B[TAP device]
    B --> C[CubeVS from_cube]
    C -->|static allow_out_v3 L3/L4| D[SNAT + host NIC]
    C -->|mvm_meta.l7_ports TCP http/https/tls| E[cube-dev]
    E --> F[Host TPROXY :8080/:8443/:8444]
    F --> G[CubeEgress]
    G -->|autonomous DNS + forbidden/deny CIDRs| H[External service]
    D --> H
```

各组件职责如下：

| 组件 | 主要职责 |
| --- | --- |
| CubeAPI | 接收 SDK/API 请求，校验网络配置（含限定端口语法、`tls` 约束、同端口单 scheme 唯一性、Option A 域名重叠互斥、`deny-all` 要求），并转成 CubeMaster 请求。 |
| CubeMaster | 将模板里的网络配置和本次创建请求里的网络配置合并，然后调度到 Cubelet 内置 network runtime。 |
| Cubelet 内置 network runtime | 把 `CubeNetworkConfig` 转成 CubeVS 的 `MVMOptions`（静态 IP/CIDR `allow_out`/`deny_out`、DNS resolver `:53:udp/tcp` 放行，以及最多 8 个静态 `L7SteerPorts`）；将 `allow_out` 域名合成为 CubeEgress 放行规则，连同 `rules` 以及节点级 `global_egress`（`global_allow_out` / `global_deny_out`）同步给 CubeEgress（未配置 CubeEgress 时对域名/规则策略失败关闭）；注册或更新 TAP eBPF map。 |
| CubeVS | 运行在宿主机 eBPF 数据面。负责 per-sandbox L3/L4 allow/deny、session/NAT、TCP RST 拒绝，以及通过 `mvm_meta.l7_ports` 将匹配的 TCP 端口（`http`/`https`/`tls`）静态牵引至 CubeEgress。CubeVS 不再执行 DNS IP 学习。 |
| CubeEgress | 透明 HTTP（`:8080`）、HTTPS MITM（`:8443`）与 TLS SNI 透传（`:8444`）代理。在签发证书/代理前预检 TLS SNI，HTTPS 强制校验 `Host == SNI`，执行完整 `rules` 与合成的 `allow_out` 域名规则，独立解析上游 DNS（不信任沙箱原始目的 IP），并按同步的 `global_egress` 策略校验解析结果（`global_allow_out` 豁免 `global_deny_out`，首次同步前默认对 RFC 6890 + 沙箱网段失败关闭）。 |

一个关键点是：**出站策略的主动判断发生在沙箱流量进入 TAP 后的 `from_cube` 方向**。宿主机网卡上的 `from_world` 方向主要处理已有会话的回包反向 NAT 与端口映射流量；它不是出站 allow/deny 的主判断入口。

## 用户可配置字段

创建沙箱时，以下字段共同决定出网行为：

| 字段 | 配置位置 | 生效层 | 含义 |
| --- | --- | --- | --- |
| `allow_internet_access` | `Sandbox.create(allow_internet_access=...)` | CubeVS | 是否默认允许公网出网。默认 `true`。为 `false` 时，CubeVS 会安装 `0.0.0.0/0` 的 deny-all 规则，然后依靠显式 allow 放行。 |
| `allow_out` | `network["allow_out"]` | CubeVS + CubeEgress | 显式允许的 IPv4、CIDR、L4 IP 限定端口条目（`<ip>:<port>:tcp\|udp`、`<ip>:icmp`），或 DNS 域名（`example.com`、`*.example.com`、`<domain>:<port>:http\|https\|tls`）。IP 目标写入 CubeVS `allow_out_v3`；域名目标按端口牵引至 CubeEgress 并按 SNI/Host 校验。 |
| `deny_out` | `network["deny_out"]` | CubeVS | 显式拒绝的 IPv4 或 CIDR（作用于直连 L3/L4 流量）。这里不接受域名，也不接受限定端口的条目。 |
| `rules` | `network["rules"]` | CubeVS + CubeEgress | L7 HTTP/HTTPS 与 L4-TLS SNI 透传（`scheme: "tls"`）规则。CubeVS 按 `mvm_meta.l7_ports`（每沙箱最多 8 个端口）将对应 TCP 端口牵引至 CubeEgress，由 CubeEgress 执行完整 match/action。 |

CubeVS 的基础策略优先级是：

1. **平台全局策略（`global_allow_out` → `global_deny_out`）**：在所有沙箱级规则之前生效：
   - 命中 `global_allow_out` 时，仅豁免 `global_deny_out`，继续走下方沙箱级规则。
   - 否则若命中 `global_deny_out`，立即拒绝（已有 TCP 连接也会立即断开）。
2. **沙箱级静态 `allow_out_v3`**：IP/CIDR 及 IP 限定端口条目（`tcp`/`udp`/`icmp`），按最长前缀匹配，命中则直出 SNAT。
3. **沙箱级静态 `mvm_meta.l7_ports`（仅 TCP）**：若沙箱启用了 L7 牵引且 TCP 目的端口命中已配置的 `(port, scheme)`（`http`/`https`/`tls`），则打上对应 mark（`0xCE010000` / `0xCE020000` / `0xCE030000`）经 TPROXY 送入 CubeEgress（`:8080` / `:8443` / `:8444`）。
4. **沙箱级 `deny_out`**：命中则拒绝。TCP 会尽量返回 RST，非 TCP 直接 drop。
5. **都不命中时默认允许**：除非 `allow_internet_access=false` 已经通过 `deny_out` 安装了 `0.0.0.0/0`。

也就是说，策略优先级是：**`global_deny_out`（除非被 `global_allow_out` 豁免） > 沙箱静态 `allow_out_v3` > 沙箱 `mvm_meta.l7_ports` > 沙箱 `deny_out` > default allow**。

::: warning 内置内网保护
平台全局出网策略内置了全部 14 个非公网 IPv4 网段（RFC 6890，含 `10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`169.254.0.0/16` 及 `203.0.113.0/24` 等示例网段）与宿主机本地地址（`auto_deny_node_local: true`）。新装集群默认 `enabled: false`，便于运维先按需配好黑白名单豁免后再开启。

开启后，沙箱级的 `allow_out` 无法绕过该层。如果业务沙箱需要访问内网服务、自定义私网 DNS 或同宿主机 `nodeIP:hostPort` hairpin，须先由平台管理员在 `global_allow_out` 中放行（见下文[平台全局出网策略](#平台全局出网策略)），同时沙箱侧也要允许该目标。

当 `allow_internet_access=false` 时，沙箱安装 `0.0.0.0/0` 兜底拒绝；显式 `allow_out` 和 L7 目标可以覆盖沙箱的 deny-all，但在平台全局策略开启时不能覆盖平台全局黑名单。
:::

## 数量上限

在修改沙箱 eBPF map 之前，CubeVS 会统计由 `allow_out`、`deny_out` 和从 `rules` 抽取出的网络目标生成的最终唯一 map key。超限错误会经 Cubelet、CubeMaster 和 CubeAPI 逐层返回给创建沙箱的调用方。

| 最终 map / 牵引计数 | 上限 |
| --- | --- |
| `global_allow_out` / `global_deny_out`：管理员配置的平台全局规则（不含自动追加的 DNS、`operator_allow_out` 和节点本地网段） | 各 `512` 条 |
| `network.allow_out_v3`：静态 IP/CIDR 及 IP 限定端口 allow 行 | `8192` 条 |
| `network.deny_out`：最终唯一 deny key；启用内置内部网段时也计入其中 | `8192` 条 |
| `mvm_meta.l7_ports`：每沙箱合并 `allow_out` 域名与 `rules` 后的静态 TCP 牵引 `(port, scheme)` 条目 | 每沙箱 `8` 个端口（同端口单 scheme） |

等价目标按最终 map key 去重。例如 `198.51.100.1` 和 `198.51.100.1/32` 只算一个 IP key；共享同一 `(port, scheme)` 的多条域名规则共用 `mvm_meta.l7_ports` 中的同一个槽位。

超限错误会包含最终 map 计数器、实际数量和最大值：

```text
network.allow_out_v3 exceeds maximum entries: got 8193, max 8192
network.deny_out exceeds maximum entries: got 8193, max 8192
```

## 配置语法

### `allow_out`

`allow_out` 用来表达 L3/L4 网络可达性，支持：

- IPv4 地址，例如 `1.1.1.1`，内部按 `/32` 处理。
- IPv4 CIDR，例如 `203.0.113.0/24`。
- 普通 DNS 域名，例如 `api.example.com`。
- 前缀 `*.` 通配域名，例如 `*.example.com`。

通配域名只匹配子域，不匹配 apex 域名：

| 配置 | 匹配 | 不匹配 |
| --- | --- | --- |
| `*.example.com` | `api.example.com`、`a.b.example.com` | `example.com` |
| `example.com` | `example.com` | `api.example.com` |

域名会被转换成小写并去掉尾部的 `.`。只支持合法 DNS 域名；类似 `999.999.999.999` 这种 dotted-decimal 但不是合法 IPv4 的值会被拒绝或忽略。

当 `allow_out` 包含 DNS 域名时，请求必须同时建立 deny-all 兜底。可以二选一：

- 设置 `allow_internet_access=false`，CubeVS 会自动把 `0.0.0.0/0` 写入 `deny_out`。
- 或者显式在 `deny_out` 中包含 `0.0.0.0/0`。

这是因为域名 `allow_out` 与 `network.rules` 只会将已配置的 TCP 端口静态牵引至 CubeEgress。如果没有 deny-all 兜底，非牵引端口、UDP/ICMP 以及直连 IP 流量仍会被默认放行，域名白名单就会失去收口意义。

为了让域名能够被解析，只要策略中出现域名（`allow_out` 中的域名，或 L7 规则的 `host` / `sni`），Cubelet 就会同时放行沙箱的 DNS resolver。resolver 只放行 UDP 和 TCP 的 53 端口，相当于额外加上 `<resolver>:53:udp` 和 `<resolver>:53:tcp`，resolver 的其他端口仍被拒绝。由早期版本创建的沙箱会保留放行全部端口的 resolver 条目，直到下一次更新策略。

#### 限定端口和协议的条目

`allow_out` 条目可以把单个 IPv4 地址限定到 L4 端口和协议，或把域名限定到 L7/TLS 协议和端口：

| 条目 | 放行 |
| --- | --- |
| `203.0.113.10:993:tcp` | 直出 L4：只放行到 `203.0.113.10` 的 TCP 993 |
| `8.8.8.8:53:udp` | 直出 L4：只放行到 `8.8.8.8` 的 UDP 53 |
| `8.8.8.8:icmp` | 直出 ICMP：只放行到 `8.8.8.8` 的 ICMP echo |
| `api.example.com`（裸域名） | 牵引至 CubeEgress `{80/http, 443/https}` |
| `api.example.com:8080:http` | 牵引至 CubeEgress HTTP 监听端口 8080 |
| `api.example.com:8443:https` | 牵引至 CubeEgress HTTPS 监听端口 8443 |
| `*.example.com:9443:tls` | 牵引至 CubeEgress TLS SNI 透传监听端口 9443 |

规则：

- **IP 目标**仅支持 L4 协议（`<ip>:<port>:tcp`、`<ip>:<port>:udp`、`<ip>:icmp`，支持 `/32`）。拒绝更宽的 CIDR 及 `http`/`https`/`tls`。
- **带端口的域名目标**仅支持 L7/TLS scheme（`<domain>:<port>:http|https|tls`），拒绝原始 L4 协议（`tcp`、`udp`、`icmp`）。
- 端口是 1-65535 的十进制数，不能有前导 0。协议/scheme 名不区分大小写。
- 单个沙箱内，所有 `allow_out` 域名与 `network.rules` 共享同一端口时必须使用同一 scheme（`http`/`https`/`tls`），且每沙箱去重后的牵引端口总数不超过 **8** 个。
- **重叠互斥**：若 `allow_out` 域名与 `network.rules` 在同一端口上域名集合相交（含 `*.base` 或 `*`），请求将被 `400 Bad Request` 拒绝——请在该端口的 `network.rules` 中统一描述规则。
- `deny_out` 不接受限定端口的条目。
- 只要策略包含 `allow_out` 域名或 `network.rules`，必须同时启用 deny-all 兜底（`allow_internet_access=false` 或 `deny_out` 包含 `0.0.0.0/0`）。

### `rules`

`rules` 由 CubeEgress 执行。每条规则通常包含：

- `name`：规则名，用于审计和模板合并。
- `match.scheme`：`http`、`https` 或 `tls`（仅按 SNI 做 TLS 透传，不终止 TLS）。
- `match.port`：可选目的端口（`1-65535`）。设置时必须同时设置 `match.scheme`；当 `match.scheme` 为 `"tls"` 时必填。
- `match.sni`：TLS SNI。支持普通域名、`*.` 通配域名，以及单独的 `*`。
- `match.host`：HTTP Host（`scheme: "tls"` 禁止设置）。支持域名、`host:port`、IPv4、IPv4 CIDR、`*.` 通配域名，以及单独的 `*`。
- `match.method`：HTTP 方法列表（`scheme: "tls"` 禁止设置），方法之间是 OR。
- `match.path`：默认精确匹配；尾部 `*` 表示前缀匹配，例如 `/v1/*`（`scheme: "tls"` 禁止设置）。
- `action.allow`：`true` 放行，`false` 拒绝。
- `action.audit`：审计级别，例如 `metadata`、`full`、`none`。
- `action.inject`：可选 header 注入，仅在 allow 且 HTTPS 满足 `Host == SNI` 时生效（`scheme: "tls"` 禁止设置）。

多个字段之间是 AND 关系。例如同时设置 `scheme=https`、`sni=api.example.com`、`method=["POST"]`、`path=/v1/*`，表示这些条件都满足才匹配。

### 通配 `*`

`host="*"` 或 `sni="*"` 匹配规则牵引 TCP 端口上的所有 host/SNI。它和 `*.example.com` 不同，后者仍然只匹配子域。

需与 `allow_internet_access=false`（或 `deny_out=["0.0.0.0/0"]`）配合使用。规则写了 `port` + `scheme` 时会牵引该 TCP 端口至 CubeEgress；省略 `port` 时按 scheme 取默认端口（`http` → 80，`https` → 443）；两者都省略则牵引 TCP/80（`http`）和 TCP/443（`https`）。所有非牵引端口、UDP 和 ICMP 仍由 L4 层 deny-all 阻断。

`*` 可以带凭证注入，校验与具名主机相同（放行的 HTTPS 且满足 `Host == SNI`）。排在前面的精确域名和 `*.example.com` 规则仍然优先于 `*`。

## 控制面合并与下发流程

从用户请求到 eBPF map 与 CubeEgress，大致流程如下：

```mermaid
flowchart TD
    A[SDK/API request] --> B[CubeAPI validate & map request]
    B --> C[CubeMaster request]
    C --> D[Merge template CubeNetworkConfig]
    D --> E[Cubelet NetworkRuntime EnsureNetwork]
    E --> F[Synthesize CubeEgress rules from allow_out domains + rules]
    F --> G[Push per-sandbox rules + global_egress to CubeEgress]
    E --> H[Build MVMOptions: static IP allow_out/deny_out + L7SteerPorts]
    H --> I[CubeVS AddTAPDevice / UpsertTAPDevice]
    I --> J[Validate final unique map keys & <= 8 steered ports]
    J --> K[allow_out_v3 / deny_out / ifindex_to_mvmmeta.l7_ports]
```

### 1. CubeAPI 映射和转发

CubeAPI 接收用户的 `SandboxNetworkConfig`，校验语法、同端口单 scheme 唯一性、每沙箱 8 端口上限、Option A 域名重叠互斥（同端口 `allow_out` 域名与 `rules` 互斥）、`scheme: "tls"` 约束以及 deny-all 要求，然后转发 `allow_out`、`deny_out` 和 `rules` 给 CubeMaster：

```python
network={
    "allow_out": ["api.example.com"],
    "deny_out": ["0.0.0.0/0"],
    "rules": [...],
}
```

### 2. CubeMaster 与模板合并

如果模板里也带了 `CubeNetworkConfig`，CubeMaster 会把模板配置和用户请求配置合并：

- `allowInternetAccess`：如果请求中显式设置，则覆盖模板值。
- `allowOut`：把请求列表追加到模板列表后，并按字符串去重。
- `denyOut`：把请求列表追加到模板列表后，并按字符串去重。
- `rules`：请求规则会排在模板规则之前。若两者包含相同的 `name`，由于规则列表采用 first-match-wins 机制，CubeEgress 会优先匹配请求规则；同名的模板规则不会被覆盖或删除，而是保留在合并后列表的后续位置。

合并后的 `CubeNetworkConfig` 会发给 Cubelet 内置 network runtime，在合并后再次校验跨规则不变量，并下发给 CubeEgress 与 CubeVS。

### 3. Cubelet 内置 network runtime 合成规则与端口牵引

Cubelet 内置 network runtime 收到 `CubeNetworkConfig` 后生成两份下发内容：

1. **CubeEgress 策略**（推送至 `:9091` 并同步至 `:9092` 的 `stream` 子系统）：
   - 显式 `network.rules` 排在前面（保持 first-match-wins 顺序）。
   - 每条 `allow_out` 域名条目合成为 CubeEgress 放行规则：
     - 裸域名（`example.com`、`*.example.com`）→ `{80/http, 443/https}` 放行规则。
     - 带端口域名（`example.com:8443:https`、`*.example.com:9443:tls`）→ 对应 `(port, scheme)` 放行规则。
   - 若策略包含域名 `allow_out` 或 `rules` 但未配置 CubeEgress 或无法连通，Cubelet **失败关闭**并拒绝创建/更新沙箱。
2. **CubeVS `MVMOptions`**：
   - `AllowInternetAccess`：未设置时默认 `true`。
   - `AllowOut`：静态 IPv4/CIDR 与 L4 限定端口 IP 条目（`<ip>:<port>:tcp|udp`、`<ip>:icmp`）；存在域名规则时自动追加沙箱 DNS resolver 的 `:53:udp` 与 `:53:tcp`。
   - `DenyOut`：静态 IPv4/CIDR 拒绝条目（`allow_internet_access=false` 时含 `0.0.0.0/0`）。
   - `L7SteerPorts`：合并 `allow_out` 域名与 `rules` 后的去重 `(port, scheme)` 表（每沙箱最多 8 个端口，同端口单 scheme）。

### 4. CubeVS map 写入

Cubelet 内置 network runtime 最终把不同来源写入 CubeVS map：

| 来源 | 写入位置 | 转发路径 | 作用 |
| --- | --- | --- | --- |
| `allow_out` IPv4/CIDR | `allow_out_v3[ifindex]` | 直出 SNAT | 允许直接 L3/L4 出网（优先级高于通配 L7 端口牵引）。 |
| `allow_out` 限定端口的 IP（`ip:port:proto`、`ip:icmp`） | `allow_out_v3[ifindex]` 中的 `(ip, port, proto)/56` 精确行 | 直出 SNAT | 只放行该端口和协议，走普通 NAT。 |
| `allow_out` 域名（裸域名或 `<domain>:<port>:http\|https\|tls`） | `ifindex_to_mvmmeta[ifindex].l7_ports` + CubeEgress 合成规则 | CubeEgress（`:8080`/`:8443`/`:8444`） | 将对应 TCP 端口静态牵引至 CubeEgress 执行 SNI/Host 校验。需配合 deny-all 兜底。 |
| `rules[]`（`http` / `https` / `tls`） | `ifindex_to_mvmmeta[ifindex].l7_ports` + CubeEgress 规则 | CubeEgress（`:8080`/`:8443`/`:8444`） | 将对应 TCP 端口静态牵引至 CubeEgress 执行完整 match/action/inject/audit。需配合 deny-all 兜底。 |
| `deny_out` | `deny_out[ifindex]` | 拒绝（TCP RST / Drop） | 拒绝匹配目的 IP/CIDR 的流量，除非先命中 `allow_out_v3` 或 `l7_ports`。 |
| `allow_internet_access=false` | `deny_out[ifindex]` | 拒绝 | 写入 `0.0.0.0/0` deny-all 兜底。 |
| 平台全局策略（开启时） | `global_allow_out` / `global_deny_out` | 最先执行 | 集群级黑名单（RFC 6890 + 节点本地地址）与管理员豁免，并同步至 CubeEgress。 |

Cubelet 写入的所有 `allow_out_v3` 条目均为静态条目（`expires_at_ns == 0`）；CubeVS 不再维护动态 DNS 学习行。

## 更新运行中沙箱的策略

`PUT /sandboxes/{sandboxID}/network` 用于替换正在运行的沙箱的出站策略。请求体就是创建时那个 `network` 对象，且语义是**整体替换而不是增量打补丁**：没传的字段会被清空。

```bash
curl -X PUT "$CUBE_API/sandboxes/$SANDBOX_ID/network" \
  -H 'Content-Type: application/json' \
  -d '{"allowInternetAccess": false, "allowOut": ["api.example.com"], "denyOut": ["0.0.0.0/0"]}'
```

::: warning 省略 `allowInternetAccess` 会恢复公网访问
「没传就清空」这条规则作用在这个开关上时比其他字段更容易踩到：清空意味着回到「未显式设置」，而它的默认值是允许出网，于是 `0.0.0.0/0` 的 deny-all 会被撤掉。也就是说，一个创建时带 `allow_internet_access=false` 的沙箱，只要有一次更新没有重新写上这个字段，就会重新能访问公网 —— 即使这次更新本来只想改 `allowOut`。（内置的内部网段保护仍然生效，恢复的只是公网出网。）

这里没有更省事的写法：`denyOut` 同样是没传就清空，所以改用显式的 `"denyOut": ["0.0.0.0/0"]` 也一样得每次都带上。要让沙箱保持隔离，每次更新都必须发送完整的期望策略，其中包括 `"allowInternetAccess": false`。
:::

注意这里策略字段在**顶层**，而不是像创建沙箱那样嵌在 `network` 里。这是为了和 E2B 的更新接口一致，让按任一 SDK 写的客户端都能命中同一个线上格式；E2B 自己的创建接口和我们一样是嵌套的，所以这处不一致来自上游而非我们。`allowPublicTraffic` 和 `maskRequestHost` 是 CubeSandbox 扩展，E2B 的更新 schema 里没有。

`rules` 两种形状都接受：CubeEgress 的规则数组，或 E2B 的 `{host: [{transform: {headers: {...}}}]}` 映射。数组是规范形式，因为 E2B 的映射表达不了拒绝判决、审计级别，以及除 host 之外的任何匹配条件 —— 把我们的规则塞成那个形状会静默丢掉它们。E2B 的映射会被转换成等价的放行加注入规则，命名为 `e2b-transform-<host>`。

各 SDK 分别暴露为 `sandbox.update_network(...)`（Python）、`sandbox.updateNetwork(...)`（Node）和 `sandbox.UpdateNetwork(...)`（Go），三者都把整份策略作为**一个对象**传入、`allow_internet_access` 包含在其中 —— 和 E2B 的 `update_network` 形状一致。

### 已经建立的连接会怎样

和单纯重写 map 不同，更新也会作用到已有流量。每个沙箱带一个策略代际（`mvm_meta.policy_version`），在 CubeEgress 和 CubeVS map 都写入新策略之后才递增。每条 session 会缓存自己被放行时的代际，因此每次更新后，存量流的下一个包会被重新判定一次，且只判定一次：

- **仍然放行且判决不变** —— session 被重新盖上新代际后照常继续。这是常见情况，每条流每次更新只多付一次策略查表。
- **不再放行，或判决发生变化**（例如某个 host 在普通 SNAT 和 L7 代理之间切换）—— session 立即作废：出入两个方向的连接跟踪记录都被删掉，因此回包不再投递，该 4 元组也立刻空出来可供重连。TCP 会收到 RST，与这里对其他所有不可达 TCP 报文的处理方式一致，让 guest 立即失败而不是卡在重传上；UDP 和 ICMP 没有可 reset 的东西，直接丢弃。

判决发生变化时选择作废而不是迁移这条流，是因为 SNAT 路径和 L7 路径对回包元组、以及由谁来终结这条 TCP 连接这两件事的理解并不一致。随后的重连会像任何新流一样按新策略判定。

重判是由流量驱动的，不是主动推送的：一条空闲的存量连接要等沙箱下一次在它上面发包时才会被判定。因此一条打开但一直不说话的连接会留在 session 表里，直到它再次发包或按正常超时被回收。

有两点需要提前规划：

- **删掉一个域名立即生效。** Cubelet 会立刻将新规则列表推送给 CubeEgress（被移除域名的后续 HTTP/HTTPS/TLS 握手立即被拒），同时从 `mvm_meta.l7_ports` 移除不再使用的端口并递增 `policy_version`（牵引方式或判决发生变化的存量连接在下一次发包时立刻作废）。
- **更新在多个平面之间不是事务性的。** 先更新 CubeEgress，再更新 CubeVS，最后才写持久化状态，因此中途失败时沙箱所处的状态不会比「新旧策略的并集」更宽松。重放同一个请求即可收敛；Cubelet 重启后会重新应用最后一次成功持久化的策略。

## `from_cube` 如何判断和转发

`from_cube` 是挂在沙箱 TAP ingress 上的 TC eBPF 程序。每个沙箱发出的包都会先进入这里。处理顺序可以理解为下面几个阶段。

```mermaid
flowchart TD
    A[Packet from sandbox TAP] --> B{IPv4?}
    B -->|No, ARP| C[ARP proxy reply]
    B -->|No, other| X[Drop]
    B -->|Yes| D[Lookup sandbox metadata]
    D --> E{Destination is sandbox gateway?}
    E -->|Yes| F[Internal cube-dev path]
    E -->|No| G{Local port-mapping reply?}
    G -->|Yes| H[SNAT to host mapped port and redirect]
    G -->|No| GP{Platform global policy}
    GP -->|Denied| J[TCP RST / Drop non-TCP]
    GP -->|Allowed| A1{Static allow_out_v3 match?}
    A1 -->|Yes| Q[TCP/UDP/ICMP NAT]
    A1 -->|No| L{TCP + mvm_meta.l7_ports match?}
    L -->|Yes| M[Mark http/https/tls & redirect to cube-dev ingress]
    L -->|No| D1{deny_out match?}
    D1 -->|Yes, TCP| J
    D1 -->|Yes, non-TCP| K[Drop]
    D1 -->|No| Q
    Q --> R[Redirect host NIC]
```

### 1. 非 IPv4 和 ARP

CubeVS 主要处理 IPv4 出网。ARP 请求会由 eBPF 直接构造 ARP reply，使沙箱认为网关存在。其他非 IPv4 包和 IPv4 分片包会被丢弃。

### 2. 访问沙箱网关 / cube-dev

如果目的地址是沙箱网关 `169.254.68.5`，这是内部到 `cube-dev` 的路径，不按普通公网出站策略处理。当前逻辑只允许：

- ICMP echo（ping）。
- TCP 非 SYN 包。

TCP SYN 和其他协议会被丢弃。允许的内部包会被 DNAT 到 `cubegw0_ip`，再重定向到 `cube-dev`。

### 3. 本地端口映射回包路径

对来自已映射沙箱监听端口的 TCP 流量，`from_cube` 仅在存在对应活跃入站端口映射会话时执行端口 SNAT 并重定向到宿主机网卡。会话消失之后（包括超时回收），后续回包会被丢弃。

### 4. 出站网络策略

普通外部流量会先校验平台全局策略（`global_allow_out` → `global_deny_out`）。被全局拒绝的流量会立即拦截（TCP 返回 RST 并清理会话，非 TCP 直接丢弃）。

通过平台全局策略的流量进入沙箱级判断：

1. 用 `(目的 IP, 目的端口, 协议)` 在 `allow_out_v3[ifindex]` 中做 LPM 查找，最长匹配优先：精确 `(ip, port, proto)/56` 行（限定端口 L4 IP 条目）或 `ip/32`/网段行。
   - 命中：直接走 SNAT 放行。显式静态 IP `allow_out` 条目优先于通配 L7 端口牵引，因此直连 IP 不会被意外 MITM。
2. 未命中 `allow_out_v3` 且为 TCP，同时 `mvm_meta.policy_flags` 置位了 `POLICY_FLAG_L7_STEER_ENABLED` 时，扫描 `mvm_meta.l7_ports`（最多 8 项）匹配目的 TCP 端口：
   - 命中：按条目 scheme 打 mark（`0xCE010000` HTTP / `0xCE020000` HTTPS / `0xCE030000` TLS）并重定向至 `cube-dev` ingress 交给 CubeEgress。
3. 均未命中时，用目的 IP 在 `deny_out[ifindex]` 中做 LPM 查找：
   - 命中：拒绝。
4. 仍未命中：默认走 SNAT 放行。

对于被拒绝的包：

- TCP：CubeVS 会尽量原地构造一个 TCP RST 回给沙箱，所以用户态通常看到的是 `Connection refused` 或连接立即失败，而不是长时间 timeout。
- UDP/ICMP：直接丢弃。

::: tip TCP 非 SYN 无 session 的处理
对 TCP 出站 NAT 来说，只有 `SYN && !ACK && !FIN && !RST` 的首包才能创建新 session。后续 TCP 包必须能在 `egress_sessions` 中查到已有 session。若沙箱发出一个非 SYN 的 TCP 包但没有 session，CubeVS 会返回 TCP RST，而不是为它新建连接。

这个逻辑发生在 `from_cube` 方向。`from_world` 方向只对已有 `ingress_sessions` 做回包反向 NAT，没有命中的包通常放行给内核继续处理，而不是执行出站策略拒绝。
:::

### 5. 静态 L7/TLS 代理牵引路径

当 TCP 报文命中 `mvm_meta.l7_ports` 中的条目（且未命中静态 `allow_out_v3` IP 行）时，CubeVS 为其打上对应 mark（`0xCE010000` HTTP / `0xCE020000` HTTPS / `0xCE030000` TLS）并将原始报文重定向到 `cube-dev` ingress。宿主机 TPROXY 规则（`mangle/TRANSPROXY`）按 `iif cube-dev + mark` 匹配，将连接交给 CubeEgress（`:8080` HTTP / `:8443` HTTPS MITM / `:8444` TLS SNI 透传）。

宿主机 `filter/FORWARD -i cube-dev -j DROP`（由 Cubelet 与 `cube-egress-iptables-init.sh up` 共同安装，且 `down` 时刻意保留）构成失败关闭防线：即使 TPROXY 规则缺失或被宿主机防火墙重载清空，重定向到 `cube-dev` 的报文也不会静默转发导致 fail-open。

### 6. 普通 NAT/session 路径

不进入 L7 牵引的 TCP/UDP/ICMP 会走 CubeVS NAT/session：

- TCP：只有 SYN 首包创建 session；后续包更新 TCP conntrack 状态。
- UDP：首个出站包创建 `UNREPLIED` session，收到回包后进入 `REPLIED`。
- ICMP：只处理 Echo Request，identifier 用作类似端口的 session key。

SNAT 会把沙箱内部源地址 `169.254.68.6` 改写为宿主机可路由的 SNAT IP，并分配动态源端口，然后重定向到宿主机网卡。

## 静态 L7 端口牵引与 CubeEgress 域名校验

CubeVS **不再在 eBPF 中执行 DNS 拦截或 IP 学习**。域名策略（`allow_out` 域名与 `network.rules`）完全由 **CubeVS 静态端口牵引 + CubeEgress 协议层强制校验** 端到端实现：

1. **沙箱 DNS 保持普通 UDP/TCP 53 端口转发**：只要沙箱配置了域名规则，Cubelet 会自动将 `<resolver>:53:udp` 和 `<resolver>:53:tcp` 写入 `allow_out_v3`，在 `allow_internet_access=false` 下无需任何 eBPF DNS 状态，DNS 回包路径也不再依赖 Cubelet 进程存活。
2. **CubeVS 静态牵引配置的 TCP 端口**：发往 `mvm_meta.l7_ports` 中任意端口的 TCP SYN 都会进入 CubeEgress（`:8080` HTTP、`:8443` HTTPS MITM 或 `:8444` TLS SNI 透传）。未牵引的 TCP 端口、UDP（如 UDP/443 上的 QUIC/HTTP3）以及 ICMP 会被沙箱的 `0.0.0.0/0` deny-all 拦截，除非静态 IP `allow_out` 显式放行。
3. **CubeEgress 在连接上游前完成身份与请求校验**：
   - **HTTPS（`:8443`）**：在 `ssl_certificate_by_lua` 签发 leaf 证书前预检 TLS SNI；强制校验 `Host == SNI`（忽略大小写与尾部 `.`）；拒绝含编码斜杠/点、分号、反斜杠、重复斜杠、点段或控制字符的歧义路径；按顺序匹配 `rules` + 合成 `allow_out` 规则；仅在放行的 HTTPS 且满足 `Host == SNI` 时执行 `inject`。
   - **HTTP（`:8080`）**：规范化 `Host`（去除端口与尾部 `.`）、拦截歧义路径并按顺序匹配规则。
   - **TLS 透传（`:8444`）**：在 `preread_by_lua` 读取 ClientHello SNI 并匹配 `scheme="tls"` 规则，原样透传加密字节流（保留上游原始证书与 mTLS）。
4. **独立上游 DNS 解析 + `global_egress` 校验**：CubeEgress 绝不盲信沙箱原始目的 IP（防止伪造目的 IP 绕过域名规则或访问内网）。`upstream_resolver.lua` 会对校验通过的域名独立解析上游 DNS，并按同步的节点 `global_egress` 策略校验解析出的 IP（首次同步前默认对 RFC 6890 + 沙箱网段失败关闭）。

## 哪些流量会进入 CubeEgress

| 流量 | 是否进入 CubeEgress | 原因 |
| --- | --- | --- |
| 发往 `mvm_meta.l7_ports` 中端口的 TCP（如裸域名/`rules` 的 `80`/`443`，或 `<domain>:<port>:http\|https\|tls` / `rules[].match.port` 自定义端口），且目的 IP 未命中静态 `allow_out_v3` | 是 | 由 `from_cube` 打 mark 并经 TPROXY 送入 CubeEgress `:8080` / `:8443` / `:8444`。 |
| 命中静态 IP/CIDR 或限定端口 L4 IP `allow_out` 条目（如 `203.0.113.10`、`203.0.113.10:993:tcp`）的流量 | 否 | 静态 `allow_out_v3` 优先级高于通配 L7 端口牵引，直接走 SNAT。 |
| 发往非牵引端口（既不在 `mvm_meta.l7_ports` 也不在静态 `allow_out_v3`）的 TCP | 否 | 由 `deny_out` 判定（deny-all 下返回 TCP RST）。 |
| 发往配置 resolver 的 UDP/53 DNS 查询 | 否 | 通过自动写入 `allow_out_v3` 的 `<resolver>:53:udp` / `:53:tcp` 走普通 NAT。 |
| 到仅由域名 `allow_out` 或 `rules` 放行主机的 UDP/ICMP（含 UDP/443 QUIC/HTTP3） | 否 | L7/TLS 端口牵引仅作用于 TCP，deny-all 下被拦截（除非静态 IP `allow_out` 覆盖）。 |
| 被 `global_deny_out` 拒绝（且未被 `global_allow_out` 豁免）的流量 | 否 | 在进入沙箱规则前即被 CubeVS 拒绝。 |
| `from_world` 回包 | 否 | 回包方向按 session 做反向 NAT。 |

举例：

```python
rules = [
    Rule(
        name="allow_api",
        match=Match(scheme="https", sni="api.example.com", host="api.example.com"),
        action=Action(allow=True),
    )
]
```

配合 `allow_internet_access=False` 时，访问流程是：

1. Cubelet 将规则推送给 CubeEgress，并把 `(443, https)` 写入 `mvm_meta.l7_ports`（同时将 resolver `:53` 写入 `allow_out_v3`、`0.0.0.0/0` 写入 `deny_out`）。
2. 沙箱通过普通 UDP/53 NAT 解析 `api.example.com` 并发起 TCP/443 连接。
3. `from_cube` 在 `mvm_meta.l7_ports` 命中端口 `443`，打 mark `0xCE020000` 并重定向到 `cube-dev`。
4. 宿主机 TPROXY 将连接送入 CubeEgress `:8443`。
5. CubeEgress 预检 SNI `api.example.com`、校验 `Host == SNI`、匹配规则、独立解析上游 DNS 并通过 `global_egress` 校验后转发请求。

## 常见配置示例

### 示例 1：完全禁止公网

适合纯离线代码执行、数据处理等场景：

```python
from cubesandbox import Sandbox

with Sandbox.create(
    template="tpl_xxx",
    allow_internet_access=False,
) as sb:
    result = sb.commands.run("curl -m 2 https://example.com")
    print(result.stderr)
```

效果：

- CubeVS 安装 `0.0.0.0/0` deny-all。
- 没有显式 `allow_out` 或 L7 目标时，普通外部访问都会被拒绝。
- TCP 通常快速收到 RST；UDP/ICMP 通常被 drop。

### 示例 2：只允许访问固定 IP/CIDR

适合只允许访问固定出口服务、内网服务或指定 DNS server 的场景：

```python
from cubesandbox import Sandbox

with Sandbox.create(
    template="tpl_xxx",
    allow_internet_access=False,
    network={
        "allow_out": [
            "1.1.1.1/32",
            "203.0.113.0/24",
        ],
    },
) as sb:
    sb.commands.run("curl http://1.1.1.1")
```

效果：

- `1.1.1.1/32` 和 `203.0.113.0/24` 写入 `allow_out_v3`。
- `0.0.0.0/0` 在 `deny_out` 中作为兜底拒绝。
- allow 优先级高于 deny，所以这两个目标仍然可访问。

### 示例 3：默认允许公网，但拒绝敏感地址段

适合保留一般公网访问，同时阻断元数据地址或敏感内网：

```python
from cubesandbox import Sandbox

with Sandbox.create(
    template="tpl_xxx",
    allow_internet_access=True,
    network={
        "deny_out": [
            "169.254.169.254/32",
            "10.0.0.0/8",
        ],
    },
) as sb:
    sb.commands.run("curl https://example.com")
```

效果：

- 未命中 deny 的公网目标默认允许。
- 命中 `deny_out` 的目标被拒绝。
- 如果某个目标同时也被 `allow_out` 放行，则 allow 优先。

### 示例 4：只允许访问指定域名

适合“只允许访问某几个域名，但不做 HTTP 请求级检查”的场景：

```python
from cubesandbox import Sandbox

with Sandbox.create(
    template="tpl_xxx",
    allow_internet_access=False,
    network={
        "allow_out": [
            "api.github.com",
            "*.example.com",
        ],
    },
) as sb:
    sb.commands.run("curl https://api.github.com")
```

效果：

- Cubelet 将 `api.github.com` 和 `*.example.com` 合成为 CubeEgress `{80/http, 443/https}` 放行规则，并将 `(80, http)`、`(443, https)` 写入 `mvm_meta.l7_ports`。
- TCP/80 与 TCP/443 被牵引至 CubeEgress，由其校验 SNI/Host 并独立解析上游 DNS。
- 80/443 上的其他域名会被 CubeEgress 拒绝；其余 TCP 端口、UDP 和 ICMP 由 CubeVS `0.0.0.0/0` 拒绝。

### 示例 5：使用 L7 规则限制 HTTP 方法和路径

适合只允许调用某个 API 的特定路径：

```python
from cubesandbox import Sandbox, Rule, Match, Action

rules = [
    Rule(
        name="allow_deepseek_chat",
        match=Match(
            scheme="https",
            sni="api.deepseek.com",
            host="api.deepseek.com",
            method=["POST"],
            path="/v1/*",
        ),
        action=Action(allow=True, audit="metadata"),
    ),
]

with Sandbox.create(
    template="tpl_xxx",
    allow_internet_access=False,
    network={"rules": rules},
) as sb:
    sb.commands.run("curl -s https://api.deepseek.com/v1/chat/completions")
```

效果：

- `(443, https)` 写入 `mvm_meta.l7_ports`，完整规则下发至 CubeEgress。
- TCP/443 进入 CubeEgress `:8443`。
- CubeEgress 校验 SNI、`Host == SNI`、`method` 和 `path` 后，连接独立解析出的上游 IP。

### 示例 6：L7 deny 返回请求级 403

如果希望对某类 HTTP/HTTPS 请求返回明确的请求级拒绝，而不是网络层 drop，可以写 deny 规则：

```python
from cubesandbox import Sandbox, Rule, Match, Action

rules = [
    Rule(
        name="deny_example_subdomains",
        match=Match(scheme="https", sni="*.example.net"),
        action=Action(allow=False, audit="metadata"),
    ),
]

with Sandbox.create(
    template="tpl_xxx",
    allow_internet_access=False,
    network={"rules": rules},
) as sb:
    sb.commands.run("curl -i https://api.example.net")
```

效果：

- 虽然 `action.allow=False`，但 `(443, https)` 仍会被静态牵引至 CubeEgress。
- CubeEgress 匹配 deny 规则后拒绝请求（SNI 预检或 HTTP 403）并记录审计日志。

### 示例 7：混合静态 IP allow、域名 allow 和 L7 rules

```python
from cubesandbox import Sandbox, Rule, Match, Action

rules = [
    Rule(
        name="allow_payment_api",
        match=Match(
            scheme="https",
            sni="pay.example.com",
            host="pay.example.com",
            method=["POST"],
            path="/api/payments/*",
        ),
        action=Action(allow=True, audit="full"),
    ),
]

with Sandbox.create(
    template="tpl_xxx",
    allow_internet_access=False,
    network={
        "allow_out": [
            "1.1.1.1/32",        # 静态直连 IP 服务
            "downloads.example.com",
        ],
        "deny_out": ["203.0.113.0/24"],
        "rules": rules,
    },
) as sb:
    sb.commands.run("curl https://pay.example.com/api/payments/create")
```

效果：

- `1.1.1.1/32` 静态写入 `allow_out_v3`，直接走 SNAT（不进 CubeEgress）。
- `downloads.example.com` 合成为 CubeEgress `{80/http, 443/https}` 放行规则（与 `pay.example.com` 无重叠）。
- `pay.example.com` 在 CubeEgress 中由 `allow_payment_api` 判定（TCP/443 仅放行 `POST /api/payments/*`）。
- `203.0.113.0/24` 在 L4 被拒绝，除非更具体的 IP 先命中了 `allow_out_v3`。

## 行为速查表

| 配置 | 目标 | 结果 |
| --- | --- | --- |
| `allow_internet_access=True`，无 `allow_out`/`deny_out`/`rules` | 普通公网 IP | 默认允许，走 NAT。 |
| `allow_internet_access=False`，无 allow | 任意公网 IP | 被 `0.0.0.0/0` 拒绝。TCP RST，非 TCP drop。 |
| `allow_internet_access=False` + `allow_out=["1.1.1.1"]` | `1.1.1.1` | 命中静态 `allow_out_v3`，走 NAT。 |
| `allow_internet_access=False` + `allow_out=["api.example.com"]` | `api.example.com` 的 TCP/80 或 TCP/443 | 牵引至 CubeEgress，经 SNI/Host 校验及独立上游 DNS 解析后放行。 |
| `allow_internet_access=False` + `allow_out=["203.0.113.10:993:tcp"]` | `203.0.113.10` | 只放行 TCP 993，走 NAT。其他端口、UDP 和 ICMP 被拒绝。 |
| `allow_internet_access=False` + `allow_out=["imap.example.com:993:tls"]` | `imap.example.com:993` | 牵引至 CubeEgress `:8444`（仅 SNI TLS 透传，不做 MITM）。原始 `imap.example.com:993:tcp` 返回 400 拒绝。 |
| `allow_out=["api.example.com"]` + 针对 `api.example.com` 443 的 `rules` | - | 返回 `400 Bad Request` 拒绝（Option A 重叠互斥 —— 请统一在 `rules` 中表达）。 |
| `allow_internet_access=False` + `rules` 中有 `sni="api.example.com"` | `api.example.com:443` | 通过 `mvm_meta.l7_ports` 将 TCP/443 牵引至 CubeEgress `:8443`。 |
| `allow_internet_access=False` + `rules` 中有 `sni="api.example.com"` | `api.example.com` 的 UDP/443（QUIC）或 ICMP | 拒绝：L7/TLS 端口牵引仅作用于 TCP。 |
| `allow_internet_access=True` + `allow_out=["api.example.com"]` 或 `rules`（且 `deny_out` 无 `0.0.0.0/0`） | - | 返回 `400 Bad Request` 拒绝（必须配合 deny-all 兜底）。 |
| `deny_out=["203.0.113.0/24"]` | `203.0.113.10` | 若未先命中 allow，则拒绝。 |
| `allow_out=["203.0.113.10"]` + `deny_out=["203.0.113.0/24"]` | `203.0.113.10` | `allow_out_v3` 优先，允许。 |
| `allow_out=["*.example.com"]` | `example.com` | 不匹配。 |
| `allow_out=["*.example.com"]` | `api.example.com` | 匹配。 |

## 观测与排障

### 查看 CubeVS map

`cubevsmapdump` 是宿主机侧查看 CubeVS 业务 map 的工具。发布/安装包会把它安装到正常命令路径中，部署节点上直接使用即可：

```bash
sudo cubevsmapdump --list-maps
sudo cubevsmapdump --map global_allow_out,global_deny_out
sudo cubevsmapdump --map ifindex_to_mvmmeta,allow_out_v3,deny_out
sudo cubevsmapdump --ifindex tapxxx --map ifindex_to_mvmmeta,allow_out_v3,deny_out
```

常用字段：

| 字段 | 含义 |
| --- | --- |
| `global_allow_out` | 节点级平台全局白名单（`global_egress_policy.allow_out` + 自动展开的 `default_dns_servers` + `operator_allow_out`），仅豁免 `global_deny_out`。 |
| `global_deny_out` | 节点级平台全局黑名单（`global_egress_policy.deny_out` + `auto_deny_node_local=true` 时追加的节点本地网段），在沙箱策略前逐包校验。 |
| `ifindex_to_mvmmeta[].l7_ports` | 每沙箱静态 TCP `(port, scheme)` 牵引表（`http`、`https`、`tls`，最多 8 项）。 |
| `ifindex_to_mvmmeta[].policy_flags` | 开启静态端口牵引时包含 `POLICY_FLAG_L7_STEER_ENABLED`。 |
| `allow_out_v3[].entries[].cidr` | 静态 IP/CIDR 或精确 `(ip, port, proto)/56` L4 放行行。 |
| `deny_out` | 当前沙箱的 deny CIDR，包括用户配置或 `0.0.0.0/0` deny-all。 |

### 查看服务状态与 CubeEgress 健康检查

```bash
sudo systemctl status cube-sandbox-cubelet.service
sudo systemctl status cube-sandbox-cube-egress.service
sudo systemctl status cube-sandbox-cube-egress-net.service cube-sandbox-cube-egress-net-reconcile.timer
curl -i http://127.0.0.1:9091/admin/v1/health
sudo systemctl restart cube-sandbox-compute.target
```

`/admin/v1/health` 仅在 `http` 与 `stream` 两个子系统的 `bootstrap_status` 均达到 `"ready"` 或 `"skipped"` 时返回 **HTTP `200`**（`status: "ok"`）；在 `"pending"` 或 `"failed"` 状态期间数据面保持 fail-closed，健康检查返回 **HTTP `503`**（`status: "not_ready"`），并在后台周期性自动重试恢复。

## 平台全局出网策略

平台管理员无需重启 Cubelet，即可通过 `cubeopscli cluster global-egress` 或 CubeOps API（`/api/v1/cluster/network/global-egress-policy`）动态调整全集群的 `global_allow_out` 与 `global_deny_out`：

```bash
# 查看当前策略、revision 与各节点收敛状态
cubeopscli cluster global-egress get

# 通过 PUT 替换 allow_out 豁免列表（可带 --revision 做乐观并发控制）
cubeopscli cluster global-egress set --allow 10.96.0.10:53:udp --allow 10.96.0.10:53:tcp --allow 10.20.0.5:443:tcp --revision 1

# 从 JSON 或 YAML 文件整份更新策略
cubeopscli cluster global-egress set --file policy.yaml --revision 2

# 临时关闭或重新开启全局出网拦截（保留已配置规则，关闭时清空节点侧 BPF map）
cubeopscli cluster global-egress set --enabled=false --revision 3
cubeopscli cluster global-egress set --enabled=true --revision 4
```

使用说明：

- **新装默认关闭，先配规则再开启**：数据库为空时 CubeOps 仅初始化一次默认策略（`enabled` 默认 `false`，可通过 `CUBE_OPS_GLOBAL_EGRESS_ENABLED` / `cubeNode.network.globalEgressPolicy.enabled` 控制；同时预置 14 条 RFC 6890 非公网 `deny_out`、`auto_allow_default_dns: true`、`auto_deny_node_local: true`）。建议安装完成后先通过 `cubeopscli cluster global-egress set` 配好所需的 `allow_out`/`deny_out` 规则，再执行 `--enabled=true` 开启拦截。
- **纯 Pull 收敛**：OpsAgent 默认每 `10s`（`global_egress_reconcile_interval`）从 CubeOps 的 `GET /internal/v1/cluster/network/global-egress-policy` 拉取集群策略并原子写入 `dynamicconf/global-egress.json`；Cubelet 每 `5s` 定时重载该文件热更新 CubeVS eBPF map，并在心跳中上报 `applied_revision` / `last_error`（通过 `/api/v1/nodes` 暴露，并由 `cubeopscli cluster global-egress get` 按需汇总收敛状态）。
- **整份替换 PUT 与乐观锁**：`GET` 返回带版本号的完整策略，`PUT` 整份替换策略并要求传入 `revision`（版本冲突返回 `409 Conflict`）；`cubeopscli cluster global-egress set` 在使用行内参数时会在客户端自动完成读取-修改-写回。
- **显式 `enabled` 开关**：将 `enabled` 设为 `false` 会同时清空 `global_allow_out` 和 `global_deny_out` 两张 BPF map，同时保留数据库与策略文件中的规则，便于灰度切换或紧急回滚。
- **自动放行项**：平台默认 DNS（开启 `auto_allow_default_dns` 时自动放行 53 端口 TCP/UDP）和 `operator_allow_out`（现同时支持 IPv4 CIDR 与 `<ip>:<port>:tcp|udp`、`<ip>:icmp`）会自动加入 `global_allow_out`。
- **两层叠加语义**：`global_allow_out` 仅豁免 `global_deny_out`，沙箱自身的 `allow_out` / `deny_out` 仍然生效；`global_allow_out` 不允许配置 `0.0.0.0/0`。
- **升级与降级提示**：从旧版本升级时初始策略默认 `enabled: false`，不会影响存量私网/VPC 业务，待通过 `cubeopscli` 配好放行规则后再开启即可。回退到旧版本 Cubelet 前，需先移除 `common.operator_allow_out` 中的端口级条目（旧版仅支持纯 IPv4 CIDR）。
