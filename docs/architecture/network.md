# CubeVS Network Model

Cube-Sandbox isolates each sandbox with its own virtual network, giving every instance private connectivity to the outside world while enforcing per-sandbox security policies entirely in kernel space. The subsystem that makes this possible is **CubeVS** -- a purpose-built network virtualization layer composed of three eBPF programs, a set of shared BPF maps, and a Go control-plane library.

This document explains the architecture, traffic paths, NAT model, policy engine, and lifecycle management that together form the CubeVS network.

---

## 1. Architecture Overview

### 1.1 Design Goals

Traditional container networking stacks (Linux Bridge, OVS, iptables-based NAT) add per-packet overhead that grows with the number of tenants on a host. CubeVS replaces that stack with three small, cooperating eBPF programs attached at strategic points in the kernel data path:

- **No shared bridge or software switch** -- Each sandbox is directly attached to the kernel data path through its own TAP device, avoiding the broadcast domain and per-hop cost of bridge-based designs.
- **Kernel-space policy enforcement** -- Network policies are evaluated in eBPF before a packet ever reaches userspace, keeping CPU overhead minimal.
- **Scalable NAT** -- SNAT port allocation uses a lock-protected pool with collision-resistant insertion, avoiding the iptables rule explosion that plagues large deployments.

### 1.2 The Three BPF Programs

CubeVS attaches one BPF program to each of the three network boundaries a packet can cross on a host:

| Program | File | Attach Point | Direction | Role |
|---------|------|-------------|-----------|------|
| `from_cube` | `mvmtap.bpf.c` | TC ingress on each TAP device | Sandbox --> Host | Policy check, static L7/TLS port steering, SNAT, session creation, ARP proxy |
| `from_world` | `nodenic.bpf.c` | TC ingress on host NIC | External --> Host | Reverse NAT, port-mapping proxy |
| `from_envoy` | `localgw.bpf.c` | TC egress on cube-dev | Host --> Sandbox | Handle host-side traffic to sandboxes: transparent-proxy replies (CubeEgress) and host-originated probes |

### 1.3 The Go Control Plane

The `cubevs/` Go package wraps the BPF lifecycle:

- **`Init()`** loads and pins the three BPF object files, injects host-specific constants (IPs, MACs, interface indices), and attaches the shared TC filters.
- **`AddTAPDevice()` / `DelTAPDevice()`** register and deregister sandbox TAP devices, including their metadata, CIDR policies, and static L7/TLS steered ports.
- **`AttachFilter()`** creates the clsact qdisc on a TAP device and attaches the `from_cube` TC filter.
- **`SetSNATIPs()`** populates the SNAT IP pool.
- **Port-mapping APIs** (`AddPortMapping`, `DelPortMapping`, ...) update the port-mapping tables at runtime.
- **Session reaper** runs as a background goroutine sweeping expired NAT sessions.

### 1.4 BPF Maps

The three programs share state through pinned BPF maps under `/sys/fs/bpf/`. They fall into five functional groups:

| Group | Maps | Purpose |
|-------|------|---------|
| Device registry | `mvmip_to_ifindex`, `ifindex_to_mvmmeta` | IP-to-device and device-to-metadata (including `l7_ports` static steering) lookups for each sandbox |
| NAT sessions | `egress_sessions`, `ingress_sessions` | Bidirectional 5-tuple session tracking (see §3) |
| SNAT pool | `snat_iplist` | SNAT IPs and per-IP source-port waterlines |
| Port mappings | `remote_port_mapping`, `local_port_mapping` | Static NAT rules for services the sandbox exposes (see §7) |
| Egress policy | `global_allow_out`, `global_deny_out`, `allow_out_v3`, `deny_out` | Node-wide global policy and per-sandbox static CIDR / IP-port allow/deny lists (see §5) |

Static L7/TLS port steering (`mvm_meta.l7_ports`, up to 8 `(port, scheme)` tuples per sandbox) is embedded directly in `ifindex_to_mvmmeta` so `from_cube` steers TCP traffic to CubeEgress without maintaining per-domain DNS maps (see §6).

Maps are pinned so that programs loaded at different times (for example, per-TAP filters loaded after `Init()`) can share state through the filesystem.

---

## 2. Traffic Flows

### 2.1 Egress: Sandbox to External Network

When a sandbox process opens a connection to the outside world, the packet takes the following path:

```mermaid
graph LR
    A["Sandbox<br/>169.254.68.6:src_port"] -->|raw packet| B["TAP Device"]
    B -->|TC ingress| C["from_cube<br/>(mvmtap.bpf.c)"]
    C -->|SNAT + policy + session| D["Host NIC"]
    D --> E["External Network"]
```

**Step by step:**

1. The sandbox sends a packet with source IP `169.254.68.6` (the fixed internal address) and a source port chosen by its TCP/UDP stack.
2. The packet enters the TAP device and hits the `from_cube` TC ingress filter.
3. `from_cube` checks the destination. If it is the sandbox gateway (`169.254.68.5`), the filter redirects the packet into `cube-dev` so the host stack can handle it.
4. For all other destinations, `from_cube`:
   - **Evaluates network policy** against the platform global maps and the sandbox's static `allow_out_v3`, `mvm_meta.l7_ports`, and `deny_out` rules (see §5 & §6). TCP packets matching `mvm_meta.l7_ports` are marked (`0xCE010000` / `0xCE020000` / `0xCE030000`) and redirected into `cube-dev` instead of being NATed directly; host TPROXY rules hand them to CubeEgress (`:8080` / `:8443` / `:8444`).
   - **Creates or updates a NAT session** in `egress_sessions` and `ingress_sessions`.
   - **Performs SNAT**: replaces the sandbox source IP and port with an IP from the SNAT pool and a dynamically allocated port, updating L3 and L4 checksums.
   - **Redirects** the rewritten packet to the host NIC.

### 2.2 Ingress: External Network to Sandbox

Reply packets and port-mapped inbound connections arrive at the host NIC and are routed back to the correct sandbox:

```mermaid
graph LR
    A["External Network"] -->|reply packet| B["Host NIC"]
    B -->|TC ingress| C["from_world<br/>(nodenic.bpf.c)"]
    C -->|session lookup + reverse NAT| D["TAP Device"]
    D --> E["Sandbox<br/>169.254.68.6:dst_port"]
```

`from_world` handles two cases:

- **Session-based reverse NAT** -- The filter looks up the packet's 5-tuple in `ingress_sessions`. If a match is found, it reconstructs the original sandbox-side 5-tuple, performs reverse DNAT, and redirects the packet to the correct TAP device.
- **Port-mapped inbound** -- If no session matches, the filter checks `remote_port_mapping` using the destination port. A match means this is an inbound connection to a service the sandbox is exposing; the filter DNATs the packet to the sandbox's listen port and redirects to the TAP.

### 2.3 Host-to-Sandbox Traffic

Two kinds of host-side traffic reach a sandbox through `cube-dev`, both handled by `from_envoy`:

```mermaid
graph LR
    A["CubeEgress proxy<br/>Host readiness probes"] -->|packet| B["cube-dev"]
    B -->|TC egress| C["from_envoy<br/>(localgw.bpf.c)"]
    C -->|DNAT to sandbox IP<br/>redirect| D["TAP Device"]
    D --> E["Sandbox"]
```

In both cases `from_envoy` rewrites the destination to the sandbox's internal IP (`169.254.68.6`) and redirects the packet to the sandbox's TAP. The two cases differ in how the source address is handled:

- **CubeEgress proxy replies.** When outbound HTTP/HTTPS from the sandbox is redirected to the L7 transparent proxy (CubeEgress) on the host, CubeEgress relays the connection to the real remote server and receives the reply. It then forwards the reply back into the sandbox through `cube-dev`, keeping the real remote IP as the source (via `IP_TRANSPARENT`). `from_envoy` **preserves this source IP**, so the sandbox sees the reply as if it came directly from the remote peer.
- **Host-originated probes.** The host itself sends readiness and liveness probes to sandbox services. These packets originate from the host stack and leave through `cube-dev` with cube-dev's own address as the source. `from_envoy` **rewrites the source to the sandbox gateway** (`169.254.68.5`), so the sandbox sees the probe as coming from its default gateway.

---

## 3. Session Tracking

CubeVS maintains stateful connection tracking so that reply packets can be correctly reverse-NATed and so that stale connections are cleaned up.

### 3.1 Dual-Map Design

Two maps work in tandem:

- **`egress_sessions`** is the primary session table. The key is the original 5-tuple as seen from the sandbox side. The value holds the full NAT state: SNAT IP and port, TAP ifindex, timestamps, TCP state, and a flag for active-close handling.
- **`ingress_sessions`** is the reverse-lookup table. The key is the 5-tuple as seen from the external side. The value stores just enough information to reconstruct the `egress_sessions` key and perform the reverse NAT.

This dual-map approach avoids duplicating the full session state in both directions while still enabling efficient O(1) lookups from either side of the connection.

### 3.2 Protocol Tracking

CubeVS mirrors the Linux kernel's `nf_conntrack` for TCP: it tracks the standard states (`SYN_SENT`, `ESTABLISHED`, `FIN_WAIT`, `TIME_WAIT`, ...) so that a session's timeout reflects its protocol state -- `ESTABLISHED` sessions can safely live for hours, while half-open sessions and closed sessions are reaped in seconds to minutes. UDP and ICMP use a simpler two-state model (`UNREPLIED` / `REPLIED`), with the timeout extending when the first reply arrives.

### 3.3 Session Reaper

A Go background goroutine runs every 5 seconds and walks `egress_sessions`. For each session it compares `now - access_time` against a state-specific timeout:

| Protocol | State | Timeout |
|----------|-------|---------|
| TCP | SYN_SENT / SYN_RECV | 1 minute |
| TCP | ESTABLISHED | 3 hours |
| TCP | FIN_WAIT | 2 minutes |
| TCP | CLOSE_WAIT | 1 minute |
| TCP | LAST_ACK | 30 seconds |
| TCP | TIME_WAIT | 2 minutes (10 seconds if the sandbox initiated the close) |
| TCP | CLOSE | 10 seconds |
| UDP | UNREPLIED / REPLIED | 30 s / 180 s |
| ICMP | Any | 30 seconds |

When a session expires, the reaper deletes both the `egress_sessions` and `ingress_sessions` entries. If the session was not in a normal terminal state (for example, `ESTABLISHED` timing out without a FIN), the reaper logs a warning. It also monitors session count and alerts when occupancy exceeds 80% of the map's capacity.

---

## 4. SNAT and DNAT

### 4.1 SNAT: Outbound Address Translation

Every outbound packet from a sandbox must be rewritten with a routable source address before it can leave the host. CubeVS performs this in `from_cube` using a pool of up to four SNAT IPs.

**IP selection** is deterministic per sandbox: `index = jhash(sandbox_ip) % 4`. All connections from the same sandbox therefore use the same SNAT IP, which simplifies external firewall rules and logging.

**Port allocation** uses a separate cursor for each SNAT IP slot, even when slots share an address. The cursor starts at 30000 and supplies the candidate for the first probe. If the reverse-flow key is already in `ingress_sessions`, each retry picks a random port from 30000 through 65535. Each probe advances the cursor under a BPF spin lock to the port after its candidate, wrapping from 65535 to 30000. If all 10 probes fail, the packet is dropped.

After a successful allocation, `from_cube` updates the IP and transport headers in place and redirects the packet to the host NIC.

### 4.2 DNAT: Inbound Address Translation

DNAT occurs in three contexts:

1. **Host-to-sandbox traffic** (`from_envoy` on cube-dev) -- The destination IP is rewritten to the sandbox's internal IP (`169.254.68.6`). The source is either preserved (CubeEgress proxy replies) or rewritten to the sandbox gateway (host-originated probes); see §2.3.
2. **Session reply traffic** (`from_world` on host NIC) -- The destination IP and port are rewritten from the node's SNAT address back to the sandbox's original source address and port, using the reverse-lookup in `ingress_sessions`.
3. **Port-mapped traffic** (`from_world` on host NIC) -- For services exposed via port mapping, the destination is rewritten to the sandbox's listen port using `remote_port_mapping` directly, without touching the session tables.

---

## 5. Network Policy (CIDR-based)

CubeVS enforces per-sandbox outbound network policies entirely in kernel space, using LPM (Longest Prefix Match) tries for CIDR-based rules.

### 5.1 Architecture

Each sandbox can have two LPM tries associated with its TAP device:

- **`allow_out_v3`** -- A static allow list keyed by `(destination IP, destination port, protocol)` with longest-prefix match. A row is an IP/CIDR (`/32` or shorter, any port and protocol) or an exact `(ip, port, proto)/56` row for a port-scoped L4 IP entry such as `203.0.113.10:993:tcp`. If the destination matches, the packet is allowed via direct SNAT regardless of `deny_out` (and takes precedence over wildcard L7 port steering).
- **`deny_out`** -- A deny list of destination CIDRs. If the destination matches (and neither `allow_out_v3` nor `mvm_meta.l7_ports` matched), the packet is rejected (TCP RST / non-TCP drop).

Both are implemented as hash-of-maps keyed by TAP ifindex, so policy updates for one sandbox never touch the maps belonging to other sandboxes.

### 5.2 Evaluation Order

For each outbound packet:

1. If the destination is the sandbox gateway (`169.254.68.5`): allow (internal traffic).
2. Evaluate platform global policy (`global_allow_out` → `global_deny_out`); if globally denied, reject immediately.
3. If `allow_out_v3` has a matching static entry: allow via direct SNAT.
4. If TCP and `mvm_meta.l7_ports` matches the destination port: mark and redirect to `cube-dev` for CubeEgress (see §6).
5. If `deny_out` has a matching entry: reject (TCP RST / non-TCP drop).
6. Otherwise: allow via SNAT.

The priority is **`global_deny_out` (unless exempted by `global_allow_out`) > `allow_out_v3` > `mvm_meta.l7_ports` > `deny_out` > default-allow**, so an operator can install a broad deny rule (`0.0.0.0/0`, blocking all internet access) and then punch specific direct-IP holes (`allow_out_v3`) or steer selected TCP ports to CubeEgress (`mvm_meta.l7_ports`).

Regardless of sandbox policy configuration, the platform global egress policy ships pre-populated with all 14 RFC 6890 non-public IPv4 ranges (including `10.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`) and node-local addresses (disabled by default on fresh installs so operators can configure exemptions before enabling).

### 5.3 Policy Configuration

When a TAP device is registered, the caller provides an `MVMOptions` struct with:

- `AllowInternetAccess` -- if `false`, a blanket `0.0.0.0/0` deny rule is installed.
- `AllowOut` / `DenyOut` -- lists of IPv4 CIDRs and (for `AllowOut`) L4 IP port-scoped entries such as `203.0.113.10:993:tcp` or `8.8.8.8:icmp`.
- `L7SteerPorts` -- up to 8 static `(port, scheme)` tuples (`http`, `https`, `tls`) derived by Cubelet from `allow_out` domains and `network.rules` (see §6).

Policies can be updated at runtime by updating the inner LPM tries and `mvm_meta` (and bumping `policy_version`) without detaching or reloading BPF programs.

---

## 6. Network Policy (Domain-based & Static L7/TLS Port Steering)

CIDR rules alone cannot reliably enforce policies for CDN-backed or cloud-hosted domains whose IPs rotate frequently, and DNS-response IP learning creates brittle races with short TTLs, cached replies, and shared anycast IPs. CubeVS therefore does **not** perform DNS interception or IP learning in eBPF. Instead, domain-based `allow_out` entries and `network.rules` are enforced by **static per-sandbox TCP port steering into CubeEgress**.

### 6.1 How It Works

1. **Control-plane synthesis**: Cubelet translates `allow_out` domain entries (exact `example.com`, wildcard `*.example.com`, and port-scoped `<domain>:<port>:http|https|tls`) into synthesized allow rules alongside explicit `network.rules`, pushes the full rule set (plus node-level `global_egress`) to CubeEgress, and computes the sandbox's deduplicated `(port, scheme)` table (`L7SteerPorts`, max 8 distinct ports, single scheme per port).
2. **Kernel static port steering**: CubeVS writes `L7SteerPorts` into `ifindex_to_mvmmeta[ifindex].l7_ports` and sets `POLICY_FLAG_L7_STEER_ENABLED`. On every outbound TCP packet that did not match a static `allow_out_v3` IP entry, `from_cube` scans `mvm_meta.l7_ports` (unrolled fixed bound of 8):
   - `http` → marks packet `0xCE010000` → host TPROXY to CubeEgress `:8080`
   - `https` → marks packet `0xCE020000` → host TPROXY to CubeEgress `:8443` (TLS MITM)
   - `tls` → marks packet `0xCE030000` → host TPROXY to CubeEgress `:8444` (SNI-only TLS passthrough)
3. **Fail-closed host boundary**: `filter/FORWARD -i cube-dev -j DROP` ensures packets redirected into `cube-dev` are never silently forwarded fail-open if TPROXY rules are absent.
4. **Proxy enforcement & autonomous DNS**: CubeEgress pre-checks TLS SNI before signing/proxying, enforces `Host == SNI` on HTTPS, evaluates the sandbox's ordered rules, resolves upstream DNS itself (ignoring the sandbox's original destination IP), and checks the resolved IP against the synced `global_egress` policy before connecting upstream.

### 6.2 Zero Cost When Unused

Static port steering is opt-in per sandbox via `POLICY_FLAG_L7_STEER_ENABLED` in `mvm_meta.policy_flags`. Sandboxes with only IP/CIDR policies skip the port scan completely and pay zero overhead. DNS traffic from the sandbox always uses normal UDP/TCP port 53 NAT (Cubelet auto-allows the sandbox's configured resolvers on `:53:udp` and `:53:tcp` when domain rules are present).

---

## 7. Port Mapping

Sandboxes are not directly reachable from outside the host. When a sandbox needs to expose a service, CubeVS provides port mapping -- a static NAT rule that forwards traffic arriving at a specific host port to a specific sandbox port.

### 7.1 Dual Mappings

Two BPF maps support port mapping:

- **`remote_port_mapping`** maps a host port to a (TAP ifindex, sandbox listen port) pair. Used by `from_world` to route inbound connections to the right sandbox.
- **`local_port_mapping`** maps (TAP ifindex, sandbox listen port) back to the host port. Used by `from_cube` to SNAT replies from a mapped listen port when an active inbound port-mapping session exists; unsolicited non-SYN packets without a session are dropped.

### 7.2 Inbound Flow

1. An external client sends a packet to `node_ip:host_port`.
2. `from_world` looks up `remote_port_mapping[host_port]`.
3. On a match, the filter rewrites the destination to `169.254.68.6:sandbox_listen_port` and redirects to the TAP device.

This path does not create entries in the session tables, which keeps the maps lean for long-lived service connections.

### 7.3 Management

The Go API provides `AddPortMapping()`, `DelPortMapping()`, `ListPortMapping()`, and `GetPortMapping()` for managing mappings at runtime.

### 7.4 Compute-Node Port Allocation

To prevent collisions between subsystems, the host's usable port space is partitioned into three ranges:

| Port range | Purpose |
|------------|---------|
| `10000`--`19999` | Host ephemeral ports (`ip_local_port_range`) |
| `20000`--`29999` | Ports CubeProxy uses to reach sandboxes |
| `30000`--`65535` | Source ports used by SNAT for sandbox-originated traffic |

Cubelet's embedded network runtime allocates host ports for sandbox port mappings only from `20000`--`29999`. The product create path exposes container ports via `exposedPorts` and always requests automatic host-port allocation (`HostPort=0`); users cannot choose a specific host port. The runtime then assigns a free port from this managed range and returns the mapping in the create response.

### 7.5 Same-Host Access (Hairpin)

The port-mapping DNAT lives only on the host's primary NIC ingress (`from_world` consults `remote_port_mapping` only for packets arriving from the primary NIC), so it naturally covers clients outside the host. Sandboxes on the same host have two paths to reach each other:

- **Recommended: direct connection.** A same-host caller uses `peerSandboxIP:containerPort`, delivered straight through `from_envoy` on cube-dev egress. Both CubeProxy and CubeMaster's port-mapping endpoint APIs special-case same-host callers this way.
- **Hairpin: same-host access to `nodeIP:hostPort`.** For clients that cannot (or do not want to) distinguish same-host from cross-host peers, the data plane in `from_cube` recognizes TCP packets destined to `nodenic_ip` whose `remote_port_mapping[dport]` lookup hits, SNATs them through the normal egress flow (source rewritten to `snat_ip:ephemeralPort`). The platform global egress check runs first and can reset the connection before `classify_egress_flow`. Packets that pass are looped back into the primary NIC ingress (`BPF_F_INGRESS`) where `from_world` applies the DNAT. Replies are disambiguated in `from_cube`'s `local_port_mapping` fast path by whether the peer address is one of this node's own SNAT addresses (`nodenic_ip` or an address in `snat_iplist`): same-host replies loop back into the primary NIC ingress for `tcp_nat_session` reverse NAT, while external replies egress the wire as before. The whole path does not rely on switch hairpinning.

Caveats when using hairpin:

- **Egress policies still apply.** When the platform global egress policy is enabled, it runs before the sandbox policy and blocks private and node-local ranges, so same-host hairpin stays off until the node address is exempted as an IPv4 CIDR such as `<nodeIP>/32`. Turning off `auto_deny_node_local` does not remove those private ranges. The sandbox must also allow the node IP in `allow_out`.
- **L7 domain rules on the node IP are not supported**: a hairpin packet classified as L7-proxied traffic is reset directly (the L7 proxy resolves external services; the host stack cannot reach hostPort).
- The SNAT ephemeral port range (starting at `30000`) does not overlap the hostPort range (`20000`--`29999`), so replies on the primary NIC ingress never false-match `remote_port_mapping`.
- Each hairpin connection creates a regular SNAT session pair (egress + ingress), reclaimed by the existing session reaper on timeout; the generation semantics on sandbox rollback match ordinary egress connections.

For the user-facing access options and operational steps, see the
[sandbox-to-sandbox guide](../guide/sandbox-to-sandbox.md).

---

## 8. TAP Device Lifecycle

Each sandbox gets a dedicated TAP device that serves as its sole network interface on the host side. CubeVS manages the full lifecycle of these devices.

**Registration.** When the sandbox runtime creates a new sandbox, it calls `AddTAPDevice(ifindex, ip, id, version, options)`, which writes the sandbox's metadata into `ifindex_to_mvmmeta` and `mvmip_to_ifindex`, and initializes the per-sandbox policy maps (CIDR and domain rules) from `options`. The always-denied CIDRs from §5.2 are installed first, then any caller-specified rules.

**Filter attachment.** Once the TAP device exists at the OS level, `AttachFilter(ifindex)` creates a clsact qdisc on it and attaches the `from_cube` TC filter. From this point on, every packet the sandbox sends is intercepted.

**Teardown.** `DelTAPDevice(ifindex, ip)` removes the per-sandbox policy maps and the device-registry entries. Active sessions referencing this TAP device are left in place -- the session reaper cleans them up when they time out, which avoids an expensive full-map scan at teardown time.

---

## 9. Initialization

`cubevs.Init()` is called once when Cubelet's embedded network runtime starts (during network plugin / `NetworkController` startup). It loads and pins the three BPF programs and their maps under `/sys/fs/bpf/`, injecting host-specific values (sandbox IP and gateway IP, cube-dev interface index/IP/MAC, host NIC interface index/IP/MAC, next-hop gateway MAC) into the BPF bytecode before load. It then attaches the shared TC filters: `from_envoy` to cube-dev's egress, and `from_world` to the host NIC's ingress. Per-TAP `from_cube` filters are attached later, one at a time, as sandboxes are created (§8).

---

## 10. ARP Proxy

Sandboxes are assigned a link-local IP (`169.254.68.6`) with `169.254.68.5` as their default gateway. Since these addresses exist only inside the TAP device's point-to-point link, there is no real host at `169.254.68.5` to answer ARP requests -- and, unlike a bridge-based setup, there is no shared L2 segment on which such a request could be flooded.

`from_cube` acts as the ARP responder: when the sandbox asks *"Who has 169.254.68.5?"*, the filter constructs an ARP reply on the fly, filling in the sender MAC with the cube-dev gateway MAC, and redirects it back out the TAP. The sandbox now has a valid ARP entry for its gateway and can send IP packets normally, all of which are then handled by the egress path in §2.1.

---

## 11. Summary

CubeVS achieves sandbox network isolation through a three-layer eBPF architecture:

```mermaid
graph TB
    subgraph "Host"
        EG["CubeEgress proxy /<br/>Host probes"]
        CD["cube-dev<br/>(from_envoy)"]
        NIC["Host NIC<br/>(from_world)"]
    end

    subgraph "Sandbox TAP Devices"
        T1["TAP 1<br/>(from_cube)"]
        T2["TAP 2<br/>(from_cube)"]
        T3["TAP N<br/>(from_cube)"]
    end

    subgraph "Sandboxes"
        S1["Sandbox 1"]
        S2["Sandbox 2"]
        S3["Sandbox N"]
    end

    EG --> CD
    CD --> T1 & T2 & T3
    T1 --> S1
    T2 --> S2
    T3 --> S3
    S1 --> T1
    S2 --> T2
    S3 --> T3
    T1 & T2 & T3 -->|SNAT| NIC
    NIC -->|Reverse NAT| T1 & T2 & T3
    NIC --> EXT["External Network"]
    EXT --> NIC
```

The design rests on two ideas:

- **Data-path decisions live in the kernel.** Policy evaluation, NAT, session tracking, and ARP resolution happen in eBPF. DNS for a controlled domain is the exception: the kernel tracks the query and drops the learnable reply, and Cubelet writes the allow entry and injects the frame. While Cubelet is stopped, DNS for those domains is blocked. The Go control plane otherwise manages lifecycle and periodic cleanup.
- **Each sandbox is isolated end-to-end.** Its own TAP device, its own policy maps, its own sessions -- no shared bridge or switch stands between two sandboxes on the same host.
