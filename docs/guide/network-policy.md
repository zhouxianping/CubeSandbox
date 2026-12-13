# Egress Network Policy

Cube Sandbox egress control is a chain formed by **API validation, template merging, Cubelet embedded network runtime programming, the CubeVS eBPF data plane, and the CubeEgress transparent proxy**. Once you understand this chain, it becomes much easier to predict whether a packet will be forwarded directly, rejected, or steered by port into CubeEgress for HTTP/HTTPS/TLS inspection.

This page explains:

- How users configure egress policy from the SDK / API.
- How `allow_out`, `deny_out`, and `rules` are merged and programmed.
- How CubeVS decides, step by step, in the `from_cube` direction.
- How static per-sandbox port steering and CubeEgress domain/TLS enforcement work.
- Which traffic reaches CubeEgress and which traffic does not.
- Common configuration examples and troubleshooting steps.

For request-level L7 behavior such as full HTTP/HTTPS rule matching, audit logs, header injection, and TLS CA handling, see [Egress Proxy (Filtering & Secrets)](./security-proxy.md). This page focuses on the network-layer path that makes proxy routing possible.

## Overall architecture

After egress traffic leaves the sandbox, it roughly follows this path:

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

Each component has a distinct responsibility:

| Component | Responsibility |
| --- | --- |
| CubeAPI | Receives SDK/API requests, validates network configuration (including port-scoped syntax, `tls` constraints, single-scheme-per-port uniqueness, Option A domain overlap mutex, and `deny-all`), and forwards a CubeMaster request. |
| CubeMaster | Merges template network configuration with the current create request and schedules the sandbox through Cubelet embedded network runtime. |
| Cubelet embedded network runtime | Converts `CubeNetworkConfig` into CubeVS `MVMOptions` (static IP/CIDR `allow_out`/`deny_out`, resolver `:53:udp/tcp` reachability, and up to 8 static `L7SteerPorts`), synthesizes CubeEgress allow rules for `allow_out` domains, pushes per-sandbox rules and node-level `global_egress` (`global_allow_out` / `global_deny_out`) to CubeEgress (failing closed if CubeEgress is unconfigured for domain/rule policies), and registers or updates the TAP eBPF maps. |
| CubeVS | Runs in the host eBPF data plane. It enforces per-sandbox L3/L4 allow/deny policy, session/NAT, TCP RST rejection, and static TCP port-based steering via `mvm_meta.l7_ports` (`http`, `https`, `tls`) to CubeEgress. CubeVS does not perform DNS IP learning. |
| CubeEgress | Transparent HTTP (`:8080`), HTTPS MITM (`:8443`), and TLS SNI passthrough (`:8444`) proxy. It verifies TLS SNI before signing/proxying, enforces `Host == SNI` on HTTPS, evaluates `rules` and synthesized `allow_out` domain rules, resolves upstream DNS autonomously (ignoring the sandbox's destination IP), and enforces the synced `global_egress` policy (`global_allow_out` exempts `global_deny_out`, with RFC 6890 + sandbox CIDR fail-closed defaults prior to first sync). |

A key point: **active outbound policy decisions happen in the `from_cube` direction**, after sandbox traffic enters the TAP device. The host-NIC `from_world` direction handles reverse NAT for existing sessions and port-mapped inbound traffic. It is not the primary allow/deny decision point for outbound policy.

## User-facing configuration fields

At sandbox creation time, these fields jointly control egress behavior:

| Field | Where to set it | Layer | Meaning |
| --- | --- | --- | --- |
| `allow_internet_access` | `Sandbox.create(allow_internet_access=...)` | CubeVS | Whether public internet egress is allowed by default. Defaults to `true`. When set to `false`, CubeVS installs a `0.0.0.0/0` deny-all rule and relies on explicit allow targets to punch holes. |
| `allow_out` | `network["allow_out"]` | CubeVS + CubeEgress | Explicitly allowed IPv4 addresses, CIDRs, L4 IP port entries (`<ip>:<port>:tcp\|udp`, `<ip>:icmp`), or DNS domains (`example.com`, `*.example.com`, `<domain>:<port>:http\|https\|tls`). IP targets go into CubeVS `allow_out_v3`; domain targets are steered by port to CubeEgress and enforced by SNI/Host. |
| `deny_out` | `network["deny_out"]` | CubeVS | Explicitly denied IPv4 addresses or CIDRs for direct L3/L4 traffic. Domain names and port-scoped entries are not accepted here. |
| `rules` | `network["rules"]` | CubeVS + CubeEgress | L7 HTTP/HTTPS and L4-TLS SNI passthrough (`scheme: "tls"`) rules. CubeVS steers the configured TCP ports (`mvm_meta.l7_ports`, up to 8 ports per sandbox) into CubeEgress, which evaluates the complete match/action list. |

CubeVS evaluates the base policy in this order:

1. **Platform global policy (`global_allow_out` → `global_deny_out`)**: evaluated before any sandbox rule:
   - Matching `global_allow_out` exempts the destination from `global_deny_out` and continues to the sandbox rules below.
   - Otherwise, matching `global_deny_out` rejects the packet immediately (and resets existing TCP connections).
2. **Sandbox static `allow_out_v3`**: IP/CIDR and IP port-scoped (`tcp`/`udp`/`icmp`) entries. Longest match wins; matching traffic uses direct SNAT.
3. **Sandbox static `mvm_meta.l7_ports` (TCP only)**: if the sandbox has L7 steering enabled and the TCP destination port matches one of its configured `(port, scheme)` entries (`http`, `https`, or `tls`), the packet is marked (`0xCE010000` / `0xCE020000` / `0xCE030000`) and TPROXY-routed into CubeEgress (`:8080` / `:8443` / `:8444`).
4. **Sandbox `deny_out`**: if it matches, the packet is rejected. TCP is reset when possible; non-TCP is dropped.
5. **Default allow if none matches**: unless `allow_internet_access=false` installed `0.0.0.0/0` in `deny_out`.

In short, policy priority is: **`global_deny_out` (unless exempted by `global_allow_out`) > sandbox static `allow_out_v3` > sandbox `mvm_meta.l7_ports` > sandbox `deny_out` > default allow**.

::: warning Built-in protection for internal networks
The platform global egress policy comes pre-populated with all 14 non-public IPv4 ranges (RFC 6890, including `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, link-local `169.254.0.0/16`, and documentation ranges like `203.0.113.0/24`) and node-local addresses (`auto_deny_node_local: true`), and starts with `enabled: false` on fresh installs so operators can configure allow/deny exemptions before enabling it.

Once enabled, sandbox `allow_out` rules cannot bypass this layer. To allow sandboxes to reach an internal address (such as a VPC service, custom private DNS, or same-host `nodeIP:hostPort` hairpin), a platform operator must first exempt it in `global_allow_out` (see [Platform global egress policy](#platform-global-egress-policy) below), and the sandbox policy must also allow it.

When `allow_internet_access=false`, the sandbox installs `0.0.0.0/0` as deny-all; explicit `allow_out` and L7 targets override the sandbox deny-all, but not the platform global denylist when enabled.
:::

## Entry limits

Before changing a sandbox's eBPF maps, CubeVS counts the final unique map keys produced from `allow_out`, `deny_out`, and the network targets extracted from `rules`. Limit errors propagate back through Cubelet, CubeMaster, and CubeAPI to the sandbox create caller.

| Final map / steering counter | Limit |
| --- | --- |
| `global_allow_out` / `global_deny_out`: platform-wide global rules | `512` operator entries each |
| `network.allow_out_v3`: static IP/CIDR and IP port-scoped allow rows | `8192` entries |
| `network.deny_out`: unique effective deny keys, including built-in internal CIDRs when enabled | `8192` entries |
| `mvm_meta.l7_ports`: distinct steered TCP `(port, scheme)` entries per sandbox across `allow_out` domains and `rules` | `8` ports per sandbox (single scheme per port) |

Equivalent targets are deduplicated by their final map key. For example, `198.51.100.1` and `198.51.100.1/32` are one IP key, while domain rules sharing the same `(port, scheme)` share a single slot in `mvm_meta.l7_ports`.

Over-limit errors identify the final map counter, actual count, and maximum:

```text
network.allow_out_v3 exceeds maximum entries: got 8193, max 8192
network.deny_out exceeds maximum entries: got 8193, max 8192
```

## Configuration syntax

### `allow_out`

Use `allow_out` for L3/L4 reachability. It accepts:

- IPv4 addresses, such as `1.1.1.1`, internally treated as `/32`.
- IPv4 CIDRs, such as `203.0.113.0/24`.
- DNS names, such as `api.example.com`.
- Leading `*.` wildcard DNS names, such as `*.example.com`.

Wildcard domains match subdomains only, not the apex domain:

| Config | Matches | Does not match |
| --- | --- | --- |
| `*.example.com` | `api.example.com`, `a.b.example.com` | `example.com` |
| `example.com` | `example.com` | `api.example.com` |

Domains are lowercased and trailing dots are removed. Only valid DNS names are accepted. Dotted-decimal strings that are not valid IPv4 addresses, such as `999.999.999.999`, are rejected or ignored depending on where they appear.

When `allow_out` contains a DNS name, the request must also establish a deny-all fallback. Do one of the following:

- Set `allow_internet_access=false`; CubeVS will install `0.0.0.0/0` in `deny_out` automatically.
- Or explicitly include `0.0.0.0/0` in `deny_out`.

This is required because domain `allow_out` entries and `network.rules` steer only their configured TCP ports into CubeEgress. Without a deny-all fallback, non-steered ports, UDP/ICMP traffic, and direct IP connections would still be allowed by the default-allow policy, making the domain allow list misleading.

So that the domains can be resolved at all, Cubelet also allows the sandbox's DNS resolvers whenever the policy names a domain, either in `allow_out` or as an L7 `host` / `sni`. A resolver is allowed on UDP and TCP port 53 only, as if `<resolver>:53:udp` and `<resolver>:53:tcp` had been added, so other ports on it stay denied. Sandboxes created by earlier releases keep the any-port resolver entry until their policy is next updated.

#### Port- and protocol-scoped entries

An `allow_out` entry can scope a single IPv4 address to an L4 protocol/port, or scope a domain to an L7/TLS scheme and port:

| Entry | Allows |
| --- | --- |
| `203.0.113.10:993:tcp` | Direct L4 TCP 993 to `203.0.113.10` only |
| `8.8.8.8:53:udp` | Direct L4 UDP 53 to `8.8.8.8` only |
| `8.8.8.8:icmp` | Direct ICMP echo to `8.8.8.8` only |
| `api.example.com` (bare domain) | Steered to CubeEgress on `{80/http, 443/https}` |
| `api.example.com:8080:http` | Steered to CubeEgress HTTP listener on port 8080 |
| `api.example.com:8443:https` | Steered to CubeEgress HTTPS listener on port 8443 |
| `*.example.com:9443:tls` | Steered to CubeEgress TLS SNI passthrough listener on port 9443 |

Rules:

- **IP targets** only accept L4 protocols (`<ip>:<port>:tcp`, `<ip>:<port>:udp`, `<ip>:icmp`; `/32` suffix allowed). Wider CIDRs and `http`/`https`/`tls` are rejected.
- **Domain targets** with a port only accept L7/TLS schemes (`<domain>:<port>:http|https|tls`). Raw L4 protocols (`tcp`, `udp`, `icmp`) are rejected for domains.
- The port is a decimal number in 1-65535 without leading zeros. Protocol/scheme names are case-insensitive.
- Per sandbox, all `allow_out` domain entries and `network.rules` sharing the same port MUST agree on a single scheme (`http`, `https`, or `tls`), and total distinct steered ports per sandbox cannot exceed **8**.
- **Overlap mutex**: if an `allow_out` domain entry and a `network.rules` entry overlap on the same port with intersecting domains (including `*.base` or `*`), the request is rejected with `400 Bad Request` — express all rules for that domain and port in `network.rules`.
- `deny_out` does not accept port-scoped entries.
- Any policy with `allow_out` domains or `network.rules` requires a deny-all fallback (`allow_internet_access=false` or `0.0.0.0/0` in `deny_out`).

### `rules`

`rules` are evaluated by CubeEgress. A rule usually contains:

- `name`: human-readable rule name, used for audit and template merging.
- `match.scheme`: `http`, `https`, or `tls` (SNI-only TLS passthrough, no TLS termination).
- `match.port`: optional destination port (`1-65535`). Requires `match.scheme` when set. Required when `match.scheme` is `"tls"`.
- `match.sni`: TLS SNI. Supports exact domains, leading `*.` wildcard domains, and standalone `*`.
- `match.host`: HTTP Host (forbidden for `scheme: "tls"`). Supports domains, `host:port`, IPv4, IPv4 CIDR, leading `*.` wildcard domains, and standalone `*`.
- `match.method`: list of HTTP methods (forbidden for `scheme: "tls"`); methods are ORed.
- `match.path`: exact by default; one trailing `*` means prefix match, such as `/v1/*` (forbidden for `scheme: "tls"`).
- `action.allow`: `true` allows, `false` rejects.
- `action.audit`: audit level, such as `metadata`, `full`, or `none`.
- `action.inject`: optional header injection, honored only for allowed HTTPS requests with matching `Host == SNI` (forbidden for `scheme: "tls"`).

Different match fields are ANDed together. For example, `scheme=https`, `sni=api.example.com`, `method=["POST"]`, and `path=/v1/*` means all those conditions must match.

### Catch-all `*`

`host="*"` or `sni="*"` matches every host/SNI on the rule's steered TCP ports. It is not the same as `*.example.com`, which still matches subdomains only.

Use it with `allow_internet_access=false` (or `deny_out=["0.0.0.0/0"]`). A rule that sets `port` + `scheme` steers that TCP port to CubeEgress; omitting `port` steers the default for its scheme (`http` → 80, `https` → 443), and omitting both `port` and `scheme` steers TCP/80 (`http`) and TCP/443 (`https`). All non-steered ports, UDP, and ICMP remain blocked by the deny-all fallback at L4.

`*` can carry credential injection, under the same gates as a named host (allowed HTTPS with matching `Host == SNI`). Exact names and `*.example.com` rules still take priority over `*` when ordered earlier.

## Control-plane merge and programming flow

From a user request to eBPF maps and CubeEgress, the flow looks like this:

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

### 1. CubeAPI mapping and forwarding

CubeAPI receives `SandboxNetworkConfig`, validates syntax, single-scheme-per-port uniqueness, the 8-port limit, Option A overlap mutex (`allow_out` domain vs `rules` on the same port), `scheme: "tls"` constraints, and deny-all requirements, then forwards `allow_out`, `deny_out`, and `rules` to CubeMaster:

```python
network={
    "allow_out": ["api.example.com"],
    "deny_out": ["0.0.0.0/0"],
    "rules": [...],
}
```

### 2. CubeMaster template merging

If the template also carries a `CubeNetworkConfig`, CubeMaster merges template configuration with the current request:

- `allowInternetAccess`: request value overrides the template value when explicitly set.
- `allowOut`: request entries are appended to template entries and deduplicated by string.
- `denyOut`: request entries are appended to template entries and deduplicated by string.
- `rules`: request rules are placed before template rules. If both contain the same `name`, CubeEgress matches the request rule first because the rule list uses first-match-wins semantics. The template rule with the same name is not overwritten or removed; it remains later in the merged list.

The merged `CubeNetworkConfig` is sent to Cubelet embedded network runtime, which re-validates cross-rule invariants after merging and programs CubeEgress and CubeVS.

### 3. Cubelet embedded network runtime synthesis & steering

Cubelet embedded network runtime receives `CubeNetworkConfig` and produces two outputs:

1. **CubeEgress policy** (pushed to `:9091` and synced to the `stream` subsystem on `:9092`):
   - Explicit `network.rules` come first (preserving first-match-wins order).
   - Every `allow_out` domain entry is synthesized into CubeEgress allow rules:
     - Bare domain (`example.com`, `*.example.com`) → `{80/http, 443/https}` allow rules.
     - Port-scoped domain (`example.com:8443:https`, `*.example.com:9443:tls`) → allow rule for that `(port, scheme)`.
   - If the policy contains any domain `allow_out` or `rules` and CubeEgress is not configured/reachable, Cubelet **fails closed** and rejects sandbox creation/update.
2. **CubeVS `MVMOptions`**:
   - `AllowInternetAccess`: defaults to `true` when omitted.
   - `AllowOut`: static IPv4/CIDR and L4 IP port-scoped entries (`<ip>:<port>:tcp|udp`, `<ip>:icmp`), plus automatic `:53:udp` and `:53:tcp` allow rows for the sandbox's DNS resolvers when any domain rule is present.
   - `DenyOut`: static IPv4/CIDR deny entries (plus `0.0.0.0/0` when `allow_internet_access=false`).
   - `L7SteerPorts`: deduplicated set of `(port, scheme)` tuples across all `allow_out` domains and `rules` (max 8 ports per sandbox, single scheme per port).

### 4. CubeVS map programming

Cubelet embedded network runtime finally programs different sources into CubeVS maps:

| Source | Map / Field | Destination Path | Purpose |
| --- | --- | --- | --- |
| `allow_out` IPv4/CIDR | `allow_out_v3[ifindex]` | Direct SNAT | Allow direct L3/L4 egress (takes priority over wildcard L7 port steering). |
| `allow_out` port-scoped IP (`ip:port:proto`, `ip:icmp`) | `allow_out_v3[ifindex]` as `(ip, port, proto)/56` | Direct SNAT | Allow only that port and protocol via plain NAT. |
| `allow_out` domain (bare or `<domain>:<port>:http\|https\|tls`) | `ifindex_to_mvmmeta[ifindex].l7_ports` + CubeEgress synthesized rules | CubeEgress (`:8080`/`:8443`/`:8444`) | Steer configured TCP ports into CubeEgress for SNI/Host enforcement. Requires deny-all fallback. |
| `rules[]` (`http` / `https` / `tls`) | `ifindex_to_mvmmeta[ifindex].l7_ports` + CubeEgress rules | CubeEgress (`:8080`/`:8443`/`:8444`) | Steer configured TCP ports into CubeEgress for full match/action/inject/audit evaluation. Requires deny-all fallback. |
| `deny_out` | `deny_out[ifindex]` | Reject (TCP RST / Drop) | Reject matching destination IP/CIDR unless `allow_out_v3` or `l7_ports` matched first. |
| `allow_internet_access=false` | `deny_out[ifindex]` | Reject | Install `0.0.0.0/0` deny-all fallback. |
| Platform global policy (when enabled) | `global_allow_out` / `global_deny_out` | Evaluated first | Cluster-wide denylist (RFC 6890 + node-local) with operator exemptions; synced to CubeEgress as well. |

All `allow_out_v3` entries written by Cubelet are static (`expires_at_ns == 0`); CubeVS does not maintain dynamic DNS-learned IP rows.

## Updating the policy of a running sandbox

`PUT /sandboxes/{sandboxID}/network` replaces the egress policy of a sandbox that is already running. The body is the same `network` object accepted at create time, and it is a **replacement, not a patch**: a field you leave out is cleared.

```bash
curl -X PUT "$CUBE_API/sandboxes/$SANDBOX_ID/network" \
  -H 'Content-Type: application/json' \
  -d '{"allowInternetAccess": false, "allowOut": ["api.example.com"], "denyOut": ["0.0.0.0/0"]}'
```

::: warning Leaving out `allowInternetAccess` restores internet access
The "a field you leave out is cleared" rule is easier to trip over on this flag than on the others: clearing it returns the sandbox to "not explicitly set", whose default is to allow egress, which withdraws the `0.0.0.0/0` deny-all. A sandbox created with `allow_internet_access=false` therefore regains public internet access after any update that does not restate the field — even an update meant only to change `allowOut`. (The built-in internal-subnet protection still applies; only public egress comes back.)

There is no shorter way around this: `denyOut` is cleared on omission too, so switching to an explicit `"denyOut": ["0.0.0.0/0"]` still has to be sent every time. Keeping a sandbox isolated means sending the complete desired policy on every update, `"allowInternetAccess": false` included.
:::

The policy fields sit at the top level here, not under `network` as they do when creating a sandbox. That matches E2B's update endpoint, so a client written against either SDK reaches the same wire format; E2B's own create nests them the same way ours does, so the asymmetry is upstream's rather than ours. `allowPublicTraffic` and `maskRequestHost` are CubeSandbox extensions that E2B's update schema does not carry.

`rules` accepts either shape: CubeEgress's list of rules, or E2B's `{host: [{transform: {headers: {...}}}]}` mapping. The list stays canonical, because E2B's mapping cannot express a deny verdict, an audit level, or any match beyond the host — sending our rules in that shape would silently drop them. An E2B mapping is converted to equivalent allow-and-inject rules named `e2b-transform-<host>`.

The SDKs expose it as `sandbox.update_network(...)` (Python), `sandbox.updateNetwork(...)` (Node) and `sandbox.UpdateNetwork(...)` (Go), each taking the whole policy as one object with `allow_internet_access` inside it — the same shape as E2B's `update_network`.

### What happens to connections that are already open

Unlike a plain map rewrite, an update also reaches traffic that already exists. Each sandbox carries a policy generation (`mvm_meta.policy_version`) that the update bumps once both CubeEgress and the CubeVS maps hold the new policy. Every session caches the generation it was admitted under, so the next packet on an established flow is re-evaluated exactly once per update:

- **Still allowed with the same verdict** — the session is restamped with the new generation and continues untouched. This is the common case and costs one policy lookup per flow per update.
- **No longer allowed, or its verdict changed** (for example a host that moved between plain SNAT and L7 interception) — the session is retired immediately: both directions of its conntrack state are deleted, so replies stop being delivered and the 4-tuple is free for a reconnect. TCP is answered with an RST, matching how every other unreachable TCP packet is handled, so the guest fails fast instead of stalling on retransmits; UDP and ICMP have nothing to reset and are dropped.

A verdict *change* retires the flow rather than migrating it, because the SNAT and L7 paths disagree about both the reply tuple and which side terminates the TCP connection. The reconnect that follows is evaluated against the new policy like any new flow.

Re-evaluation is driven by traffic, not pushed: an idle established connection is only judged when the sandbox next sends on it. A connection that is open but silent therefore stays in the session table until it either sends again or times out normally.

Two consequences worth planning for:

- **Removing a domain takes effect immediately.** Cubelet pushes the updated rule list to CubeEgress (so new HTTP/HTTPS/TLS handshakes for the dropped domain are immediately rejected) and removes unused ports from `mvm_meta.l7_ports` while bumping `policy_version` (so established flows whose steering or verdict changed are retired on the next packet).
- **The update is not transactional across planes.** CubeEgress is updated before CubeVS, and the durable state is written last, so a failure leaves the sandbox on a state no more permissive than the old and new policies combined. Replaying the same request converges; a Cubelet restart re-applies the last policy that was successfully persisted.

## How `from_cube` decides and forwards

`from_cube` is the TC eBPF program attached to sandbox TAP ingress. Every packet sent by the sandbox enters this program first. You can think of it in these stages:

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

### 1. Non-IPv4 and ARP

CubeVS mainly handles IPv4 egress. ARP requests are answered directly by eBPF so the sandbox can resolve its gateway. Other non-IPv4 packets and fragmented IPv4 packets are dropped.

### 2. Sandbox gateway / cube-dev traffic

If the destination is the sandbox gateway `169.254.68.5`, this is the internal `cube-dev` path and is not treated as normal public egress. The current logic allows only:

- ICMP echo (ping).
- TCP non-SYN packets.

TCP SYN and other protocols are dropped. Allowed internal packets are DNATed to `cubegw0_ip` and redirected to `cube-dev`.

### 3. Local port-mapping replies

For TCP traffic from a mapped sandbox listen port, `from_cube` forwards replies when an active inbound port-mapping session exists, performing port SNAT and redirecting to the host NIC. After that session is gone, including when it times out, further replies are dropped.

### 4. Egress network policy

Normal external traffic is checked against the platform global policy (`global_allow_out` → `global_deny_out`) first. Traffic denied globally is rejected immediately (TCP is reset and existing sessions are closed; non-TCP is dropped).

Traffic that passes the platform global policy enters sandbox evaluation:

1. Look up `(destination IP, destination port, protocol)` in `allow_out_v3[ifindex]` with LPM. Longest match wins: an exact `(ip, port, proto)/56` row (port-scoped L4 IP entry) or an `ip/32` / subnet row.
   - If matched: allow via direct SNAT. Explicit static IP `allow_out` entries take priority over wildcard L7 port steering so direct-IP traffic is never unexpectedly MITM'd.
2. If not matched in `allow_out_v3`, and the packet is TCP, and `mvm_meta.policy_flags` has `POLICY_FLAG_L7_STEER_ENABLED`: scan `mvm_meta.l7_ports` (up to 8 entries) for the destination TCP port.
   - If matched: mark the packet with the entry's scheme (`0xCE010000` HTTP, `0xCE020000` HTTPS, `0xCE030000` TLS) and redirect to `cube-dev` ingress for CubeEgress.
3. If neither matched, look up the destination IP in `deny_out[ifindex]` with LPM.
   - If matched: reject.
4. If none matched: default allow via direct SNAT.

For rejected packets:

- TCP: CubeVS tries to synthesize a TCP RST back to the sandbox, so user space usually sees `Connection refused` or an immediate connection failure instead of a long timeout.
- UDP/ICMP: the packet is dropped.

::: tip TCP non-SYN packets without a session
For outbound TCP NAT, only a first packet with `SYN && !ACK && !FIN && !RST` can create a new session. Later TCP packets must find an existing entry in `egress_sessions`. If the sandbox sends a non-SYN TCP packet without a session, CubeVS returns a TCP RST instead of creating a new connection.

This logic happens in the `from_cube` direction. The `from_world` direction only reverse-NATs replies that match `ingress_sessions`; packets without a match are generally passed back to the kernel instead of being evaluated as outbound policy rejects.
:::

### 5. Static L7/TLS proxy steering path

When a TCP packet matches an entry in `mvm_meta.l7_ports` (and did not match a static `allow_out_v3` IP row), CubeVS marks the packet (`0xCE010000` HTTP / `0xCE020000` HTTPS / `0xCE030000` TLS) and redirects the original packet to `cube-dev` ingress. Host TPROXY rules (`mangle/TRANSPROXY`) match `iif cube-dev + mark` and deliver the connection to CubeEgress (`:8080` HTTP / `:8443` HTTPS MITM / `:8444` TLS SNI passthrough).

Host `filter/FORWARD -i cube-dev -j DROP` (installed by both Cubelet and `cube-egress-iptables-init.sh up`, and preserved on `down`) guarantees fail-closed isolation: packets redirected into `cube-dev` are never silently forwarded if TPROXY rules are absent or reloaded.

### 6. Normal NAT/session path

TCP/UDP/ICMP traffic that does not enter L7 steering goes through CubeVS NAT/session tracking:

- TCP: only SYN creates a session; later packets update the TCP conntrack state.
- UDP: the first outbound packet creates an `UNREPLIED` session; the first reply moves it to `REPLIED`.
- ICMP: only Echo Request is handled; the identifier is used as the session-key port equivalent.

SNAT rewrites the sandbox source address `169.254.68.6` to a routable host SNAT IP, allocates a dynamic source port, and redirects the packet to the host NIC.

## Static L7 port steering and CubeEgress domain enforcement

CubeVS does **not** perform DNS interception or IP learning in eBPF. Instead, domain policies (`allow_out` domains and `network.rules`) are enforced end-to-end by **static port steering in CubeVS + protocol-aware enforcement in CubeEgress**:

1. **Guest DNS stays ordinary UDP/TCP port 53**: Cubelet automatically adds `<resolver>:53:udp` and `<resolver>:53:tcp` to `allow_out_v3` whenever a sandbox has domain rules, so DNS queries work under `allow_internet_access=false` without any eBPF DNS state or Cubelet dependency on the DNS reply path.
2. **CubeVS steers configured TCP ports**: every TCP SYN on a port in `mvm_meta.l7_ports` goes into CubeEgress (`:8080` HTTP, `:8443` HTTPS MITM, or `:8444` TLS SNI passthrough). Unsteered TCP ports, UDP (such as QUIC/HTTP3 on UDP/443), and ICMP are rejected by the sandbox's `0.0.0.0/0` deny-all unless explicitly allowed by a static IP `allow_out`.
3. **CubeEgress validates identity before connecting upstream**:
   - **HTTPS (`:8443`)**: pre-checks TLS SNI in `ssl_certificate_by_lua` before minting a leaf cert; enforces `Host == SNI` (case-insensitive, trailing-dot normalized); rejects ambiguous request paths (encoded slashes/dots, semicolons, backslashes, duplicate slashes, dot segments, control chars); evaluates ordered `rules` + synthesized `allow_out` rules; applies `inject` only on allowed HTTPS requests with matching `Host == SNI`.
   - **HTTP (`:8080`)**: normalizes `Host` (strips port and trailing dot), rejects ambiguous request paths, evaluates ordered rules.
   - **TLS passthrough (`:8444`)**: inspects ClientHello SNI in `preread_by_lua`, matches `scheme="tls"` rules, and forwards raw TLS bytes untouched (preserving upstream certificates and mTLS).
4. **Autonomous upstream DNS + `global_egress` enforcement**: CubeEgress never blindly connects to the sandbox's original destination IP (which could be spoofed to bypass domain rules or hit private IPs). Instead, `upstream_resolver.lua` resolves the validated domain itself and checks the resolved IP against the node's synced `global_egress` policy (defaulting fail-closed against RFC 6890 + sandbox CIDR prior to first sync).

## Which traffic reaches CubeEgress

| Traffic | Goes to CubeEgress? | Reason |
| --- | --- | --- |
| TCP to a port in `mvm_meta.l7_ports` (e.g. `80`/`443` for bare domain/`rules`, or custom port for `<domain>:<port>:http\|https\|tls` / `rules[].match.port`) when destination IP is NOT in static `allow_out_v3` | Yes | Marked by `from_cube` and TPROXY-routed to CubeEgress `:8080` / `:8443` / `:8444`. |
| Any traffic matching a static IP/CIDR or L4 port-scoped IP entry in `allow_out` (e.g. `203.0.113.10`, `203.0.113.10:993:tcp`) | No | Static `allow_out_v3` takes priority over wildcard L7 port steering and uses direct SNAT. |
| TCP to a non-steered port (not in `mvm_meta.l7_ports` and not in static `allow_out_v3`) | No | Evaluated by `deny_out` (rejected with TCP RST under deny-all). |
| UDP/53 DNS queries to configured resolvers | No | Allowed via auto-added `<resolver>:53:udp` / `:53:tcp` in `allow_out_v3`, handled by ordinary NAT. |
| UDP/ICMP (including QUIC/HTTP3 on UDP/443) to a host allowed only by domain `allow_out` or `rules` | No | L7/TLS steering is TCP-only; rejected by `0.0.0.0/0` deny-all unless a static IP `allow_out` also covers it. |
| Traffic denied by `global_deny_out` (and not exempted by `global_allow_out`) | No | Rejected immediately by CubeVS before sandbox rules. |
| `from_world` reply traffic | No | Reply direction uses session reverse NAT. |

Example:

```python
rules = [
    Rule(
        name="allow_api",
        match=Match(scheme="https", sni="api.example.com", host="api.example.com"),
        action=Action(allow=True),
    )
]
```

With `allow_internet_access=False`, the access flow is:

1. Cubelet pushes the rule to CubeEgress and programs `(443, https)` into `mvm_meta.l7_ports` (plus resolver `:53` into `allow_out_v3` and `0.0.0.0/0` into `deny_out`).
2. The sandbox resolves `api.example.com` via normal UDP/53 NAT and connects to TCP/443.
3. `from_cube` matches port `443` in `mvm_meta.l7_ports`, marks the packet `0xCE020000`, and redirects it to `cube-dev`.
4. Host TPROXY delivers the connection to CubeEgress `:8443`.
5. CubeEgress pre-checks SNI `api.example.com`, verifies `Host == SNI`, evaluates the rule, resolves `api.example.com` autonomously against `global_egress`, and proxies the request.

## Common configuration examples

### Example 1: Completely disable public egress

Use this for offline code execution or data processing workloads:

```python
from cubesandbox import Sandbox

with Sandbox.create(
    template="tpl_xxx",
    allow_internet_access=False,
) as sb:
    result = sb.commands.run("curl -m 2 https://example.com")
    print(result.stderr)
```

Effect:

- CubeVS installs `0.0.0.0/0` deny-all.
- Without explicit `allow_out` or L7 targets, normal external access is rejected.
- TCP usually receives a fast RST; UDP/ICMP is usually dropped.

### Example 2: Allow only fixed IP/CIDR targets

Use this when only fixed egress services, internal services, or specific DNS servers should be reachable:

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

Effect:

- `1.1.1.1/32` and `203.0.113.0/24` are inserted into `allow_out_v3`.
- `0.0.0.0/0` remains in `deny_out` as the fallback deny.
- Allow takes precedence over deny, so these targets remain reachable.

### Example 3: Allow public egress but block sensitive ranges

Use this when general internet access is needed but metadata endpoints or sensitive internal ranges must be blocked:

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

Effect:

- Public destinations that do not match deny are allowed by default.
- Targets matching `deny_out` are rejected.
- If a target also matches `allow_out`, allow still takes precedence.

### Example 4: Allow only selected domains

Use this when only a few domains should be reachable and HTTP request-level inspection is not needed:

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

Effect:

- Cubelet synthesizes CubeEgress allow rules for `api.github.com` and `*.example.com` on `{80/http, 443/https}` and programs `(80, http)` and `(443, https)` into `mvm_meta.l7_ports`.
- TCP/80 and TCP/443 are steered into CubeEgress, which verifies SNI/Host and resolves upstream DNS autonomously.
- Any other domain on 80/443 is rejected by CubeEgress; all other TCP ports, UDP, and ICMP are rejected by `0.0.0.0/0` in CubeVS.

### Example 5: Use L7 rules to restrict HTTP method and path

Use this when only a specific API path should be callable:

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

Effect:

- `(443, https)` is programmed into `mvm_meta.l7_ports` and the rule is pushed to CubeEgress.
- TCP/443 enters CubeEgress `:8443`.
- CubeEgress verifies SNI, `Host == SNI`, `method`, and `path`, then connects to the autonomously resolved upstream IP.

### Example 6: L7 deny returns request-level 403

If you want a clear request-level denial instead of a network drop, use a deny rule:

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

Effect:

- `(443, https)` is steered to CubeEgress even though `action.allow=False`.
- CubeEgress matches the deny rule, rejects the request (at SNI precheck or HTTP 403), and records audit information.

### Example 7: Mix static IP allow, domain allow, and L7 rules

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
            "1.1.1.1/32",        # static direct-IP service
            "downloads.example.com",
        ],
        "deny_out": ["203.0.113.0/24"],
        "rules": rules,
    },
) as sb:
    sb.commands.run("curl https://pay.example.com/api/payments/create")
```

Effect:

- `1.1.1.1/32` is statically allowed in `allow_out_v3` and uses direct SNAT (bypassing CubeEgress).
- `downloads.example.com` is synthesized into CubeEgress allow rules on `{80/http, 443/https}` (no overlap with `pay.example.com`).
- `pay.example.com` is evaluated by `allow_payment_api` inside CubeEgress on TCP/443 (only `POST /api/payments/*` allowed).
- `203.0.113.0/24` is rejected at L4 unless a more specific IP matched `allow_out_v3` first.

## Behavior cheat sheet

| Config | Target | Result |
| --- | --- | --- |
| `allow_internet_access=True`, no `allow_out`/`deny_out`/`rules` | Normal public IP | Allowed by default, NATed directly. |
| `allow_internet_access=False`, no allow targets | Any public IP | Rejected by `0.0.0.0/0`. TCP RST, non-TCP drop. |
| `allow_internet_access=False` + `allow_out=["1.1.1.1"]` | `1.1.1.1` | Allowed via static `allow_out_v3`, NATed directly. |
| `allow_internet_access=False` + `allow_out=["api.example.com"]` | `api.example.com` on TCP/80 or TCP/443 | Steered to CubeEgress, allowed after SNI/Host check + autonomous upstream DNS. |
| `allow_internet_access=False` + `allow_out=["203.0.113.10:993:tcp"]` | `203.0.113.10` | Only TCP 993 is allowed, NATed directly. Other ports, UDP and ICMP are rejected. |
| `allow_internet_access=False` + `allow_out=["imap.example.com:993:tls"]` | `imap.example.com:993` | Steered to CubeEgress `:8444` (SNI-only TLS passthrough, no MITM). Raw `imap.example.com:993:tcp` is rejected with 400. |
| `allow_out=["api.example.com"]` + `rules` for `api.example.com` on 443 | - | Rejected with `400 Bad Request` (Option A overlap mutex — express all rules for that domain/port in `rules`). |
| `allow_internet_access=False` + `rules` contains `sni="api.example.com"` | `api.example.com:443` | TCP/443 enters CubeEgress `:8443` via `mvm_meta.l7_ports`. |
| `allow_internet_access=False` + `rules` contains `sni="api.example.com"` | `api.example.com` over UDP/443 (QUIC) or ICMP | Rejected: L7/TLS port steering is TCP-only. |
| `allow_internet_access=True` + `allow_out=["api.example.com"]` or `rules` (no `0.0.0.0/0` in `deny_out`) | - | Rejected with `400 Bad Request` (deny-all fallback required). |
| `deny_out=["203.0.113.0/24"]` | `203.0.113.10` | Rejected unless allow matched first. |
| `allow_out=["203.0.113.10"]` + `deny_out=["203.0.113.0/24"]` | `203.0.113.10` | Allowed because `allow_out_v3` has priority. |
| `allow_out=["*.example.com"]` | `example.com` | Does not match. |
| `allow_out=["*.example.com"]` | `api.example.com` | Matches. |

## Observability and troubleshooting

### Inspect CubeVS maps

`cubevsmapdump` is the host-side tool for inspecting CubeVS business maps. It is installed into the normal command path by the release/install package, so use it directly on a deployed node:

```bash
sudo cubevsmapdump --list-maps
sudo cubevsmapdump --map global_allow_out,global_deny_out
sudo cubevsmapdump --map ifindex_to_mvmmeta,allow_out_v3,deny_out
sudo cubevsmapdump --ifindex tapxxx --map ifindex_to_mvmmeta,allow_out_v3,deny_out
```

Useful fields:

| Field | Meaning |
| --- | --- |
| `global_allow_out` | Node-wide platform exemptions (`global_egress_policy.allow_out` + auto-expanded `default_dns_servers` + `operator_allow_out`). Skips `global_deny_out` only. |
| `global_deny_out` | Node-wide platform denylist (`global_egress_policy.deny_out` + node-local CIDRs when `auto_deny_node_local=true`). Evaluated per packet before sandbox rules. |
| `ifindex_to_mvmmeta[].l7_ports` | Static per-sandbox TCP `(port, scheme)` steering table (`http`, `https`, `tls`, max 8 entries). |
| `ifindex_to_mvmmeta[].policy_flags` | Includes `POLICY_FLAG_L7_STEER_ENABLED` when static port steering is active. |
| `allow_out_v3[].entries[].cidr` | Static IP/CIDR or exact `(ip, port, proto)/56` L4 allow row. |
| `deny_out` | Current deny CIDRs for the sandbox, including user entries or `0.0.0.0/0` deny-all. |

### Check services & CubeEgress health

```bash
sudo systemctl status cube-sandbox-cubelet.service
sudo systemctl status cube-sandbox-cube-egress.service
sudo systemctl status cube-sandbox-cube-egress-net.service cube-sandbox-cube-egress-net-reconcile.timer
curl -i http://127.0.0.1:9091/admin/v1/health
sudo systemctl restart cube-sandbox-compute.target
```

`/admin/v1/health` returns **HTTP `200`** (`status: "ok"`) only once both `http` and `stream` subsystems have reached `bootstrap_status` `"ready"` or `"skipped"`. While bootstrap is `"pending"` or `"failed"`, CubeEgress stays fail-closed on the data plane, returns **HTTP `503`** (`status: "not_ready"`), and retries in the background automatically.

## Platform global egress policy

Platform operators can manage the cluster-wide `global_allow_out` and `global_deny_out` policy live — without restarting Cubelet — using `cubeopscli cluster global-egress` or the CubeOps API (`/api/v1/cluster/network/global-egress-policy`):

```bash
# View current policy, revision, and node convergence status
cubeopscli cluster global-egress get

# Replace allow_out exemptions (pass --revision for optimistic concurrency check)
cubeopscli cluster global-egress set --allow 10.96.0.10:53:udp --allow 10.96.0.10:53:tcp --allow 10.20.0.5:443:tcp --revision 1

# Update policy from a JSON or YAML spec file
cubeopscli cluster global-egress set --file policy.yaml --revision 2

# Temporarily disable or re-enable global enforcement while preserving configured rules
cubeopscli cluster global-egress set --enabled=false --revision 3
cubeopscli cluster global-egress set --enabled=true --revision 4
```

Key behaviors:

- **Disabled by default on fresh installs**: CubeOps seeds the initial policy once when no record exists in DB yet, with `enabled: false` (controlled by `CUBE_OPS_GLOBAL_EGRESS_ENABLED` / `cubeNode.network.globalEgressPolicy.enabled`), all 14 RFC 6890 non-public CIDRs in `deny_out`, `auto_allow_default_dns: true`, and `auto_deny_node_local: true`. Configure your `allow_out`/`deny_out` rules via `cubeopscli cluster global-egress set` after installation, then turn enforcement on with `--enabled=true`.
- **Pull-only convergence**: OpsAgent pulls `GET /internal/v1/cluster/network/global-egress-policy` from CubeOps every `10s` by default (`global_egress_reconcile_interval`) and atomically writes `dynamicconf/global-egress.json`. Cubelet reconciles that file every `5s`, updates CubeVS eBPF maps live without restarting, and reports `applied_revision` / `last_error` in heartbeats (exposed on `/api/v1/nodes` and summarized by `cubeopscli cluster global-egress get`).
- **Full-replace PUT with optimistic concurrency**: `GET` returns the versioned policy and `PUT` replaces the complete spec with a required `revision` check (`409 Conflict` on mismatch). `cubeopscli cluster global-egress set` performs read-modify-write automatically for inline flags.
- **Explicit `enabled` toggle**: Setting `enabled: false` empties both `global_allow_out` and `global_deny_out` BPF maps while preserving configured rules in CubeOps and `global-egress.json` for instant rollback or opt-out.
- **Default exemptions**: Platform `default_dns_servers` (port 53 UDP/TCP, when `auto_allow_default_dns` is enabled) and `operator_allow_out` (which supports IPv4 CIDRs as well as `<ip>:<port>:tcp|udp` and `<ip>:icmp`) are automatically added to `global_allow_out`.
- **Two-layer precedence**: `global_allow_out` skips `global_deny_out` only; sandbox-level `allow_out` and `deny_out` still apply. `0.0.0.0/0` is not allowed in `global_allow_out`.
- **Upgrades & rollbacks**: On upgrades from older releases, the initial policy defaults to `enabled: false` so existing private/VPC workloads are unaffected until you configure exemptions and enable it. Before downgrading to an older Cubelet release, remove any port-scoped entries from `common.operator_allow_out` (older releases accept IPv4 CIDRs only).
