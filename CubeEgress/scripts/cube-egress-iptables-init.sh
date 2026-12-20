#!/usr/bin/env bash
#
# CubeSandbox transparent proxy — host-side network setup.
#
# For a TCP SYN, mvmtap checks the sandbox's (0.0.0.0, port, TCP) marker
# in allow_out_v3 before looking up the real destination. The scheme mark
# selects HTTP (8080) or HTTPS (8443) here, independently of
# the original port. CubeEgress decides whether HTTPS requires inspection
# or can pass through after reading the ClientHello.
#
# The cube-owned mark uses the CUBE_L7_MARK_MASK (0xFFFF0000) high-16
# range so the low 16 bits remain free for host-level marks users may
# set for other purposes.
#
# Idempotent: safe to re-run. Rules live in a dedicated TRANSPROXY
# sub-chain so 'down' tears down our config without touching anything
# else in mangle/PREROUTING.
#
# Usage:
#   sudo cube-egress-iptables-init.sh up      # install rules
#   sudo cube-egress-iptables-init.sh check   # read-only network health probe
#   sudo cube-egress-iptables-init.sh reconcile # repair drift and verify
#   sudo cube-egress-iptables-init.sh down    # remove rules
#   sudo cube-egress-iptables-init.sh status  # show installed rules
#
# Required before this runs:
#   - cube-dev interface exists (host-side gateway iface for sandbox VMs)
#   - the cube-egress container is reachable on TPROXY_ON_IP:TPROXY_PORT_*
#     (it shares the host network namespace, so `--on-ip <cube-dev gateway>`
#     hits OpenResty's matching transparent listeners).
set -euo pipefail

log()   { printf '[iptables-init] %s\n' "$*" >&2; }
fatal() { log "FATAL: $*"; exit 1; }

sandbox_gateway_ip_from_cidr() {
    local cidr="$1"
    local ip="${cidr%/*}"
    local mask="${cidr#*/}"
    local a b c d ip_int host_bits mask_int network_int

    [[ "${cidr}" == */* && "${ip}" != "${cidr}" && "${mask}" =~ ^[0-9]+$ ]] \
        || fatal "invalid CUBE_SANDBOX_NETWORK_CIDR: ${cidr}"
    [[ "${ip}" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] \
        || fatal "invalid CUBE_SANDBOX_NETWORK_CIDR address: ${cidr}"
    IFS=. read -r a b c d <<< "${ip}"
    local octet
    for octet in "${a}" "${b}" "${c}" "${d}"; do
        [[ "${octet}" =~ ^[0-9]{1,3}$ ]] || fatal "invalid CUBE_SANDBOX_NETWORK_CIDR address: ${cidr}"
        (( 10#${octet} >= 0 && 10#${octet} <= 255 )) || fatal "invalid CUBE_SANDBOX_NETWORK_CIDR address: ${cidr}"
    done

    host_bits=$(( 32 - 10#${mask} ))
    (( host_bits >= 1 && host_bits <= 31 )) || fatal "invalid CUBE_SANDBOX_NETWORK_CIDR mask: ${cidr}"
    ip_int=$(( (10#${a} << 24) + (10#${b} << 16) + (10#${c} << 8) + 10#${d} ))
    mask_int=$(( (0xFFFFFFFF << host_bits) & 0xFFFFFFFF ))
    network_int=$(( ip_int & mask_int ))

    printf '%s.%s.%s.%s\n' \
        "$(( ((network_int + 1) >> 24) & 255 ))" \
        "$(( ((network_int + 1) >> 16) & 255 ))" \
        "$(( ((network_int + 1) >> 8) & 255 ))" \
        "$(( (network_int + 1) & 255 ))"
}

# -------- Tunables (must match nginx.conf) --------
SANDBOX_NETWORK_CIDR="${CUBE_SANDBOX_NETWORK_CIDR:-192.168.0.0/18}"
TPROXY_ON_IP="$(sandbox_gateway_ip_from_cidr "${SANDBOX_NETWORK_CIDR}")"  # cube-dev IP
TPROXY_PORT_HTTP=8080
TPROXY_PORT_HTTPS=8443
# skb->mark values written by the mvmtap L7 proxy path (the cube_l7_mark_http /
# cube_l7_mark_https / cube_l7_mark_mask globals in
# CubeNet/src/cubevs.h). Only the high 16 bits are cube-owned; the mask lets
# users co-exist with other host-level fwmark schemes on the low 16 bits.
#
# Defaults match the shipped values; a deployment may override them via
# /etc/cubeegress/l7-marks.conf so these rules and the dataplane (which reads
# the same file into its eBPF globals) stay in lock-step.
CUBE_L7_MARK_HTTP=0xCE010000
CUBE_L7_MARK_HTTPS=0xCE020000
CUBE_L7_MARK_MASK=0xFFFF0000
if [ -f /etc/cubeegress/l7-marks.conf ]; then
    # shellcheck disable=SC1091
    . /etc/cubeegress/l7-marks.conf
fi
# Validate the (possibly overridden) marks: HTTP and HTTPS must be
# distinct, and both may only set bits inside the mask. Compare
# arithmetically (not as strings) so the same value in different notations —
# 0xCE010000 vs 0xce010000 vs 3456172032 — is still rejected, matching the
# uint32 comparison in cubevs.resolveL7Marks.
validate_l7_marks() {
    if (( CUBE_L7_MARK_HTTP == CUBE_L7_MARK_HTTPS )); then
        echo "cube-egress-iptables-init: CUBE_L7_MARK_HTTP (${CUBE_L7_MARK_HTTP}) and CUBE_L7_MARK_HTTPS (${CUBE_L7_MARK_HTTPS}) must be distinct" >&2
        exit 1
    fi
    if (( ((CUBE_L7_MARK_HTTP | CUBE_L7_MARK_HTTPS) & ~CUBE_L7_MARK_MASK) != 0 )); then
        echo "cube-egress-iptables-init: L7 marks must set bits only within CUBE_L7_MARK_MASK (${CUBE_L7_MARK_MASK})" >&2
        exit 1
    fi
}
validate_l7_marks
ROUTE_TABLE=100
INGRESS_IFACE="${CUBE_INGRESS_IFACE:-cube-dev}"
CHAIN="TRANSPROXY"

require_root()  { [[ "$(id -u)" -eq 0 ]] || fatal "must run as root"; }
require_iface() { ip link show "${INGRESS_IFACE}" &>/dev/null \
                       || fatal "interface ${INGRESS_IFACE} not found"; }

require_modules() {
    local m
    for m in xt_TPROXY xt_socket nf_tproxy_ipv4; do
        if ! modprobe "${m}" 2>/dev/null; then
            log "WARN: modprobe ${m} failed (may be built-in)"
        fi
    done
}

# Fail-closed guard: packets redirected by CubeVS into cube-dev ingress are
# only ever meant for local delivery (TPROXY into CubeEgress or host INPUT),
# never to be forwarded out another NIC. Installing this rule at the head of
# filter/FORWARD ensures that even if TRANSPROXY or ip rule is temporarily
# absent or flushed by a host firewall reload, L7-steered traffic is dropped
# rather than silently forwarded fail-open. Deliberately NOT removed on `down`.
install_forward_drop() {
    if ! iptables -t filter -C FORWARD -i "${INGRESS_IFACE}" -j DROP 2>/dev/null; then
        iptables -t filter -I FORWARD -i "${INGRESS_IFACE}" -j DROP
    fi
    iptables -t filter -C FORWARD -i "${INGRESS_IFACE}" -j DROP 2>/dev/null \
        || fatal "filter/FORWARD drop rule for ${INGRESS_IFACE} missing after install"
}

# Use the same complete rule specification for installation and probes.
tproxy_rule() {
    local op="$1" chain="$2" mark="$3" port="$4"
    iptables -t mangle "${op}" "${chain}" -i "${INGRESS_IFACE}" -p tcp \
        -m mark --mark "${mark}/${CUBE_L7_MARK_MASK}" \
        -j TPROXY --on-ip "${TPROXY_ON_IP}" --on-port "${port}"
}

# Build the steering rules into a scratch chain and only swap it into the live
# chain once every rule is verified present. Flushing and rebuilding the live
# chain in place would be non-atomic: if the second (HTTPS) rule failed after
# the first succeeded, the script would abort before install_routing() while
# PREROUTING still jumped at a half-built chain — a silent fail-open that
# bypasses L7 interception/deny for that scheme. Building in an unreferenced
# scratch chain keeps the currently-live config intact until the swap.
install_chain() {
    local scratch="${CHAIN}.new"

    # Start from a clean scratch chain. It is not referenced by PREROUTING yet,
    # so a failure below never disturbs the currently-live chain.
    iptables -t mangle -F "${scratch}" 2>/dev/null || true
    iptables -t mangle -X "${scratch}" 2>/dev/null || true
    iptables -t mangle -N "${scratch}"

    tproxy_rule -A "${scratch}" "${CUBE_L7_MARK_HTTP}" "${TPROXY_PORT_HTTP}"
    tproxy_rule -A "${scratch}" "${CUBE_L7_MARK_HTTPS}" "${TPROXY_PORT_HTTPS}"
    iptables -t mangle -A "${scratch}" -j RETURN

    # Post-condition: both steering rules must exist before the swap, else
    # a silently dropped rule would fail open for that scheme.
    tproxy_rule -C "${scratch}" "${CUBE_L7_MARK_HTTP}" "${TPROXY_PORT_HTTP}" \
        || fatal "HTTP TPROXY rule missing from ${scratch} after build"
    tproxy_rule -C "${scratch}" "${CUBE_L7_MARK_HTTPS}" "${TPROXY_PORT_HTTPS}" \
        || fatal "HTTPS TPROXY rule missing from ${scratch} after build"

    # Swap: detach the previously-live chain from PREROUTING, drop it, rename
    # the fully-built scratch chain into the live name, then point PREROUTING
    # at it. The old config keeps serving until it is detached here, so there
    # is no window with a half-configured chain.
    while iptables -t mangle -C PREROUTING -j "${CHAIN}" 2>/dev/null; do
        iptables -t mangle -D PREROUTING -j "${CHAIN}" || break
    done
    iptables -t mangle -F "${CHAIN}" 2>/dev/null || true
    iptables -t mangle -X "${CHAIN}" 2>/dev/null || true
    iptables -t mangle -E "${scratch}" "${CHAIN}"
    iptables -t mangle -C PREROUTING -j "${CHAIN}" 2>/dev/null \
        || iptables -t mangle -A PREROUTING -j "${CHAIN}"
}

# Count the cube fwmark rule for one mark in a captured `ip rule show` listing.
# Never pipe `ip rule show` into `grep -q`: iproute2 writes one rule per
# write(), grep exits on the first match while ip is still writing, ip dies
# with SIGPIPE, and under pipefail an existing rule reads as missing. A failed
# listing is an error, not "zero rules", so callers never add on a bad read.
count_fwmark_rules() {
    local mark mask rules
    # iproute2 prints hex even for decimal overrides, and omits a full mask.
    printf -v mark '0x%x' "$1"
    printf -v mask '/0x%x' "${CUBE_L7_MARK_MASK}"
    if (( CUBE_L7_MARK_MASK == 0xffffffff )); then mask='(/0xffffffff)?'; fi
    if (( $# == 2 )); then
        rules="$2"
    else
        rules="$(ip rule show)" || return 1
    fi
    grep -ciE "from all fwmark ${mark}${mask} lookup ${ROUTE_TABLE}[[:space:]]*$" \
        <<<"${rules}" || [[ $? == 1 ]]
}

read_local_routes() {
    local routes
    if ! routes="$(LC_ALL=C ip route show table "${ROUTE_TABLE}" 2>&1)"; then
        # A freshly created netns may not have this routing table yet.
        [[ "${routes}" == *"FIB table does not exist"* ]] || {
            log "cannot read route table ${ROUTE_TABLE}: ${routes}"
            return 1
        }
        return 0
    fi
    printf '%s\n' "${routes}"
}

has_local_route() {
    grep -Eq '^local (default|0\.0\.0\.0/0) dev lo([[:space:]]|$)' <<<"$1"
}

install_routing() {
    # One ip rule per scheme: cube-owned mark bits → table 100. Match on fwmark so the
    # rule set stays independent of the original destination port; user rules
    # may attach L7 handling to arbitrary ports (e.g. tcp/3000) and mvmtap
    # writes the same mark for all of them.
    #
    # The kernel does not deduplicate ip rules, so add only when the rule is
    # missing, and collapse duplicates left behind by earlier versions of this
    # check. `ip rule del` removes the lowest-preference match first.
    local mark count routes
    for mark in "${CUBE_L7_MARK_HTTP}" "${CUBE_L7_MARK_HTTPS}"; do
        count="$(count_fwmark_rules "${mark}")" \
            || fatal "ip rule show failed while checking ${mark}"
        if (( count == 0 )); then
            ip rule add fwmark "${mark}/${CUBE_L7_MARK_MASK}" \
                       table "${ROUTE_TABLE}"
        fi
        while (( count > 1 )); do
            ip rule del fwmark "${mark}/${CUBE_L7_MARK_MASK}" \
                       table "${ROUTE_TABLE}"
            count=$((count - 1))
        done
    done

    routes="$(read_local_routes)" || fatal "ip route show failed"
    if ! has_local_route "${routes}"; then
        ip route add local 0.0.0.0/0 dev lo table "${ROUTE_TABLE}"
    fi
}

# Only a confirmed mismatch should trigger writes. In particular, a failed
# snapshot (e.g. xtables lock contention) is not an empty ruleset.
check_chain() {
    local jumps chain mark port
    local -a entries
    jumps="$(iptables -t mangle -S PREROUTING)" || fatal "cannot read mangle/PREROUTING"
    [[ "$(grep -Fxc -- "-A PREROUTING -j ${CHAIN}" <<<"${jumps}" || true)" == 1 ]] || return 1
    chain="$(iptables -t mangle -S "${CHAIN}")" || fatal "cannot read mangle/${CHAIN}"
    mapfile -t entries < <(grep -F -- "-A ${CHAIN} " <<<"${chain}")
    [[ ${#entries[@]} == 3 && "${entries[2]}" == "-A ${CHAIN} -j RETURN" ]] || return 1
    for mark in "${CUBE_L7_MARK_HTTP}" "${CUBE_L7_MARK_HTTPS}"; do
        port="${TPROXY_PORT_HTTP}"
        if [[ "${mark}" == "${CUBE_L7_MARK_HTTPS}" ]]; then port="${TPROXY_PORT_HTTPS}"; fi
        tproxy_rule -C "${CHAIN}" "${mark}" "${port}" || {
            [[ $? == 1 ]] || fatal "cannot check ${CHAIN} mark ${mark}"
            return 1
        }
    done
}

# Build a repair plan without touching the live network. Both deployment
# probes and both periodic reconcilers use this same predicate.
check_network() {
    local forward rules routes mark count
    repairs=()
    forward="$(iptables -t filter -S FORWARD)" || fatal "cannot read filter/FORWARD"
    if ! grep -Fxq -- "-A FORWARD -i ${INGRESS_IFACE} -j DROP" <<<"${forward}"; then
        log "missing FORWARD drop for ${INGRESS_IFACE}"
        repairs+=(install_forward_drop)
    fi
    if ! check_chain; then
        log "unexpected ${CHAIN} rules or PREROUTING jump"
        repairs+=(install_chain)
    fi
    rules="$(ip rule show)" || fatal "ip rule show failed"
    routes="$(read_local_routes)" || fatal "ip route show failed"
    if ! has_local_route "${routes}"; then
        log "missing local default route in table ${ROUTE_TABLE}"
        repairs+=(install_routing)
    else
        for mark in "${CUBE_L7_MARK_HTTP}" "${CUBE_L7_MARK_HTTPS}"; do
            count="$(count_fwmark_rules "${mark}" "${rules}")" || fatal "cannot count fwmark rules"
            if (( count != 1 )); then
                log "expected one fwmark rule for ${mark}, got ${count}"
                repairs+=(install_routing)
                break
            fi
        done
    fi
    (( ${#repairs[@]} == 0 ))
}

remove_chain() {
    # Remove jump from PREROUTING, then flush+delete the sub-chain.
    while iptables -t mangle -C PREROUTING -j "${CHAIN}" 2>/dev/null; do
        iptables -t mangle -D PREROUTING -j "${CHAIN}" || break
    done
    iptables -t mangle -F "${CHAIN}" 2>/dev/null || true
    iptables -t mangle -X "${CHAIN}" 2>/dev/null || true
    # Drop any scratch chain left over from an aborted install.
    iptables -t mangle -F "${CHAIN}.new" 2>/dev/null || true
    iptables -t mangle -X "${CHAIN}.new" 2>/dev/null || true
}

remove_routing() {
    local mark count
    for mark in "${CUBE_L7_MARK_HTTP}" "${CUBE_L7_MARK_HTTPS}"; do
        count="$(count_fwmark_rules "${mark}")" || continue
        while (( count > 0 )); do
            ip rule del fwmark "${mark}/${CUBE_L7_MARK_MASK}" \
                       table "${ROUTE_TABLE}" || break
            count=$((count - 1))
        done
    done
    ip route flush table "${ROUTE_TABLE}" 2>/dev/null || true
}

# Remove policy-routing selectors installed by the pre-fwmark implementation.
# Delete only the exact cube-dev TCP/80 and TCP/443 selectors; unrelated rules
# using table 100 are outside this script's ownership.
remove_legacy_dport_routing() {
    local port
    for port in 80 443; do
        while ip rule del iif "${INGRESS_IFACE}" ipproto tcp dport "${port}" \
                      table "${ROUTE_TABLE}" 2>/dev/null; do
            :
        done
    done
}

show_status() {
    log "=== filter/FORWARD (${INGRESS_IFACE} fail-closed guard) ==="
    iptables -t filter -L FORWARD -n -v --line-numbers 2>/dev/null \
        | grep -E "(${INGRESS_IFACE}|^Chain|^num)" || true

    log "=== mangle/${CHAIN} ==="
    iptables -t mangle -L "${CHAIN}" -n -v --line-numbers 2>/dev/null \
        || log "(chain absent)"

    log "=== mangle/PREROUTING jump ==="
    iptables -t mangle -L PREROUTING -n -v --line-numbers \
        | grep -E "(${CHAIN}|^Chain|^num)" || true

    log "=== ip rule (table ${ROUTE_TABLE}) ==="
    ip rule show | grep "lookup ${ROUTE_TABLE}" || log "(no rule)"

    log "=== ip route table ${ROUTE_TABLE} ==="
    ip route show table "${ROUTE_TABLE}" || log "(empty)"
}

main() {
    local action="${1:-up}" repair
    local -a repairs
    case "${action}" in
        check|reconcile)
            require_root
            require_iface
            if check_network; then return 0; fi
            if [[ "${action}" == check ]]; then return 1; fi
            for repair in "${repairs[@]}"; do
                "${repair}"
            done
            check_network || fatal "egress network still unhealthy after reconciliation"
            log "egress network repaired"
            ;;
        up)
            require_root
            require_iface
            require_modules
            install_forward_drop
            install_chain
            install_routing
            remove_legacy_dport_routing
            log "cube-proxy iptables/route rules installed"
            show_status
            ;;
        down)
            require_root
            remove_chain
            remove_routing
            remove_legacy_dport_routing
            log "cube-proxy iptables/route rules removed"
            ;;
        status)
            show_status
            ;;
        *)
            echo "usage: $0 {up|check|reconcile|down|status}" >&2
            exit 2
            ;;
    esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
