// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright (c) 2026 Cube Authors */
#ifndef __MMDS_H
#define __MMDS_H

#include <vmlinux.h>
#include "cubevs.h"
#include "nat.h"
#include "skb.h"

/* Guest-visible metadata service (Firecracker MMDS compatible).
 *
 * Every guest reaches it at 169.254.169.254:80. The packet is rewritten to
 * cubegw0_ip:mmds_host_port and handed to the host stack, where Cubelet serves
 * it. from_cube() has already SNATed the source to the sandbox-assigned
 * address, so Cubelet identifies the sandbox from the peer address alone; a
 * guest cannot forge another sandbox's source because that SNAT is keyed on
 * the ingress TAP. The reply leaves through cube-dev, where from_envoy()
 * restores 169.254.169.254:80 as its source.
 *
 * Only this one TCP 4-tuple shape is intercepted. Everything else addressed to
 * 169.254.0.0/16 keeps falling through to the always-denied egress policy.
 */
#define MMDS_IP			0xfea9fea9	/* 169.254.169.254, network byte order */
#define MMDS_GUEST_PORT		80

/* Returned by mmds_from_guest() when the packet is not an MMDS request. */
#define MMDS_PASS		(-1)

static __always_inline bool mmds_enabled(void)
{
	return mmds_host_port != 0;
}

static __always_inline long mmds_rewrite_tcp_port(struct __sk_buff *skb, __u16 ip_hlen,
						  __u32 port_off, __u16 old_port,
						  __u16 new_port)
{
	long err;

	err = bpf_l4_csum_replace(skb, TCP_CSUM_OFF(ip_hlen), old_port, new_port,
				  sizeof(new_port));
	if (err)
		return err;
	return bpf_skb_store_bytes(skb, port_off, &new_port, sizeof(new_port), 0);
}

/* Guest -> MMDS. Must run after the source has been SNATed to the sandbox
 * address. Returns MMDS_PASS when the packet is not an MMDS request, otherwise
 * a TC verdict (redirect into cube-dev, or TC_ACT_SHOT).
 */
static __always_inline int mmds_from_guest(struct __sk_buff *skb)
{
	__u16 guest_port = bpf_htons(MMDS_GUEST_PORT);
	struct ethhdr *l2;
	struct iphdr *l3;
	struct tcphdr *l4;
	__u16 ip_hlen;

	if (!mmds_enabled())
		return MMDS_PASS;
	if (!__pull_headers(skb, &l2, &l3, &l4))
		return MMDS_PASS;
	if (l3->daddr != MMDS_IP || l4->dest != guest_port)
		return MMDS_PASS;
	/* A port rewrite needs the TCP header in this packet. */
	if (l3->frag_off & (IP_FLAG_MF | IP_FRAG_OFF_MASK))
		return TC_ACT_SHOT;

	ip_hlen = BPF_CORE_READ_BITFIELD(l3, ihl);
	ip_hlen <<= 2;

	if (dnat(skb, l3, cubegw0_ip))
		return TC_ACT_SHOT;
	if (mmds_rewrite_tcp_port(skb, ip_hlen, TCP_DST_OFF(ip_hlen), guest_port,
				  mmds_host_port))
		return TC_ACT_SHOT;

	return bpf_redirect(cubegw0_ifindex, BPF_F_INGRESS);
}

/* MMDS -> guest, on cube-dev egress before the source is rewritten to the
 * gateway. Returns 1 when the packet was an MMDS reply and its source is now
 * 169.254.169.254:80, 0 when it is not an MMDS reply, negative on error.
 */
static __always_inline long mmds_to_guest(struct __sk_buff *skb)
{
	__u16 guest_port = bpf_htons(MMDS_GUEST_PORT);
	struct ethhdr *l2;
	struct iphdr *l3;
	struct tcphdr *l4;
	__u16 ip_hlen;

	if (!mmds_enabled())
		return 0;
	if (!__pull_headers(skb, &l2, &l3, &l4))
		return 0;
	if (l3->saddr != cubegw0_ip || l4->source != mmds_host_port)
		return 0;
	if (l3->frag_off & (IP_FLAG_MF | IP_FRAG_OFF_MASK))
		return -1;

	ip_hlen = BPF_CORE_READ_BITFIELD(l3, ihl);
	ip_hlen <<= 2;

	if (snat(skb, l3, MMDS_IP))
		return -1;
	if (mmds_rewrite_tcp_port(skb, ip_hlen, TCP_SRC_OFF(ip_hlen), mmds_host_port,
				  guest_port))
		return -1;
	return 1;
}

#endif /* __MMDS_H */
