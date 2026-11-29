// SPDX-License-Identifier: GPL-2.0
/* Copyright (c) 2026 Cube Authors */
/* Test harness for the MMDS reply path in from_envoy().
 *
 * The production localgw.bpf.c is included with bpf_redirect() replaced by a
 * recorder, as in portmap_test.bpf.c, so tests can assert where the reply
 * would have been delivered.
 */
#include <vmlinux.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "cubevs.h"

struct redirect_record {
	__u64 flags;
	__u32 ifindex;
	__u32 calls;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct redirect_record);
} redirect_log SEC(".maps");

static __always_inline long cube_test_redirect(__u32 ifindex, __u64 flags)
{
	struct redirect_record *rec;
	__u32 zero = 0;

	rec = bpf_map_lookup_elem(&redirect_log, &zero);
	if (rec) {
		rec->flags = flags;
		rec->ifindex = ifindex;
		rec->calls++;
	}
	return TC_ACT_REDIRECT;
}

#define bpf_redirect cube_test_redirect
#include "localgw.bpf.c"
#undef bpf_redirect
