/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */
// This file was not reviewed by a human before submission.
#pragma once

/* Share the existing pinned counter array across selected endpoints,
 * overlay and tracing. Counts are events, not unique connections.
 */
struct vtep_cookie_stats {
	__u64 issued, bound, rejected, pressure;
	__u64 unproven_reply, drain_rejected, reservation_failed, missing_binding;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, __u32);
	__type(value, struct vtep_cookie_stats);
} vtep_ck_stats __section_maps_btf;

static __always_inline struct vtep_cookie_stats *vtep_cookie_stats4(void)
{
	__u32 zero = 0;

	return map_lookup_elem(&vtep_ck_stats, &zero);
}

#define vtep_event(field) do { \
	struct vtep_cookie_stats *events = vtep_cookie_stats4(); \
	if (events) \
		__sync_fetch_and_add(&events->field, 1); \
} while (0)
