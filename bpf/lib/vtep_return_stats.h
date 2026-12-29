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

/* Each writer group gets a separate 64-byte slot. Keep the lifecycle
 * counters independent from the packet and cookie hot paths.
 */
struct vtep_timewait_stats { __u64 transferred, rejected, freed; };
struct tw_packet_stats { __u64 scopes, packets, stamps, pressure; };
union vtep_event_slot {
	struct vtep_cookie_stats cookie;
	struct vtep_timewait_stats life;
	struct tw_packet_stats packet;
};
enum vtep_event_index { VTEP_EVENTS_COOKIE, VTEP_EVENTS_LIFE, VTEP_EVENTS_PACKET };

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 3);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, __u32);
	__type(value, union vtep_event_slot);
} vtep_events __section_maps_btf;

static __always_inline struct vtep_cookie_stats *vtep_cookie_stats4(void)
{
	__u32 zero = VTEP_EVENTS_COOKIE;

	return map_lookup_elem(&vtep_events, &zero);
}

#define vtep_event(field) do { \
	struct vtep_cookie_stats *events = vtep_cookie_stats4(); \
	if (events) \
		__sync_fetch_and_add(&events->field, 1); \
} while (0)
