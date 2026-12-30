// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission.
// Host-only exercise of the actual lifecycle transitions, not a BPF benchmark.
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#define __u8 uint8_t
#define __u16 uint16_t
#define __u32 uint32_t
#define __u64 uint64_t
#define __be16 uint16_t
#define __be32 uint32_t
#define __uint(field, n) int field
#define __type(field, t) t field
#define __section_maps_btf
#define __noinline __attribute__((noinline))
#define bpf_ntohl(x) (x)
static uint64_t now;
static inline uint64_t ktime_get_ns(void) { return now; }
struct tcphdr {
	uint32_t seq, ack_seq;
	uint8_t syn, ack, fin, rst, doff, pad[7];
};
#include "../../../bpf/lib/vtep_return_service_state.h"

int main(void)
{
	struct vtep_service_binding4 binding = {.client_isn = 8, .lifecycle = VTEP_SERVICE_OPENING | 100};
	struct tcphdr synack = {.doff = 5, .syn = 1, .ack = 1, .ack_seq = 9};
	struct tcphdr ack = {.doff = 5, .ack = 1, .seq = 9};
	struct tcphdr rst = {.doff = 5, .rst = 1, .ack = 1, .seq = 9};
	const int iterations = 1000000;
	clock_t start;
	uint64_t pending;

	assert(!vtep_service_track4(&binding, &ack, 20, false));
	assert(vtep_service_track4(&binding, &synack, 20, true));
	pending = binding.lifecycle;
	assert((pending & VTEP_SERVICE_PENDING) == VTEP_SERVICE_SYNACK);
	assert((pending & ~VTEP_SERVICE_PENDING) == VTEP_SERVICE_QUIET_NS);
	now += 100;
	assert(vtep_service_track4(&binding, &synack, 20, true));
	assert(binding.lifecycle > pending);
	assert(!vtep_service_track4(&binding, &rst, 20, false));
	pending = binding.lifecycle;
	assert(!vtep_service_track4(&binding, &ack, 20, false));
	assert(binding.lifecycle == pending);
	synack.seq = 15;
	assert(!vtep_service_track4(&binding, &synack, 20, true));
	assert(binding.lifecycle == pending);
	synack.seq = 0;
	ack.ack_seq = 1;
	ack.seq++;
	assert(!vtep_service_track4(&binding, &ack, 20, false));
	assert(binding.lifecycle & VTEP_SERVICE_SYNACK);
	ack.seq--;
	assert(vtep_service_track4(&binding, &ack, 20, false));
	assert(!binding.lifecycle);
	assert(vtep_service_track4(&binding, &rst, 20, false));
	assert(!binding.lifecycle);
	start = clock();
	for (int i = 0; i < iterations; i++)
		assert(vtep_service_track4(&binding, &ack, 20, false));
	printf("host established ACK state tracker only: %.1f ns/op\n",
	       1e9 * (clock() - start) / CLOCKS_PER_SEC / iterations);
	assert(!vtep_service_child4(&binding, 0, false));
	assert(vtep_service_child4(&binding, 42, false));
	assert(!vtep_service_child4(&binding, 43, false));
	assert(!vtep_service_child4(&binding, 43, true));
	assert(!binding.lifecycle);
	binding.backend_node = 1;
	assert(!vtep_service_child4(&binding, 42, true));
	binding.backend_node = 0;
	assert(vtep_service_child4(&binding, 42, true));
	assert(binding.lifecycle == now + VTEP_SERVICE_QUIET_NS);
	assert(!vtep_service_child4(&binding, 42, true));
	assert(!vtep_service_track4(&binding, &synack, 20, true));
	binding.lifecycle = VTEP_SERVICE_COLLECTING;
	assert(!vtep_service_track4(&binding, &ack, 20, false));
	/* Remote close, including sequence wrap and a delayed final ACK.
	 * Neither the wrong ACK nor a wire reset may retire the binding.
	 */
	struct vtep_service_binding4 remote = {.backend_node = 1};
	struct tcphdr client = {.doff = 5, .fin = 1, .seq = UINT32_MAX};
	struct tcphdr server = {.doff = 5, .ack = 1, .fin = 1, .seq = 37, .ack_seq = 0};

	assert(vtep_service_track4(&remote, &client, 20, false));
	assert(vtep_service_track4(&remote, &server, 22, true));
	assert(vtep_service_track4(&remote, &rst, 20, true));
	ack.ack_seq = 39;
	assert(vtep_service_track4(&remote, &ack, 20, false));
	assert(!remote.lifecycle);
	ack.ack_seq = 40;
	assert(vtep_service_track4(&remote, &ack, 20, false));
	assert(remote.lifecycle == now + VTEP_SERVICE_QUIET_NS);
	now += 100;
	assert(vtep_service_track4(&remote, &server, 22, true));
	assert(remote.lifecycle == now + VTEP_SERVICE_QUIET_NS);
	struct vtep_service_binding4 fast = {.client_isn = 8, .handshake = 4,
					     .lifecycle = VTEP_SERVICE_OPENING | 100};
	struct tcphdr early = {.syn = 1, .doff = 5, .seq = 8};
	struct tcphdr response = {.syn = 1, .ack = 1, .doff = 5, .ack_seq = 12};

	assert(!vtep_service_track4(&fast, &early, 23, false));
	assert(vtep_service_track4(&fast, &early, 24, false));
	assert(vtep_service_child4(&fast, 42, false));
	assert(!vtep_service_track4(&fast, &response, 20, true));
	struct vtep_service_binding4 aborted = fast;

	assert(vtep_service_child4(&aborted, 42, true));
	assert(aborted.lifecycle == now + VTEP_SERVICE_QUIET_NS);
	response.ack_seq = 13;
	assert(vtep_service_track4(&fast, &response, 20, true));
	assert(!fast.lifecycle);
	assert(vtep_service_child4(&fast, 42, true));
	fast.lifecycle = VTEP_SERVICE_OPENING | 100;
	fast.socket_cookie = 0;
	fast.handshake = 4;
	response.ack_seq = 9;
	assert(vtep_service_track4(&fast, &response, 20, true));
	assert(fast.lifecycle & VTEP_SERVICE_SYNACK);
	ack.seq = 9;
	ack.ack_seq = 1;
	assert(vtep_service_track4(&fast, &ack, 20, false));
	assert(!fast.lifecycle);

	struct vtep_service_binding4 wrapped = {.client_isn = 8, .lifecycle = VTEP_SERVICE_OPENING | 100};

	response.seq = UINT32_MAX;
	assert(vtep_service_track4(&wrapped, &response, 20, true));
	assert(!vtep_service_track4(&wrapped, &ack, 20, false));
	ack.ack_seq = 0;
	assert(vtep_service_track4(&wrapped, &ack, 20, false));
	assert(!wrapped.lifecycle);

	struct vtep_service_binding4 udp = {};

	assert(vtep_udp_touch4(&udp) && !udp.lifecycle);
	udp.lifecycle = now + VTEP_UDP_IDLE_NS + VTEP_SERVICE_QUIET_NS;
	now++;
	assert(vtep_udp_touch4(&udp));
	assert(udp.lifecycle == now + VTEP_UDP_IDLE_NS + VTEP_SERVICE_QUIET_NS);
	now += VTEP_UDP_IDLE_NS;
	assert(!vtep_udp_touch4(&udp));
	udp.lifecycle = VTEP_SERVICE_COLLECTING;
	assert(!vtep_udp_touch4(&udp));
	return 0;
}
