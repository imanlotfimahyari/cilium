//go:build ignore

// This file was not reviewed by a human before submission.
/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */

#include <bpf/ctx/skb.h>
#define ENABLE_VTEP_RETURN_SOCKET_AFFINITY 1
#define ENABLE_VTEP_RETURN_COOKIE_AFFINITY 1
#ifdef ENABLE_VTEP_RETURN_COOKIE_AFFINITY
#include "lib/vtep_return_cookie_producer.h"
#define VTEP_SERVICE_COLLECTOR 1
#include "lib/vtep_return_service_state.h"
#include "lib/vtep_return_service_close.h"
#endif
#include "lib/vtep_return_timewait_producer.h"

volatile const __u64 vtep_queue_cookie;

#ifdef ENABLE_VTEP_RETURN_COOKIE_AFFINITY
__section("tc/vtep_cookie_ingress")
int cil_vtep_cookie_ingress(struct __sk_buff *ctx)
{
	if (vtep_cookie_pod_ingress4(ctx, vtep_queue_cookie) < 0) {
		struct vtep_cookie_stats *stats = vtep_cookie_stats4();

		if (stats)
			__sync_fetch_and_add(&stats->rejected, 1);
		return TC_ACT_SHOT;
	}
	return TC_ACT_OK;
}
#endif

__section("sockops")
int cil_vtep_sockops(struct bpf_sock_ops *ctx)
{
	struct vtep_socket_control control;

	/* Leave callbacks in namespaces outside the selected set untouched. */
	if (!vtep_socket_control4(get_netns_cookie(ctx), &control))
		return 1;
	vtep_socket_sockops4(ctx);
	vtep_service_sockops4(ctx);
	return 1;
}

__section("tc/vtep_queue")
int cil_vtep_before_queue(struct __sk_buff *ctx)
{
#ifdef ENABLE_VTEP_RETURN_COOKIE_AFFINITY
	int cookie = vtep_cookie_stamp4(ctx, vtep_queue_cookie);

	if (cookie)
		return cookie > 0 ? TC_ACT_OK : TC_ACT_SHOT;
#endif
	return (vtep_timewait_stamp4(ctx, vtep_queue_cookie) < 0 ||
		vtep_socket_before_queue4(ctx, vtep_queue_cookie) < 0) ? TC_ACT_SHOT : TC_ACT_OK;
}

/* Test-run only, never attach this control program to a device. */
__section("tc/vtep_retire_remote")
int cil_vtep_retire_remote(struct __sk_buff *ctx)
{
	struct vtep_retirement4 r = {};
	const struct vtep_socket_peer *peer;

	if (ctx_load_bytes(ctx, 16, &r, 12) < 0)
		return TC_ACT_SHOT;
	/* A zero node in the original TCP slot ensures an older controller
	 * program cannot interpret UDP retirement as authority to retire TCP.
	 */
	r.protocol = IPPROTO_TCP;
	if (!r.node) {
		if (ctx_load_bytes(ctx, 32, &r.node, sizeof(r.node)) < 0 || !r.node)
			return TC_ACT_SHOT;
		r.protocol = IPPROTO_UDP;
	}
	peer = map_lookup_elem(&cilium_vtep_peers4, &r.peer);
	if (!peer || !(peer->service_identity & VTEP_PEER_DRAIN))
		return TC_ACT_SHOT;
	r.deadline = vtep_service_deadline4();
	if (for_each_map_elem(&cilium_vtep_svc_rev4, &vtep_service_retire_one4, &r, 0) < 0 ||
	    ctx_store_bytes(ctx, 28, &r.marked, sizeof(r.marked), 0) < 0)
		return TC_ACT_SHOT;
	return TC_ACT_OK;
}

/* Local admin test-run only. Revalidate the exact ingress incarnation,
 * forward and reverse entries, and both handshake directions before CAS.
 * Stale evidence, TFO and already closing entries cannot change a deadline.
 */
__section("tc/vtep_notify_close")
int cil_vtep_notify_close(struct __sk_buff *ctx)
{
	struct {
		struct vtep_service_reply4 reply;
		__be32 peer, client_isn, server_next, node;
		__u32 pad;
		__u64 stamp;
	} proof;
	struct vtep_service_binding4 *binding;
	const struct vtep_service_snat4 *forward;

	if (ctx_load_bytes(ctx, 16, &proof, sizeof(proof)) < 0 ||
	    !proof.stamp || !proof.node || !proof.peer)
		return TC_ACT_SHOT;
	binding = map_lookup_elem(&cilium_vtep_svc_rev4, &proof.reply);
	if (!binding || binding->request.protocol != IPPROTO_TCP ||
	    binding->backend_node != proof.node || binding->request.peer != proof.peer ||
	    binding->request.backend != proof.reply.backend ||
	    binding->request.backend_port != proof.reply.backend_port ||
	    binding->socket_cookie != proof.stamp || binding->client_isn != proof.client_isn ||
	    binding->handshake != (VTEP_SERVICE_ACK_VALID |
				   ((__u64)bpf_ntohl(proof.server_next) << 16)))
		return TC_ACT_SHOT;
	forward = map_lookup_elem(&cilium_vtep_svc_fwd4, &binding->request);
	if (!forward || forward->port != proof.reply.router_port ||
	    forward->backend_node != proof.node)
		return TC_ACT_SHOT;
	return __sync_val_compare_and_swap(&binding->lifecycle, 0,
					    vtep_service_deadline4()) ? TC_ACT_SHOT : TC_ACT_OK;
}

__section("tc/vtep_collect")
int cil_vtep_collect(__maybe_unused struct __sk_buff *ctx)
{
#ifdef ENABLE_VTEP_RETURN_COOKIE_AFFINITY
	if (vtep_cookie_collect4() || vtep_service_collect4())
		return TC_ACT_SHOT;
#endif
	return (vtep_socket_collect4() || vtep_timewait_collect4()) ? TC_ACT_SHOT : TC_ACT_OK;
}

/* Remains attached independently of normal endpoint links during CNI delete. */
__section("tc/vtep_retired")
int cil_vtep_retired(__maybe_unused struct __sk_buff *ctx)
{
	return TC_ACT_SHOT;
}

BPF_LICENSE("Dual BSD/GPL");
