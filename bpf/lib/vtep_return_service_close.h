/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */
// This file was not reviewed by a human before submission.
#pragma once

#ifdef VTEP_SERVICE_COLLECTOR
/* Best-effort notification outbox, never an ownership authority. Lost
 * observations only suppress reclamation. The agent deliberately does not
 * pin this map: a restarted observer must see a fresh live/close pair.
 */
struct vtep_witness4 {
	__u64 cookie;
	__be32 peer;
	__be32 client_isn;
	__be32 server_next;
	__u32 pad;
};

#define VTEP_WITNESS_CLOSED (1ULL << 63)

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 4096);
	__type(key, struct vtep_service_reply4);
	__type(value, struct vtep_witness4);
} vtep_witness4 __section_maps_btf;

static __always_inline void
vtep_observe_child4(struct bpf_sock_ops *ctx, struct vtep_service_reply4 *key,
		    __be32 peer, __u64 cookie, bool closing)
{
	struct vtep_witness4 *entry;

	if (cookie & VTEP_WITNESS_CLOSED)
		return;
	if (closing) {
		entry = map_lookup_elem(&vtep_witness4, key);
		if (entry && entry->peer == peer)
			__sync_val_compare_and_swap(&entry->cookie, cookie,
						    cookie | VTEP_WITNESS_CLOSED);
		return;
	}
	if (ctx->state == BPF_TCP_ESTABLISHED) {
		struct vtep_witness4 initial = {
			.cookie = cookie, .peer = peer,
			.client_isn = bpf_htonl(ctx->rcv_nxt - 1),
			.server_next = bpf_htonl(ctx->snd_nxt),
		};

		if (!sock_ops_cb_flags_set(ctx, ctx->bpf_sock_ops_cb_flags |
					  BPF_SOCK_OPS_STATE_CB_FLAG))
			map_update_elem(&vtep_witness4, key, &initial, BPF_ANY);
	}
}
#endif

/* Run only after sockops publishes the immutable passive Service owner. */
static __always_inline void vtep_service_sockops4(struct bpf_sock_ops *ctx)
{
	struct vtep_service_reply4 key = {};
	const struct vtep_socket_owner *owner;
	struct vtep_service_binding4 *binding;
	struct vtep_socket_control control;
	struct bpf_sock *sk = ctx->sk;
	bool closing = ctx->op == BPF_SOCK_OPS_STATE_CB;
	__u64 cookie, netns;

	if (closing ? ctx->args[1] != BPF_TCP_CLOSE :
	    ctx->op != BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB)
		return;
	if (!sk || !ctx->is_fullsock || !vtep_socket_ipv4_context4(ctx))
		return;
	netns = get_netns_cookie(ctx);
	cookie = get_socket_cookie(ctx);
	if (!cookie || !vtep_socket_control4(netns, &control))
		return;
	owner = sk_storage_get(&cilium_vtep_sock4, sk, 0, 0);
	if (!owner || owner->origin != VTEP_SOCKET_SERVICE ||
	    owner->netns_cookie != netns || owner->generation != control.generation ||
	    owner->socket_cookie != cookie)
		return;
	key.backend = ctx->local_ip4;
	key.router = ctx->remote_ip4;
	key.backend_port = bpf_htons((__u16)ctx->local_port);
	key.router_port = bpf_htons((__u16)bpf_ntohl(ctx->remote_port));
	binding = map_lookup_elem(&cilium_vtep_svc_rev4, &key);
#ifdef VTEP_SERVICE_COLLECTOR
	if (!binding) {
		vtep_observe_child4(ctx, &key, owner->peer, cookie, closing);
		return;
	}
#endif
	if (!binding || binding->request.peer != owner->peer ||
	    binding->request.protocol != IPPROTO_TCP)
		return;
	if (vtep_service_child4(binding, cookie, closing) && !closing)
		sock_ops_cb_flags_set(ctx, ctx->bpf_sock_ops_cb_flags | BPF_SOCK_OPS_STATE_CB_FLAG);
}
