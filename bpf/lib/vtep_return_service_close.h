/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */
// This file was not reviewed by a human before submission.
#pragma once

/* Run after sockops publishes the immutable owner. Never request state
 * callbacks for a remote relay, active opener or an unselected socket.
 */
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
	if (!binding || binding->request.peer != owner->peer ||
	    binding->request.protocol != IPPROTO_TCP)
		return;
	if (vtep_service_child4(binding, cookie, closing) && !closing)
		sock_ops_cb_flags_set(ctx, ctx->bpf_sock_ops_cb_flags | BPF_SOCK_OPS_STATE_CB_FLAG);
}
