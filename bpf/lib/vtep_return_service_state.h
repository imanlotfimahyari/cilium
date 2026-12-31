/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */
// This file was not reviewed by a human before submission.

#pragma once

#include "vtep_return_service_maps.h"

#if defined(IS_BPF_OVERLAY) || defined(VTEP_SERVICE_COLLECTOR)
/* The non-tenant key ~0U in svc_ids holds {limit, used}. Every UDP
 * reverse reservation owns one credit, including failed-delete retries.
 * An absent budget blocks new UDP, never existing replies or TCP.
 */
static __always_inline struct vtep_tenant4 *vtep_udp_budget4(void)
{
	__u32 key = ~0U;

	return map_lookup_elem(&cilium_vtep_svc_ids, &key);
}

static __always_inline bool vtep_udp_charge4(struct vtep_tenant4 *budget)
{
	if (!budget)
		return false;
	for (int i = 0; i < 4; i++) {
		__u32 used = __sync_val_compare_and_swap(&budget->udp_used, 0, 0);

		if (used >= budget->udp_limit)
			return false;
		if (__sync_val_compare_and_swap(&budget->udp_used, used, used + 1) == used)
			return true;
	}
	return false;
}

static __always_inline void vtep_udp_release4(struct vtep_tenant4 *budget)
{
	if (budget)
		__sync_fetch_and_sub(&budget->udp_used, 1);
}
#endif

#define VTEP_SERVICE_ACK_VALID (1ULL << 63)
#define VTEP_SERVICE_OPENING (1ULL << 63)
/* A SYN-ACK alone proves no client received it. Keep a reclaimable
 * deadline until the first client ACK reaches the ingress node.
 */
#define VTEP_SERVICE_SYNACK (1ULL << 62)
#define VTEP_SERVICE_PENDING (VTEP_SERVICE_OPENING | VTEP_SERVICE_SYNACK)
#define VTEP_SERVICE_COLLECTING 1
#define VTEP_SERVICE_RETRY_REVERSE 2
#define VTEP_SERVICE_FIN_SEEN (1ULL << 32)
#define VTEP_SERVICE_FIN_ACKED (1ULL << 33)
/* Keep closed wire tuples reserved beyond the Linux TIME_WAIT interval. */
#define VTEP_SERVICE_QUIET_NS (120ULL * 1000000000)

static __always_inline __u64 vtep_service_state4(struct vtep_service_binding4 *binding)
{
	return __sync_val_compare_and_swap(&binding->lifecycle, 0, 0);
}

static __always_inline __u64 vtep_service_deadline4(void)
{
	return ktime_get_ns() + VTEP_SERVICE_QUIET_NS;
}

/* Only the passive child may arm a local close. A wire RST, a missing
 * socket or a later child reusing the tuple is never sufficient evidence.
 */
static __always_inline bool
vtep_service_child4(struct vtep_service_binding4 *binding, __u64 cookie, bool closing)
{
	__u64 state = vtep_service_state4(binding);

	/* Linux publishes a Fast Open child before sending its SYN-ACK. */
	if (!cookie || binding->backend_node ||
	    (state && !((__u16)binding->handshake && (state & VTEP_SERVICE_PENDING))))
		return false;
	if (!closing)
		return !__sync_val_compare_and_swap(&binding->socket_cookie, 0, cookie);
	if (__sync_val_compare_and_swap(&binding->socket_cookie, 0, 0) != cookie)
		return false;
	return __sync_val_compare_and_swap(&binding->lifecycle, state, vtep_service_deadline4()) == state;
}

/* Only for deployments with a bounded UDP response lifetime. After five
 * minutes idle, reject late traffic for two more minutes before port reuse.
 * Never revive an expired entry or race the collector's claim.
 */
#define VTEP_UDP_IDLE_NS (300ULL * 1000000000)
static __always_inline bool vtep_udp_touch4(struct vtep_service_binding4 *binding)
{
	__u64 state = vtep_service_state4(binding);
	__u64 now = ktime_get_ns(), next = now + VTEP_UDP_IDLE_NS + VTEP_SERVICE_QUIET_NS;
	__u64 old;

	if (!state)
		return true; /* Default: permanent reservation. */
	if (state <= now + VTEP_SERVICE_QUIET_NS)
		return false;
	if (next <= state)
		return true;
	old = __sync_val_compare_and_swap(&binding->lifecycle, state, next);
	return old == state || old >= next;
}

#ifndef VTEP_SERVICE_COLLECTOR
static __noinline bool
vtep_service_track4(struct vtep_service_binding4 *binding, const struct tcphdr *tcp,
		    int tcp_len, bool reply)
{
	__u64 *sent_fin, *received_fin, fin, now, old;
	__u64 state = vtep_service_state4(binding);
	__u16 header_len = tcp->doff * 4;
	__u32 ack = bpf_ntohl(tcp->ack_seq);
	__u32 first = bpf_ntohl(binding->client_isn) + 1;
	__u16 offered = (__u16)binding->handshake;
	bool accepted = offered && ack == first + offered;

	if (state == VTEP_SERVICE_COLLECTING || state == VTEP_SERVICE_RETRY_REVERSE ||
	    header_len < sizeof(*tcp) ||
	    header_len > tcp_len)
		return false;

	if (tcp->syn && state && !(state & VTEP_SERVICE_PENDING))
		return false;
	if (tcp->syn && (tcp->fin || tcp->rst ||
			 (reply ? (!tcp->ack || (ack != first && !accepted)) :
			  (tcp->ack || tcp->seq != binding->client_isn ||
			   (header_len != tcp_len && (__u32)(tcp_len - header_len) != offered)))))
		return false;

	if (state & VTEP_SERVICE_PENDING) {
		if (reply && tcp->rst && tcp->ack && ack == bpf_ntohl(binding->client_isn) + 1)
			return true;
		if (tcp->syn) {
			__u64 phase = reply ? VTEP_SERVICE_SYNACK : (state & VTEP_SERVICE_PENDING);

			/* Bind the final ACK to this backend SYN-ACK before
			 * publishing the phase. Conflicting retransmissions must
			 * not replace the first proof. Neither ISN is a sentinel.
			 */
			if (reply) {
				__u32 end = bpf_ntohl(tcp->seq) + 1 + (__u32)(tcp_len - header_len);
				__u64 proof = VTEP_SERVICE_ACK_VALID | ((__u64)end << 16) | offered;

				old = __sync_val_compare_and_swap(&binding->handshake, offered, proof);
				if (old != offered && old != proof)
					return false;
			}
			/* A backend acknowledging the entire SYN payload has
			 * already created the child. Do not expire it as half-open.
			 * An ISN+1 ACK uses the ordinary fallback handshake.
			 */
			now = reply && accepted ? 0 : phase | vtep_service_deadline4();
			old = __sync_val_compare_and_swap(&binding->lifecycle, state, now);
			return old == state || !old;
		}
		if (!(state & VTEP_SERVICE_SYNACK) || reply || !tcp->ack || tcp->rst ||
		    bpf_ntohl(tcp->seq) != first ||
		    binding->handshake != (VTEP_SERVICE_ACK_VALID | ((__u64)ack << 16) | offered))
			return false;
		old = __sync_val_compare_and_swap(&binding->lifecycle, state, 0);
		if (old && old != state)
			return false;
		state = 0;
	}

	/* A FIN is only evidence once the opposite direction acknowledges its
	 * end sequence. Both directions must close before we arm a deadline.
	 * Never infer closure from idle time or a reset on an established flow.
	 */
	if (!tcp->syn && !tcp->rst && (tcp->fin || tcp->ack)) {
		sent_fin = reply ? &binding->backend_fin : &binding->client_fin;
		received_fin = reply ? &binding->client_fin : &binding->backend_fin;
		if (tcp->fin) {
			__u32 end = bpf_ntohl(tcp->seq) + (__u32)(tcp_len - header_len) + 1;

			__sync_val_compare_and_swap(sent_fin, 0, VTEP_SERVICE_FIN_SEEN | end);
		}
		if (tcp->ack) {
			fin = __sync_val_compare_and_swap(received_fin, 0, 0);
			if ((fin >> 32) == (VTEP_SERVICE_FIN_SEEN >> 32) && (__u32)fin == ack)
				__sync_fetch_and_or(received_fin, VTEP_SERVICE_FIN_ACKED);
		}
	}

	if (!state &&
	    (!(__sync_val_compare_and_swap(&binding->client_fin, 0, 0) & VTEP_SERVICE_FIN_ACKED) ||
	     !(__sync_val_compare_and_swap(&binding->backend_fin, 0, 0) & VTEP_SERVICE_FIN_ACKED)))
		return true;

	/* A retransmission extends the quiet period unless collection claimed
	 * the binding first. Never replace that claim with a live deadline.
	 */
	now = vtep_service_deadline4();
	old = __sync_val_compare_and_swap(&binding->lifecycle, state, now > state ? now : state);
	return old != VTEP_SERVICE_COLLECTING && old != VTEP_SERVICE_RETRY_REVERSE;
}
#else
/* Operator-confirmed retirement, never inferred from wire resets or timeouts.
 * Only quarantine active TCP or permanent UDP reservations. The normal collector
 * owns deletion, including reverse-only retries and forward revalidation.
 */
struct vtep_retirement4 {
	__be32 peer;
	__be32 node;
	__be32 backend;
	__u32 marked;
	__u64 deadline;
	__u8 protocol;
};

static long
vtep_service_retire_one4(void *map __attribute__((unused)),
			 const struct vtep_service_reply4 *reply,
			 struct vtep_service_binding4 *binding, struct vtep_retirement4 *r)
{
	const struct vtep_service_snat4 *forward;

	if (!r->node || !r->peer || !r->backend ||
	    (r->protocol != IPPROTO_TCP && r->protocol != IPPROTO_UDP) ||
	    binding->request.protocol != r->protocol ||
	    binding->backend_node != r->node || binding->request.peer != r->peer ||
	    binding->request.backend != r->backend || reply->backend != r->backend ||
	    reply->backend_port != binding->request.backend_port ||
	    vtep_service_state4(binding))
		return 0;
	forward = map_lookup_elem(&cilium_vtep_svc_fwd4, &binding->request);
	if (!forward || forward->port != reply->router_port || forward->backend_node != r->node)
		return 0;
	if (!__sync_val_compare_and_swap(&binding->lifecycle, 0, r->deadline))
		r->marked++;
	return 0;
}

static long
vtep_service_collect_one4(void *map, const struct vtep_service_reply4 *reply,
			  struct vtep_service_binding4 *binding, const __u64 *now)
{
	const struct vtep_service_snat4 *forward;
	__u64 state = vtep_service_state4(binding);
	bool udp = binding->request.protocol == IPPROTO_UDP;

	if (!state || state == VTEP_SERVICE_COLLECTING || (state & ~VTEP_SERVICE_PENDING) > *now)
		return 0;
	/* The forward key may now belong to a newer connection. Never
	 * look it up or delete it on a reverse-only retry.
	 */
	if (state == VTEP_SERVICE_RETRY_REVERSE) {
		if (__sync_val_compare_and_swap(&binding->lifecycle, state,
					       VTEP_SERVICE_COLLECTING) != state)
			return 0;
		goto release_reply;
	}
	forward = map_lookup_elem(&cilium_vtep_svc_fwd4, &binding->request);
	if (!forward || forward->port != reply->router_port ||
	    forward->backend_node != binding->backend_node)
		return 0;
	if (__sync_val_compare_and_swap(&binding->lifecycle, state, VTEP_SERVICE_COLLECTING) != state)
		return 0;

	/* First remove the published request. The reply reservation prevents
	 * allocators from reusing the port until both map entries are gone.
	 */
	if (map_delete_elem(&cilium_vtep_svc_fwd4, &binding->request)) {
		/* Preserve the original deadline and require full revalidation. */
		__sync_val_compare_and_swap(&binding->lifecycle, VTEP_SERVICE_COLLECTING, state);
		return 0;
	}
release_reply:
	if (map_delete_elem(map, reply))
		__sync_val_compare_and_swap(&binding->lifecycle, VTEP_SERVICE_COLLECTING,
					    VTEP_SERVICE_RETRY_REVERSE);
	else if (udp)
		vtep_udp_release4(vtep_udp_budget4());
	return 0;
}

static __always_inline int vtep_service_collect4(void)
{
	__u64 now = ktime_get_ns();

	return for_each_map_elem(&cilium_vtep_svc_rev4, &vtep_service_collect_one4, &now, 0) < 0 ?
	       -EPERM : 0;
}
#endif
