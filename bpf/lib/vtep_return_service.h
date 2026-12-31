/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */
// This file was not reviewed by a human before submission.

#pragma once

#if defined(ENABLE_VTEP_RETURN_SERVICE_AFFINITY) && (defined(IS_BPF_OVERLAY) || defined(IS_BPF_LXC))

#include "vtep_return_peer.h"
#include "vtep_return_stats.h"
#include "vtep_return_service_state.h"
#include "vtep_return_tfo.h"

#define VTEP_SERVICE_EEXIST 17 /* Linux BPF_NOEXIST collision */
#define VTEP_SERVICE_PORT_MIN 10000
#define VTEP_SERVICE_PORT_MAX 19999
#define VTEP_SERVICE_RELAY_MAGIC 0x56545034
#define VTEP_SERVICE_LOCAL_DELIVERY 0x56544c34
#define VTEP_SERVICE_REMOTE_DELIVERY 0x56545234

/* Private, non-critical Geneve option used only between Cilium nodes. */
struct vtep_service_relay_opt {
	__be16 opt_class;
	__u8 type;
	__u8 length;
	__be32 magic;
	__be32 external_peer;
	__be32 identity;
};

static __always_inline bool vtep_service_enabled4(void)
{
	return CONFIG(enable_vtep) && CONFIG(enable_bpf_host_routing) &&
	       (CONFIG(tunnel_protocol) == TUNNEL_PROTOCOL_GENEVE ||
		CONFIG(tunnel_protocol) == TUNNEL_PROTOCOL_VXLAN) &&
	       !CONFIG(dsr_cfg).enable && NODEPORT_ENABLED;
}

static __always_inline __be32
vtep_service_external_peer4(struct __ctx_buff *ctx, __u32 identity)
{
	struct bpf_tunnel_key tunnel = {};
	__be32 peer;

	if (identity != WORLD_ID || ctx_get_tunnel_key(ctx, &tunnel, sizeof(tunnel), 0) < 0 ||
	    tunnel.tunnel_id != WORLD_ID)
		return 0;
	peer = bpf_htonl(tunnel.remote_ipv4);
	return peer && map_lookup_elem(&cilium_vtep_peers4, &peer) ? peer : 0;
}

static __always_inline bool vtep_service_port4(__be16 port)
{
	__u16 p = bpf_ntohs(port);

	return p >= VTEP_SERVICE_PORT_MIN && p <= VTEP_SERVICE_PORT_MAX;
}

static __always_inline __u32 vtep_service_peer_identity4(const struct vtep_socket_peer *peer)
{
	__u8 id = (__u8)peer->service_identity;

	return id ? id : WORLD_ID;
}

/* A second ingress divides the translated TCP port space into two
 * immutable partitions. The port selects a candidate, never authority:
 * both relay directions still require the corresponding node identity.
 */
#define VTEP_SERVICE_PORT_SPLIT 15000

static __always_inline const struct vtep_tenant4 *vtep_routers4(void)
{
	__u32 zero = 0;

	return map_lookup_elem(&cilium_vtep_svc_ids, &zero);
}

static __always_inline __be32 vtep_preserve_router4(__be16 port)
{
	const struct vtep_tenant4 *cfg = vtep_routers4();

	if (!cfg || !cfg->primary || !vtep_service_port4(port))
		return 0;
	return cfg->secondary && bpf_ntohs(port) >= VTEP_SERVICE_PORT_SPLIT ?
	       cfg->secondary : cfg->primary;
}

static __always_inline bool vtep_preserve_ingress4(__be32 router, bool local)
{
	const struct vtep_tenant4 *cfg = vtep_routers4();

	if (!cfg)
		return local;
	return router && (router == cfg->primary || router == cfg->secondary);
}

static __always_inline bool vtep_client_prefix4(__be32 addr)
{
	struct vtep_key prefix = { .vtep_ip = addr & CONFIG(vtep_mask) };

	return addr && map_lookup_elem(&cilium_vtep_map, &prefix);
}

/* Only explicitly assigned tenants may relay UDP. Both nodes check
 * the pinned permission independently, never a flag from the packet.
 */
static __always_inline bool vtep_remote_udp4(const struct vtep_socket_peer *peer)
{
	__u32 id = vtep_service_peer_identity4(peer);
	const struct vtep_tenant4 *permission;

	if (id == WORLD_ID || !(peer->service_identity & VTEP_PEER_UDP))
		return false;
	permission = map_lookup_elem(&cilium_vtep_svc_ids, &id);
	return permission && (permission->permissions & 3) == 3;
}

static __always_inline struct vtep_service_relay_opt
vtep_service_relay_opt4(__be32 external_peer, __u32 identity)
{
	return (struct vtep_service_relay_opt) {
		.opt_class = bpf_htons(0xffee),
		.type = 1,
		.length = 3,
		.magic = bpf_htonl(VTEP_SERVICE_RELAY_MAGIC),
		.external_peer = external_peer,
		.identity = bpf_htonl(identity),
	};
}

/* Locally administered unicast MAC, used only inside the node relay.
 * It carries no authority: both nodes must have the same exact peer table.
 */
#define VTEP_VXLAN_RELAY_TAG 0x5e

#ifdef IS_BPF_OVERLAY
static __always_inline int
vtep_vxlan_relay4(struct __ctx_buff *ctx, const struct iphdr *ip4)
{
	const struct remote_endpoint_info *info;
	const struct vtep_socket_peer *external;
	struct bpf_tunnel_key tunnel = {};
	__u8 mac[ETH_ALEN];
	__be32 peer, node;
	__be16 port;

	if ((ip4->protocol != IPPROTO_TCP && ip4->protocol != IPPROTO_UDP) ||
	    ip4->saddr == CONFIG(router_ipv4).be32)
		return CTX_ACT_OK;
	info = lookup_ip4_remote_endpoint(ip4->saddr, 0);
	if (ip4->protocol == IPPROTO_TCP && (!info || identity_is_world(info->sec_identity)) &&
	    vtep_client_prefix4(ip4->saddr) && !vtep_service_external_peer4(ctx, WORLD_ID)) {
		__be32 router;

		if (ctx_load_bytes(ctx, ETH_HLEN + ipv4_hdrlen(ip4), &port, sizeof(port)) < 0)
			return DROP_INVALID;
		router = vtep_preserve_router4(port);
		if (router && router != CONFIG(router_ipv4).be32)
			info = lookup_ip4_remote_endpoint(router, 0);
	}
	if (!info || !identity_is_remote_node(info->sec_identity) || !info->flag_has_tunnel_ep)
		return CTX_ACT_OK;
	if (ctx_load_bytes(ctx, ETH_HLEN + ipv4_hdrlen(ip4), &port, sizeof(port)) < 0)
		return DROP_INVALID;
	if (!vtep_service_port4(port))
		return CTX_ACT_OK;
	if (ctx_get_tunnel_key(ctx, &tunnel, sizeof(tunnel), 0) < 0 ||
	    tunnel.tunnel_id != WORLD_ID || info->flag_ipv6_tunnel_ep ||
	    eth_load_saddr(ctx, mac, 0) < 0 || mac[0] != VTEP_VXLAN_RELAY_TAG)
		return DROP_INVALID_IDENTITY;
	node = bpf_htonl(tunnel.remote_ipv4);
	if (!node || info->tunnel_endpoint.ip4.be32 != node ||
	    map_lookup_elem(&cilium_vtep_peers4, &node))
		return DROP_INVALID_IDENTITY;
	memcpy(&peer, mac + 2, sizeof(peer));
	external = map_lookup_elem(&cilium_vtep_peers4, &peer);
	if (!peer || !external || mac[1] != vtep_service_peer_identity4(external) ||
	    peer == VTEP_SERVICE_LOCAL_DELIVERY || peer == VTEP_SERVICE_REMOTE_DELIVERY ||
	    peer == FROM_HOST_L7_LB)
		return DROP_INVALID_IDENTITY;
	ctx_store_meta(ctx, CB_3, peer);
	return CTX_ACT_OK;
}
#endif

static __always_inline bool
vtep_service_relay4(struct __ctx_buff *ctx, __be32 router, __be32 peer, __u32 *identity, __be32 *external_peer)
{
	const struct remote_endpoint_info *info;
	struct vtep_service_relay_opt opt = {};
	struct vtep_service_relay_opt expected = vtep_service_relay_opt4(0, 0);
	const struct vtep_socket_peer *external;

	info = lookup_ip4_remote_endpoint(router, 0);
	if (!info || !identity_is_remote_node(info->sec_identity) ||
	    !info->flag_has_tunnel_ep || info->flag_ipv6_tunnel_ep ||
	    info->tunnel_endpoint.ip4.be32 != peer)
		return false;

	if (CONFIG(tunnel_protocol) == TUNNEL_PROTOCOL_VXLAN) {
		__be32 verified = ctx_load_meta(ctx, CB_3);

		if (!verified || verified == VTEP_SERVICE_LOCAL_DELIVERY ||
		    verified == VTEP_SERVICE_REMOTE_DELIVERY || verified == FROM_HOST_L7_LB)
			return false;
		external = map_lookup_elem(&cilium_vtep_peers4, &verified);
		if (!external)
			return false;
		*identity = vtep_service_peer_identity4(external);
		*external_peer = verified;
		return true;
	}
	if (CONFIG(tunnel_protocol) != TUNNEL_PROTOCOL_GENEVE ||
	    ctx_get_tunnel_opt(ctx, &opt, sizeof(opt)) != sizeof(opt) ||
	    opt.opt_class != expected.opt_class || opt.type != expected.type ||
	    opt.length != expected.length || opt.magic != expected.magic)
		return false;
	external = map_lookup_elem(&cilium_vtep_peers4, &opt.external_peer);
	if (!external || bpf_ntohl(opt.identity) != vtep_service_peer_identity4(external))
		return false;
	*identity = bpf_ntohl(opt.identity);
	*external_peer = opt.external_peer;
	return true;
}

#ifdef IS_BPF_LXC
static __always_inline int vtep_resolve_tenant4(__u32 *identity)
{
	const struct vtep_tenant4 *tenant;
	__u32 slot = *identity;

	if (slot == WORLD_ID)
		return CTX_ACT_OK;
	tenant = map_lookup_elem(&cilium_vtep_svc_ids, &slot);
	if (!tenant || !(tenant->permissions & 1) ||
	    (tenant->policy_id != slot &&
	     (tenant->policy_id & IDENTITY_LOCAL_SCOPE_MASK) != IDENTITY_LOCAL_SCOPE_CIDR))
		return DROP_INVALID_IDENTITY;
	*identity = tenant->policy_id;
	return CTX_ACT_OK;
}

static __always_inline int
vtep_service_ingress4(struct __ctx_buff *ctx, const struct iphdr *ip4,
		      __u32 *identity, bool from_tunnel, __be32 *external_peer)
{
	const struct remote_endpoint_info *info;
	struct vtep_service_binding4 *binding;
	const struct vtep_socket_peer *external;
	struct bpf_tunnel_key tunnel = {};
	struct vtep_service_reply4 reply = {};
	struct { __be16 source, dest; } ports;
	__be32 peer;
	bool local;
	__be32 ingress_router = 0;

	bool local_marker = ctx_load_meta(ctx, CB_3) == VTEP_SERVICE_LOCAL_DELIVERY;
	bool preserved = local_marker && ip4->saddr != CONFIG(router_ipv4).be32;

	local = local_marker || ip4->saddr == CONFIG(router_ipv4).be32;
	if (ip4->protocol != IPPROTO_TCP &&
	    !(ip4->protocol == IPPROTO_UDP && (local_marker ||
	      (!local && from_tunnel && *identity == WORLD_ID))))
		return CTX_ACT_OK;
	info = lookup_ip4_remote_endpoint(ip4->saddr, 0);
	if (!local && (!info || !info->flag_has_tunnel_ep ||
		       !identity_is_remote_node(info->sec_identity))) {
		/* Do not let direct TCP enter the source-port partition
		 * reserved for local, port-only translated Service traffic.
		 */
		if (from_tunnel && ip4->protocol == IPPROTO_TCP &&
		    vtep_service_external_peer4(ctx, *identity)) {
			peer = vtep_service_external_peer4(ctx, *identity);
			external = map_lookup_elem(&cilium_vtep_peers4, &peer);
			if (external && (external->service_identity & VTEP_PEER_PRESERVE) &&
			    (ctx_load_bytes(ctx, ETH_HLEN + ipv4_hdrlen(ip4), &ports, sizeof(ports)) < 0 ||
			     vtep_service_port4(ports.source)))
				return DROP_INVALID;
		}
		if (!from_tunnel || *identity != WORLD_ID || ip4->protocol != IPPROTO_TCP ||
		    (info && !identity_is_world(info->sec_identity)) ||
		    !vtep_client_prefix4(ip4->saddr) || vtep_service_external_peer4(ctx, *identity))
			return CTX_ACT_OK;
		if (ctx_load_bytes(ctx, ETH_HLEN + ipv4_hdrlen(ip4), &ports, sizeof(ports)) < 0)
			return DROP_INVALID;
		ingress_router = vtep_preserve_router4(ports.source);
		if (!ingress_router)
			return CTX_ACT_OK;
		if (ingress_router == CONFIG(router_ipv4).be32)
			return DROP_INVALID_IDENTITY;
	}

	if (ctx_load_bytes(ctx, ETH_HLEN + ipv4_hdrlen(ip4), &ports, sizeof(ports)) < 0)
		return DROP_INVALID;
	if (!vtep_service_port4(ports.source))
		return local_marker ? DROP_INVALID : CTX_ACT_OK;

	if (!from_tunnel || *identity != WORLD_ID || ip4->ihl != 5 ||
	    ipfrag_is_fragment(ipfrag_encode_ipv4(ip4)) ||
	    ctx_get_tunnel_key(ctx, &tunnel, sizeof(tunnel), 0) < 0 ||
	    tunnel.tunnel_id != WORLD_ID)
		return DROP_INVALID_IDENTITY;
	peer = bpf_htonl(tunnel.remote_ipv4);
	if (!peer)
		return DROP_NO_TUNNEL_ENDPOINT;

	if (!local) {
		if (map_lookup_elem(&cilium_vtep_peers4, &peer) ||
		    !vtep_service_relay4(ctx, ingress_router ? ingress_router : ip4->saddr,
					 peer, identity, external_peer))
			return DROP_INVALID_IDENTITY;
		external = map_lookup_elem(&cilium_vtep_peers4, external_peer);
		if (!external || (ip4->protocol == IPPROTO_TCP &&
		    !!ingress_router != !!(external->service_identity & VTEP_PEER_PRESERVE)))
			return DROP_INVALID_IDENTITY;
		if (ip4->protocol == IPPROTO_UDP) {
			if (!external || !vtep_remote_udp4(external))
				return DROP_INVALID_IDENTITY;
		}
		ctx_store_meta(ctx, CB_3, VTEP_SERVICE_REMOTE_DELIVERY);
		return vtep_resolve_tenant4(identity);
	}

	external = map_lookup_elem(&cilium_vtep_peers4, &peer);
	if (ctx_load_meta(ctx, CB_3) != VTEP_SERVICE_LOCAL_DELIVERY || !external)
		return DROP_INVALID_IDENTITY;
	reply.backend = ip4->daddr;
	reply.router = ip4->saddr;
	reply.backend_port = ports.dest;
	reply.router_port = ports.source;
	binding = map_lookup_elem(&cilium_vtep_svc_rev4, &reply);
	if (!binding || binding->backend_node || binding->request.peer != peer ||
	    binding->request.protocol != ip4->protocol || binding->request.preserve != preserved ||
	    (preserved && (ip4->protocol != IPPROTO_TCP || binding->request.client != ip4->saddr ||
			   !(external->service_identity & VTEP_PEER_PRESERVE))) ||
	    (ip4->protocol == IPPROTO_UDP && !(external->service_identity & VTEP_PEER_UDP)) ||
	    vtep_service_state4(binding) == VTEP_SERVICE_COLLECTING ||
	    vtep_service_state4(binding) == VTEP_SERVICE_RETRY_REVERSE)
		return DROP_NAT_NO_MAPPING;
	*identity = vtep_service_peer_identity4(external);
	*external_peer = peer;
	return vtep_resolve_tenant4(identity);
}
#endif /* IS_BPF_LXC */

#ifdef IS_BPF_OVERLAY
static __always_inline __be16
vtep_service_reserve4(const struct vtep_service_request4 *request, __be32 router,
		      __be32 backend_node, const struct tcphdr *tcp, int tcp_len)
{
	const struct vtep_service_snat4 *found;
	struct vtep_service_binding4 *reverse;
	struct vtep_service_reply4 reply = {
		.backend = request->backend,
		.router = router,
		.backend_port = request->backend_port,
	};

	found = map_lookup_elem(&cilium_vtep_svc_fwd4, request);
	/* UDP has no close evidence. Unless bounded expiry is enabled, retain until
	 * coordinated drain. Reverse ports are exclusive across protocols.
	 */
	if (!found && (request->protocol == IPPROTO_UDP ||
		       (tcp->syn && !tcp->ack && !tcp->fin && !tcp->rst))) {
		struct vtep_service_binding4 binding = {
			.request = *request,
			.backend_node = backend_node,
			.client_isn = tcp->seq,
			/* No local child cookie exists on the ingress for remote TCP.
			 * Use the slot as a boot-scoped allocation stamp instead.
			 */
			.socket_cookie = backend_node && request->protocol == IPPROTO_TCP ?
					 ktime_get_ns() : 0,
			.handshake = request->protocol == IPPROTO_TCP ? (__u32)(tcp_len - tcp->doff * 4) : 0,
			.lifecycle = request->protocol == IPPROTO_UDP ? 0 :
				     VTEP_SERVICE_OPENING | vtep_service_deadline4(),
		};
		struct vtep_service_snat4 snat = { .backend_node = backend_node };
		const struct vtep_socket_peer *admission;
		struct vtep_tenant4 *budget = NULL;
		__u16 low = VTEP_SERVICE_PORT_MIN, high = VTEP_SERVICE_PORT_MAX;

		admission = map_lookup_elem(&cilium_vtep_peers4, &request->peer);
		if (!admission)
			return 0;
		if (admission->service_identity & VTEP_PEER_DRAIN) {
			vtep_event(drain_rejected);
			return 0;
		}

		if (request->protocol == IPPROTO_UDP) {
			high = VTEP_SERVICE_PORT_SPLIT - 1;
			budget = vtep_udp_budget4();
			if (!vtep_udp_charge4(budget))
				goto recheck;
			if (admission->service_identity & VTEP_PEER_UDP_EXPIRY)
				binding.lifecycle = vtep_service_deadline4() + VTEP_UDP_IDLE_NS;
		}

		if (request->preserve) {
			const struct vtep_tenant4 *routers = vtep_routers4();

			if (routers && routers->secondary) {
				if (routers->primary == CONFIG(router_ipv4).be32)
					high = VTEP_SERVICE_PORT_SPLIT - 1;
				else if (routers->secondary == CONFIG(router_ipv4).be32)
					low = VTEP_SERVICE_PORT_SPLIT;
				else
					return 0;
			}
		}

		/* Reserve the reply tuple before publishing the forward mapping.
		 * If another CPU wins the forward insertion, remove only our own
		 * unpublished reservation and use the winner's binding.
		 */
#pragma unroll
		for (int i = 0; i < 8; i++) {
			long err;

			reply.router_port = bpf_htons(__snat_clamp_port_range(
				low, high,
				(__u16)get_prandom_u32()));
			err = map_update_elem(&cilium_vtep_svc_rev4, &reply, &binding, BPF_NOEXIST);
			/* Only a port collision can be fixed by another random draw.
			 * Recheck the forward map below for a concurrent winner.
			 */
			if (err == -VTEP_SERVICE_EEXIST)
				continue;
			if (err)
				break;
			snat.port = reply.router_port;
			if (map_update_elem(&cilium_vtep_svc_fwd4, request, &snat, BPF_NOEXIST)) {
				/* This reservation never became visible to a client.
				 * Hold the original value pointer across deletion: never
				 * mark a later reuse of this reply key for collection.
				 */
				reverse = map_lookup_elem(&cilium_vtep_svc_rev4, &reply);
				if (reverse) {
					if (map_delete_elem(&cilium_vtep_svc_rev4, &reply))
						__sync_val_compare_and_swap(&reverse->lifecycle,
									    binding.lifecycle,
									    VTEP_SERVICE_RETRY_REVERSE);
					else
						vtep_udp_release4(budget);
				}
			}
			break;
		}
		if (!snat.port)
			vtep_udp_release4(budget);
recheck:
		found = map_lookup_elem(&cilium_vtep_svc_fwd4, request);
		if (!found) {
			vtep_event(reservation_failed);
			return 0;
		}
	}
	if (!found || found->backend_node != backend_node) {
		vtep_event(missing_binding);
		return 0;
	}

	reply.router_port = found->port;
	reverse = map_lookup_elem(&cilium_vtep_svc_rev4, &reply);
	if (!reverse || reverse->backend_node != backend_node ||
	    reverse->request.peer != request->peer || reverse->request.client != request->client ||
	    reverse->request.client_port != request->client_port || reverse->request.vip != request->vip ||
	    reverse->request.vip_port != request->vip_port ||
	    reverse->request.protocol != request->protocol || reverse->request.preserve != request->preserve)
		return 0;
	if (request->protocol == IPPROTO_UDP && !vtep_udp_touch4(reverse))
		return 0;
	if (request->protocol == IPPROTO_TCP && !vtep_service_track4(reverse, tcp, tcp_len, false))
		return 0;
	return reply.router_port;
}

static __always_inline int
vtep_service_snat_request4(struct __ctx_buff *ctx, const struct vtep_service_request4 *request,
			    int l4_off, int tcp_len, __be32 backend_node)
{
	__be32 router = request->preserve ? request->client : CONFIG(router_ipv4).be32;
	struct tcphdr tcp = {};
	__be16 port;
	int ret;

	if (!router)
		return DROP_INVALID;
	if (request->protocol == IPPROTO_UDP) {
		struct udphdr udp;

		if (tcp_len < (int)sizeof(udp) ||
		    ctx_load_bytes(ctx, l4_off, &udp, sizeof(udp)) < 0 ||
		    bpf_ntohs(udp.len) != tcp_len)
			return DROP_INVALID;
	} else if (ctx_load_bytes(ctx, l4_off, &tcp, sizeof(tcp)) < 0 ||
		   tcp.doff * 4 < sizeof(tcp) || tcp.doff * 4 > tcp_len) {
		return DROP_INVALID;
	} else if (tcp.syn && tcp.doff * 4 != tcp_len) {
		const struct vtep_socket_peer *gateway;

		gateway = map_lookup_elem(&cilium_vtep_peers4, &request->peer);
		if (!gateway || !(gateway->service_identity & VTEP_PEER_TFO) ||
		    !vtep_tfo_cookie4(ctx, (__u32)l4_off + sizeof(tcp),
				      (__u32)tcp.doff * 4 - sizeof(tcp)))
			return DROP_INVALID;
	}
	port = vtep_service_reserve4(request, router, backend_node, &tcp, tcp_len);
	if (!port)
		return DROP_NAT_NO_MAPPING;

	ret = snat_v4_rewrite_headers(ctx, request->protocol, ETH_HLEN, true, l4_off,
				      request->client, router, IPV4_SADDR_OFF, request->client_port,
				      port, TCP_SPORT_OFF, 0);
	if (!IS_ERR(ret))
		ctx_snat_done_set(ctx);
	return ret;
}
#endif /* IS_BPF_OVERLAY */

static __always_inline struct vtep_service_reply4
vtep_service_reply_key4(const struct ipv4_ct_tuple *tuple)
{
	/* lb4_extract_tuple and Cilium CT store TCP ports in reverse order. */
	return (struct vtep_service_reply4) {
		.backend = tuple->saddr,
		.router = tuple->daddr,
		.backend_port = tuple->dport,
		.router_port = tuple->sport,
	};
}

static __always_inline int
vtep_service_reverse4(struct __ctx_buff *ctx, struct ipv4_ct_tuple *tuple,
		      const struct vtep_service_reply4 *reply, int l4_off,
		      int tcp_len, struct vtep_service_binding4 *binding, struct trace_ctx *trace)
{
	struct remote_endpoint_info info = {};
	struct lb4_reverse_nat frontend = {
		.address = binding->request.vip,
		.port = binding->request.vip_port,
	};
	__be32 peer = binding->request.peer;
	const struct vtep_service_snat4 *snat;
	const struct vtep_socket_peer *destination;
	union macaddr source = CONFIG(interface_mac);
	struct tcphdr tcp;
	int ret;

	snat = map_lookup_elem(&cilium_vtep_svc_fwd4, &binding->request);
	if (!snat || snat->port != reply->router_port || snat->backend_node != binding->backend_node)
		return DROP_NAT_NO_MAPPING;
	destination = map_lookup_elem(&cilium_vtep_peers4, &peer);
	if (!destination)
		return DROP_NO_TUNNEL_ENDPOINT;
	if (tuple->nexthdr != binding->request.protocol)
		return DROP_NAT_NO_MAPPING;
	if (tuple->nexthdr == IPPROTO_UDP) {
		struct udphdr udp;

		if ((binding->backend_node && !vtep_remote_udp4(destination)) ||
		    !(destination->service_identity & VTEP_PEER_UDP) ||
		    tcp_len < (int)sizeof(udp) || ctx_load_bytes(ctx, l4_off, &udp, sizeof(udp)) < 0 ||
		    bpf_ntohs(udp.len) != tcp_len || !vtep_udp_touch4(binding))
			return DROP_INVALID;
	} else if (ctx_load_bytes(ctx, l4_off, &tcp, sizeof(tcp)) < 0 ||
		   !vtep_service_track4(binding, &tcp, tcp_len, true)) {
		return DROP_NAT_NO_MAPPING;
	}

	ret = snat_v4_rewrite_headers(ctx, tuple->nexthdr, ETH_HLEN, true, l4_off,
				      reply->router, binding->request.client, IPV4_DADDR_OFF,
				      reply->router_port, binding->request.client_port, TCP_DPORT_OFF, 0);
	if (IS_ERR(ret))
		return ret;
	ret = __lb4_rev_nat(ctx, ETH_HLEN, l4_off, tuple, &frontend, false, true);
	if (IS_ERR(ret))
		return ret;
	if (eth_store_saddr(ctx, source.addr, 0) < 0 || eth_store_daddr(ctx, destination->mac, 0) < 0)
		return DROP_WRITE_ERROR;

	ctx_snat_done_set(ctx);
	info.tunnel_endpoint.ip4.be32 = peer;
	info.flag_has_tunnel_ep = true;
	return __encap_and_redirect_with_nodeid(ctx, &info, SECLABEL_IPV4,
					      world_ipv4_id(), world_ipv4_id(), trace,
					      bpf_htons(ETH_P_IP));
}
#endif /* ENABLE_VTEP_RETURN_SERVICE_AFFINITY && (IS_BPF_OVERLAY || IS_BPF_LXC) */
