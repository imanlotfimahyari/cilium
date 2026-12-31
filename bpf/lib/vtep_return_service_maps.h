/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */
// This file was not reviewed by a human before submission.

#pragma once

/* These ports on the ingress node's router IP belong to this experiment.
 * The forward and reverse reservations are never evicted or reassigned
 * while sockets might still use them. Drain before resetting the maps.
 */
struct vtep_service_request4 {
	__be32 peer;
	__be32 client;
	__be32 vip;
	__be32 backend;
	__be16 client_port;
	__be16 vip_port;
	__be16 backend_port;
	__u8 protocol;
	__u8 preserve;
};

struct vtep_service_reply4 {
	__be32 backend;
	__be32 router;
	__be16 backend_port;
	__be16 router_port;
};

struct vtep_service_binding4 {
	struct vtep_service_request4 request;
	__be32 backend_node;
	__be32 client_isn;
	__u64 lifecycle;
	__u64 client_fin;
	__u64 backend_fin;
	__u64 socket_cookie;
	/* Low 16 bits: offered SYN bytes. Bits 16..47: expected ACK.
	 * Bit 63 distinguishes a wrapped ACK of zero from missing evidence.
	 */
	__u64 handshake;
};

struct vtep_service_snat4 {
	__be32 backend_node;
	__be16 port;
	__u16 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, struct vtep_service_request4);
	__type(value, struct vtep_service_snat4);
} cilium_vtep_svc_fwd4 __section_maps_btf;

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, struct vtep_service_reply4);
	__type(value, struct vtep_service_binding4);
} cilium_vtep_svc_rev4 __section_maps_btf;

/* Stable relay slot -> receiving node's policy identity. The policy
 * identity is never read from a tunnel option or an inner MAC.
 */
struct vtep_tenant4 {
	union {
		struct { __u32 policy_id, permissions; };
		struct { __be32 primary, secondary; }; /* reserved key 0 */
		struct { __u32 udp_limit, udp_used; }; /* reserved key ~0U */
	};
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 66); /* 64 tenants plus ingress-router and UDP budget slots */
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, __u32);
	__type(value, struct vtep_tenant4);
} cilium_vtep_svc_ids __section_maps_btf;
