/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */
// This file was not reviewed by a human before submission.

#pragma once

/* The low byte is the tenant ID; the upper bits gate new admissions.
 * No permission bit can be supplied by a tunnel packet.
 */
#define VTEP_PEER_DRAIN 0x100
#define VTEP_PEER_NODEPORT 0x200
#define VTEP_PEER_CLUSTERIP 0x400
#define VTEP_PEER_UDP 0x800
#define VTEP_PEER_PRESERVE 0x1000
/* 0x2000 records a manual drain in the controller. */
#define VTEP_PEER_TFO 0x4000
#define VTEP_PEER_UDP_EXPIRY 0x8000

struct vtep_socket_peer {
	__u8 mac[6];
	__u16 service_identity;
};

/* Exact configured outer endpoint -> inner destination MAC. A client-prefix
 * lookup cannot disambiguate external peers which share a client prefix.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__type(key, __be32);
	__type(value, struct vtep_socket_peer);
} cilium_vtep_peers4 __section_maps_btf;
