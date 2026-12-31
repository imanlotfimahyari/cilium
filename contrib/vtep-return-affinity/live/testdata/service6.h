/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */
// This file was not reviewed by a human before submission.

/* Single-backend, fixed IPv6 client/pod/VIP fixture. Reverse slots are
 * immutable until teardown. Never reuse a port for a different owner.
 */
#include <linux/udp.h>

struct fixture6_binding {
	__be32 peer;
	__be16 client;
	__u8 vip;
	__u8 proto;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u32);
	__type(value, struct fixture6_binding);
} handoff6_reverse __section_maps_btf;

static __always_inline bool fixture6_reserved(__u32 port)
{
	return port >= 10000 && port < 14096;
}

static __always_inline int fixture6_reserve(const struct fixture6_binding *flow, bool create)
{
	__u32 start = bpf_ntohs(flow->client) ^ bpf_ntohl(flow->peer) ^
		      ((__u32)flow->proto << 7) ^ ((__u32)flow->vip << 11);

	for (int i = 0; i < 8; i++) {
		__u32 port = 10000 + ((start + i) & 4095);
		const struct fixture6_binding *slot = map_lookup_elem(&handoff6_reverse, &port);

		if (!slot) {
			if (!create)
				return -1;
			if (!map_update_elem(&handoff6_reverse, &port, flow, BPF_NOEXIST))
				return port;
			slot = map_lookup_elem(&handoff6_reverse, &port);
			if (!slot)
				return -1;
		}
		if (slot->peer == flow->peer && slot->client == flow->client &&
		    slot->proto == flow->proto && slot->vip == flow->vip)
			return port;
	}
	return -1;
}

static __always_inline bool fixture6_load(struct __sk_buff *ctx, const vtep_sock_ip_t *ip,
					 struct tcphdr *tcp)
{
	const __u32 off = sizeof(struct ethhdr) + sizeof(*ip);
	__u32 len = bpf_ntohs(ip->payload_len);
	struct udphdr udp;

	if (ip->version != 6 || !len || off + len > ctx->len)
		return false;
	if (ip->nexthdr == IPPROTO_TCP)
		return len >= sizeof(*tcp) && !ctx_load_bytes(ctx, off, tcp, sizeof(*tcp)) &&
		       tcp->doff >= 5 && (__u32)tcp->doff * 4 <= len;
	if (ip->nexthdr != IPPROTO_UDP || len < sizeof(udp) ||
	    ctx_load_bytes(ctx, off, &udp, sizeof(udp)) < 0 ||
	    udp.len != ip->payload_len || !udp.check)
		return false;
	*tcp = (struct tcphdr){ .source = udp.source, .dest = udp.dest };
	return true;
}

/* Only the final word differs between the validated VIP and backend. */
static __always_inline bool fixture6_nat(struct __sk_buff *ctx, const struct fixture6_binding *flow,
					__be16 alias, bool reply)
{
	const __u32 off = sizeof(struct ethhdr) + sizeof(struct ipv6hdr);
	bool udp = flow->proto == IPPROTO_UDP;
	__u32 check = off + (udp ? offsetof(struct udphdr, check) : offsetof(struct tcphdr, check));
	__u32 flags = udp ? BPF_F_MARK_MANGLED_0 : 0;
	__be16 from = reply ? alias : flow->client;
	__be16 to = reply ? flow->client : alias;

	if (flow->vip) {
		__be32 old = bpf_htonl(reply ? 10 : 11);
		__be32 addr = bpf_htonl(reply ? 11 : 10);
		__be16 before = bpf_htons(reply ? 8080 : 8443);
		__be16 after = bpf_htons(reply ? 8443 : 8080);
		__u32 pos = sizeof(struct ethhdr) + (reply ? offsetof(struct ipv6hdr, saddr) :
							     offsetof(struct ipv6hdr, daddr)) + 12;

		if (l4_csum_replace(ctx, check, old, addr, flags | BPF_F_PSEUDO_HDR | 4) < 0 ||
		    l4_csum_replace(ctx, check, before, after, flags | 2) < 0 ||
		    ctx_store_bytes(ctx, pos, &addr, 4, 0) < 0 ||
		    ctx_store_bytes(ctx, off + (reply ? 0 : 2), &after, 2, 0) < 0)
			return false;
	}
	return !l4_csum_replace(ctx, check, from, to, flags | 2) &&
	       !ctx_store_bytes(ctx, off + (reply ? 2 : 0), &to, 2, 0);
}
