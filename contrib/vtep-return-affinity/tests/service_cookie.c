// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission.
// One-slot map to exercise the real ledger without kernel BPF privileges.
#include <assert.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#define __u8 uint8_t
#define __u32 uint32_t
#define __u64 uint64_t
#define __be16 uint16_t
#define __be32 uint32_t
#define __uint(field, n) int field
#define __type(field, t) t field
#define __section_maps_btf
#define VTEP_COOKIE_LEDGER_UNPINNED
static int occupied;
#define map_update_elem(m, k, v, flags) do { \
	if (!occupied) { (m)->key = *(k); (m)->value = *(v); occupied = 1; } \
} while (0)
#define map_lookup_elem(m, k) (occupied && !memcmp(&(m)->key, k, sizeof(*(k))) ? &(m)->value : NULL)
#define map_delete_elem(m, k) (occupied = 0)
#define for_each_map_elem(m, cb, arg, flags) ((cb)(m, &(m)->key, &(m)->value, arg))
#include "../../../bpf/lib/vtep_return_cookie_ledger.h"

int main(void)
{
	struct cookie_peer_key k = { .netns = 1, .generation = 2, .local = 3, .remote = 4,
				     .local_port = 80, .remote_port = 10000 };
	struct cookie_peer_key other = k;
	enum { direct = 2, service = 3 };

	_Static_assert(sizeof(struct cookie_peer_record) == 32, "schema 6");
	other.remote_port++;
	assert(cookie_peer_issue(&k, 11, service, 1, 60));
	assert(!cookie_peer_issue(&other, 11, service, 2, 60)); /* pressure */
	assert(!cookie_peer_consume(&k, 11, direct, 3));
	assert(!cookie_peer_consume(&k, 12, service, 3));
	assert(cookie_peer_consume(&k, 11, service, 4));
	assert(!cookie_peer_consume(&k, 11, service, 5)); /* replay */
	cookie_peer_collect(119);
	assert(occupied);
	cookie_peer_collect(120);
	assert(!occupied);
	assert(cookie_peer_issue(&k, 11, direct, 121, 60));
	assert(!cookie_peer_issue(&k, 11, service, 122, 60));
	assert(!cookie_peer_consume(&k, 11, direct, 123)); /* conflicting origin */
	assert(cookie_peer_ledger.value.state == COOKIE_PEER_QUARANTINED);
	return 0;
}
