// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission.
// Host fixture: inject helper failures into the actual BPF collector.
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <errno.h>
#include <stddef.h>
#include <netinet/in.h>
#define __u8 uint8_t
#define __u16 uint16_t
#define __u32 uint32_t
#define __u64 uint64_t
#define __be16 uint16_t
#define __be32 uint32_t
#define __uint(field, n) int field
#define __type(field, t) t field
#define __section_maps_btf
#define VTEP_SERVICE_COLLECTOR
#include "../../../bpf/lib/vtep_return_service_maps.h"

static struct vtep_service_snat4 fixture_forward = {.port = 42};
static int fail_forward, fail_reverse, deletes, releases;
static int remove_entry(void *map)
{
 if (map == &cilium_vtep_svc_fwd4) {
  deletes++;
  return fail_forward;
 }
 releases++;
 return fail_reverse;
}
static struct vtep_tenant4 budget = {.udp_limit = 1};
#define map_lookup_elem(m, k) ((void)(k), (m) == (void *)&cilium_vtep_svc_ids ? (void *)&budget : (void *)&fixture_forward)
#define map_delete_elem(m, k) remove_entry(m)
#define ktime_get_ns() 0
#define for_each_map_elem(m, cb, arg, flags) ((void)(arg), 0)
#include "../../../bpf/lib/vtep_return_service_state.h"

int main(void)
{
 struct vtep_service_binding4 binding = {};
 struct vtep_service_reply4 key = {.router_port = 42};
 uint64_t now = 100;
#define RUN() vtep_service_collect_one4(&cilium_vtep_svc_rev4, &key, &binding, &now)
 RUN(); /* established, idle */
 binding.lifecycle = 101;
 RUN(); /* still quarantined */
 binding.lifecycle = 99;
 fixture_forward.port = 43;
 RUN(); /* mismatched fixture_forward entry */
 assert(!deletes && !releases);
 fixture_forward.port = 42;
 fail_forward = 1;
 RUN();
 assert(deletes == 1 && !releases && binding.lifecycle == 99);
 fail_forward = 0;
 fail_reverse = 1;
 RUN();
 assert(deletes == 2 && releases == 1 && binding.lifecycle == VTEP_SERVICE_RETRY_REVERSE);
 fixture_forward.port = 43; /* new connection now owns the request */
 fail_reverse = 0;
 RUN();
 assert(deletes == 2 && releases == 2);
 fixture_forward.port = 42;
 binding.lifecycle = VTEP_SERVICE_SYNACK | 101;
 RUN();
 assert(deletes == 2 && releases == 2);
 binding.lifecycle = VTEP_SERVICE_SYNACK | 99;
 RUN();
 assert(deletes == 3 && releases == 3);
 struct vtep_retirement4 r = {.peer = 1, .node = 2, .backend = 3, .deadline = 150, .protocol = IPPROTO_TCP};
 binding = (struct vtep_service_binding4){
  .backend_node = 2, .request = {.peer = 1, .backend = 3, .protocol = IPPROTO_TCP},
 };
 key.backend = 3;
 fixture_forward.backend_node = 2;
 #define RETIRE() vtep_service_retire_one4(0, &key, &binding, &r)
 r.peer = 4;
 RETIRE();
 r.peer = 1;
 r.node = 4;
 RETIRE();
 r.node = 2;
 r.backend = 4;
 RETIRE();
 r.backend = 3;
 binding.request.protocol = IPPROTO_UDP;
 RETIRE();
 binding.request.protocol = IPPROTO_TCP;
 fixture_forward.port = 43;
 RETIRE();
 fixture_forward.port = 42;
 binding.backend_node = 0;
 RETIRE();
 binding.backend_node = 2;
 assert(!r.marked && !binding.lifecycle);
 RETIRE();
 RETIRE();
 assert(r.marked == 1 && binding.lifecycle == 150);
 RUN();
 assert(deletes == 3 && releases == 3);
 now = 151;
 RUN();
 assert(deletes == 4 && releases == 4);
 binding.lifecycle = 0;
 r.protocol = IPPROTO_UDP;
 r.deadline = 300;
 RETIRE();
 assert(!binding.lifecycle && r.marked == 1);
 binding.request.protocol = IPPROTO_UDP;
 binding.lifecycle = 400;
 RETIRE();
 assert(binding.lifecycle == 400 && r.marked == 1);
 binding.lifecycle = 0;
 RETIRE();
 RETIRE();
 assert(binding.lifecycle == 300 && r.marked == 2);
 RUN();
 assert(deletes == 4 && releases == 4);
 assert(!vtep_udp_charge4(NULL));
 assert(vtep_udp_charge4(&budget));
 assert(!vtep_udp_charge4(&budget));
 now = 301;
 fail_reverse = 1;
 RUN();
 assert(deletes == 5 && releases == 5 && budget.udp_used == 1);
 assert(!vtep_udp_charge4(&budget));
 fail_reverse = 0;
 RUN();
 assert(deletes == 5 && releases == 6 && budget.udp_used == 0);
 assert(vtep_udp_charge4(&budget));
 return 0;
}
