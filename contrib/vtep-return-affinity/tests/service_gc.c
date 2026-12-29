// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission.
// Host fixture: inject helper failures into the actual BPF collector.
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <errno.h>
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
#define map_lookup_elem(m, k) (&fixture_forward)
#define map_delete_elem(m, k) remove_entry(m)
#define ktime_get_ns() 0
#define for_each_map_elem(m, cb, arg, flags) ((void)(arg), 0)
#include "../../../bpf/lib/vtep_return_service_state.h"

int main(void)
{
 struct vtep_service_binding4 binding = {};
 struct vtep_service_reply4 key = {.router_port = 42};
 const uint64_t now = 100;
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
 return 0;
}
