// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission.

// Host contention regression for the actual quota helpers. No BPF timings.
#include <assert.h>
#include <pthread.h>
#include <stdint.h>
#include <stdbool.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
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

static struct vtep_tenant4 budget = {.udp_limit = 3};
#define map_lookup_elem(m, k) ((void)(k), (void *)&budget)
#define map_delete_elem(m, k) ((void)(m), (void)(k), 0)
#define ktime_get_ns() 0
#define for_each_map_elem(m, cb, arg, flags) ((void)(arg), (void)(cb), 0)
#include "../../../bpf/lib/vtep_return_service_state.h"

enum { workers = 8, rounds = 10000 };
static pthread_barrier_t barrier;
static unsigned admitted;

static void *contend(void *arg)
{
	unsigned long id = (uintptr_t)arg;

	for (int round = 0; round < rounds; round++) {
		bool charged = vtep_udp_charge4(&budget);

		if (charged)
			__atomic_fetch_add(&admitted, 1, __ATOMIC_RELAXED);
		pthread_barrier_wait(&barrier);
		if (!id) {
			assert(admitted == budget.udp_used);
			assert(admitted > 0 && admitted <= budget.udp_limit);
			admitted = 0;
		}
		pthread_barrier_wait(&barrier);
		if (charged)
			vtep_udp_release4(&budget);
		pthread_barrier_wait(&barrier);
		if (!id)
			assert(!budget.udp_used);
		pthread_barrier_wait(&barrier);
	}
	return NULL;
}

int main(void)
{
	pthread_t threads[workers];
	(void)vtep_service_retire_one4;

	assert(!pthread_barrier_init(&barrier, NULL, workers));
	for (uintptr_t i = 0; i < workers; i++)
		assert(!pthread_create(&threads[i], NULL, contend, (void *)i));
	for (int i = 0; i < workers; i++)
		assert(!pthread_join(threads[i], NULL));
	assert(!pthread_barrier_destroy(&barrier));
	printf("UDP: %d attempts, %d concurrent threads, limit %u, final usage %u\n",
	       workers * rounds, workers, budget.udp_limit, budget.udp_used);
}
