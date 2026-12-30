// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright Authors of Cilium
// This file was not reviewed by a human before submission.
#include <assert.h>
#include <stdbool.h>
#include <linux/bpf.h>
#include <sys/cdefs.h>

static int ctx_load_bytes(struct __sk_buff *ctx, unsigned int off, __u8 *dst, int len)
{
	if (off >= ctx->len || len != 1)
		return -1;
	*dst = ((__u8 *)ctx->cb)[off];
	return 0;
}
#include "../../../bpf/lib/vtep_return_tfo.h"

int main(void)
{
	struct __sk_buff skb = {.len = 16};
	__u8 *p = (__u8 *)skb.cb;

	p[0] = 1;
	p[1] = 34;
	p[2] = 10;
	assert(vtep_tfo_cookie4(&skb, 0, 12));
	assert(!vtep_tfo_cookie4(&skb, 0, 10));
	p[2] = 2;
	assert(!vtep_tfo_cookie4(&skb, 0, 12));
	p[2] = 7;
	assert(!vtep_tfo_cookie4(&skb, 0, 12));
	p[2] = 6;
	p[7] = 34;
	p[8] = 6;
	assert(!vtep_tfo_cookie4(&skb, 0, 16));
	p[7] = 0;
	p[0] = 0;
	assert(!vtep_tfo_cookie4(&skb, 0, 16));
	p[0] = 3;
	p[1] = 1;
	assert(!vtep_tfo_cookie4(&skb, 0, 16));
	p[0] = 1;
	p[1] = 34;
	skb.len = 2;
	assert(!vtep_tfo_cookie4(&skb, 0, 16));
	return 0;
}
