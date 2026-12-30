/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */
// This file was not reviewed by a human before submission.
#pragma once

/* RFC 7413 option 34. Only Linux validates the cookie. A request for a
 * cookie (length 2) is not sufficient to admit early data. Never scan
 * through another option's body, end-of-list, or into application data.
 */
static __always_inline bool
vtep_tfo_cookie4(struct __sk_buff *ctx, __u32 start, __u32 length)
{
	__u32 off = 0;
	bool found = false;

	if (length < 6 || length > 40)
		return false;
	for (int i = 0; i < 40 && off < length; i++) {
		__u8 kind, size;

		if (ctx_load_bytes(ctx, start + off, &kind, 1) < 0)
			return false;
		if (!kind)
			break;
		if (kind == 1) {
			off++;
			continue;
		}
		if (off + 2 > length || ctx_load_bytes(ctx, start + off + 1, &size, 1) < 0 ||
		    size < 2 || size > length - off)
			return false;
		if (kind == 34) {
			if (found || size < 6 || size > 18 || (size & 1))
				return false;
			found = true;
		}
		off += size;
	}
	return found;
}
