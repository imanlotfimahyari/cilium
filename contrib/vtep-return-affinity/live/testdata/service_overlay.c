/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */
/* This file was not reviewed by a human before submission */

#include <bpf/ctx/skb.h>
#define ENABLE_IPV4 1
#define TUNNEL_MODE 1
#define ENABLE_VTEP_RETURN_SERVICE_AFFINITY 1
volatile const __u32 service_tunnel_ifindex;
#define ENCAP_IFINDEX service_tunnel_ifindex
#include "bpf_overlay.c"
