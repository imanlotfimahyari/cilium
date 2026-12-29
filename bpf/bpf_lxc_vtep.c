//go:build ignore

/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright Authors of Cilium */
/* This file was not reviewed by a human before submission */
#define ENABLE_VTEP_RETURN_SOCKET_AFFINITY 1
#define ENABLE_VTEP_RETURN_TIMEWAIT_AFFINITY 1
#define ENABLE_VTEP_RETURN_COOKIE_AFFINITY 1
#define ENABLE_VTEP_RETURN_SERVICE_AFFINITY 1
#include "bpf_lxc.c"
