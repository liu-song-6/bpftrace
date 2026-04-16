// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>

#include "strobelight/bpf_lib/include/structs.h"
#include "strobelight/bpf_lib/include/stack_walker.h"

struct pystack_result {
	__u64 stack_len;
	struct stack_walker_frame frames[BPF_LIB_MAX_STACK_DEPTH];
};

struct bpf_perf_event_data;

extern int bpftrace_pystack_walk_btf(
    struct bpf_perf_event_data *ctx,
    struct pystack_result *output);
