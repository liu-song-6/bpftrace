// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
// Copyright (c) Meta Platforms, Inc. and affiliates.

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#include "strobelight/bpf_lib/python/pystacks/pystacks.bpf.h"

struct pystack_result {
	__u64 stack_len;
	struct stack_walker_frame frames[BPF_LIB_MAX_STACK_DEPTH];
};

// Walk the Python stack and copy results to caller's buffer.
// Returns number of frames, 0 if no python, negative on error.
__noinline int bpftrace_pystack_walk_btf(
    struct bpf_perf_event_data *ctx,
    struct pystack_result *output)
{
	struct pystacks_message *py_msg;

	if (!output)
		return -1;

	output->stack_len = 0;

	py_msg = pystacks_get_msg();
	if (!py_msg)
		return -1;

	int ret = pystacks_read_stacks(ctx, (struct task_struct *)0, py_msg);
	if (ret <= 0)
		return 0;

	output->stack_len = py_msg->stack_len;
	if (py_msg->stack_len > 0 && py_msg->stack_len <= BPF_LIB_MAX_STACK_DEPTH) {
		bpf_probe_read_kernel(output->frames,
				      py_msg->stack_len * sizeof(struct stack_walker_frame),
				      py_msg->buffer);
	}

	return (int)output->stack_len;
}

char _license[] SEC("license") = "GPL";
