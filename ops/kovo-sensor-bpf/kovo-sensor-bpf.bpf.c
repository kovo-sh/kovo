// SPDX-License-Identifier: GPL-2.0
/*
 * kovo-sensor-bpf: read-only CO-RE eBPF observer for Kovo lab target containers.
 *
 * Every program only OBSERVES: tracepoints and fentry hooks cannot deny, modify or delay the traced syscall. Events
 * are emitted only for tasks whose cgroup-v2 id is in `watched_cgroups` (filled by the userspace daemon from client
 * `subscribe` frames), so host processes and foreign containers never leave the kernel.
 *
 * - execve: sys_enter captures filename + argv (bounded copies, `truncated` set on any cut), sys_exit adds `ret`
 *   (a nonexistent canary binary yields -ENOENT; the attempt itself is the witness).
 * - openat: sys_enter captures path + flags, sys_exit adds `ret`.
 * - connect: fentry on tcp_v4_connect / ip4_datagram_connect, only for the link-local metadata address.
 * A full ring buffer increments `lost` (userspace turns it into a `lost` frame: clients fail closed).
 */
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "kovo-sensor-bpf.h"

char LICENSE[] SEC("license") = "GPL";

#define AF_INET 2
/* 169.254.169.254 in network byte order. */
#define METADATA_IPV4_BE 0xfea9fea9u

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, KSB_MAX_WATCHED_CGROUPS);
	__type(key, __u64);
	__type(value, __u32);
} watched_cgroups SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 22);
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u64);
	__type(value, struct ksb_event);
} inflight SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct ksb_event);
} scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} lost SEC(".maps");

static __always_inline int watched(__u64 *cgid)
{
	*cgid = bpf_get_current_cgroup_id();
	return bpf_map_lookup_elem(&watched_cgroups, cgid) != NULL;
}

static __always_inline void count_lost(void)
{
	__u32 zero = 0;
	__u64 *n = bpf_map_lookup_elem(&lost, &zero);
	if (n)
		__sync_fetch_and_add(n, 1);
}

static __always_inline void emit(struct ksb_event *ev)
{
	if (bpf_ringbuf_output(&events, ev, sizeof(*ev), 0) != 0)
		count_lost();
}

static __always_inline struct ksb_event *fresh(__u32 type, __u64 cgid)
{
	__u32 zero = 0;
	struct ksb_event *ev = bpf_map_lookup_elem(&scratch, &zero);
	if (!ev)
		return NULL;
	ev->type = type;
	ev->cgroup_id = cgid;
	ev->truncated = 0;
	ev->argc = 0;
	ev->ret = 0;
	ev->flags = 0;
	return ev;
}

/* A copy that fills the whole buffer may have been cut. */
static __always_inline void copy_user_str(struct ksb_event *ev, char *dst, __u32 size, const char *src)
{
	long n = bpf_probe_read_user_str(dst, size, src);
	if (n < 0 || (__u32)n >= size)
		ev->truncated = 1;
}

SEC("tracepoint/syscalls/sys_enter_execve")
int ksb_enter_execve(struct trace_event_raw_sys_enter *ctx)
{
	__u64 cgid;
	if (!watched(&cgid))
		return 0;
	struct ksb_event *ev = fresh(KSB_EXECVE, cgid);
	if (!ev)
		return 0;
	copy_user_str(ev, ev->path, sizeof(ev->path), (const char *)ctx->args[0]);
	const char *const *argv = (const char *const *)ctx->args[1];
#pragma unroll
	for (int i = 0; i < KSB_MAX_ARGS; i++) {
		const char *arg = NULL;
		if (bpf_probe_read_user(&arg, sizeof(arg), &argv[i]) != 0 || !arg)
			break;
		copy_user_str(ev, ev->argv[i], sizeof(ev->argv[i]), arg);
		ev->argc = i + 1;
		if (i == KSB_MAX_ARGS - 1) {
			const char *next = NULL;
			if (bpf_probe_read_user(&next, sizeof(next), &argv[i + 1]) == 0 && next)
				ev->truncated = 1;
		}
	}
	__u64 id = bpf_get_current_pid_tgid();
	if (bpf_map_update_elem(&inflight, &id, ev, BPF_ANY) != 0)
		count_lost();
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int ksb_enter_openat(struct trace_event_raw_sys_enter *ctx)
{
	__u64 cgid;
	if (!watched(&cgid))
		return 0;
	struct ksb_event *ev = fresh(KSB_OPENAT, cgid);
	if (!ev)
		return 0;
	copy_user_str(ev, ev->path, sizeof(ev->path), (const char *)ctx->args[1]);
	ev->flags = (__u32)ctx->args[2];
	__u64 id = bpf_get_current_pid_tgid();
	if (bpf_map_update_elem(&inflight, &id, ev, BPF_ANY) != 0)
		count_lost();
	return 0;
}

static __always_inline int exit_inflight(struct trace_event_raw_sys_exit *ctx)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct ksb_event *ev = bpf_map_lookup_elem(&inflight, &id);
	if (!ev)
		return 0;
	ev->ret = ctx->ret;
	emit(ev);
	bpf_map_delete_elem(&inflight, &id);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_execve")
int ksb_exit_execve(struct trace_event_raw_sys_exit *ctx) { return exit_inflight(ctx); }

SEC("tracepoint/syscalls/sys_exit_openat")
int ksb_exit_openat(struct trace_event_raw_sys_exit *ctx) { return exit_inflight(ctx); }

static __always_inline int on_connect4(struct sockaddr *uaddr, __u32 proto)
{
	__u64 cgid;
	if (!watched(&cgid))
		return 0;
	struct sockaddr_in *sin = (struct sockaddr_in *)uaddr;
	if (BPF_CORE_READ(sin, sin_family) != AF_INET || BPF_CORE_READ(sin, sin_addr.s_addr) != METADATA_IPV4_BE)
		return 0;
	struct ksb_event *ev = fresh(KSB_CONNECT4, cgid);
	if (!ev)
		return 0;
	ev->flags = proto;
	ev->daddr_be = BPF_CORE_READ(sin, sin_addr.s_addr);
	ev->dport = bpf_ntohs(BPF_CORE_READ(sin, sin_port));
	emit(ev);
	return 0;
}

SEC("fentry/tcp_v4_connect")
int BPF_PROG(ksb_tcp_v4_connect, struct sock *sk, struct sockaddr *uaddr, int addr_len)
{
	return on_connect4(uaddr, KSB_PROTO_TCP);
}

SEC("fentry/ip4_datagram_connect")
int BPF_PROG(ksb_udp_v4_connect, struct sock *sk, struct sockaddr *uaddr, int addr_len)
{
	return on_connect4(uaddr, KSB_PROTO_UDP);
}
