// SPDX-License-Identifier: GPL-2.0
/*
 * kovo-sensor-bpf: read-only CO-RE eBPF observer for Kovo lab target containers.
 *
 * Every program only OBSERVES: tracepoints, fentry hooks and uprobes cannot deny, modify or delay the traced call.
 * Events are emitted only for tasks whose cgroup-v2 id is in `watched_cgroups` (refcounted by the userspace daemon
 * from client `watch_add` / `watch_remove` frames), so host processes and foreign containers never leave the kernel.
 *
 * - execve / execveat: sys_enter captures filename + argv (bounded copies, `truncated` set on any cut), sys_exit adds
 *   `ret` (a nonexistent canary binary yields -ENOENT; the attempt itself is the witness).
 * - file open: fentry on security_file_open reports the kernel-resolved inode identity `(s_dev, i_ino)` of a regular
 *   file after the path walk (symlinks, `openat2`, dirfd-relative paths are all resolved by the kernel); `O_PATH`
 *   handles are excluded. No userspace path string is ever read.
 * - connect: fentry on tcp_v4_connect / ip4_datagram_connect, only for the link-local metadata address.
 * - sqlite prepare: a uprobe the daemon attaches on a host-resolved sqlite3_prepare_v2/_v3 entry copies `zSql`, bounded by
 *   the caller's `nByte` and by KSB_SQL_BYTES (`truncated` set whenever the statement may run past the copy).
 * A full ring buffer, a full inflight map, or a task freed with its exec still in flight increments
 * `lost_by_cgroup[cgid]` (userspace turns it into a `lost` frame for exactly that cgroup's watchers: they fail closed).
 */
#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "kovo-sensor-bpf.h"

char LICENSE[] SEC("license") = "GPL";

#define AF_INET 2
/* 169.254.169.254 in network byte order. */
#define METADATA_IPV4_BE 0xfea9fea9u
#define KSB_S_IFMT 0170000
#define KSB_S_IFREG 0100000
#ifndef offsetof
#define offsetof(type, member) __builtin_offsetof(type, member)
#endif
#ifndef barrier_var
#define barrier_var(var) asm volatile("" : "+r"(var))
#endif

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, KSB_MAX_WATCHED_CGROUPS);
	__type(key, __u64);
	__type(value, __u32);
} watched_cgroups SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24); /* file-open events are frequent: 16 MiB absorbs a burst between drains */
} events SEC(".maps");

/* Keyed by thread id, so sched_process_free can reclaim (and count as lost) an entry whose sys_exit never fired. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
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
	__type(value, struct ksb_sql_event);
} sql_scratch SEC(".maps");

/* Lost observations per watched cgroup (one slot per watchable cgroup). */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, KSB_MAX_WATCHED_CGROUPS);
	__type(key, __u64);
	__type(value, __u64);
} lost_by_cgroup SEC(".maps");

/* A loss that could not be attributed to its cgroup (its per-cgroup slot failed): poisons every watcher. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} lost_unattributed SEC(".maps");

static __always_inline int watched(__u64 *cgid)
{
	*cgid = bpf_get_current_cgroup_id();
	return bpf_map_lookup_elem(&watched_cgroups, cgid) != NULL;
}

static __always_inline void count_lost(__u64 cgid)
{
	__u64 one = 1;
	__u64 *n = bpf_map_lookup_elem(&lost_by_cgroup, &cgid);
	if (!n && bpf_map_update_elem(&lost_by_cgroup, &cgid, &one, BPF_NOEXIST) == 0)
		return;
	if (!n)
		n = bpf_map_lookup_elem(&lost_by_cgroup, &cgid); /* raced another CPU's first insert */
	if (n) {
		__sync_fetch_and_add(n, 1);
		return;
	}
	__u32 zero = 0;
	__u64 *any = bpf_map_lookup_elem(&lost_unattributed, &zero);
	if (any)
		__sync_fetch_and_add(any, 1);
}

static __always_inline void emit(struct ksb_event *ev)
{
	if (bpf_ringbuf_output(&events, ev, sizeof(*ev), 0) != 0)
		count_lost(ev->cgroup_id);
}

static __always_inline __u32 current_tid(void) { return (__u32)bpf_get_current_pid_tgid(); }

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
	ev->dev = 0;
	ev->ino = 0;
	return ev;
}

/* A copy that fills the whole buffer may have been cut. */
static __always_inline void copy_user_str(struct ksb_event *ev, char *dst, __u32 size, const char *src)
{
	long n = bpf_probe_read_user_str(dst, size, src);
	if (n < 0 || (__u32)n >= size)
		ev->truncated = 1;
}

static __always_inline int enter_exec(__u32 type, const char *filename, const char *const *argv)
{
	__u64 cgid;
	if (!watched(&cgid))
		return 0;
	struct ksb_event *ev = fresh(type, cgid);
	if (!ev)
		return 0;
	copy_user_str(ev, ev->path, sizeof(ev->path), filename);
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
	__u32 tid = current_tid();
	if (bpf_map_update_elem(&inflight, &tid, ev, BPF_ANY) != 0)
		count_lost(cgid);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_execve")
int ksb_enter_execve(struct trace_event_raw_sys_enter *ctx)
{
	return enter_exec(KSB_EXECVE, (const char *)ctx->args[0], (const char *const *)ctx->args[1]);
}

/* execveat(dirfd, pathname, argv, envp, flags): the canary sits in `pathname` whatever `dirfd` names. */
SEC("tracepoint/syscalls/sys_enter_execveat")
int ksb_enter_execveat(struct trace_event_raw_sys_enter *ctx)
{
	return enter_exec(KSB_EXECVEAT, (const char *)ctx->args[1], (const char *const *)ctx->args[2]);
}

static __always_inline int exit_inflight(struct trace_event_raw_sys_exit *ctx)
{
	__u32 tid = current_tid();
	struct ksb_event *ev = bpf_map_lookup_elem(&inflight, &tid);
	if (!ev)
		return 0;
	ev->ret = ctx->ret;
	emit(ev);
	bpf_map_delete_elem(&inflight, &tid);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_execve")
int ksb_exit_execve(struct trace_event_raw_sys_exit *ctx) { return exit_inflight(ctx); }

SEC("tracepoint/syscalls/sys_exit_execveat")
int ksb_exit_execveat(struct trace_event_raw_sys_exit *ctx) { return exit_inflight(ctx); }

/*
 * GC: a task freed while its exec is still in `inflight` never reaches sys_exit under its tid (a successful exec from a
 * non-leader thread takes the leader's tid). Reclaim the slot and count the observation lost for its cgroup.
 */
SEC("tp_btf/sched_process_free")
int BPF_PROG(ksb_process_free, struct task_struct *p)
{
	__u32 tid = (__u32)BPF_CORE_READ(p, pid);
	struct ksb_event *ev = bpf_map_lookup_elem(&inflight, &tid);
	if (!ev)
		return 0;
	__u64 cgid = ev->cgroup_id;
	bpf_map_delete_elem(&inflight, &tid);
	count_lost(cgid);
	return 0;
}

/*
 * Runs after the kernel resolved the path and passed DAC checks, on the opened `struct file`: its inode identity is what
 * the open reached, whatever path string, symlink chain or dirfd led there.
 */
SEC("fentry/security_file_open")
int BPF_PROG(ksb_file_open, struct file *file)
{
	__u64 cgid;
	if (!watched(&cgid))
		return 0;
	__u32 f_flags = BPF_CORE_READ(file, f_flags);
	if (f_flags & KSB_O_PATH)
		return 0;
	struct inode *inode = BPF_CORE_READ(file, f_inode);
	if (!inode || (BPF_CORE_READ(inode, i_mode) & KSB_S_IFMT) != KSB_S_IFREG)
		return 0;
	struct ksb_event *ev = fresh(KSB_FILE_OPEN, cgid);
	if (!ev)
		return 0;
	ev->flags = f_flags;
	ev->dev = BPF_CORE_READ(inode, i_sb, s_dev);
	ev->ino = BPF_CORE_READ(inode, i_ino);
	emit(ev);
	return 0;
}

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

/*
 * Attached by the daemon (`uprobe_add`) on a sqlite3_prepare_v2/_v3(db, zSql, nByte, ...) entry offset; never auto-attached.
 * SQLite reads `zSql` up to its first NUL or, when `nByte` is not negative, up to `nByte` bytes: whatever lies past that is
 * no part of the statement, so it is never copied.
 */
SEC("uprobe")
int BPF_KPROBE(ksb_sqlite_prepare, void *db, const char *zsql, int nbyte)
{
	__u64 cgid;
	if (!watched(&cgid))
		return 0;
	__u32 zero = 0;
	struct ksb_sql_event *ev = bpf_map_lookup_elem(&sql_scratch, &zero);
	if (!ev) {
		count_lost(cgid);
		return 0;
	}
	ev->type = KSB_SQLITE_PREPARE;
	ev->cgroup_id = cgid;
	ev->truncated = 0;
	/* `nbyte` bytes plus the NUL the helper appends; an unbounded or oversized statement gets the whole buffer. */
	int bounded = nbyte >= 0 && nbyte < KSB_SQL_BYTES - 1;
	__u32 cap = bounded ? (__u32)nbyte + 1 : KSB_SQL_BYTES;
	barrier_var(cap); /* keep the clamp: the verifier bounds the copy by it */
	if (cap > KSB_SQL_BYTES)
		cap = KSB_SQL_BYTES;
	long n = bpf_probe_read_user_str(ev->sql, cap, zsql);
	long err;
	if (n <= 0 || n >= KSB_SQL_BYTES) {
		/* Unreadable (a page not resident), or the copy filled the buffer: the statement may run on past it. */
		ev->truncated = 1;
		if (n <= 0)
			ev->sql[0] = 0;
		err = bpf_ringbuf_output(&events, ev, sizeof(*ev), 0);
	} else {
		__u32 len = (__u32)n;
		barrier_var(len); /* keep the mask the verifier bounds the length by */
		len &= KSB_SQL_BYTES - 1;
		err = bpf_ringbuf_output(&events, ev, offsetof(struct ksb_sql_event, sql) + len, 0);
	}
	if (err != 0)
		count_lost(cgid);
	return 0;
}
