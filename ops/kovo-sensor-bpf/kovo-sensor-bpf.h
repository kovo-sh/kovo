/* SPDX-License-Identifier: GPL-2.0 */
/* Event layout shared by the BPF program and the userspace daemon. */
#ifndef KOVO_SENSOR_BPF_H
#define KOVO_SENSOR_BPF_H

#ifndef __VMLINUX_H__
#include <linux/types.h>
#endif

#define KSB_PATH_BYTES 256
#define KSB_ARG_BYTES 128
#define KSB_MAX_ARGS 8
/*
 * SQL text captured per sqlite prepare, NUL included. A power of two (the BPF side masks its length with it), and half the
 * 32 KiB per-CPU map value ceiling. A longer statement is emitted with `truncated` set, never silently cut.
 */
#define KSB_SQL_BYTES 16384
#define KSB_MAX_WATCHED_CGROUPS 1024
/* `O_PATH` (asm-generic and x86): a path-only handle never reads or writes file content. */
#define KSB_O_PATH 010000000

enum ksb_type {
	KSB_EXECVE = 1,
	KSB_FILE_OPEN = 2, /* fentry/security_file_open: kernel-resolved (s_dev, i_ino), never a userspace path */
	KSB_CONNECT4 = 3,
	KSB_EXECVEAT = 4,
	KSB_SQLITE_PREPARE = 5, /* uprobe on a resolved sqlite3_prepare_v2/_v3 entry: a `struct ksb_sql_event` */
};
enum ksb_proto { KSB_PROTO_TCP = 1, KSB_PROTO_UDP = 2 };

struct ksb_event {
	__u32 type;
	__u32 truncated;
	__u64 cgroup_id;
	__s64 ret;
	__u32 flags; /* file f_flags, or connect4 protocol */
	__u32 argc;
	__u32 daddr_be;
	__u16 dport;
	__u16 pad;
	__u64 dev; /* KSB_FILE_OPEN: the inode's superblock s_dev (kernel MKDEV encoding) */
	__u64 ino; /* KSB_FILE_OPEN: i_ino */
	char path[KSB_PATH_BYTES];
	char argv[KSB_MAX_ARGS][KSB_ARG_BYTES];
};

/*
 * KSB_SQLITE_PREPARE only: the same leading `type`, `truncated`, `cgroup_id` as `struct ksb_event`, then the NUL-terminated
 * statement. A whole statement is emitted up to its NUL, so a short one costs the ring its own length.
 */
struct ksb_sql_event {
	__u32 type;
	__u32 truncated;
	__u64 cgroup_id;
	char sql[KSB_SQL_BYTES];
};

#endif
