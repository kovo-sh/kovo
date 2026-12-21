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
#define KSB_MAX_WATCHED_CGROUPS 1024

enum ksb_type { KSB_EXECVE = 1, KSB_OPENAT = 2, KSB_CONNECT4 = 3 };
enum ksb_proto { KSB_PROTO_TCP = 1, KSB_PROTO_UDP = 2 };

struct ksb_event {
	__u32 type;
	__u32 truncated;
	__u64 cgroup_id;
	__s64 ret;
	__u32 flags; /* openat flags, or connect4 protocol */
	__u32 argc;
	__u32 daddr_be;
	__u16 dport;
	__u16 pad;
	char path[KSB_PATH_BYTES];
	char argv[KSB_MAX_ARGS][KSB_ARG_BYTES];
};

#endif
