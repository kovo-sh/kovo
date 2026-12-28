// SPDX-License-Identifier: GPL-2.0
/*
 * kovo-sensor-bpf daemon: loads the read-only CO-RE observer, then serves JSON-lines frames on an AF_UNIX socket
 * (`$RUNTIME_DIRECTORY/sensor.sock`, group-restricted by the systemd unit). Wire contract (consumed by
 * `src/server/runtime/lab/lab-ebpf-sensor-collector.ts`). Every request is answered in order, on the same stream as
 * the events, so an ack is a causal point of that client's event stream:
 *
 *   client -> daemon  {"v":1,"op":"watch_add","cgroupIds":["<u64>",...]}     (idempotent per client)
 *                     {"v":1,"op":"watch_remove","cgroupIds":["<u64>",...]}  (each id must be watched by this client)
 *                     {"v":1,"op":"fence","seq":"<u64>"}
 *                     {"v":1,"op":"uprobe_add","path":"<b64>","offset":"<u64>"}
 *   daemon -> client  {"v":1,"type":"watch_added","cgroupIds":[...]}    (exactly the requested set; events of a new id
 *                     {"v":1,"type":"watch_removed","cgroupIds":[...]}   follow the ack, none of a removed id follow it)
 *                     {"v":1,"type":"fenced","seq":"<u64>"}            (after every event committed to the kernel ring
 *                                                                        before the fence was read, and after a `lost`
 *                                                                        frame for every observation dropped before it)
 *                     {"v":1,"type":"uprobe_added","offset":"<u64>"} | {"v":1,"type":"uprobe_failed","offset":"..","errno":N}
 *                     {"v":1,"type":"execve"|"execveat","cgroupId":"..","filename":"<b64>","argv":["<b64>"],"ret":-2,"truncated":false}
 *                     {"v":1,"type":"file_open","cgroupId":"..","dev":"<u64>","ino":"<u64>","flags":N}
 *                     {"v":1,"type":"connect4","cgroupId":"..","proto":"tcp","daddr":"169.254.169.254","dport":80}
 *                     {"v":1,"type":"sqlite_prepare","cgroupId":"..","sql":"<b64>","truncated":false}  (`truncated`: the
 *                                                                        statement may run on past `sql`)
 *                     {"v":1,"type":"lost","cgroupId":"..","count":N}  (only to that cgroup's watchers)
 *
 * `file_open.dev` is the userspace `st_dev` encoding (glibc `makedev`) of the kernel `s_dev`, so it compares with a
 * host `stat()` of the same inode. A client only receives events of its own watched cgroups. Writes never block: each
 * client has its own outbound queue drained on POLLOUT; an event that does not fit is dropped and owed to that client
 * as a `lost` frame for its cgroup (never a disconnect, never another client's loss).
 */
#define _GNU_SOURCE /* accept4 */
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "kovo-sensor-bpf.h"
#include "kovo-sensor-bpf.skel.h"

#define MAX_CLIENTS 64
#define MAX_SUBS 64
#define MAX_UPROBES 16
/* Per-client outbound queue (memory ceiling per client); acks and owed `lost` frames use the reserved tail. */
#define OUTQ_BYTES (8u << 20)
#define CONTROL_RESERVE_BYTES (256u << 10)
#define INBUF_BYTES 4096

struct client {
	int fd;
	int nsubs;
	__u64 subs[MAX_SUBS];
	__u64 owed_lost[MAX_SUBS]; /* observations dropped for subs[i], not yet reported in a `lost` frame */
	int nlinks;
	struct bpf_link *links[MAX_UPROBES];
	char in[INBUF_BYTES];
	size_t inlen;
	char *out;
	size_t outoff, outlen;
};

static struct client clients[MAX_CLIENTS];
static struct kovo_sensor_bpf *skel;
static struct ring_buffer *rb;
static volatile sig_atomic_t stopping;

static void on_signal(int sig) { (void)sig; stopping = 1; }

static void unref_cgroup(__u64 id)
{
	__u32 refs = 0;
	int fd = bpf_map__fd(skel->maps.watched_cgroups);
	if (bpf_map_lookup_elem(fd, &id, &refs) != 0)
		return;
	if (refs <= 1)
		bpf_map_delete_elem(fd, &id);
	else {
		refs--;
		bpf_map_update_elem(fd, &id, &refs, BPF_ANY);
	}
}

static void drop_client(struct client *c)
{
	if (c->fd < 0)
		return;
	for (int i = 0; i < c->nsubs; i++)
		unref_cgroup(c->subs[i]);
	for (int i = 0; i < c->nlinks; i++)
		bpf_link__destroy(c->links[i]);
	close(c->fd);
	free(c->out);
	memset(c, 0, sizeof(*c));
	c->fd = -1;
}

/* Append to the client's queue if `len` fits under `limit` queued bytes; never blocks. */
static int enqueue(struct client *c, const char *buf, size_t len, size_t limit)
{
	if (c->outlen + len > limit)
		return -1;
	if (c->outoff + c->outlen + len > OUTQ_BYTES) {
		memmove(c->out, c->out + c->outoff, c->outlen);
		c->outoff = 0;
	}
	memcpy(c->out + c->outoff + c->outlen, buf, len);
	c->outlen += len;
	return 0;
}

static int enqueue_event(struct client *c, const char *buf, size_t len)
{
	return enqueue(c, buf, len, OUTQ_BYTES - CONTROL_RESERVE_BYTES);
}

/* Acks and fence-time `lost` frames: the reserve always fits them (input is only read while it is free). */
static int enqueue_control(struct client *c, const char *buf, size_t len)
{
	return enqueue(c, buf, len, OUTQ_BYTES);
}

/* Non-blocking drain; -1 = the peer failed (not merely full). */
static int flush_out(struct client *c)
{
	while (c->outlen > 0) {
		ssize_t n = send(c->fd, c->out + c->outoff, c->outlen, MSG_NOSIGNAL | MSG_DONTWAIT);
		if (n < 0)
			return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? 0 : -1;
		c->outoff += (size_t)n;
		c->outlen -= (size_t)n;
	}
	c->outoff = 0;
	return 0;
}

static int lost_line(char *line, size_t cap, __u64 cgid, __u64 count)
{
	return snprintf(line, cap, "{\"v\":1,\"type\":\"lost\",\"cgroupId\":\"%llu\",\"count\":%llu}\n",
			(unsigned long long)cgid, (unsigned long long)count);
}

/* Report owed losses: `control` (fence / watch_remove time) uses the reserve, otherwise only free event space. */
static int pay_owed_lost(struct client *c, int control)
{
	for (int s = 0; s < c->nsubs; s++) {
		if (c->owed_lost[s] == 0)
			continue;
		char line[96];
		int n = lost_line(line, sizeof(line), c->subs[s], c->owed_lost[s]);
		int rc = control ? enqueue_control(c, line, (size_t)n) : enqueue_event(c, line, (size_t)n);
		if (rc != 0)
			return -1;
		c->owed_lost[s] = 0;
	}
	return 0;
}

static int sub_index(const struct client *c, __u64 cgid)
{
	for (int s = 0; s < c->nsubs; s++)
		if (c->subs[s] == cgid)
			return s;
	return -1;
}

static void deliver(__u64 cgid, const char *line, size_t len)
{
	for (int i = 0; i < MAX_CLIENTS; i++) {
		struct client *c = &clients[i];
		int s = c->fd < 0 ? -1 : sub_index(c, cgid);
		if (s < 0)
			continue;
		if (pay_owed_lost(c, 0) != 0 || enqueue_event(c, line, len) != 0)
			c->owed_lost[s] += 1;
	}
}

static size_t b64(char *out, const unsigned char *in, size_t len)
{
	static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	size_t o = 0;
	for (size_t i = 0; i < len; i += 3) {
		unsigned v = in[i] << 16 | (i + 1 < len ? in[i + 1] << 8 : 0) | (i + 2 < len ? in[i + 2] : 0);
		out[o++] = t[v >> 18 & 63];
		out[o++] = t[v >> 12 & 63];
		out[o++] = i + 1 < len ? t[v >> 6 & 63] : '=';
		out[o++] = i + 2 < len ? t[v & 63] : '=';
	}
	out[o] = 0;
	return o;
}

static size_t b64_str(char *out, const char *s, size_t cap)
{
	return b64(out, (const unsigned char *)s, strnlen(s, cap));
}

/* Strict base64 decode into a NUL-terminated buffer; -1 on any malformed input or an embedded NUL. */
static int unb64(char *out, size_t cap, const char *in, size_t len)
{
	size_t o = 0;
	if (len % 4 != 0)
		return -1;
	for (size_t i = 0; i < len; i += 4) {
		unsigned v = 0;
		int pad = 0;
		for (int k = 0; k < 4; k++) {
			char ch = in[i + k];
			int d = ch >= 'A' && ch <= 'Z'   ? ch - 'A'
				: ch >= 'a' && ch <= 'z' ? ch - 'a' + 26
				: ch >= '0' && ch <= '9' ? ch - '0' + 52
				: ch == '+'		 ? 62
				: ch == '/'		 ? 63
				: ch == '=' && k >= 2 && i + 4 == len ? (pad++, 0)
							 : -1;
			if (d < 0 || (pad && ch != '='))
				return -1;
			v = v << 6 | (unsigned)d;
		}
		unsigned char bytes[3] = { v >> 16 & 255, v >> 8 & 255, v & 255 };
		for (int k = 0; k < 3 - pad; k++) {
			if (o + 1 >= cap || bytes[k] == 0)
				return -1;
			out[o++] = (char)bytes[k];
		}
	}
	out[o] = 0;
	return 0;
}

/* glibc `makedev` over the kernel's MKDEV (20-bit minor) superblock id: equals a host `stat().st_dev`. */
static unsigned long long user_dev(__u64 s_dev)
{
	unsigned long long major = s_dev >> 20, minor = s_dev & 0xfffff;
	return (major & 0xfffff000ull) << 32 | (major & 0xfffull) << 8 | (minor & 0xffffff00ull) << 12 | (minor & 0xffull);
}

static int exec_line(char *line, size_t cap, const struct ksb_event *ev, const char *type)
{
	char enc[KSB_PATH_BYTES * 2];
	b64_str(enc, ev->path, sizeof(ev->path));
	int n = snprintf(line, cap, "{\"v\":1,\"type\":\"%s\",\"cgroupId\":\"%llu\",\"filename\":\"%s\",\"argv\":[", type,
			 (unsigned long long)ev->cgroup_id, enc);
	for (__u32 i = 0; i < ev->argc && i < KSB_MAX_ARGS; i++) {
		b64_str(enc, ev->argv[i], sizeof(ev->argv[i]));
		n += snprintf(line + n, cap - n, "%s\"%s\"", i ? "," : "", enc);
	}
	n += snprintf(line + n, cap - n, "],\"ret\":%lld,\"truncated\":%s}\n", (long long)ev->ret,
		      ev->truncated ? "true" : "false");
	return n;
}

/* The captured statement: `size` ends right after its NUL, or is the whole struct when `truncated`. */
static int on_sql_event(const struct ksb_sql_event *ev, size_t size)
{
	static char enc[(KSB_SQL_BYTES + 2) / 3 * 4 + 1];
	static char line[sizeof(enc) + 128];
	size_t cap = size - offsetof(struct ksb_sql_event, sql);
	size_t len = strnlen(ev->sql, cap);
	/* No NUL inside the record: its framing is incomplete, so the text is never reported as whole. */
	int truncated = ev->truncated || len == cap;
	b64(enc, (const unsigned char *)ev->sql, len);
	int n = snprintf(line, sizeof(line),
			 "{\"v\":1,\"type\":\"sqlite_prepare\",\"cgroupId\":\"%llu\",\"sql\":\"%s\",\"truncated\":%s}\n",
			 (unsigned long long)ev->cgroup_id, enc, truncated ? "true" : "false");
	deliver(ev->cgroup_id, line, (size_t)n);
	return 0;
}

static int on_event(void *ctx, void *data, size_t size)
{
	(void)ctx;
	const struct ksb_sql_event *sql = data;
	if (size > offsetof(struct ksb_sql_event, sql) && size <= sizeof(*sql) && sql->type == KSB_SQLITE_PREPARE)
		return on_sql_event(sql, size);
	if (size < sizeof(struct ksb_event))
		return 0;
	const struct ksb_event *ev = data;
	static char line[16384];
	int n = 0;
	switch (ev->type) {
	case KSB_EXECVE:
		n = exec_line(line, sizeof(line), ev, "execve");
		break;
	case KSB_EXECVEAT:
		n = exec_line(line, sizeof(line), ev, "execveat");
		break;
	case KSB_FILE_OPEN:
		n = snprintf(line, sizeof(line),
			     "{\"v\":1,\"type\":\"file_open\",\"cgroupId\":\"%llu\",\"dev\":\"%llu\",\"ino\":\"%llu\",\"flags\":%u}\n",
			     (unsigned long long)ev->cgroup_id, user_dev(ev->dev), (unsigned long long)ev->ino, ev->flags);
		break;
	case KSB_CONNECT4: {
		char ip[INET_ADDRSTRLEN];
		struct in_addr a = { .s_addr = ev->daddr_be };
		inet_ntop(AF_INET, &a, ip, sizeof(ip));
		n = snprintf(line, sizeof(line),
			     "{\"v\":1,\"type\":\"connect4\",\"cgroupId\":\"%llu\",\"proto\":\"%s\",\"daddr\":\"%s\",\"dport\":%u}\n",
			     (unsigned long long)ev->cgroup_id, ev->flags == KSB_PROTO_UDP ? "udp" : "tcp", ip, ev->dport);
		break;
	}
	default:
		return 0;
	}
	if (n > 0 && (size_t)n < sizeof(line))
		deliver(ev->cgroup_id, line, (size_t)n);
	return 0;
}

/* Move kernel loss counters into each watching client's owed `lost` (per cgroup; unattributed loss: every sub). */
static void flush_lost(void)
{
	int fd = bpf_map__fd(skel->maps.lost_by_cgroup);
	__u64 keys[KSB_MAX_WATCHED_CGROUPS];
	int nkeys = 0;
	__u64 key, *prev = NULL;
	while (nkeys < KSB_MAX_WATCHED_CGROUPS && bpf_map_get_next_key(fd, prev, &key) == 0) {
		keys[nkeys] = key;
		prev = &keys[nkeys++];
	}
	for (int k = 0; k < nkeys; k++) {
		__u64 count = 0;
		if (bpf_map_lookup_and_delete_elem(fd, &keys[k], &count) != 0 || count == 0)
			continue;
		for (int i = 0; i < MAX_CLIENTS; i++) {
			int s = clients[i].fd < 0 ? -1 : sub_index(&clients[i], keys[k]);
			if (s >= 0)
				clients[i].owed_lost[s] += count;
		}
	}
	int ncpu = libbpf_num_possible_cpus();
	__u64 vals[ncpu > 0 ? ncpu : 1];
	__u32 zero = 0;
	int afd = bpf_map__fd(skel->maps.lost_unattributed);
	if (ncpu <= 0 || bpf_map_lookup_elem(afd, &zero, vals) != 0)
		return;
	__u64 total = 0;
	for (int i = 0; i < ncpu; i++)
		total += vals[i];
	if (total == 0)
		return;
	memset(vals, 0, sizeof(vals));
	bpf_map_update_elem(afd, &zero, vals, BPF_ANY);
	for (int i = 0; i < MAX_CLIENTS; i++)
		for (int s = 0; clients[i].fd >= 0 && s < clients[i].nsubs; s++)
			clients[i].owed_lost[s] += total;
}

/* The JSON string value of `"key":"..."` (no escapes allowed) into `out`; -1 if absent or too long. */
static int str_field(const char *frame, const char *key, char *out, size_t cap)
{
	char pat[32];
	snprintf(pat, sizeof(pat), "\"%s\":\"", key);
	const char *p = strstr(frame, pat);
	if (!p)
		return -1;
	p += strlen(pat);
	const char *end = strchr(p, '"');
	if (!end || (size_t)(end - p) >= cap || memchr(p, '\\', (size_t)(end - p)))
		return -1;
	memcpy(out, p, (size_t)(end - p));
	out[end - p] = 0;
	return 0;
}

static int parse_u64(const char *s, unsigned long long *out)
{
	char *end = NULL;
	errno = 0;
	*out = strtoull(s, &end, 10);
	return errno || end == s || *end != 0 || s[0] == '-' || s[0] == '+' ? -1 : 0;
}

/* Parse `"cgroupIds":["<u64>",...]` into `ids`; -1 on any malformed entry. */
static int parse_ids(const char *frame, __u64 *ids, int cap)
{
	const char *p = strstr(frame, "\"cgroupIds\":[");
	if (!p)
		return -1;
	p += strlen("\"cgroupIds\":[");
	int n = 0;
	while (*p == '"') {
		char *end = NULL;
		errno = 0;
		unsigned long long id = strtoull(p + 1, &end, 10);
		if (errno || end == p + 1 || *end != '"' || n >= cap || p[1] == '-' || p[1] == '+')
			return -1;
		ids[n++] = id;
		p = end + 1;
		if (*p == ',')
			p++;
	}
	return *p == ']' ? n : -1;
}

static int ids_ack(char *ack, size_t cap, const char *type, const __u64 *ids, int n)
{
	int len = snprintf(ack, cap, "{\"v\":1,\"type\":\"%s\",\"cgroupIds\":[", type);
	for (int i = 0; i < n; i++)
		len += snprintf(ack + len, cap - len, "%s\"%llu\"", i ? "," : "", (unsigned long long)ids[i]);
	return len + snprintf(ack + len, cap - len, "]}\n");
}

static int op_watch_add(struct client *c, const char *frame)
{
	__u64 ids[MAX_SUBS];
	int n = parse_ids(frame, ids, MAX_SUBS);
	if (n < 0)
		return -1;
	int fd = bpf_map__fd(skel->maps.watched_cgroups);
	for (int i = 0; i < n; i++) {
		if (sub_index(c, ids[i]) >= 0)
			continue;
		if (c->nsubs >= MAX_SUBS)
			return -1;
		__u32 refs = 0;
		bpf_map_lookup_elem(fd, &ids[i], &refs);
		refs++;
		if (bpf_map_update_elem(fd, &ids[i], &refs, BPF_ANY) != 0)
			return -1;
		c->owed_lost[c->nsubs] = 0;
		c->subs[c->nsubs++] = ids[i];
	}
	char ack[MAX_SUBS * 24 + 64];
	return enqueue_control(c, ack, (size_t)ids_ack(ack, sizeof(ack), "watch_added", ids, n));
}

static int op_watch_remove(struct client *c, const char *frame)
{
	__u64 ids[MAX_SUBS];
	int n = parse_ids(frame, ids, MAX_SUBS);
	if (n < 0 || pay_owed_lost(c, 1) != 0)
		return -1;
	for (int i = 0; i < n; i++) {
		int s = sub_index(c, ids[i]);
		if (s < 0)
			return -1;
		unref_cgroup(ids[i]);
		c->nsubs--;
		c->subs[s] = c->subs[c->nsubs];
		c->owed_lost[s] = c->owed_lost[c->nsubs];
	}
	char ack[MAX_SUBS * 24 + 64];
	return enqueue_control(c, ack, (size_t)ids_ack(ack, sizeof(ack), "watch_removed", ids, n));
}

/*
 * The ringbuf-drain fence: consume every record the kernel committed before this request was read (each lands in its
 * watchers' queues ahead of the ack), fold kernel loss counters in, report every owed loss, then ack.
 */
static int op_fence(struct client *c, const char *frame)
{
	char seq[24];
	unsigned long long v;
	if (str_field(frame, "seq", seq, sizeof(seq)) != 0 || parse_u64(seq, &v) != 0)
		return -1;
	if (ring_buffer__consume(rb) < 0)
		return -1;
	flush_lost();
	if (pay_owed_lost(c, 1) != 0)
		return -1;
	char ack[64];
	int n = snprintf(ack, sizeof(ack), "{\"v\":1,\"type\":\"fenced\",\"seq\":\"%llu\"}\n", v);
	return enqueue_control(c, ack, (size_t)n);
}

static int op_uprobe_add(struct client *c, const char *frame)
{
	char enc[PATH_MAX * 2], path[PATH_MAX], off[24];
	unsigned long long offset;
	if (str_field(frame, "path", enc, sizeof(enc)) != 0 || unb64(path, sizeof(path), enc, strlen(enc)) != 0 ||
	    path[0] != '/' || str_field(frame, "offset", off, sizeof(off)) != 0 || parse_u64(off, &offset) != 0)
		return -1;
	struct bpf_link *link = NULL;
	int err = ENOSPC;
	if (c->nlinks < MAX_UPROBES) {
		link = bpf_program__attach_uprobe(skel->progs.ksb_sqlite_prepare, false, -1, path, (size_t)offset);
		err = link ? 0 : errno;
	}
	char ack[96];
	int n;
	if (link) {
		c->links[c->nlinks++] = link;
		n = snprintf(ack, sizeof(ack), "{\"v\":1,\"type\":\"uprobe_added\",\"offset\":\"%llu\"}\n", offset);
	} else
		n = snprintf(ack, sizeof(ack), "{\"v\":1,\"type\":\"uprobe_failed\",\"offset\":\"%llu\",\"errno\":%d}\n",
			     offset, err);
	return enqueue_control(c, ack, (size_t)n);
}

static int handle_frame(struct client *c, const char *frame)
{
	char op[16];
	if (strncmp(frame, "{\"v\":1,", 7) != 0 || str_field(frame, "op", op, sizeof(op)) != 0)
		return -1;
	if (strcmp(op, "watch_add") == 0)
		return op_watch_add(c, frame);
	if (strcmp(op, "watch_remove") == 0)
		return op_watch_remove(c, frame);
	if (strcmp(op, "fence") == 0)
		return op_fence(c, frame);
	if (strcmp(op, "uprobe_add") == 0)
		return op_uprobe_add(c, frame);
	return -1;
}

/* Read and answer every complete request line; a malformed request or EOF drops the client. */
static void on_client_readable(struct client *c)
{
	ssize_t n = recv(c->fd, c->in + c->inlen, sizeof(c->in) - 1 - c->inlen, 0);
	if (n <= 0) {
		drop_client(c);
		return;
	}
	c->inlen += (size_t)n;
	c->in[c->inlen] = 0;
	char *start = c->in;
	for (char *nl = strchr(start, '\n'); nl; nl = strchr(start, '\n')) {
		*nl = 0;
		if (handle_frame(c, start) != 0) {
			drop_client(c);
			return;
		}
		start = nl + 1;
	}
	c->inlen -= (size_t)(start - c->in);
	memmove(c->in, start, c->inlen);
	if (c->inlen >= sizeof(c->in) - 1)
		drop_client(c);
}

int main(void)
{
	const char *rt = getenv("RUNTIME_DIRECTORY");
	struct sockaddr_un addr = { .sun_family = AF_UNIX };
	if (!rt || snprintf(addr.sun_path, sizeof(addr.sun_path), "%s/sensor.sock", rt) >= (int)sizeof(addr.sun_path)) {
		fprintf(stderr, "kovo-sensor-bpf: RUNTIME_DIRECTORY unset or too long\n");
		return 1;
	}
	for (int i = 0; i < MAX_CLIENTS; i++)
		clients[i].fd = -1;
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	skel = kovo_sensor_bpf__open_and_load();
	if (!skel || kovo_sensor_bpf__attach(skel) != 0) {
		fprintf(stderr, "kovo-sensor-bpf: load/attach failed: %s\n", strerror(errno));
		return 1;
	}
	rb = ring_buffer__new(bpf_map__fd(skel->maps.events), on_event, NULL, NULL);
	int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	unlink(addr.sun_path);
	if (!rb || lfd < 0 || bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0 || listen(lfd, 16) != 0) {
		fprintf(stderr, "kovo-sensor-bpf: socket setup failed: %s\n", strerror(errno));
		return 1;
	}
	fprintf(stderr, "kovo-sensor-bpf: serving %s\n", addr.sun_path);

	while (!stopping) {
		struct pollfd fds[MAX_CLIENTS + 2];
		int idx[MAX_CLIENTS + 2];
		int nfds = 0;
		fds[nfds] = (struct pollfd){ .fd = ring_buffer__epoll_fd(rb), .events = POLLIN };
		idx[nfds++] = -2;
		fds[nfds] = (struct pollfd){ .fd = lfd, .events = POLLIN };
		idx[nfds++] = -1;
		for (int i = 0; i < MAX_CLIENTS; i++) {
			struct client *c = &clients[i];
			if (c->fd < 0)
				continue;
			/* Requests are read only while the control reserve is free, so every ack fits. */
			short ev = c->outlen + CONTROL_RESERVE_BYTES <= OUTQ_BYTES ? POLLIN : 0;
			fds[nfds] = (struct pollfd){ .fd = c->fd, .events = ev | (c->outlen > 0 ? POLLOUT : 0) };
			idx[nfds++] = i;
		}
		if (poll(fds, (nfds_t)nfds, 1000) < 0 && errno != EINTR)
			break;
		for (int i = 0; i < nfds; i++) {
			if (!fds[i].revents)
				continue;
			if (idx[i] == -2) {
				ring_buffer__consume(rb);
				continue;
			}
			if (idx[i] == -1) {
				int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
				int slot = -1;
				for (int s = 0; s < MAX_CLIENTS && slot < 0; s++)
					if (clients[s].fd < 0)
						slot = s;
				char *out = cfd >= 0 && slot >= 0 ? malloc(OUTQ_BYTES) : NULL;
				if (cfd >= 0 && !out)
					close(cfd);
				else if (cfd >= 0) {
					clients[slot].fd = cfd;
					clients[slot].out = out;
				}
				continue;
			}
			struct client *c = &clients[idx[i]];
			if (c->fd != fds[i].fd)
				continue; /* the slot was dropped (and maybe reused) earlier in this round */
			if (fds[i].revents & (POLLERR | POLLNVAL)) {
				drop_client(c);
				continue;
			}
			if ((fds[i].revents & POLLOUT) && flush_out(c) != 0) {
				drop_client(c);
				continue;
			}
			if (fds[i].revents & (POLLIN | POLLHUP))
				on_client_readable(c);
		}
		flush_lost();
		for (int i = 0; i < MAX_CLIENTS; i++) {
			struct client *c = &clients[i];
			if (c->fd >= 0)
				pay_owed_lost(c, 0); /* whatever does not fit stays owed (and precedes the next fence ack) */
			if (c->fd >= 0 && flush_out(c) != 0)
				drop_client(c);
		}
	}
	for (int i = 0; i < MAX_CLIENTS; i++)
		drop_client(&clients[i]);
	close(lfd);
	unlink(addr.sun_path);
	ring_buffer__free(rb);
	kovo_sensor_bpf__destroy(skel);
	return 0;
}
