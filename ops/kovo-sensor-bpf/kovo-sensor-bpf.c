// SPDX-License-Identifier: GPL-2.0
/*
 * kovo-sensor-bpf daemon: loads the read-only CO-RE observer, then serves JSON-lines frames on an AF_UNIX socket
 * (`$RUNTIME_DIRECTORY/sensor.sock`, group-restricted by the systemd unit). Wire contract (consumed by
 * `src/server/runtime/lab/lab-ebpf-sensor-collector.ts`):
 *
 *   client -> daemon  {"v":1,"op":"subscribe","cgroupIds":["<u64>",...]}
 *   daemon -> client  {"v":1,"type":"subscribed","cgroupIds":[...]}   (exactly the requested set)
 *                     {"v":1,"type":"execve","cgroupId":"..","filename":"<b64>","argv":["<b64>"],"ret":-2,"truncated":false}
 *                     {"v":1,"type":"openat","cgroupId":"..","path":"<b64>","flags":0,"ret":3,"truncated":false}
 *                     {"v":1,"type":"connect4","cgroupId":"..","proto":"tcp","daddr":"169.254.169.254","dport":80}
 *                     {"v":1,"type":"lost","count":N}                 (kernel ring overrun, sent to every client)
 *
 * A client only receives events of its own subscribed cgroups. A client that cannot keep up is disconnected (its
 * collector then fails closed) rather than silently skipped.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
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

struct client {
	int fd;
	int subscribed;
	int nsubs;
	__u64 subs[MAX_SUBS];
	char in[4096];
	size_t inlen;
};

static struct client clients[MAX_CLIENTS];
static struct kovo_sensor_bpf *skel;
static volatile sig_atomic_t stopping;

static void on_signal(int sig) { (void)sig; stopping = 1; }

static void drop_client(struct client *c)
{
	for (int i = 0; i < c->nsubs; i++) {
		__u64 id = c->subs[i];
		__u32 refs = 0;
		if (bpf_map_lookup_elem(bpf_map__fd(skel->maps.watched_cgroups), &id, &refs) == 0) {
			if (refs <= 1)
				bpf_map_delete_elem(bpf_map__fd(skel->maps.watched_cgroups), &id);
			else {
				refs--;
				bpf_map_update_elem(bpf_map__fd(skel->maps.watched_cgroups), &id, &refs, BPF_ANY);
			}
		}
	}
	close(c->fd);
	memset(c, 0, sizeof(*c));
	c->fd = -1;
}

/* Blocking full write; a peer that stalls is dropped by the caller on failure. */
static int send_all(struct client *c, const char *buf, size_t len)
{
	while (len > 0) {
		ssize_t n = send(c->fd, buf, len, MSG_NOSIGNAL | MSG_DONTWAIT);
		if (n < 0)
			return -1;
		buf += n;
		len -= (size_t)n;
	}
	return 0;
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

static void broadcast(__u64 cgroup_id, const char *line, size_t len)
{
	for (int i = 0; i < MAX_CLIENTS; i++) {
		struct client *c = &clients[i];
		if (c->fd < 0 || !c->subscribed)
			continue;
		int mine = cgroup_id == 0;
		for (int s = 0; s < c->nsubs && !mine; s++)
			mine = c->subs[s] == cgroup_id;
		if (mine && send_all(c, line, len) != 0)
			drop_client(c);
	}
}

static int on_event(void *ctx, void *data, size_t size)
{
	(void)ctx;
	if (size < sizeof(struct ksb_event))
		return 0;
	const struct ksb_event *ev = data;
	static char line[16384];
	char enc[KSB_PATH_BYTES * 2];
	int n = 0;
	switch (ev->type) {
	case KSB_EXECVE:
		b64_str(enc, ev->path, sizeof(ev->path));
		n = snprintf(line, sizeof(line), "{\"v\":1,\"type\":\"execve\",\"cgroupId\":\"%llu\",\"filename\":\"%s\",\"argv\":[",
			     (unsigned long long)ev->cgroup_id, enc);
		for (__u32 i = 0; i < ev->argc && i < KSB_MAX_ARGS; i++) {
			b64_str(enc, ev->argv[i], sizeof(ev->argv[i]));
			n += snprintf(line + n, sizeof(line) - n, "%s\"%s\"", i ? "," : "", enc);
		}
		n += snprintf(line + n, sizeof(line) - n, "],\"ret\":%lld,\"truncated\":%s}\n", (long long)ev->ret,
			      ev->truncated ? "true" : "false");
		break;
	case KSB_OPENAT:
		b64_str(enc, ev->path, sizeof(ev->path));
		n = snprintf(line, sizeof(line),
			     "{\"v\":1,\"type\":\"openat\",\"cgroupId\":\"%llu\",\"path\":\"%s\",\"flags\":%u,\"ret\":%lld,\"truncated\":%s}\n",
			     (unsigned long long)ev->cgroup_id, enc, ev->flags, (long long)ev->ret,
			     ev->truncated ? "true" : "false");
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
		broadcast(ev->cgroup_id, line, (size_t)n);
	return 0;
}

/* Sum and reset the per-CPU lost counter; every client gets a `lost` frame (its collector fails closed). */
static void flush_lost(void)
{
	int ncpu = libbpf_num_possible_cpus();
	__u64 vals[ncpu > 0 ? ncpu : 1];
	__u32 zero = 0;
	if (ncpu <= 0 || bpf_map_lookup_elem(bpf_map__fd(skel->maps.lost), &zero, vals) != 0)
		return;
	__u64 total = 0;
	for (int i = 0; i < ncpu; i++)
		total += vals[i];
	if (total == 0)
		return;
	memset(vals, 0, sizeof(vals));
	bpf_map_update_elem(bpf_map__fd(skel->maps.lost), &zero, vals, BPF_ANY);
	char line[96];
	int n = snprintf(line, sizeof(line), "{\"v\":1,\"type\":\"lost\",\"count\":%llu}\n", (unsigned long long)total);
	broadcast(0, line, (size_t)n);
}

/* Parse the one subscribe frame; refuse anything else by closing the client. */
static int subscribe(struct client *c, char *frame)
{
	char *p = strstr(frame, "\"op\":\"subscribe\"") ? strstr(frame, "\"cgroupIds\":[") : NULL;
	if (!p)
		return -1;
	p += strlen("\"cgroupIds\":[");
	char ack[MAX_SUBS * 24 + 64];
	int n = snprintf(ack, sizeof(ack), "{\"v\":1,\"type\":\"subscribed\",\"cgroupIds\":[");
	while (*p == '"') {
		char *end = NULL;
		errno = 0;
		unsigned long long id = strtoull(p + 1, &end, 10);
		if (errno || end == p + 1 || *end != '"' || c->nsubs >= MAX_SUBS)
			return -1;
		__u32 refs = 0;
		bpf_map_lookup_elem(bpf_map__fd(skel->maps.watched_cgroups), &id, &refs);
		refs++;
		if (bpf_map_update_elem(bpf_map__fd(skel->maps.watched_cgroups), &id, &refs, BPF_ANY) != 0)
			return -1;
		c->subs[c->nsubs++] = id;
		n += snprintf(ack + n, sizeof(ack) - n, "%s\"%llu\"", c->nsubs > 1 ? "," : "", id);
		p = end + 1;
		if (*p == ',')
			p++;
	}
	if (*p != ']')
		return -1;
	n += snprintf(ack + n, sizeof(ack) - n, "]}\n");
	c->subscribed = 1;
	return send_all(c, ack, (size_t)n);
}

static void on_client_readable(struct client *c)
{
	ssize_t n = recv(c->fd, c->in + c->inlen, sizeof(c->in) - 1 - c->inlen, 0);
	if (n <= 0 || c->subscribed) {
		drop_client(c); /* EOF, error, or a second frame after subscribe */
		return;
	}
	c->inlen += (size_t)n;
	c->in[c->inlen] = 0;
	char *nl = strchr(c->in, '\n');
	if (!nl) {
		if (c->inlen >= sizeof(c->in) - 1)
			drop_client(c);
		return;
	}
	*nl = 0;
	if (subscribe(c, c->in) != 0)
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
	struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(skel->maps.events), on_event, NULL, NULL);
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
		for (int i = 0; i < MAX_CLIENTS; i++)
			if (clients[i].fd >= 0) {
				fds[nfds] = (struct pollfd){ .fd = clients[i].fd, .events = POLLIN };
				idx[nfds++] = i;
			}
		if (poll(fds, (nfds_t)nfds, 1000) < 0 && errno != EINTR)
			break;
		for (int i = 0; i < nfds; i++) {
			if (!fds[i].revents)
				continue;
			if (idx[i] == -2)
				ring_buffer__consume(rb);
			else if (idx[i] == -1) {
				int cfd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
				int slot = -1;
				for (int s = 0; s < MAX_CLIENTS && slot < 0; s++)
					if (clients[s].fd < 0)
						slot = s;
				if (cfd >= 0 && slot < 0)
					close(cfd);
				else if (cfd >= 0)
					clients[slot].fd = cfd;
			} else
				on_client_readable(&clients[idx[i]]);
		}
		flush_lost();
	}
	for (int i = 0; i < MAX_CLIENTS; i++)
		if (clients[i].fd >= 0)
			drop_client(&clients[i]);
	close(lfd);
	unlink(addr.sun_path);
	ring_buffer__free(rb);
	kovo_sensor_bpf__destroy(skel);
	return 0;
}
