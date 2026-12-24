# kovo-sensor-bpf

## 1. Motivating Examples

A lab app hands a filename it got from a request to a background job runner, and the runner shells out to it. No
HTTP response ever shows this. With this sensor, the probe puts a host-minted canary into a binary path that does
not exist (`/tmp/kovo-canary-<token>`). When the job runs, `execve` fails with `-ENOENT` inside the app container's
cgroup, and the host journal gets a `host_exec_observer` record carrying that canary's digest. The record shares one
`hostOrder` with the lab's SMTP and webhook sensors.

```text
BEFORE (main today): blind job exec  -> no physical record; journal shows only webhook/SMTP traffic
AFTER:               blind job exec  -> {"kind":"host_exec_observer","peer":{"kind":"host_observer"},
                                         "pathConfinement":"not_path_hook","canaryDigest":"<sha256>", ...}
                     no daemon       -> ebpfSensors: {"kind":"unavailable","reason":"bpf_daemon_absent", ...}
```

## 2. What runs where

- **Host only:** `kovo-sensor-bpf.service` holds only `CAP_BPF` + `CAP_PERFMON` (`NoNewPrivileges=yes`,
  `ProtectSystem=strict`, `PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`). Target containers keep
  `--cap-drop=ALL` / `no-new-privileges`, and their rootfs is never modified.
- **Read-only programs:** syscall tracepoints (`execve`, `execveat`), `fentry` (`security_file_open`, `tcp_v4_connect`,
  `ip4_datagram_connect`), `tp_btf/sched_process_free` (inflight GC), and an on-demand `uprobe` on a host-resolved
  `sqlite3_prepare_v2`/`_v3` entry. None of these hooks can deny or change a call. Events leave the kernel only for
  cgroup-v2 ids that a client watches.
- **File opens are inode identities:** `security_file_open` reports the kernel-resolved `(st_dev, st_ino)` of the
  regular file an open reached (symlinks, `openat2` and dirfd-relative paths already resolved; `O_PATH` excluded). The
  collector credits only inodes of the lab's host fs-sentinel files; no userspace path string is read.
- **Wire:** JSON lines on `/run/kovo-sensor-bpf/sensor.sock`. Clients `watch_add` / `watch_remove` cgroups live, ask
  for a `fence` (the daemon drains the kernel ring, then acks after every earlier event), and `uprobe_add`. The frame
  contract is in `kovo-sensor-bpf.c`, and the consumer is `src/server/runtime/lab/lab-ebpf-sensor-collector.ts`.
- **Fail closed, per cgroup:** a ring overrun (or a client queue overflow) sends a `lost` frame only to that cgroup's
  watchers. Writes never block: each client has its own queue drained on `POLLOUT`. On the Kovo side a `lost` frame
  makes the journal `truncated`, so absence is never reported as `silent`.

Build: `make` on a host that has clang, bpftool, libbpf and kernel BTF. This tree is not compiled by the repo's CI.
