/**
 * Compose-lab boot physical ceilings (wire, memory, disk). Re-exported from `src/server/run-safety-budgets.ts`.
 *
 * Every value is a physical OOM/DoS bound, never a work-count cap. Consumers must emit truncation / clamping
 * telemetry when a ceiling bounds data or clamps a request (requested value, applied ceiling, field name) and fail
 * closed instead of silently slicing.
 */

const KIB = 1024
const MIB = 1024 * KIB
const GIB = 1024 * MIB

// ---- boot spec intake ----
/** Raw lab boot spec size, checked server-side before the `src/shared` Zod parse (oversize fails closed unparsed). */
// kovo-cap: physical:LAB_BOOT_SPEC (pre-parse request body bound)
export const LAB_BOOT_SPEC_MAX_BYTES = 256 * KIB

// ---- image cache ----
/** On-disk ceiling for `dev.kovo.cache=1` labelled images; past it the cache GC evicts least-recently-used images. */
// kovo-cap: physical:LAB_CACHE_DISK (image cache GC ceiling)
export const LAB_CACHE_MAX_BYTES = 40 * GIB

// ---- per-container resource clamp ceilings (requests above these clamp down, with clamping telemetry) ----
/** Container `--memory` / `--memory-swap` ceiling. */
// kovo-cap: physical:LAB_CONTAINER_MEMORY (cgroup memory ceiling)
export const MAX_LAB_CONTAINER_MEMORY_BYTES = 8 * GIB
/** Container `--pids-limit` ceiling (fork-bomb bound). */
// kovo-cap: physical:LAB_CONTAINER_PIDS (cgroup pids ceiling)
export const MAX_LAB_CONTAINER_PIDS = 4_096
/** Container CPU ceiling in Docker `NanoCpus` (1e9 = one CPU). */
// kovo-cap: physical:LAB_CONTAINER_CPU (cgroup cpu quota ceiling)
export const MAX_LAB_CONTAINER_NANO_CPUS = 4_000_000_000

// ---- the lab copy gate (`runtime/lab-copy-gate/`), the helper that makes private copies of a lab ----
/**
 * Memory and swap together of the gate's own container, and the size of its Node heap: past it the engine ends the gate alone, and
 * the computer does not slow down. Signed off by the product lead on 2026-12-31. The most measured was 276 MiB, about the same for
 * databases of 0.07 to 139 MB. What reaches it is one very large value, or a read of very many rows. A value is held about twice
 * while rows are counted: 200 MiB in one value still fit, 216 did not. No row is held while a copy is read.
 * About 31 MiB of it are the program that sees how the gate ends (`lab-copy-gate/watch.ts`).
 * `packages/cli/assets/docker-compose-copies.yml` sets it; a test
 * keeps the two equal.
 */
// kovo-cap: physical:LAB_COPY_GATE_MEMORY (cgroup memory ceiling; the run's report says when it was met)
export const LAB_COPY_GATE_MEMORY_BYTES = 512 * MIB

// ---- warm fork standby pool (`resolveLabForkStandbyDepth`; per-host, unlike the per-container ceiling above) ----
/**
 * Share of the host's available memory (`MemAvailable`) one run's idle standby forks may hold together. The other share
 * stays with checked-out forks, the live target and the worker sandboxes. Live host memory, never a cgroup ceiling.
 */
// kovo-cap: physical:LAB_FORK_STANDBY_POOL_MEMORY (host RAM share held by idle warm forks)
export const LAB_FORK_STANDBY_HOST_MEMORY_SHARE = 0.5

// ---- loopback binds refused as `EADDRINUSE` (`boundary/transport/loopback-bind-fault.ts`) ----
/**
 * Base waits (ms, jittered) before each re-bind of a host loopback forwarder or canary listener. A host whose ephemeral
 * ports stay exhausted (or a requested canary port still held) past the last one ends the bind with its raw fields.
 */
// kovo-cap: physical:LAB_LOOPBACK_BIND_RETRY_BACKOFF (host ephemeral-port exhaustion; the last refusal rejects)
export const LAB_LOOPBACK_BIND_RETRY_BACKOFF_MS: readonly number[] = [25, 100, 400]
/**
 * Base waits (ms, jittered) before each re-issue of a fork checkout such a bind ended. Longer than the bind's own: each
 * re-issue launches a whole fork, and the ports it lacked are held by other work that has to end first.
 */
// kovo-cap: physical:FORK_CHECKOUT_BIND_RETRY_BACKOFF (each re-issue boots a fork; the last failure fails closed)
export const FORK_CHECKOUT_BIND_RETRY_BACKOFF_MS: readonly number[] = [500, 2_000]

// ---- opaque sibling freeze (`runtime/lab/lab-fork-opaque-sibling.ts`, `runtime/sandbox/container-supervisor-artifact-helpers.ts`) ----
/**
 * Wall clock for resuming one live container after a freeze, retries included (also bounds the `pause` itself). Never cut
 * short by a caller's abort; past it the container stays claimed as paused and the next recovery pass resumes it.
 */
// kovo-cap: physical:LAB_S0_UNPAUSE (engine call wall clock; the claim is retained, never dropped)
export const LAB_S0_UNPAUSE_TIMEOUT_MS = 10_000

// ---- lab DB plant reads (`runtime/lab/db-plant-reads.ts`: a batch splits losslessly across consecutive engine reads) ----
/**
 * Branches of one `UNION ALL` read: SQLite's default `SQLITE_MAX_COMPOUND_SELECT` (a 501-term compound SELECT is
 * rejected); the one ceiling holds on every engine so the split is engine-independent.
 */
// kovo-cap: physical:DB_PLANT_READ_COMPOUND (SQLite compound-SELECT term limit)
export const DB_PLANT_READ_MAX_COMPOUND_TERMS = 500
/**
 * SQL bytes of one read: the statement is ONE argv string of the in-container client (`psql --command=`,
 * `mysql --execute=`, `sqlite3` positional) and Linux `execve` rejects any single string over `MAX_ARG_STRLEN`
 * (128 KiB including its NUL); 1 KiB of headroom covers the client flag prefix.
 */
// kovo-cap: physical:DB_PLANT_READ_ARGV (Linux MAX_ARG_STRLEN per argv string)
export const DB_PLANT_READ_SQL_MAX_BYTES = 127 * KIB

// ---- lab seeding needs (`runtime/lab/seed-symbolic-recorder.ts`) ----
/**
 * Byte ceiling on a `declare_need` excerpt. The excerpt is resent to the model every turn and written to
 * `SEEDING_NEEDS.md`. A longer line (minified bundle, single-line JSON) is clipped and the truncation is stated.
 */
// kovo-cap: physical:SEED_NEED_EXCERPT_MAX_BYTES (per-turn context + SEEDING_NEEDS.md size bound)
export const SEED_NEED_EXCERPT_MAX_BYTES = 1_024

// ---- lab exit diagnostics (`runtime/lab/lab-runner-base.ts`: boot-failure container excerpts) ----
/** Physical bound on the container-state excerpt folded into a boot failure (healthcheck output can be large). */
// kovo-cap: physical:LAB_EXIT_DIAGNOSTIC (boot-failure message size bound)
export const LAB_EXIT_DIAGNOSTIC_BYTES = 4_096
/** Wall-clock bound on each post-failure `docker inspect` / `docker logs` (the boot signal may already be spent). */
// kovo-cap: physical:LAB_EXIT_INSPECT (post-failure engine call wall clock)
export const LAB_EXIT_INSPECT_TIMEOUT_MS = 5_000
/** Bound on the exit-log excerpt folded into a boot failure: newest bytes kept, newline-aligned, cut stated. */
// kovo-cap: physical:LAB_EXIT_LOG (boot-failure message size bound)
export const LAB_EXIT_LOG_BYTES = 4_096

// ---- lab sign-in providers (`runtime/lab/lab-idp.ts`, `runtime/lab/lab-ext-service.ts`) ----
/** `expires_in` of every token a lab sign-in provider issues; the app under test refreshes past it. */
// kovo-cap: physical:LAB_IDP_TOKEN_LIFETIME (OAuth 2.0 token wire field)
export const LAB_IDP_TOKEN_LIFETIME_SEC = 3600

// ---- target server / SQL log reads (`runtime/lab/target-log-reader.ts`) ----
/** Engine output bytes kept per log read (tail-keep ring: the newest bytes survive, the head cut is newline-aligned). */
// kovo-cap: physical:TARGET_LOG_SPILL_BYTES (host memory bound per engine log read)
export const TARGET_LOG_READ_MAX_BYTES = 131_072
/** Newest lines a read asks the engine for by default: an RFC 3339 nanosecond
 * stamp, its separator and the newline take 32 bytes of every line, so no more ever fit. */
// kovo-cap: physical:TARGET_LOG_READ_LINES (derived from TARGET_LOG_READ_MAX_BYTES; never drops a line that fits)
export const TARGET_LOG_READ_MAX_LINES = TARGET_LOG_READ_MAX_BYTES / 32
/** Wall clock of one engine log / SQL-log exec; past it the read is the typed `read_timeout`. */
// kovo-cap: physical:TARGET_LOG_READ_TIMEOUT (engine exec wall clock)
export const TARGET_LOG_READ_TIMEOUT_MS = 5_000
/** Rows of one `mysql.general_log` read (newest first, reversed host-side); the read reports `truncated` at it. */
// kovo-cap: physical:TARGET_SQL_LOG_ROWS (in-container client output bound)
export const TARGET_SQL_LOG_MAX_ROWS = 200

// ---- VM guest control protocol and witness (`runtime/lab/vm/vm-guest-agent.ts`, `runtime/lab/vm/vm-guest-witness-agent.ts`) ----
/** Size of a guest's witness tmpfs: a clone's drops are RAM of its own, and this bounds them. */
// kovo-cap: physical:VM_GUEST_WITNESS_BYTES (guest RAM bound; a full one reads as `truncated`)
export const VM_GUEST_WITNESS_BYTES = 4 * 1024 * KIB
/** Inodes of that tmpfs. */
// kovo-cap: physical:VM_GUEST_WITNESS_INODES (guest RAM bound; a full one reads as `truncated`)
export const VM_GUEST_WITNESS_INODES = 256
/** Drops and requests one armed directory holds; the next one latches `entry_ceiling` for good. */
// kovo-cap: physical:VM_GUEST_WITNESS_ENTRIES (half the inodes, so it is reached before a drop fails for want of one)
export const VM_GUEST_WITNESS_MAX_ENTRIES = VM_GUEST_WITNESS_INODES / 2
/** One frame from a guest: a whole witness at JSON's worst (`\u0001` for one byte), and what surrounds it. */
// kovo-cap: physical:VM_GUEST_FRAME (host memory bound per reply; a longer one is refused unread)
export const VM_GUEST_FRAME_MAX_BYTES = 6 * VM_GUEST_WITNESS_BYTES + 64 * KIB
/** One frame to a guest, whose length is read before its MAC can be. */
// kovo-cap: physical:VM_GUEST_REQUEST (guest memory bound per unauthenticated dial)
export const VM_GUEST_REQUEST_MAX_BYTES = 64 * KIB
/** How long either end of a guest control connection waits for the next byte. */
// kovo-cap: physical:VM_GUEST_IO_TIMEOUT (a silent peer holds a socket and a thread no longer)
export const VM_GUEST_IO_TIMEOUT_MS = 60_000
