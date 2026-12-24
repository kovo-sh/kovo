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

// ---- target server / SQL log reads (`runtime/lab/target-log-reader.ts`) ----
/** Inline bytes of one sanitized log read returned to the model context; the rest spills (`spillBytes`). */
// kovo-cap: physical:TARGET_LOG_INLINE_BYTES (per-turn model context bound)
export const TARGET_LOG_INLINE_MAX_BYTES = 4_096
/** Inline lines of one sanitized log read (newest kept); the read reports `truncated` past it. */
// kovo-cap: physical:TARGET_LOG_INLINE_LINES (per-turn model context bound)
export const TARGET_LOG_INLINE_MAX_LINES = 40
/** Engine output bytes kept per log read (tail-keep ring: the newest bytes survive, the head cut is newline-aligned). */
// kovo-cap: physical:TARGET_LOG_SPILL_BYTES (host memory bound per engine log read)
export const TARGET_LOG_SPILL_MAX_BYTES = 131_072
/** Wall clock of one engine log / SQL-log exec; past it the read is the typed `read_timeout`. */
// kovo-cap: physical:TARGET_LOG_READ_TIMEOUT (engine exec wall clock)
export const TARGET_LOG_READ_TIMEOUT_MS = 5_000
/** Rows of one `mysql.general_log` read (newest first, reversed host-side); the read reports `truncated` at it. */
// kovo-cap: physical:TARGET_SQL_LOG_ROWS (in-container client output bound)
export const TARGET_SQL_LOG_MAX_ROWS = 200

// ---- DJ-DBDIFF lab DB row snapshots (`runtime/lab/db-row-snapshot.ts`: a breach is a typed `truncated` capture) ----
/**
 * Rows of one sealed WHOLE-SCOPE read (`captureDbScopeSnapshot`: every row of every keyed table) and of one grant
 * closure (`grantClosureOf`): signed snapshots of every row ride each sealed causal request and its KIS capsule, so past
 * it the read is `truncated` (`row_ceiling`), never a partial `complete`. A keyed capture is never bounded by it.
 */
// kovo-cap: physical:DB_ROW_SNAPSHOT_ROWS (sealed causal request / KIS capsule size bound)
export const DB_ROW_SNAPSHOT_MAX_ROWS = 512
/** Catalog columns of one snapshotted row; a wider table is a `truncated` capture (`cell_ceiling`), never cut. */
// kovo-cap: physical:DB_ROW_SNAPSHOT_CELLS (sealed causal request / KIS capsule size bound)
export const DB_ROW_SNAPSHOT_MAX_CELLS_PER_ROW = 256

// ---- lab universe warm fork pool (`runtime/lab/lab-universe-pool.ts`) ----
/**
 * Idle standby forks one run's DB universe keeps pre-minted from its frozen baseline `S_0`: each is a full copy of
 * the DB on the lab DB container's disk / tmpfs, so this bounds the idle copies held per run (checked-out forks are
 * never capped; each one is dropped by its own lease teardown).
 */
// kovo-cap: physical:LAB_UNIVERSE_STANDBY (idle per-run fork disk footprint bound)
export const LAB_UNIVERSE_WARM_STANDBY_FORKS = 2
