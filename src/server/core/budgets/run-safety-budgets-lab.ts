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

// ---- stdio mux (lab relay <-> host framed stdio channel); invariant: MAX_FRAME < WINDOW < TOTAL_BUFFER ----
/** One mux frame payload; a larger frame fails the channel closed (never split or sliced silently). */
// kovo-cap: physical:LAB_STDIO_MUX_FRAME (per-frame decode buffer)
export const LAB_STDIO_MUX_MAX_FRAME_BYTES = 64 * KIB
/** Per-stream flow-control window: unacknowledged bytes in flight before the sender pauses for credit. */
// kovo-cap: physical:LAB_STDIO_MUX_WINDOW (per-stream backpressure credit)
export const LAB_STDIO_MUX_WINDOW_BYTES = 1 * MIB
/**
 * Sum of buffered bytes across all mux streams. Bounds mux backpressure (writers block past it) and sizes the relay
 * container's `--memory` limit, so a stalled reader can never grow the relay past its cgroup.
 */
// kovo-cap: physical:LAB_STDIO_MUX_TOTAL_BUFFER (whole-mux buffer; relay --memory sizing)
export const LAB_STDIO_MUX_TOTAL_BUFFER_BYTES = 16 * MIB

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
