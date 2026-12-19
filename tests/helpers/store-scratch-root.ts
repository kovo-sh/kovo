/**
 * Scratch root for in-process test harnesses' throwaway Stores (each removed by its harness's `dispose()`): RAM-backed
 * `/dev/shm` when the host has one. The production Store fsyncs every artifact write and SQLite checkpoint; on a
 * disk-backed TMPDIR those synchronous syncs block the harness's one JS thread for seconds under gate-wide disk
 * contention, so wall time tracks the host's disk queue instead of the test's own work:
 *   - coding-prove-soundness, 9 cells at load ~100: 8 s on tmpfs vs 55-99 s on disk (`seam-scan-runtime.ts`);
 *   - a quirk-matrix query-oob part, 20 interleaved runs at load ~65: median 11.4 s wall (1.0 s blocked) on tmpfs vs
 *     20.3 s (8.2 s blocked in sync I/O) on disk, the gate's >55 s per-file timeout flake (`quirk-kit/seam-pool.ts`).
 * Neither harness's scratch (~6-25 MB) ever needs durability.
 */
import { existsSync } from 'node:fs'
import { tmpdir } from 'node:os'

export const STORE_SCRATCH_ROOT = existsSync('/dev/shm') ? '/dev/shm' : tmpdir()
