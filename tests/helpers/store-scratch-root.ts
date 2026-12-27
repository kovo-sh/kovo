/**
 * Scratch dirs for in-process test harnesses' throwaway Stores (each removed by its harness's `dispose()`), always
 * RAM-backed when the host allows. The production Store fsyncs every artifact write and SQLite checkpoint; on a
 * disk-backed TMPDIR those synchronous syncs block the harness's one JS thread for seconds under gate-wide disk
 * contention, so wall time tracks the host's disk queue instead of the test's own work:
 *   - coding-prove-soundness, 9 cells at load ~100: 8 s on tmpfs vs 55-99 s on disk (`seam-scan-runtime.ts`);
 *   - a quirk-matrix query-oob part, 20 interleaved runs at load ~65: median 11.4 s wall (1.0 s blocked) on tmpfs vs
 *     20.3 s (8.2 s blocked in sync I/O) on disk, the gate's >55 s per-file timeout flake (`quirk-kit/seam-pool.ts`).
 * Neither harness's scratch (~6-25 MB) ever needs durability.
 *
 * A killed test never disposes. Under the runners TMPDIR is the per-file sandbox on tmpfs `/tmp`, and the runner
 * removes it. With TMPDIR on disk (a direct `node --test`) the dir goes to `/dev/shm` under a name that records its
 * owner, so a later runner's sweep removes it (`scripts/lib/dead-shm-dirs.mts`).
 */
import { existsSync, mkdtempSync, statfsSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { ownedDirPrefix } from '../../src/server/runtime/sandbox/owned-shm-dir.ts'

/** `statfs` type of a tmpfs (`TMPFS_MAGIC`). */
const TMPFS_MAGIC = 0x01021994

/** A fresh dir named `<prefix>…` (`prefix` starts with `kovo-` and ends in `-`). The caller removes it. */
export function storeScratchDir(prefix: `kovo-${string}-`): string {
  // Read per call: a warm runner process changes TMPDIR for each test file.
  const tmp = tmpdir()
  if (statfsSync(tmp).type !== TMPFS_MAGIC && existsSync('/dev/shm'))
    return mkdtempSync(ownedDirPrefix(join('/dev/shm', prefix)))
  return mkdtempSync(join(tmp, prefix))
}
