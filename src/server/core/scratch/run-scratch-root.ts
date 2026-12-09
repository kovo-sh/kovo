/**
 * The ONE run-keyed `/kovo-scratch` custody root: `<parent>/<runId>`, where the parent is resolved DooD-aware by
 * `runtime/sandbox/worker-backend-mounts.ts` (`resolveRunScratchRoot`): `<dataDir>/scratch`, or
 * `<KOVO_CONTAINER_SCRATCH_DIR>/runs` when sibling-container scratch translation is configured (Compose).
 *
 * Producers (the coding swarm's sticky workspaces and host-only worker scratch) write under it; the operator run-file
 * viewer (`app/rpc/run-fs-jail.ts`) reads it; the orphan sweep (`storage-maintenance-orphans.ts`) retains it for as
 * long as the run row is retained and reclaims it once the run is purged. Nothing else deletes it, so a lane exiting
 * normally leaves its scratch inspectable.
 */
import { chmodSync, lstatSync, mkdirSync, realpathSync } from 'node:fs'
import { join } from 'node:path'
import { parseRunId } from '../ids/custody-ids.ts'

/** Run-root directory name under the data dir (shared with the run-file viewer's `scratch` root). */
export const RUN_SCRATCH_DIRNAME = 'scratch'
/** Traversable by the worker UID / shared group; per-worker subdirs keep their own private modes. */
const RUN_SCRATCH_ROOT_MODE = 0o755

/** `<parentDir>/<runId>`, or `null` when `runId` is not a custody token (never a path fragment). */
export function runScratchRootIn(parentDir: string, runId: string): string | null {
  const parsed = parseRunId(runId)
  return parsed === null ? null : join(parentDir, parsed)
}

/** Create (or reuse) the run scratch root as a plain `0o755` directory; a symlinked / non-dir root fails closed. */
export function ensureRunScratchRoot(path: string): string {
  mkdirSync(path, { recursive: true, mode: RUN_SCRATCH_ROOT_MODE })
  const stat = lstatSync(path)
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new Error('Run scratch root is not a plain directory.')
  }
  if ((stat.mode & 0o777) !== RUN_SCRATCH_ROOT_MODE) chmodSync(path, RUN_SCRATCH_ROOT_MODE)
  return realpathSync(path)
}
