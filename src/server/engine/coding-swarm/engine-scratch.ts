/**
 * The engine's host scratch root for one run: every workspace-less session's private dir (`<root>/<workerId>`) beside
 * the ONE run-shared plane they all read and write (`<root>/shared`). Under the run's persistent scratch dir it is kept
 * whole; without one it is a temp dir whose release keeps only the plane's `route-coverage.json` (the path the Root's
 * `route_coverage` footer names), so the run's coverage totals outlive the engine.
 */
import { existsSync } from 'node:fs'
import { mkdtemp, readdir, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { ensureRunScratchRoot } from '../../core/scratch/run-scratch-root.ts'
import { ROUTE_COVERAGE_FILE } from './root-finish-telemetry.ts'
import { hostOnlyPlaneOf, type RunSharedPlane } from './run-artifacts.ts'

export interface EngineScratch {
  readonly root: string
  /** The plane of every session without a workspace (a workspace mounts its own run plane). */
  readonly hostPlane: RunSharedPlane
  /** Once every session has settled: drop a temp root, keeping its `route-coverage.json`. */
  release(): Promise<void>
}

/** Remove everything under the temp `root` but the plane's coverage spill (the whole root when none was written). */
async function releaseTempRoot(root: string, plane: RunSharedPlane): Promise<void> {
  const kept = join(plane.hostDir, ROUTE_COVERAGE_FILE)
  if (!existsSync(kept)) return rm(root, { recursive: true, force: true })
  for (const dir of [root, plane.hostDir])
    for (const name of await readdir(dir)) {
      const path = join(dir, name)
      if (path !== plane.hostDir && path !== kept) await rm(path, { recursive: true, force: true })
    }
}

/** A fresh engine scratch root under `runScratchDir`, or a temp one when the run has none. */
export async function openEngineScratch(
  engineId: string,
  runScratchDir: string | null,
): Promise<EngineScratch> {
  const parent = runScratchDir === null ? tmpdir() : ensureRunScratchRoot(runScratchDir)
  const root = await mkdtemp(join(parent, `${engineId}-`))
  const hostPlane = hostOnlyPlaneOf(root)
  return {
    root,
    hostPlane,
    release: async () => {
      if (runScratchDir === null) await releaseTempRoot(root, hostPlane)
    },
  }
}
