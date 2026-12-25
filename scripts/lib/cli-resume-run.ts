/**
 * C39-W2-A1 `kovo scan --resume-run <runId>`: the surface checkpoint a prior run (same `--output-dir` data dir) saved is
 * loaded fail-fast BEFORE anything boots, then copied from that run's `FrontierStore` into the NEW run's before
 * `Execution` opens its session: the coding-swarm seam bridge restores its `rt.surfaceLedger` from it.
 */
import {
  copySurfaceCheckpoint,
  readSurfaceCheckpoint,
} from '../../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import type { Store } from '../../src/server/store.ts'

export interface CliResumeRun {
  readonly priorRunId: string
  /** Operations the prior run's checkpoint holds. */
  readonly operations: number
}

/** Check the prior run's saved checkpoint; throws on an unknown run, or one without a readable checkpoint. */
export function loadCliResumeRun(
  storage: Pick<Store, 'client' | 'run'>,
  priorRunId: string,
): CliResumeRun {
  storage.run(priorRunId) // unknown run id -> throws (wrong --output-dir / typo), never a silent fresh scan
  const prior = readSurfaceCheckpoint({ db: storage.client, runId: priorRunId })
  if (prior.kind === 'invalid')
    throw new Error(
      `--resume-run ${priorRunId}: the run's saved surface checkpoint is corrupt (${prior.reason}).`,
    )
  if (prior.kind === 'absent')
    throw new Error(
      `--resume-run ${priorRunId}: the run saved no surface checkpoint (it never closed a scan session, or it predates them).`,
    )
  return { priorRunId, operations: prior.surface.operations.length }
}

/** Copy the prior run's checkpoint into `runId`'s store (one already there is kept: `copied: false`). */
export function hydrateCliResumeRun(
  storage: Pick<Store, 'client' | 'event'>,
  runId: string,
  { priorRunId, operations }: CliResumeRun,
): { readonly operations: number; readonly copied: boolean } {
  const db = storage.client
  const out = copySurfaceCheckpoint({ db, runId: priorRunId }, { db, runId })
  if (out.kind === 'absent' || out.kind === 'invalid')
    throw new Error(`--resume-run ${priorRunId}: its surface checkpoint is gone (${out.kind}).`)
  const result = { operations, copied: out.kind === 'loaded' }
  storage.event(
    runId,
    'seam.frontier.resumed',
    "Resumed run copied a prior run's surface checkpoint.",
    { priorRunId, ...result },
  )
  return result
}
