/**
 * C39-W2-A1 `kovo scan --resume-run <runId>`: the OPEN obligations a prior run (same `--output-dir` data dir) saved in
 * its latest `reports.body.coverageSummary.openFrontierSnapshot` are loaded fail-fast BEFORE anything boots, then
 * hydrated into the NEW run's durable frontier before `Execution` opens its session — the coding-swarm seam bridge
 * re-owes them on its `rt.coverage` ledger, and settled work is never re-probed.
 */
import {
  hydrateResumeRunFrontier,
  loadResumeRunOpenFrontier,
} from '../../src/server/engine/live-bootstrap.ts'
import type { Store } from '../../src/server/store.ts'
import { FrontierStore } from '../../src/server/storage/repos/frontier-store.ts'
import type { RunCoverageOpenObligation } from '../../src/shared/coverage-summary.ts'

export interface CliResumeRun {
  readonly priorRunId: string
  readonly snapshot: readonly RunCoverageOpenObligation[]
}

/** Load the prior run's saved open frontier; throws on an unknown run or a run without a persisted summary. */
export function loadCliResumeRun(
  storage: Pick<Store, 'db' | 'run'>,
  priorRunId: string,
): CliResumeRun {
  storage.run(priorRunId) // unknown run id -> throws (wrong --output-dir / typo), never a silent fresh scan
  const prior = loadResumeRunOpenFrontier(storage, priorRunId)
  if (prior.kind === 'invalid') {
    throw new Error(
      `--resume-run ${priorRunId}: the run's persisted coverage summary is corrupt (${prior.violation}).`,
    )
  }
  if (prior.kind === 'absent') {
    throw new Error(
      `--resume-run ${priorRunId}: the run has no persisted coverage summary (no report yet, or a pre-C39 report).`,
    )
  }
  return { priorRunId, snapshot: prior.snapshot }
}

/** Hydrate the loaded snapshot into `runId`'s durable frontier (rows already present are never overwritten). */
export function hydrateCliResumeRun(
  storage: Pick<Store, 'client' | 'event'>,
  runId: string,
  resume: CliResumeRun,
): { readonly hydrated: number; readonly alreadyPresent: number } {
  const frontier = new FrontierStore({ db: storage.client, runId })
  let result: { readonly hydrated: number; readonly alreadyPresent: number }
  try {
    result = hydrateResumeRunFrontier(frontier, resume.snapshot)
  } finally {
    frontier.close()
  }
  storage.event(
    runId,
    'seam.frontier.resumed',
    "Resumed run hydrated a prior run's saved open obligations.",
    {
      priorRunId: resume.priorRunId,
      ...result,
    },
  )
  return result
}
