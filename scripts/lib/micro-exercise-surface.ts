/**
 * What a micro-exercise cell's own surface ledger says of its run: the effects the host sealed for the Tier 2 review, and the
 * loop metrics. Read off the checkpoint the engine left (`RunCellResult.coverageSnapshot`), so both are host facts.
 */
import type { RunCellResult } from '../../src/server/app/run-cell.ts'
import { RunSurfaceLedger } from '../../src/server/core/coverage/run-surface-ledger.ts'
import { claimNamesOf } from '../../src/server/core/coverage/surface-ledger-types.ts'
import {
  sealsAccess,
  sealsDisclosure,
} from '../../src/server/engine/coding-swarm/access-settlement.ts'
import type { SiblingPersona } from '../../src/server/engine/coding-swarm/method-sibling-frontier.ts'
import { RunSurfaceAdapter } from '../../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  type RestorableSurface,
} from '../../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { isSwarmNonAuthzOracle } from '../../src/server/engine/coding-swarm/swarm-floor.ts'
import type { MicroTwinResult } from '../run-micro-exercises.ts'
import { loopMetricsOf } from './loop-metrics.mts'
import type { SealedEffect } from './micro-exercise-persisted.ts'
import type { MicroAttemptEvent } from './micro-exercise-scorecard.ts'

const sealedEffectsOf = ({ operations }: RestorableSurface): SealedEffect[] =>
  operations.flatMap(o =>
    o.proofs.flatMap(({ oracle, verdict }) =>
      verdict.kind === 'policy_sealed' &&
      (sealsAccess(verdict.sealed) || sealsDisclosure(verdict.sealed))
        ? [
            {
              operation: o.identity.operation.key,
              oracles: [...new Set([oracle, ...claimNamesOf(verdict.sealed)])],
            },
          ]
        : [],
    ),
  )

/** The prove rounds that ran, split as the run's own round ledger splits them. */
function provesRunOf(events: readonly MicroAttemptEvent[]) {
  const ran = events.flatMap(e => (e.kind === 'prove' && !e.preflightRejected ? [e.oracle] : []))
  const nonAuthz = ran.filter(isSwarmNonAuthzOracle).length
  return { authz: ran.length - nonAuthz, nonAuthz }
}

export function surfaceFactsOf(
  coverageSnapshot: RunCellResult['coverageSnapshot'],
  run: {
    readonly target: string
    readonly personas: readonly SiblingPersona[]
    readonly events: readonly MicroAttemptEvent[]
  },
): Pick<MicroTwinResult, 'sealed' | 'loop'> {
  const unavailable = (reason: string) => ({ kind: 'unavailable', reason }) as const
  if (coverageSnapshot === null) {
    const none = unavailable('the engine never ran')
    return { sealed: none, loop: none }
  }
  const read = parseSurfaceCheckpoint(coverageSnapshot)
  if (read.kind === 'invalid') {
    const invalid = unavailable(`surface checkpoint: ${read.reason}`)
    return { sealed: invalid, loop: invalid }
  }
  const ledger = new RunSurfaceLedger()
  ledger.restore(read.surface)
  const adapter = new RunSurfaceAdapter({
    ...{ target: run.target, ledger, personas: run.personas },
    ...{ counter: () => undefined, onAnomaly: () => undefined },
  })
  return {
    sealed: { kind: 'measured', effects: sealedEffectsOf(read.surface) },
    loop: {
      kind: 'measured',
      metrics: loopMetricsOf({
        surface: ledger.snapshot(),
        openRows: adapter.tally().open,
        provesRun: provesRunOf(run.events),
        ...{ declaredHops: [], cleanTwins: [] }, // the sweep counts its clean twins once they are scored
      }),
    },
  }
}
