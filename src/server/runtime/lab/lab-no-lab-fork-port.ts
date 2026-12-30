/**
 * The fork port of a run bound to no lab (`layer: runtime`): a remote target, or a loopback one its launcher declared a
 * plain host process (`lab-host-process-target.ts`), decided once when the run opens. Nothing is asked of any engine, and every call answers the same standing `run_has_no_lab`.
 */
import type { LabForkPort } from './lab-fork-coordinator.ts'
import { attestS0Forkability, ContainerSpawnMeter } from './lab-s0-forkability.ts'
import type { S0Finding, S0Reading } from './lab-s0-forkability.ts'
import type { SqliteFileQuery } from './lab-sqlite-archive.ts'

/** What is attested of such a target; also of an installed lab its gate makes no copy of (`lab-fork-adapter-installed.ts`). */
export const NO_LAB = {
  kind: 'standing',
  reason: 'run_has_no_lab',
  topology: { kind: 'no_lab_bound' },
} as const satisfies S0Finding

const REFUSED = { kind: 'unavailable', reason: NO_LAB.reason } as const

export function noLabForkPort(): LabForkPort {
  const none = ([verb]: readonly string[]): Promise<never> =>
    Promise.reject(new Error(`lab fork: a run without a lab has no engine to run ${verb}`))
  const exec = { run: none, listSqliteFiles: ({ argv }: SqliteFileQuery) => none(argv) }
  return {
    forkability: (signal): Promise<S0Reading> =>
      attestS0Forkability({
        exec,
        meter: new ContainerSpawnMeter(),
        survey: () => Promise.resolve(NO_LAB),
        signal,
      }),
    fork: () => Promise.resolve(REFUSED),
    prewarm: () => Promise.resolve(REFUSED),
  }
}
