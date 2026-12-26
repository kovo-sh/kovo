/**
 * One loopback chaos scenario: a fault app and the faults on its edges. Every `scenarios/*.ts` module exports one as
 * `scenario`; {@link loadScenarios} finds them, so adding a file is the whole registration.
 */
import { readdirSync } from 'node:fs'
import { basename, join } from 'node:path'
import {
  runSynthExecution,
  type SynthExecutionResult,
} from '../../scripts/lib/synth-llm/execution-harness.ts'
import { idealOraclePolicy } from '../../scripts/lib/synth-llm/policies.ts'
import { createSynthLlmServer } from '../../scripts/lib/synth-llm/server.ts'
import type { SynthTelemetry } from '../../scripts/lib/synth-llm/types.ts'
import {
  type EdgeFault,
  type FaultApp,
  FaultSchedule,
  NO_ENGINE_HOST,
  openLoopbackTarget,
  type TwinMode,
  withModelFaults,
} from './sim-loopback-edge.ts'
import { withEnv } from '../helpers/with-env.ts'
import { confirmedRowsOf, contractTripsOf } from './sim-scan.ts'

export interface LoopbackScenario {
  readonly app: FaultApp
  readonly faults: readonly EdgeFault[]
}

const SCENARIO_DIR = join(import.meta.dirname, 'scenarios')

export async function loadScenarios(): Promise<ReadonlyMap<string, LoopbackScenario>> {
  const loaded = new Map<string, LoopbackScenario>()
  for (const file of readdirSync(SCENARIO_DIR).sort()) {
    const module = (await import(join(SCENARIO_DIR, file))) as { scenario?: LoopbackScenario }
    if (module.scenario === undefined) throw new Error(`${file} exports no scenario`)
    loaded.set(basename(file, '.ts'), module.scenario)
  }
  return loaded
}

export interface LoopbackRun {
  readonly result: SynthExecutionResult
  /** Per model profile, in failover order. */
  readonly model: readonly SynthTelemetry[]
  /** What the run's store holds: its confirmed rows (`confirmedRowsOf`) and tripped contracts. */
  readonly confirmedRows: readonly string[]
  readonly contractTrips: readonly string[]
  /** Planned faults that did not land in full. */
  readonly missed: readonly EdgeFault[]
}

/** The model profiles of a run, in failover order; a burst follows the product from one to the next. */
export const PROFILES = ['lead', 'peer'] as const

let engineLeases = 0
let hiddenEngine: Disposable | undefined

/**
 * Hide the host's container engine while any scenario runs (they share this process's env). The scan attaches to a
 * loopback origin, so it would list and inspect every container of the host per checkout, and a slow engine there would
 * leave it unfinished.
 */
function hideEngine(): Disposable {
  if (engineLeases === 0) hiddenEngine = withEnv({ DOCKER_HOST: NO_ENGINE_HOST })
  engineLeases += 1
  return {
    [Symbol.dispose]: () => {
      engineLeases -= 1
      if (engineLeases === 0) hiddenEngine?.[Symbol.dispose]()
    },
  }
}

/** Scan `mode`'s build of the scenario's app with the real `Execution`, over real sockets on every edge. */
export async function runLoopbackScenario(
  { app, faults }: LoopbackScenario,
  mode: TwinMode,
  seed: number | string = app.name,
): Promise<LoopbackRun> {
  using _engine = hideEngine()
  const schedule = new FaultSchedule(faults)
  await using target = await openLoopbackTarget(app, mode, schedule)
  await using cleanup = new AsyncDisposableStack()
  const server = await createSynthLlmServer()
  cleanup.defer(() => server.close())
  const secrets = target.personas.map(p => p.secret)
  const policy = withModelFaults(idealOraclePolicy, schedule)
  for (const id of PROFILES)
    server.registerSession(id, { policy, seed, manifest: target.manifest, secrets })
  let stored: Pick<LoopbackRun, 'confirmedRows' | 'contractTrips'> | undefined
  const result = await runSynthExecution({
    ...{ target: target.target, server, sessionIds: PROFILES },
    onBeforeTeardown: (storage, runId) => {
      const confirmedRows = confirmedRowsOf(storage, runId)
      stored = { confirmedRows, contractTrips: contractTripsOf(storage, runId) }
    },
  })
  return {
    result,
    ...stored!,
    model: PROFILES.map(id => server.getTelemetry(id)),
    missed: schedule.missed(),
  }
}
