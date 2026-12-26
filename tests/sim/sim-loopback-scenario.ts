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
import { LAB_HOST_PROCESS_ORIGIN_ENV } from '../../src/server/runtime/lab/lab-host-process-target.ts'
import { applyEnv } from './cassette-replay-harness.ts'
import {
  type EdgeFault,
  type FaultApp,
  FaultSchedule,
  openLoopbackTarget,
  type TwinMode,
  withModelFaults,
} from './sim-loopback-edge.ts'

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
  /** Planned faults that did not land in full. */
  readonly missed: readonly EdgeFault[]
}

/** The model profiles of a run, in failover order; a burst follows the product from one to the next. */
const PROFILES = ['lead', 'peer'] as const

/**
 * Scan `mode`'s build of the scenario's app with the real `Execution`, over real sockets on every edge. This process
 * serves the app itself and declares it, as any launcher of a host-process target does; undeclared, every fork checkout
 * asks the container engine who holds the port (some 30 CLI spawns a scan). The declaration is process-wide and names one
 * origin, so scans run one at a time.
 */
export async function runLoopbackScenario(
  { app, faults }: LoopbackScenario,
  mode: TwinMode,
): Promise<LoopbackRun> {
  const schedule = new FaultSchedule(faults)
  await using target = await openLoopbackTarget(app, mode, schedule)
  await using cleanup = new AsyncDisposableStack()
  const server = await createSynthLlmServer()
  cleanup.defer(() => server.close())
  const secrets = target.personas.map(p => p.secret)
  const policy = withModelFaults(idealOraclePolicy, schedule)
  for (const id of PROFILES)
    server.registerSession(id, { policy, seed: app.name, manifest: target.manifest, secrets })
  cleanup.defer(applyEnv({ [LAB_HOST_PROCESS_ORIGIN_ENV]: target.live.origin }))
  const result = await runSynthExecution({ target: target.target, server, sessionIds: PROFILES })
  return { result, model: PROFILES.map(id => server.getTelemetry(id)), missed: schedule.missed() }
}
