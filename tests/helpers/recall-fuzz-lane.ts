/**
 * One seed's lane of a recall-killer fuzz run behind a structured-clone boundary (stems and mutation specs in, the
 * plain report out), so a suite can run lanes on the main thread and on `ModuleWorkerPool` threads side by side. The
 * cells are CPU-bound: overlapping them on one JS thread saves almost nothing.
 *
 * A lane owns its seed: the seed's baseline runs once, in the lane that replays all of its mutations. Each lane opens
 * its own seam pool (a pool points the process-global state / data dirs at its scratch store, and a worker has its own
 * `process.env`), so at most one lane may run per thread at a time.
 */
import { createSeamPool } from './quirk-kit/seam-pool.ts'
import { loadScenarioCatalog } from './tp-scenarios/record-cell.ts'
import {
  fuzzRecallKillers,
  parseMutation,
  passingCandidates,
  type RecallFuzzReport,
} from './tp-scenarios/recall-killer-mutators.ts'

export interface RecallFuzzLane {
  /** The scenario stem this lane baselines and mutates. */
  readonly seed: string
  /** `a+b` mutation specs (`parseMutation`), in report order. */
  readonly mutations: readonly string[]
}

export async function runRecallFuzzLane(lane: RecallFuzzLane): Promise<RecallFuzzReport> {
  const entry = passingCandidates(loadScenarioCatalog()).find(e => e.stem === lane.seed)
  if (entry === undefined) throw new Error(`no passing seed ${lane.seed}`)
  const pool = await createSeamPool()
  try {
    return await fuzzRecallKillers(pool, [entry], lane.mutations.map(parseMutation))
  } finally {
    await pool.dispose()
  }
}
