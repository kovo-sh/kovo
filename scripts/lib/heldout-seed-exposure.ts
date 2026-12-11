/**
 * The one held-out seed exposure path for every runner that executes held-out worlds (the agentic
 * matrix and the standalone realistic-bench runner, including the matrix's own cell children).
 *
 * Any run that executes a seed in the held-out range records it in the exposure registry before a
 * cell runs, whatever the run's certify status: a later certify draw then skips it and an
 * explicit `--certify --seeds` reuse is refused. Only seeds drawn from the disjoint `'smoke'` HMAC
 * domain stay out of the certify registry. Explicit seeds (no HMAC draw) that the registry already
 * holds add no duplicate record, so a matrix child re-recording its parent's seeds is a no-op.
 */
import { HELDOUT_MIN, type SeedDomain } from '../../benchmarks/realistic-bench/generator/seeds.ts'
import { loadExposedSeedState, recordExposedHeldoutSeeds } from '../bench-ledger.ts'

/** HMAC domain and index bounds of a salted held-out draw (absent for explicit `--seeds`). */
export interface HeldoutSeedDraw {
  domain: SeedDomain
  startIndex: number
  endIndex: number
}

interface HeldoutExposureInput {
  seeds: readonly number[]
  heldoutDraw?: HeldoutSeedDraw
  exposedSeedsPath?: string
}

/** Persist every executed held-out seed of a run (no-op when the run executes none). */
export function recordMatrixSeedExposure(
  input: HeldoutExposureInput,
  runId: string,
  gitSha: string,
): void {
  if (input.heldoutDraw?.domain === 'smoke') return
  let heldOut = input.seeds.filter(seed => seed >= HELDOUT_MIN)
  if (heldOut.length > 0 && !input.heldoutDraw) {
    const { exposedSeeds } = loadExposedSeedState(input.exposedSeedsPath)
    heldOut = heldOut.filter(seed => !exposedSeeds.has(seed))
  }
  if (heldOut.length === 0) return
  recordExposedHeldoutSeeds(
    {
      certificateId: runId,
      domain: 'certify',
      startIndex: input.heldoutDraw?.startIndex ?? -1,
      endIndex: input.heldoutDraw?.endIndex ?? -1,
      seeds: heldOut,
      gitSha,
    },
    input.exposedSeedsPath,
  )
}
