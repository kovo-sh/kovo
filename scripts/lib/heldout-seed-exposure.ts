/**
 * The one held-out seed exposure path for every runner that executes held-out worlds (the agentic
 * matrix and the standalone realistic-bench runner, including the matrix's own cell children).
 *
 * Any run that executes a seed in the held-out range records it in the exposure registry before a
 * cell runs, whatever the run's certify status or HMAC domain: a later certify draw then skips it
 * and an explicit `--certify --seeds` reuse is refused. Seeds drawn from the disjoint `'smoke'` HMAC
 * domain are recorded under `domain: 'smoke'` (they never advance the certify index cursor, but the
 * seed values are exposed exactly like certify ones). Explicit seeds and smoke draws that the
 * registry already holds add no duplicate record, so a matrix child re-recording its parent's seeds
 * is a no-op. In-process draws carry their domain; a CLI smoke claim (`--heldout-smoke-draw`) is
 * never taken on trust: `assertSmokeDrawSeeds` re-derives every seed from the smoke HMAC domain
 * inside the claimed bounds at argument parse, refusing the run before any cell or exposure write.
 */
import {
  deriveHeldoutSeedAt,
  HELDOUT_MIN,
  type SeedDomain,
} from '../../benchmarks/realistic-bench/generator/seeds.ts'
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

/**
 * Fail closed unless every held-out seed re-derives from the `'smoke'` HMAC domain at an index in
 * `[startIndex, endIndex]` under the held-out salt (an unverifiable smoke claim would otherwise
 * keep certify-domain seeds out of the exposure registry).
 */
export function assertSmokeDrawSeeds(
  seeds: readonly number[],
  draw: HeldoutSeedDraw,
  salt?: string,
): void {
  const { startIndex, endIndex } = draw
  if (
    !Number.isInteger(startIndex) ||
    !Number.isInteger(endIndex) ||
    startIndex < 0 ||
    endIndex < startIndex
  ) {
    throw new Error(
      `smoke held-out draw needs index bounds 0 <= start <= end (got ${startIndex}:${endIndex})`,
    )
  }
  const pending = new Set(seeds.filter(seed => seed >= HELDOUT_MIN))
  for (let index = startIndex; index <= endIndex && pending.size > 0; index += 1) {
    pending.delete(deriveHeldoutSeedAt(index, salt, 'smoke').seed)
  }
  if (pending.size > 0) {
    throw new Error(
      `held-out seed(s) ${[...pending].join(',')} do not derive from the smoke HMAC domain at indices ` +
        `${startIndex}..${endIndex}; refusing to keep them out of the certify exposure registry`,
    )
  }
}

/** Persist every executed held-out seed of a run (no-op when the run executes none). */
export function recordMatrixSeedExposure(
  input: HeldoutExposureInput,
  runId: string,
  gitSha: string,
): void {
  const domain: SeedDomain = input.heldoutDraw?.domain ?? 'certify'
  let heldOut = input.seeds.filter(seed => seed >= HELDOUT_MIN)
  // A certify draw is fresh by construction (it skips every exposed seed); explicit seeds and smoke
  // draws (re-recorded by matrix cell children) dedupe against the registry instead.
  if (heldOut.length > 0 && (!input.heldoutDraw || domain === 'smoke')) {
    const { exposedSeeds } = loadExposedSeedState(input.exposedSeedsPath)
    heldOut = heldOut.filter(seed => !exposedSeeds.has(seed))
  }
  if (heldOut.length === 0) return
  recordExposedHeldoutSeeds(
    {
      certificateId: runId,
      domain,
      startIndex: input.heldoutDraw?.startIndex ?? -1,
      endIndex: input.heldoutDraw?.endIndex ?? -1,
      seeds: heldOut,
      gitSha,
    },
    input.exposedSeedsPath,
  )
}
