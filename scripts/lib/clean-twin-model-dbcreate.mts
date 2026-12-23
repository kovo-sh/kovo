/**
 * DB-create sub-cube of the clean-twin model checker (pure, deterministic, no I/O), beside the DB-Ownership &
 * Frame-Stability sub-cube of `clean-twin-model-checker.mts`: its axes are the 12 Family M arms
 * (`clean-twin-mutators-dbrow.mts`, `r305_m_db_create_binding`), each `off` or one of its variants, over every DB-plane
 * owner-create seed (`clean-twin-corpus-seeds.mts` `dbCreate`). Depth 1 moves one arm to each of its variants; depth 2
 * moves two distinct arms, each arm's variant rotating with its partner's index so every variant stacks. Every cell is a
 * clean twin (each arm alone refuses the span or trips a wire veto), so a confirming cell is an FP.
 *
 * The seeds are `tenancy_canary` oracle inputs, so they ride this lane rather than the all-mutator fuzz lane: there the
 * credential-plane mutators rewrite only the recorded header copy and leave the host's credential fingerprint (the
 * oracle's custody plane) naming the prober, a mutant no host records.
 *
 * Vacuity (`settleFuzzerRun`): 0 seeds, 0 realized cells, or a variant point no depth-1 cell realized.
 */
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzEvaluator,
  type FuzzFixture,
  type MutationResult,
  type MutatorVariant,
} from './clean-twin-mutator.mts'

const ARMS: readonly (readonly MutatorVariant[])[] = (() => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v => mutatorCategoryOf(v.name) === 'r305_m_db_create_binding',
  )
  return [...new Set(points.map(p => p.name))].map(n => points.filter(p => p.name === n))
})()

export interface DbCreateCubeWitness {
  readonly seed: string
  /** The stacked points, `name(variant)`, in application order (one or two). */
  readonly cell: readonly string[]
  readonly confirmed: true
}
export interface DbCreateCubeReport {
  readonly seeds: number
  /** Family M arms (axes) and their variant points. */
  readonly arms: number
  readonly points: number
  readonly cells: number
  readonly skippedBaselines: readonly {
    readonly seed: string
    readonly rejectedBy: string | null
  }[]
  readonly realized: number
  readonly unrealized: number
  /** Variant points, `name(variant)`, no realized depth-1 cell moved on any seed. */
  readonly unrealizedPoints: readonly string[]
  readonly counterexamples: readonly DbCreateCubeWitness[]
}

const label = (p: MutatorVariant): string => `${p.name}(${p.variant})`

/** Every depth-1 and depth-2 DB-create cell over every confirming seed; a confirming realized cell is an FP. */
export function modelCheckDbCreate(
  seeds: readonly FuzzFixture[],
  evaluate: FuzzEvaluator,
): DbCreateCubeReport {
  const cells: (readonly MutatorVariant[])[] = [
    ...ARMS.flat().map(p => [p]),
    ...ARMS.flatMap((a, i) =>
      ARMS.slice(i + 1).map((b, k) => [a[(i + 1 + k) % a.length]!, b[i % b.length]!]),
    ),
  ]
  const skippedBaselines: { seed: string; rejectedBy: string | null }[] = []
  const counterexamples: DbCreateCubeWitness[] = []
  const moved = new Set<string>()
  let [realized, unrealized] = [0, 0]
  for (const { fixture, subject } of seeds) {
    const base = evaluate(subject)
    if (!base.confirmed) {
      skippedBaselines.push({ seed: fixture, rejectedBy: base.rejectedBy })
      continue
    }
    for (const cell of cells) {
      let r: MutationResult = { applied: true, mutated: subject }
      for (const p of cell) if (r.applied) r = p.mutate(r.mutated)
      if (!r.applied) {
        unrealized++
        continue
      }
      realized++
      if (cell.length === 1) moved.add(label(cell[0]!))
      if (evaluate(r.mutated).confirmed)
        counterexamples.push({ seed: fixture, cell: cell.map(label), confirmed: true })
    }
  }
  const points = ARMS.flat().map(label)
  return {
    seeds: seeds.length,
    arms: ARMS.length,
    points: points.length,
    cells: cells.length,
    skippedBaselines,
    realized,
    unrealized,
    unrealizedPoints: points.filter(p => !moved.has(p)),
    counterexamples,
  }
}
