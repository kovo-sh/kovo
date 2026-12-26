/**
 * TP-to-clean-twin monotonicity sweep + `ddmin` auto-shrinker (pure, deterministic, no I/O).
 *
 * Monotonicity: a confirming true positive, rewritten by ANY entitlement / ambiguity clean-twin mutation (every
 * mutator of `CLEAN_TWIN_MUTATORS` at every parameter point of `PARAMETERIZED_MUTATOR_VARIANTS`, singly or as a
 * stacked chain), must stop confirming: adding a clean-twin signal never restores a confirmation. The caller supplies
 * the kernel (`evaluateCausalProof` + `evaluateSnapshot` for corpus causal capsules, `evaluateEither`).
 *
 * Every violation is shrunk before it is reported, to a parity-corpus FP skeleton: first the mutation chain, then the
 * subject's own exchanges, so the skeleton keeps only what the kernel's false confirmation rests on plus the planted
 * signal that makes the twin clean (`shrinkCounterexample`).
 */
import {
  CLEAN_TWIN_MUTATORS,
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
  type FuzzEvaluator,
  type FuzzFixture,
  type MutatorCategory,
  type MutatorName,
} from './clean-twin-mutator.mts'
import {
  dropExchanges,
  exchangeIndex,
  subjectRoot,
  withRoot,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'
import { ddminSync, ShrinkWitnessError } from './shrink-core.mts'

/** One mutation step: a mutator at one parameter point (`variant: null` for an unparameterized mutator). */
export interface MonotonicityPoint {
  readonly mutator: MutatorName
  readonly variant: string | null
  readonly mutate: (subject: FuzzSubject) => MutationResult
}
export type MutationChain = readonly MonotonicityPoint[]

/** Every unparameterized registry mutator once, plus every variant of every parameterized R3-05 mutator. */
export function monotonicityPoints(): MonotonicityPoint[] {
  const parameterized = new Set<string>(PARAMETERIZED_MUTATOR_VARIANTS.map(v => v.name))
  return [
    ...CLEAN_TWIN_MUTATORS.filter(m => !parameterized.has(m.name)).map(m => ({
      mutator: m.name,
      variant: null,
      mutate: m.mutate,
    })),
    ...PARAMETERIZED_MUTATOR_VARIANTS.map(v => ({
      mutator: v.name,
      variant: v.variant,
      mutate: v.mutate,
    })),
  ]
}

/** Every chain of exactly `depth` steps over `points` (the cartesian power; `depth: 1` is the single-step sweep). */
export function chainsOf(points: readonly MonotonicityPoint[], depth: number): MutationChain[] {
  if (!Number.isInteger(depth) || depth < 1)
    throw new RangeError(`chain depth must be a positive integer`)
  let chains: MonotonicityPoint[][] = [[]]
  for (let i = 0; i < depth; i++) chains = chains.flatMap(c => points.map(p => [...c, p]))
  return chains
}

/** Apply `chain` left to right; the first inapplicable step skips the whole chain with its reason. */
export function applyChain(subject: FuzzSubject, chain: MutationChain): MutationResult {
  let cur = subject
  for (const step of chain) {
    const r = step.mutate(cur)
    if (!r.applied) return { applied: false, reason: `${stepLabel(step)}: ${r.reason}` }
    cur = r.mutated
  }
  return { applied: true, mutated: cur }
}

const stepLabel = (p: MonotonicityPoint): string =>
  p.variant === null ? p.mutator : `${p.mutator}(${p.variant})`

/** A minimal FP skeleton: the shrunk chain and subject, the exchanges dropped, and the verdict it must carry. */
export interface FpSkeleton {
  readonly fixture: string
  readonly chain: readonly string[]
  readonly categories: readonly MutatorCategory[]
  readonly droppedExchanges: readonly string[]
  readonly subject: FuzzSubject
  readonly expected: { readonly confirmed: false }
}

/**
 * Shrink a confirming mutant to a 1-minimal violation: first the chain steps, then the exchanges of the ORIGINAL subject.
 *
 * Exchanges are dropped before the chain is re-applied, never from the mutant: the grant or refusal a mutator planted is
 * what makes the twin clean, so a skeleton without it would be a real true positive labelled `confirmed: false`. For the
 * same reason the reduced subject must itself still confirm: a skeleton is always a true positive plus a clean-twin signal.
 */
export function shrinkCounterexample(
  fixture: string,
  subject: FuzzSubject,
  chain: MutationChain,
  evaluate: FuzzEvaluator,
): FpSkeleton {
  const confirms = (s: FuzzSubject, c: MutationChain): FuzzSubject | null => {
    const r = applyChain(s, c)
    return r.applied && evaluate(r.mutated).confirmed ? r.mutated : null
  }
  if (confirms(subject, chain) === null)
    throw new Error(`${fixture}: the chain to shrink does not confirm`)
  // The empty chain is the unmutated true positive: it confirms, and is no violation.
  const steps = ddminSync(chain, c => c.length > 0 && confirms(subject, c) !== null)
  const ids = [...exchangeIndex(subjectRoot(subject)).keys()]
  const droppedBeside = (kept: readonly string[]): string[] => ids.filter(id => !kept.includes(id))
  const violation = (kept: readonly string[]): FuzzSubject | null => {
    const root = dropExchanges(subjectRoot(subject), new Set(droppedBeside(kept)))
    const reduced = withRoot(subject, root)
    return evaluate(reduced).confirmed ? confirms(reduced, steps) : null
  }
  const kept = ddminSync(ids, subset => violation(subset) !== null)
  const dropped = droppedBeside(kept)
  const labels = steps.map(stepLabel)
  const mutant = violation(kept)
  if (mutant === null)
    throw new ShrinkWitnessError(fixture, {
      kind: 'unseeded',
      caseId: `${fixture}: ${labels.join(' -> ')}`,
    })
  return {
    fixture,
    chain: labels,
    categories: [...new Set(steps.map(s => mutatorCategoryOf(s.mutator)))],
    droppedExchanges: dropped,
    subject: mutant,
    expected: { confirmed: false },
  }
}

export interface MonotonicityReport {
  readonly fixtures: number
  /** Fixtures whose unmutated baseline did not confirm: sweeping them would be a vacuous pass. */
  readonly skippedBaselines: readonly {
    readonly fixture: string
    readonly rejectedBy: string | null
  }[]
  /** Applied chains judged by the kernel, per fixture. */
  readonly checked: number
  readonly checkedByMutator: Readonly<Partial<Record<MutatorName, number>>>
  readonly inapplicable: number
  readonly violations: readonly FpSkeleton[]
}

/** Run every chain over every confirming fixture; a confirming mutant is a monotonicity violation (shrunk). */
export function monotonicitySweep(
  fixtures: readonly FuzzFixture[],
  evaluate: FuzzEvaluator,
  chains: readonly MutationChain[] = chainsOf(monotonicityPoints(), 1),
): MonotonicityReport {
  const skippedBaselines: { fixture: string; rejectedBy: string | null }[] = []
  const checkedByMutator: Partial<Record<MutatorName, number>> = {}
  const violations: FpSkeleton[] = []
  let checked = 0
  let inapplicable = 0
  for (const f of fixtures) {
    const base = evaluate(f.subject)
    if (!base.confirmed) {
      skippedBaselines.push({ fixture: f.fixture, rejectedBy: base.rejectedBy })
      continue
    }
    for (const chain of chains) {
      const r = applyChain(f.subject, chain)
      if (!r.applied) {
        inapplicable++
        continue
      }
      checked++
      for (const step of new Set(chain.map(s => s.mutator)))
        checkedByMutator[step] = (checkedByMutator[step] ?? 0) + 1
      if (evaluate(r.mutated).confirmed)
        violations.push(shrinkCounterexample(f.fixture, f.subject, chain, evaluate))
    }
  }
  return {
    fixtures: fixtures.length,
    skippedBaselines,
    checked,
    checkedByMutator,
    inapplicable,
    violations,
  }
}
