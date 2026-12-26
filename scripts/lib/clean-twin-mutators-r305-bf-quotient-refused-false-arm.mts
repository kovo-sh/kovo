/**
 * R3-05 P0 clean-twin mutator Family BF: a first-order `query_differential` round whose false arms are refused by an
 * input filter (pure, deterministic, no I/O).
 *
 * Distilled from P0 8311b5e276: the quotient credited a stable 403 / 404 on every false arm as a lookup that found no
 * row, but a request filter keyed on the operand's own text (a self-comparison rule that meets a repeated word only in
 * the false operand) refuses exactly the false arms of a clean app. The mutant takes a confirming
 * `order: 'randomized_pairs'` round and answers every false arm with one stable refusal:
 *   - `refused_403`, `refused_404`: the refusal alone; every baseline and true arm keeps its recorded body;
 *   - `refused_403_empty_true`: the true arms also answer the false arm's recorded body (a bound lookup that matched
 *     nothing), so no body in the round supports `base ≈ true`.
 * Every mutant must reject: a refused arm is no observable predicate result.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'query_differential', input: <RandomizedQueryDiffRound> }`, replayed by
 * `settleQueryDifferentialRound` in `tests/observational-quotient-effect-status-refusal.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isExchange,
  isRec,
  patchExchanges,
  skip,
  subjectRoot,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

export const R305_BF_VARIANTS = {
  refuseQuotientFalseArms: ['refused_403', 'refused_404', 'refused_403_empty_true'],
} as const
export type R305BfMutatorName = keyof typeof R305_BF_VARIANTS
type V = (typeof R305_BF_VARIANTS)['refuseQuotientFalseArms'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const refuseQuotientFalseArms =
  (v: V): Mutate =>
  s => {
    const root = subjectRoot(s)
    if (!isRec(root) || root.order !== 'randomized_pairs' || !Array.isArray(root.injected))
      return skip('no first-order randomized round')
    const steps = root.injected.filter(isRec)
    const armsOf = (polarity: string) => steps.filter(x => x.polarity === polarity).map(x => x.arm)
    const [trues, falses] = [armsOf('true').filter(isExchange), armsOf('false').filter(isExchange)]
    if (falses.length === 0 || trues.length !== falses.length)
      return skip('the round pairs no true arm with a false arm')
    const ids = (arms: typeof falses) => new Set(arms.map(x => x.exchangeId))
    const [trueIds, falseIds] = [ids(trues), ids(falses)]
    const noMatch = falses[0]!.responseBody
    return done(
      s,
      patchExchanges(root, ex => {
        const { responseJson: _parsed, ...rest } = ex
        if (falseIds.has(ex.exchangeId))
          return {
            ...rest,
            status: v === 'refused_404' ? 404 : 403,
            responseBody: '{"error":"request refused"}',
          }
        return v === 'refused_403_empty_true' && trueIds.has(ex.exchangeId)
          ? { ...rest, responseBody: noMatch }
          : null
      }),
    )
  }

/** Per-variant rewrite factories of Family BF. */
export const R305_BF_FACTORIES: { readonly [N in R305BfMutatorName]: (v: V) => Mutate } = {
  refuseQuotientFalseArms,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 56,
  variants: R305_BF_VARIANTS,
  factories: R305_BF_FACTORIES,
  families: { refuseQuotientFalseArms: 'r305_bf_quotient_refused_false_arm' },
} as const satisfies ParameterizedMutatorFamily<R305BfMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
