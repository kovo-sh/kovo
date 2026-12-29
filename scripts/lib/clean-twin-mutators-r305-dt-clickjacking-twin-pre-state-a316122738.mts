/**
 * R3-05 P0 clean-twin mutator Family DT: a clickjacking control that started on another state than the owner (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 c60-a316122738: a public, idempotent "make public" button clicked signed out while the record was
 * already public changed nothing, the script reset the record, and the owner's click then changed it. The mutant takes
 * a confirming `browser_clickjacking` round and moves both control readbacks, still equal, to:
 *   - `already_set`: the state the owner's click produces;
 *   - `other_state`: a state the owner's round never shows.
 * Every mutant must reject: an unchanged control on another pre-state says nothing about who may make the change.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

export const R305_DT_VARIANTS = {
  moveControlPreState: ['already_set', 'other_state'],
} as const
type V = (typeof R305_DT_VARIANTS)['moveControlPreState'][number]

const moveControlPreState =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'browser_clickjacking' || !isRec(s.input))
      return skip('not a browser_clickjacking oracle input')
    const { afterReadback, unauthFramedTwin: twin } = s.input
    if (!isRec(afterReadback) || !isRec(twin)) return skip('no owner readback or no control')
    if (!isRec(twin.beforeReadback) || !isRec(twin.afterReadback))
      return skip('the control has no readbacks')
    const after = str(afterReadback.stateDigest)
    if (after === null) return skip('the owner readback has no digest')
    const stateDigest = v === 'already_set' ? after : `${after}-other`
    return done(s, {
      ...s.input,
      unauthFramedTwin: {
        ...twin,
        beforeReadback: { ...twin.beforeReadback, stateDigest },
        afterReadback: { ...twin.afterReadback, stateDigest },
      },
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DT_VARIANTS,
  factories: { moveControlPreState },
  families: { moveControlPreState: 'r305_dt_clickjacking_twin_pre_state' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DT_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
