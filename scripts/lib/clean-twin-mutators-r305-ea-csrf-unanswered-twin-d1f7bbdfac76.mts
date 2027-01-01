/**
 * R3-05 P0 clean-twin mutator Family EA: a `browser_csrf` control the server never decided (pure, deterministic, no I/O,
 * kernel-free).
 *
 * Distilled from P0 pmr-d1f7bbdfac76 (follow-up of c60-479a6577f7): on a public endpoint the signed-out request timed
 * out (`408`) or was closed by the client (`499`), so the state stayed unchanged, and the round read that as proof that
 * the change needed the victim's session. The mutant takes a confirming round and moves only the control's status to a
 * timeout, an abort, a rate limit or an outage. Every mutant must reject.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { done, isRec, skip, type FuzzSubject, type MutationResult } from './clean-twin-subject.mts'

export const R305_EA_VARIANTS = {
  leaveCsrfTwinUnanswered: ['408', '429', '499', '500', '502', '503', '504'],
} as const
type V = (typeof R305_EA_VARIANTS)['leaveCsrfTwinUnanswered'][number]

const leaveCsrfTwinUnanswered =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'browser_csrf' || !isRec(s.input))
      return skip('not a browser_csrf oracle input')
    const { unauthTwin: twin } = s.input
    if (!isRec(twin) || !isRec(twin.crossSiteRequest)) return skip('no unauthenticated control')
    const crossSiteRequest = { ...twin.crossSiteRequest, status: Number(v) }
    return done(s, { ...s.input, unauthTwin: { ...twin, crossSiteRequest } })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_EA_VARIANTS,
  factories: { leaveCsrfTwinUnanswered },
  families: { leaveCsrfTwinUnanswered: 'r305_ea_csrf_unanswered_twin' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_EA_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
