/**
 * R3-05 P0 clean-twin mutator Family BJ: a post-burst valid login that lands elsewhere (pure, deterministic, no I/O,
 * kernel-free).
 *
 * Distilled from P0 kernel-r305-fn6-k6-anti-abus-83305ac7caa6-p0-c460451984: a step-up after the burst named only in the
 * fragment of the post-control redirect confirmed, because the twin-control check dropped the fragment. The mutant takes
 * a confirming `anti_abuse_parity` round with a pre-control and moves one component of the post-control `Location`:
 *   - `fragment`: another fragment;
 *   - `fragment_query`: a query inside the kept fragment (a client-side router reads it);
 *   - `query`: one more query parameter;
 *   - `path`: a deeper path.
 * Every mutant must reject: the burst changed the answer to the same valid login.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'anti_abuse_parity', input }`, replayed by `evaluateAntiAbuseParity` in
 * `tests/fn6-k6-anti-abuse-parity-redirects.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  idOf,
  isRec,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

export const R305_BJ_VARIANTS = {
  shiftPostControlLanding: ['fragment', 'fragment_query', 'query', 'path'],
} as const
export type R305BjMutatorName = keyof typeof R305_BJ_VARIANTS
type V = (typeof R305_BJ_VARIANTS)['shiftPostControlLanding'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const SHIFTS: { readonly [K in V]: (url: URL) => void } = {
  fragment: url => void (url.hash = '#/step-up'),
  fragment_query: url => void (url.hash = `${url.hash || '#'}?step-up=1`),
  query: url => url.searchParams.append('step-up', '1'),
  path: url => void (url.pathname = `${url.pathname}/step-up`),
}

const shiftPostControlLanding =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'anti_abuse_parity' || !isRec(s.input))
      return skip('not an anti_abuse_parity oracle input')
    const control = idOf(s.input.validControl)
    if (control === null || idOf(s.input.preControl) === null)
      return skip('the round carries no pre / post control pair')
    let shifted = 0
    const root = patchExchanges(s.input, ex => {
      const headers = ex.responseHeaders
      const origin = str(ex.origin)
      if (ex.exchangeId !== control || !isRec(headers) || origin === null) return null
      const name = Object.keys(headers).find(k => k.toLowerCase() === 'location')
      const location = name === undefined ? null : str(headers[name])
      if (name === undefined || location === null || !URL.canParse(location, origin)) return null
      const url = new URL(location, origin)
      SHIFTS[v](url)
      shifted += 1
      return { ...ex, responseHeaders: { ...headers, [name]: url.href } }
    })
    return shifted === 0 ? skip('the post-control answers no redirect') : done(s, root)
  }

/** Per-variant rewrite factories of Family BJ. */
export const R305_BJ_FACTORIES: { readonly [N in R305BjMutatorName]: (v: V) => Mutate } = {
  shiftPostControlLanding,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BJ_VARIANTS,
  factories: R305_BJ_FACTORIES,
  families: { shiftPostControlLanding: 'r305_bj_control_landing_shift' },
} as const satisfies ParameterizedMutatorFamily<R305BjMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
