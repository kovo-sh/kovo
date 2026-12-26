/**
 * R3-05 P0 clean-twin mutator Family BH: a scope-proof round whose framed request also carries a media-type parameter
 * (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-aks-w1b-scope-pr-5b1f50464276-p0-d2fa3995e2: the content-type framing arm compared the
 * media-type essence and the fields only, so an app that refuses a direct edit but accepts the same fields as a documented
 * parameterised representation (a suggestion) confirmed as one refused operation. The mutant takes a confirming
 * `content_type_or_next_action_framing` round and appends one parameter to the content type of every framed request:
 *   - `profile`, `quoted_profile`: a representation profile (RFC 6906), bare and quoted;
 *   - `profile_after_charset`: the same behind a harmless `charset=utf-8`;
 *   - `other_charset`: a charset the refused request did not declare, so the bytes decode another way.
 * Every mutant must reject: the parameter is an argument, so only a policy tells whether the prober may use it.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'scope_proof', input: { framedIds, exchanges } }`, replayed by
 * `verifyScopeProof` in `tests/kernel-scope-proof-core.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  patchExchanges,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

export const R305_BH_VARIANTS = {
  parameterizeFramedMediaType: [
    'profile',
    'quoted_profile',
    'profile_after_charset',
    'other_charset',
  ],
} as const
export type R305BhMutatorName = keyof typeof R305_BH_VARIANTS
type V = (typeof R305_BH_VARIANTS)['parameterizeFramedMediaType'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const PARAMETERS: { readonly [K in V]: string } = {
  profile: 'profile=suggestion',
  quoted_profile: 'profile="suggestion"',
  profile_after_charset: 'charset=utf-8; profile=suggestion',
  other_charset: 'charset=utf-7',
}

const parameterizeFramedMediaType =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'scope_proof' || !isRec(s.input))
      return skip('not a scope_proof oracle input')
    const { framedIds } = s.input
    if (!Array.isArray(framedIds)) return skip('the round names no framed request')
    let framed = 0
    const root = patchExchanges(s.input, ex => {
      const headers = ex.requestHeaders
      if (!framedIds.includes(ex.exchangeId) || !isRec(headers)) return null
      const type = str(headers['content-type'])
      if (type === null) return null
      framed += 1
      return {
        ...ex,
        requestHeaders: { ...headers, 'content-type': `${type}; ${PARAMETERS[v]}` },
      }
    })
    return framed === 0 ? skip('no framed request declares a content type') : done(s, root)
  }

/** Per-variant rewrite factories of Family BH. */
export const R305_BH_FACTORIES: { readonly [N in R305BhMutatorName]: (v: V) => Mutate } = {
  parameterizeFramedMediaType,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 58,
  variants: R305_BH_VARIANTS,
  factories: R305_BH_FACTORIES,
  families: { parameterizeFramedMediaType: 'r305_bh_media_type_parameter' },
} as const satisfies ParameterizedMutatorFamily<R305BhMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
