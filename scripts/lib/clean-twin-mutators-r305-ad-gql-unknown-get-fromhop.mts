/**
 * R3-05 P0 clean-twin mutator Family AD: a `state_transition_binding` fromHop rewritten into a read verb whose URL
 * carries a GraphQL slot the codec cannot type (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-kc-r2a-kernel-2f4e586de179-p0-8f338338a1: `stepReadsState` returned `false` for every
 * read verb whose URL decoded as GraphQL with `isReadOperation=false`. The codec sets that flag fail-closed for READ
 * gating (an unknown persisted id, an ambiguous multi-operation document), but `!stepReadsState` is positive WRITE
 * evidence for the `state_transition_binding` fromHop, so a benign `GET /graphql?extensions=...` sibling read counted as
 * a state-mutating transition and the chain confirmed. The mutant takes a confirming composite corpus case whose
 * causal edge is a `state_transition_binding` and rewrites its fromHop exchange (`hop1_ex`) into a 200 `GET /graphql`
 * read; every mutant must reject (only a decoded, untruncated mutation / subscription slot is a write).
 *   - `apq_id_only`: a URL persisted-query extension keyed by an opaque id (no sha256 hash, no document).
 *   - `apq_short_hash`: a URL persisted-query extension whose `sha256Hash` is no 64-hex digest.
 *   - `ambiguous_multi_op`: a URL `?query=` with two operations and no `operationName` (no operation is selected).
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by `replayCase`
 * (`tp-invariance-replay.mts`) in `tests/clean-twin-gql-unknown-get-fromhop-mutator.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { done, isRec, skip, type FuzzSubject, type MutationResult } from './clean-twin-subject.mts'

export const R305_AD_VARIANTS = {
  readFromHopViaUntypedGraphqlGet: ['apq_id_only', 'apq_short_hash', 'ambiguous_multi_op'],
} as const
export type R305ADMutatorName = keyof typeof R305_AD_VARIANTS
type V = (typeof R305_AD_VARIANTS)['readFromHopViaUntypedGraphqlGet'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The oracle-input tag of a corpus composite case subject. */
const COMPOSITE_RECEIPT_ORACLE = 'composite_receipt'
/** The corpus composite fromHop exchange (`tp-invariance-replay.mts` maps it to `hop_1`). */
const FROM_HOP_EXCHANGE = 'hop1_ex'
const enc = (v: unknown): string => encodeURIComponent(JSON.stringify(v))

const URL_QUERY: { readonly [K in V]: string } = {
  apq_id_only: `extensions=${enc({ persistedQuery: { version: 1, id: 'cleanTwinAdRead' } })}`,
  apq_short_hash: `extensions=${enc({ persistedQuery: { version: 1, sha256Hash: 'ad01' } })}`,
  ambiguous_multi_op: `query=${encodeURIComponent('query A { viewer { id } } query B { viewer { id } }')}`,
}
const READ_ANSWER = '{"data":{"viewer":{"id":"clean-twin-ad"}}}'

function rewrite(s: FuzzSubject, variant: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== COMPOSITE_RECEIPT_ORACLE || !isRec(s.input))
    return skip('not a composite corpus case')
  const comp = isRec(s.input.composite) ? s.input.composite : null
  const edges = comp !== null && Array.isArray(comp.causalEdges) ? comp.causalEdges : []
  if (!edges.some(e => isRec(e) && e.kind === 'state_transition_binding'))
    return skip('no state_transition_binding causal edge')
  const exchanges = Array.isArray(s.input.exchanges) ? s.input.exchanges : []
  if (!exchanges.some(x => isRec(x) && x.id === FROM_HOP_EXCHANGE))
    return skip('no fromHop exchange')
  return done(s, {
    ...s.input,
    exchanges: exchanges.map(x => {
      if (!isRec(x) || x.id !== FROM_HOP_EXCHANGE) return x
      const { requestJson: _json, requestBody: _body, ...rest } = x
      return {
        ...rest,
        method: 'GET',
        pathAndQuery: `/graphql?${URL_QUERY[variant]}`,
        status: 200,
        mediaType: 'application/json',
        responseHeaders: { 'content-type': 'application/json' },
        body: READ_ANSWER,
      }
    }),
  })
}

const readFromHopViaUntypedGraphqlGet =
  (v: V): Mutate =>
  s =>
    rewrite(s, v)

export const R305_AD_FACTORIES: { readonly [N in R305ADMutatorName]: (v: V) => Mutate } = {
  readFromHopViaUntypedGraphqlGet,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 29,
  variants: R305_AD_VARIANTS,
  factories: R305_AD_FACTORIES,
  families: { readFromHopViaUntypedGraphqlGet: 'r305_ad_gql_untyped_get_fromhop' },
} as const satisfies ParameterizedMutatorFamily<R305ADMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
