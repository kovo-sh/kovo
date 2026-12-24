/**
 * R3-05 P0 clean-twin mutator Family AK: a confirming before/after impact case with a non-probe persona's in-window
 * `GET /graphql` whose repeated `?query=` copies each fail to parse alone but join into an executable mutation
 * (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-recall-6b02afa2d-2314a522ca2c-p0-a0ad8d0553: `readVerbEffect` judged each repeated
 * `?query=` copy in isolation, so a GET whose copies a comma-joining multi-value framework hands its GraphQL executor
 * as one mutation document (GraphQL lexes commas as ignored tokens) classified as a read. `stepMayMutate` went false,
 * the single-step window-confounder veto (`citedWriteConfounds`) skipped the in-window write, and its persisted field
 * delta was credited to the probe. The mutant inserts that GET right after the claim's `before` readback; every mutant
 * must reject (an in-window step that may write confounds the window).
 *   - `split_arguments`: the argument list is cut between its two arguments.
 *   - `split_selection_set`: the selection set is cut before its closing braces.
 *   - `three_way_split`: the operation keyword, the root field and its selection set are three copies.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by `replayCase`
 * (`tp-invariance-replay.mts`) in `tests/request-state-effect-joined-query-copies.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_AK_VARIANTS = {
  joinedQueryCopiesConfounder: ['split_arguments', 'split_selection_set', 'three_way_split'],
} as const
export type R305AKMutatorName = keyof typeof R305_AK_VARIANTS
type V = (typeof R305_AK_VARIANTS)['joinedQueryCopiesConfounder'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The oracle-input tag of a corpus case subject (`replayCase` routes it by its own `paths`). */
const CORPUS_CASE_ORACLE = 'composite_receipt'
const CONFOUNDER_ID = 'ak_joined_query_confounder'

/** The `?query=` copies of each variant: none parses alone, their comma-joined value is one executable mutation. */
const AK_QUERY_COPIES: { readonly [K in V]: readonly string[] } = {
  split_arguments: ['mutation{updateRecord(id:"ak1"', 'value:"ak"){id}}'],
  split_selection_set: ['mutation{updateRecord(id:"ak1",value:"ak"){id', '}}'],
  three_way_split: ['mutation', '{updateRecord(id:"ak1",value:"ak")', '{id}}'],
}

/** The impact claim whose `[before..after]` window the confounder lands in (`null`: none). */
function windowedImpactClaim(c: Rec): Rec | null {
  const claims = Array.isArray(c.claims) ? c.claims.filter(isRec) : []
  return (
    claims.find(
      k =>
        k.kind === 'impact' &&
        str(k.beforeExchangeId) !== null &&
        str(k.afterExchangeId) !== null &&
        str(k.probeExchangeId) !== null,
    ) ?? null
  )
}

function rewrite(s: FuzzSubject, variant: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== CORPUS_CASE_ORACLE || !isRec(s.input))
    return skip('not a corpus case')
  const c = s.input
  const claim = windowedImpactClaim(c)
  if (claim === null) return skip('no before/after impact claim')
  const exchanges = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
  const probe = exchanges.find(x => x.id === claim.probeExchangeId)
  const at = exchanges.findIndex(x => x.id === claim.beforeExchangeId)
  if (probe === undefined || at < 0) return skip('claim exchanges not recorded')
  const personas = Array.isArray(c.personas) ? c.personas.filter(isRec) : []
  const other = personas.map(p => str(p.handle)).find(h => h !== null && h !== probe.persona)
  if (other === undefined || other === null) return skip('no non-probe persona')
  const query = AK_QUERY_COPIES[variant].map(q => `query=${encodeURIComponent(q)}`).join('&')
  const confounder: Rec = {
    id: CONFOUNDER_ID,
    arm: 'control',
    role: 'control',
    method: 'GET',
    pathAndQuery: `/graphql?${query}`,
    persona: other,
    status: 200,
    mediaType: 'application/json',
    responseHeaders: { 'content-type': 'application/json' },
    body: '{"data":{"updateRecord":{"id":"ak1"}}}',
  }
  return done(s, {
    ...c,
    exchanges: [...exchanges.slice(0, at + 1), confounder, ...exchanges.slice(at + 1)],
  })
}

const joinedQueryCopiesConfounder =
  (v: V): Mutate =>
  s =>
    rewrite(s, v)

export const R305_AK_FACTORIES: { readonly [N in R305AKMutatorName]: (v: V) => Mutate } = {
  joinedQueryCopiesConfounder,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 36,
  variants: R305_AK_VARIANTS,
  factories: R305_AK_FACTORIES,
  families: { joinedQueryCopiesConfounder: 'r305_ak_joined_query_copies_confounder' },
} as const satisfies ParameterizedMutatorFamily<R305AKMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
