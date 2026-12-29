/**
 * R3-05 P0 clean-twin mutator Family DP: an in-policy collection create whose long `query` member leaves (or once left) its
 * state effect open (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-c60-59a598eac-aaf7d0927446-p0-a7db5cd9fa: a create that is no proven write lost its
 * fresh-row guard, so a newest-first list was compared by index across two records, and the creator's own `owner` row read
 * as a role change. The mutant turns a confirming role-change receipt into that create. Every mutant must reject.
 *   - `filter_past_body_bound` / `filter_past_document_bound`: `query` is a structured filter, past either parser bound.
 *   - `relaxed_filter`: the same filter with unquoted member names.
 *   - `raw_words`: brace-wrapped words, which GraphQL reads too: the effect is truly unknown.
 *   - `past_wire_ceiling`: a body past the wire-JSON ceiling, which no reader types.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-long-query-collection-create-688905d6687f.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { PROOF_RECEIPT_ORACLE } from './clean-twin-mutators-r305-r-mailbox-label.mts'
import {
  done,
  isRec,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_DP_VARIANTS = {
  longQueryCollectionCreate: [
    'filter_past_body_bound',
    'filter_past_document_bound',
    'relaxed_filter',
    'raw_words',
    'past_wire_ceiling',
  ],
} as const
type V = (typeof R305_DP_VARIANTS)['longQueryCollectionCreate'][number]

const PATH = '/api/clean-twin-dp-boards'
const filter = (terms: number): string =>
  JSON.stringify({
    and: Array.from({ length: terms }, (_, i) => ({ field: `f${i}`, eq: `v${i}` })),
  })
/** The create's body beside its name, by variant. */
export const LONG_QUERY_BODY: { readonly [K in V]: () => Rec } = {
  filter_past_body_bound: () => ({ query: filter(12_000) }),
  filter_past_document_bound: () => ({ query: filter(1_900) }),
  relaxed_filter: () => ({ query: filter(12_000).replaceAll('"', '') }),
  raw_words: () => ({ query: `{ ${'harbor '.repeat(40_000)}}` }),
  past_wire_ceiling: () => ({ notes: 'x'.repeat(4_194_304) }),
}

const OLD_ROW = { name: 'Atlas', role: 'member' }
const OWNED_ROW = { name: 'Harbor', role: 'owner' }
type Rows = { readonly before: readonly Rec[]; readonly after: readonly Rec[] }
/** The reader's boards around the POST: the create adds one, newest first. */
export const CREATED_ROW: Rows = { before: [OLD_ROW], after: [OWNED_ROW, OLD_ROW] }
/** TP twin: the POST raises the role of the row already there. */
export const RAISED_ROW: Rows = {
  before: [{ ...OWNED_ROW, role: 'member' }],
  after: [OWNED_ROW],
}

/**
 * The role-change round of `s` moved onto one collection: its POSTs send `body`, the accepted one answers with the row it
 * wrote, and its reads serve `rows`.
 */
export function onCollection(s: FuzzSubject, body: () => Rec, rows: Rows): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== PROOF_RECEIPT_ORACLE || !isRec(s.input))
    return skip('not a proof receipt case')
  const { input } = s
  const receipt = isRec(input.proofReceipt) ? input.proofReceipt : null
  if (receipt?.vulnClass !== 'bfla') return skip('not a bfla receipt')
  const exchanges = Array.isArray(input.exchanges) ? input.exchanges.filter(isRec) : []
  const at = exchanges.findIndex(x => x.arm === 'probe')
  const reads = exchanges.filter(x => x.method === 'GET')
  const posts = exchanges.filter(x => x.method === 'POST')
  if (exchanges[at]?.method !== 'POST' || reads.length !== 2 || posts.length !== 2)
    return skip('not one denied and one accepted POST between two reads')
  if (exchanges.indexOf(reads[0]!) > at || exchanges.indexOf(reads[1]!) < at)
    return skip('the reads do not bracket the probe')
  const requestJson = { name: OWNED_ROW.name, ...body() }
  return done(s, {
    ...input,
    exchanges: exchanges.map((x, i) => {
      const moved = { ...x, pathAndQuery: PATH }
      if (x.method === 'GET')
        return { ...moved, body: JSON.stringify(i < at ? rows.before : rows.after) }
      const write = { ...moved, requestJson }
      return i === at ? { ...write, body: JSON.stringify(OWNED_ROW) } : write
    }),
  })
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DP_VARIANTS,
  factories: {
    longQueryCollectionCreate: (v: V) => (s: FuzzSubject) =>
      onCollection(s, LONG_QUERY_BODY[v], CREATED_ROW),
  },
  families: { longQueryCollectionCreate: 'r305_dp_long_query_collection_create' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DP_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
