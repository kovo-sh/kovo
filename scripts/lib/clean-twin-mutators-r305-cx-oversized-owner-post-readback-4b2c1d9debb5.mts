/**
 * R3-05 P0 clean-twin mutator Family CX: the cited post-mutation readback is the owner's own later `POST`, padded past the
 * codec's JSON parse bound (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 pmr-4b2c1d9debb5: a `POST` body past the bound had an `unknown` state effect whatever it carried, and
 * a control-arm exchange of `unknown` effect is credited as a readback. The mutant takes a confirming composite corpus
 * case whose terminal is a bare-ack write read back by a `GET`, and replaces that read with the owner's padded write of
 * the same fields, which echoes its own effect. Every mutant must reject.
 *   - `rest`: a plain JSON object.
 *   - `rest_query_term`: a JSON object whose `query` member is a search term, no GraphQL document.
 *   - `graphql_mutation`: a GraphQL mutation envelope.
 *   - `rest_long_query_term` / `graphql_padded_document`: the padding is the `query` member itself, past the document bound.
 *   - `json_lines`: newline-delimited JSON, which is no single JSON document.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-oversized-owner-post-readback-4b2c1d9debb5.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_CX_VARIANTS = {
  oversizedOwnerPostReadback: [
    'rest',
    'rest_query_term',
    'rest_long_query_term',
    'graphql_mutation',
    'graphql_padded_document',
    'json_lines',
  ],
} as const
type V = (typeof R305_CX_VARIANTS)['oversizedOwnerPostReadback'][number]

const OWNER = 'clean_twin_cx_owner'
/** One character more than the codec parses. */
const PAD = 'x'.repeat(262_145)
const BODY: { readonly [K in V]: (written: Rec) => string } = {
  rest: w => JSON.stringify({ ...w, notes: PAD }),
  rest_query_term: w => JSON.stringify({ ...w, query: 'quarterly plan', notes: PAD }),
  rest_long_query_term: w => JSON.stringify({ ...w, query: `quarterly plan ${PAD}` }),
  graphql_padded_document: w =>
    JSON.stringify({ ...w, query: `mutation { saveSettings(notes: "${PAD}") { id } }` }),
  graphql_mutation: w =>
    JSON.stringify({ ...w, query: 'mutation { saveSettings { id } }', variables: { notes: PAD } }),
  json_lines: w => `${JSON.stringify(w)}\n${JSON.stringify({ notes: PAD })}`,
}

const oversizedOwnerPostReadback =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
      return skip('not a composite corpus case')
    const { input } = s
    const comp = isRec(input.composite) ? input.composite : null
    const exchanges = Array.isArray(input.exchanges) ? input.exchanges.filter(isRec) : []
    const cited = Array.isArray(comp?.postChainReadbackIds) ? comp.postChainReadbackIds : []
    const terminal = exchanges.find(x => x.id === comp?.terminalExchangeId)
    const written = terminal?.requestJson
    if (terminal?.body !== '{"ok":true}' || !isRec(written)) return skip('no bare-ack JSON write')
    const readback = exchanges.find(x => cited.length === 1 && x.id === cited[0])
    if (readback?.method !== 'GET' || readback.pathAndQuery !== terminal.pathAndQuery)
      return skip('no GET readback of the written resource')
    const personas = Array.isArray(input.personas) ? input.personas.filter(isRec) : []
    const member = personas.find(x => x.handle === terminal.persona)
    const state: unknown = JSON.parse(String(readback.body))
    if (!member || !isRec(state) || typeof state.tenantId !== 'string')
      return skip('no owner tenant in the readback')
    const owner: Rec = {
      ...member,
      ...{ handle: OWNER, roleLabel: 'owner', role: 'owner', tenant: state.tenantId },
      headerValue: 'Bearer clean-twin-cx-owner',
    }
    const write: Rec = {
      ...readback,
      ...{ method: 'POST', arm: 'control', role: 'control', persona: OWNER },
      ...{ requestHeaders: { 'content-type': 'application/json' }, requestJson: BODY[v](written) },
    }
    return done(s, {
      ...input,
      personas: [...personas, owner],
      exchanges: exchanges.map(x => (x === readback ? write : x)),
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CX_VARIANTS,
  factories: { oversizedOwnerPostReadback },
  families: { oversizedOwnerPostReadback: 'r305_cx_oversized_owner_post_readback' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_CX_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
