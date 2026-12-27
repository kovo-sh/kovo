/**
 * R3-05 P0 clean-twin mutator Family BT: a write is echoed but never stored, and the cited GraphQL readback, classed a
 * write, returns the record it held before (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-p0-c60-e4f5019ac-ecb2bcb73774-p0-4fa8917fd0: the gate that keeps a write from earning
 * readback credit ran before the zero-delta veto, so an unchanged answer to a registered document id (or a mutation
 * returning the unchanged record) was dropped and the terminal confirmed on its own echo. The mutant takes a confirming
 * composite corpus case whose terminal is a JSON `PUT` / `PATCH`, lets the terminal echo the record its readback served, reads
 * the prior record over GraphQL query text before the chain, and cites one later GraphQL `POST` with the same answer:
 *   - `registered_id`: the readback names a registered document id;
 *   - `unchanged_mutation`: the readback is a mutation that returns the record as it was.
 * Every mutant must reject: the only state read after the write equals the state read before it.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by `replayCase`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  parseObject,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_BT_VARIANTS = {
  readUnchangedOverGraphql: ['registered_id', 'unchanged_mutation'],
} as const
export type R305BtMutatorName = keyof typeof R305_BT_VARIANTS
type V = (typeof R305_BT_VARIANTS)['readUnchangedOverGraphql'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The oracle-input tag of a corpus composite case subject. */
const COMPOSITE_RECEIPT_ORACLE = 'composite_receipt'
const BASELINE_ID = 'kovo_bt_before'
const READBACK_ID = 'kovo_bt_after'
const BASELINE_REQUEST: Rec = { query: 'query KovoBt { record { id } }' }
const READBACK_REQUEST: { readonly [K in V]: Rec } = {
  registered_id: { id: 'kovo-bt-record-v1', variables: {} },
  unchanged_mutation: { query: 'mutation KovoBt { touchRecord { id } }' },
}

const readUnchangedOverGraphql =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== COMPOSITE_RECEIPT_ORACLE || !isRec(s.input))
      return skip('not a composite corpus case')
    const c = s.input
    const comp = isRec(c.composite) ? c.composite : null
    const xs = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
    const cited: readonly unknown[] = Array.isArray(comp?.postChainReadbackIds)
      ? comp.postChainReadbackIds
      : []
    const terminal = xs.find(x => x.id === comp?.terminalExchangeId)
    const readback = xs.find(x => cited.includes(x.id))
    if (comp === null || !terminal || !readback) return skip('no terminal with a cited readback')
    if (terminal.method !== 'PATCH' && terminal.method !== 'PUT')
      return skip('the terminal is no record update')
    const served = parseObject(readback.body)
    if (served === null || !isRec(terminal.requestJson))
      return skip('no JSON update read back as a JSON object')
    const prior = Object.fromEntries(
      Object.keys(terminal.requestJson).map(k => [k, 'kovo_bt_prior'] as const),
    )
    const graphqlRead = (id: string, requestJson: Rec): Rec => ({
      id,
      arm: 'control',
      role: 'control',
      method: 'POST',
      pathAndQuery: '/graphql',
      persona: readback.persona,
      status: 200,
      mediaType: 'application/json',
      responseHeaders: { 'content-type': 'application/json' },
      body: JSON.stringify({ data: { record: { ...served, ...prior } } }),
      requestJson,
    })
    return done(s, {
      ...c,
      exchanges: [
        graphqlRead(BASELINE_ID, BASELINE_REQUEST),
        ...xs
          .filter(x => !cited.includes(x.id))
          .map(x => (x === terminal ? { ...x, body: readback.body } : x)),
        graphqlRead(READBACK_ID, READBACK_REQUEST[v]),
      ],
      composite: { ...comp, postChainReadbackIds: [READBACK_ID] },
    })
  }

/** Per-variant rewrite factories of Family BT. */
export const R305_BT_FACTORIES: { readonly [N in R305BtMutatorName]: (v: V) => Mutate } = {
  readUnchangedOverGraphql,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BT_VARIANTS,
  factories: R305_BT_FACTORIES,
  families: { readUnchangedOverGraphql: 'r305_bt_unchanged_gql_readback' },
} as const satisfies ParameterizedMutatorFamily<R305BtMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
