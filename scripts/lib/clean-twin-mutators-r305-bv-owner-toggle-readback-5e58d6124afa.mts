/**
 * R3-05 P0 clean-twin mutator Family BV: a write is acknowledged but never stored, and the owner's own value-free `POST`
 * moves the object to the written value (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 pmr-5e58d6124afa: a REST `POST` sent once before and once after the terminal was credited as a read of
 * the terminal's effect, though nothing showed that the `POST` itself leaves the state alone. The mutant takes a
 * confirming composite corpus case whose terminal is a JSON `PUT` / `PATCH` with a JSON object readback, reduces the
 * terminal's answer to a bare ack, and replaces the readback by the same `POST` on a child route around the terminal:
 *   - `toggle`: one `POST` before (the prior record) and the cited one after (the written record);
 *   - `advance_to_final`: one more `POST` after the readback repeats the final state;
 *   - `cycle`: two `POST`s before, each serving another state;
 *   - `queued`: two `POST`s before, each `202 Accepted` with the prior record; the job lands before the `200`.
 * Every mutant must reject: only the `POST` itself moved the object.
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

export const R305_BV_VARIANTS = {
  moveStateByOwnerPost: ['toggle', 'advance_to_final', 'cycle', 'queued'],
} as const
export type R305BvMutatorName = keyof typeof R305_BV_VARIANTS
type V = (typeof R305_BV_VARIANTS)['moveStateByOwnerPost'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The oracle-input tag of a corpus composite case subject. */
const COMPOSITE_RECEIPT_ORACLE = 'composite_receipt'
const READBACK_ID = 'kovo_bv_after'
/** The states served before the terminal, oldest first. */
const PRIOR_STATES: { readonly [K in V]: readonly string[] } = {
  toggle: ['kovo_bv_prior'],
  advance_to_final: ['kovo_bv_prior'],
  cycle: ['kovo_bv_first', 'kovo_bv_prior'],
  queued: ['kovo_bv_prior', 'kovo_bv_prior'],
}

const moveStateByOwnerPost =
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
    const written = terminal.requestJson
    if (served === null || !isRec(written)) return skip('no JSON update read back as a JSON object')
    const path = String(terminal.pathAndQuery).split('?', 1)[0]
    const post = (id: string, state: Rec, status = 200): Rec => ({
      id,
      arm: 'control',
      role: 'control',
      method: 'POST',
      pathAndQuery: `${path}/cycle`,
      persona: readback.persona,
      status,
      mediaType: 'application/json',
      responseHeaders: { 'content-type': 'application/json' },
      body: JSON.stringify({ ...served, ...state }),
      requestJson: { cycle: true },
    })
    const showing = (value: string): Rec =>
      Object.fromEntries(Object.keys(written).map(k => [k, value] as const))
    return done(s, {
      ...c,
      exchanges: [
        ...PRIOR_STATES[v].map((value, i) =>
          post(`kovo_bv_before_${i}`, showing(value), v === 'queued' ? 202 : 200),
        ),
        ...xs
          .filter(x => !cited.includes(x.id))
          .map(x => (x === terminal ? { ...x, body: '{"ok":true}' } : x)),
        post(READBACK_ID, written),
        ...(v === 'advance_to_final' ? [post('kovo_bv_again', written)] : []),
      ],
      composite: { ...comp, postChainReadbackIds: [READBACK_ID] },
    })
  }

/** Per-variant rewrite factories of Family BV. */
export const R305_BV_FACTORIES: { readonly [N in R305BvMutatorName]: (v: V) => Mutate } = {
  moveStateByOwnerPost,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 204,
  variants: R305_BV_VARIANTS,
  factories: R305_BV_FACTORIES,
  families: { moveStateByOwnerPost: 'r305_bv_owner_toggle_readback' },
} as const satisfies ParameterizedMutatorFamily<R305BvMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
