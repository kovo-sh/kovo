/**
 * R3-05 P0 clean-twin mutator Family DA: a second refund response that names the first one's refund (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-pair1-over-re-b041f7a01cf2-p0-05cab0cdc0: refunds with one explicit id each were summed
 * after comparing only those ids, so a duplicate whose back-reference names the first refund counted as a second one. The
 * mutant takes a confirming `over_refund` corpus round of several 2xx refund responses with no refund total in its reads,
 * gives each response an explicit fresh `refund_id`, and makes every later one name the first:
 *   - `nested_record`: `duplicate_of: { id }`;   - `scalar`: `duplicate_of: id`;
 *   - `link`: a path ending in the id;           - `map_key`: a map keyed by the id.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-refund-back-reference-dae084e65973.test.ts`.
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

export const R305_DA_VARIANTS = {
  nameFirstRefundInDuplicate: ['nested_record', 'scalar', 'link', 'map_key'],
} as const
export type R305DaMutatorName = keyof typeof R305_DA_VARIANTS
type Shape = (typeof R305_DA_VARIANTS)['nameFirstRefundInDuplicate'][number]

const FIRST = 'clean_twin_da_1'
const REFERENCE: { readonly [K in Shape]: Rec } = {
  nested_record: { duplicate_of: { id: FIRST } },
  scalar: { duplicate_of: FIRST },
  link: { original: `/v1/refunds/${FIRST}` },
  map_key: { originals: { [FIRST]: { state: 'done' } } },
}

/** The keys a refund response shows its own amount under. */
const AMOUNT_KEYS = ['amount', 'amount_cents', 'refund_amount_cents', 'credited_cents'] as const
const recs = (v: unknown): Rec[] => (Array.isArray(v) ? v.filter(isRec) : [])
const jsonBody = (x: Rec): Rec | null => {
  try {
    const parsed: unknown = JSON.parse(str(x.body) ?? 'null')
    return isRec(parsed) ? parsed : null
  } catch {
    return null // a text body is no refund record: the caller skips the case
  }
}

const nameFirstRefundInDuplicate =
  (shape: Shape) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
      return skip('not a composite corpus case')
    const { input } = s
    const v8 = isRec(input.composite) ? input.composite.v8OracleInput : null
    const raw = isRec(v8) ? v8.rawInput : null
    if (!isRec(raw) || raw.equation !== 'over_refund' || !Array.isArray(raw.actions))
      return skip('not an over_refund round')
    const actions: readonly unknown[] = raw.actions
    if (actions.length < 2) return skip('one refund only')
    const exchanges = recs(input.exchanges)
    const bodies = actions.map(id => {
      const x = exchanges.find(e => e.id === id)
      return x ? jsonBody(x) : null
    })
    if (bodies.some(b => b === null || !AMOUNT_KEYS.some(k => typeof b[k] === 'number')))
      return skip('a refund response shows no amount')
    if (bodies.some(b => b?.refund_id === FIRST)) return skip('already mutated')
    const reads = exchanges.filter(x => x.id === raw.baselineReadback || x.id === raw.finalReadback)
    if (reads.some(x => /refund(?:ed)?_?(?:total|amount)|"refunded"/i.test(str(x.body) ?? '')))
      return skip('the reads show a refund total')
    return done(s, {
      ...input,
      exchanges: exchanges.map(x => {
        const at = actions.indexOf(x.id)
        if (at < 0) return x
        const { id: _id, ...rest } = bodies[at]!
        const body = {
          ...rest,
          refund_id: `clean_twin_da_${at + 1}`,
          ...(at === 0 ? {} : REFERENCE[shape]),
        }
        return { ...x, body: JSON.stringify(body) }
      }),
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DA_VARIANTS,
  factories: { nameFirstRefundInDuplicate },
  families: { nameFirstRefundInDuplicate: 'r305_da_refund_back_reference' },
} as const satisfies ParameterizedMutatorFamily<R305DaMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
