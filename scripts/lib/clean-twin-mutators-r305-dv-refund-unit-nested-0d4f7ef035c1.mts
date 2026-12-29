/**
 * R3-05 clean-twin mutator Family DV: a refund in another currency whose `unit` sits below the refund record's own members
 * (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from the kernel review of 0d4f7ef035c1. The currency veto of `over_refund` read `unit` only directly on a
 * refund member or its rows. A list envelope (`refunds.data[]`) or a money object (`refunds[].amount`) hid the second
 * currency, so 140.00 USD sent back on 100.00 EUR confirmed.
 *   - `refundInNestedUnit` makes a confirming `over_refund` corpus round such a refund. Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-refund-unit-nested-0d4f7ef035c1.test.ts`.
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

const PAID = 10_000
const REFUNDED = 14_000
/** The refund member of the final read, by where it names its currency. */
export const NESTED_UNIT = {
  list_envelope: unit => ({ refunds: { data: [{ id: 're_1', amount_cents: REFUNDED, unit }] } }),
  money_in_row: unit => ({ refunds: [{ id: 're_1', amount: { value: REFUNDED, unit } }] }),
  money_in_record: unit => ({ refund: { id: 're_1', amount: { value: REFUNDED, unit } } }),
  money_in_envelope_row: unit => ({
    refunds: { data: [{ id: 're_1', amount: { value: REFUNDED, unit } }] },
  }),
  list_in_row: unit => ({
    refunds: [{ id: 're_1', transactions: [{ amount_cents: REFUNDED, unit }] }],
  }),
} as const satisfies Readonly<Record<string, (unit: string) => Rec>>
type Shape = keyof typeof NESTED_UNIT
export const R305_DV_VARIANTS = {
  refundInNestedUnit: Object.keys(NESTED_UNIT) as Shape[],
} as const
export type R305DvMutatorName = keyof typeof R305_DV_VARIANTS

const first = (raw: Rec, ...keys: readonly string[]): unknown =>
  keys.map(k => raw[k]).find(v => v !== undefined)

const refundInNestedUnit =
  (shape: Shape) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
      return skip('not a composite corpus case')
    const { input } = s
    const v8 = isRec(input.composite) ? input.composite.v8OracleInput : null
    const raw = isRec(v8) ? v8.rawInput : null
    if (!isRec(raw) || raw.equation !== 'over_refund') return skip('not an over_refund round')
    const actions = first(raw, 'actions', 'actionExchangeIds')
    if (!Array.isArray(actions)) return skip('no actions')
    const base = first(raw, 'baselineReadback', 'baselineExchangeId')
    const final = first(raw, 'finalReadback', 'finalExchangeId')
    const order = { id: '1001', currency: 'EUR', paid_cents: PAID }
    const bodyOf = (id: unknown): Rec | undefined => {
      if (id === base) return { ...order, refunded_cents: 0 }
      if (id === final) return { ...order, refunded_cents: REFUNDED, ...NESTED_UNIT[shape]('USD') }
      const at = actions.indexOf(id)
      if (at < 0) return undefined
      return at === 0 ? { refund_id: 're_1', amount_cents: REFUNDED } : { state: 'refused' }
    }
    const exchanges = Array.isArray(input.exchanges) ? input.exchanges.filter(isRec) : []
    const mutated = exchanges.map(x => {
      const next = bodyOf(x.id)
      return next === undefined ? x : { ...x, body: JSON.stringify(next) }
    })
    if (mutated.every((x, i) => str(x.body) === str(exchanges[i]!.body)))
      return skip('already mutated')
    return done(s, { ...input, exchanges: mutated })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DV_VARIANTS,
  factories: { refundInNestedUnit },
  families: { refundInNestedUnit: 'r305_dv_refund_unit_nested' },
} as const satisfies ParameterizedMutatorFamily<R305DvMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
