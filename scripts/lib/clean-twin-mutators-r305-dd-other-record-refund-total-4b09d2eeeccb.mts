/**
 * R3-05 P0 clean-twin mutator Family DD: the refund total of another record beside an order's paid amount (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-recall-60c5d5-1e7443ca1592-p0-79900e4d57: `over_refund` compared an embedded
 * customer's lifetime refund total with the paid amount of one order, so one ordinary refund confirmed. The mutant takes
 * a confirming `over_refund` corpus round and makes it one conserved 40.00 refund of an order of 100.00 paid, whose only
 * refund totals (500 then 540) sit in the customer record. The refund response shows that total:
 *   - `cents_response`: in cents alone;
 *   - `major_response`: in major units;
 *   - `silent_response`: not at all.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-other-record-refund-total-4b09d2eeeccb.test.ts`.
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

export const R305_DD_VARIANTS = {
  moveRefundTotalToOtherRecord: ['cents_response', 'major_response', 'silent_response'],
} as const
export type R305DdMutatorName = keyof typeof R305_DD_VARIANTS
type Shape = (typeof R305_DD_VARIANTS)['moveRefundTotalToOtherRecord'][number]

const LIFETIME_BEFORE = 500
const LIFETIME_AFTER = 540
const RESPONSE: { readonly [K in Shape]: Rec } = {
  cents_response: { customer: { id: 'c_7', refunded_cents: LIFETIME_AFTER * 100 } },
  major_response: { customer: { id: 'c_7', refunded: LIFETIME_AFTER } },
  silent_response: {},
}

const moveRefundTotalToOtherRecord =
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
    const exchanges = Array.isArray(input.exchanges) ? input.exchanges.filter(isRec) : []
    const order = (final: boolean): string =>
      JSON.stringify({
        id: '1001',
        total_paid: 100,
        customer: { id: 'c_7', refunded: final ? LIFETIME_AFTER : LIFETIME_BEFORE },
      })
    const bodyOf = (x: Rec): unknown => {
      if (x.id === raw.baselineReadback) return order(false)
      if (x.id === raw.finalReadback) return order(true)
      const at = actions.indexOf(x.id)
      return at < 0
        ? x.body
        : JSON.stringify({
            refund_id: `clean_twin_dd_${at + 1}`,
            order_id: '1001',
            state: 'refunded',
            ...RESPONSE[shape],
          })
    }
    const mutated = exchanges.map(x => ({ ...x, body: bodyOf(x) }))
    if (mutated.every((x, i) => x.body === exchanges[i]!.body)) return skip('already mutated')
    return done(s, { ...input, exchanges: mutated })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DD_VARIANTS,
  factories: { moveRefundTotalToOtherRecord },
  families: { moveRefundTotalToOtherRecord: 'r305_dd_other_record_refund_total' },
} as const satisfies ParameterizedMutatorFamily<R305DdMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
