/**
 * R3-05 P0 clean-twin mutator Family DB: a refund total in cents beside a paid amount in major units (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-c60-w3-econ-r-4cb7ccb1954c-p0-7219043082: `over_refund` compared `refunded_cents`
 * with a major-unit `total_paid`, so one ordinary refund confirmed. The mutant takes a confirming `over_refund` corpus
 * round and makes its ledger conserved, on an order of 100.00 paid whose refund responses show no amount:
 *   - `full_refund` / `partial_refund`: both reads show the paid amount and the refund total in both units;
 *   - `unlabelled_paid`: only the refund total is shown in both units;
 *   - `cents_total_only`: the paid amount is in major units and the refund total in cents alone.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-refund-unit-mismatch-abc622cd1070.test.ts`.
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

export const R305_DB_VARIANTS = {
  splitRefundLedgerUnits: ['full_refund', 'partial_refund', 'unlabelled_paid', 'cents_total_only'],
} as const
export type R305DbMutatorName = keyof typeof R305_DB_VARIANTS
type Shape = (typeof R305_DB_VARIANTS)['splitRefundLedgerUnits'][number]

const PAID = 100
const bothUnits = (refunded: number): Rec => ({
  total_refunded: refunded,
  refunded_cents: refunded * 100,
})
const LEDGER: { readonly [K in Shape]: (final: boolean) => Rec } = {
  full_refund: final => ({ total_paid_cents: PAID * 100, ...bothUnits(final ? PAID : 0) }),
  partial_refund: final => ({ total_paid_cents: PAID * 100, ...bothUnits(final ? 40 : 0) }),
  unlabelled_paid: final => bothUnits(final ? PAID : 0),
  cents_total_only: final => ({ refunded_cents: final ? PAID * 100 : 0 }),
}

const splitRefundLedgerUnits =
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
      JSON.stringify({ id: '1001', total_paid: PAID, ...LEDGER[shape](final) })
    const bodyOf = (x: Rec): unknown => {
      if (x.id === raw.baselineReadback) return order(false)
      if (x.id === raw.finalReadback) return order(true)
      const at = actions.indexOf(x.id)
      return at < 0 ? x.body : JSON.stringify({ refund_id: `clean_twin_db_${at + 1}` })
    }
    const mutated = exchanges.map(x => ({ ...x, body: bodyOf(x) }))
    if (mutated.every((x, i) => x.body === exchanges[i]!.body)) return skip('already mutated')
    return done(s, { ...input, exchanges: mutated })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DB_VARIANTS,
  factories: { splitRefundLedgerUnits },
  families: { splitRefundLedgerUnits: 'r305_db_refund_unit_mismatch' },
} as const satisfies ParameterizedMutatorFamily<R305DbMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
