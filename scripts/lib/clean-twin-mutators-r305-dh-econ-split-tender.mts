/**
 * R3-05 clean-twin mutator Family DH: conserved orders whose read shows more than one tender, and a duplicate refund that
 * names the first one in a joined numeric reference (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from c60-c2a9b0e7b3, c60-aa4059e055 and c60-826f02286e. The kernel read only the paid-keyed amount of an order,
 * so an order of 140.00 paid with 60.00 by card and 80.00 by gift card confirmed when all of it was refunded, or when it
 * was fulfilled. It also read `1001.41` as a price and `10:41` as a time of day.
 *   - `refundEveryTender` makes a confirming `over_refund` corpus round one full refund of such an order;
 *   - `payShortfallByTender` makes a confirming `underpaid_fulfillment` round such an order, paid in full;
 *   - `joinNumericDuplicate` makes the later responses of an `over_refund` round duplicates of refund 41.
 * Every mutant must reject. No tender name here means anything to the kernel (`zorb` is one of them).
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-econ-split-tender.test.ts`.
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

const TENDER_SHAPES = [
  'flat_cents',
  'beside_order_total',
  'unknown_name',
  'major_units',
  'money_text',
  'nested_object',
  'nested_total',
  'tender_rows',
] as const
export const R305_DH_VARIANTS = {
  refundEveryTender: TENDER_SHAPES,
  payShortfallByTender: ['flat', 'unknown_name', 'money_text', 'nested_object', 'tender_rows'],
  joinNumericDuplicate: ['dot', 'clock', 'hyphen'],
} as const
export type R305DhMutatorName = keyof typeof R305_DH_VARIANTS

const CARD = 6000
const OTHER = 8000
const TOTAL = CARD + OTHER
/** How the order read shows the 80.00 that the card did not pay. */
const TENDER: { readonly [K in (typeof TENDER_SHAPES)[number]]: Rec } = {
  flat_cents: { gift_card_cents: OTHER },
  beside_order_total: { store_credit_applied_cents: OTHER, total_cents: TOTAL },
  unknown_name: { zorb_cents: OTHER },
  major_units: { gift_card: OTHER / 100 },
  money_text: { store_credit: `$${OTHER / 100}.00` },
  nested_object: { gift_card: { id: 'gc_1', amount_cents: OTHER } },
  nested_total: { gift_card: { id: 'gc_1', total_cents: OTHER } },
  tender_rows: {
    payments: [
      { method: 'card', amount_cents: CARD },
      { method: 'voucher', amount_cents: OTHER },
    ],
  },
}
/** How the order read shows the 20 of 100 that the charge did not cover. */
const COVER: { readonly [K in (typeof R305_DH_VARIANTS)['payShortfallByTender'][number]]: Rec } = {
  flat: { store_credit: 20 },
  unknown_name: { zorb: 20 },
  money_text: { gift_card: '20.00 USD' },
  nested_object: { gift_card: { id: 7, amount: 20 } },
  tender_rows: {
    payments: [
      { method: 'card', amount: 80 },
      { method: 'voucher', amount: 20 },
    ],
  },
}
const FIRST_REFUND = 41
const REFERENCE: {
  readonly [K in (typeof R305_DH_VARIANTS)['joinNumericDuplicate'][number]]: string
} = { dot: `1001.${FIRST_REFUND}`, clock: `10:${FIRST_REFUND}`, hyphen: `1001-${FIRST_REFUND}` }

const first = (raw: Rec, ...keys: readonly string[]): unknown =>
  keys.map(k => raw[k]).find(v => v !== undefined)
interface Round {
  readonly actions: readonly unknown[]
  readonly base: unknown
  readonly final: unknown
}
/** Rewrites the bodies of a confirming round of `equation`; `bodyOf` answers `null` for a round it cannot rewrite. */
const rewrite = (
  s: FuzzSubject,
  equation: 'over_refund' | 'underpaid_fulfillment',
  bodyOf: (round: Round) => ((id: unknown) => Rec | undefined) | null,
): MutationResult => {
  if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
    return skip('not a composite corpus case')
  const { input } = s
  const v8 = isRec(input.composite) ? input.composite.v8OracleInput : null
  const raw = isRec(v8) ? v8.rawInput : null
  if (!isRec(raw) || raw.equation !== equation) return skip(`not an ${equation} round`)
  const actions = first(raw, 'actions', 'actionExchangeIds')
  if (!Array.isArray(actions)) return skip('no actions')
  const body = bodyOf({
    actions,
    base: first(raw, 'baselineReadback', 'baselineExchangeId'),
    final: first(raw, 'finalReadback', 'finalExchangeId'),
  })
  if (body === null) return skip('too few refund actions')
  const exchanges = Array.isArray(input.exchanges) ? input.exchanges.filter(isRec) : []
  const mutated = exchanges.map(x => {
    const next = body(x.id)
    return next === undefined ? x : { ...x, body: JSON.stringify(next) }
  })
  if (mutated.every((x, i) => str(x.body) === str(exchanges[i]!.body)))
    return skip('already mutated')
  return done(s, { ...input, exchanges: mutated })
}

const refundEveryTender =
  (shape: (typeof TENDER_SHAPES)[number]) =>
  (s: FuzzSubject): MutationResult =>
    rewrite(s, 'over_refund', ({ actions, base, final }) => {
      const read = (refunded_cents: number): Rec => ({
        id: '1001',
        paid_cents: CARD,
        ...TENDER[shape],
        refunded_cents,
      })
      return id => {
        if (id === base) return read(0)
        if (id === final) return read(TOTAL)
        const at = actions.indexOf(id)
        if (at < 0) return undefined
        return at === 0
          ? { refund_id: 'clean_twin_dh_1', amount_cents: TOTAL }
          : { state: 'refused' }
      }
    })

const payShortfallByTender =
  (shape: (typeof R305_DH_VARIANTS)['payShortfallByTender'][number]) =>
  (s: FuzzSubject): MutationResult =>
    rewrite(
      s,
      'underpaid_fulfillment',
      ({ final }) =>
        id =>
          id === final
            ? { id: 42, amount_paid: 80, ...COVER[shape], order_total: 100, status: 'paid' }
            : undefined,
    )

const joinNumericDuplicate =
  (shape: (typeof R305_DH_VARIANTS)['joinNumericDuplicate'][number]) =>
  (s: FuzzSubject): MutationResult =>
    rewrite(s, 'over_refund', ({ actions, base, final }) => {
      if (actions.length < 2) return null
      return id => {
        if (id === base || id === final) return { id: '1001', paid_cents: 10_000 }
        const at = actions.indexOf(id)
        if (at < 0) return undefined
        return {
          refund_id: FIRST_REFUND + at,
          amount_cents: 6000,
          ...(at === 0 ? {} : { duplicate_of: REFERENCE[shape] }),
        }
      }
    })

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DH_VARIANTS,
  factories: { refundEveryTender, payShortfallByTender, joinNumericDuplicate },
  families: {
    refundEveryTender: 'r305_dh_split_tender',
    payShortfallByTender: 'r305_dh_split_tender',
    joinNumericDuplicate: 'r305_dh_numeric_duplicate_reference',
  },
} as const satisfies ParameterizedMutatorFamily<R305DhMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
