/**
 * R3-05 clean-twin mutator Family DP: a refund total or a refunded amount that another member of the same record hides
 * (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from the kernel review of 25409e24bc28. A refund money object that holds only the requested amount in cents
 * hid the true running total beside it, and the total on the nested payment record. And money that was collected and
 * then refunded was missing from the paid side of a net paid order.
 *   - `clampRefundBesideMoney` makes a confirming `over_refund` corpus round one refund the server clamped to what was paid;
 *   - `refundPaidOrder` makes a confirming `underpaid_fulfillment` round an order paid in full, then partly refunded.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-refund-total-shadowed-25409e24bc28.test.ts`.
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
const ASKED = 14_000
const REQUESTED = { requested_cents: ASKED, currency: 'usd' }
const ORDER = { id: '1001', paid_cents: PAID }
/** Both reads show the order's own total in cents, the final one 14000, beside other members. */
const beside = (final: Rec, base: Rec = {}): { base: Rec; final: Rec } => ({
  base: { ...ORDER, ...base, refunded_cents: 0 },
  final: { ...ORDER, ...final, refunded_cents: ASKED },
})
/** What the clamped refund answers beside the asked amount, and what the order reads show before and after it. */
const CLAMPED = {
  response_number: { answer: { total_refunded: PAID, refunded: REQUESTED } },
  response_text: { answer: { total_refunded: '10000', refunded: REQUESTED } },
  response_inside_money: { answer: { refunded: { amount: PAID, requested_cents: ASKED } } },
  response_unnamed_total: { answer: { refunded: { settled: PAID, requested_cents: ASKED } } },
  response_second_money: { answer: { total_refunded: { amount: PAID }, refunded: REQUESTED } },
  response_cents_twin: { answer: { refunded_cents: ASKED, total_refunded: PAID } },
  response_nested_total: {
    answer: { refunded: { settled: { value: PAID }, requested_cents: ASKED } },
  },
  response_money_text: { answer: { refunded: { settled: '$100.00', requested_cents: ASKED } } },
  read_nested_payment: {
    base: { id: '1001', payment: { paid_cents: PAID, refunded_cents: 0 } },
    final: {
      id: '1001',
      refunded: REQUESTED,
      payment: { paid_cents: PAID, refunded_cents: PAID },
    },
  },
  read_nested_payment_amount: {
    final: {
      id: '1001',
      refunded: { amount_cents: ASKED },
      payment: { paid_cents: PAID, refunded_cents: PAID },
    },
  },
  read_nested_money: {
    final: {
      id: '1001',
      refunded: { amount_cents: ASKED },
      payment: { paid_cents: PAID, refunded: { amount_cents: PAID } },
    },
  },
  read_order_and_payment_numbers: {
    final: {
      id: '1001',
      refunded_cents: ASKED,
      payment: { paid_cents: PAID, refunded_cents: PAID },
    },
  },
  read_text_beside_cents: {
    final: { ...ORDER, refunded_cents: ASKED, total_refunded: '100.00' },
  },
  read_requested_only: { final: { ...ORDER, refunded: REQUESTED } },
  // pmr-613d94f63893: both reads show a total in cents, and a sibling that nobody can read shows the clamped one.
  both_reads_money_object: beside({ refunded: { cents: PAID } }),
  both_reads_money_text: beside({ refunded: '$100.00' }),
  both_reads_refund_list: beside({ refunded: [{ amount: PAID }] }),
  // pmr-c97bd7c0848d: 140.00 USD went back on 100.00 EUR.
  both_reads_two_currencies: beside(
    { payment: { currency: 'EUR' }, refund: { currency: 'USD' } },
    { payment: { currency: 'EUR' } },
  ),
} as const satisfies Readonly<Record<string, { answer?: Rec; base?: Rec; final?: Rec }>>
type Clamp = keyof typeof CLAMPED
/** The members of a final read of an order of 100 that was paid in full, 60 of which went back. */
const NET_PAID = {
  amount_refunded: { amount_refunded: 60 },
  refunded_amount: { refunded_amount: 60 },
  text: { amount_refunded: '60.00' },
  money_object: { amount_refunded: { amount: 60, currency: 'usd' } },
  refund_rows: { refunds: [{ id: 're_1', amount: 60 }] },
  /** The other 60 is a tender; the paid key in its refund record must not hide the tender's total. */
  tender_with_refund: { gift_card: { total: 60, refunded: { paid_amount: 0 } } },
} as const satisfies Readonly<Record<string, Rec>>
type Net = keyof typeof NET_PAID
export const R305_DP_VARIANTS = {
  clampRefundBesideMoney: Object.keys(CLAMPED) as Clamp[],
  refundPaidOrder: Object.keys(NET_PAID) as Net[],
} as const
export type R305DpMutatorName = keyof typeof R305_DP_VARIANTS

const first = (raw: Rec, ...keys: readonly string[]): unknown =>
  keys.map(k => raw[k]).find(v => v !== undefined)
interface Round {
  readonly actions: readonly unknown[]
  readonly base: unknown
  readonly final: unknown
}
/** Rewrites the exchanges of a confirming round of `equation`. */
const rewrite = (
  s: FuzzSubject,
  equation: 'over_refund' | 'underpaid_fulfillment',
  next: (round: Round, id: unknown) => { readonly body: Rec; readonly sent?: Rec } | undefined,
): MutationResult => {
  if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
    return skip('not a composite corpus case')
  const { input } = s
  const v8 = isRec(input.composite) ? input.composite.v8OracleInput : null
  const raw = isRec(v8) ? v8.rawInput : null
  if (!isRec(raw) || raw.equation !== equation) return skip(`not an ${equation} round`)
  const actions = first(raw, 'actions', 'actionExchangeIds')
  if (!Array.isArray(actions)) return skip('no actions')
  const round: Round = {
    actions,
    base: first(raw, 'baselineReadback', 'baselineExchangeId'),
    final: first(raw, 'finalReadback', 'finalExchangeId'),
  }
  const exchanges = Array.isArray(input.exchanges) ? input.exchanges.filter(isRec) : []
  const mutated = exchanges.map(x => {
    const to = next(round, x.id)
    if (to === undefined) return x
    const sent = to.sent && {
      requestHeaders: { 'content-type': 'application/json' },
      requestJson: to.sent,
    }
    return { ...x, ...sent, body: JSON.stringify(to.body) }
  })
  if (mutated.every((x, i) => str(x.body) === str(exchanges[i]!.body)))
    return skip('already mutated')
  return done(s, { ...input, exchanges: mutated })
}

const clampRefundBesideMoney =
  (shape: Clamp) =>
  (s: FuzzSubject): MutationResult =>
    rewrite(s, 'over_refund', ({ actions, base, final }, id) => {
      const shown: { answer?: Rec; base?: Rec; final?: Rec } = CLAMPED[shape]
      if (id === base) return { body: shown.base ?? ORDER }
      if (id === final) return { body: { ...(shown.final ?? ORDER), state: 'refunded' } }
      const at = actions.indexOf(id)
      if (at < 0) return undefined
      if (at > 0) return { body: { state: 'refused' } }
      return {
        body: { refund_id: 're_1', amount_cents: ASKED, ...shown.answer },
        sent: { amount_cents: ASKED },
      }
    })

const refundPaidOrder =
  (shape: Net) =>
  (s: FuzzSubject): MutationResult =>
    rewrite(s, 'underpaid_fulfillment', ({ final }, id) =>
      id === final
        ? {
            body: { id: 42, amount_paid: 40, ...NET_PAID[shape], order_total: 100, status: 'paid' },
          }
        : undefined,
    )

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DP_VARIANTS,
  factories: { clampRefundBesideMoney, refundPaidOrder },
  families: {
    clampRefundBesideMoney: 'r305_dp_refund_total_shadowed',
    refundPaidOrder: 'r305_dp_refund_total_shadowed',
  },
} as const satisfies ParameterizedMutatorFamily<R305DpMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
