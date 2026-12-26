/**
 * C84-W2 (M5): the one value-custody core (pure k2 support leaf).
 *
 * `evaluateValueCustody(view, claim)` decides whether a host-minted value stayed in the custody its channel rule
 * (`custody-channels.ts`) scopes it to, over a read-only `CustodyView` (`custody-view.ts`), with the one carrier
 * matcher (`custody-token.ts`):
 *   - `sole_exchange`: the named exchange's raw request wire witnesses the value (`presence`), and every other exchange's
 *     planes witness its absence. A reply the claim's `replyOrder` places after the value's whole recorded effect is
 *     exempt: it cannot have caused that effect. The same exchange's request planes never are;
 *   - `holder`: every exchange of another holder witnesses its absence.
 * An unsealed outsider, an exhausted decode, or a carrier the view does not hold breaches custody: the core never
 * guesses. A breach names the obligation and the first breaching exchange in transcript order, so the
 * channel's reject map (`custody-reject-map.ts`) keeps the oracle's legacy reject code.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import type { CustodyObligation, CustodyRule } from './custody-channels.ts'
import { custodyWitness } from './custody-token.ts'
import type { CustodyEntry, CustodyView } from './custody-view.ts'

type ScopedRule<S extends CustodyRule['scope']> = Extract<CustodyRule, { readonly scope: S }>

/** A reply provably received only for a request sent after the value's whole recorded effect, or not. */
export type ReplyOrder = 'may_precede_effect' | 'after_effect'
/** One plane group of an outsider exchange the value may be exposed on. */
type CustodyExposure =
  | { readonly plane: 'request'; readonly texts: readonly string[] }
  | { readonly plane: 'reply'; readonly order: ReplyOrder; readonly text: string }

/** One value and the custody its rule requires, bound to the exchange or holder that may carry it. */
type ValueCustodyClaim =
  | (ScopedRule<'sole_exchange'> & {
      readonly value: string
      readonly exchangeId: string
      /** Where another exchange's reply sits against every recorded effect of the value (unproven: may precede). */
      readonly replyOrder: (exchangeId: string) => ReplyOrder
    })
  | (ScopedRule<'holder'> & { readonly value: string; readonly holder: string })

type ValueCustodyOutcome =
  | { readonly kind: 'held' }
  | {
      readonly kind: 'breached'
      readonly obligation: CustodyObligation
      /** The carrier the view cannot witness, or the first outsider that is unsealed or carries the value. */
      readonly exchangeId: string
    }

const HELD: ValueCustodyOutcome = Object.freeze({ kind: 'held' })

const assertNever = (x: never): never => {
  throw new TypeError(`unhandled custody arm: ${JSON.stringify(x)}`)
}

/** The outsider's planes each witness the value's absence (`unsealed` witnesses nothing). */
function outsiderClean(e: CustodyEntry, value: string, order: ReplyOrder): boolean {
  const planes = e.planes()
  if (planes.kind === 'unsealed') return false
  const exposures: readonly CustodyExposure[] = [
    { plane: 'request', texts: planes.request },
    { plane: 'reply', order, text: planes.reply },
  ]
  return exposures.every(x => {
    switch (x.plane) {
      case 'request':
        return custodyWitness(x.texts, value, 'absence')
      case 'reply':
        return x.order === 'after_effect' || custodyWitness([x.text], value, 'absence')
      default:
        return assertNever(x)
    }
  })
}

export function evaluateValueCustody(
  view: CustodyView,
  claim: ValueCustodyClaim,
): ValueCustodyOutcome {
  const breach = (exchangeId: string): ValueCustodyOutcome =>
    Object.freeze({ kind: 'breached', obligation: claim.obligation, exchangeId })
  let insider: (holder: string, exchangeId: string) => boolean
  let replyOrder: (exchangeId: string) => ReplyOrder
  switch (claim.scope) {
    case 'sole_exchange': {
      const carrier = view.entries.find(e => e.exchangeId === claim.exchangeId)
      if (carrier === undefined || !custodyWitness([carrier.wire], claim.value, 'presence'))
        return breach(claim.exchangeId)
      insider = (_, exchangeId) => exchangeId === claim.exchangeId
      replyOrder = claim.replyOrder
      break
    }
    case 'holder':
      insider = holder => holder === claim.holder
      replyOrder = () => 'may_precede_effect'
      break
    default:
      return assertNever(claim)
  }
  for (const e of view.entries) {
    if (insider(e.holder, e.exchangeId)) continue
    if (!outsiderClean(e, claim.value, replyOrder(e.exchangeId))) return breach(e.exchangeId)
  }
  return HELD
}
