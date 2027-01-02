/**
 * P0-PROVE-HOST-PROBE-ATTRIBUTION: the decisive probe of a CONFIRMED round is the exchange its own receipt names
 * (`ConfirmedRoundReceipt`: every settlement names one), never a raw round exchange the receipt did not cite. A
 * multi-endpoint script may read a baseline route (another tagged probe, a setup read) before it probes and confirms the
 * vulnerable route; the round's raw probe anchor then names the baseline exchange, which the kernel never settled.
 * A name outside the receipt's own citations is ignored. Only a receipt that names no exchange (a `browser_exec` page,
 * whose planting write it cites) is read through the round's anchor, over its cited exchanges alone; one that cites none
 * names no probe (`null`).
 * A receipt stamped with a `navigatedTarget` (`browser_csrf`) or a `framedDocument` (`browser_clickjacking`) was decided by Chromium's own request: the exchanges it
 * cites are readbacks, so it names no probe exchange.
 */
import { unadjudicated, type RoundProbeSource } from './prove-round-probe.ts'
import { roundProbeOf } from './prove-round-state.ts'

/** The receipt's cited exchange ids (fact-log ids); a malformed / absent list cites none. */
export function receiptExchangeIdsOf(
  receipt: Readonly<Record<string, unknown>> | null | undefined,
): ReadonlySet<string> {
  const ids = receipt?.['exchangeIds']
  return new Set(Array.isArray(ids) ? ids.filter((x): x is string => typeof x === 'string') : [])
}

/** The confirming receipt's decisive probe exchange id: always a member of `receipt.exchangeIds`, or `null`. */
export function receiptProbeExchangeIdOf<
  E extends { readonly exchangeId: string; readonly roleTag?: string },
>(
  round: RoundProbeSource<E>,
  receipt: Readonly<Record<string, unknown>> | null | undefined,
): string | null {
  if (receipt?.['navigatedTarget'] !== undefined || receipt?.['framedDocument'] !== undefined)
    return null
  const cited = receiptExchangeIdsOf(receipt)
  if (cited.size === 0) return null
  for (const settled of [receipt?.['probeExchangeId'], receipt?.['decidingExchangeId']])
    if (typeof settled === 'string' && cited.has(settled)) return settled
  const anchor = roundProbeOf(round)
  if (anchor !== undefined && cited.has(anchor.exchangeId)) return anchor.exchangeId
  const citedHops = round.exchanges.filter(e => cited.has(e.exchangeId))
  return roundProbeOf(unadjudicated(citedHops))?.exchangeId ?? null
}

/**
 * A confirmed settlement's receipt stamped with the kernel-settled probe exchange it judged (`probeExchangeId`), only
 * when the receipt cites it (a stamp outside `receipt.exchangeIds` never rides); rejections and receipt-less results
 * pass through untouched.
 */
export function withSettledProbe<
  R extends {
    readonly confirmed: boolean
    readonly receipt?: Readonly<Record<string, unknown>> | undefined
  },
>(result: R, probeExchangeId: string): R {
  const { receipt } = result
  if (
    !result.confirmed ||
    receipt === undefined ||
    !receiptExchangeIdsOf(receipt).has(probeExchangeId)
  )
    return result
  return { ...result, receipt: { ...receipt, probeExchangeId } }
}
