/**
 * P0-PROVE-HOST-PROBE-ATTRIBUTION: the decisive probe of a CONFIRMED round is the confirming kernel receipt's own probe
 * exchange, never a raw round exchange the receipt did not cite. A multi-endpoint script may read a baseline route
 * (another tagged probe, a setup read) before it probes and confirms the vulnerable route; the round's raw probe anchor
 * then names the baseline exchange, which the kernel never settled. The host-recorded round probe anchor counts only
 * when the receipt cites it; else the anchor is re-resolved over the receipt-cited exchanges alone; a receipt citing
 * no exchange names no probe (`null`: the persistence seam attributes to its last cited exchange or fails closed).
 * A settlement that knows the kernel's own probe input stamps it as `receipt.probeExchangeId` ({@link
 * withSettledProbe}); a stamp the receipt cites wins over the round anchor, a stamp outside the receipt is ignored.
 * A receipt stamped with a `navigatedTarget` (`browser_csrf`) was decided by Chromium's own request: the exchanges it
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
  if (receipt?.['navigatedTarget'] !== undefined) return null
  const cited = receiptExchangeIdsOf(receipt)
  if (cited.size === 0) return null
  const settled = receipt?.['probeExchangeId']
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
