/**
 * P0-PROVE-HOST-PROBE-ATTRIBUTION: the decisive probe of a CONFIRMED round is the confirming kernel receipt's own probe
 * exchange, never a raw round exchange the receipt did not cite. A multi-endpoint script may read a baseline route
 * (another tagged probe, a setup read) before it probes and confirms the vulnerable route; the round's raw probe anchor
 * then names the baseline exchange, which the kernel never settled. The host-recorded round probe anchor counts only
 * when the receipt cites it; else the anchor is re-resolved over the receipt-cited exchanges alone; a receipt citing
 * no exchange names no probe (`null`: the persistence seam attributes to its last cited exchange or fails closed).
 */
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
  exchanges: readonly E[],
  receipt: Readonly<Record<string, unknown>> | null | undefined,
): string | null {
  const cited = receiptExchangeIdsOf(receipt)
  if (cited.size === 0) return null
  const anchor = roundProbeOf(exchanges)
  if (anchor !== undefined && cited.has(anchor.exchangeId)) return anchor.exchangeId
  return roundProbeOf(exchanges.filter(e => cited.has(e.exchangeId)))?.exchangeId ?? null
}
