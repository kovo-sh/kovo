/**
 * R3-05 shared cited-origin binding for `verifyReceipt` (QA shift-left 417d72c23 rows n31 / n32).
 *
 * Every host record a receipt cites, meaning each transcript exchange and each browser trace, must sit on
 * the receipt target origin. Before this check existed, the impact rule only compared control and probe
 * origins with each other (D2=B parity), so a fully foreign-origin control/probe pair still confirmed
 * (n31). The browser rule never read `trace.origin` at all, so a sink trace recorded on another origin
 * confirmed (n32). Both rules, plus the Lens 04 `auth_bypass` / `conserved_balance` callers, now go through
 * this one check.
 *
 * Origins are compared through the kernel's canonical `normalizeExchangeOrigin` (WHATWG URL origin, so
 * no new regex or wordlist). The check fails closed:
 *   - an exchange's host-stamped `origin`, when present, must normalize to the target origin;
 *   - an absolute-URL request target (`step.pathAndQuery` / `step.route`) must also be on the target origin;
 *   - a browser trace must carry a parseable origin equal to the target origin (it is a required field);
 *   - an unparseable target origin binds nothing.
 * An exchange with neither a stamped origin nor an absolute-URL target carries no origin claim. It is left
 * to the rule's own parity checks, as the Lens 04 check already did.
 *
 * The module imports nothing. The caller passes in the canonical normalizer, which in production is
 * `normalizeExchangeOrigin`. This keeps the leaf outside the kernel's shrink-only file SCC.
 */

/** A cited transcript exchange as the binding check reads it (`ReceiptTranscriptEntry` subset). */
export interface OriginBoundExchange {
  readonly exchangeId: string
  readonly origin?: string
  readonly step: { readonly pathAndQuery?: string | null; readonly route?: string | null }
}

/** A cited host-recorded browser trace (`ReceiptBrowserTrace` subset). */
export interface OriginBoundBrowserTrace {
  readonly id: string
  readonly origin: string
}

/**
 * The canonical exchange-origin normalizer (`normalizeExchangeOrigin`). It returns the lowercase WHATWG origin,
 * `null` when the record carries no origin claim, and `''` when the origin is unparseable or opaque.
 */
export type ExchangeOriginNormalizer = (record: {
  readonly origin?: string | null
  readonly step?: { readonly pathAndQuery?: string | null; readonly route?: string | null } | null
}) => string | null

/**
 * Returns the rejection reason for the first cited exchange or browser trace that is not bound to
 * `targetOrigin`, or `null` when every cited record is bound.
 */
export function citedOriginGap(
  normalizeExchangeOrigin: ExchangeOriginNormalizer,
  targetOrigin: string,
  exchanges: readonly OriginBoundExchange[],
  traces: readonly OriginBoundBrowserTrace[],
): string | null {
  const target = normalizeExchangeOrigin({ origin: targetOrigin })
  const onTarget = (origin: string | null): boolean => Boolean(target) && origin === target
  const off = exchanges.find(entry => {
    if (entry.origin && !onTarget(normalizeExchangeOrigin({ origin: entry.origin }))) return true
    const requestTarget = normalizeExchangeOrigin({ step: entry.step })
    return requestTarget !== null && !onTarget(requestTarget)
  })
  if (off) return `Cited exchange ${off.exchangeId} origin does not match the receipt target.`
  const offTrace = traces.find(
    trace => !onTarget(normalizeExchangeOrigin({ origin: trace.origin })),
  )
  return offTrace
    ? `Cited browser trace ${offTrace.id} origin does not match the receipt target.`
    : null
}
