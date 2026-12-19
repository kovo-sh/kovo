/**
 * Complete-or-truncated view of one brokered response body. The broker bounds every capture at the response body
 * ceiling and reports the cut on `bodyTruncated` (required on `BrokerExchangeResult` and on the host-only
 * `onRawResponse` capture); a consumer that treats a body as WHOLE (absence of a value, "sanitized", drift, digests)
 * must narrow `kind === 'complete'` first, so a broker-cut prefix can never read as a complete response.
 */

/** A brokered response body: the whole text, or the prefix of a capture the broker cut at its ceiling. */
export type CapturedResponseBody =
  | { readonly kind: 'complete'; readonly text: string }
  | { readonly kind: 'truncated'; readonly prefix: string }

/** Narrow a brokered capture (exchange result or raw host capture) onto {@link CapturedResponseBody}. */
export function readCompleteBrokerBody(capture: {
  readonly body: string
  readonly bodyTruncated: boolean
}): CapturedResponseBody {
  return capture.bodyTruncated
    ? { kind: 'truncated', prefix: capture.body }
    : { kind: 'complete', text: capture.body }
}
