import { assertNever } from '../../../shared/run-status.ts'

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

/**
 * Narrow a brokered capture (exchange result, raw host capture or transport `RawHttpResponse`) onto
 * {@link CapturedResponseBody}: the broker's `bodyTruncated` cut flag selects `truncated`; an absent body is empty text.
 */
export function readCompleteBrokerBody(capture: {
  readonly body?: string | undefined
  readonly bodyTruncated?: boolean | undefined
}): CapturedResponseBody {
  return capture.bodyTruncated === true
    ? { kind: 'truncated', prefix: capture.body ?? '' }
    : { kind: 'complete', text: capture.body ?? '' }
}

/**
 * The captured text of a brokered body for a consumer that knowingly takes a cut prefix (session custody, jar capture,
 * a recorded plane that stamps the reserved cut mark beside it). Whole-body consumers switch on `kind` instead.
 */
export function capturedBodyText(body: CapturedResponseBody): string {
  switch (body.kind) {
    case 'complete':
      return body.text
    case 'truncated':
      return body.prefix
    default:
      return assertNever(body)
  }
}
