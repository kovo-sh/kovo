/**
 * C-REDACT-DOM page-response custody for the scoped-browser wire tap: which bytes Chromium executes for one broker
 * exchange, and the visit-wide redaction union DOM egress re-redacts those bytes with.
 */
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { NamedSecret } from '../../redact.ts'
import type { BrokerExchangeResult } from '../transport/broker.ts'

/** The broker's host-only, in-process pre-redaction capture of one exchange (`BrokerHttpRequest.onRawResponse`). */
export interface RawUpstreamResponse {
  readonly body: string
  /** Read-only upstream header plane; an absent plane falls back to the exchange's redacted `respHeaders`. */
  readonly headers: HeaderBag
  readonly redactionSecrets: readonly NamedSecret[]
}

declare const pageResponseHeadersBrand: unique symbol

/**
 * The frozen upstream header plane Chromium is fulfilled from for one exchange: minted only by {@link pageResponseOf}
 * (a copy of the raw capture's headers, else the exchange's redacted `respHeaders`), so no page-response consumer can
 * mutate the custody headers or hand an unrelated bag to the fulfill path as if it were this exchange's.
 */
type PageResponseHeaders = Readonly<Record<string, string>> & {
  readonly [pageResponseHeadersBrand]: true
}

/**
 * What Chromium executes for one exchange: upstream headers (fulfill-filtered later), exact upstream body, and the
 * broker's redaction set for those bytes (DOM egress re-redacts with it, so a jar secret retired later still redacts).
 */
export interface PageResponse {
  readonly headers: PageResponseHeaders
  readonly body: string | Buffer
  readonly secrets: readonly NamedSecret[]
}

/** Union `secrets` into the visit collector (deduped by value); called before any page bytes reach Chromium. */
export function admitVisitSecrets(collector: NamedSecret[], secrets: readonly NamedSecret[]): void {
  if (secrets.length === 0) return
  const seen = new Set(collector.map(s => s.value))
  for (const secret of secrets) {
    if (seen.has(secret.value)) continue
    seen.add(secret.value)
    collector.push(secret)
  }
}

/**
 * C-REDACT-DOM: redaction is a persistence / LLM projection, and rewriting JS/HTML/CSS bytes with `[redacted]` breaks
 * page syntax (`password: /re/` -> `password: [redacted]`), so the page is fulfilled from the broker's pre-redaction
 * capture and clean binary from its exact custody bytes. The page response is never recorded: every LLM-facing browser
 * output (records, frames, chunks, XHR previews) reads the redacted `exchange`, and DOM reads re-redact at egress.
 * A broker that delivers no capture (`onRawResponse` is optional on the port) is served its redacted projection.
 */
export function pageResponseOf(
  exchange: BrokerExchangeResult,
  raw: RawUpstreamResponse | null,
): PageResponse {
  const headers = Object.freeze({
    ...(raw?.headers ?? exchange.respHeaders),
  }) as PageResponseHeaders
  const secrets = raw?.redactionSecrets ?? []
  if (exchange.rawResponseBodyBase64 !== undefined) {
    return { headers, body: Buffer.from(exchange.rawResponseBodyBase64, 'base64'), secrets }
  }
  return { headers, body: raw?.body ?? exchange.body, secrets }
}
