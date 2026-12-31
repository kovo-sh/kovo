/**
 * C-REDACT-DOM page-response custody for the scoped-browser wire tap: which bytes Chromium executes for one broker
 * exchange, and the visit-wide redaction union DOM egress re-redacts those bytes with.
 */
import type { CanonicalOrigin } from '../../core/ports/floor-and-load.ts'
import { headerCI, type HeaderBag } from '../../core/http/header-read.ts'
import { CONNECTION_SPECIFIC } from '../../core/http/hop-by-hop.ts'
import type { NamedSecret } from '../../redact.ts'
import { BROWSER_FULFILL_BODY_MAX_BYTES } from '../../run-safety-budgets.ts'
import type { BrokerExchangeResult } from '../transport/broker.ts'
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'

/** The broker's host-only, in-process pre-redaction capture of one exchange (`BrokerHttpRequest.onRawResponse`). */
export interface RawUpstreamResponse {
  readonly body: string
  /** The exact decoded bytes `body` is the UTF-8 view of. */
  readonly rawBytes: Buffer
  /** The whole decoded body when `body` is a cut capture: only the page reads it, never a record or a fact. */
  readonly wholeBytes?: Buffer
  /** Read-only upstream header plane; an absent plane falls back to the exchange's redacted `respHeaders`. */
  readonly headers: HeaderBag
  readonly redactionSecrets: readonly NamedSecret[]
}

/**
 * The run's sink of rendered-visit exchanges: the redacted `exchange`, and beside it the pre-redaction capture the host
 * fact log stamps (redaction markers are longer than the secrets they replace, so a redacted body never matches the wire
 * `Content-Length`). `raw` is `null` when the broker delivered no fail-closed capture. Returns the recorded exchange id.
 */
export type VisitExchangeSink = (
  exchange: BrokerExchangeResult,
  raw: RawUpstreamResponse | null,
) => string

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
  /** The upstream `Content-Type` (its `charset` decodes the exact bytes); the projection's media type otherwise. */
  readonly contentType: string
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
 * capture, byte for byte (never a re-encoded text view). The page response is never recorded: every LLM-facing browser
 * output (records, frames, chunks, XHR previews) reads the redacted `exchange`, and DOM reads re-redact at egress.
 * A broker that delivers no capture (`onRawResponse` is optional on the port) is served its redacted projection.
 * A body past the capture ceiling is served from `wholeBytes`; the wire tap refuses a cut capture that has none.
 */
export function pageResponseOf(
  exchange: BrokerExchangeResult,
  raw: RawUpstreamResponse | null,
): PageResponse {
  const headers = Object.freeze({
    ...(raw?.headers ?? exchange.respHeaders),
  }) as PageResponseHeaders
  const { mediaType } = exchange
  const projected = mediaType === 'unknown' ? 'application/octet-stream' : mediaType
  if (raw === null) return { headers, contentType: projected, body: exchange.body, secrets: [] }
  const contentType = headerCI(raw.headers, 'content-type') ?? projected
  const body = raw.wholeBytes ?? raw.rawBytes
  return { headers, contentType, body, secrets: raw.redactionSecrets }
}

/**
 * A browser response with no whole body to give the page (past {@link BROWSER_FULFILL_BODY_MAX_BYTES}, or a stream cut
 * at its capture budget): never fulfilled in part (half a JS bundle or document silently breaks hydration / socket
 * bootstrap), always aborted with structured telemetry.
 */
export class BrowserResponseTruncated extends Error {
  static {
    brandAcrossModuleCopies(this, 'BrowserResponseTruncated')
  }

  readonly code = 'KOVO_BROWSER_RESPONSE_TRUNCATED'
  constructor(resourceType: string, origin: string, recordedBytes: number) {
    super(
      `browser ${resourceType} response from ${origin} has no whole body within the ` +
        `${BROWSER_FULFILL_BODY_MAX_BYTES}-byte page limit (${recordedBytes} bytes recorded); aborted, never fulfilled in part`,
    )
    this.name = 'BrowserResponseTruncated'
  }
}

/**
 * Admit a capture cut at the broker ceiling: the page still loads the whole body (`wholeBytes`), while the exchange
 * stays `bodyTruncated`, which the fact log seals as a cut capture (never evidence). Throws when there is no whole body.
 */
export function admitCutResponse(
  resourceType: string,
  origin: CanonicalOrigin,
  exchange: BrokerExchangeResult,
  raw: RawUpstreamResponse | null,
): void {
  if (raw?.wholeBytes === undefined) {
    const err = new BrowserResponseTruncated(resourceType, origin, exchange.bodyBytes)
    process.emitWarning(err.message, { code: err.code })
    throw err
  }
  process.emitWarning(
    `browser ${resourceType} response from ${origin} is ${raw.wholeBytes.byteLength} bytes: the page got all of it, ` +
      `Kovo recorded the first ${exchange.bodyBytes} as a truncated capture (never usable as proof)`,
    { code: 'KOVO_BROWSER_CAPTURE_TRUNCATED' },
  )
}

/**
 * Fulfill headers: hop-by-hop / jar headers dropped. For a document 3xx passthrough (`redirect` given) `location` is
 * replaced by the scope-validated absolute target, or dropped (`null`); other responses keep theirs (e.g. 201).
 */
export function safeFulfillHeaders(
  respHeaders: NonNullable<HeaderBag>,
  redirect?: URL | null,
): NonNullable<HeaderBag> {
  const out = new Map<string, string>()
  for (const [k, v] of Object.entries(respHeaders)) {
    const lower = k.toLowerCase()
    if (
      CONNECTION_SPECIFIC.has(lower) ||
      lower === 'content-length' ||
      lower === 'content-encoding'
    )
      continue
    if (lower === 'set-cookie' || (redirect !== undefined && lower === 'location')) continue
    out.set(k, v)
  }
  if (redirect) out.set('location', redirect.href)
  return Object.fromEntries(out)
}
