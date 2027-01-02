/**
 * Broker wire custody (council `c55` M2, Seam Edge E1): structural, secret-free attestations of one exchange's
 * pre-redaction wire, projected by `projectExchangeResult` (`broker-exchange-projection.ts`) onto `BrokerExchangeResult`.
 *
 * - `wireJwt`: the one RFC 7515 compact JWS the request's headers carried, inside a credential header or as the whole
 *   trimmed value of any other non-shaping header (S3-D: the value decides, never the header's name). JOSE `alg` /
 *   `kid`, header and claim member NAMES, signature length, SHA-256 of the compact serialization; claim values and the
 *   token never leave.
 * - `nonCredHeaderDigest`: canonical SHA-256 over every non-credential request header, so a baseline and its
 *   auth-denied control prove identical CSRF / header parity while differing only in credentials.
 * - `servedJwsDigests`: SHA-256 of every compact JWS the server emitted in the pre-redaction response headers or body,
 *   so a consumer can union them across a run and veto server-minted (signup / guest) tokens.
 *
 * `projectRequestBody` (the redacted request-body projection) lives here too, so the exchange-stage layer only wires.
 *
 * Fail closed: a malformed segment, non-canonical base64url, non-object or duplicate-member JOSE header, or a missing
 * `alg` is not a JWS; two distinct JWS values across those headers attest no `wireJwt` (ambiguous custody).
 */
import { createHash } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import {
  isNonCredentialShapingHeader,
  isPrincipalCredentialHeader,
} from '../../core/http/credential-headers.ts'
import { isVolatileTransportHeader } from '../../core/http/header-read.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { type NamedSecret, redact } from '../../redact.ts'
import type { BrokerRequestBodyProjection } from './broker-types.ts'
import type { SecondOrderStore } from './canary-broker-types.ts'
import { joinedHeaderValue } from '../egress/wire-header-value.ts'

declare const nonShapingHeaderName: unique symbol
/** A lowercased request header name that can carry a credential (never framing, routing, a selector or tracing). */
export type NonShapingHeaderName = string & { readonly [nonShapingHeaderName]: true }

function nonShapingHeaderNameOf(rawName: string): NonShapingHeaderName | null {
  const lower = rawName.trim().toLowerCase()
  return isNonCredentialShapingHeader(lower) || isVolatileTransportHeader(lower)
    ? null
    : (lower as NonShapingHeaderName)
}

/** Secret-free attestation of the one compact JWS a request's headers presented (minted by `projectWireJwt` alone). */
export interface WireJwtAttestation {
  /** The request header that carried the JWS. */
  readonly headerName: NonShapingHeaderName
  readonly alg: string
  readonly kid: string | null
  /** Sorted JOSE protected-header member names. */
  readonly headerKeys: readonly string[]
  /** Sorted payload claim names when the payload is a JSON object, else `null` (opaque payload). */
  readonly claimKeys: readonly string[] | null
  /** Decoded signature length in bytes (`0` = unsecured JWS). */
  readonly signatureBytes: number
  /** SHA-256 (hex) of the compact serialization. */
  readonly jwsSha256: string
}

export interface BrokerWireCustody {
  readonly wireJwt?: WireJwtAttestation
  readonly nonCredHeaderDigest: string
  readonly servedJwsDigests: readonly string[]
}

interface WireCustodyInput {
  /** Pre-redaction outbound request headers as sent. */
  readonly outboundHeaders: Readonly<Record<string, string>>
  /** Header names the broker / vault attested as this exchange's credentials. */
  readonly attestedHeaderNames: readonly string[]
  /** Pre-redaction, unclipped response headers. */
  readonly rawResponseHeaders: IncomingHttpHeaders
  /** Pre-redaction response body text. */
  readonly rawBody: string
}

const sha256Hex = (value: string): string =>
  createHash('sha256').update(value, 'utf8').digest('hex')

const isBase64UrlCharCode = (c: number): boolean =>
  (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 45 || c === 95

/** Canonical (unpadded, re-encodable) base64url segment decode; `null` when non-canonical. */
function decodeSegment(segment: string): Buffer | null {
  const bytes = Buffer.from(segment, 'base64url')
  return bytes.toString('base64url') === segment ? bytes : null
}

function parseJsonObject(bytes: Buffer): Record<string, unknown> | null {
  const text = bytes.toString('utf8')
  const wire = parseWireJsonText(text)
  if (wire.kind !== 'unique') return null
  const parsed = wire.value
  return parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)
    ? (parsed as Record<string, unknown>)
    : null
}

/**
 * Parse one RFC 7515 compact JWS; `null` (never a partial attestation) for anything malformed. Shared with request
 * admission (`request-admission-headers.ts`), which classifies a caller-presented `Authorization` JWS structurally.
 */
export function parseCompactJws(token: string): Omit<WireJwtAttestation, 'headerName'> | null {
  const parts = token.split('.')
  if (parts.length !== 3 || parts[0] === '' || parts[1] === '') return null
  const [h, p, sig] = parts as [string, string, string]
  const headerBytes = decodeSegment(h)
  const payloadBytes = decodeSegment(p)
  const sigBytes = decodeSegment(sig)
  if (!headerBytes || !payloadBytes || !sigBytes) return null
  const header = parseJsonObject(headerBytes)
  if (!header || typeof header.alg !== 'string' || header.alg === '') return null
  if (header.kid !== undefined && typeof header.kid !== 'string') return null
  const claims = parseJsonObject(payloadBytes)
  return {
    alg: header.alg,
    kid: header.kid ?? null,
    headerKeys: Object.keys(header).sort(),
    claimKeys: claims ? Object.keys(claims).sort() : null,
    signatureBytes: sigBytes.byteLength,
    jwsSha256: sha256Hex(token),
  }
}

/**
 * Every compact JWS in `text`, linear: the text is partitioned into disjoint maximal `[A-Za-z0-9_.-]` runs (each
 * character visited once) and a run is a candidate only when it has exactly two segment dots and a JOSE header
 * prefix (`eyJ` = base64url of `{"`), then it must parse as a compact JWS.
 */
function scanCompactJws(text: string): string[] {
  const out: string[] = []
  let i = 0
  while (i < text.length) {
    const c = text.charCodeAt(i)
    if (!isBase64UrlCharCode(c) && c !== 46) {
      i += 1
      continue
    }
    const start = i
    let dots = 0
    while (i < text.length) {
      const d = text.charCodeAt(i)
      if (d === 46) dots += 1
      else if (!isBase64UrlCharCode(d)) break
      i += 1
    }
    // A sentence-final `.` after the signature is punctuation, not a fourth segment.
    const end = dots === 3 && text.charCodeAt(i - 1) === 46 ? i - 1 : i
    if ((end === i ? dots : dots - 1) !== 2 || !text.startsWith('eyJ', start)) continue
    const run = text.slice(start, end)
    if (parseCompactJws(run)) out.push(run)
  }
  return out
}

/**
 * The single header-borne JWS of the request: any JWS inside a credential header, or the whole trimmed value of another
 * non-shaping header. Absent when none, or when two distinct JWS values compete.
 */
function projectWireJwt(
  headers: Readonly<Record<string, string>>,
  attested: ReadonlySet<string>,
): WireJwtAttestation | undefined {
  const found = new Map<string, NonShapingHeaderName>()
  for (const name of Object.keys(headers).sort()) {
    const lower = nonShapingHeaderNameOf(name)
    if (lower === null) continue
    const value = (headers[name] ?? '').trim()
    const carried = isPrincipalCredentialHeader(lower, attested)
      ? scanCompactJws(value)
      : parseCompactJws(value) === null
        ? []
        : [value]
    for (const jws of carried) if (!found.has(jws)) found.set(jws, lower)
  }
  if (found.size !== 1) return undefined
  const [[jws, headerName]] = [...found] as [[string, NonShapingHeaderName]]
  const parsed = parseCompactJws(jws)
  return parsed ? { headerName, ...parsed } : undefined
}

/** Canonical digest of the non-credential request headers: lowercased names, sorted, values verbatim. */
function nonCredentialHeaderDigest(
  headers: Readonly<Record<string, string>>,
  attestedHeaderNames: readonly string[],
): string {
  const attested = new Set(attestedHeaderNames.map(n => n.trim().toLowerCase()))
  const pairs = Object.entries(headers)
    .map(([k, v]) => [k.trim().toLowerCase(), String(v)] as const)
    .filter(([k]) => !isPrincipalCredentialHeader(k, attested))
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  return sha256Hex(JSON.stringify(pairs))
}

/** M2 projection of one exchange's wire custody from its pre-redaction request and response. */
function projectWireCustody(input: WireCustodyInput): BrokerWireCustody {
  const attested = new Set(input.attestedHeaderNames.map(n => n.trim().toLowerCase()))
  const served = new Set<string>()
  for (const v of Object.values(input.rawResponseHeaders)) {
    if (v !== undefined) for (const jws of scanCompactJws(joinedHeaderValue(v))) served.add(jws)
  }
  for (const jws of scanCompactJws(input.rawBody)) served.add(jws)
  const wireJwt = projectWireJwt(input.outboundHeaders, attested)
  return {
    ...(wireJwt ? { wireJwt } : {}),
    nonCredHeaderDigest: nonCredentialHeaderDigest(
      input.outboundHeaders,
      input.attestedHeaderNames,
    ),
    servedJwsDigests: [...served].map(sha256Hex).sort(),
  }
}

/**
 * Seam Edge E1 telemetry: `broker.wire_custody.projected` when the request headers carried one attested JWS and
 * `broker.jws_response_digested` (with the digest count) when the response served JWS values. Best-effort: a closed
 * or failing event sink never alters the exchange.
 */
function emitWireCustodyEvents(
  store: SecondOrderStore | undefined,
  runKey: string,
  custody: BrokerWireCustody,
): void {
  if (!store?.event || (!custody.wireJwt && custody.servedJwsDigests.length === 0)) return
  const runId = runKey === 'default' ? null : runKey
  try {
    if (custody.wireJwt) {
      store.event(runId, 'broker.wire_custody.projected', 'Request JWS credential attested.', {
        runId: runKey,
        alg: custody.wireJwt.alg,
        headerName: custody.wireJwt.headerName,
      })
    }
    if (custody.servedJwsDigests.length > 0) {
      store.event(runId, 'broker.jws_response_digested', 'Served JWS values digested.', {
        runId: runKey,
        count: custody.servedJwsDigests.length,
      })
    }
  } catch {
    /* telemetry sink failures never abort the exchange */
  }
}

/** Project + emit in one call (the single `projectExchangeResult` caller). */
export function attestWireCustody(
  store: SecondOrderStore | undefined,
  runKey: string,
  input: WireCustodyInput,
): BrokerWireCustody {
  const custody = projectWireCustody(input)
  emitWireCustodyEvents(store, runKey, custody)
  return custody
}

/**
 * Redacted request-body projection: scrub registered/persona secrets (and secret-shaped values) from the whole body
 * first, then clip to the exchange's existing body ceiling so a secret straddling the cut can never leak a prefix.
 * An absent or empty body projects to `null`.
 */
export function projectRequestBody(
  body: string | Buffer | null,
  secrets: readonly NamedSecret[],
  maxBytes: number,
): BrokerRequestBodyProjection | null {
  if (body === null || body.length === 0) return null
  const wireBytes = typeof body === 'string' ? Buffer.byteLength(body) : body.byteLength
  const scrubbed = Buffer.from(
    redact(typeof body === 'string' ? body : body.toString('utf8'), secrets),
  )
  if (scrubbed.byteLength <= maxBytes)
    return { text: scrubbed.toString('utf8'), wireBytes, truncated: false }
  return {
    text: scrubbed.subarray(0, maxBytes).toString('utf8'),
    wireBytes,
    truncated: true,
    wireSha256: createHash('sha256').update(body).digest('hex'),
  }
}
