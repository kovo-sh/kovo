/**
 * Broker response custody (council `c54` M1/M3, Seam Edge E1): lossless redacted binary body custody and the
 * header-ceiling truncation signal. `projectExchangeResult` (`broker-exchange-projection.ts`) is the single caller that
 * projects the Wave-0 reader fields (`rawBytes`, `locationCount`, `headerTruncated`) onto `BrokerExchangeResult`.
 */
import { isUtf8 } from 'node:buffer'
import { createHash } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import { archiveMemberBytes } from '../../core/http/archive-member-bytes.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type {
  RuntimeHostAddedOriginLine,
  RuntimeJarSnapshotHandle,
  RuntimeResponseBinaryCustody,
  RuntimeResponseHeaderCustody,
  RuntimeWireRequestAttestation,
} from '../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { type NamedSecret, redactHeaders } from '../../redact.ts'
import { KIS_ARCHIVE_MEMBER_INFLATE_MAX_BYTES } from '../../run-safety-budgets.ts'
import { REDACTION_SENTINEL_RE } from '../custody/derived.ts'
import type { SecondOrderTelemetryPort } from './canary-broker-types.ts'
import type { BrokerExchangeResult } from './broker-types.ts'
import { HEADER_VALUE_CEILING_CHARS } from '../egress/gateway-types.ts'
import { type CsrfWireCarriers, wireRequestCsrfOf } from './broker-csrf-wire-binding.ts'
import {
  freezeJarLineage,
  type JarLineage,
  type WireCsrfBinding,
} from '../../core/ports/kernel-host-ports.ts'

/** Single reader-and-broker header-value ceiling (`normalizeHeaders` clips longer values; exchanges surface it). */
export { HEADER_VALUE_CEILING_CHARS }

export const joinedHeaderValue = (v: string | string[]): string =>
  Array.isArray(v) ? v.join(', ') : String(v)

/** Whether `normalizeHeaders` clips any value of `headers` (truncation telemetry, never a silent cut). */
export function headersExceedCeiling(headers: IncomingHttpHeaders): boolean {
  return Object.values(headers).some(
    v => v !== undefined && joinedHeaderValue(v).length > HEADER_VALUE_CEILING_CHARS,
  )
}

/**
 * The ONE projection of an exchange's reader-attested header custody onto engine / prove responses: spreads
 * `headerCustody` only when a wire reader counted the raw `Location` lines (absent stays unattested, never "clean").
 */
export function responseHeaderCustodyOf(res: {
  readonly locationCount?: number | undefined
  readonly headerTruncated?: boolean | undefined
}): { readonly headerCustody?: RuntimeResponseHeaderCustody } {
  if (res.locationCount === undefined) return {}
  return {
    headerCustody: {
      locationCount: res.locationCount,
      headerTruncated: res.headerTruncated === true,
    },
  }
}

/**
 * The ONE projection of an exchange's broker binary custody onto engine / prove responses (live seam, replay retest,
 * Gate-6 retest): spreads `binaryCustody` only when the broker preserved the raw non-UTF-8 bytes, carrying its
 * response-ceiling cut (`truncated`). Absent stays uncaptured, so a byte-exact consumer fails closed, never reads `body`.
 */
export function responseBinaryCustodyOf(res: {
  readonly rawResponseBodyBase64?: string | undefined
  readonly bodyTruncated: boolean
}): { readonly binaryCustody?: RuntimeResponseBinaryCustody } {
  if (res.rawResponseBodyBase64 === undefined) return {}
  return { binaryCustody: { bodyBase64: res.rawResponseBodyBase64, truncated: res.bodyTruncated } }
}

/**
 * The broker projection of a wholly read response's trailer fields (H1 chunked trailer section / H2 trailing HEADERS):
 * the same ceiling clip and secret redaction as `respHeaders`, spread only when the reader attested at least one field.
 */
export function brokerTrailerProjection(
  trailers: IncomingHttpHeaders | undefined,
  secrets: readonly NamedSecret[],
): { readonly respTrailers?: Record<string, string> } {
  const fields = Object.entries(trailers ?? {}).filter(
    ([k, v]) => v !== undefined && !k.startsWith(':'),
  )
  if (fields.length === 0) return {}
  const joined: Record<string, string> = Object.create(null) as Record<string, string>
  for (const [k, v] of fields)
    joined[k.toLowerCase()] = joinedHeaderValue(v as string | string[]).slice(
      0,
      HEADER_VALUE_CEILING_CHARS,
    )
  return { respTrailers: redactHeaders(joined, secrets) }
}

/** The ONE projection of an exchange's redacted trailer fields onto engine / prove responses (absent = none). */
export function responseTrailersOf(res: {
  readonly respTrailers?: Record<string, string> | undefined
}): { readonly trailers?: Readonly<Record<string, string>> } {
  return res.respTrailers === undefined ? {} : { trailers: res.respTrailers }
}

/** DJ-RCP S3 (CE-13/CE-21): a hop whose response `Set-Cookie` lines were cut attests no settled jar state. */
const SET_COOKIE_TRUNCATED_LINEAGE: Readonly<JarLineage> = Object.freeze({
  kind: 'unattested',
  reason: 'header_truncated',
})

/**
 * DJ-RCP S3: the ONE host reading of a hop's session-jar lineage: the broker's lineage re-sealed by `freezeJarLineage`
 * (a malformed record reads `malformed`), downgraded to `header_truncated` when the broker cut a response `Set-Cookie`
 * line; absent stays absent (legacy, never synthesized).
 */
export function hopJarLineageOf(res: {
  readonly jarLineage?: unknown
  readonly responseSetCookieHeaderTruncated?: boolean | undefined
}): Readonly<JarLineage> | undefined {
  if (res.jarLineage === undefined) return undefined
  if (res.responseSetCookieHeaderTruncated === true) return SET_COOKIE_TRUNCATED_LINEAGE
  return freezeJarLineage(res.jarLineage)
}

/**
 * The ONE projection of an exchange's broker-attested persona credential onto engine / prove responses: spreads the
 * broker's wire `credentialFingerprint` only for a persona hop whose wire carried authenticated credentials (an anon /
 * credential-less hop's fingerprint attests no principal, so it stays absent = unattested, never synthesized).
 * DJ-RCP S3: the hop's sealed `jarLineage` rides only beside that attested fingerprint; the broker's per-line
 * `Set-Cookie` cut (`responseSetCookieHeaderTruncated`) is forwarded on every hop (telemetry and fact recording). The
 * hop's opaque jar snapshot handle rides beside the attested fingerprint too.
 */
export function responseCredentialAttestationOf(res: {
  readonly personaHandle: string | null
  readonly wireCredentialProvenance?: { readonly authenticated: boolean } | undefined
  readonly credentialFingerprint?: string | undefined
  readonly jarLineage?: unknown
  readonly jarSnapshot?: RuntimeJarSnapshotHandle | undefined
  readonly responseSetCookieHeaderTruncated?: boolean | undefined
}): {
  readonly credentialFingerprint?: string
  readonly jarLineage?: JarLineage
  readonly jarSnapshot?: RuntimeJarSnapshotHandle
  readonly responseSetCookieHeaderTruncated?: boolean
} {
  const cut =
    res.responseSetCookieHeaderTruncated === true ? { responseSetCookieHeaderTruncated: true } : {}
  const fp = res.credentialFingerprint
  if (res.personaHandle === null || res.wireCredentialProvenance?.authenticated !== true) return cut
  if (!fp) return cut
  const jarLineage = hopJarLineageOf(res)
  return {
    credentialFingerprint: fp,
    ...(jarLineage ? { jarLineage } : {}),
    ...(res.jarSnapshot ? { jarSnapshot: res.jarSnapshot } : {}),
    ...cut,
  }
}

/**
 * The ONE projection of an exchange's broker-observed egress socket address onto engine / prove responses (live seam,
 * replay retest, Gate-6 retest): spreads `egressIp` only when the broker observed the local socket address (absent /
 * `null` stays unattested, so an egress-keyed oracle such as `xff_ratelimit_bypass` fails closed, never guesses).
 */
export function responseEgressAttestationOf(res: {
  readonly egressIp?: string | null | undefined
}): {
  readonly egressIp?: string
} {
  return res.egressIp ? { egressIp: res.egressIp } : {}
}

/**
 * The ONE projection of the broker's stale-generation tag onto engine / prove responses: spreads `evidenceInvalid`
 * only when the broker tagged the returned hop (sent under a superseded persona credential generation), so the prove
 * host's binding ledger refuses it as evidence (`stale_generation`); absent = no tag.
 */
export function responseEvidenceInvalidOf(res: {
  readonly evidenceInvalid?: 'stale_generation' | undefined
}): {
  readonly evidenceInvalid?: 'stale_generation'
} {
  return res.evidenceInvalid ? { evidenceInvalid: res.evidenceInvalid } : {}
}

/** The single token standing in for every broker-added persona-vault header name (never the configured name). */
const PERSONA_VAULT_HEADER_LABEL = 'persona-vault'

/**
 * The transmitted `Origin` / `Referer` lines among the broker-added header names, and no other header's value. A value
 * the outbound scrub redacted is no longer the wire value, so its line is omitted (unattested), never forwarded.
 */
function hostAddedOriginLinesOf(
  reqHeaders: HeaderBag,
  added: readonly string[],
): readonly RuntimeHostAddedOriginLine[] {
  return Object.entries(reqHeaders ?? {}).flatMap(([key, value]) => {
    const name = key.toLowerCase()
    if ((name !== 'origin' && name !== 'referer') || !added.includes(name)) return []
    // @syntactic-regex: redaction `REDACTION_SENTINEL_RE` — the host's own scrub sentinel, never target text
    return REDACTION_SENTINEL_RE.test(value) ? [] : [{ name, value }]
  })
}

/**
 * The ONE projection of an exchange's broker-attested wire request onto engine / prove responses: the lowercase names
 * of the headers the broker sent beyond the caller's own (from the broker-observed `reqHeaders`; the only values
 * forwarded are the broker-added `Origin` / `Referer` lines, `hostAddedOriginLinesOf`) and the broker-observed
 * anti-forgery binding (`csrfWireCarriers`: the carriers the binder actually put the persona jar's token on). `host_bound` only when a token rode the wire (header / form field / JSON key; double-submit included),
 * `bind_no_token` when `csrfBind` was requested but the binder put none, `not_bound` when no bind was requested, and
 * `bind_unattested` when `csrfBind` was requested but no binding record exists.
 * Persona-vault header names (operator-configured credential headers, attested by `wireCredentialProvenance`) are
 * credential configuration, not wire vocabulary: they collapse to the one `PERSONA_VAULT_HEADER_LABEL` token.
 * Both bags are read-only `HeaderBag` planes; an absent bag contributes no names.
 */
export function responseWireRequestAttestationOf(
  callerHeaders: HeaderBag,
  brokerReq: { readonly csrfBind?: unknown },
  res: {
    readonly reqHeaders: HeaderBag
    readonly csrfWireCarriers?: CsrfWireCarriers | undefined
    readonly csrfWireBinding?: WireCsrfBinding | null | undefined
    readonly wireCredentialProvenance?: { readonly vaultHeaderNames: readonly string[] } | undefined
  },
): { readonly wireRequest: RuntimeWireRequestAttestation } {
  const caller = new Set(Object.keys(callerHeaders ?? {}).map(k => k.toLowerCase()))
  const vault = new Set(
    (res.wireCredentialProvenance?.vaultHeaderNames ?? []).map(k => k.toLowerCase()),
  )
  const wire = new Set(Object.keys(res.reqHeaders ?? {}).map(k => k.toLowerCase()))
  const added = [...wire].filter(k => !caller.has(k))
  const named = added.filter(k => !vault.has(k))
  const masked = named.length < added.length ? [PERSONA_VAULT_HEADER_LABEL] : []
  const originLines = hostAddedOriginLinesOf(res.reqHeaders, named)
  const literal = res.csrfWireBinding?.literalPlaceholderCarriers ?? []
  return {
    wireRequest: {
      hostAddedHeaders: [...named, ...masked].sort(),
      csrf: wireRequestCsrfOf(Boolean(brokerReq.csrfBind), res.csrfWireCarriers),
      ...(literal.length > 0 ? { literalPlaceholderCarriers: [...literal] } : {}),
      ...(originLines.length > 0 ? { hostAddedOriginLines: originLines } : {}),
    },
  }
}

/**
 * Response-body custody of one exchange: the redacted-bytes digest plus, for clean binary only, its exact bytes.
 * `utf8` = text path (no base64); `preserved` = clean binary; `secret_scrubbed` = base64 omitted and the capture
 * explicitly flagged incomplete (`captureTruncated: true`): its text is a lossy, redacted decode of non-UTF-8 bytes,
 * never a faithful record of the wire (EP-W1 M4c: no silent omission).
 */
export type ResponseBodyCustody =
  | { readonly outcome: 'utf8'; readonly bodySha256: string }
  | {
      readonly outcome: 'secret_scrubbed'
      readonly bodySha256: string
      readonly captureTruncated: true
    }
  | {
      readonly outcome: 'preserved'
      readonly bodySha256: string
      readonly rawResponseBodyBase64: string
    }

/** Effective-secret floor of the exact-byte scrub (mirrors the `redact()` matcher's `minLength`). */
const EXACT_SECRET_MIN_CHARS = 4

const sha256Hex = (data: string | Buffer): string => createHash('sha256').update(data).digest('hex')

/**
 * WHATWG MIME Sniffing "binary data byte" (0x00-0x08, 0x0B, 0x0E-0x1A, 0x1C-0x1F): a resource carrying one is a binary
 * resource, never text, even when its octets happen to be well-formed UTF-8 (a tar of text files, a stored ZIP).
 */
const isBinaryDataByte = (c: number): boolean =>
  c <= 0x08 || c === 0x0b || (c >= 0x0e && c <= 0x1a) || (c >= 0x1c && c <= 0x1f)
function isBinaryResource(bytes: Buffer): boolean {
  if (!isUtf8(bytes)) return true
  for (const c of bytes) if (isBinaryDataByte(c)) return true
  return false
}

/**
 * M1 lossless binary custody. Text bytes (well-formed UTF-8 with no binary data byte) keep the redacted-text digest and
 * no base64. A binary resource ({@link isBinaryResource}) is checked for every effective secret via `Buffer.indexOf`
 * BEFORE any base64, over its raw bytes AND every (nested) ZIP / gzip / tar member the shared codecs inflate
 * (`archive-member-bytes.ts`): a hit, an archive that cannot be read whole, any span the text redaction scrubbed
 * (encoded secret variants, secret-shaped values), or a `rawBody` that is not the bytes' decoding fails closed (no
 * base64; digest over the redacted text, never over plaintext secret bytes). Clean binary has nothing to redact, so its
 * exact bytes ARE the redacted bytes the digest covers.
 */
export function projectResponseBodyCustody(
  rawBytes: Buffer | undefined,
  text: {
    readonly rawBody: string
    readonly safeBody: string
    readonly effectiveSecrets: readonly NamedSecret[]
  },
): ResponseBodyCustody {
  const { rawBody, safeBody, effectiveSecrets: secrets } = text
  if (rawBytes === undefined || !isBinaryResource(rawBytes)) {
    return { outcome: 'utf8', bodySha256: sha256Hex(safeBody) }
  }
  const exact = secrets.filter(s => s.value.length >= EXACT_SECRET_MIN_CHARS)
  const carriesSecret = (view: Uint8Array): boolean =>
    exact.some(
      s => Buffer.from(view.buffer, view.byteOffset, view.byteLength).indexOf(s.value) !== -1,
    )
  const members = archiveMemberBytes(rawBytes, KIS_ARCHIVE_MEMBER_INFLATE_MAX_BYTES)
  if (
    carriesSecret(rawBytes) ||
    members.kind === 'unscannable' ||
    members.views.some(carriesSecret) ||
    safeBody !== rawBody ||
    rawBody !== rawBytes.toString('utf8')
  ) {
    return { outcome: 'secret_scrubbed', bodySha256: sha256Hex(safeBody), captureTruncated: true }
  }
  return {
    outcome: 'preserved',
    bodySha256: sha256Hex(rawBytes),
    rawResponseBodyBase64: rawBytes.toString('base64'),
  }
}

/**
 * The exchange's body-capture facts, kept as two distinct states: `bodyTruncated` = the capture is incomplete (the
 * broker's response-ceiling cut OR a `secret_scrubbed` custody), so every custody plane carries the reserved
 * `x-kovo-truncated` mark and the fact seal reads lossy binary text as a cut capture (fail closed); and, present only
 * for `secret_scrubbed`, `secretScrubbedBody.ceilingCut` names whether the ceiling ALSO cut it. A scrubbed body is not a
 * ceiling cut: {@link responseBodyCeilingCut} reads the split, so a browser page is never failed as over-ceiling for it.
 */
export function responseBodyCaptureProjection(
  custody: ResponseBodyCustody,
  ceilingCut: boolean,
): Pick<BrokerExchangeResult, 'bodyTruncated' | 'secretScrubbedBody'> {
  switch (custody.outcome) {
    case 'utf8':
    case 'preserved':
      return { bodyTruncated: ceilingCut }
    case 'secret_scrubbed':
      return { bodyTruncated: custody.captureTruncated, secretScrubbedBody: { ceilingCut } }
    default:
      return assertNever(custody)
  }
}

/**
 * Whether the broker's response-body ceiling cut this exchange's body: a `secret_scrubbed` capture reports its own
 * ceiling bit; any other exchange's `bodyTruncated` IS the ceiling cut (absent split = fail closed on `bodyTruncated`).
 */
export function responseBodyCeilingCut(
  exchange: Pick<BrokerExchangeResult, 'bodyTruncated' | 'secretScrubbedBody'>,
): boolean {
  return exchange.secretScrubbedBody?.ceilingCut ?? exchange.bodyTruncated
}

/**
 * Seam Edge E1 telemetry for one non-UTF-8 response body: `broker.response.binary_secret_scrub_checked` (with the
 * custody outcome; `secret_scrubbed` = base64 omitted) and, for clean binary, `broker.response.binary_preserved`.
 * Best-effort: a closed or failing event sink never alters the exchange.
 */
export function emitBinaryCustodyEvents(
  store: SecondOrderTelemetryPort | undefined,
  runKey: string,
  custody: ResponseBodyCustody,
  bodyBytes: number,
): void {
  if (custody.outcome === 'utf8' || !store) return
  const runId = runKey === 'default' ? null : runKey
  const detail = { runId: runKey, outcome: custody.outcome, bodyBytes }
  try {
    store.event(
      runId,
      'broker.response.binary_secret_scrub_checked',
      'Non-UTF-8 response body checked for exact-byte secrets before base64 custody.',
      detail,
    )
    if (custody.outcome === 'preserved') {
      store.event(
        runId,
        'broker.response.binary_preserved',
        'Non-UTF-8 response body preserved as canonical base64 (no secret bytes present).',
        detail,
      )
    }
  } catch (err) {
    // Telemetry sink failures (closed storage) must never fail the already-settled exchange.
    void err
  }
}
