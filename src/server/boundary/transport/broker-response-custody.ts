/**
 * Broker response custody (council `c54` M1/M3, Seam Edge E1): lossless redacted binary body custody, the
 * complete-or-truncated view of a captured body, its octet-faithful text, and the header-ceiling truncation signal. `projectExchangeResult` (`broker-exchange-projection.ts`) is the single caller that
 * projects the Wave-0 reader fields (`rawBytes`, `locationCount`, `headerTruncated`) onto `BrokerExchangeResult`.
 */
import type { HostDerivedJws } from '../../core/ports/host-derived-jws.ts'
import { createHash } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import { archiveMemberBytes } from '../../core/http/archive-member-bytes.ts'
import { isBinaryResource } from '../../core/http/binary-resource.ts'
import type { PersonaSessionStamp } from '../../core/ports/persona-session-stamp.ts'
import { type SentRequestHeaders, sentHeaderFields } from '../../core/http/header-planes.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type {
  RuntimeHostAddedOriginLine,
  ForkHopSession,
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
import type { BrokerBodyCaptureState, RawHttpResponse } from './broker-types.ts'
import { maskBinarySecrets } from './broker-binary-mask.ts'
import { HEADER_VALUE_CEILING_CHARS } from '../egress/gateway-types.ts'
import { clipWireHeaders } from '../egress/wire-header-value.ts'
import { type CsrfWireCarriers, wireRequestCsrfOf } from './broker-csrf-wire-binding.ts'
import {
  freezeJarLineage,
  type JarLineage,
  type WireCsrfBinding,
} from '../../core/ports/kernel-host-ports.ts'

/** Single reader-and-broker header-value ceiling (`normalizeHeaders` clips longer values; exchanges surface it). */
export { HEADER_VALUE_CEILING_CHARS }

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
  const { headers } = clipWireHeaders(Object.fromEntries(fields))
  return { respTrailers: redactHeaders(headers, secrets) }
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
 * hop's opaque jar snapshot and derived-JWS handles ride beside the attested fingerprint too.
 */
export function responseCredentialAttestationOf(res: {
  readonly personaHandle: string | null
  readonly wireCredentialProvenance?: { readonly authenticated: boolean } | undefined
  readonly credentialFingerprint?: string | undefined
  readonly jarLineage?: unknown
  readonly jarSnapshot?: RuntimeJarSnapshotHandle | undefined
  readonly derivedJws?: HostDerivedJws | undefined
  readonly responseSetCookieHeaderTruncated?: boolean | undefined
}): {
  readonly credentialFingerprint?: string
  readonly jarLineage?: JarLineage
  readonly jarSnapshot?: RuntimeJarSnapshotHandle
  readonly derivedJws?: HostDerivedJws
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
    ...(res.derivedJws ? { derivedJws: res.derivedJws } : {}),
    ...cut,
  }
}

/** The session a fork-dialed exchange rode, forwarded on every fork hop (an anonymous one included). */
export const responseForkSessionOf = (res: {
  readonly forkSession?: ForkHopSession | undefined
}): { readonly forkSession?: ForkHopSession } =>
  res.forkSession === undefined ? {} : { forkSession: res.forkSession }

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

/**
 * The ONE projection of the broker's session doubt onto engine / prove responses: spreads `sessionDoubt` only when the
 * persona was refused and nothing shows it was signed in (`BrokerExchangeResult.sessionDoubt`); absent = no doubt.
 */
export function responseSessionDoubtOf(res: { readonly sessionDoubt?: true | undefined }): {
  readonly sessionDoubt?: true
} {
  return res.sessionDoubt ? { sessionDoubt: true } : {}
}

/** The ONE projection of the broker's session stamp onto engine / prove responses; absent = the hop was not judged. */
export function responsePersonaSessionOf(res: {
  readonly personaSession?: PersonaSessionStamp | undefined
}): {
  readonly personaSession?: PersonaSessionStamp
} {
  return res.personaSession ? { personaSession: res.personaSession } : {}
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
    readonly reqHeaders: SentRequestHeaders
    readonly csrfWireCarriers?: CsrfWireCarriers | undefined
    readonly csrfWireBinding?: WireCsrfBinding | null | undefined
    readonly wireCredentialProvenance?: { readonly vaultHeaderNames: readonly string[] } | undefined
  },
): { readonly wireRequest: RuntimeWireRequestAttestation } {
  const caller = new Set(Object.keys(callerHeaders ?? {}).map(k => k.toLowerCase()))
  const vault = new Set(
    (res.wireCredentialProvenance?.vaultHeaderNames ?? []).map(k => k.toLowerCase()),
  )
  const sent = sentHeaderFields(res.reqHeaders)
  const wire = new Set(Object.keys(sent).map(k => k.toLowerCase()))
  const added = [...wire].filter(k => !caller.has(k))
  const named = added.filter(k => !vault.has(k))
  const masked = named.length < added.length ? [PERSONA_VAULT_HEADER_LABEL] : []
  const originLines = hostAddedOriginLinesOf(sent, named)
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
 * Response-body custody of one exchange: the redacted-bytes digest plus, for a binary body, the bytes it covers.
 * `utf8` = text path (no base64); `preserved` = clean binary; `masked` = binary with its secrets overwritten in place; `secret_scrubbed` = base64 omitted and the capture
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
      /** Uncompressed binary whose secret runs were overwritten at equal length; every other byte is the wire's own. */
      readonly outcome: 'masked'
      readonly bodySha256: string
      readonly rawResponseBodyBase64: string
      readonly maskedSpanCount: number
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
 * M1 lossless binary custody. Text bytes (well-formed UTF-8 with no binary data byte) keep the redacted-text digest and
 * no base64. A binary resource ({@link isBinaryResource}) is checked for secrets over its raw bytes AND every (nested)
 * ZIP / gzip / tar / PDF / zlib / brotli member the shared codecs open (`archive-member-bytes.ts`). A hit in an uncompressed body is
 * overwritten in place (`masked`). It fails closed (`secret_scrubbed`: no base64; digest over the redacted text, never
 * over plaintext secret bytes) for a hit in an archive, whose checksums an overwrite would break; for an archive that
 * cannot be read whole; for a `rawBody` that is not the bytes' decoding; and for a hit the text redaction saw but the
 * byte mask did not. Clean binary has nothing to redact, so its exact bytes ARE the redacted bytes the digest covers.
 */
export function projectResponseBodyCustody(
  rawBytes: Buffer | undefined,
  text: {
    readonly rawBody: string
    readonly safeBody: string
    readonly effectiveSecrets: readonly NamedSecret[]
    /** Host-minted canaries of the sending round: never masked. */
    readonly canaries: readonly string[]
    /** The response ceiling cut `rawBytes`. */
    readonly clipped: boolean
  },
): ResponseBodyCustody {
  const { rawBody, safeBody, effectiveSecrets: secrets } = text
  if (rawBytes === undefined || !isBinaryResource(rawBytes)) {
    return { outcome: 'utf8', bodySha256: sha256Hex(safeBody) }
  }
  const scrubbed = {
    outcome: 'secret_scrubbed',
    bodySha256: sha256Hex(safeBody),
    captureTruncated: true,
  } as const
  const exact = secrets.filter(s => s.value.length >= EXACT_SECRET_MIN_CHARS)
  const carriesSecret = (view: Uint8Array): boolean =>
    exact.some(
      s => Buffer.from(view.buffer, view.byteOffset, view.byteLength).indexOf(s.value) !== -1,
    )
  const members = archiveMemberBytes(rawBytes, KIS_ARCHIVE_MEMBER_INFLATE_MAX_BYTES)
  if (
    members.kind === 'unscannable' ||
    members.views.some(carriesSecret) ||
    rawBody !== rawBytes.toString('utf8')
  )
    return scrubbed
  if (!carriesSecret(rawBytes) && safeBody === rawBody) {
    return {
      outcome: 'preserved',
      bodySha256: sha256Hex(rawBytes),
      rawResponseBodyBase64: rawBytes.toString('base64'),
    }
  }
  if (members.views.length > 0) return scrubbed
  const masked = maskBinarySecrets(rawBytes, {
    secrets,
    canaries: text.canaries,
    clipped: text.clipped,
  })
  if (masked === null || masked.maskedSpanCount === 0) return scrubbed
  return {
    outcome: 'masked',
    bodySha256: sha256Hex(masked.bytes),
    rawResponseBodyBase64: masked.bytes.toString('base64'),
    maskedSpanCount: masked.maskedSpanCount,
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
): BrokerBodyCaptureState {
  switch (custody.outcome) {
    case 'utf8':
    case 'preserved':
    case 'masked':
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
export function responseBodyCeilingCut(exchange: BrokerBodyCaptureState): boolean {
  return exchange.secretScrubbedBody?.ceilingCut ?? exchange.bodyTruncated
}

/**
 * Seam Edge E1 telemetry for one non-UTF-8 response body: `broker.response.binary_secret_scrub_checked` (with the
 * custody outcome; `secret_scrubbed` = base64 omitted) and `broker.response.binary_preserved` for clean binary or
 * `broker.response.binary_masked` for a masked one.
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
    if (custody.outcome === 'masked') {
      store.event(
        runId,
        'broker.response.binary_masked',
        'Secret runs of a binary response body overwritten in place; every other byte kept as canonical base64.',
        { ...detail, maskedSpanCount: custody.maskedSpanCount },
      )
    }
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

/** A brokered response body: the whole text, or the prefix of a capture the broker cut at its ceiling. */
export type CapturedResponseBody =
  | { readonly kind: 'complete'; readonly text: string }
  | { readonly kind: 'truncated'; readonly prefix: string }

/**
 * Narrow a brokered capture (exchange result, raw host capture or transport `RawHttpResponse`) onto
 * {@link CapturedResponseBody}: the broker's `bodyTruncated` cut flag selects `truncated`; an absent body is empty text.
 * A consumer that treats a body as WHOLE (absence of a value, "sanitized", drift, digests) must narrow
 * `kind === 'complete'` first, so a broker-cut prefix can never read as a complete response.
 */
export function readCompleteBrokerBody({
  body = '',
  bodyTruncated,
}: Pick<RawHttpResponse, 'body' | 'bodyTruncated'>): CapturedResponseBody {
  return bodyTruncated === true
    ? { kind: 'truncated', prefix: body }
    : { kind: 'complete', text: body }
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

/** RFC 3629 strict: the byte length of the well-formed UTF-8 sequence at `i`, `0` when ill-formed (overlong, surrogate, > U+10FFFF, cut). */
function wellFormedLength(b: Uint8Array, i: number): number {
  const b0 = b[i]!
  if (b0 < 0x80) return 1
  const cont = (k: number, lo = 0x80, hi = 0xbf): boolean =>
    i + k < b.length && b[i + k]! >= lo && b[i + k]! <= hi
  if (b0 >= 0xc2 && b0 <= 0xdf) return cont(1) ? 2 : 0
  if (b0 >= 0xe0 && b0 <= 0xef) {
    const ok = cont(1, b0 === 0xe0 ? 0xa0 : 0x80, b0 === 0xed ? 0x9f : 0xbf) && cont(2)
    return ok ? 3 : 0
  }
  if (b0 >= 0xf0 && b0 <= 0xf4) {
    const ok = cont(1, b0 === 0xf0 ? 0x90 : 0x80, b0 === 0xf4 ? 0x8f : 0xbf) && cont(2) && cont(3)
    return ok ? 4 : 0
  }
  return 0
}

const SUBSTITUTE_OCTET = 0x3f

function octetFaithfulText(bytes: Uint8Array): string {
  const out = Buffer.allocUnsafe(bytes.length)
  for (let i = 0; i < bytes.length;) {
    const n = wellFormedLength(bytes, i)
    if (n === 0) out[i++] = SUBSTITUTE_OCTET
    else {
      out.set(bytes.subarray(i, i + n), i)
      i += n
    }
  }
  return out.toString('utf8')
}

/**
 * The octet-faithful text of a broker exchange's binary body (`rawResponseBodyBase64`: the captured bytes, attested
 * secret-free or secret-masked at equal length by {@link projectResponseBodyCustody}), the host fact log's raw body; `null` for a UTF-8 /
 * secret-scrubbed body (no exact bytes: the broker's text stays the record).
 *
 * WHATWG UTF-8 decoding turns an ill-formed sequence into U+FFFD (3 bytes), so a COMPLETE binary download would no longer
 * match its `Content-Length` (`declared_length_mismatch`, a blind body). Here each octet of an ill-formed sequence is ONE
 * `?` and everything else is verbatim: the UTF-8 length IS the captured octet count, a cut capture's included. U+FFFD and
 * `?` are both non-word separators, so no token is joined or split differently than by the broker's decode.
 */
export function octetFaithfulResponseBody(res: {
  readonly rawResponseBodyBase64?: string | undefined
}): string | null {
  const b64 = res.rawResponseBodyBase64
  return b64 === undefined ? null : octetFaithfulText(Buffer.from(b64, 'base64'))
}
