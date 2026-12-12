/**
 * Broker response custody (council `c54` M1/M3, Seam Edge E1): lossless redacted binary body custody and the
 * header-ceiling truncation signal. `projectExchangeResult` (`broker-exchange-stages.ts`) is the single caller that
 * projects the Wave-0 reader fields (`rawBytes`, `locationCount`, `headerTruncated`) onto `BrokerExchangeResult`.
 */
import { isUtf8 } from 'node:buffer'
import { createHash } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import type {
  RuntimeResponseBinaryCustody,
  RuntimeResponseHeaderCustody,
  RuntimeWireRequestAttestation,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { NamedSecret } from '../../redact.ts'
import type { SecondOrderStore } from './canary-broker-types.ts'
import { HEADER_VALUE_CEILING_CHARS } from '../egress/gateway-types.ts'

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
 * The ONE projection of an exchange's broker-attested persona credential onto engine / prove responses: spreads the
 * broker's wire `credentialFingerprint` only for a persona hop whose wire carried authenticated credentials (an anon /
 * credential-less hop's fingerprint attests no principal, so it stays absent = unattested, never synthesized).
 */
export function responseCredentialAttestationOf(res: {
  readonly personaHandle: string | null
  readonly wireCredentialProvenance?: { readonly authenticated: boolean } | undefined
  readonly credentialFingerprint?: string | undefined
}): { readonly credentialFingerprint?: string } {
  const fp = res.credentialFingerprint
  if (res.personaHandle === null || res.wireCredentialProvenance?.authenticated !== true) return {}
  return fp ? { credentialFingerprint: fp } : {}
}

/** The single token standing in for every broker-added persona-vault header name (never the configured name). */
const PERSONA_VAULT_HEADER_LABEL = 'persona-vault'

/**
 * The ONE projection of an exchange's broker-attested wire request onto engine / prove responses: the lowercase names
 * of the headers the broker sent beyond the caller's own (from the broker-observed `reqHeaders`, never values) and
 * whether the broker request asked for anti-forgery binding (`csrfBind`: the broker injects the persona jar's token as
 * a header and/or body field whenever the jar holds one, so `host_bound` never claims the wire was token-free).
 * Persona-vault header names (operator-configured credential headers, attested by `wireCredentialProvenance`) are
 * credential configuration, not wire vocabulary: they collapse to the one `PERSONA_VAULT_HEADER_LABEL` token.
 */
export function responseWireRequestAttestationOf(
  callerHeaders: Readonly<Record<string, string>> | undefined,
  brokerReq: { readonly csrfBind?: unknown },
  res: {
    readonly reqHeaders: Readonly<Record<string, string>>
    readonly wireCredentialProvenance?: { readonly vaultHeaderNames: readonly string[] } | undefined
  },
): { readonly wireRequest: RuntimeWireRequestAttestation } {
  const caller = new Set(Object.keys(callerHeaders ?? {}).map(k => k.toLowerCase()))
  const vault = new Set(
    (res.wireCredentialProvenance?.vaultHeaderNames ?? []).map(k => k.toLowerCase()),
  )
  const wire = new Set(Object.keys(res.reqHeaders).map(k => k.toLowerCase()))
  const added = [...wire].filter(k => !caller.has(k))
  const named = added.filter(k => !vault.has(k))
  const masked = named.length < added.length ? [PERSONA_VAULT_HEADER_LABEL] : []
  return {
    wireRequest: {
      hostAddedHeaders: [...named, ...masked].sort(),
      csrf: brokerReq.csrfBind ? 'host_bound' : 'not_bound',
    },
  }
}

/**
 * Response-body custody of one exchange: the redacted-bytes digest plus, for clean binary only, its exact bytes.
 * `utf8` = text path (no base64); `preserved` = clean binary; `secret_scrubbed` = base64 omitted (fail closed).
 */
export type ResponseBodyCustody =
  | { readonly outcome: 'utf8' | 'secret_scrubbed'; readonly bodySha256: string }
  | {
      readonly outcome: 'preserved'
      readonly bodySha256: string
      readonly rawResponseBodyBase64: string
    }

/** Effective-secret floor of the exact-byte scrub (mirrors the `redact()` matcher's `minLength`). */
const EXACT_SECRET_MIN_CHARS = 4

const sha256Hex = (data: string | Buffer): string => createHash('sha256').update(data).digest('hex')

/**
 * M1 lossless binary custody. UTF-8 bytes (`isUtf8`, zero-copy) keep the redacted-text digest and no base64. Non-UTF-8
 * bytes are checked for every effective secret via `Buffer.indexOf` BEFORE any base64: a hit, any span the text
 * redaction scrubbed (encoded secret variants, secret-shaped values), or a `rawBody` that is not the bytes' decoding
 * fails closed (no base64; digest over the redacted text, never over plaintext secret bytes). Clean binary has nothing
 * to redact, so its exact bytes ARE the redacted bytes the digest covers.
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
  if (rawBytes === undefined || isUtf8(rawBytes)) {
    return { outcome: 'utf8', bodySha256: sha256Hex(safeBody) }
  }
  const secretInBytes = secrets.some(
    s => s.value.length >= EXACT_SECRET_MIN_CHARS && rawBytes.indexOf(s.value) !== -1,
  )
  if (secretInBytes || safeBody !== rawBody || rawBody !== rawBytes.toString('utf8')) {
    return { outcome: 'secret_scrubbed', bodySha256: sha256Hex(safeBody) }
  }
  return {
    outcome: 'preserved',
    bodySha256: sha256Hex(rawBytes),
    rawResponseBodyBase64: rawBytes.toString('base64'),
  }
}

/**
 * Seam Edge E1 telemetry for one non-UTF-8 response body: `broker.response.binary_secret_scrub_checked` (with the
 * custody outcome; `secret_scrubbed` = base64 omitted) and, for clean binary, `broker.response.binary_preserved`.
 * Best-effort: a closed or failing event sink never alters the exchange.
 */
export function emitBinaryCustodyEvents(
  store: SecondOrderStore | undefined,
  runKey: string,
  custody: ResponseBodyCustody,
  bodyBytes: number,
): void {
  if (custody.outcome === 'utf8' || !store?.event) return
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
