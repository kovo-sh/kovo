/**
 * Pure R3-05 confirmation-kernel `signed_url_mint` oracle types and signed cloud-storage URL parsing (W4-A3).
 *
 * Moved verbatim out of the demoted I/O shell `src/server/verify/script/verify-support.ts`; consumed by
 * `signed-url-exchange.ts`, `signed-url-traversal.ts` and the oracle entry `signed-url-mint.ts`.
 * Synchronous and deterministic: no I/O, no clocks, no module-level mutable state.
 */
import { stripTrailingRun } from '../../core/http/auth-denial-codes.ts'
import type { NormalizedRequestCarrier } from './wire-carrier-primitives.ts'

export type SignedCloudStorageProvider = 'gcs' | 'aws_s3' | 'azure_blob' | 'cloudflare_r2'
export type SignedUrlMintVariant = 'key_traversal' | 'unauth_write_mint'

export interface ParsedSignedCloudUrl {
  readonly rawUrl: string
  readonly provider: SignedCloudStorageProvider
  readonly host: string
  readonly bucket: string
  readonly canonicalPathname: string
  readonly objectKey: string
  readonly parentDir: string
  readonly signatureParam: string
  readonly signature: string
  readonly algorithm: string | null
  readonly writeCapable: boolean
  readonly writeReason: string | null
}

export interface SignedUrlMintExchange {
  readonly exchangeId?: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number | null
  readonly actorHandle?: string | null
  readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly requestBody?: string | null
  readonly requestJson?: unknown
  readonly responseHeaders?: Readonly<Record<string, string>> | null
  readonly responseBody?: string | null
  readonly responseJson?: unknown
  readonly wireCredentialProvenance?: SignedUrlWireProvenance | null
  readonly consumedCapabilityId?: string | null
  readonly consumedCapabilities?: readonly string[]
}

export interface SignedUrlMintAssessment {
  readonly confirmed: boolean
  readonly variant: SignedUrlMintVariant | null
  readonly provider: SignedCloudStorageProvider | null
  readonly reason: string
  readonly rejectedBy: string | null
  readonly missingEvidence: string[]
  readonly evidence: Record<string, unknown>
}

const GCS_STORAGE_HOST_RE =
  /^(?:storage\.googleapis\.com|storage\.cloud\.google\.com|[a-z0-9][a-z0-9._-]{1,62}\.storage\.googleapis\.com)$/i
const AWS_S3_HOST_RE =
  /^(?:[a-z0-9][a-z0-9.-]*\.)?s3(?:[.-](?:accelerate|dualstack|[a-z0-9-]+))?\.amazonaws\.com$/i
const AZURE_BLOB_HOST_RE = /^[a-z0-9][a-z0-9-]{1,62}\.blob\.core\.windows\.net$/i
const CLOUDFLARE_R2_HOST_RE = /^[a-z0-9][a-z0-9.-]*\.r2\.cloudflarestorage\.com$/i
export const SIGNATURE_TOKEN_RE = /^[A-Za-z0-9+/_=-]{32,1024}$/
export const HTTPS_URL_CANDIDATE_RE = /https:\/\/[^\s"'<>\\`]{16,4096}/gi
export const REDACTED_PLACEHOLDER_RE = /\[redacted(?::[^\]]{0,160})?\]/i

export function shannonEntropy(value: string): number {
  if (!value) return 0
  const counts = new Map<string, number>()
  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i]!
    counts.set(ch, (counts.get(ch) ?? 0) + 1)
  }
  let entropy = 0
  for (const count of counts.values()) {
    const p = count / value.length
    entropy -= p * Math.log2(p)
  }
  return entropy
}

export function isHighEntropySignature(raw: string | null | undefined): boolean {
  if (!raw) return false
  let decoded = raw.trim()
  try {
    decoded = decodeURIComponent(decoded)
  } catch {
    /* keep trimmed */
  }
  if (decoded.length < 32 || !SIGNATURE_TOKEN_RE.test(decoded)) return false
  const distinct = new Set(decoded).size
  if (distinct < 8) return false
  return shannonEntropy(decoded) >= 2.5
}

/**
 * The first query name that repeats under the fold every signed-URL reader applies (trimmed, case-folded:
 * {@link queryParamCI}, {@link classifySignedWriteIntent}), else `null`. Readers keep one copy (`queryParamCI`: the
 * first non-empty one) while a storage service matches its exact-case names, or rejects the repeat: a cloud URL with
 * a repeated query name is not one reading, so it is never evidence.
 */
export function repeatedQueryKey(params: URLSearchParams): string | null {
  const seen = new Set<string>()
  for (const [k] of params.entries()) {
    const nk = k.trim().toLowerCase()
    if (seen.has(nk)) return nk
    seen.add(nk)
  }
  return null
}

export function queryParamCI(params: URLSearchParams, name: string): string | null {
  const lower = name.toLowerCase()
  for (const [k, v] of params.entries()) {
    if (k.toLowerCase() === lower && v.trim().length > 0) return v.trim()
  }
  return null
}

/**
 * Protocol-exact SigV4/GOOG4 write intent: write-scoped only when the URL signs (or hoists into its query) a header
 * S3/GCS define solely for object writes (PutObject/UploadPart/CopyObject, XML/resumable uploads; GCS XML interop
 * accepts both prefixes), or names the UploadPart sub-resource (`uploadId` + `partNumber`) or (GCS only) a JSON-API `uploadType`.
 * Read-compatible headers such as `x-amz-request-payer`, `x-goog-user-project`, SSE-C keys and `x-amz-checksum-mode` never count.
 */
const SIGNED_WRITE_HEADER_RE =
  /^(?:content-(?:type|md5|length)|x-(?:amz|goog)-(?:acl|storage-class|copy-source|tagging|resumable|hash|encryption-kms-key-name))$/
const SIGNED_WRITE_UPLOAD_HEADER_RE =
  /^x-(?:amz|goog)-(?:content-length-range|decoded-content-length|sdk-checksum-algorithm|website-redirect-location|custom-time)$/
const SIGNED_WRITE_HEADER_FAMILY_RE =
  /^x-(?:amz|goog)-(?:meta|grant|object-lock|copy-source)-|^x-amz-(?:checksum-(?!mode$)|server-side-encryption(?:$|-(?!customer-)))/
const isSignedWriteHeader = (nk: string): boolean =>
  SIGNED_WRITE_HEADER_RE.test(nk) ||
  SIGNED_WRITE_UPLOAD_HEADER_RE.test(nk) ||
  SIGNED_WRITE_HEADER_FAMILY_RE.test(nk)

// XML interop is one-way: GCS honours x-amz-* write headers, S3/R2 ignore x-goog-* ones.
export function classifySignedWriteIntent(
  provider: SignedCloudStorageProvider,
  signedHeaders: readonly string[],
  sp: URLSearchParams,
): boolean {
  const own = (nk: string): boolean =>
    isSignedWriteHeader(nk) && (provider === 'gcs' || !nk.startsWith('x-goog-'))
  if (signedHeaders.some(own)) return true
  for (const [k, v] of sp.entries()) {
    const nk = k.trim().toLowerCase()
    if (nk.startsWith('x-') && v.trim() && own(nk)) return true
  }
  return Boolean(
    (queryParamCI(sp, 'uploadId') && queryParamCI(sp, 'partNumber')) ||
    (provider === 'gcs' && queryParamCI(sp, 'uploadType')),
  )
}

const signedHeadersOf = (sp: URLSearchParams, prefix: string): string[] =>
  (queryParamCI(sp, `${prefix}-SignedHeaders`) ?? '').split(';').map(h => h.trim().toLowerCase())
// No request carrier on the mint path: a hoisted x-* write param may be client-forwarded, so only `main`'s
// pre-existing hoist (`kept`) counts there. Signed headers and sub-resource params are unaffected.
const mintWriteIntent = (
  p: SignedCloudStorageProvider,
  sp: URLSearchParams,
  prefix: string,
  kept: string,
) => {
  const scoped = [...sp].filter(([k]) => !/^x-/i.test(k.trim()) || k.trim().toLowerCase() === kept)
  return classifySignedWriteIntent(p, signedHeadersOf(sp, prefix), new URLSearchParams(scoped))
}

export function classifyCloudStorageHost(hostname: string): SignedCloudStorageProvider | null {
  const host = hostname.toLowerCase()
  if (GCS_STORAGE_HOST_RE.test(host)) return 'gcs'
  if (AWS_S3_HOST_RE.test(host)) return 'aws_s3'
  if (AZURE_BLOB_HOST_RE.test(host)) return 'azure_blob'
  if (CLOUDFLARE_R2_HOST_RE.test(host)) return 'cloudflare_r2'
  return null
}

export function canonicalizeStoragePathname(rawPathname: string): string {
  // Decode percent-encoded dot / slash sequences so `%2e%2e` or `%2f` traversal resolves canonically.
  let decoded = rawPathname
  try {
    decoded = rawPathname
      .replace(/%2e/gi, '.')
      .replace(/%2f/gi, '/')
      .replace(/%5c/gi, '/')
      .replace(/\\/g, '/')
  } catch {
    /* keep raw */
  }
  const segments: string[] = []
  for (const rawSeg of decoded.split('/')) {
    if (!rawSeg || rawSeg === '.') continue
    if (rawSeg === '..') {
      segments.pop()
      continue
    }
    segments.push(rawSeg)
  }
  return `/${segments.join('/')}`
}

export function extractBucketAndKey(
  provider: SignedCloudStorageProvider,
  host: string,
  canonicalPathname: string,
): { bucket: string; objectKey: string; parentDir: string } {
  const parts = canonicalPathname.split('/').filter(Boolean)
  let bucket = ''
  let keyParts: string[] = []
  if (provider === 'gcs') {
    const virtualMatch = /^([a-z0-9][a-z0-9._-]{1,62})\.storage\.googleapis\.com$/i.exec(host)
    if (virtualMatch) {
      bucket = virtualMatch[1]!.toLowerCase()
      keyParts = parts
    } else {
      bucket = (parts[0] ?? '').toLowerCase()
      keyParts = parts.slice(1)
    }
  } else if (provider === 'aws_s3') {
    const virtualMatch =
      /^([a-z0-9][a-z0-9.-]*?)\.s3(?:[.-](?:accelerate|dualstack|[a-z0-9-]+))?\.amazonaws\.com$/i.exec(
        host,
      )
    if (virtualMatch) {
      bucket = virtualMatch[1]!.toLowerCase()
      keyParts = parts
    } else {
      bucket = (parts[0] ?? '').toLowerCase()
      keyParts = parts.slice(1)
    }
  } else if (provider === 'azure_blob') {
    const acct = host.split('.')[0]?.toLowerCase() ?? ''
    const container = (parts[0] ?? '').toLowerCase()
    bucket = container ? `${acct}/${container}` : acct
    keyParts = parts.slice(1)
  } else {
    bucket = (parts[0] ?? '').toLowerCase()
    keyParts = parts.slice(1)
  }

  const dirParts = parts.length > 1 ? parts.slice(0, -1) : []
  const parentDir = dirParts.length > 0 ? `/${dirParts.join('/')}/` : '/'
  return {
    bucket,
    objectKey: keyParts.join('/'),
    parentDir,
  }
}

/**
 * The raw path of an `https://` URL as written (no WHATWG dot-segment collapse) carries a `.` / `..` segment under any
 * spelling a URL or storage path reader resolves ({@link canonicalizeStoragePathname}: `%2e`, `%2f`, `%5c`, `\\`). An
 * object-storage key is opaque (`a/../b` is its own key, signed as written), so a collapsed reading names an object the
 * signature never covered: fail closed.
 */
function rawStoragePathHasDotSegment(trimmed: string): boolean {
  const rest = trimmed.slice('https://'.length).replace(/[\t\n\r]/g, ''), // WHATWG drops these before parsing
    at = rest.search(/[/\\?#]/),
    path = at < 0 || rest[at] === '?' || rest[at] === '#' ? '' : rest.slice(at).split(/[?#]/, 1)[0]!
  return path
    .replace(/%2e/gi, '.')
    .replace(/%2f|%5c|\\/gi, '/')
    .split('/')
    .some(seg => seg === '.' || seg === '..')
}

/**
 * One URL candidate's reading. Neither ambiguous kind is ever evidence, and neither is silently dropped: an arm
 * carrying one fails closed (a negative control that loses it loses its veto).
 * - `ambiguous_dot_segment_key`: the URL reads as a signed cloud URL only through the WHATWG dot collapse of a raw
 *   `.` / `..` key segment, so the object it names is ambiguous.
 * - `ambiguous_repeated_query_key`: a cloud-storage URL repeats a query name ({@link repeatedQueryKey}), so which copy
 *   of a signing param (signature, SignedHeaders, SAS `sp`, a hoisted write header) the service honours is ambiguous;
 *   no single fold of the repeat decides whether, or how, it is signed.
 */
export type SignedCloudUrlReading =
  | { readonly kind: 'signed'; readonly url: ParsedSignedCloudUrl }
  | { readonly kind: 'ambiguous_dot_segment_key'; readonly rawUrl: string }
  | { readonly kind: 'ambiguous_repeated_query_key'; readonly rawUrl: string; readonly key: string }
  | { readonly kind: 'not_signed' }

export function readSignedCloudUrl(rawUrl: string): SignedCloudUrlReading {
  const url = parseSignedCloudUrl(rawUrl)
  if (url) return { kind: 'signed', url }
  const trimmed = trimUrlCandidate(rawUrl)
  const cloud = readCloudStorageUrl(trimmed)
  if (!cloud) return { kind: 'not_signed' }
  // Ambiguous whether or not one fold of the repeat reads as signed (a short first `sig` copy would read unsigned).
  const key = repeatedQueryKey(cloud.parsed.searchParams)
  if (key !== null) return { kind: 'ambiguous_repeated_query_key', rawUrl: trimmed, key }
  return rawStoragePathHasDotSegment(trimmed) && parseCollapsedSignedCloudUrl(trimmed, cloud)
    ? { kind: 'ambiguous_dot_segment_key', rawUrl: trimmed }
    : { kind: 'not_signed' }
}

/** The unambiguous signed cloud URL a candidate names, else `null` (not signed, or an ambiguous reading). */
export function parseSignedCloudUrl(rawUrl: string): ParsedSignedCloudUrl | null {
  const trimmed = trimUrlCandidate(rawUrl)
  const cloud = readCloudStorageUrl(trimmed)
  if (!cloud || repeatedQueryKey(cloud.parsed.searchParams) !== null) return null
  return rawStoragePathHasDotSegment(trimmed) ? null : parseCollapsedSignedCloudUrl(trimmed, cloud)
}

const trimUrlCandidate = (rawUrl: string): string => stripTrailingRun(rawUrl.trim(), '),.;')

interface CloudStorageUrl {
  readonly parsed: URL
  readonly host: string
  readonly provider: SignedCloudStorageProvider
}

/** A clean `https://` cloud-storage URL (no userinfo, no port), signed or not, else `null`. */
function readCloudStorageUrl(trimmed: string): CloudStorageUrl | null {
  if (!trimmed.toLowerCase().startsWith('https://')) return null
  let parsed: URL
  try {
    parsed = new URL(trimmed)
  } catch {
    return null
  }
  if (parsed.protocol !== 'https:') return null
  if (parsed.username || parsed.password || parsed.port) return null
  const host = parsed.hostname.toLowerCase()
  const provider = classifyCloudStorageHost(host)
  return provider ? { parsed, host, provider } : null
}

/**
 * The WHATWG (dot-collapsed) reading of a cloud URL whose query names never repeat: never evidence without the raw
 * dot-segment check ({@link readSignedCloudUrl}).
 */
function parseCollapsedSignedCloudUrl(
  trimmed: string,
  { parsed, host, provider }: CloudStorageUrl,
): ParsedSignedCloudUrl | null {
  const sp = parsed.searchParams
  let signatureParam = ''
  let signature = ''
  let algorithm: string | null = null
  let writeCapable = false
  let writeReason: string | null = null

  if (provider === 'gcs') {
    const v4Sig = queryParamCI(sp, 'X-Goog-Signature')
    const v4Alg = queryParamCI(sp, 'X-Goog-Algorithm')
    const v2Sig = queryParamCI(sp, 'Signature')
    const v2Id = queryParamCI(sp, 'GoogleAccessId')
    const v2Exp = queryParamCI(sp, 'Expires')
    if (v4Sig && v4Alg) {
      signatureParam = 'X-Goog-Signature'
      signature = v4Sig
      algorithm = v4Alg
      if (mintWriteIntent(provider, sp, 'X-Goog', 'x-goog-resumable')) {
        writeCapable = true
        writeReason = 'gcs_signed_write_headers'
      }
    } else if (v2Sig && v2Id && v2Exp) {
      signatureParam = 'Signature'
      signature = v2Sig
      algorithm = 'GOOG2-RSA-SHA256'
    } else {
      return null
    }
  } else if (provider === 'aws_s3' || provider === 'cloudflare_r2') {
    const v4Sig = queryParamCI(sp, 'X-Amz-Signature')
    const v4Alg = queryParamCI(sp, 'X-Amz-Algorithm')
    const v2Sig = queryParamCI(sp, 'Signature')
    const v2Key = queryParamCI(sp, 'AWSAccessKeyId')
    const v2Exp = queryParamCI(sp, 'Expires')
    if (v4Sig && v4Alg) {
      signatureParam = 'X-Amz-Signature'
      signature = v4Sig
      algorithm = v4Alg
      if (mintWriteIntent(provider, sp, 'X-Amz', 'x-amz-acl')) {
        writeCapable = true
        writeReason = 's3_signed_write_headers'
      }
    } else if (v2Sig && v2Key && v2Exp) {
      signatureParam = 'Signature'
      signature = v2Sig
      algorithm = 'AWS2-HMAC-SHA1'
    } else {
      return null
    }
  } else {
    // Azure Blob SAS strictly requires `sig`, `se`, and write/create permission in `sp`.
    const sig = queryParamCI(sp, 'sig')
    const se = queryParamCI(sp, 'se')
    const perms = queryParamCI(sp, 'sp')
    if (!sig || !se || !perms || !/[wc]/i.test(perms)) return null
    signatureParam = 'sig'
    signature = sig
    algorithm = 'AZURE-SAS'
    writeCapable = true
    writeReason = `azure_sas_sp:${perms}`
  }

  if (!isHighEntropySignature(signature)) return null
  const canonicalPathname = canonicalizeStoragePathname(parsed.pathname)
  const { bucket, objectKey, parentDir } = extractBucketAndKey(provider, host, canonicalPathname)
  if (!bucket || !objectKey) return null

  return {
    rawUrl: trimmed,
    provider,
    host,
    bucket,
    canonicalPathname,
    objectKey,
    parentDir,
    signatureParam,
    signature,
    algorithm,
    writeCapable,
    writeReason,
  }
}

/** Structural, non-secret subset of the broker wire credential provenance read by the signed-URL oracle. */
export interface SignedUrlWireProvenance {
  readonly authenticated: boolean
  /** Primary auth source summary for the final hop (e.g. `persona_and_jar`). */
  readonly source: string
  /** Distinct contributing credential sources on the wire. */
  readonly sources: readonly string[]
  readonly personaHandle: string | null
  readonly session: string | null
  /** Names only (never values) of Persona Vault / Session Jar contributed headers and cookies. */
  readonly vaultHeaderNames: readonly string[]
  readonly vaultCookieNames: readonly string[]
  readonly jarCookieNames: readonly string[]
}

/** Assessment-local fail-closed rejection builder shared by the signed-URL variant evaluators. */
export type SignedUrlMintFail = (
  rejectedBy: string,
  missingEvidence: string[],
  reason: string,
  extra?: Record<string, unknown>,
) => SignedUrlMintAssessment

/**
 * Why an arm's signed cloud URL is ambiguous:
 * - `dot_segment_key`: it reads as signed only through the collapse of a raw `.` / `..` key segment;
 * - `repeated_query_key`: it repeats a query name;
 * - `decoded_or_header_carrier`: one reading, but only decoded text (string escapes, HTML references, an unencoded
 *   apostrophe) or a response header other than `Location` shows it, so its exact spelling is a guess.
 */
export type SignedCloudUrlAmbiguityKind =
  | 'dot_segment_key'
  | 'repeated_query_key'
  | 'decoded_or_header_carrier'

/** Signed cloud URLs extracted from one exchange (plus write-envelope hints). */
export interface SignedCloudUrlExtraction {
  urls: ParsedSignedCloudUrl[]
  /** Candidates with no single certain reading: the arm fails closed on any. */
  ambiguousKeyUrls: string[]
  /** Each distinct cause behind `ambiguousKeyUrls`, in first-seen order; empty exactly when that list is. */
  ambiguousKinds: readonly SignedCloudUrlAmbiguityKind[]
  hasWriteEnvelopeHint: boolean
  writeHintReason: string | null
}

/**
 * Gate-checked control/probe view (same origin, method and route; 2xx probe with at least one
 * non-echoed server-generated signed URL) shared by the `assessSignedUrlMintDifferential` variants.
 */
export interface SignedUrlMintContext {
  readonly input: {
    readonly controlSessionId?: string | null
    readonly probeSessionId?: string | null
  }
  readonly control: SignedUrlMintExchange
  readonly probe: SignedUrlMintExchange
  readonly ablation: SignedUrlMintExchange | null | undefined
  readonly fail: SignedUrlMintFail
  readonly ctlCarrier: NormalizedRequestCarrier
  readonly prbCarrier: NormalizedRequestCarrier
  readonly ablCarrier: NormalizedRequestCarrier | null
  readonly ctlStatus: number | null
  readonly prbStatus: number | null
  readonly prbMethod: string
  readonly prbRoute: string
  readonly probeExtracted: SignedCloudUrlExtraction
  readonly nonEchoedProbeUrls: ParsedSignedCloudUrl[]
}
