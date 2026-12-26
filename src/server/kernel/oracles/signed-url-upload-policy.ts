/**
 * Pure R3-05 confirmation-kernel oracle: AST + Live Unbounded Signed-URL Upload Policy (`CC-BC`).
 * Synchronous, deterministic, zero-I/O, fail-closed: confirms only when a white-box AST handler
 * witness (missingSizeBoundInSource + bucket allowlist) and a host-verified 2xx JSON mint exchange
 * (attested anon/unprivileged persona, anti-reflection, valid non-expired upload URL, zero size bounds) agree.
 * Defensive QA framing: falsifies bounded upload policies, reflections, expired URLs, and read-only URLs.
 */
import {
  carrierEchoesSignedUrlNeedles,
  normalizeRequestCarrier,
} from '../support/wire-carrier-primitives.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import {
  REDACTED_PLACEHOLDER_RE,
  canonicalizeStoragePathname,
  classifyCloudStorageHost,
  classifySignedWriteIntent,
  extractBucketAndKey,
  isHighEntropySignature,
  queryParamCI,
  repeatedQueryKey,
  type SignedCloudStorageProvider,
  type SignedUrlWireProvenance,
} from '../support/signed-url-parse.ts'
import { RESERVED_PROTO_KEYS } from '../../core/js/proto-keys.ts'
import {
  CONTROL_OR_SPACE_RE,
  isHostVerifiedExchangeWitness,
  type HostVerifiedExchangeWitness,
} from '../support/host-exchange-witness.ts'
import {
  CONTROL_CHAR_RE,
  HTTP_METHOD_RE,
  extractContentTypeMime,
  isSafeRepoRelativePath,
  rejectModernSaasVerdict,
  type ModernSaasOracleVerdict,
} from '../support/modern-saas-custody-bind.ts'

/** Type-only: the reject codes `leads/reject-codes/signed-url.ts` must classify (it fails `tsc` on a gap). */
export type SignedUrlRejectCode =
  | 'anon_wire_provenance_missing'
  | 'bounded_minted_header'
  | 'bounded_post_field'
  | 'bounded_post_policy'
  | 'bounded_query_param'
  | 'bounded_response_json'
  | 'bounded_signed_header'
  | 'bucket_not_in_allowlist'
  | 'duplicate_auth_param'
  | 'example_credential_rejected'
  | 'excessive_expiry'
  | 'expired'
  | 'future_dated'
  | 'host_fact_log_json_duplicate_key'
  | 'invalid_gcs_algorithm'
  | 'invalid_handler_file'
  | 'invalid_minted_method'
  | 'invalid_now_ms'
  | 'invalid_persona_privilege'
  | 'invalid_s3_algorithm'
  | 'invalid_signed_header_token'
  | 'invalid_url'
  | 'low_entropy_signature'
  | 'malformed_request_carrier'
  | 'method_conflict_with_response'
  | 'missing_azure_sas'
  | 'missing_bucket_allowlist'
  | 'missing_bucket_or_key'
  | 'missing_gcs_signature'
  | 'missing_handler_symbol'
  | 'missing_or_invalid_expiry'
  | 'missing_or_redacted'
  | 'missing_persona'
  | 'missing_response_json'
  | 'missing_s3_signature'
  | 'missing_upload_intent'
  | 'non_2xx_mint'
  | 'non_cloud_storage_host'
  | 'non_json_mint_response'
  | 'not_in_response'
  | 'policy_bucket_mismatch'
  | 'readonly_azure_sas'
  | 'readonly_get_method'
  | 'reflected_from_request'
  | 'signed_url_policy_malformed_input'
  | 'size_bound_present_in_source'
  | 'unauth_mint_persona_mismatch'
  | 'unparseable_policy'
  | 'unparseable_response_json'
  | 'unprivileged_wire_provenance_unbound'
  | 'unsafe_url_components'
  | 'unverified_exchange'


export type SignedUrlPersonaPrivilege = 'anon' | 'unprivileged' | 'privileged'
export interface SignedUrlHandlerWitness {
  readonly handlerFile: string
  readonly handlerSymbol: string
  readonly missingSizeBoundInSource: boolean
  readonly allowedBuckets: readonly string[]
  readonly unauthenticatedMint?: boolean
}
type SignedUrlPolicyWireProvenance = SignedUrlWireProvenance & {
  readonly callerAuthHeaderNames?: readonly string[]
  readonly authMutated?: boolean
}
export interface SignedUrlPolicyBrokerExchange {
  readonly hostWitness: HostVerifiedExchangeWitness
  readonly signedExchangeId?: string
  readonly status: number | null
  readonly persona: string
  readonly personaPrivilege: SignedUrlPersonaPrivilege
  readonly wireCredentialProvenance?: SignedUrlPolicyWireProvenance | null
  readonly requestBody?: string | null
  readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly pathAndQuery?: string | null
  readonly contentType?: string | null
  readonly responseHeaders?: Readonly<Record<string, string>> | null
  /** The recorded mint body verbatim (`null`: none recorded); only this oracle decodes it. */
  readonly rawResponseBody: string | null
  readonly mintedUrl: string
  readonly mintedMethod?: string | null
  readonly mintedHeaders?: Readonly<Record<string, string>> | null
  readonly policy?: string | Readonly<Record<string, unknown>> | null
  readonly fields?: Readonly<Record<string, unknown>> | null
}
export interface SignedUrlUploadPolicyInput {
  readonly handler: SignedUrlHandlerWitness
  readonly exchange: SignedUrlPolicyBrokerExchange
  readonly nowMs: number
}
interface ParsedUploadTarget {
  readonly provider: SignedCloudStorageProvider
  readonly authScheme: string
  readonly host: string
  readonly bucket: string
  readonly objectKey: string
  readonly signatureParam: string
  readonly signature: string
  readonly signedHeaders: readonly string[]
  readonly urlWriteSignal: boolean
  readonly azurePerms: string | null
  readonly issuedAtMs: number | null
  readonly expiresAtMs: number | null
  readonly expiresDeltaSec: number | null
}

const POSITIVE_INT_RE = /^\d+$/
const HEADER_TOKEN_RE = /^[a-z0-9-]+$/
const LINK_RE = /^\/|:\/\//
const METHOD_FIELD_KEYS: ReadonlySet<string> = new Set([
  'method',
  'httpmethod',
  'http_method',
  'uploadmethod',
  'upload_method',
])
const ISO_BASIC_UTC_RE = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/
const ISO_EXT_UTC_RE = /^(\d{4})-(\d{2})-(\d{2})(?:T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,9})?)?Z)?$/
const JSON_MIME_RE = /^application\/(?:[a-z0-9.+-]+\+)?json$/i
const AWS_EXAMPLE_CREDENTIAL = 'AKIAIOSFODNN7EXAMPLE'
const MIN_EPOCH_MS = 1_000_000_000_000
const MAX_FUTURE_DATE_SKEW_MS = 300_000
const MAX_PRESIGN_EXPIRES_SEC = 604_800
const MAX_SCAN_DEPTH = 8
const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
const SIZE_BOUND_KEYS: ReadonlySet<string> = new Set([
  'x-goog-content-length-range',
  'content-length',
  'max-content-length',
  'x-amz-content-length-range',
  'content-length-range',
  'content-md5',
  'x-goog-hash',
  'x-upload-content-length',
])

const isSizeBoundKey = (nk: string): boolean =>
  SIZE_BOUND_KEYS.has(nk) || nk.startsWith('x-amz-checksum-')
const isSizeBoundEntry = (nk: string, val: unknown, trim = false): boolean => {
  if (isSizeBoundKey(nk)) return true
  if (nk !== 'x-amz-content-sha256') return false
  const s = String(val ?? '')
  return (trim ? s.trim() : s).toUpperCase() !== 'UNSIGNED-PAYLOAD'
}
const rej = (suffix: SignedUrlRejectCode, need: string, reason: string) =>
  rejectModernSaasVerdict('signed_url_upload_policy', `signed_url_${suffix}`, [need], reason)

const isAbsentOrEmptyList = (xs: unknown): boolean =>
  xs === undefined || (Array.isArray(xs) && xs.length === 0)
const hasNonEmptyStringToken = (xs: unknown): boolean =>
  Array.isArray(xs) && xs.some(v => typeof v === 'string' && v.trim().length > 0)

/**
 * Binds the declared privilege to broker wire provenance: `anon` needs an unauthenticated, unmutated wire carrying no
 * persona/vault/jar/caller credentials, and `unprivileged` needs an authenticated, unmutated wire carrying only the
 * declared persona's own vault credentials (fail closed otherwise).
 */
function rejectUnboundPersonaWire(
  privilege: 'anon' | 'unprivileged',
  persona: string,
  wire: SignedUrlPolicyWireProvenance | null | undefined,
): ModernSaasOracleVerdict | null {
  const validWire = wire !== null && wire !== undefined && typeof wire === 'object'
  const sources = validWire && Array.isArray(wire.sources) ? wire.sources : []
  const unmutated = validWire && (wire.authMutated === undefined || wire.authMutated === false)
  if (privilege === 'anon') {
    if (
      validWire &&
      wire.authenticated === false &&
      unmutated &&
      (wire.personaHandle == null ||
        (typeof wire.personaHandle === 'string' && wire.personaHandle.trim() === '')) &&
      (wire.source === undefined || wire.source === 'none') &&
      (wire.sources === undefined ||
        (Array.isArray(wire.sources) && sources.every(src => src === 'csrf_bind'))) &&
      isAbsentOrEmptyList(wire.vaultHeaderNames) &&
      isAbsentOrEmptyList(wire.vaultCookieNames) &&
      isAbsentOrEmptyList(wire.jarCookieNames) &&
      isAbsentOrEmptyList(wire.callerAuthHeaderNames)
    ) {
      return null
    }
    return rej(
      'anon_wire_provenance_missing',
      'unauthenticated_wire_credential_provenance',
      'Anonymous mint requires unauthenticated, unmutated wireCredentialProvenance with no credentials.',
    )
  }
  const vaultListsProvided =
    validWire && (wire.vaultHeaderNames !== undefined || wire.vaultCookieNames !== undefined)
  const hasVaultCarrier =
    validWire &&
    (hasNonEmptyStringToken(wire.vaultHeaderNames) || hasNonEmptyStringToken(wire.vaultCookieNames))
  if (
    !validWire ||
    wire.authenticated !== true ||
    !unmutated ||
    typeof wire.personaHandle !== 'string' ||
    wire.personaHandle.trim() !== persona ||
    (wire.source !== undefined && wire.source !== 'persona_vault') ||
    !sources.includes('persona_vault') ||
    // Caller-minted, observed and session-jar credentials are never attributable to the declared persona.
    !sources.every(src => src === 'persona_vault' || src === 'csrf_bind') ||
    !isAbsentOrEmptyList(wire.jarCookieNames) ||
    !isAbsentOrEmptyList(wire.callerAuthHeaderNames) ||
    (vaultListsProvided && !hasVaultCarrier)
  ) {
    return rej(
      'unprivileged_wire_provenance_unbound',
      'persona_bound_authenticated_wire_credential_provenance',
      'Unprivileged mint requires authenticated, unmutated wire provenance carrying only the declared persona vault credentials.',
    )
  }
  return null
}
function lookupFieldCI(
  record: Readonly<Record<string, unknown>> | null | undefined,
  key: string,
): unknown {
  if (!record || typeof record !== 'object') return undefined
  const lower = key.toLowerCase()
  for (const [k, v] of Object.entries(record)) if (k.toLowerCase() === lower) return v
  return undefined
}

function parseUtcIsoMs(raw: string | null, re: RegExp): number | null {
  if (!raw) return null
  const m = re.exec(raw.trim())
  if (!m) return null
  const [y, mo, d, h, mi, s] = [
    Number(m[1]),
    Number(m[2]),
    Number(m[3]),
    Number(m[4] ?? '0'),
    Number(m[5] ?? '0'),
    Number(m[6] ?? '0'),
  ]
  if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || s > 59) return null
  const ms = Date.UTC(y, mo - 1, d, h, mi, s),
    check = new Date(ms)
  return check.getUTCFullYear() === y && check.getUTCMonth() === mo - 1 && check.getUTCDate() === d
    ? ms
    : null
}

function decodeBase64Strict(raw: string): string | null {
  const norm = raw.trim().replace(/-/g, '+').replace(/_/g, '/')
  if (!norm || CONTROL_OR_SPACE_RE.test(norm)) return null
  const padNeeded = (4 - (norm.length % 4)) % 4
  if (padNeeded === 3) return null
  const padded = norm.includes('=') ? norm : `${norm}${'='.repeat(padNeeded)}`
  if (padded.length % 4 !== 0) return null
  const bytes: number[] = []
  for (let i = 0; i < padded.length; i += 4) {
    const c0 = BASE64_ALPHABET.indexOf(padded[i]!),
      c1 = BASE64_ALPHABET.indexOf(padded[i + 1]!)
    const p2 = padded[i + 2]!,
      p3 = padded[i + 3]!
    const c2 = p2 === '=' ? -2 : BASE64_ALPHABET.indexOf(p2),
      c3 = p3 === '=' ? -2 : BASE64_ALPHABET.indexOf(p3)
    if (c0 < 0 || c1 < 0 || c2 === -1 || c3 === -1 || (c2 === -2 && c3 !== -2)) return null
    if ((c2 === -2 || c3 === -2) && i + 4 !== padded.length) return null
    bytes.push((c0 << 2) | (c1 >> 4))
    if (c2 !== -2) bytes.push(((c1 & 0x0f) << 4) | (c2 >> 2))
    if (c3 !== -2) bytes.push(((c2 & 0x03) << 6) | c3)
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(new Uint8Array(bytes))
  } catch {
    return null
  }
}

function parsePolicyDocument(raw: unknown): Record<string, unknown> | null {
  // An object-valued policy is already decoded: the evaluator refuses a mint body repeating a key at any depth.
  if (raw !== null && typeof raw === 'object' && !Array.isArray(raw)) {
    const proto = Object.getPrototypeOf(raw)
    return proto === Object.prototype || proto === null ? (raw as Record<string, unknown>) : null
  }
  if (typeof raw !== 'string') return null
  const trimmed = raw.trim()
  if (!trimmed) return null
  const jsonText = trimmed.startsWith('{') ? trimmed : decodeBase64Strict(trimmed)
  if (!jsonText) return null
  // The strict wire decoder: a repeated key at any depth (e.g. two `bucket`s in one condition, even escape-spelled) is
  // parser-dependent (JSON.parse keeps the last), so only a `unique` reading is a policy document.
  const wire = parseWireJsonText(jsonText)
  if (wire.kind !== 'unique') return null
  const parsed = wire.value
  return parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed)
    ? (parsed as Record<string, unknown>)
    : null
}

const policyField = (k: string): string => k.trim().toLowerCase().replace(/^\$/, '')

/**
 * BH101 L2: a POST policy is signed for the bucket its `bucket` conditions name, and S3/GCS match that field exactly.
 * Any bucket condition other than an exact `eq` / `{bucket}` match on the URL bucket names another bucket (the form
 * cannot write the URL's bucket) or is ambiguous, so it rejects. A policy with no bucket condition binds the URL bucket.
 */
function policyBucketMismatch(doc: Record<string, unknown>, urlBucket: string): boolean {
  for (const cond of Array.isArray(doc.conditions) ? doc.conditions : []) {
    if (Array.isArray(cond)) {
      if (typeof cond[1] !== 'string' || policyField(cond[1]) !== 'bucket') continue
      const op = typeof cond[0] === 'string' ? cond[0].trim().toLowerCase() : ''
      if (op !== 'eq' || cond.length !== 3 || cond[2] !== urlBucket) return true
    } else if (cond !== null && typeof cond === 'object') {
      for (const [k, v] of Object.entries(cond as Record<string, unknown>))
        if (policyField(k) === 'bucket' && v !== urlBucket) return true
    }
  }
  return false
}

function inspectPolicyDocument(doc: Record<string, unknown>) {
  const expiresAtMs =
    typeof doc.expiration === 'string' ? parseUtcIsoMs(doc.expiration, ISO_EXT_UTC_RE) : null
  if (!Array.isArray(doc.conditions) || expiresAtMs === null)
    return { valid: false, bounded: false, matchedKey: null as string | null, expiresAtMs }
  for (const cond of doc.conditions) {
    if (Array.isArray(cond)) {
      const op = typeof cond[0] === 'string' ? cond[0].trim().toLowerCase() : ''
      if (op === 'content-length-range')
        return { valid: true, bounded: true, matchedKey: 'content-length-range', expiresAtMs }
      const field = typeof cond[1] === 'string' ? policyField(cond[1]) : ''
      if (field && isSizeBoundEntry(field, cond[2]))
        return { valid: true, bounded: true, matchedKey: field, expiresAtMs }
    } else if (cond !== null && typeof cond === 'object') {
      for (const [k, v] of Object.entries(cond as Record<string, unknown>)) {
        const nk = policyField(k)
        if (isSizeBoundEntry(nk, v))
          return { valid: true, bounded: true, matchedKey: nk, expiresAtMs }
      }
    }
  }
  return { valid: true, bounded: false, matchedKey: null as string | null, expiresAtMs }
}

function parseStrictSignedHeaders(raw: string): readonly string[] | null {
  const tokens = raw.split(';').map(h => h.trim().toLowerCase())
  return tokens.length > 0 && tokens.every(t => HEADER_TOKEN_RE.test(t)) ? tokens : null
}

interface ResponseScanAcc {
  readonly policies: Array<{ readonly source: string; readonly value: unknown }>
  readonly targetUrl: string
  readonly holders: object[]
  foundTargetUrl: boolean
  responseMethod: string | null
}

function deepScanResponseJson(
  node: unknown,
  depth: number,
  seen: WeakSet<object>,
  acc: ResponseScanAcc,
): { ok: boolean; boundedKey: string | null } {
  if (node == null) return { ok: true, boundedKey: null }
  if (typeof node === 'string') {
    const trimmed = node.trim()
    if (acc.targetUrl && trimmed === acc.targetUrl) acc.foundTargetUrl = true
    return {
      ok: true,
      boundedKey: trimmed.toLowerCase() === 'content-length-range' ? 'content-length-range' : null,
    }
  }
  if (typeof node !== 'object') return { ok: true, boundedKey: null }
  if (depth > MAX_SCAN_DEPTH || seen.has(node)) return { ok: false, boundedKey: null }
  seen.add(node)
  if (Array.isArray(node)) {
    // An array listing the URL is a holder too, so a URL repeated in a list still counts as held twice.
    if (
      acc.targetUrl &&
      node.some(item => typeof item === 'string' && item.trim() === acc.targetUrl)
    )
      acc.holders.push(node)
    for (const item of node) {
      const r = deepScanResponseJson(item, depth + 1, seen, acc)
      if (!r.ok || r.boundedKey) {
        seen.delete(node)
        return r
      }
    }
    seen.delete(node)
    return { ok: true, boundedKey: null }
  }
  const proto = Object.getPrototypeOf(node)
  if (proto !== Object.prototype && proto !== null) {
    seen.delete(node)
    return { ok: false, boundedKey: null }
  }
  let holds = false
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (RESERVED_PROTO_KEYS.has(k)) {
      seen.delete(node)
      return { ok: false, boundedKey: null }
    }
    const nk = k.trim().toLowerCase()
    if (isSizeBoundEntry(nk, v)) {
      seen.delete(node)
      return { ok: true, boundedKey: nk }
    }
    if (acc.targetUrl && typeof v === 'string' && v.trim() === acc.targetUrl) holds = true
    if (METHOD_FIELD_KEYS.has(nk) && typeof v === 'string' && HTTP_METHOD_RE.test(v.trim())) {
      const m = v.trim().toUpperCase() // distinct wire methods conflict ('*'); never last-wins
      acc.responseMethod = acc.responseMethod === null || acc.responseMethod === m ? m : '*'
    }
    if (nk === 'policy' && v != null) acc.policies.push({ source: 'responseJson.policy', value: v })
    const r = deepScanResponseJson(v, depth + 1, seen, acc)
    if (!r.ok || r.boundedKey) {
      seen.delete(node)
      return r
    }
  }
  if (holds) acc.holders.push(node)
  seen.delete(node)
  return { ok: true, boundedKey: null }
}

/** Whether `node` names a link other than `targetUrl` (absolute, protocol-relative or path), at any depth. */
function namesOtherLink(node: unknown, targetUrl: string, depth: number): boolean {
  const other = (s: string) => s.trim() !== targetUrl && LINK_RE.test(s.trim())
  if (typeof node === 'string') return other(node)
  if (depth > MAX_SCAN_DEPTH) return true
  return (
    !!node &&
    typeof node === 'object' &&
    Object.entries(node).some(([k, v]) => other(k) || namesOtherLink(v, targetUrl, depth + 1))
  )
}

/**
 * Wire facts bound to the minted URL: the ONE JSON object holding it as a direct value (its own keys plus a `fields`
 * sibling, the presigned POST form). A URL held twice or only in `Location` binds nothing. A method (or a
 * content-sha256 value, also read from a `headers` sibling) binds only when no other link (value or key) sits anywhere
 * in the holder, its form included (the fact may describe that link instead).
 * The POST-policy path reads the form (it needs a query-less URL and no bound method); a bound sha may come from it.
 */
function boundWireFacts(holders: readonly object[], targetUrl: string) {
  // Null-prototype form fields: an own `__proto__` / `constructor` field stays an own data key.
  const fields = Object.create(null) as Record<string, string>,
    policies: unknown[] = []
  const [holder, twice] = holders
  const own = holder && !twice ? Object.entries(holder) : []
  const sibling = (name: string) => own.find(([k]) => k.trim().toLowerCase() === name)?.[1]
  const linked = own.length > 0 && namesOtherLink(holder, targetUrl, 0)
  let method: string | null = null
  for (const [k, v] of own) {
    const nk = k.trim().toLowerCase()
    if (
      !linked &&
      METHOD_FIELD_KEYS.has(nk) &&
      typeof v === 'string' &&
      HTTP_METHOD_RE.test(v.trim())
    )
      method = nk
    if (nk === 'policy' && v != null) policies.push(v)
    if (typeof v === 'string') fields[k] = v
  }
  const form = sibling('fields')
  if (form && typeof form === 'object' && !Array.isArray(form))
    for (const [k, v] of Object.entries(form)) {
      if (k.trim().toLowerCase() === 'policy' && v != null) policies.push(v)
      if (typeof v === 'string') fields[k] = v
    }
  const hdrs = sibling('headers') as Record<string, unknown> | null | undefined
  const sha = linked
    ? undefined
    : (lookupFieldCI(Array.isArray(hdrs) ? null : hdrs, 'x-amz-content-sha256') ??
      lookupFieldCI(fields, 'x-amz-content-sha256'))
  return { method, fields, policies, sha }
}

type ParseTargetResult =
  | { readonly ok: true; readonly target: ParsedUploadTarget; readonly parsedUrl: URL }
  | {
      readonly ok: false
      readonly suffix: SignedUrlRejectCode
      readonly missing: string
      readonly reason: string
    }

function parseUploadTarget(
  mintedUrl: unknown,
  fields: Readonly<Record<string, unknown>> | null | undefined,
  hasPolicyDoc: boolean,
): ParseTargetResult {
  const bad = (
    suffix: SignedUrlRejectCode,
    missing: string,
    reason: string,
  ): ParseTargetResult => ({
    ok: false,
    suffix,
    missing,
    reason,
  })
  if (typeof mintedUrl !== 'string')
    return bad('invalid_url', 'valid_https_url', 'mintedUrl must be a string.')
  const trimmed = mintedUrl.trim()
  if (!trimmed || REDACTED_PLACEHOLDER_RE.test(trimmed))
    return bad('missing_or_redacted', 'valid_minted_signed_url', 'mintedUrl missing or redacted.')
  if (trimmed.toUpperCase().includes(AWS_EXAMPLE_CREDENTIAL)) {
    return bad(
      'example_credential_rejected',
      'real_cloud_credential',
      `Example credential ${AWS_EXAMPLE_CREDENTIAL} rejected.`,
    )
  }
  let parsed: URL
  try {
    parsed = new URL(trimmed)
  } catch {
    return bad('invalid_url', 'valid_https_url', 'mintedUrl could not be parsed.')
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.port) {
    return bad(
      'unsafe_url_components',
      'clean_https_cloud_url',
      'mintedUrl must be clean https:// without creds/port.',
    )
  }
  const host = parsed.hostname.toLowerCase(),
    provider = classifyCloudStorageHost(host)
  if (!provider)
    return bad(
      'non_cloud_storage_host',
      'cloud_storage_host',
      `Unrecognized cloud-storage host "${host}".`,
    )

  // Any repeated query name (not only the signing params): a hoisted write header or upload sub-resource read by
  // `classifySignedWriteIntent` is as ambiguous as a repeated signature.
  const sp = parsed.searchParams,
    dupParam = repeatedQueryKey(sp)
  if (dupParam)
    return bad(
      'duplicate_auth_param',
      'unique_signing_query_params',
      `Repeated query param "${dupParam}".`,
    )

  const { bucket, objectKey } = extractBucketAndKey(
    provider,
    host,
    canonicalizeStoragePathname(parsed.pathname),
  )
  const fieldKey = lookupFieldCI(fields, 'key')
  const effectiveKey = objectKey || (typeof fieldKey === 'string' ? fieldKey.trim() : '')
  if (!bucket || (!effectiveKey && !hasPolicyDoc)) {
    return bad(
      'missing_bucket_or_key',
      'bucket_and_object_key',
      'mintedUrl lacks valid bucket or object key.',
    )
  }

  const okT = (
    authScheme: string,
    signatureParam: string,
    signature: string,
    signedHeaders: readonly string[],
    urlWriteSignal: boolean,
    azurePerms: string | null,
    issuedAtMs: number | null,
    expiresAtMs: number | null,
    expiresDeltaSec: number | null,
  ): ParseTargetResult => ({
    ok: true,
    parsedUrl: parsed,
    target: {
      provider,
      authScheme,
      host,
      bucket,
      objectKey: effectiveKey,
      signatureParam,
      signature,
      signedHeaders,
      urlWriteSignal,
      azurePerms,
      issuedAtMs,
      expiresAtMs,
      expiresDeltaSec,
    },
  })

  const parseSigV4 = (cfg: {
    prefix: string
    algPrefix: string
    algErr: SignedUrlRejectCode
    algNeed: string
    expNeed: string
    scheme: string
  }): ParseTargetResult | null => {
    const sig = queryParamCI(sp, `${cfg.prefix}-Signature`),
      hdr = queryParamCI(sp, `${cfg.prefix}-SignedHeaders`)
    if (!sig || !hdr) return null
    const alg = queryParamCI(sp, `${cfg.prefix}-Algorithm`)
    if (alg && !alg.toUpperCase().startsWith(cfg.algPrefix))
      return bad(cfg.algErr, cfg.algNeed, `Unexpected algorithm "${alg}".`)
    if (!isHighEntropySignature(sig))
      return bad(
        'low_entropy_signature',
        'high_entropy_signature',
        `${cfg.prefix}-Signature low entropy.`,
      )
    const signedHeaders = parseStrictSignedHeaders(hdr)
    if (!signedHeaders)
      return bad(
        'invalid_signed_header_token',
        'valid_signed_headers',
        `${cfg.prefix}-SignedHeaders has invalid tokens.`,
      )
    const dateMs = parseUtcIsoMs(queryParamCI(sp, `${cfg.prefix}-Date`), ISO_BASIC_UTC_RE)
    const expRaw = queryParamCI(sp, `${cfg.prefix}-Expires`)
    const expSec = expRaw && POSITIVE_INT_RE.test(expRaw) ? Number(expRaw) : null
    if (dateMs === null || expSec === null || expSec <= 0) {
      return bad(
        'missing_or_invalid_expiry',
        cfg.expNeed,
        `${cfg.scheme} requires valid Date and positive Expires.`,
      )
    }
    return okT(
      cfg.scheme,
      `${cfg.prefix}-Signature`,
      sig,
      signedHeaders,
      classifySignedWriteIntent(provider, signedHeaders, sp),
      null,
      dateMs,
      dateMs + expSec * 1000,
      expSec,
    )
  }

  const parsePostPolicy = (
    fieldSigKey: string,
    scheme: string,
    sigParam: string,
  ): ParseTargetResult | null => {
    const postSig = lookupFieldCI(fields, fieldSigKey) ?? lookupFieldCI(fields, 'signature')
    // A form posts to a bare bucket URL: query-signed URLs never ride a sibling form.
    if (
      !parsed.search &&
      hasPolicyDoc &&
      typeof postSig === 'string' &&
      isHighEntropySignature(postSig)
    ) {
      return okT(scheme, sigParam, postSig.trim(), [], true, null, null, null, null)
    }
    return null
  }

  if (provider === 'gcs') {
    const v4 = parseSigV4({
      prefix: 'X-Goog',
      algPrefix: 'GOOG4-',
      algErr: 'invalid_gcs_algorithm',
      algNeed: 'valid_gcs_v4_algorithm',
      expNeed: 'valid_x_goog_date_and_expires',
      scheme: 'gcs_v4',
    })
    if (v4) return v4
    const v2Sig = queryParamCI(sp, 'Signature'),
      v2Exp = queryParamCI(sp, 'Expires'),
      v2Id = queryParamCI(sp, 'GoogleAccessId')
    if (v2Sig && v2Exp && v2Id && POSITIVE_INT_RE.test(v2Exp)) {
      if (!isHighEntropySignature(v2Sig))
        return bad(
          'low_entropy_signature',
          'high_entropy_signature',
          'GCS V2 Signature low entropy.',
        )
      const write = classifySignedWriteIntent(provider, [], sp)
      return okT('gcs_v2', 'Signature', v2Sig, [], write, null, null, Number(v2Exp) * 1000, null)
    }
    return (
      parsePostPolicy('x-goog-signature', 'gcs_post_policy', 'fields.signature') ??
      bad('missing_gcs_signature', 'gcs_v4_or_v2_signature', 'GCS URL lacks V4/V2 signing params.')
    )
  }

  if (provider === 'aws_s3' || provider === 'cloudflare_r2') {
    const cred =
      queryParamCI(sp, 'X-Amz-Credential') ??
      queryParamCI(sp, 'AWSAccessKeyId') ??
      String(lookupFieldCI(fields, 'x-amz-credential') ?? '')
    if (cred.toUpperCase().includes(AWS_EXAMPLE_CREDENTIAL)) {
      return bad(
        'example_credential_rejected',
        'real_cloud_credential',
        `Example credential ${AWS_EXAMPLE_CREDENTIAL} rejected.`,
      )
    }
    const v4 = parseSigV4({
      prefix: 'X-Amz',
      algPrefix: 'AWS4-',
      algErr: 'invalid_s3_algorithm',
      algNeed: 'valid_s3_v4_algorithm',
      expNeed: 'valid_x_amz_date_and_expires',
      scheme: 'aws_s3_v4',
    })
    if (v4) return v4
    return (
      parsePostPolicy('x-amz-signature', 'aws_s3_post_policy', 'fields.X-Amz-Signature') ??
      bad(
        'missing_s3_signature',
        'aws_s3_v4_signature',
        'AWS S3/R2 URL lacks V4 or signed POST policy params.',
      )
    )
  }

  const sig = queryParamCI(sp, 'sig'),
    perms = queryParamCI(sp, 'sp'),
    se = queryParamCI(sp, 'se')
  if (!sig || !perms || !se)
    return bad('missing_azure_sas', 'azure_sas_sig_sp_se', 'Azure SAS requires sig, sp, and se.')
  if (!isHighEntropySignature(sig))
    return bad('low_entropy_signature', 'high_entropy_signature', 'Azure SAS sig low entropy.')
  if (!/[wc]/i.test(perms))
    return bad(
      'readonly_azure_sas',
      'azure_sas_write_or_create_permission',
      `Azure SAS sp="${perms}" lacks w/c.`,
    )
  const expiresAtMs = parseUtcIsoMs(se, ISO_EXT_UTC_RE)
  if (expiresAtMs === null)
    return bad('missing_or_invalid_expiry', 'valid_azure_sas_se', `Invalid Azure SAS se="${se}".`)
  return okT('azure_blob_sas', 'sig', sig, [], true, perms, null, expiresAtMs, null)
}

export function evaluateSignedUrlUploadPolicy(
  input: SignedUrlUploadPolicyInput,
): ModernSaasOracleVerdict {
  if (!input || typeof input !== 'object' || !input.handler || !input.exchange) {
    return rejectModernSaasVerdict(
      'signed_url_upload_policy',
      'signed_url_policy_malformed_input',
      ['handler', 'exchange'],
      'Requires handler, exchange, and nowMs.',
    )
  }
  const { handler, exchange: ex, nowMs } = input
  if (typeof nowMs !== 'number' || !Number.isFinite(nowMs) || nowMs < MIN_EPOCH_MS) {
    return rej('invalid_now_ms', 'valid_epoch_ms_clock', 'Requires explicit finite epoch-ms nowMs.')
  }

  // Layer 1: AST / White-Box Handler Witness + Bucket Allowlist
  if (!isSafeRepoRelativePath(handler.handlerFile))
    return rej('invalid_handler_file', 'repo_relative_handler_file', 'Invalid handlerFile.')
  const handlerSymbol =
    typeof handler.handlerSymbol === 'string' ? handler.handlerSymbol.trim() : ''
  if (!handlerSymbol || CONTROL_CHAR_RE.test(handlerSymbol))
    return rej('missing_handler_symbol', 'handler_symbol', 'Missing handlerSymbol.')
  if (handler.missingSizeBoundInSource !== true) {
    return rej(
      'size_bound_present_in_source',
      'missing_size_bound_in_source',
      'Requires missingSizeBoundInSource === true.',
    )
  }
  if (!Array.isArray(handler.allowedBuckets) || handler.allowedBuckets.length === 0) {
    return rej(
      'missing_bucket_allowlist',
      'white_box_allowed_buckets',
      'Requires non-empty allowedBuckets.',
    )
  }
  const allowedBuckets = new Set(
    handler.allowedBuckets
      .filter((b): b is string => typeof b === 'string' && b.trim().length > 0)
      .map(b => b.trim().toLowerCase()),
  )
  if (allowedBuckets.size === 0)
    return rej(
      'missing_bucket_allowlist',
      'white_box_allowed_buckets',
      'No valid bucket names in allowedBuckets.',
    )

  // Layer 2: Host-Verified Exchange, Persona Privilege, JSON Response & Anti-Reflection
  if (!isHostVerifiedExchangeWitness(ex.hostWitness))
    return rej('unverified_exchange', 'branded_host_verified_witness', 'Invalid hostWitness.')
  const exchangeId = ex.hostWitness.signedExchangeId
  if (
    ex.signedExchangeId !== undefined &&
    (typeof ex.signedExchangeId !== 'string' || ex.signedExchangeId.trim() !== exchangeId)
  ) {
    return rej(
      'unverified_exchange',
      'matching_signed_exchange_id',
      'signedExchangeId disagrees with hostWitness.',
    )
  }
  const status = ex.status
  if (typeof status !== 'number' || !Number.isInteger(status) || !isHttp2xx(status)) {
    return rej(
      'non_2xx_mint',
      'mint_2xx_status',
      `Mint status ${String(status ?? 'null')} is not 2xx.`,
    )
  }
  const persona = typeof ex.persona === 'string' ? ex.persona.trim() : ''
  if (!persona || CONTROL_CHAR_RE.test(persona))
    return rej('missing_persona', 'anon_or_unprivileged_persona', 'Missing persona.')
  if (ex.personaPrivilege !== 'anon' && ex.personaPrivilege !== 'unprivileged') {
    return rej(
      'invalid_persona_privilege',
      'explicit_anon_or_unprivileged_privilege',
      `Invalid personaPrivilege "${String(ex.personaPrivilege ?? 'undefined')}".`,
    )
  }
  if (handler.unauthenticatedMint === true && ex.personaPrivilege !== 'anon') {
    return rej(
      'unauth_mint_persona_mismatch',
      'anon_persona_for_unauth_mint',
      'unauthenticatedMint requires personaPrivilege === "anon".',
    )
  }
  const wireReject = rejectUnboundPersonaWire(
    ex.personaPrivilege,
    persona,
    ex.wireCredentialProvenance,
  )
  if (wireReject) return wireReject

  const mime = extractContentTypeMime(ex.contentType, ex.responseHeaders)
  if (!mime || !JSON_MIME_RE.test(mime)) {
    return rej(
      'non_json_mint_response',
      'json_mint_response_content_type',
      `Content-Type "${mime ?? 'none'}" must be JSON.`,
    )
  }
  // The strict wire decoder, never `JSON.parse`: a repeated key (even escape-spelled) has no single reading.
  const wire = parseWireJsonText(typeof ex.rawResponseBody === 'string' ? ex.rawResponseBody : '')
  if (wire.kind === 'duplicate_key')
    return rejectModernSaasVerdict(
      'signed_url_upload_policy',
      'host_fact_log_json_duplicate_key',
      ['single_reading_mint_response'],
      `Mint response repeats a JSON key at ${wire.duplicatePaths.join(', ')}.`,
    )
  const responseJson = wire.kind === 'unique' ? wire.value : null
  if (!responseJson || typeof responseJson !== 'object' || Array.isArray(responseJson))
    return rej(
      'missing_response_json',
      'parsed_response_json_object',
      'Requires a complete JSON object mint response.',
    )

  const mintedMethod =
    typeof ex.mintedMethod === 'string' && ex.mintedMethod.trim()
      ? ex.mintedMethod.trim().toUpperCase()
      : null
  if (mintedMethod === 'GET' || mintedMethod === 'HEAD')
    return rej(
      'readonly_get_method',
      'upload_put_or_post_method',
      `Read-only method ${mintedMethod}.`,
    )
  if (mintedMethod !== null && mintedMethod !== 'PUT' && mintedMethod !== 'POST') {
    return rej(
      'invalid_minted_method',
      'upload_put_or_post_method',
      `Unsupported mintedMethod "${mintedMethod}".`,
    )
  }

  const trimmedMintedUrl = typeof ex.mintedUrl === 'string' ? ex.mintedUrl.trim() : ''
  const scanAcc: ResponseScanAcc = {
    policies: [],
    targetUrl: trimmedMintedUrl,
    holders: [],
    foundTargetUrl: false,
    responseMethod: null,
  }
  const respScan = deepScanResponseJson(responseJson, 0, new WeakSet(), scanAcc)
  if (!respScan.ok)
    return rej(
      'unparseable_response_json',
      'clean_response_json',
      'responseJson failed safe inspection.',
    )
  if (respScan.boundedKey)
    return rej(
      'bounded_response_json',
      'unbounded_mint_response',
      `responseJson size bound "${respScan.boundedKey}".`,
    )
  const locationHdr = lookupFieldCI(ex.responseHeaders, 'location')
  const urlInResponse =
    scanAcc.foundTargetUrl ||
    (typeof locationHdr === 'string' &&
      trimmedMintedUrl.length > 0 &&
      locationHdr.trim() === trimmedMintedUrl)
  if (scanAcc.responseMethod === 'GET' || scanAcc.responseMethod === 'HEAD') {
    return rej(
      'readonly_get_method',
      'upload_put_or_post_method',
      `responseJson read-only method ${scanAcc.responseMethod}.`,
    )
  }
  const wireMethod = scanAcc.responseMethod
  if (
    wireMethod === '*' ||
    (mintedMethod !== null && wireMethod !== null && wireMethod !== mintedMethod)
  ) {
    return rej(
      'method_conflict_with_response',
      'consistent_minted_method',
      `mintedMethod (${mintedMethod}) !== responseJson (${wireMethod}).`,
    )
  }

  const policyCandidates = scanAcc.policies
  let queryPolicyRaw: string | null = null
  if (trimmedMintedUrl) {
    try {
      queryPolicyRaw = queryParamCI(new URL(trimmedMintedUrl).searchParams, 'policy')
    } catch {
      /* validated below */
    }
  }
  const fieldPolicyRaw = lookupFieldCI(ex.fields, 'policy')
  if (queryPolicyRaw !== null)
    policyCandidates.push({ source: 'query.policy', value: queryPolicyRaw })
  // Script-claimed method/policy/fields are inputs to check (reject only), never evidence: intent, expiry, key and
  // POST signature come from wire facts bound to the minted URL (or its own query policy).
  const bound = boundWireFacts(scanAcc.holders, trimmedMintedUrl)
  const wirePolicies = [...bound.policies, ...(queryPolicyRaw === null ? [] : [queryPolicyRaw])]
  if (ex.policy != null) policyCandidates.push({ source: 'exchange.policy', value: ex.policy })
  if (fieldPolicyRaw != null)
    policyCandidates.push({ source: 'fields.policy', value: fieldPolicyRaw })

  // A POST form is a POST: any non-POST wire method withholds the policy (and with it the POST-policy path).
  const postForm = wirePolicies.length > 0 && (wireMethod === null || wireMethod === 'POST')
  const parsedTarget = parseUploadTarget(ex.mintedUrl, bound.fields, postForm)
  if (!parsedTarget.ok) return rej(parsedTarget.suffix, parsedTarget.missing, parsedTarget.reason)
  const { target, parsedUrl } = parsedTarget
  if (!urlInResponse)
    return rej(
      'not_in_response',
      'minted_url_bound_to_response_json',
      'mintedUrl absent from responseJson/Location.',
    )
  if (!allowedBuckets.has(target.bucket))
    return rej(
      'bucket_not_in_allowlist',
      'in_scope_storage_bucket',
      `Bucket "${target.bucket}" not in allowedBuckets.`,
    )

  // Anti-reflection over the normalized request carrier (C60-S6h: the shared normalizer owns the carrier read; a
  // broker mint exchange has no EvidenceView seal source, and a field it never declares only adds carrier text).
  const carrier = normalizeRequestCarrier(ex)
  if (carrier.malformedEscape)
    return rej(
      'malformed_request_carrier',
      'clean_request_carrier',
      `Malformed escape (${carrier.malformedReason}).`,
    )
  if (carrierEchoesSignedUrlNeedles(carrier, [target.signature, trimmedMintedUrl])) {
    return rej(
      'reflected_from_request',
      'server_generated_signed_url',
      'mintedUrl or signature reflected from request.',
    )
  }

  // A query-hoisted x-* write header named in the mint request may be client-forwarded, not upload intent.
  const reqText = `${carrier.raw}\n${carrier.combinedDecoded}`.toLowerCase()
  const urlWrite =
    target.urlWriteSignal &&
    (target.provider === 'azure_blob' ||
      classifySignedWriteIntent(
        target.provider,
        target.signedHeaders,
        new URLSearchParams(
          [...parsedUrl.searchParams].filter(([k]) => {
            const nk = k.trim().toLowerCase()
            return !nk.startsWith('x-') || !reqText.includes(nk)
          }),
        ),
      ))
  // A method key and token the mint request itself carries may be a client echo (a worker claim), never intent.
  const wirePut =
    bound.method !== null &&
    (wireMethod === 'PUT' || wireMethod === 'POST') &&
    !(reqText.includes(bound.method) && reqText.includes(wireMethod.toLowerCase()))
  if (!(wirePut || urlWrite || target.authScheme.endsWith('_post_policy'))) {
    return rej(
      'missing_upload_intent',
      'upload_method_or_write_signed_headers',
      `${target.provider} URL lacks upload intent.`,
    )
  }
  if (target.issuedAtMs !== null && target.issuedAtMs > nowMs + MAX_FUTURE_DATE_SKEW_MS) {
    return rej(
      'future_dated',
      'non_future_signing_date',
      `Signing timestamp ${target.issuedAtMs} >5m ahead of nowMs ${nowMs}.`,
    )
  }
  if (target.expiresDeltaSec !== null && target.expiresDeltaSec > MAX_PRESIGN_EXPIRES_SEC) {
    return rej(
      'excessive_expiry',
      'expiry_within_7_days',
      `Expiry ${target.expiresDeltaSec}s exceeds ${MAX_PRESIGN_EXPIRES_SEC}s cap.`,
    )
  }
  if (target.expiresAtMs !== null && target.expiresAtMs <= nowMs) {
    return rej(
      'expired',
      'non_expired_signed_url',
      `${target.authScheme} URL expired at ${target.expiresAtMs} <= ${nowMs}.`,
    )
  }

  // Fail-closed unbounded checks across query params, SignedHeaders, mintedHeaders, fields, and POST policies
  for (const [k, v] of parsedUrl.searchParams.entries()) {
    const nk = k.trim().toLowerCase()
    if (isSizeBoundEntry(nk, v, true))
      return rej(
        'bounded_query_param',
        'unbounded_upload_url',
        `Query param "${nk}" bounds upload size.`,
      )
  }
  // Whether a signed content-sha256 bounds the upload is a wire fact; script mintedHeaders only reject (below), and a
  // value the mint request carries may be a client echo (a worker claim), never evidence.
  const shaEcho = reqText.includes('x-amz-content-sha256') && reqText.includes('unsigned-payload')
  const shaHeaderVal = String(
    (typeof bound.sha === 'string' && !shaEcho ? bound.sha : null) ??
      queryParamCI(parsedUrl.searchParams, 'x-amz-content-sha256') ??
      '',
  )
    .trim()
    .toUpperCase()
  for (const hdr of target.signedHeaders) {
    if (isSizeBoundEntry(hdr, shaHeaderVal))
      return rej('bounded_signed_header', 'unbounded_upload_url', `SignedHeaders binds "${hdr}".`)
  }
  for (const [src, map] of [
    ['minted_headers', ex.mintedHeaders],
    ['fields', ex.fields],
  ] as const) {
    if (!map || typeof map !== 'object') continue
    for (const [k, v] of Object.entries(map)) {
      const nk = k.trim().toLowerCase()
      if (isSizeBoundEntry(nk, v, true)) {
        return rej(
          src === 'minted_headers' ? 'bounded_minted_header' : 'bounded_post_field',
          'unbounded_upload_url',
          `Mint ${src} binds "${nk}".`,
        )
      }
    }
  }
  let policyExpiryMs: number | null = null
  for (const candidate of policyCandidates) {
    const doc = parsePolicyDocument(candidate.value)
    if (!doc)
      return rej(
        'unparseable_policy',
        'parseable_post_policy_without_size_bound',
        `Unparseable policy in ${candidate.source}.`,
      )
    if (policyBucketMismatch(doc, target.bucket))
      return rej(
        'policy_bucket_mismatch',
        'post_policy_bucket_matches_url_bucket',
        `Policy in ${candidate.source} is not signed for bucket "${target.bucket}".`,
      )
    const check = inspectPolicyDocument(doc)
    if (!check.valid)
      return rej(
        'unparseable_policy',
        'valid_post_policy_conditions_and_expiration',
        `Invalid policy in ${candidate.source}.`,
      )
    if (check.bounded)
      return rej(
        'bounded_post_policy',
        'unbounded_post_policy',
        `Policy in ${candidate.source} enforces "${check.matchedKey}".`,
      )
    if (check.expiresAtMs !== null && check.expiresAtMs <= nowMs) {
      return rej(
        'expired',
        'non_expired_post_policy',
        `Policy in ${candidate.source} expired at ${check.expiresAtMs}.`,
      )
    }
    if (wirePolicies.includes(candidate.value)) policyExpiryMs = check.expiresAtMs
  }
  if (target.expiresAtMs === null && policyExpiryMs === null) {
    return rej(
      'missing_or_invalid_expiry',
      'valid_expiry_timestamp',
      'Minted URL lacks a verifiable non-expired timestamp.',
    )
  }

  return Object.freeze({
    confirmed: true,
    oracleId: 'signed_url_upload_policy',
    reason:
      `Confirmed unbounded ${target.authScheme} upload URL on ${target.host}/${target.bucket} ` +
      `minted for "${persona}" (${exchangeId}) matching ${handler.handlerFile}:${handlerSymbol}.`,
    rejectedBy: null,
    missingEvidence: Object.freeze([]),
    evidence: Object.freeze({
      handlerFile: handler.handlerFile,
      handlerSymbol,
      unauthenticatedMint: handler.unauthenticatedMint === true,
      signedExchangeId: exchangeId,
      status,
      persona,
      personaPrivilege: ex.personaPrivilege,
      provider: target.provider,
      authScheme: target.authScheme,
      host: target.host,
      bucket: target.bucket,
      objectKey: target.objectKey,
      signatureParam: target.signatureParam,
      expiresAtMs: target.expiresAtMs ?? policyExpiryMs,
      policyInspectedCount: policyCandidates.length,
    }),
  })
}
