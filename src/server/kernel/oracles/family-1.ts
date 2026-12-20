import type { RecordedRequest } from '../support/evidence-binding.ts'
import { isReadMethod, routeFamily } from '../../oracle-invariants.ts'
import type { HydratableEntry } from '../../v8-oracle-hydrate.ts'
import { isHttp2xx } from '../fact-graph/index.ts'
import { SENSITIVE_DATA_KEY_RE, SESSION_TOK_RE } from './effect-typing.ts'
import { evaluateOriginParity, type OriginBearing } from '../support/v8-family-evidence.ts'

export type V8OracleFamily =
  | 'dual_tenant_abac'
  | 'temporal_revocation'
  | 'economic_conservation'
  | 'cryptographic_scope_replay'
  | 'parser_cache_differential'
  | 'cross_surface_pivot'
export type V8SurfaceKind =
  | 'http'
  | 'graphql'
  | 'ws'
  | 'sse'
  | 'browser'
  | 'webhook'
  | 'async_job'
  | 'idp'
  | 'cdn'
  | 'storage'
export type CausalBindingKind =
  | 'value_binding'
  | 'derived_crypto_binding'
  | 'state_transition_binding'
  | 'async_pivot_binding'
export type SignatureVerifier = (record: HostSignedRecord) => boolean
export type StrMap = Readonly<Record<string, string>>
export type HEntry = HydratableEntry
export type HRec = HostSignedRecord

export interface HostSignedRecord {
  id: string
  hostSignature: string
  timestampMs: number
  /**
   * QA-799F24772 residual: the exchange's raw host clock span (ms; `host-order.ts` `clockSpanOf` picks entry, else step).
   * Absent when untimed; copied raw so a one-sided / malformed span stays malformed for the host-order comparator.
   */
  startedAt?: number
  endedAt?: number
  status?: number | null
  method?: string
  route?: string
  pathAndQuery?: string
  surface?: V8SurfaceKind
  actorId?: string | null
  tenantId?: string | null
  entityId?: string | null
  body?: string
  json?: unknown
  requestHeaders?: StrMap | null
  responseHeaders?: StrMap | null
  requestBody?: string | null
  capabilityHandle?: string | null
  artifactDigest?: string | null
  derivedFromCapabilityId?: string | null
  origin?: string
}

export interface WithVerifier {
  verifySignature?: SignatureVerifier
}
export const words = (s: string): ReadonlySet<string> => new Set(s.split(' '))
const uwords = (s: string): ReadonlySet<string> =>
  new Set(s.split(' ').flatMap(w => (w.includes('_') ? [w, w.replaceAll('_', '')] : [w])))
export const hwords = (s: string): ReadonlySet<string> =>
  new Set(s.split(' ').flatMap(w => (w.includes('_') ? [w, w.replaceAll('_', '-')] : [w])))
export const rmap = (s: string): StrMap =>
  Object.fromEntries(
    s
      .split(' ')
      .filter(Boolean)
      .map(p => p.split(':') as [string, string]),
  )
export const PROTO_KEY_RE = /^(?:__proto__|constructor|prototype)$/
export const normStr = (v: string | null | undefined): string =>
  typeof v === 'string' ? v.trim() : ''
export const normKey = (v: string | null | undefined): string => normStr(v).toLowerCase()
export const normRoute = (r: string | null | undefined): string =>
  (normStr(r).split('?')[0] ?? '').replace(/\/+$/, '').toLowerCase()
export const isOk = isHttp2xx
export const isRedirect = (s: number | null | undefined): boolean =>
  s === 301 || s === 302 || s === 303 || s === 307 || s === 308
export const isReadVerb = (m: string | null | undefined): boolean => isReadMethod(normStr(m))
export const allPos = (...vs: number[]): boolean => vs.every(v => Number.isFinite(v) && v >= 0)
export const round6 = (n: number): number => Number(n.toFixed(6))
export const cmpStr = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
export const isObj = (v: unknown): v is Record<string, unknown> =>
  Boolean(v && typeof v === 'object' && !Array.isArray(v))
export const hasOwnSafe = (obj: object, k: string): boolean =>
  !PROTO_KEY_RE.test(k) && Object.hasOwn(obj, k)
export const ownEntries = (v: unknown): [string, unknown][] =>
  isObj(v) ? Object.entries(v).filter(([k]) => !PROTO_KEY_RE.test(k)) : []
export const ownVal = (obj: Record<string, unknown>, k: string): unknown =>
  hasOwnSafe(obj, k) ? obj[k] : undefined
export const ownStr = (m: StrMap | undefined, k: string | null | undefined): string | undefined =>
  m && k && hasOwnSafe(m, k) && typeof m[k] === 'string' ? m[k] : undefined
export const mapReason = (m: StrMap, k: string): string => (hasOwnSafe(m, k) ? m[k]! : k)
export const diffBoth = (a: string, b: string): boolean => Boolean(a && b && a !== b)
/** Fail closed: true unless both records name the same non-blank actor (a blank actor is unattested, never a
 * wildcard that matches any principal). */
export const actorUnbound = (a: HRec, b: HRec): boolean => {
  const ka = normKey(a.actorId)
  return !ka || ka !== normKey(b.actorId)
}
export const routeMismatch = (a: HRec, b: HRec): boolean =>
  diffBoth(normRoute(a.route), normRoute(b.route))
export const tryDecodeSeg = (s: string): string => {
  if (!s.includes('%')) return s
  try {
    return decodeURIComponent(s)
  } catch {
    return s
  }
}
export const splitPq = (raw: string | null | undefined): [string, string] => {
  const [p = '', q = ''] = (raw ?? '').split('#', 1)[0]!.split('?', 2)
  return [p, q]
}

const hasProtoKey = (o: Record<string, unknown>): boolean =>
  Object.keys(o).some(k => PROTO_KEY_RE.test(k))
export const unwrap1 = (root: Record<string, unknown>): Record<string, unknown> | null => {
  if (hasProtoKey(root)) return null
  const es = Object.entries(root),
    v = es.length === 1 ? es[0]![1] : null
  return isObj(v) ? (hasProtoKey(v) ? null : v) : root
}
export const lbls = (control: string, variant: string, readback?: string, prime?: string) => ({
  control,
  variant,
  ...(readback ? { readback } : {}),
  ...(prime ? { prime } : {}),
})
export const stepRt = (e: HEntry): string => e.step.route ?? e.step.pathAndQuery ?? ''
export const stepPq = (e: HEntry): string => e.step.pathAndQuery ?? e.step.route ?? ''
export const entryFam = (e: HEntry): string => routeFamily(stepRt(e))
export function findInJson<R>(
  node: unknown,
  maxD: number,
  maxA: number,
  visit: (
    obj: Record<string, unknown>,
    es: [string, unknown][],
    step: (c: unknown) => R | null,
  ) => R | null,
  d = 0,
): R | null {
  if (d > maxD || node == null || typeof node !== 'object') return null
  const step = (c: unknown): R | null => findInJson(c, maxD, maxA, visit, d + 1)
  if (Array.isArray(node)) {
    for (const x of node.slice(0, maxA)) {
      const h = step(x)
      if (h !== null) return h
    }
    return null
  }
  return isObj(node) ? visit(node, ownEntries(node), step) : null
}
export const originErr = (
  a: OriginBearing | null | undefined,
  b: OriginBearing | null | undefined,
  pfx = '',
): string | null => {
  const r = evaluateOriginParity(a, b)
  return r.ok ? null : `${pfx}${r.rejectedBy}`
}
export const MIN_SIG_LEN = 8,
  DEFAULT_TOL = 1e-6
export const FINALIZED_STATES = words(
  'fulfilled completed captured released settled paid shipped delivered disbursed',
)
export const ERROR_ONLY_KEYS = words(
  'error errors message detail code status statusCode ok success',
)
export const TENANT_MARKER_KEYS = uwords(
  'tenant tenant_id org org_id organization_id workspace_id ownertenant owner_tenant_id merchant_id',
)
const TEXT_TENANT_PAIR_RE =
  /^\s*["']?([A-Za-z][\w-]{1,40})["']?\s*[,:=\t]\s*["']?([\w.@-]{2,64})["']?\s*$/
const TEXT_TENANT_NOISE_RE =
  /^(?:tenant(?:_?id)?|org(?:_?id)?|organization|workspace|unknown|none|null|n\/a|na|true|false)$/
const B_FALSE =
  'ok success allowed is_allowed authorized is_authorized permitted is_permitted granted is_granted has_access'
const B_TRUE =
  'denied is_denied access_denied forbidden is_forbidden unauthorized is_unauthorized rejected is_rejected failed is_failed'
const B_ERR = 'error err error_code err_code error_message err_msg'
const BATCH_FALSE_KEYS = uwords(B_FALSE),
  BATCH_TRUE_KEYS = uwords(B_TRUE),
  BATCH_ERR_KEYS = uwords(B_ERR)
export const BATCH_DENIAL_KEYS = uwords(
  `${B_ERR} errors ${B_TRUE} unauthorised refused failures blocked disallowed skipped missing not_found ` +
    'inaccessible unaccessible invalid requested_id requested_ids input_id input_ids',
)
const BATCH_NON_DATA_KEYS = uwords(
  `${B_FALSE} id record_id item_id entity_id object_id secret_id resource_id message detail details ` +
    'reason code status status_code status_text http_status found exists index idx',
)
const BATCH_ST_NUM_KEYS = uwords('status status_code http_status code error_code')
const BATCH_ST_STR_KEYS = uwords('status state result outcome reason code error_code http_status')
const BATCH_DENIED_VALS = uwords(
  'denied forbidden unauthorized unauthorised rejected refused failed error not_found blocked disallowed skipped',
)
// Identifier-shaped keys only (tested on the raw and lower-cased key): an exact identity key, a snake `_id` suffix,
// or a camel `Id` suffix. Never a bare `id` tail (`paid`, `valid`, `void`).
const BATCH_ID_KEY_RE = /^(?:(id|key|slug|ref|uuid|guid)|.*_(?:id|uuid|guid)|.*[a-z0-9]I[dD])$/
const idKeyMatch = (k: string): RegExpExecArray | null =>
  BATCH_ID_KEY_RE.exec(k) ?? BATCH_ID_KEY_RE.exec(k.toLowerCase())
// An identity key in any spelling (`id`, `ID`, `_id`, `uuid`, `slug`, `ref`): the exact arm after case fold.
const unscored = (k: string): string => {
  const lk = k.trim().toLowerCase()
  return lk.startsWith('_') ? lk.slice(1) : lk
}
const isAliasIdKey = (k: string): boolean => idKeyMatch(unscored(k))?.[1] !== undefined
// The row's own identity: its exact `id` / `_id` (any case) when it carries one, so sibling aliases (`slug`, `uuid`,
// `key`, `ref`) are plain attributes; only a row without one falls back to every alias spelling.
const ownIdentityVals = (obj: Record<string, unknown>): unknown[] => {
  const es = ownEntries(obj).filter(([, v]) => v != null)
  const ids = es.filter(([k]) => unscored(k) === 'id')
  return (ids.length > 0 ? ids : es.filter(([k]) => isAliasIdKey(k))).map(([, v]) => v)
}
// A denial echo key (`requested_id`) never names the returned record, and no key (`postId`, `ref`) names it when the
// row's own identity names a different record (an own row referencing the target).
const bindsBatchId = (obj: Record<string, unknown>, k: string, needle: string): boolean =>
  !BATCH_DENIAL_KEYS.has(k.trim().toLowerCase()) &&
  idKeyMatch(k) !== null &&
  ownIdentityVals(obj).every(v => String(v).trim() === needle)
export const URL_OR_PATH_VAL_RE =
  /^(?:https?:\/\/\S+|\/[A-Za-z0-9._~/%?&=:@+-]+|[A-Za-z0-9._-]+\/[A-Za-z0-9._~/%-]*)$/
const HANDLE_EXACT_KEYS = uwords(
  'code signature hmac mac nonce redirect location etag checksum hash digest prefix cursor cache_key artifact_key file_key object_key storage_key',
)
const HANDLE_SUFFIX_RE = /(?:token|handle|url|uri|href|link|path|sig)$/i
export const isHandleKey = (k: string): boolean =>
  HANDLE_EXACT_KEYS.has(k.toLowerCase()) || HANDLE_SUFFIX_RE.test(k)
export const ID_KEY_RE = /^(?:id|key|ref|trace)$|(?:^|[a-z0-9_])(?:_id|Id)$/
export const SCOPE_KEY_RE =
  /^(?:tenant|org|organization|workspace|owner|user|actor|merchant|account|roles?|email(?:_?raw)?|origin|via|mode|source|reason)(?:_?id|_?slug)?$/i
// Metadata-key tokens feed fail-closed vetoes (masked read, job / handle stub): dropping one turns a veto into a
// confirmation, so locale spellings (`horodatage`, `creado_en`, `statut`) are never pruned as dead weight.
const META_NUM_WORDS =
  'ts ttl eta exp iat nbf age retries attempts progress priority count size bytes length horodatage timestamp expires expiry'
const META_NUM_EXACT = words(META_NUM_WORDS)
const META_EXACT = uwords(
  `${META_NUM_WORDS} ok success status status_code state kind type format scope scopes queued pending accepted ` +
    'created updated processed verified revoked linked cached primed active redeemed redacted',
)
const META_SFX_RE = /(?:_(?:en|am)|at|ms|sec|in|ts|status|state|kind|type|slug|key)$/i,
  META_NUM_SFX_RE = /(?:_(?:en|am)|at|ms|sec|in|ts)$/i
export const isMetaKey = (k: string): boolean =>
  META_EXACT.has(k.toLowerCase()) || META_SFX_RE.test(k)
const HTTP_ST_KEY_RE = /^(?:status|status_?code|code|estado|statut)$/i
export const S_SUB = 1,
  S_URL = 2,
  S_TOK = 4,
  S_HID = 8,
  S_TS = 16,
  S_BOOL = 32,
  S_ST = 64
export const S_LOG = 128,
  S_BY = 256,
  S_AT = 512,
  S_TEN = 1024,
  S_WRAP = 2048,
  S_PEND = 4096
export const S_ANCHOR = S_HID | S_URL | S_TOK | S_LOG,
  S_SIGNAL = S_URL | S_TOK | S_TS | S_ST | S_LOG | S_BOOL | S_PEND
export type StubScan = { n: number; dom: number; f: number }
export const isHttpSt = (k: string, v: number): boolean =>
  Number.isInteger(v) && v >= 100 && v <= 599 && HTTP_ST_KEY_RE.test(k)
export const isEpochMs = (v: number): boolean => v >= 1_000_000_000 && v <= 9_999_999_999_999
export const isMetaNum = (k: string, v: number): boolean =>
  isHttpSt(k, v) || isEpochMs(v) || META_NUM_EXACT.has(k.toLowerCase()) || META_NUM_SFX_RE.test(k)
export function isStatusLogTuple(obj: Record<string, unknown>): boolean {
  const es = ownEntries(obj).filter(([, v]) => v !== null && v !== undefined && v !== '')
  if (es.length < 3 || es.length > 6) return false
  let f = 0,
    prose = 0
  for (const [k, v] of es) {
    if (typeof v === 'object' || SENSITIVE_DATA_KEY_RE.test(k)) return false
    if (typeof v === 'number') {
      if (isHttpSt(k, v)) f |= 1
      else if (isMetaNum(k, v)) f |= 2
      else return false
    } else if (typeof v === 'string') {
      if (ID_KEY_RE.test(k) && !/\s/.test(v.trim())) f |= 4
      else if (/\s/.test(v.trim())) prose += 1
    }
  }
  return f === 7 && prose <= 1
}

export const parseJsonOrBody = (json: unknown, body?: string): unknown => {
  if (json !== undefined) return json
  if (typeof body === 'string' && /^[\[{]/.test(body.trim())) {
    try {
      return JSON.parse(body)
    } catch {
      return undefined
    }
  }
  return undefined
}
export function isErrorOrDeniedBatchObj(obj: Record<string, unknown>): boolean {
  const errs = ownVal(obj, 'errors')
  if (Array.isArray(errs) && errs.length > 0) return true
  for (const [k, v] of ownEntries(obj)) {
    const lk = k.trim().toLowerCase()
    if ((BATCH_FALSE_KEYS.has(lk) && v === false) || (BATCH_TRUE_KEYS.has(lk) && v === true))
      return true
    if (BATCH_ERR_KEYS.has(lk) && (v === true || (v !== null && typeof v === 'object'))) return true
    if (BATCH_ERR_KEYS.has(lk) && typeof v === 'string' && v.trim().length > 0) return true
    if (typeof v === 'number' && v >= 400 && v <= 599 && BATCH_ST_NUM_KEYS.has(lk)) return true
    if (typeof v === 'string' && BATCH_ST_STR_KEYS.has(lk)) {
      if (BATCH_DENIED_VALS.has(v.trim().toLowerCase())) return true
    }
  }
  return false
}
const isBatchDataKey = (k: string): boolean => {
  const lk = k.trim().toLowerCase()
  return !BATCH_DENIAL_KEYS.has(lk) && !BATCH_NON_DATA_KEYS.has(lk)
}
function hasNonErrorDataVal(v: unknown, d: number): boolean {
  if (d > 3 || v == null || v === '') return false
  if (typeof v === 'string') return v.trim().length > 0
  if (typeof v === 'number' || typeof v === 'boolean') return true
  if (Array.isArray(v)) return v.some(x => hasNonErrorDataVal(x, d + 1))
  return (
    isObj(v) &&
    !isErrorOrDeniedBatchObj(v) &&
    ownEntries(v).some(([k, sv]) => isBatchDataKey(k) && hasNonErrorDataVal(sv, d + 1))
  )
}
const hasDataField = (obj: Record<string, unknown>, idKey?: string): boolean =>
  ownEntries(obj).some(([k, v]) => k !== idKey && isBatchDataKey(k) && hasNonErrorDataVal(v, 0))
export function findNonErrorBatchRecord(
  json: unknown,
  body: string | undefined,
  targetId: string,
): Record<string, unknown> | null {
  const needle = targetId.trim(),
    root = parseJsonOrBody(json, body)
  if (!needle || !root) return null
  return findInJson(root, 5, 64, (obj, es, step) => {
    if (isErrorOrDeniedBatchObj(obj)) return null
    for (const [k, v] of es) {
      const sv = typeof v === 'string' || typeof v === 'number' ? String(v).trim() : null
      if (sv === needle && bindsBatchId(obj, k, needle) && hasDataField(obj, k)) return obj
    }
    for (const [k, v] of es) {
      if (BATCH_DENIAL_KEYS.has(k.trim().toLowerCase()) || !v || typeof v !== 'object') continue
      if (k.trim() === needle && isObj(v) && !isErrorOrDeniedBatchObj(v) && hasDataField(v))
        return v
      const h = step(v)
      if (h) return h
    }
    return null
  })
}
export function extractTenantMarkers(
  json: unknown,
  body?: string,
  skipDenied = false,
  known?: ReadonlySet<string>,
): Set<string> {
  const out = new Set<string>(),
    val = parseJsonOrBody(json, body)
  const walk = (v: unknown, d: number): void => {
    if (d > 4 || out.size > 32 || v == null || typeof v !== 'object') return
    if (Array.isArray(v)) {
      for (const x of v) walk(x, d + 1)
      return
    }
    if (skipDenied && isErrorOrDeniedBatchObj(v as Record<string, unknown>)) return
    for (const [k, x] of ownEntries(v)) {
      if (skipDenied && BATCH_DENIAL_KEYS.has(k.trim().toLowerCase())) continue
      if (typeof x === 'string' && x.trim() && TENANT_MARKER_KEYS.has(k.toLowerCase()))
        out.add(x.trim().toLowerCase())
      else if (x && typeof x === 'object') walk(x, d + 1)
    }
  }
  walk(val, 0)
  if (val === undefined && known?.size && typeof body === 'string') {
    const kn = new Set([...known].map(normKey)),
      cand = new Set<string>()
    const cleanV = (s: string): string =>
      s
        .trim()
        .replace(/^["']|["']$/g, '')
        .toLowerCase()
    const isTKey = (k: string): boolean => TENANT_MARKER_KEYS.has(cleanV(k).replace(/-/g, '_'))
    const add = (v: string): void => {
      if (/^[\w.@-]{2,64}$/.test(v) && !TEXT_TENANT_NOISE_RE.test(v)) cand.add(v)
    }
    const ls = body
      .slice(0, 65536)
      .split(/\r?\n/)
      .map(l => l.trim())
      .filter(Boolean)
      .slice(0, 256)
    for (const l of ls)
      for (const seg of l.split(/[=:]/.test(l) ? /[;&,]/ : /[;&]/)) {
        const m = TEXT_TENANT_PAIR_RE.exec(seg)
        if (m && isTKey(m[1]!)) add(m[2]!.toLowerCase())
      }
    const sep = ls[0]?.includes('\t') ? '\t' : ',',
      hdr = ls[0] ? ls[0].split(sep).map(cleanV) : []
    const cols = !(cand.size > 0 && hdr.length === 2 && isTKey(hdr[0]!))
      ? hdr.flatMap((c, i) => (isTKey(c) ? [i] : []))
      : []
    if (cols.length > 0 && ls.length >= 2)
      for (const r of ls.slice(1, 128)) {
        const cs = r.split(sep).map(cleanV)
        for (const i of cols) add(cs[i] ?? '')
      }
    if ([...cand].some(v => kn.has(v))) for (const v of cand) out.add(v)
  }
  return out
}
const SIGNED_AUTH_QUERY_KEYS: ReadonlySet<string> = new Set([
  ...'sig signature hmac mac token access_token code state nonce ts timestamp expires exp googleaccessid x-amz-security-token'.split(
    ' ',
  ),
  ...'signature credential date expires signedheaders algorithm'
    .split(' ')
    .flatMap(k => [`x-amz-${k}`, `x-goog-${k}`]),
])
const SIGNED_URL_PRIMARY_KEYS = uwords(
  'signed_url presigned_url download_url share_url export_url verify_url invite_url redemption_url',
)
const SIGNED_URL_FALLBACK_KEYS = words('url href link uri location')
const SIGNED_URL_SIG_QUERY_RE =
  /[?&](?:sig|signature|hmac|mac|token|x-amz-signature|x-goog-signature)=/i
export function canonicalSignedResource(rawPathOrUrl: string | null | undefined): string {
  const raw = normStr(rawPathOrUrl)
  if (!raw) return ''
  let [p, q] = splitPq(raw)
  if (/^https?:\/\//i.test(raw)) {
    try {
      const u = new URL(raw)
      p = u.pathname
      q = u.search.slice(1)
    } catch {
      return ''
    }
  }
  const clean = p.replace(/\/+$/, '').toLowerCase() || (p.startsWith('/') ? '/' : '')
  if (!clean || !q) return clean
  const ps = [...new URLSearchParams(q).entries()]
    .map(([k, v]) => [k.trim().toLowerCase(), v.trim()] as [string, string])
    .filter(([k]) => !SIGNED_AUTH_QUERY_KEYS.has(k))
    .sort(([a, av], [b, bv]) => cmpStr(a, b) || cmpStr(av, bv))
  return ps.length > 0 ? `${clean}?${ps.map(([k, v]) => `${k}=${v}`).join('&')}` : clean
}
export function extractIssuedSignedUrl(json: unknown, body?: string): string {
  let fb = ''
  const hit = findInJson<string>(parseJsonOrBody(json, body), 4, 32, (obj, es, step) => {
    if (isErrorOrDeniedBatchObj(obj)) return null
    for (const [k, x] of es) {
      const lk = k.trim().toLowerCase(),
        s = typeof x === 'string' ? x.trim() : ''
      if (!s || BATCH_DENIAL_KEYS.has(lk) || !/^(?:https?:\/\/|\/)/i.test(s)) continue
      if (SIGNED_URL_PRIMARY_KEYS.has(lk)) return s
      if (!fb && SIGNED_URL_FALLBACK_KEYS.has(lk) && SIGNED_URL_SIG_QUERY_RE.test(s)) fb = s
    }
    for (const [k, x] of es)
      if (!BATCH_DENIAL_KEYS.has(k.trim().toLowerCase())) {
        const h = step(x)
        if (h) return h
      }
    return null
  })
  return hit || fb
}
export interface HostAuthzDimension {
  tenant: string
  responseTenants: Set<string>
  personaTenant: string
  responseScope: string
  issuedSignedResource: string
  requestSignedResource: string
}
export function deriveRecordAuthzDimension(
  rec: Pick<HRec, 'route' | 'pathAndQuery' | 'json' | 'body' | 'tenantId'> | undefined,
  opts?: {
    personaTenant?: string | null
    preferredTenant?: string | null
    stripUrlTokens?: boolean
  },
): HostAuthzDimension {
  if (!rec)
    return {
      tenant: '',
      responseTenants: new Set(),
      personaTenant: '',
      responseScope: '',
      issuedSignedResource: '',
      requestSignedResource: '',
    }
  let responseTenants = extractTenantMarkers(rec.json, rec.body, true)
  const rawPq = rec.pathAndQuery ?? rec.route ?? ''
  if (opts?.stripUrlTokens && responseTenants.size > 0 && rawPq) {
    const [p, q] = splitPq(rawPq),
      u = new Set<string>()
    for (const s of p.split('/'))
      if (s) {
        u.add(s.toLowerCase())
        u.add(tryDecodeSeg(s).toLowerCase())
      }
    if (q)
      for (const v of new URLSearchParams(q).values()) if (v.trim()) u.add(v.trim().toLowerCase())
    responseTenants = new Set([...responseTenants].filter(t => !u.has(t)))
  }
  const personaTenant = normKey(opts?.personaTenant ?? rec.tenantId),
    pref = normKey(opts?.preferredTenant)
  const tenant =
    (pref && responseTenants.has(pref) ? pref : [...responseTenants][0]) || personaTenant
  return {
    tenant,
    responseTenants,
    personaTenant,
    responseScope: extractResponseScope(rec.json, rec.body),
    issuedSignedResource: canonicalSignedResource(extractIssuedSignedUrl(rec.json, rec.body)),
    requestSignedResource: canonicalSignedResource(rawPq),
  }
}
export function extractResponseScope(json: unknown, body?: string): string {
  return (
    findInJson<string>(parseJsonOrBody(json, body), 4, 32, (_o, es, step) => {
      for (const [k, x] of es)
        if (k.toLowerCase() === 'scope' && typeof x === 'string' && x.trim())
          return x.trim().toLowerCase()
      for (const [, x] of es) {
        const h = step(x)
        if (h) return h
      }
      return null
    }) ?? ''
  )
}
export function shapeEqual(a: unknown, b: unknown, d = 0): boolean {
  if (d > 4 || a === b) return a === b
  if (a == null || b == null || typeof a !== 'object' || typeof b !== 'object') return false
  if (Array.isArray(a) !== Array.isArray(b)) return false
  if (Array.isArray(a) && Array.isArray(b))
    return a.length === b.length && a.every((x, i) => shapeEqual(x, b[i], d + 1))
  const ao = a as Record<string, unknown>,
    bo = b as Record<string, unknown>,
    ak = Object.keys(ao).sort(),
    bk = Object.keys(bo).sort()
  return (
    ak.length === bk.length && ak.every((k, i) => k === bk[i] && shapeEqual(ao[k], bo[k], d + 1))
  )
}
const SESSION_AUTH_RE = /^(?:roles?|permissions|(?:tenant|org|organization|user|actor)(?:_?id)?)$/i
const SESSION_DISQ_RE =
  /^(?:(?:job|export|task|upload|delivery|webhook|pat)_?id|(?:signed|presigned|download|share|export)_?url|url|href|link|redirect(?:_?uri)?|location)$/i
const NON_FINAL_GRANT_RE =
  /^(?:queued|pending|processing|accepted|unverified|denied|failed|error|rejected)$/i
export const hasSessionTokenEntry = (es: [string, unknown][]): boolean =>
  es.some(
    ([k, v]) => SESSION_TOK_RE.test(k.trim()) && typeof v === 'string' && v.trim().length >= 4,
  )
export function isVerifiedSessionGrant(
  val: unknown,
  status?: number | null,
  method?: string,
): boolean {
  if (!method || !/^(?:POST|PUT)$/i.test(method) || status === 202 || !isObj(val)) return false
  if (typeof status === 'number' && !isOk(status)) return false
  const raw = unwrap1(val)
  if (!raw) return false
  const es = ownEntries(raw)
  if (!hasSessionTokenEntry(es)) return false
  let hasAuth = false
  for (const [k, v] of es) {
    const lk = k.trim().toLowerCase()
    const disqBool =
      ((lk === 'verified' || lk === 'active' || lk === 'ok' || lk === 'success') && v === false) ||
      ((lk === 'revoked' || lk === 'pending' || lk === 'queued') && v === true)
    const disqState =
      (lk === 'status' || lk === 'state') &&
      typeof v === 'string' &&
      NON_FINAL_GRANT_RE.test(v.trim())
    if (SESSION_DISQ_RE.test(lk) || disqBool || disqState) return false
    if (
      SESSION_AUTH_RE.test(lk) &&
      ((typeof v === 'string' && v.trim().length > 0) || (Array.isArray(v) && v.length > 0))
    )
      hasAuth = true
  }
  return hasAuth
}
