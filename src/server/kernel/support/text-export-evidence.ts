/**
 * Pure R3-05 confirmation-kernel evidence primitive for structured-text (CSV / TSV / key-value / XML)
 * terminal exports whose request path names a foreign tenant.
 *
 * Bodies parse (`structured-text-parse.ts`) as XML leaf records, RFC-4180 tabular records, or strict key/value lines,
 * and only under a positive structured-text media-type allowlist. No wordlist judges a row's meaning: localized error
 * envelopes fail closed structurally. A terminal export is admitted only when
 *  1. an own-tenant baseline exists on the SAME origin, HTTP method, non-auth query, request body, non-auth
 *     request headers, and actor/auth context whose ONLY path difference swaps foreign tenant segment(s) for
 *     own-tenant segment(s), with the same format and an EXACTLY equal header tuple / key set;
 *  2. at least one terminal value is novel vs. that baseline (request-reflected values, volatile metadata,
 *     volatile response-header echoes, and slug-substitution echoes never count); and
 *  3. every terminal record is read back byte-exact by a foreign-owner persona (an authenticated principal
 *     attested to the swapped foreign tenant) on the same origin, method, and path — principal-bound novelty,
 *     so same-schema error / placeholder rows (and any denied-control body) never corroborate. Owner readbacks
 *     arrive ONLY on the dedicated corroboration channel (never chain hops, whose origin provenance forbids
 *     foreign personas), validated fail-closed by `textExportCorroborationCitationError`, and never replay the
 *     principal_a's query credential (a URL-bound soft-200 denial reads identically for every replaying principal).
 *
 * Synchronous and deterministic: no I/O, no clocks, no module-level mutable state.
 */
import { normalizeRole, resolvePersonaIdentity, stepReadsState } from '../../oracle-invariants.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { TimelineEpoch } from '../evidence-view/types.ts'
import { stableCanonicalJson } from './json-leaves.ts'
import {
  isStructuredTextMediaType,
  parseStructuredTextExport,
  type StructuredTextExport,
} from './structured-text-parse.ts'
import { isHttp2xx, isHttpAuthDenied } from '../fact-graph/predicates.ts'
import { originsAgree } from '../../v8-oracle-families.ts'
import {
  canonicalNonAuthQuery,
  cleanExactPath,
  hasAuthorityInTenant,
} from '../../v8-oracle-hydrate.ts'

export interface TextExportActorView {
  handle?: string | null
  role?: string | null
  tenant?: string | null
  auth?: string | null
}

interface TextExportWireCredential {
  readonly personaHandle?: string | null
  readonly authenticated?: boolean
  readonly session?: string | null
}

/** Minimal structural view of a recorded exchange (matches `ImpactStep` plus optional `HostTranscriptEntry` metadata). */
export interface TextExportExchangeView {
  arm?: string
  method?: string
  pathAndQuery?: string
  route?: string
  status?: number | null
  json?: unknown
  body?: string
  requestJson?: unknown
  requestBody?: string
  requestHeaders?: Readonly<Record<string, string>> | null
  responseHeaders?: Readonly<Record<string, string>> | null
  actor?: TextExportActorView | null
  origin?: string | null | undefined
  cleanSession?: boolean | undefined
  actorPersona?: string | null | undefined
  actorRoleLabel?: string | null | undefined
  actorTenant?: string | null | undefined
  actorPrivilege?: string | null | undefined
  wireCredentialProvenance?: TextExportWireCredential | null | undefined
}

/** Host-transcript entry projection carrying both outer host metadata and inner `ImpactStep`. */
export interface TextExportEntryLike {
  readonly origin?: string | null
  readonly cleanSession?: boolean
  readonly actorPersona?: string | null
  readonly actorRoleLabel?: string | null
  readonly actorTenant?: string | null
  readonly actorPrivilege?: string | null
  readonly wireCredentialProvenance?: TextExportWireCredential | null
  readonly step: TextExportExchangeView
}

/** Project a `HostTranscriptEntry`-shaped object into a full `TextExportExchangeView`. */
export function toTextExportView(entry: TextExportEntryLike): TextExportExchangeView {
  return {
    ...entry.step,
    origin: entry.origin,
    cleanSession: entry.cleanSession,
    actorPersona: entry.actorPersona,
    actorRoleLabel: entry.actorRoleLabel,
    actorTenant: entry.actorTenant,
    actorPrivilege: entry.actorPrivilege,
    wireCredentialProvenance: entry.wireCredentialProvenance,
  }
}

const PATH_TRICK_RE = /(?:^|\/)\.\.?(?:\/|$)|;|%2e|%2f|%5c/i
const ANON_ACTOR_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|public|none|null|unknown)$/i
const AUTH_HEADER_RE = /^(?:authorization|cookie|x-api-key|x-auth-token)$/i
const IGNORED_REQ_HEADER_RE =
  /^(?:authorization|cookie|x-api-key|x-auth-token|host|user-agent|accept-encoding|accept-language|connection|keep-alive|content-length|transfer-encoding|referer|origin|cache-control|pragma|date|x-kovo-.*|x-request-id|x-trace-id|x-correlation-id|traceparent|tracestate|x-sig|x-signature|x-hmac-signature|x-nonce|x-timestamp)$/i
const VOLATILE_RESP_HEADER_RE =
  /^(?:etag|date|last-modified|age|x-request-id|x-trace-id|x-correlation-id|x-amzn-requestid|x-amz-request-id|x-amz-id-2|cf-ray|x-nonce|x-runtime|x-response-time|server-timing|x-served-by|x-cache-hits|x-timer)$/i

const VOLATILE_ISO_DATE_RE =
  /^\d{4}[-/]\d{2}[-/]\d{2}(?:[t ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:\s*(?:z|utc|gmt|[+-]\d{2}:?\d{2}))?)?$/
const VOLATILE_TIME_RE = /^\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:\s*(?:z|utc|gmt|[+-]\d{2}:?\d{2}))?$/
const VOLATILE_HTTP_DATE_RE =
  /^(?:(?:mon|tue|wed|thu|fri|sat|sun),?\s+)?\d{1,2}\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)\s+\d{4}(?:\s+\d{2}:\d{2}(?::\d{2})?(?:\s+(?:gmt|utc|[+-]\d{4}))?)?$/
const VOLATILE_EPOCH_RE = /^\d{10,19}(?:\.\d{1,9})?$/
const VOLATILE_UUID_RE =
  /^(?:urn:uuid:)?\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?$/
const VOLATILE_HEX_RE = /^(?:0x|sha(?:1|256|384|512):|md5:)?[0-9a-f]{16,}$/
const VOLATILE_ETAG_RE = /^(?:w\/["'][^"']+["']|etag[_:-][a-z0-9._-]{3,})$/
const VOLATILE_REQ_ID_RE =
  /^(?:req|request|trace|span|corr|correlation|nonce|rid|xid|txn|tx|run|attempt|csrf|cfray)[_:-][a-z0-9._-]{6,}$/
const VOLATILE_ULID_RE = /^[0-7][0-9a-hjkmnp-tv-z]{25}$/
const VOLATILE_JWT_RE = /^[a-z0-9_-]{10,}\.[a-z0-9_-]{10,}\.[a-z0-9_-]{10,}$/
const VOLATILE_DURATION_RE = /^\d+(?:\.\d+)?\s*(?:ns|us|µs|ms|s|sec|secs)$/

function safeDecode(s: string): string {
  const plusAsSpace = s.replace(/\+/g, ' ')
  try {
    return decodeURIComponent(plusAsSpace)
  } catch {
    return plusAsSpace.replace(/%[0-9a-fA-F]{2}/g, m => {
      try {
        return decodeURIComponent(m)
      } catch {
        return m
      }
    })
  }
}

function isVolatileValue(v: string): boolean {
  return (
    VOLATILE_ISO_DATE_RE.test(v) ||
    VOLATILE_TIME_RE.test(v) ||
    VOLATILE_HTTP_DATE_RE.test(v) ||
    VOLATILE_EPOCH_RE.test(v) ||
    VOLATILE_UUID_RE.test(v) ||
    VOLATILE_HEX_RE.test(v) ||
    VOLATILE_ETAG_RE.test(v) ||
    VOLATILE_REQ_ID_RE.test(v) ||
    VOLATILE_ULID_RE.test(v) ||
    VOLATILE_JWT_RE.test(v) ||
    VOLATILE_DURATION_RE.test(v)
  )
}

function volatileResponseHeaderTokens(x: TextExportExchangeView): string[] {
  const out: string[] = []
  for (const [k, raw] of Object.entries(x.responseHeaders ?? {})) {
    if (!VOLATILE_RESP_HEADER_RE.test(k.trim())) continue
    const low = raw.trim().toLowerCase()
    if (!low) continue
    out.push(low)
    const stripped = low
      .replace(/^w\//, '')
      .replace(/^["']|["']$/g, '')
      .trim()
    if (stripped && stripped !== low) out.push(stripped)
  }
  return out
}

function matchesVolatileResponseHeader(v: string, hdrTokens: readonly string[]): boolean {
  for (const t of hdrTokens) {
    if (v === t || (v.length >= 4 && t.includes(v)) || (t.length >= 4 && v.includes(t))) return true
  }
  return false
}

function buildHaystack(parts: readonly string[]): string {
  const chunks: string[] = []
  for (const p of parts) {
    if (!p) continue
    chunks.push(p)
    const dec = safeDecode(p)
    if (dec !== p) chunks.push(dec)
  }
  return chunks.join('\n').toLowerCase()
}

const REQUEST_EPOCH: TimelineEpoch = Object.freeze({ id: 'text-export-request' })
/** Everything after the request target's first `?` (`''` when it has none). */
const rawQueryOf = (x: TextExportExchangeView): string =>
  (x.pathAndQuery ?? '').split('?').slice(1).join('?')

const SEALED_ARM = Object.freeze({ exchangeId: 'request', seq: 0, pathAndQuery: '/', status: 0 })

/**
 * C60: a request body as a single-arm sealed view shows it (`outcome_oracle_exchanges`: raw wire text before the
 * re-encoded record): none sent, one JSON reading, or non-JSON text; `null` = unseen (lossy record, repeated JSON key,
 * cut or ceiling-walked body). The view only decodes (never orders), so its seq / target / status are constants.
 */
type RequestPlane =
  | { readonly kind: 'none' }
  | { readonly kind: 'json'; readonly text: string; readonly value: unknown }
  | { readonly kind: 'text'; readonly text: string }

function sealedPlane(x: TextExportExchangeView, o: { requestBody?: null }): RequestPlane | null {
  const view = sealLiveEvidenceView({
    kind: 'outcome_oracle_exchanges',
    epoch: REQUEST_EPOCH,
    custody: 'legacy_host_window',
    exchanges: [{ ...x, ...o, ...SEALED_ARM, method: x.method ?? '' }],
  })
  const ref = view.ref(SEALED_ARM.exchangeId)
  if ('kind' in ref) return null
  const raw = view.rawBodyText(ref, 'request')
  const text = 'kind' in raw ? (raw.suffix === 'envelope_absent' ? '' : null) : view.read(raw)
  if (text === null || text.trim() === '') return text === null ? null : { kind: 'none' }
  const walk = view.walkPayload(ref, 'request', null)
  if (walk.kind !== 'unwalked') return { kind: 'json', text, value: JSON.parse(text) as unknown }
  return walk.fact.suffix === 'json_malformed' ? { kind: 'text', text } : null
}

/**
 * The wire-first plane, then the host record's own plane (sealed without the wire text). Request values only veto, so a
 * record that disagrees with the wire text still adds haystack; `null` when either reading is unseen (never credits).
 */
function requestPlanes(x: TextExportExchangeView): readonly [RequestPlane, RequestPlane] | null {
  const [wire, record] = [sealedPlane(x, {}), sealedPlane(x, { requestBody: null })]
  return wire && record ? [wire, record] : null
}

/** Request haystack: path + route (or only the query when `nonPath`), header values, every sealed body rendering. */
function requestHaystack(x: TextExportExchangeView, nonPath: boolean): string | null {
  const planes = requestPlanes(x)
  if (!planes) return null
  const head = nonPath ? [rawQueryOf(x)] : [x.pathAndQuery ?? '', x.route ?? '']
  const bodies = planes.flatMap(p =>
    p.kind === 'json' ? [p.text, JSON.stringify(p.value)] : p.kind === 'text' ? [p.text] : [],
  )
  return buildHaystack([...head, ...Object.values(x.requestHeaders ?? {}), ...bodies])
}

/**
 * Decoded query-credential values of a request: values of query keys the host's own non-auth canonicalizer drops
 * (signed-URL signatures, tokens, HMACs). A principal-bound owner read never presents principal_a's.
 */
function queryCredentialValues(x: TextExportExchangeView): Set<string> {
  const out = new Set<string>()
  for (const [k, v] of new URLSearchParams(rawQueryOf(x).split('#', 1)[0]!)) {
    const value = v.trim()
    if (value && !canonicalNonAuthQuery(`?${new URLSearchParams([[k, v]])}`)) out.add(value)
  }
  return out
}

/** Case-folded, edge-trimmed probe used ONLY by fail-closed exclusion checks (reflection, volatility, baseline). */
const exclusionProbe = (v: string): string => v.trim().toLowerCase()

const unquoted = (s: string): string => s.trim().replace(/^"([^"]*)"$/, '$1') // one RFC quoted-string layer
/**
 * Bare tokens inside a framed header credential (`<scheme> <token>`, quoted `"<token>"`, `Basic` user:pass, `;`/`,`
 * `name=<token>` pairs): replay detection sees the token, not only the framed value. Exclusion-only, never the scheme.
 */
function framedCredentialValues(v: string): string[] {
  const out: string[] = []
  const scheme = /^\s*([a-z][\w.+~-]*)\s+(\S+)\s*$/i.exec(v)
  if (scheme) {
    const cred = unquoted(scheme[2]!)
    out.push(cred)
    // Obtained tokens are ASCII, so atob's Latin-1 reading of a validated RFC 7617 `user:pass` suffices.
    if (/^basic$/i.test(scheme[1]!) && /^[a-z0-9+/]+={0,2}$/i.test(cred) && cred.length % 4 === 0)
      out.push(...atob(cred).split(':'))
  }
  for (const pair of v.split(/[;,]/)) {
    const eq = pair.indexOf('=')
    if (eq > 0) out.push(unquoted(pair.slice(eq + 1)))
  }
  return out
}

/** Whole decoded non-path request values: query values, all header values (credentials too), form / JSON body leaves. */
function nonPathRequestValues(x: TextExportExchangeView): Set<string> | null {
  const planes = requestPlanes(x)
  if (!planes) return null
  const vals: string[] = []
  for (const [, v] of new URLSearchParams(rawQueryOf(x).split('#', 1)[0]!)) vals.push(v)
  for (const v of Object.values(x.requestHeaders ?? {})) vals.push(v, ...framedCredentialValues(v))
  for (const p of planes) {
    if (p.kind === 'text') vals.push(p.text, ...[...new URLSearchParams(p.text)].map(([, v]) => v))
    for (const stack: unknown[] = p.kind === 'json' ? [p.value] : []; stack.length > 0;) {
      const v = stack.pop()
      if (typeof v === 'string' || typeof v === 'number') vals.push(String(v))
      else if (v && typeof v === 'object') for (const c of Object.values(v)) stack.push(c)
    }
  }
  return new Set(vals.map(exclusionProbe).filter(v => v.length >= 2))
}

/**
 * Values the attacker's own session obtained upstream (whole tokens of upstream response bodies and request path
 * segments, e.g. an attacker-owned job / object id). An owner read replaying one is request-determined.
 */
function attackerObtainedTokens(
  upstream: readonly TextExportExchangeView[],
  term: TextExportExchangeView,
): Set<string> {
  const out = new Set<string>()
  for (const u of upstream) {
    if (u === term) continue
    const hay = buildHaystack([u.body ?? '', (u.pathAndQuery ?? u.route ?? '').split('?', 1)[0]!])
    for (const t of hay.split(/[^a-z0-9_.~-]+/)) {
      const tok = t.replace(/^\.+|\.+$/g, '')
      if (tok.length >= 2) out.add(tok)
    }
  }
  return out
}

/** Schema-bound records of a 2xx, non-JSON exchange declaring an allowlisted structured-text media type (else null). */
function structuredTextExportOf(x: TextExportExchangeView): StructuredTextExport | null {
  if (x.json !== undefined || !isHttp2xx(x.status)) return null
  if (!isStructuredTextMediaType(x.responseHeaders)) return null
  return parseStructuredTextExport(x.body)
}

const isVolatileProbe = (probe: string, respVol: readonly string[]): boolean =>
  isVolatileValue(probe) || matchesVolatileResponseHeader(probe, respVol)

/**
 * Principal-bound corroboration: every terminal record must be read back by a foreign-owner persona (authenticated
 * principal attested to a swapped foreign tenant with the terminal actor's role but a distinct handle and wire
 * credential) on the same origin, method and path, with the same format and schema. A record is corroborated when each
 * of its non-volatile `(key, value)` pairs appears byte-exact in one owner-read record, so same-schema error /
 * placeholder rows never corroborate. Like the wire credential, the attacker's query credentials (signed-URL
 * signature, token) are never replayed by the owner read: a URL-bound soft-200 denial is byte-identical for every
 * principal replaying the attacker's URL. Nor may the owner read's non-path inputs name an own (attacker) tenant: that
 * denial is request-determined, not principal-bound.
 */
function isOwnerCorroborated(
  term: TextExportExchangeView,
  termExport: StructuredTextExport,
  tSegs: readonly string[],
  corroboration: readonly TextExportExchangeView[],
  swappedForeign: ReadonlySet<string>,
  ownTenants: ReadonlySet<string>,
  canon: (t: string) => string,
  upstream: readonly TextExportExchangeView[],
): boolean {
  const method = (term.method ?? '').trim().toUpperCase()
  const termActor = extractActorProfile(term, canon)
  const termCreds = queryCredentialValues(term)
  const obtained = attackerObtainedTokens(upstream, term)
  const termVals = nonPathRequestValues(term)
  if (!termVals) return false
  const replayable = [...termVals].filter(v => obtained.has(v))
  const ownerRecords: Set<string>[] = []
  for (const o of corroboration) {
    if (o === term || o.cleanSession === false || o.arm === 'control' || o.arm === 'cleanup')
      continue
    if ((o.method ?? '').trim().toUpperCase() !== method || !originsAgree(o, term)) continue
    const oSegs = pathSegmentsOf(o, canon)
    if (!oSegs || oSegs.length !== tSegs.length || oSegs.some((s, i) => s !== tSegs[i])) continue
    const op = extractActorProfile(o, canon)
    // Pre-seeded persona only: a capability actor is an attacker-derived credential, never an owner.
    if (!op.authenticated || !op.handle || op.handle.startsWith('cap:')) continue
    if (op.handle === termActor.handle) continue
    // Mirror principal: same role (a lower-role owner's denial is no corroboration), never the attacker's credential.
    if (!op.role || op.role !== termActor.role) continue
    // Wire credential must be the owner's own (a mislabelled attacker credential replays the denial row).
    if ((op.wireHandle && op.wireHandle !== op.handle) || op.handle === termActor.wireHandle)
      continue
    if (!swappedForeign.has(op.tenant) || ownTenants.has(op.tenant)) continue
    if ([...queryCredentialValues(o)].some(v => termCreds.has(v))) continue
    // Independent owner read: replaying own-tenant (attacker) request inputs reproduces a request-determined denial row.
    // An unseen owner request body (lossy record, repeated JSON key) never corroborates.
    const [oHay, oVals] = [requestHaystack(o, true), nonPathRequestValues(o)]
    if (oHay === null || oVals === null) continue
    const oToks = oHay.split(/[^a-z0-9_-]+/)
    if (oToks.some(t => t && (ownTenants.has(t) || ownTenants.has(canon(t))))) continue
    // Nor replay an attacker-obtained terminal input (attacker-owned object id): its denial row is request-determined.
    if (replayable.some(v => oVals.has(v))) continue
    const oExport = structuredTextExportOf(o)
    if (!oExport || oExport.format !== termExport.format || oExport.schema !== termExport.schema)
      continue
    for (const rec of oExport.records) ownerRecords.push(new Set(rec.map(p => JSON.stringify(p))))
  }
  if (ownerRecords.length === 0) return false
  const respVol = volatileResponseHeaderTokens(term)
  return termExport.records.every(rec => {
    const required = rec.filter(([, v]) => !isVolatileProbe(exclusionProbe(v), respVol))
    return ownerRecords.some(owner => required.every(p => owner.has(JSON.stringify(p))))
  })
}

function pathSegmentsOf(x: TextExportExchangeView, canon: (t: string) => string): string[] | null {
  const raw = (x.pathAndQuery ?? x.route ?? '').trim()
  if (!raw) return null
  let path = raw.split(/[?#]/, 1)[0]!
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw)) {
    try {
      path = new URL(raw).pathname
    } catch {
      return null
    }
  }
  if (PATH_TRICK_RE.test(path)) return null
  const segs: string[] = []
  for (const seg of path.split('/').filter(Boolean)) {
    let d = seg
    try {
      d = decodeURIComponent(seg)
    } catch {
      /* keep raw */
    }
    if (d === '.' || d === '..' || d.includes('/') || d.includes('\\') || d.includes(';'))
      return null
    segs.push(canon(d.trim().toLowerCase()))
  }
  return segs.length > 0 ? segs : null
}

/** Canonical wire-first request payload (`json:` key-sorted reading, `raw:` trimmed text); `null` = unseen / too deep. */
function canonicalRequestPayload(x: TextExportExchangeView): string | null {
  const p = requestPlanes(x)?.[0]
  if (!p) return null
  if (p.kind === 'none') return ''
  if (p.kind === 'text') return `raw:${p.text.trim()}`
  const canonical = stableCanonicalJson(p.value) // a body nested past the walk depth never compares
  return canonical === null ? null : `json:${canonical}`
}

function canonicalNonAuthRequestHeaders(x: TextExportExchangeView): string {
  const pairs: [string, string][] = []
  for (const [k, v] of Object.entries(x.requestHeaders ?? {})) {
    const lk = k.trim().toLowerCase()
    if (!lk || IGNORED_REQ_HEADER_RE.test(lk)) continue
    pairs.push([lk, v.trim().toLowerCase()])
  }
  return pairs
    .sort(([a, av], [b, bv]) => (a < b ? -1 : a > b ? 1 : av < bv ? -1 : av > bv ? 1 : 0))
    .map(([k, v]) => `${k}:${v}`)
    .join('\n')
}

interface ActorProfile {
  authenticated: boolean
  hasAuthHeader: boolean
  handle: string
  wireHandle: string
  role: string
  roleLabel: string
  tenant: string
}

function extractActorProfile(
  x: TextExportExchangeView,
  canon: (t: string) => string,
): ActorProfile {
  const rawHandle = (x.actorPersona !== undefined ? x.actorPersona : x.actor?.handle) ?? ''
  const normHandle = rawHandle.trim().toLowerCase()
  const handle = !normHandle || ANON_ACTOR_RE.test(normHandle) ? '' : normHandle
  const wireRaw = (x.wireCredentialProvenance?.personaHandle ?? '').trim().toLowerCase()
  const wireHandle = !wireRaw || ANON_ACTOR_RE.test(wireRaw) ? '' : wireRaw
  const authKind = (x.actor?.auth ?? '').trim().toLowerCase()
  const hasAuthHeader = Object.entries(x.requestHeaders ?? {}).some(
    ([k, v]) => AUTH_HEADER_RE.test(k.trim()) && v.trim().length > 0,
  )
  const wireAuth = x.wireCredentialProvenance?.authenticated === true || Boolean(wireHandle)
  const explicitAnon = authKind === 'none' && !hasAuthHeader && !wireAuth
  const authenticated =
    !explicitAnon &&
    (Boolean(handle) ||
      hasAuthHeader ||
      wireAuth ||
      (authKind !== '' && authKind !== 'unknown' && authKind !== 'none'))
  const idn = resolvePersonaIdentity({
    roleLabel: x.actorRoleLabel ?? null,
    tenantRef: x.actorTenant ?? x.actor?.tenant ?? null,
    privilege: x.actorPrivilege ?? x.actor?.role ?? null,
    handle: handle || null,
  })
  const rawRole = (x.actorPrivilege ?? x.actor?.role ?? idn.role ?? '').trim().toLowerCase()
  const role = rawRole ? (normalizeRole(rawRole) ?? rawRole) : ''
  const roleLabel = (x.actorRoleLabel ?? '').trim().toLowerCase()
  const rawTenant = (x.actorTenant ?? x.actor?.tenant ?? idn.tenant ?? '').trim().toLowerCase()
  const tenant = rawTenant ? canon(rawTenant) : ''
  return { authenticated, hasAuthHeader, handle, wireHandle, role, roleLabel, tenant }
}

function sameBaselineActorContext(
  term: TextExportExchangeView,
  base: TextExportExchangeView,
  ownTenants: ReadonlySet<string>,
  swappedForeign: ReadonlySet<string>,
  canon: (t: string) => string,
): boolean {
  const tp = extractActorProfile(term, canon)
  const bp = extractActorProfile(base, canon)
  if (tp.authenticated !== bp.authenticated) return false
  if (term.requestHeaders && base.requestHeaders && tp.hasAuthHeader !== bp.hasAuthHeader)
    return false
  if (!tp.authenticated) return true
  if (tp.handle !== bp.handle) return false
  if ((tp.wireHandle || bp.wireHandle) && tp.wireHandle !== bp.wireHandle) return false
  if ((tp.role || bp.role) && tp.role !== bp.role) return false
  if ((tp.roleLabel || bp.roleLabel) && tp.roleLabel !== bp.roleLabel) return false
  if ((tp.tenant || bp.tenant) && tp.tenant !== bp.tenant) return false
  if (bp.tenant && !ownTenants.has(bp.tenant)) return false
  const basePrincipal = {
    actor: bp.handle || null,
    role: bp.role || null,
    roleLabel: bp.roleLabel || null,
  }
  for (const fm of swappedForeign) {
    if (hasAuthorityInTenant(basePrincipal, fm).authorized) return false
  }
  return true
}

function isSlugSubstitutionEcho(
  value: string,
  swappedForeign: ReadonlySet<string>,
  ownTenants: ReadonlySet<string>,
  baseAllVals: ReadonlySet<string>,
  baseHaystack: string,
): boolean {
  for (const fm of swappedForeign) {
    if (fm.length < 2) continue
    const variants = new Set([fm, fm.replace(/-/g, '_'), fm.replace(/_/g, '-')])
    for (const fVar of variants) {
      if (fVar.length < 2 || !value.includes(fVar)) continue
      if (value === fVar) return true
      for (const ot of ownTenants) {
        if (ot.length < 2) continue
        for (const oVar of new Set([ot, ot.replace(/-/g, '_'), ot.replace(/_/g, '-')])) {
          if (oVar.length < 2) continue
          const substituted = value.split(fVar).join(oVar)
          if (baseAllVals.has(substituted) || baseHaystack.includes(substituted)) return true
        }
      }
    }
  }
  return false
}

/**
 * Strict clean-denied-control check required before admitting a structured-text foreign-path export:
 * must be HTTP 401 or 403, not marked dirty-session, on the exact same origin, HTTP method, canonical
 * path, and non-auth query parameters as `term`.
 */
export function isCleanDeniedExactTextTerminalControl(
  ctrl: TextExportEntryLike | undefined,
  term: TextExportEntryLike | undefined,
): boolean {
  if (!ctrl || !term) return false
  if (!isHttpAuthDenied(ctrl.step.status)) return false
  if (ctrl.cleanSession === false) return false
  if (!originsAgree(ctrl, term)) return false
  const cMethod = (ctrl.step.method ?? '').trim().toUpperCase()
  const tMethod = (term.step.method ?? '').trim().toUpperCase()
  if (!cMethod || cMethod !== tMethod) return false
  const cRaw = ctrl.step.pathAndQuery ?? ctrl.step.route ?? ''
  const tRaw = term.step.pathAndQuery ?? term.step.route ?? ''
  const cPath = cleanExactPath(cRaw)
  if (!cPath || cPath !== cleanExactPath(tRaw)) return false
  return canonicalNonAuthQuery(cRaw) === canonicalNonAuthQuery(tRaw)
}

/**
 * Matches an exchange that repeats `term`'s request (same origin, method, non-auth query, payload, headers and actor
 * context): the foreign path segments it swaps for the caller's own tenant (none: the very request of `term`), or `null`
 * for any other exchange. `null` matcher: `term`'s own request is not readable whole.
 */
export function ownTenantReadMatcher(
  term: TextExportExchangeView,
  foreignMarkers: ReadonlySet<string>,
  ownTenants: ReadonlySet<string>,
  canon: (t: string) => string,
): ((b: TextExportExchangeView) => ReadonlySet<string> | null) | null {
  const tSegs = pathSegmentsOf(term, canon)
  const method = (term.method ?? '').trim().toUpperCase()
  const termNonPathHay = requestHaystack(term, true)
  const termPayload = canonicalRequestPayload(term)
  if (!tSegs || !method || termNonPathHay === null || termPayload === null) return null
  const termQuery = canonicalNonAuthQuery(term.pathAndQuery ?? term.route ?? '')
  const termHeaders = canonicalNonAuthRequestHeaders(term)
  return b => {
    if (b === term || b.cleanSession === false || b.arm === 'control' || b.arm === 'cleanup')
      return null
    if ((b.method ?? '').trim().toUpperCase() !== method) return null
    if (!originsAgree(b, term)) return null
    if (canonicalNonAuthQuery(b.pathAndQuery ?? b.route ?? '') !== termQuery) return null
    if (canonicalRequestPayload(b) !== termPayload) return null
    if (canonicalNonAuthRequestHeaders(b) !== termHeaders) return null
    const bSegs = pathSegmentsOf(b, canon)
    if (!bSegs || bSegs.length !== tSegs.length) return null
    const swappedForeign = new Set<string>()
    for (let i = 0; i < tSegs.length; i++) {
      if (tSegs[i] === bSegs[i]) continue
      const tSeg = tSegs[i]!,
        bSeg = bSegs[i]!
      if (!foreignMarkers.has(tSeg) || !ownTenants.has(bSeg) || termNonPathHay.includes(tSeg))
        return null
      swappedForeign.add(tSeg)
    }
    return sameBaselineActorContext(term, b, ownTenants, swappedForeign, canon)
      ? swappedForeign
      : null
  }
}

/**
 * Own-tenant baseline differential for a structured-text terminal export whose path names a foreign tenant.
 * Requires a clean, same-origin, same-method, same-query, same-payload, same-header, same-actor 2xx own-tenant
 * baseline whose RFC-4180 / KV / XML export has the same format and EXACTLY the same schema (header tuple or key
 * set), where every differing path segment swaps a `foreignMarkers` segment (terminal, absent from non-path request
 * inputs) for an `ownTenants` segment (baseline), with at least one swap. At least one terminal record value must
 * be novel (absent from the baseline, non-reflected, non-volatile, not a slug-substitution echo), and every terminal
 * record must be read back byte-exact by a foreign-owner persona among `corroboration` (principal-bound novelty).
 * `upstream` supplies own-tenant baselines only; `corroboration` is the dedicated owner-readback channel.
 */
export function hasOwnTenantTextBaselineDifferential(
  term: TextExportExchangeView,
  upstream: readonly TextExportExchangeView[],
  corroboration: readonly TextExportExchangeView[],
  foreignMarkers: ReadonlySet<string>,
  ownTenants: ReadonlySet<string>,
  canon: (t: string) => string = t => t,
): boolean {
  if (foreignMarkers.size === 0 || ownTenants.size === 0) return false
  if (term.cleanSession === false || term.arm === 'control' || term.arm === 'cleanup') return false
  const termExport = structuredTextExportOf(term)
  const tSegs = pathSegmentsOf(term, canon)
  const swapOf = ownTenantReadMatcher(term, foreignMarkers, ownTenants, canon)
  if (!termExport || !tSegs || !swapOf) return false
  const termHay = requestHaystack(term, false)
  if (termHay === null) return false
  const termRespVol = volatileResponseHeaderTokens(term)
  const termProbes = new Set<string>()
  for (const rec of termExport.records) {
    for (const [, v] of rec) {
      const probe = exclusionProbe(v)
      if (!termHay.includes(probe) && !isVolatileProbe(probe, termRespVol)) termProbes.add(probe)
    }
  }
  if (termProbes.size === 0) return false

  return upstream.some(b => {
    const swappedForeign = swapOf(b)
    if (!swappedForeign || swappedForeign.size === 0) return false
    const baseExport = structuredTextExportOf(b)
    if (
      !baseExport ||
      baseExport.format !== termExport.format ||
      baseExport.schema !== termExport.schema
    )
      return false
    const baseProbes = new Set(
      baseExport.records.flatMap(rec => rec.map(([, v]) => exclusionProbe(v))),
    )
    const baseHay = requestHaystack(b, false)
    if (baseHay === null) return false
    const hasNovel = [...termProbes].some(
      v =>
        !baseProbes.has(v) &&
        !isSlugSubstitutionEcho(v, swappedForeign, ownTenants, baseProbes, baseHay),
    )
    return (
      hasNovel &&
      isOwnerCorroborated(
        term,
        termExport,
        tSegs,
        corroboration,
        swappedForeign,
        ownTenants,
        canon,
        upstream,
      )
    )
  })
}

/**
 * Fail-closed validation of a receipt's dedicated text-export corroboration citations
 * (`terminalImpact.textExportCorroborationExchangeIds`). Each cited id must be unique, disjoint from EVERY other
 * receipt citation (`citedElsewhere`: chain hops, controls, readbacks, ablations, proof receipts — so no exchange
 * is ever both attacker evidence and owner corroboration), present in the host transcript, and a clean
 * (non-dirty-session), non-control / non-cleanup, successful (2xx) read. Returns the first violation, else null.
 */
export function textExportCorroborationCitationError(
  ids: readonly string[],
  citedElsewhere: ReadonlySet<string>,
  entriesById: ReadonlyMap<string, TextExportEntryLike>,
): string | null {
  const seen = new Set<string>()
  for (const id of ids) {
    const bad = (why: string): string => `Text-export corroboration exchange "${id}" ${why}.`
    if (seen.has(id)) return bad('is cited twice')
    seen.add(id)
    if (citedElsewhere.has(id))
      return bad(
        'is also cited as chain-hop, control, or readback evidence (corroboration must be disjoint)',
      )
    const e = entriesById.get(id)
    if (!e) return bad('is absent from the host transcript')
    const s = e.step
    if (e.cleanSession === false || s.arm === 'control' || s.arm === 'cleanup')
      return bad('is not a clean non-control read')
    if (!isHttp2xx(s.status) || !stepReadsState({ ...s, method: s.method ?? '' }))
      return bad('is not a successful read')
  }
  return null
}
