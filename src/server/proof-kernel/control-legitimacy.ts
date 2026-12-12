/**
 * Proof Kernel — Single Control-Legitimacy Stage (`R3-17`, consolidating `R4-H-7` / `H-14` / `C-4`), driven by each
 * `OracleSpec`'s control contract (`{ role, differsOnlyIn, mustBe }`): every oracle declaring a denied control runs
 * `assertLegitimateControl()` before confirmation.
 */
import type { OracleControlContract, OracleSpec, V8OracleFamilyId } from '../oracle-spec.ts'
import type { WireCredentialProvenance } from '../host-fact-log.ts'
import type { ImpactStep, RoleName } from '../oracle-invariants.ts'
import type { HydratableEntry, HydratableTranscriptIndex } from '../v8-oracle-hydrate.ts'
import { evaluateOriginParity, isPreCreationNonexistenceControl } from '../v8-oracle-families.ts'
import {
  isHttp2xx as is2xxStatus,
  isHttpAuthDenied,
  isHttpDeniedOrNotFound,
} from '../kernel/fact-graph/predicates.ts'
import { foldStatus, outcomeIsClientRejection } from '../kernel/support/typed-outcome.ts'
import {
  bindEvidence,
  operationRequirement,
  type RecordedRequest,
} from '../kernel/support/evidence-binding.ts'
import {
  ANTI_FORGERY_HEADER_NAMES,
  isPrincipalCredentialHeader,
} from '../core/http/credential-headers.ts'
import {
  bodyProbeAdditions,
  isNonTransportRequestHeader,
  normalizeRequestCarrier,
  swapsQueryObjectId,
} from './reflection.ts'
import { probeDifferentialValues, recarriesProbeDifferentialValue } from './publicness.ts'
import {
  addressedObjectId,
  bodyTargetsOnlyObject,
  isCollectionLevelRoute,
} from './control-object-address.ts'

export interface ControlLegitimacyExchange {
  readonly id: string
  readonly origin?: string | null
  readonly method?: string | null
  readonly route?: string | null
  readonly pathAndQuery?: string | null
  readonly status?: number | null
  readonly actorHandle?: string | null
  readonly actorRole?: string | null
  readonly actorAuth?: string | null
  readonly sessionId?: string | null
  readonly consumedCapabilityId?: string | null
  readonly consumedCapabilities?: readonly string[] | undefined
  readonly requestHeaders?: Readonly<Record<string, string>> | null
  readonly responseHeaders?: Readonly<Record<string, string>> | null
  readonly requestJson?: unknown
  readonly body?: string | null
  readonly json?: unknown
  readonly timestampMs?: number
  readonly wireCredentialProvenance?: Readonly<WireCredentialProvenance> | null
}

export interface ControlLegitimacyInput {
  readonly spec: OracleSpec
  readonly control: ControlLegitimacyExchange
  readonly probe?: ControlLegitimacyExchange | null
  readonly allEntries?: readonly ControlLegitimacyExchange[]
  readonly boundaryClass?: 'auth' | 'access' | 'mfa' | 'other'
  readonly requireAnonymousAblation?: boolean
}

export interface ControlLegitimacyResult {
  readonly ok: boolean
  readonly executed: boolean
  readonly specId: string
  readonly contractRole: string | null
  readonly rejectedBy: string | null
  readonly reason: string
}

const TENANT_OR_PRINCIPAL_PARAM_RE =
  /^(?:(?:tenant|org|account|workspace|user|owner|actor)(?:_?id)?|principal)$/i
const ROLE_PARAM_RE = /^(?:role|roles|scope)$/i
const SIG_OR_SCOPE_PARAM_RE =
  /^(?:sig|signature|hmac|mac|x-amz-signature|x-goog-signature|scope|aud|audience|exp|expires|token|jwt)$/i
const ROUTE_COLLECTION_SEGMENT_RE =
  /^(?:tenants|orgs|organizations|users|accounts|workspaces|projects|teams|buckets|repos|customers|clients|members)$/i
const ROUTE_STATIC_ACTION_RE =
  /^(?:admin|settings|me|public|health|status|list|search|export|import|batch|create|new|login|logout|auth)$/i
const SYNTH_INVALID_CRED_RE = /kovo-synth-invalid-/i
const SEALED_OR_VAULT_MARKER_RE = /\[(?:redacted:cap|persona:[^\]]+:secret)\]/i
const ROLE_RANK_MAP: Readonly<Record<string, number>> = { viewer: 0, member: 1, admin: 2, owner: 3 }
const ROLE_LOCAL_MAP: Readonly<Record<string, RoleName>> = {
  owner: 'owner',
  admin: 'admin',
  administrator: 'admin',
  member: 'member',
  user: 'member',
  editor: 'member',
  viewer: 'viewer',
  guest: 'viewer',
}

const toLowerSet = (list: readonly string[] | null | undefined): Set<string> =>
  new Set((list ?? []).map(x => x.toLowerCase()))
const capsOf = (ex: ControlLegitimacyExchange): string[] => [
  ...(ex.consumedCapabilityId ? [ex.consumedCapabilityId] : []),
  ...(ex.consumedCapabilities ?? []),
]
const r317 = (detail: string): string => `Control legitimacy rejected (R3-17): ${detail}`
const authRej = (detail: string): string => `Auth bypass rejected: ${detail}`
const wireRej = (detail: string): string =>
  authRej(`wire credential provenance shows probe ${detail} that the control lacked`)
const sabotage = (detail: string): string =>
  `Auth bypass rejected (R4-H-7): ${detail} (self-sabotaged control is not an authentication bypass).`
const wireSabotage = (detail: string): string =>
  sabotage(`wire credential provenance shows control carried ${detail} absent from the probe`)

function normalizedAuthHandle(handle: string | null | undefined): string | null {
  const trimmed = (handle ?? '').trim().toLowerCase()
  return !trimmed || /^(?:anonymous|anon|unauthenticated|none|public)$/.test(trimmed)
    ? null
    : trimmed
}

/** Both arms ran as one principal: the same normalized persona handle and the same host session jar. */
function isSamePrincipal(a: ControlLegitimacyExchange, b: ControlLegitimacyExchange): boolean {
  const session = (e: ControlLegitimacyExchange) =>
    e.sessionId ?? e.wireCredentialProvenance?.session ?? null
  return (
    normalizedAuthHandle(a.actorHandle) === normalizedAuthHandle(b.actorHandle) &&
    session(a) === session(b)
  )
}

function authRoleRank(role: string | null | undefined): number {
  const lower = (role ?? '').trim().toLowerCase()
  return Object.hasOwn(ROLE_RANK_MAP, lower) ? ROLE_RANK_MAP[lower]! : -1
}

function canonicalHeaderMap(
  headers: Readonly<Record<string, string>> | null | undefined,
): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers ?? {})) {
    const lk = k.trim().toLowerCase()
    if (!lk || v === null || v === undefined) continue
    const t = typeof v === 'string' ? v.trim() : String(v).trim()
    out[lk] = out[lk] && t ? `${out[lk]}, ${t}` : out[lk] || t
  }
  return out
}

const normalizeRoutePath = (value: string | null | undefined): string =>
  (value ?? '').split('?')[0]!.split('#')[0]!.replace(/\/+$/, '').toLowerCase()

function isDynamicPathSegment(seg: string, prevSeg: string): boolean {
  if (/^v\d+$/i.test(seg)) return false
  return (
    /^\d+$/.test(seg) ||
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg) ||
    /^[0-9a-f]{16,}$/i.test(seg) ||
    (/^[a-z0-9]+(?:[-_][a-z0-9]+)+$/i.test(seg) && /\d/.test(seg)) ||
    /^[a-z]{1,8}\d+$/i.test(seg) ||
    (ROUTE_COLLECTION_SEGMENT_RE.test(prevSeg) && !ROUTE_STATIC_ACTION_RE.test(seg))
  )
}

function normalizeRouteTemplate(value: string | null | undefined): string {
  const path = normalizeRoutePath(value)
  if (!path) return ''
  const parts = path.split('/').filter(Boolean)
  return `/${parts.map((seg, i) => (isDynamicPathSegment(seg, i > 0 ? parts[i - 1]! : '') ? ':id' : seg)).join('/')}`
}

function queryTail(pathAndQuery: string | null | undefined): string {
  if (!pathAndQuery) return ''
  const qIdx = pathAndQuery.indexOf('?')
  return qIdx < 0 ? '' : (pathAndQuery.slice(qIdx + 1).split('#')[0] ?? '')
}

function extractRawQueryKeys(pathAndQuery: string | null | undefined): Set<string> {
  const keys = new Set<string>()
  const raw = queryTail(pathAndQuery)
  if (!raw) return keys
  for (const pair of raw.split('&')) {
    if (!pair) continue
    const eq = pair.indexOf('=')
    const rawKey = (eq >= 0 ? pair.slice(0, eq) : pair).trim().toLowerCase()
    if (rawKey) keys.add(rawKey)
  }
  return keys
}

function extractTopLevelBodyKeys(requestJson: unknown): { hasBody: boolean; keys: Set<string> } {
  if (requestJson === undefined || requestJson === null || requestJson === '')
    return { hasBody: false, keys: new Set() }
  let parsed: unknown = requestJson
  if (typeof requestJson === 'string') {
    const trimmed = requestJson.trim()
    if (!trimmed) return { hasBody: false, keys: new Set() }
    try {
      parsed = JSON.parse(trimmed)
    } catch {
      return { hasBody: true, keys: new Set() }
    }
  }
  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
    const keys = new Set(
      Object.keys(parsed as Record<string, unknown>).map(k => k.trim().toLowerCase()),
    )
    return { hasBody: keys.size > 0, keys }
  }
  return { hasBody: true, keys: new Set() }
}

function parseQueryMap(pathAndQuery: string | null | undefined): Record<string, string> {
  const out: Record<string, string> = {}
  const raw = queryTail(pathAndQuery)
  if (raw) for (const [k, v] of new URLSearchParams(raw).entries()) out[k.trim().toLowerCase()] = v
  return out
}

function collectBodyEntries(
  value: unknown,
  prefix = '',
  depth = 0,
  out: Record<string, string> = {},
): Record<string, string> {
  if (depth > 4 || value === null || value === undefined) return out
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    if (prefix) out[prefix.toLowerCase()] = String(value)
    return out
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < Math.min(value.length, 16); i += 1)
      collectBodyEntries(value[i], `${prefix}[${i}]`, depth + 1, out)
  } else if (typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      collectBodyEntries(v, prefix ? `${prefix}.${k}` : k, depth + 1, out)
    }
  }
  return out
}

interface ExchangeStepShape {
  method: string
  route?: string
  pathAndQuery?: string
  status: number | null
  actor: { handle?: string | null; role?: string | null; auth?: string }
  requestHeaders?: Readonly<Record<string, string>> | null
  responseHeaders?: Readonly<Record<string, string>> | null
  requestJson?: unknown
  body?: string
  json?: unknown
}

function buildExchangeFromStep(
  id: string,
  step: ExchangeStepShape,
  extra?: Partial<ControlLegitimacyExchange>,
): ControlLegitimacyExchange {
  return {
    id,
    method: step.method,
    route: step.route ?? step.pathAndQuery ?? null,
    pathAndQuery: step.pathAndQuery ?? step.route ?? null,
    status: step.status,
    actorHandle: step.actor.handle ?? null,
    actorRole: step.actor.role ?? null,
    actorAuth: step.actor.auth ?? null,
    requestHeaders: step.requestHeaders ?? null,
    responseHeaders: step.responseHeaders ?? null,
    requestJson: step.requestJson,
    body: step.body ?? null,
    json: step.json,
    wireCredentialProvenance: null,
    ...extra,
  }
}

/** Host transcript entry -> `ControlLegitimacyExchange`. */
export function transcriptEntryToControlExchange(entry: {
  exchangeId: string
  origin?: string | null
  sessionId?: string | null
  consumedCapabilityId?: string | null
  consumedCapabilities?: readonly string[]
  wireCredentialProvenance?: Readonly<WireCredentialProvenance> | null
  timestampMs?: number
  step: ExchangeStepShape
}): ControlLegitimacyExchange {
  return buildExchangeFromStep(entry.exchangeId, entry.step, {
    ...(entry.origin ? { origin: entry.origin } : {}),
    sessionId: entry.sessionId ?? null,
    consumedCapabilityId: entry.consumedCapabilityId ?? null,
    consumedCapabilities: entry.consumedCapabilities,
    ...(entry.timestampMs !== undefined ? { timestampMs: entry.timestampMs } : {}),
    wireCredentialProvenance: entry.wireCredentialProvenance ?? null,
  })
}

/** `ImpactStep` (+ optional host wire credential provenance) -> `ControlLegitimacyExchange`. */
export function impactStepToControlExchange(
  step: ExchangeStepShape & {
    id: string
    origin?: string
    actor: { handle: string | null; role: string | null; auth: string }
  },
  wireCredentialProvenance?: Readonly<WireCredentialProvenance> | null,
): ControlLegitimacyExchange {
  return buildExchangeFromStep(step.id, step, {
    ...(step.origin ? { origin: step.origin } : {}),
    wireCredentialProvenance: wireCredentialProvenance ?? null,
  })
}

/** Return the first denied-control contract declared on an `OracleSpec`, if any. */
export function selectDeniedControlContract(spec: OracleSpec): OracleControlContract | null {
  for (const ctl of spec.controls) {
    const c = ctl.contract
    if (c && (c.mustBe === 'denied_401_or_403' || c.mustBe === 'denied_4xx')) return c
  }
  return null
}

/** True when an `OracleSpec` declares a denied negative-control contract. */
export const specDeclaresDeniedControl = (spec: OracleSpec): boolean =>
  selectDeniedControlContract(spec) !== null

/** `entry` carries no actor, session, capability or host wire credential (persona, jar, vault, caller auth, cookie). */
function isCredentialFreeOn(
  entry: ControlLegitimacyExchange,
  targetMethod: string,
  targetRoute: string,
): boolean {
  if ((entry.method ?? '').toUpperCase() !== targetMethod.toUpperCase()) return false
  if (normalizeRoutePath(entry.route ?? entry.pathAndQuery) !== normalizeRoutePath(targetRoute))
    return false
  if (normalizedAuthHandle(entry.actorHandle) !== null) return false
  if (entry.sessionId || capsOf(entry).length > 0) return false
  const wp = entry.wireCredentialProvenance
  return !(
    wp &&
    (wp.authenticated ||
      wp.authMutated ||
      wp.session ||
      wp.sources.length > 0 ||
      wp.headerNames.length > 0 ||
      wp.callerAuthHeaderNames.length > 0 ||
      wp.vaultHeaderNames.length > 0 ||
      wp.cookieNames.length > 0)
  )
}

/** Request headers outside the structural transport allowlists (present even when empty-valued). */
const nonTransportHeaders = (e: ControlLegitimacyExchange | null): Record<string, string> =>
  Object.fromEntries(
    Object.entries(canonicalHeaderMap(e?.requestHeaders)).filter(([k]) =>
      isNonTransportRequestHeader(k),
    ),
  )
/** Non-empty-valued query pairs (an empty key is left to the contract-parity extraneous-query stage). */
const queryPairs = (e: ControlLegitimacyExchange | null): string[] =>
  [...new URLSearchParams(queryTail(e?.pathAndQuery)).entries()]
    .filter(([, v]) => v.trim().length > 0)
    .map(([k, v]) => `${k}\u0000${v}`)
const requestBodyKey = (e: ControlLegitimacyExchange | null): string => {
  const j = e?.requestJson
  return j === undefined || j === null || j === '' ? '' : JSON.stringify(j)
}

/** `entry` drops (or changes) >= 1 request element of `probe`: a non-transport header, a query pair, or the body. */
function dropsProbeElement(
  entry: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
): boolean {
  const eh = canonicalHeaderMap(entry.requestHeaders),
    eq = queryPairs(entry),
    pb = requestBodyKey(probe)
  return (
    Object.entries(nonTransportHeaders(probe)).some(([k, v]) => eh[k] !== v) ||
    queryPairs(probe).some(p => !eq.includes(p)) ||
    (pb !== '' && requestBodyKey(entry) !== pb)
  )
}

/**
 * True when `entry` is a bare anonymous request on `method + route` (`R3-17`, structural, wordlist-free): credential-free,
 * zero non-transport request headers (any name outside `TRANSPORT_HEADERS` / volatile trace headers may carry a
 * credential or bypass, even when shared with the probe), and every query pair it sends is also sent, byte-identical, by
 * `probe`; its body is `probe`'s, or `probe`'s minus top-level carriers (`bodyProbeAdditions`). With no `probe` it sends
 * no query pair or body at all.
 */
export function isBareAnonymousAblationExchange(
  entry: ControlLegitimacyExchange,
  targetMethod: string,
  targetRoute: string,
  probe: ControlLegitimacyExchange | null = null,
): boolean {
  if (!isCredentialFreeOn(entry, targetMethod, targetRoute)) return false
  if (Object.keys(nonTransportHeaders(entry)).length > 0) return false
  const pq = queryPairs(probe)
  for (const pair of queryPairs(entry)) {
    const i = pq.indexOf(pair)
    if (i < 0) return false
    pq.splice(i, 1)
  }
  const eb = requestBodyKey(entry)
  return (
    eb === '' ||
    eb === requestBodyKey(probe) ||
    (probe !== null && bodyProbeAdditions(entry, probe) === true)
  )
}

/** Ablation arm of `probe`: a bare anonymous request that drops >= 1 probe element (never the probe replayed). */
const isStrictAnonymousAblation = (
  e: ControlLegitimacyExchange,
  method: string,
  route: string,
  probe: ControlLegitimacyExchange,
): boolean =>
  isBareAnonymousAblationExchange(e, method, route, probe) && dropsProbeElement(e, probe)

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)
type Carrier = { readonly v: string; readonly filled: boolean }
/** Structural request carriers: non-transport header, query key, top-level JSON body key (`null`: non-object body). */
function requestCarriers(e: ControlLegitimacyExchange): Map<string, Carrier> | null {
  const out = new Map<string, Carrier>()
  for (const [k, v] of Object.entries(nonTransportHeaders(e)))
    out.set(`h:${k}`, { v, filled: v.trim() !== '' })
  for (const [k, v] of new URLSearchParams(queryTail(e.pathAndQuery))) {
    const prev = out.get(`q:${k}`)
    out.set(`q:${k}`, {
      v: prev ? `${prev.v}\u0000${v}` : v,
      filled: !!prev?.filled || v.trim() !== '',
    })
  }
  const j = e.requestJson
  if (j === undefined || j === null || j === '') return out
  if (!isPlainObject(j)) return null
  for (const [k, v] of Object.entries(j)) {
    const s = JSON.stringify(v ?? null)
    out.set(`b:${k}`, { v: s, filled: !['null', '""', '{}', '[]'].includes(s.replace(/\s/g, '')) })
  }
  return out
}

/**
 * `w` adds a filled carrier the probe never sent, and a credential-free auth-denied sibling (same route, origin) that
 * differs from `w` ONLY in that carrier's filled value shows it value-gated: `w`'s `2xx` is a second differential (a
 * sibling bypass variant), not permit-all evidence. Without such a sibling, an extra carrier (`?page=2`) stays benign.
 */
function isValueGatedSiblingDifferential(
  w: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  allEntries: readonly ControlLegitimacyExchange[],
  method: string,
  route: string,
): boolean {
  const W = requestCarriers(w),
    P = requestCarriers(probe)
  if (!W || !P) return false
  const siblings = allEntries.flatMap(s => {
    const S =
      isHttpAuthDenied(s.status) &&
      isCredentialFreeOn(s, method, route) &&
      evaluateOriginParity(s, probe).ok
        ? requestCarriers(s)
        : null
    return S && S.size === W.size ? [S] : []
  })
  return [...W].some(
    ([k, wv]) =>
      wv.filled &&
      !P.get(k)?.filled &&
      siblings.some(S => {
        const sv = S.get(k)
        return (
          !!sv?.filled &&
          sv.v !== wv.v &&
          [...W].every(([c, x]) => c === k || (S.has(c) && S.get(c)!.v === x.v))
        )
      }),
  )
}

/**
 * Permit-all witness: a credential-free request that drops >= 1 probe element (loose on purpose, extra headers / params
 * allowed: a `2xx` witness can only reject), or a request that sends nothing beyond transport headers at all. A request
 * re-carrying a probe-differential value is never credential-free (`recarriesProbeDifferentialValue`), and a
 * value-gated sibling differential is not permit-all (`isValueGatedSiblingDifferential`).
 */
const isAnonymousAblationWitness = (
  e: ControlLegitimacyExchange,
  method: string,
  route: string,
  probe: ControlLegitimacyExchange,
  differential: ReadonlySet<string>,
  allEntries: readonly ControlLegitimacyExchange[],
): boolean =>
  isCredentialFreeOn(e, method, route) &&
  !recarriesProbeDifferentialValue(e, differential) &&
  (dropsProbeElement(e, probe) || isBareAnonymousAblationExchange(e, method, route)) &&
  !isValueGatedSiblingDifferential(e, probe, allEntries, method, route)

/** Diagnostic only (names, never values): filled carriers the witness adds over the probe and how to discount them. */
function addedCarrierHint(w: ControlLegitimacyExchange, probe: ControlLegitimacyExchange): string {
  const W = requestCarriers(w),
    P = requestCarriers(probe)
  const added =
    W && P ? [...W].filter(([k, v]) => v.filled && !P.get(k)?.filled).map(([k]) => k) : []
  return added.length === 0
    ? ''
    : ` The witness adds carrier(s) ${added.join(', ')} the probe never sent; its 2xx is discounted only when a ` +
        'credential-free 401/403 sibling on the route differs from it solely in one such carrier value.'
}

const PATH_LEAVING_REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308])
const REDIRECT_RESOLVE_BASE = 'http://control-legitimacy.invalid'

/** Fixed-point percent-decoded (`%252F` -> `/`), `;`-param-stripped, trailing-junk-trimmed, dot-resolved, case-folded segments. */
function canonicalPathSegments(pathname: string): string[] | null {
  let cur = pathname
  for (;;) {
    let next: string
    try {
      next = decodeURIComponent(cur)
    } catch {
      return null
    }
    if (next === cur) break
    cur = next
  }
  const out: string[] = []
  for (const raw of cur.replace(/\\/g, '/').split('/')) {
    const seg = raw
      .split(';')[0]!
      .replace(/[\s.\u0000-\u001f]+$/, '')
      .toLowerCase()
    if (raw.trim() === '..') out.pop()
    else if (seg && raw.trim() !== '.') out.push(seg)
  }
  return out
}

/**
 * Structural (wordlist-free) anonymous login-redirect control: a strictly anonymous `301/302/303/307/308` on the probe's
 * exact method + route whose single resolved http(s) `Location` leaves the probed path. Fails closed on a missing/duplicate/
 * unparseable/non-http(s) `Location` and on canonicalization redirects that never prove an authentication gate: same path,
 * descendant (trailing-slash / index) or any target path segment carrying the probed final segment as a delimited token
 * (prefix insert / strip / swap, slug or format suffix, re-root + slug append).
 */
export function isAnonymousPathLeavingRedirect(
  entry: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
): boolean {
  if (typeof entry.status !== 'number' || !PATH_LEAVING_REDIRECT_STATUSES.has(entry.status))
    return false
  const method = (probe.method ?? '').toUpperCase(),
    route = normalizeRoutePath(probe.route ?? probe.pathAndQuery)
  if (!method || !route || !isBareAnonymousAblationExchange(entry, method, route, probe))
    return false
  if (['cookie', 'bearer', 'header'].includes((entry.actorAuth ?? '').trim().toLowerCase()))
    return false
  const locations = Object.entries(entry.responseHeaders ?? {}).filter(
    ([k]) => k.trim().toLowerCase() === 'location',
  )
  const location =
    locations.length === 1 && typeof locations[0]![1] === 'string' ? locations[0]![1].trim() : ''
  if (!location) return false
  let source: URL, target: URL
  try {
    source = new URL(entry.pathAndQuery ?? entry.route ?? '', REDIRECT_RESOLVE_BASE)
    target = new URL(location, source)
  } catch {
    return false
  }
  if (target.protocol !== 'http:' && target.protocol !== 'https:') return false
  const from = canonicalPathSegments(source.pathname),
    to = canonicalPathSegments(target.pathname)
  if (!from || !to || from.length === 0) return false
  const last = from[from.length - 1]!
  return !from.every((seg, i) => to[i] === seg) && !to.some(seg => carriesDelimitedToken(seg, last))
}

/** `seg` equals `token` or embeds it between non-alphanumeric bounds (slug `123-title`, format `123.json`, `title-123`). */
function carriesDelimitedToken(seg: string, token: string): boolean {
  for (let i = seg.indexOf(token); i >= 0; i = seg.indexOf(token, i + 1)) {
    if (
      !/[\p{L}\p{N}]/u.test(seg[i - 1] ?? '') &&
      !/[\p{L}\p{N}]/u.test(seg[i + token.length] ?? '')
    )
      return true
  }
  return false
}

type AuthBypassControlEntry = Parameters<typeof transcriptEntryToControlExchange>[0]

/** `auth_bypass` denied control for `probe`: a `401/403`, or an {@link isAnonymousPathLeavingRedirect} login redirect. */
export function authBypassDenies(
  control: AuthBypassControlEntry,
  probe: AuthBypassControlEntry,
): boolean {
  return (
    isHttpAuthDenied(control.step.status) ||
    isAnonymousPathLeavingRedirect(
      transcriptEntryToControlExchange(control),
      transcriptEntryToControlExchange(probe),
    )
  )
}

function checkProbeHostCredentialEscalation(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  allEntries: readonly ControlLegitimacyExchange[],
): string | null {
  const ctlHandle = normalizedAuthHandle(control.actorHandle),
    prbHandle = normalizedAuthHandle(probe.actorHandle)
  if (prbHandle !== null && prbHandle !== ctlHandle) {
    if (ctlHandle === null) {
      return `Normal authenticated persona "${probe.actorHandle}" crossing an unauthenticated 401 is standard login, not an authentication bypass.`
    }
    return authRej(
      `probe used a different authenticated persona ("${probe.actorHandle}" vs control "${control.actorHandle}"); ` +
        'switching personas is not an authentication bypass.',
    )
  }
  if (authRoleRank(probe.actorRole) > authRoleRank(control.actorRole)) {
    return authRej(
      `probe carried higher role privileges ("${probe.actorRole}" vs control "${control.actorRole ?? 'none'}"); ` +
        'normal RBAC is not an authentication bypass.',
    )
  }
  const ctlCaps = new Set(capsOf(control))
  if (capsOf(probe).some(cap => !ctlCaps.has(cap))) {
    return authRej(
      'probe carried a host-sealed capability that the control lacked (authenticated session reuse is not an authentication bypass).',
    )
  }
  const ctlHeaders = canonicalHeaderMap(control.requestHeaders),
    prbHeaders = canonicalHeaderMap(probe.requestHeaders)
  if (
    Object.entries(prbHeaders).some(
      ([k, v]) => SEALED_OR_VAULT_MARKER_RE.test(v) && ctlHeaders[k] !== v,
    )
  ) {
    return authRej(
      'probe carried a sealed capability or vault credential header that the control lacked.',
    )
  }
  const cookieErr = checkDifferentialCookies(control, probe, ctlHeaders, prbHeaders, allEntries)
  if (cookieErr) return cookieErr
  const ctlSessionId = control.sessionId ?? control.wireCredentialProvenance?.session ?? null
  const prbSessionId = probe.sessionId ?? probe.wireCredentialProvenance?.session ?? null
  if (prbSessionId && prbSessionId !== ctlSessionId) {
    return authRej('probe used an authenticated session jar that the control lacked.')
  }
  const ctlWire = control.wireCredentialProvenance,
    prbWire = probe.wireCredentialProvenance
  if (prbWire) {
    const ctlSources = new Set(ctlWire?.sources ?? [])
    const ctlVaultHeaders = toLowerSet(ctlWire?.vaultHeaderNames)
    const ctlVaultCookies = toLowerSet(ctlWire?.vaultCookieNames)
    const ctlJarCookies = toLowerSet(ctlWire?.jarCookieNames)
    const ctlWireCookies = toLowerSet(ctlWire?.cookieNames)
    const prbWireHandle = normalizedAuthHandle(prbWire.personaHandle)
    const ctlWireHandle = normalizedAuthHandle(ctlWire?.personaHandle ?? control.actorHandle)
    if (
      prbWire.sources.includes('persona_vault') ||
      prbWire.vaultHeaderNames.length > 0 ||
      prbWire.vaultCookieNames.length > 0 ||
      prbWireHandle !== null
    ) {
      if (
        !ctlSources.has('persona_vault') ||
        (prbWireHandle !== null && prbWireHandle !== ctlWireHandle) ||
        prbWire.vaultHeaderNames.some(h => !ctlVaultHeaders.has(h.toLowerCase())) ||
        prbWire.vaultCookieNames.some(c => !ctlVaultCookies.has(c.toLowerCase()))
      ) {
        return `${wireRej('carried host persona-vault credentials')} (normal authentication is not an authentication bypass).`
      }
    }
    if (
      prbWire.sources.includes('session_jar') ||
      prbWire.jarCookieNames.length > 0 ||
      prbWire.session
    ) {
      if (
        (prbWire.session && prbWire.session !== ctlSessionId) ||
        prbWire.jarCookieNames.some(c => !ctlJarCookies.has(c.toLowerCase())) ||
        (prbWire.sources.includes('session_jar') && !ctlSources.has('session_jar'))
      ) {
        return `${wireRej('carried session-jar credentials')} (session-jar authentication is not an authentication bypass).`
      }
    }
    if (prbWire.sources.includes('ephemeral_observed') && !ctlSources.has('ephemeral_observed')) {
      return `${wireRej('replayed host-observed ephemeral credentials')}.`
    }
    if (prbWire.cookieNames.some(c => !ctlWireCookies.has(c.toLowerCase()))) {
      return `${wireRej('transmitted cookie(s) on the wire')}.`
    }
  }
  return checkPriorIssuedLoginToken(control, probe, ctlHeaders, prbHeaders, allEntries)
}

function checkPriorIssuedLoginToken(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  ctlHeaders: Record<string, string>,
  prbHeaders: Record<string, string>,
  allEntries: readonly ControlLegitimacyExchange[],
): string | null {
  if (allEntries.length === 0) return null
  const candidateTokens = new Set<string>()
  const addCandidate = (raw: string | undefined) => {
    if (!raw) return
    const stripped = raw.replace(/^(?:Bearer|Token|Basic|ApiKey)\s+/i, '').trim()
    if (stripped.length >= 12) candidateTokens.add(stripped)
  }
  for (const [k, v] of Object.entries(prbHeaders)) {
    if (k !== 'cookie' && isNonTransportRequestHeader(k) && v !== ctlHeaders[k]) addCandidate(v)
  }
  for (const [, v] of differentialCookiePairs(ctlHeaders.cookie, prbHeaders.cookie)) addCandidate(v)
  const ctlQuery = parseQueryMap(control.pathAndQuery)
  for (const [k, v] of Object.entries(parseQueryMap(probe.pathAndQuery)))
    if (v !== ctlQuery[k]) addCandidate(v)
  const ctlBody = collectBodyEntries(control.requestJson)
  for (const [k, v] of Object.entries(collectBodyEntries(probe.requestJson)))
    if (v !== ctlBody[k]) addCandidate(v)
  if (candidateTokens.size === 0) return null
  for (const prior of allEntries) {
    if (prior.id === probe.id || prior.id === control.id || !is2xxStatus(prior.status)) continue
    const priorRequest = requestText(prior)
    const priorBody =
      typeof prior.body === 'string'
        ? prior.body
        : prior.json !== undefined
          ? JSON.stringify(prior.json)
          : ''
    const priorRespHeaders = Object.values(prior.responseHeaders ?? {}).join('\n')
    for (const rawToken of candidateTokens) {
      // A response echoing a token its own request already sent reflects it; it never issued it.
      if (priorRequest.includes(rawToken)) continue
      if (priorBody.includes(rawToken) || priorRespHeaders.includes(rawToken)) {
        return (
          'Auth bypass rejected: probe used a credential issued by a prior 2xx login/token exchange in the host transcript ' +
          '(normal authentication, not a bypass).'
        )
      }
    }
  }
  return null
}

/** Raw request carrier text (path + query, header values, body) for echo detection. */
const requestText = (e: ControlLegitimacyExchange): string =>
  [
    e.pathAndQuery ?? '',
    ...Object.values(e.requestHeaders ?? {}),
    typeof e.requestJson === 'string' ? e.requestJson : JSON.stringify(e.requestJson ?? null),
  ].join('\n')

/** `[name, value]` pairs of a `Cookie` header (`;` / `,` split); a valueless fragment gets name `''`. */
function cookiePairs(header: string | undefined): Array<readonly [string, string]> {
  return (header ?? '')
    .split(/[;,]/)
    .map(s => s.trim())
    .filter(Boolean)
    .map(s => {
      const i = s.indexOf('=')
      return i < 0 ? (['', s] as const) : ([s.slice(0, i).trim(), s.slice(i + 1).trim()] as const)
    })
}

/** Probe cookie pairs the control did not carry byte-identically (the shared baseline is never differential). */
export function differentialCookiePairs(
  ctlCookie: string | undefined,
  prbCookie: string | undefined,
): Array<readonly [string, string]> {
  const ctl = new Set(cookiePairs(ctlCookie).map(([n, v]) => `${n}=${v}`))
  return cookiePairs(prbCookie).filter(([n, v]) => !ctl.has(`${n}=${v}`))
}

/** True when `text` holds the cookie pair `pair` delimited as a whole cookie (start / `;` / `,` / space / newline). */
function holdsCookiePair(text: string, pair: string): boolean {
  for (let i = text.indexOf(pair); i >= 0; i = text.indexOf(pair, i + 1)) {
    const before = text[i - 1],
      after = text[i + pair.length]
    if (
      (before === undefined || /[\s;,]/.test(before)) &&
      (after === undefined || /[\s;,]/.test(after))
    )
      return true
  }
  return false
}

/**
 * Cookie pair `name=value` came from the target or host, not the caller: some exchange other than `skipId` set it via
 * `Set-Cookie` (any status, a login `302` included) while its own request did not already send it (echo, not issuance),
 * or carried it as a host-attached session-jar / persona-vault cookie.
 */
function isTargetIssuedOrHostAttachedCookie(
  name: string,
  value: string,
  skipId: string,
  allEntries: readonly ControlLegitimacyExchange[],
): boolean {
  const pair = `${name}=${value}`
  return allEntries.some(e => {
    if (e.id === skipId) return false
    const req = canonicalHeaderMap(e.requestHeaders).cookie ?? ''
    const sent = holdsCookiePair(req, pair)
    const wp = e.wireCredentialProvenance
    if (sent && [...(wp?.jarCookieNames ?? []), ...(wp?.vaultCookieNames ?? [])].includes(name))
      return true
    const setCookie = Object.entries(e.responseHeaders ?? {})
      .filter(([k]) => k.trim().toLowerCase() === 'set-cookie')
      .map(([, v]) => String(v))
      .join('\n')
    return !sent && holdsCookiePair(setCookie, pair)
  })
}

/** Exact non-cookie values (header, query, body leaf) and cookie values the control request itself carried. */
function controlCarriedValues(
  control: ControlLegitimacyExchange,
  ctlHeaders: Record<string, string>,
): Set<string> {
  const out = new Set<string>()
  for (const [k, v] of Object.entries(ctlHeaders)) if (k !== 'cookie') out.add(v.trim())
  for (const [, v] of cookiePairs(ctlHeaders.cookie)) out.add(v)
  for (const v of Object.values(parseQueryMap(control.pathAndQuery))) out.add(v)
  for (const v of Object.values(collectBodyEntries(control.requestJson))) out.add(v)
  out.delete('')
  return out
}

/**
 * Per-cookie differential (wordlist-free): cookies the denied control carried byte-identically are the shared baseline.
 * A probe cookie name the control never carried is a session the control lacked (rejects). A changed value of a control
 * cookie is a forged-credential differential only when the control's value is genuine (target-issued or host-attached)
 * and the probe's value is neither (a replayed issued / attached credential is authentication, not a bypass).
 */
function checkDifferentialCookies(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  ctlHeaders: Record<string, string>,
  prbHeaders: Record<string, string>,
  allEntries: readonly ControlLegitimacyExchange[],
): string | null {
  const diff = differentialCookiePairs(ctlHeaders.cookie, prbHeaders.cookie)
  if (diff.length === 0) return null
  const ctlValues = new Map<string, string[]>()
  for (const [n, v] of cookiePairs(ctlHeaders.cookie))
    ctlValues.set(n, [...(ctlValues.get(n) ?? []), v])
  if (diff.some(([n]) => n === '' || !ctlValues.has(n))) {
    return authRej(
      'probe carried a session cookie that the control lacked (session-jar authentication is not an authentication bypass).',
    )
  }
  const ctlCarried = controlCarriedValues(control, ctlHeaders)
  for (const [n, v] of diff) {
    if (v && ctlCarried.has(v)) {
      return authRej(
        `probe re-carried in control cookie "${n}" a value the denied control already sent in another carrier ` +
          '(a carrier mismatch denied the control, not an authentication boundary; nothing was forged).',
      )
    }
    if (
      !ctlValues.get(n)!.some(cv => isTargetIssuedOrHostAttachedCookie(n, cv, probe.id, allEntries))
    ) {
      return authRej(
        `probe changed control cookie "${n}" whose control value no exchange shows the target issuing or the host ` +
          'attaching (no genuine baseline credential was tampered).',
      )
    }
    if (isTargetIssuedOrHostAttachedCookie(n, v, probe.id, allEntries)) {
      return authRej(
        `probe replaced control cookie "${n}" with a value the target issued or the host attached elsewhere ` +
          '(replaying an issued credential is authentication, not a forged-credential bypass).',
      )
    }
  }
  return null
}

function isAllowedExtraControlKey(key: string, allowed: ReadonlySet<string>): boolean {
  return (
    (allowed.has('signature_or_scope') && SIG_OR_SCOPE_PARAM_RE.test(key)) ||
    (allowed.has('persona_or_tenant') && TENANT_OR_PRINCIPAL_PARAM_RE.test(key)) ||
    (allowed.has('role_privilege') && ROLE_PARAM_RE.test(key))
  )
}

function hasSharedSealedCapability(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
): boolean {
  const ctlCaps = new Set(capsOf(control))
  return ctlCaps.size > 0 && capsOf(probe).some(cap => ctlCaps.has(cap))
}

function checkControlContractParity(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange | null | undefined,
  contract: OracleControlContract,
): string | null {
  const normCarrier = (ex: ControlLegitimacyExchange) =>
    normalizeRequestCarrier(
      {
        pathAndQuery: ex.pathAndQuery ?? ex.route ?? null,
        requestJson: ex.requestJson,
        requestHeaders: ex.requestHeaders ?? null,
      },
      { strictJson: true },
    )
  const ctlCarrier = normCarrier(control)
  const prbCarrier = probe ? normCarrier(probe) : null
  if (ctlCarrier.malformedEscape && !prbCarrier?.malformedEscape) {
    return r317(
      `control carries malformed request encoding/JSON (${ctlCarrier.malformedReason ?? 'malformed_carrier'}) ` +
        'absent from the probe (self-sabotaged control).',
    )
  }
  const isDeniedStatus =
    (typeof control.status === 'number' && control.status >= 400 && control.status < 500) ||
    (probe != null && isAnonymousPathLeavingRedirect(control, probe))
  if (!probe || !isDeniedStatus) return null

  const allowed = new Set<string>(contract.differsOnlyIn)
  const differsStr = contract.differsOnlyIn.join(', ')
  const isCapCrossSurfaceRevocation =
    contract.role === 'denied_revoked' &&
    isHttpAuthDenied(control.status) &&
    hasSharedSealedCapability(control, probe)

  const ctlMethod = (control.method ?? '').trim().toUpperCase()
  const prbMethod = (probe.method ?? '').trim().toUpperCase()
  const isLegitDeniedReadForMutatingProbe =
    contract.role === 'denied_unauthorized' &&
    (isHttpDeniedOrNotFound(control.status) || control.status === 405) &&
    (ctlMethod === 'GET' || ctlMethod === 'HEAD') &&
    (prbMethod === 'POST' || prbMethod === 'PUT' || prbMethod === 'PATCH' || prbMethod === 'DELETE')
  if (
    ctlMethod &&
    prbMethod &&
    ctlMethod !== prbMethod &&
    !isLegitDeniedReadForMutatingProbe &&
    !isCapCrossSurfaceRevocation
  ) {
    return r317(
      `denied control method "${ctlMethod}" differs from probe method "${prbMethod}", which is outside contract.differsOnlyIn (${differsStr}).`,
    )
  }

  const ctlRouteRaw = control.route ?? control.pathAndQuery,
    prbRouteRaw = probe.route ?? probe.pathAndQuery
  if (ctlRouteRaw && prbRouteRaw && !isCapCrossSurfaceRevocation) {
    const normR =
      contract.role === 'denied_unauthenticated' ? normalizeRoutePath : normalizeRouteTemplate
    const ctlRoute = normR(ctlRouteRaw),
      prbRoute = normR(prbRouteRaw)
    // A collection-level mutation binds a denied single-object read of the same principal only by the verbatim id.
    const deniedObjectId = addressedObjectId(control.pathAndQuery ?? control.route)
    const isSameObjectBulkMutation =
      isLegitDeniedReadForMutatingProbe &&
      deniedObjectId !== null &&
      isSamePrincipal(control, probe) &&
      isCollectionLevelRoute(ctlRoute, prbRoute) &&
      bodyTargetsOnlyObject(
        probe.requestJson,
        deniedObjectId,
        allowed.has('request_payload') ? 'allowed' : 'forbidden',
      )
    const routeMatches =
      ctlRoute === prbRoute ||
      isSameObjectBulkMutation ||
      (isLegitDeniedReadForMutatingProbe &&
        ctlRoute.length > 1 &&
        prbRoute.startsWith(`${ctlRoute}/`))
    if (ctlRoute && prbRoute && !routeMatches) {
      return r317(
        `denied control route "${ctlRoute}" does not match probe route "${prbRoute}" (outside contract.differsOnlyIn: ${differsStr}).`,
      )
    }
    // RT-authz #3 (+R3-05 review: `?id=A` denied, `?id=B` served): one principal denied on an object, served a sibling: not crossed.
    const ctlPath = normalizeRoutePath(control.pathAndQuery ?? control.route),
      prbPath = normalizeRoutePath(probe.pathAndQuery ?? probe.route)
    const who = normalizedAuthHandle(control.actorHandle),
      swap = swapsQueryObjectId(control.pathAndQuery, probe.pathAndQuery)
    if (
      who &&
      who === normalizedAuthHandle(probe.actorHandle) &&
      ctlRoute === prbRoute &&
      (ctlPath !== prbPath || swap)
    ) {
      return r317(
        `same principal denied on "${control.pathAndQuery ?? ctlPath}" was served sibling object "${probe.pathAndQuery ?? prbPath}" (not crossed)`,
      )
    }
  }

  const prbQueryKeys = extractRawQueryKeys(probe.pathAndQuery ?? probe.route)
  const extraQueryKeys = [...extractRawQueryKeys(control.pathAndQuery ?? control.route)].filter(
    k => !prbQueryKeys.has(k) && !isAllowedExtraControlKey(k, allowed),
  )
  if (extraQueryKeys.length > 0) {
    return r317(
      `denied control adds extraneous query parameter(s) [${extraQueryKeys.join(', ')}] ` +
        `absent from the probe (outside contract.differsOnlyIn: ${differsStr}).`,
    )
  }

  if (!allowed.has('request_payload') && !allowed.has('signature_or_scope')) {
    const ctlBody = extractTopLevelBodyKeys(control.requestJson),
      prbBody = extractTopLevelBodyKeys(probe.requestJson)
    if (ctlBody.hasBody && !prbBody.hasBody) {
      return r317(
        `denied control carries a request body absent from the probe (outside contract.differsOnlyIn: ${differsStr}).`,
      )
    }
    if (ctlBody.keys.size > 0) {
      const extraBodyKeys = [...ctlBody.keys].filter(
        k => !prbBody.keys.has(k) && !isAllowedExtraControlKey(k, allowed),
      )
      if (extraBodyKeys.length > 0) {
        return r317(
          `denied control adds extraneous request body field(s) [${extraBodyKeys.join(', ')}] ` +
            `absent from the probe (outside contract.differsOnlyIn: ${differsStr}).`,
        )
      }
    }
  }
  return null
}

/**
 * SE-53-09: a denied same-verb control that drops a non-credential request header the probe carried (e.g. an
 * anti-forgery token) is denied by its own omission, not by the boundary. Exempt: principal credentials (the canonical
 * credential vocabulary or host-attested custody names: the persona axis), bypass-axis contracts, and representation
 * metadata on a payload-axis contract. No header-name wordlist (`AUTH-BYPASS-STRUCTURAL-NON-TRANSPORT`).
 */
function controlOmittedProbeHeaders(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  contract: OracleControlContract,
): string[] {
  const axes = contract.differsOnlyIn
  if (
    !control.requestHeaders ||
    contract.role === 'denied_unauthenticated' ||
    axes.includes('bypass_artifact') ||
    axes.includes('cache_poison_input') ||
    !outcomeIsClientRejection(foldStatus(control.status)) ||
    (control.method ?? '').trim().toUpperCase() !== (probe.method ?? '').trim().toUpperCase() ||
    (contract.role === 'denied_revoked' && hasSharedSealedCapability(control, probe))
  )
    return []
  const ctl = canonicalHeaderMap(control.requestHeaders),
    prb = canonicalHeaderMap(probe.requestHeaders),
    wp = probe.wireCredentialProvenance
  const credential = toLowerSet([
    ...(wp?.callerAuthHeaderNames ?? []),
    ...(wp?.vaultHeaderNames ?? []),
  ])
  const payloadAxis = axes.includes('request_payload')
  return Object.keys(prb)
    .filter(
      k =>
        Boolean(prb[k]) &&
        !ctl[k] &&
        !isPrincipalCredentialHeader(k, credential) &&
        !(payloadAxis && k.startsWith('content-')),
    )
    .sort()
}

/**
 * `AUTH-BYPASS-STRUCTURAL-NON-TRANSPORT` (R3-05 review 4), no header-name wordlist. `authenticated`: the control carries
 * a principal (`persona`, caller auth, a session, or a non-empty principal credential header: the canonical vocabulary
 * or the control's attested custody names), so no anonymous ablation backstops the pair. `probeChanges`: the probe adds
 * or changes a non-empty non-cookie principal credential header. Under an unchanged principal any other added header
 * (a scope / workspace selector) is an ordinary request difference, not an authentication bypass.
 */
export function authBypassControlPrincipal(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  persona: boolean,
): { readonly authenticated: boolean; readonly probeChanges: boolean } {
  const wp = control.wireCredentialProvenance
  const attested = toLowerSet([
    ...(wp?.callerAuthHeaderNames ?? []),
    ...(wp?.vaultHeaderNames ?? []),
  ])
  const principal = (k: string): boolean => isPrincipalCredentialHeader(k, attested)
  const ctl = canonicalHeaderMap(control.requestHeaders),
    prb = canonicalHeaderMap(probe.requestHeaders)
  return {
    authenticated:
      persona ||
      ['cookie', 'bearer', 'header'].includes((control.actorAuth ?? '').trim().toLowerCase()) ||
      Boolean(control.sessionId || wp?.authenticated || wp?.session) ||
      Object.entries(ctl).some(([k, v]) => v && principal(k)),
    // A changed control cookie value is a principal change (its provenance is vetted by control legitimacy first).
    probeChanges:
      Object.entries(prb).some(([k, v]) => k !== 'cookie' && v && v !== ctl[k] && principal(k)) ||
      differentialCookiePairs(ctl.cookie, prb.cookie).length > 0,
  }
}

/** RFC 9110 §9 method tokens (exact upper-case wire grammar). */
const HTTP_METHOD_TOKENS: ReadonlySet<string> = new Set(
  'GET HEAD POST PUT PATCH DELETE OPTIONS TRACE CONNECT QUERY'.split(' '),
)
const ANTI_FORGERY_HEADERS: ReadonlySet<string> = new Set(ANTI_FORGERY_HEADER_NAMES)

/**
 * `AUTH-BYPASS-STRUCTURAL-NON-TRANSPORT` (R3-05 review): an element the probe adds or changes over the control that
 * re-shapes the operation, not the principal. That is an anti-forgery header, or any header, query or body value that
 * names a different RFC 9110 method (a method-override carrier, e.g. a denied `POST` re-routed to a public `GET`). The
 * control's denial is then its own omission. Rejection only: it never admits a pair.
 */
function probeOperationShapingAddition(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  ctlHeaders: Record<string, string>,
  prbHeaders: Record<string, string>,
): string | null {
  const method = (probe.method ?? '').trim().toUpperCase()
  const overrides = (v: string): boolean => {
    const t = v.trim().toUpperCase()
    return t !== method && HTTP_METHOD_TOKENS.has(t)
  }
  for (const [k, v] of Object.entries(prbHeaders)) {
    if (!v || v === ctlHeaders[k]) continue
    if (ANTI_FORGERY_HEADERS.has(k)) return 'anti-forgery header'
    if (overrides(v)) return 'method-override header'
  }
  const ctlQuery = parseQueryMap(control.pathAndQuery),
    ctlBody = collectBodyEntries(control.requestJson)
  if (
    Object.entries(parseQueryMap(probe.pathAndQuery)).some(
      ([k, v]) => v !== ctlQuery[k] && overrides(v),
    ) ||
    Object.entries(collectBodyEntries(probe.requestJson)).some(
      ([k, v]) => v !== ctlBody[k] && overrides(v),
    )
  )
    return 'method-override parameter'
  return probeResourceSelectorAddition(control, probe, ctlQuery, ctlBody)
}

const leafKeyOf = (path: string): string =>
  (path.split('.').pop() ?? '').replace(/\[\d+\]$/, '').toLowerCase()
const probeResponseLeaves = (probe: ControlLegitimacyExchange): Record<string, string> => {
  if (probe.json !== undefined) return collectBodyEntries(probe.json)
  try {
    return collectBodyEntries(JSON.parse((probe.body ?? '').trim()))
  } catch {
    return {}
  }
}

/**
 * `AUTH-BYPASS-STRUCTURAL-NON-TRANSPORT` (R3-05 review): a query pair or body leaf the probe adds over the control whose
 * value the probe's own response answers as a JSON leaf (the same leaf key, or any leaf when the value is a >= 3-char
 * non-literal token) addresses the returned resource (`?slug=x` -> `{post:{slug:x}}`), not the principal. The bare
 * control asked for a different resource, so its denial proves nothing about this one. Rejection only, key-name free.
 */
function probeResourceSelectorAddition(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  ctlQuery: Record<string, string>,
  ctlBody: Record<string, string>,
): string | null {
  const leaves = Object.entries(probeResponseLeaves(probe)).map(
    ([p, v]) => [leafKeyOf(p), v.trim().toLowerCase()] as const,
  )
  if (leaves.length === 0) return null
  const answered = (key: string, raw: string): boolean => {
    const v = raw.trim().toLowerCase(),
      k = leafKeyOf(key)
    if (!v) return false
    const loose = v.length >= 3 && !['true', 'false', 'null'].includes(v)
    return leaves.some(([lk, lv]) => lv === v && (loose || lk === k))
  }
  const added = (prb: Record<string, string>, ctl: Record<string, string>): boolean =>
    Object.entries(prb).some(([k, v]) => v !== ctl[k] && answered(k, v))
  if (added(parseQueryMap(probe.pathAndQuery), ctlQuery)) return 'resource-selector query pair'
  if (added(collectBodyEntries(probe.requestJson), ctlBody)) return 'resource-selector body field'
  return null
}

function checkControlSelfSabotage(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange | null | undefined,
  contract: OracleControlContract,
  boundaryClass?: 'auth' | 'access' | 'mfa' | 'other',
): string | null {
  const ctlHeaders = canonicalHeaderMap(control.requestHeaders),
    prbHeaders = canonicalHeaderMap(probe?.requestHeaders)
  const ctlWire = control.wireCredentialProvenance,
    prbWire = probe?.wireCredentialProvenance
  if (
    Object.values(ctlHeaders).some(v => SYNTH_INVALID_CRED_RE.test(v)) ||
    (Boolean(ctlWire?.authMutated) && contract.role !== 'denied_tampered')
  ) {
    return sabotage(
      'synthetic invalid credentials are allowed strictly on the probe arm and never as a negative control',
    )
  }
  const parityErr = checkControlContractParity(control, probe, contract)
  if (parityErr) return parityErr
  const omitted = probe ? controlOmittedProbeHeaders(control, probe, contract) : []
  if (omitted.length > 0) {
    return r317(
      `denied control omits request header(s) [${omitted.join(', ')}] the same-verb probe carried ` +
        '(self-sabotaged control).',
    )
  }
  if (
    !(
      contract.role === 'denied_unauthenticated' ||
      boundaryClass === 'auth' ||
      boundaryClass === 'mfa'
    ) ||
    !probe
  )
    return null

  for (const [k, v] of Object.entries(ctlHeaders)) {
    if (!v) continue
    if (k === 'cookie') {
      if (!(prbHeaders.cookie ?? '').trim())
        return sabotage('control carried a cookie absent from the probe')
      continue
    }
    if (isNonTransportRequestHeader(k) && !(prbHeaders[k] ?? '').trim()) {
      return sabotage('control carried an extra non-transport header absent from the probe')
    }
  }
  const shaping = probeOperationShapingAddition(control, probe, ctlHeaders, prbHeaders)
  if (shaping) return sabotage(`control omitted the probe's ${shaping}`)
  if (ctlWire) {
    const prbCallerHeaders = toLowerSet(prbWire?.callerAuthHeaderNames)
    const prbAllHeaderKeys = new Set(
      Object.keys(prbHeaders).filter(k => (prbHeaders[k] ?? '').length > 0),
    )
    if (
      ctlWire.callerAuthHeaderNames.some(h => {
        const lh = h.toLowerCase()
        return lh !== 'cookie' && !prbCallerHeaders.has(lh) && !prbAllHeaderKeys.has(lh)
      })
    )
      return wireSabotage('an extra caller auth header')
    const prbVaultHeaders = toLowerSet(prbWire?.vaultHeaderNames)
    if (ctlWire.vaultHeaderNames.some(h => !prbVaultHeaders.has(h.toLowerCase())))
      return wireSabotage('a vault auth header')
    const prbWireCookies = toLowerSet(prbWire?.cookieNames)
    if (
      ctlWire.cookieNames.some(c => !prbWireCookies.has(c.toLowerCase())) &&
      !(prbHeaders.cookie ?? '').trim()
    ) {
      return wireSabotage('a cookie')
    }
  }
  if (
    normalizedAuthHandle(control.actorHandle) !== null &&
    normalizedAuthHandle(probe.actorHandle) === null
  ) {
    return sabotage('control carried an authenticated persona that the anonymous probe lacked')
  }
  if (
    (control.sessionId ?? ctlWire?.session ?? null) &&
    !(probe.sessionId ?? prbWire?.session ?? null)
  ) {
    return sabotage('control carried a session jar that the probe lacked')
  }
  return null
}

const recordedRequest = (e: ControlLegitimacyExchange): RecordedRequest => ({
  origin: e.origin ?? '',
  method: e.method ?? '',
  pathAndQuery: e.pathAndQuery ?? e.route ?? '',
  requestHeaders: e.requestHeaders ?? null,
  requestBody: e.requestJson,
})

function checkAnonymousAblation(
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  allEntries: readonly ControlLegitimacyExchange[],
): string | null {
  const probeHeaders = canonicalHeaderMap(probe.requestHeaders),
    wp = probe.wireCredentialProvenance
  const probeHasHostBaseAuth = Boolean(
    normalizedAuthHandle(probe.actorHandle) !== null ||
    probeHeaders.cookie ||
    probe.sessionId ||
    wp?.session ||
    wp?.sources.some(
      s => s === 'persona_vault' || s === 'session_jar' || s === 'ephemeral_observed',
    ) ||
    (wp?.vaultHeaderNames.length ?? 0) > 0 ||
    (wp?.vaultCookieNames.length ?? 0) > 0 ||
    (wp?.jarCookieNames.length ?? 0) > 0,
  )
  if (probeHasHostBaseAuth) return null
  const method = (probe.method ?? '').toUpperCase(),
    route = normalizeRoutePath(probe.route ?? probe.pathAndQuery)
  if (!method || !route) return null
  // Baseline (R3-05 review 2): every denied exchange (a key any of them sent is a value swap; extra denials only shrink
  // the differential), anchored on >= 1 denial bound to the probe's method, route and decoded operation; else none.
  const denied = [
    ...(isHttpAuthDenied(control.status) ? [control] : []),
    ...allEntries.filter(
      e => isHttpAuthDenied(e.status) || isAnonymousPathLeavingRedirect(e, probe),
    ),
  ]
  const anchored = denied.some(
    e =>
      (e.method ?? '').toUpperCase() === method &&
      normalizeRoutePath(e.route ?? e.pathAndQuery) === route &&
      bindEvidence([operationRequirement(recordedRequest(e), recordedRequest(probe))]).bound,
  )
  const differential = probeDifferentialValues(probe, anchored ? denied : [])
  const witness = allEntries.find(
    e =>
      evaluateOriginParity(e, probe).ok &&
      isAnonymousAblationWitness(e, method, route, probe, differential, allEntries) &&
      is2xxStatus(e.status),
  )
  if (witness) {
    return (
      `Auth bypass rejected (R4-H-7): bare anonymous ablation request "${witness.id}" on the same route succeeded ` +
      `with 2xx (endpoint is permit-all/public, not an authentication bypass).${addedCarrierHint(witness, probe)}`
    )
  }
  const hasDeniedAblation =
    (evaluateOriginParity(control, probe).ok &&
      isStrictAnonymousAblation(control, method, route, probe)) ||
    allEntries.some(
      e =>
        evaluateOriginParity(e, probe).ok &&
        isStrictAnonymousAblation(e, method, route, probe) &&
        (isHttpAuthDenied(e.status) || isAnonymousPathLeavingRedirect(e, probe)),
    )
  if (!hasDeniedAblation) {
    return (
      'Auth bypass rejected (R4-H-7): missing denied (401/403 or path-leaving 3xx) bare anonymous ablation arm ' +
      '(the probe minus its bypass element must be denied without credentials).'
    )
  }
  return null
}

/** Single spec-driven control-legitimacy stage (`R3-17`). */
export function assertLegitimateControl(input: ControlLegitimacyInput): ControlLegitimacyResult {
  const contract = selectDeniedControlContract(input.spec)
  const make = (
    ok: boolean,
    rejectedBy: string | null,
    reason: string,
  ): ControlLegitimacyResult => ({
    ok,
    executed: true,
    specId: input.spec.id,
    contractRole: contract?.role ?? null,
    rejectedBy,
    reason,
  })
  if (!contract) return make(true, null, 'Spec does not declare a denied-control contract.')

  if (input.probe) {
    const parity = evaluateOriginParity(input.control, input.probe)
    if (!parity.ok) return make(false, parity.rejectedBy, parity.reason)
  }

  if (input.control.status === 404 && input.allEntries?.length) {
    const toEntry = (ex: ControlLegitimacyExchange): HydratableEntry => ({
      exchangeId: ex.id,
      ...(typeof ex.timestampMs === 'number' ? { timestampMs: ex.timestampMs } : {}),
      ...(ex.origin ? { origin: ex.origin } : {}),
      step: {
        arm: '',
        method: ex.method ?? 'GET',
        status: ex.status ?? null,
        actor: {},
        ...(ex.route ? { route: ex.route } : {}),
        ...(ex.pathAndQuery ? { pathAndQuery: ex.pathAndQuery } : {}),
        ...(ex.body != null ? { body: ex.body } : {}),
        ...(ex.json !== undefined ? { json: ex.json } : {}),
        responseHeaders: (ex.responseHeaders ?? null) as Record<string, string> | null,
      },
    })
    if (
      isPreCreationNonexistenceControl(
        toEntry(input.control),
        undefined,
        input.allEntries.map(toEntry),
      )
    ) {
      return make(
        false,
        'pre_creation_nonexistence_404',
        `Control legitimacy rejected (R4-H-5): 404 control "${input.control.id}" is not provably after the in-chain creation ` +
          'of its entity and proves nonexistence, not authorization denial.',
      )
    }
  }

  const sabotageErr = checkControlSelfSabotage(
    input.control,
    input.probe,
    contract,
    input.boundaryClass,
  )
  if (sabotageErr) return make(false, 'self_sabotaged_control', sabotageErr)

  const controlIsDenied =
    typeof input.control.status !== 'number' ||
    (input.control.status >= 400 && input.control.status < 500) ||
    (input.probe != null && isAnonymousPathLeavingRedirect(input.control, input.probe))
  if (
    contract.role === 'denied_unauthenticated' &&
    input.probe &&
    input.boundaryClass !== 'access' &&
    controlIsDenied
  ) {
    const escalationErr = checkProbeHostCredentialEscalation(
      input.control,
      input.probe,
      input.allEntries ?? [],
    )
    if (escalationErr) return make(false, 'probe_host_credential_escalation', escalationErr)
    if (input.requireAnonymousAblation && input.allEntries) {
      const ablationErr = checkAnonymousAblation(input.control, input.probe, input.allEntries)
      if (ablationErr) return make(false, 'missing_anonymous_ablation', ablationErr)
    }
  }
  return make(true, null, 'Control satisfies spec control-legitimacy contract.')
}

function hydratableEntryToImpactStep(e: HydratableEntry): ImpactStep {
  const rawAuth = e.step.actor.auth,
    rawArm = e.step.arm
  const rl = (e.step.actor.role ?? '').trim().toLowerCase()
  const auth =
    rawAuth === 'cookie' || rawAuth === 'bearer' || rawAuth === 'header' ? rawAuth : 'unknown'
  const arm: ImpactStep['arm'] =
    rawArm === 'control' || rawArm === 'probe' || rawArm === 'setup' || rawArm === 'cleanup'
      ? rawArm
      : 'probe'
  return {
    id: e.exchangeId,
    ...(e.origin ? { origin: e.origin } : {}),
    arm,
    method: e.step.method,
    ...(e.step.route !== undefined ? { route: e.step.route } : {}),
    ...(e.step.pathAndQuery !== undefined ? { pathAndQuery: e.step.pathAndQuery } : {}),
    status: e.step.status,
    actor: {
      handle: e.step.actor.handle ?? null,
      role: Object.hasOwn(ROLE_LOCAL_MAP, rl) ? ROLE_LOCAL_MAP[rl]! : null,
      tenant: e.step.actor.tenant ?? null,
      auth,
      sameSite: null,
    },
    ...(e.step.json !== undefined ? { json: e.step.json } : {}),
    ...(e.step.body !== undefined ? { body: e.step.body } : {}),
    ...(e.step.requestJson !== undefined ? { requestJson: e.step.requestJson } : {}),
    requestHeaders: e.step.requestHeaders ?? null,
    responseHeaders: e.step.responseHeaders ?? null,
  }
}

const idList = (v: unknown): string[] =>
  Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []
const plainRec = (v: unknown): Record<string, unknown> | null =>
  v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null

/**
 * SE-53-09: every declared pre-chain control (any arm) plus every `control`-arm exchange inside the host-declared
 * citation scope (`econCtx` terminal hop / cited ids, caller `exchangeIds`; the whole transcript index when nothing is
 * declared), restricted to the probe's own route template — controls on other hops' surfaces (multi-hop ablations) are
 * bound by their causal edges, not by this probe. Each one must pass `assertLegitimateControl`.
 */
function scopedV8ControlEntries(
  scope: unknown,
  idx: HydratableTranscriptIndex,
  probe: HydratableEntry,
): HydratableEntry[] {
  const sc = plainRec(scope),
    ec = plainRec(sc?.econCtx)
  const routeOf = (e: HydratableEntry): string =>
    normalizeRouteTemplate(e.step.route ?? e.step.pathAndQuery)
  const probeRoute = routeOf(probe)
  const resolve = (ids: readonly string[]): HydratableEntry[] =>
    ids.flatMap(id => idx.entriesById.get(id) ?? [])
  const cited = [
    ...idList(ec?.termHopExchangeIds),
    ...idList(ec?.citedExchangeIds),
    ...idList(sc?.exchangeIds),
  ]
  const pool = ec || cited.length > 0 ? resolve(cited) : [...idx.entriesById.values()]
  return [
    ...resolve(idList(ec?.preChainControlExchangeIds)),
    ...pool.filter(e => e.step.arm === 'control'),
  ].filter(e => probeRoute !== '' && routeOf(e) === probeRoute)
}

/** Host-declared terminal-hop probe (`econCtx.termHopExchangeIds`, `probe` arm, 2xx first), never a declared control. */
function scopedTerminalProbeEntry(
  scope: unknown,
  idx: HydratableTranscriptIndex,
): HydratableEntry | undefined {
  const ec = plainRec(plainRec(scope)?.econCtx),
    pre = new Set(idList(ec?.preChainControlExchangeIds))
  const probes = idList(ec?.termHopExchangeIds)
    .flatMap(id => (pre.has(id) ? [] : (idx.entriesById.get(id) ?? [])))
    .filter(e => e.step.arm === 'probe')
  return probes.find(e => is2xxStatus(e.step.status)) ?? probes[0]
}

/** Extract denied control(s), primary probe, and full transcript steps for a hydrated v8 family input (`R3-17`). */
export function extractV8KernelStageContext(
  family: V8OracleFamilyId,
  hydrated: Record<string, unknown>,
  idx: HydratableTranscriptIndex,
): {
  controls: ControlLegitimacyExchange[]
  probe: ControlLegitimacyExchange | null
  probeStep: ImpactStep | null
  allSteps: ImpactStep[]
  allExchanges: ControlLegitimacyExchange[]
} {
  const entryFromObj = (val: unknown): HydratableEntry | undefined => {
    if (!val || typeof val !== 'object' || Array.isArray(val)) return undefined
    const id = (val as { id?: unknown }).id
    return typeof id === 'string' ? idx.entriesById.get(id) : undefined
  }
  const entryFromField = (field: string): HydratableEntry | undefined =>
    entryFromObj(hydrated[field])

  const controlEntries: HydratableEntry[] = []
  let probeEntry: HydratableEntry | undefined
  if (family === 'dual_tenant_abac') {
    for (const f of [
      'sourceControlDenied',
      'baselineDeniedControl',
      'singleForeignControlDenied',
    ]) {
      const e = entryFromField(f)
      if (e) controlEntries.push(e)
    }
    probeEntry =
      entryFromField('bledAccess') ??
      entryFromField('transferRecord') ??
      entryFromField('batchRequest') ??
      entryFromField('postTransferReadback')
  } else if (family === 'temporal_revocation') {
    const c = entryFromField('primaryDeniedCheck')
    if (c) controlEntries.push(c)
    probeEntry = entryFromField('secondarySuccess')
  } else if (family === 'cryptographic_scope_replay') {
    const c = entryFromField('tamperedSignatureControl')
    if (c) controlEntries.push(c)
    probeEntry = entryFromField('replayedAcceptance')
  } else if (family === 'cross_surface_pivot') {
    const ti = hydrated.terminalImpact
    if (ti && typeof ti === 'object' && !Array.isArray(ti))
      probeEntry = entryFromObj((ti as Record<string, unknown>).postImpactReadback)
    const hops = Array.isArray(hydrated.hops) ? hydrated.hops : []
    if (!probeEntry && hops.length > 0) {
      const last = hops[hops.length - 1]
      if (last && typeof last === 'object')
        probeEntry = entryFromObj((last as Record<string, unknown>).record)
    }
    probeEntry ??= scopedTerminalProbeEntry(hydrated.controlScope, idx)
    const seen = new Set<string>()
    const pre = entryFromField('preChainControlDenied')
    if (pre) {
      seen.add(pre.exchangeId)
      controlEntries.push(pre)
    }
    for (const e of idx.entriesById.values()) {
      if (e.step.arm === 'control' && !seen.has(e.exchangeId)) {
        seen.add(e.exchangeId)
        controlEntries.push(e)
      }
    }
  }
  // A resolved spec control is still required; the scoped arms only supplement it (never substitute). The pivot never
  // hydrates `preChainControlDenied`: a denied host-declared same-route pre-chain arm (any arm) is its spec control.
  const scoped =
    probeEntry && hydrated.controlScope !== undefined
      ? scopedV8ControlEntries(hydrated.controlScope, idx, probeEntry)
      : []
  const deniedArm = (e: HydratableEntry): boolean =>
    isHttpDeniedOrNotFound(e.step.status) ||
    (probeEntry !== undefined &&
      isAnonymousPathLeavingRedirect(
        transcriptEntryToControlExchange(e),
        transcriptEntryToControlExchange(probeEntry),
      ))
  const specControl =
    controlEntries.length > 0 || (family === 'cross_surface_pivot' && scoped.some(deniedArm))
  if (specControl && probeEntry) {
    const seen = new Set([...controlEntries.map(e => e.exchangeId), probeEntry.exchangeId])
    for (const e of scoped) {
      if (seen.has(e.exchangeId)) continue
      seen.add(e.exchangeId)
      controlEntries.push(e)
    }
  }
  const allEntries = [...idx.entriesById.values()]
  return {
    controls: controlEntries.map(transcriptEntryToControlExchange),
    probe: probeEntry ? transcriptEntryToControlExchange(probeEntry) : null,
    probeStep: probeEntry ? hydratableEntryToImpactStep(probeEntry) : null,
    allSteps: allEntries.map(hydratableEntryToImpactStep),
    allExchanges: allEntries.map(transcriptEntryToControlExchange),
  }
}
