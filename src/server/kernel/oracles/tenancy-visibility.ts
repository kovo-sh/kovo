/** V10-P2 tenancy visibility + FactGraph bridge. */
import { mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import {
  connModeStripped,
  detectShareOrGrantSignals,
  hasShareOrGrantInput,
  isAuthDenied,
  isHttp2xx,
  isNotFoundOutcome,
  shareStemText,
} from '../fact-graph/predicates.ts'
import {
  buildOracleFactGraphWith,
  canonicalBodyText,
  oracleFactId,
  safeSerialize,
  stableJson,
  type OracleExchangeLike,
} from '../fact-graph/oracle-fact-adapter.ts'
import type { EvidenceFactGraph, FactExchange, MintedCanaryInput } from '../fact-graph/types.ts'
import { credentialHeaderEntries } from '../support/request-credentials.ts'
import { foldStatus } from '../support/typed-outcome.ts'
import { boundedContains } from '../support/tenancy-grant-provenance.ts'
import { sealFactCustodyView } from '../support/scoped-capability-lattice.ts'
import { custodyWitness, isOpaqueCustodyValue } from '../support/custody-token.ts'
import {
  isAnonExchange,
  isNamedTenant,
  normStr,
  PUBLIC_TENANTS,
} from '../support/tenant-identity.ts'
import { MAX_WIRE_BODY_CHARS } from '../wire-leaves.ts'
import {
  collectDefaults,
  collectSent,
  isEnumShaped,
  nk,
  pk,
  stripWhere,
} from './tenancy-server-defaults.ts'
import { isGrantRouteWord } from '../support/tenancy-third-party-reach.ts'
import {
  ACTION_SEG_RE,
  ambiguousTarget,
  type AudienceScalar,
  BOOLEAN_LIKE_FALSE,
  BOOLEAN_LIKE_TRUE,
  isAudienceList,
  isDeniedOrNotFoundFact,
  isMethodOverridden,
  keyHasPublicHead,
  nonEmptyGrantValue,
  type Nouns,
  ownsId,
  publicishScalar,
  PUBLISH_SEG_RE,
  reqHeaderKey,
  reqValue,
  safeReadGrantVerb,
  sameBasePath,
  sameConcreteTarget,
  sameExactBodyReading,
  sameQueryReading,
  type SealedRequest,
  sealedRequestOf,
  sing,
  splitKeyTokens,
  vetoBodyMayAlias,
  vetoQueryMayAlias,
  VICTIM_ID_KEYS,
  visibilityKeyPolarity,
  visibilityValueIsPublic,
} from '../support/tenancy-visibility-helpers.ts'

/** C111-W1: helpers moved to `kernel/support/`; re-exported until the c111 cutover deletes this oracle. */
export {
  type AudienceScalar,
  CAPABILITY_FLOOR_CHARS,
  type SealedRequest,
  ambiguousTarget,
  hasPublicVisibilityHead,
  hasVisibilityPolarity,
  isAudienceList,
  isDeniedOrNotFoundFact,
  isMethodOverridden,
  isOpenGrantSegment,
  objectHasPublicAudience,
  ownsId,
  requestContainsLiteral,
  sameBasePath,
  sameBodyReading,
  sameConcreteTarget,
  sameExactBodyReading,
  sameQueryReading,
  sealedRequestOf,
  vetoBodyMayAlias,
  vetoQueryMayAlias,
} from '../support/tenancy-visibility-helpers.ts'

/** C60-FINAL: the pre-seal adapter owns the raw projection; these stay importable from this oracle. */
export {
  boundedContains,
  canonicalBodyText,
  oracleFactId,
  safeSerialize,
  stableJson,
  type OracleExchangeLike,
}
/** C108-W0: tenant identity moved to `support/tenant-identity.ts` (re-exported until W2 deletes this oracle). */
export { isAnonExchange, isNamedTenant, normStr, PUBLIC_TENANTS }
const SHARE_GRANT_KEYS: ReadonlySet<string> = new Set([
  'sharewith',
  'sharedwith',
  'ispublic',
  'public',
  'visibility',
  'grantee',
  'grantees',
  'invitee',
  'invitees',
  'collaboratorid',
  'collaboratorids',
  'memberid',
  'memberids',
  'grantaccess',
  'sharetoken',
  'invitetoken',
  'allowpublic',
  'permission',
  'permissions',
  'role',
  'roles',
  'acl',
  'access',
])
const PUBLIC_VALUE_RE =
  /^(?:public|anyone|everyone|all|anonymous|unauthenticated|world|true|yes|1)$/i
/** RC-1: `public` is token-wise (never `publicId`). FIX-C10V7: request intent reads `shareStemText`. */
const SHAREY_KEY_RE = /(?:grant|share|member|collaborat|invite|permission|role|acl|access)/
export const shareyKey = (k: string): boolean => SHAREY_KEY_RE.test(shareStemText(k))
/** A safe read (no verb override): GET / HEAD, or a non-REST read operation. */
const isSafeRead = (f: FactExchange): boolean =>
  !isMethodOverridden(f) &&
  (isReplaySafeReadMethod(f.method) || (f.transport !== 'rest' && f.isReadOperation))
const routeGrant = (f: FactExchange, pathPart: string): boolean =>
  isGrantRouteWord(f, pathPart) || isGrantRouteWord(f, f.opId)

function normHeaders(h?: Readonly<Record<string, string>>): Record<string, string> | null {
  if (!h) return null
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(h)) out[k.trim().toLowerCase()] = v
  return out
}

/** Seq-sorted graph; repeats dedup; conflicts fail closed (raw projection: `fact-graph/oracle-fact-adapter.ts`). */
export const buildOracleFactGraph = (
  exchanges: readonly OracleExchangeLike[],
  mintedCanaries?: readonly MintedCanaryInput[],
): EvidenceFactGraph =>
  buildOracleFactGraphWith(
    exchanges,
    { isAnon: isAnonExchange, headerKey: normHeaders },
    mintedCanaries,
  )

/** C84-W3 (M5): veto polarity of the unified k2 carrier matcher (`support/custody-token.ts` `custodyWitness`) over what
 * `ex` served: its sealed raw response body and its pre-parsed JSON record. `null` when `value` is under the custody
 * floor (`isOpaqueCustodyValue`): the caller's exact matcher owns short values. Otherwise `true` when the exchange or
 * its body cannot be sealed whole (fail closed), or when any plane may hold the value at any decode depth (case-folded;
 * UTF-8, hex and 3-alignment base64 of its raw bytes). That is a superset of the exact text / record match
 * (`tenancy-secondary-fk.ts` `rawResponseContainsCanary`), so it only widens a veto and never credits. */
export function servedCustodyMayHold(ex: OracleExchangeLike, value: string): boolean | null {
  if (!isOpaqueCustodyValue(value)) return null
  const f = buildOracleFactGraph([ex]).exchangesById.get(oracleFactId(ex))
  const b = f ? sealFactCustodyView([f])?.responsePayload(f) : undefined
  if (!f || !b || b.kind === 'unobserved' || (b.kind === 'lossy' && !f.responseJson)) return true
  const planes = [b.kind === 'wire' ? b.text : '', safeSerialize(f.responseJson)]
  // R3-05 review: the exact match is a conjunct, not assumed: case folding is context-sensitive (a final capital sigma
  // folds by its neighbour), so the folded carrier alone can miss a verbatim hit and lift the veto.
  return planes.some(p => p.includes(value)) || !custodyWitness(planes, value, 'absence')
}
/** BH58: id at any request-body leaf (raw/form-decoded text, JSON, non-query args); too deep fails closed. */
const leafCarries = (v: unknown, id: string, d = 0): boolean =>
  d > 8 ||
  (typeof v === 'string' || typeof v === 'number'
    ? boundedContains(String(v), id)
    : !!v && typeof v === 'object' && Object.values(v).some(x => leafCarries(x, id, d + 1)))
const hasNum = (v: unknown, d = 0): boolean =>
  d > 8 ||
  typeof v === 'number' ||
  (!!v && typeof v === 'object' && Object.values(v).some(x => hasNum(x, d + 1)))
/** BH58: same target; a REST probe whose body carries a target id binds only a control sending the same body (raw
 * bytes when it parses to numbers: unsafe integers collide after JSON parsing) under the same content-type (the
 * bytes only address the object under the media type the server decodes them with). An unreadable probe body may
 * carry the id; an unreadable control body never matches. */
export function sameConcreteObject(
  ctl: FactExchange,
  pf: FactExchange,
  ids: readonly string[],
): boolean {
  if (!sameConcreteTarget(ctl, pf)) return false
  const [c, p] = [sealedRequestOf(ctl), sealedRequestOf(pf)]
  const body = (f: FactExchange, r: SealedRequest) =>
      `${(f.requestHeaders['content-type'] ?? '').trim().toLowerCase()}\n${stableJson(reqValue(r))}`,
    q = new URLSearchParams(pf.pathAndQuery.split('#')[0]?.split('?')[1] ?? '')
  const carries = (id: string) =>
    p === null ||
    leafCarries([p.json, p.text, [...new URLSearchParams(p.text ?? '').values()]], id) ||
    leafCarries(
      Object.entries(pf.args).flatMap(([k, v]) => (q.has(k) ? [] : [v])),
      id,
    )
  if (!ids.some(id => id && carries(id))) return true
  return (
    c !== null &&
    p !== null &&
    body(ctl, c) === body(pf, p) &&
    (c.text === p.text || !hasNum(p.json))
  )
}

// kovo-cap: physical:WITNESS_FLIGHT_MAX_STRUCTURAL_NODES — payload nodes one share/public scan visits before it vetoes.
const SHARE_SCAN_CEILING_NODES = 131_072
/**
 * C60-S6B (bh-proof-0e9146e52-12): unpruned share / public scan of every object entry (no depth or width cut). A scan
 * stopped by the registered ceiling, or at a container it cannot enumerate, is a hit: every caller reads a hit as a
 * veto, so an unseen remainder is never a silent "not public".
 */
function scanEntries(root: unknown, hit: (k: string, v: unknown) => boolean): boolean {
  const stack: unknown[] = [root]
  for (let nodes = 0; stack.length > 0;) {
    const n = stack.pop()
    if (!n || typeof n !== 'object') continue
    const proto: unknown = Object.getPrototypeOf(n)
    const arr = Array.isArray(n)
    if (!arr && proto !== Object.prototype && proto !== null) return true
    for (const [k, v] of Object.entries(n)) {
      if ((nodes += 1) > SHARE_SCAN_CEILING_NODES || (!arr && hit(k, v))) return true
      if (v && typeof v === 'object') stack.push(v)
    }
  }
  return false
}
export function objectHasShareKey(node: unknown, _depth = 0, res?: Nouns): boolean {
  return scanEntries(node, (k, v) => {
    const norm = k.toLowerCase().replace(/[_-]/g, '')
    const priv = typeof v === 'string' && v.toLowerCase() === 'private' // JUDGE-C-PUBLIC: GraphQL `PRIVATE`
    if (SHARE_GRANT_KEYS.has(norm) && v !== false && v !== null && !priv && v !== '') return true
    return visibilityValueIsPublic(k, v, res) === true
  })
}
/** Public/share intent (request or anchor response). */
export function objectHasPublicShareIntent(node: unknown, _depth = 0, res?: Nouns): boolean {
  return scanEntries(node, (k, v) => {
    const norm = k.toLowerCase().replace(/[_-]/g, ''),
      publicHead = keyHasPublicHead(k)
    // B10/F1: any public polarity is share intent.
    if (visibilityValueIsPublic(k, v, res) === true) return true
    const strong = shareyKey(k) || publicHead
    if (!(SHARE_GRANT_KEYS.has(norm) || strong)) return false
    const publicish =
      typeof v === 'string' &&
      (PUBLIC_VALUE_RE.test(v.trim().toLowerCase()) || (v.trim().length > 0 && strong))
    if (v === true || publicish) return true
    if (Array.isArray(v)) return v.length > 0 && strong
    return Boolean(v) && typeof v === 'object' && Object.keys(v as object).length > 0 && strong
  })
}
/** BH4-01/C29: victim/canary-bound scan; `scopes`: attested ids. */
export function isShareOrGrantFact(
  f0: FactExchange,
  explicitFlag?: boolean,
  includeResponse = false,
  victimId: string | null = null,
  dflt: ReadonlySet<string> | null = null,
  canary: string | null = null,
  scopes: readonly string[] = [],
): boolean {
  const strip = (k: string, v: unknown): boolean =>
    (isAudienceScalar(v) || isAudienceList(v)) &&
    !(typeof v === 'string' && v.startsWith('\u0001')) &&
    Boolean(dflt?.has(scalarPk(k, v)))
  const sent = sealedRequestOf(f0)
  // C60-S6B: an unreadable request body may carry the grant (veto). R3-05 review: so may wire text past the decode
  // ceiling (the sealed decode is `undefined` there, while the scan below and the C26 strip read only the decode).
  if (sent === null || (sent.json === undefined && (sent.text?.length ?? 0) > MAX_WIRE_BODY_CHARS))
    return true
  const sentJson = dflt?.size ? stripWhere(sent.json, strip) : sent.json
  const { fact, json } = ownScopeCaps(
    dflt?.size
      ? { ...f0, requestJson: sentJson, responseJson: stripWhere(f0.responseJson, strip) }
      : f0,
    { text: sent.text, json: sentJson },
    scopes,
  ) // C26 (unsent pairs: request strip is a no-op) + wire-control refuted pairs
  const pathPart = fact.pathAndQuery.split('?', 1)[0] ?? ''
  // R305-GUARD-AUDIT-R3: a safe read's noun URL words (`/members/`, a `member_b` handle) never share the object it
  // reads; R3-05 review: a safe read carrying a grant / action verb (a GET share or invite link) is an issuer, not a read.
  const routeVeto = !isSafeRead(fact) || safeReadGrantVerb(fact, pathPart)
  if (explicitFlag === true || (routeVeto && routeGrant(fact, pathPart))) return true
  const cs = includeResponse && canary ? canaryScope(fact.responseJson, canary, victimId) : null
  const scope =
    cs ?? (includeResponse && victimId ? victimResponseScope(fact.responseJson, victimId) : null)
  const fullResponse = includeResponse && scope === null
  if (detectShareOrGrantSignals(fact, fullResponse).some(s => s !== 'path_share_grant')) return true
  const res = new Set(splitKeyTokens(`${pathPart} ${fact.opId}`).map(sing))
  const hit = (j: unknown): boolean =>
    objectHasShareKey(j, 0, res) || objectHasPublicShareIntent(j, 0, res)
  const req = [...res].every(t => plainKey(t) && !SHAREY_KEY_RE.test(t) && !VIS_SCOPE_RE.test(t))
    ? connModeStripped(fact)
    : json
  if (
    hit(req) ||
    (fullResponse && hit(fact.responseJson)) ||
    (cs !== null && pubFlag(fact.responseJson, res))
  )
    return true
  return scope !== null && responseScopeHasShare(scope, res)
}
/** C29 own-tenant caps: attested `*id`s, else caller-relation enums. */
const OUTSIDER_RE = /guest|extern|shar|invit|grant|collab|link/,
  ID_TAIL_RE = /ids?$/
/** R3-05 (DRV002 review): guest / external / share / invite / grant / collab / link stem: a recipient-bound audience. */
export const isOutsiderAudienceKey = (k: string): boolean => OUTSIDER_RE.test(nk(k))
const plainKey = (k: string): boolean =>
  !isOutsiderAudienceKey(k) && !publicishScalar(k) && visibilityKeyPolarity(k, undefined) === null
const ownId = (v: unknown, own: ReadonlySet<string>): boolean =>
  isScalar(v) && own.has(normStr(String(v)))
/** Rest: plain non-sharey keys, attested `*id`s, no email. */
const restClean = (n: unknown, own: ReadonlySet<string>, d = 0): boolean =>
  d < 9 &&
  (isScalar(n)
    ? !String(n).includes('@')
    : Object.entries(n as object).every(
        ([k, v]) =>
          (Array.isArray(n) ||
            (plainKey(k) &&
              !SHAREY_KEY_RE.test(nk(k)) &&
              (!ID_TAIL_RE.test(nk(k)) || ownId(v, own)))) &&
          restClean(v, own, d + 1),
      ))
const ownCap = (e: unknown, own: ReadonlySet<string>): boolean =>
  isObj(e) &&
  Object.keys(e).some(k => ID_TAIL_RE.test(nk(k))) &&
  Object.entries(e).every(([k, v]) =>
    ID_TAIL_RE.test(nk(k))
      ? ownId(v, own)
      : CALLER_RELATION_KEYS.has(nk(k)) &&
        nk(k) !== 'acl' &&
        [v].flat().every(x => typeof x === 'string' && isEnumShaped(x) && plainKey(x)),
  )
/** `f` with its own-tenant caps stripped from the sealed request `req` (`json`: the request JSON the scan reads). */
function ownScopeCaps(
  f: FactExchange,
  req: SealedRequest,
  scopes: readonly string[],
): { readonly fact: FactExchange; readonly json: unknown } {
  const own = new Set(scopes.map(normStr).filter(t => isNamedTenant(t) && !t.includes('*'))),
    body = req.text?.trim(),
    kept = { fact: f, json: req.json }
  if (
    !own.size ||
    !isObj(req.json) ||
    (body && canonicalBodyText(req.json) !== canonicalBodyText(body))
  )
    return kept
  const json = stripWhere(
    req.json,
    (k, v) => plainKey(k) && Array.isArray(v) && v.length > 0 && v.every(e => ownCap(e, own)),
  )
  return restClean(json, own) && safeSerialize(json) !== safeSerialize(req.json)
    ? { fact: { ...f, requestJson: json, requestBody: null }, json }
    : kept
}

/** DISTILLED-V7-GRANT-LISTING-QUERY-FILTER: a query string is a record filter, never a redemption, only when every pair is a
 * distinct letters key with a single-case (optionally Capitalized) word value (no digit / symbol / lower-to-upper case shift:
 * opaque tokens, base52 handles and numeric codes fail; R3-05 review `r305-dv7-review-mixed-case-token-fp`) that EVERY listed
 * record (at least one) carries verbatim under that same top-level key. Pagination, repeated keys, empty values, `=` in a value
 * and any record missing the echo all fail closed (the hop stays a candidate grant). */
function isRecordFilterQuery(query: string | undefined, rows: readonly unknown[]): boolean {
  if (query === undefined) return true
  const pairs = query.split('&').map(p => p.split('='))
  return (
    rows.length > 0 &&
    new Set(pairs.map(p => p[0])).size === pairs.length &&
    pairs.every(
      ([k = '', v = '', ...rest]) =>
        rest.length === 0 &&
        /^[A-Za-z][A-Za-z_]*$/.test(k) &&
        singleCaseWord(v) &&
        rows.every(r => isObj(r) && Object.hasOwn(r, k) && r[k] === v),
    )
  )
}
/** W4-02: a bare REST read of a grant collection lists grants, it redeems none: the grant route is only the last, letters-only
 * segment (no handle / id / version-free digit before it), no body / Set-Cookie, a record-collection response, and no query
 * beyond a record filter every listed record echoes ({@link isRecordFilterQuery}). */
function isGrantListing(f: FactExchange, pathPart: string): boolean {
  const segs = pathPart.split('/').filter(Boolean),
    j = f.responseJson,
    last = segs.length - 1,
    req = sealedRequestOf(f) // an unreadable body may carry a redemption (never a listing)
  const recs = (a: unknown): a is unknown[] => Array.isArray(a) && a.every(isObj)
  const vals = isObj(j) ? Object.values(j) : []
  const rows = recs(j) ? j : vals.filter(Array.isArray).length === 1 ? vals.find(recs) : undefined
  const [, query, ...extra] = f.pathAndQuery.split('?')
  return (
    f.transport === 'rest' &&
    !/[;%#\\]/.test(f.pathAndQuery) &&
    extra.length === 0 &&
    rows !== undefined &&
    isRecordFilterQuery(query, rows) &&
    !ambiguousTarget(pathPart) &&
    !(req === null || req.text?.trim()) &&
    /^[A-Za-z]+$/.test(segs[last] ?? '') &&
    segs.every(
      (s, i) => i === last || /^v\d+$/.test(s) || !(/[\d@]/.test(s) || grantRouteSeg(f, s)),
    ) &&
    !Object.keys(f.responseHeaders ?? {}).some(h => h.toLowerCase() === 'set-cookie')
  )
}
const grantRouteSeg = (f: FactExchange, s: string): boolean =>
  isGrantRouteWord(f, s) || ACTION_SEG_RE.test(s) || PUBLISH_SEG_RE.test(s)
/** C10V3-RC1-HTML-NAV-AND-STATIC-ASSETS: a REST safe read of an HTML navigation page whose only grant route token is a
 * last `publish` segment redeems nothing: no query, an empty readable body, ONE `text/html` Content-Type (no comma-joined
 * second media type), a non-JSON 2xx with no Set-Cookie / Location / Refresh, every other path segment a non-uppercase
 * single-case word (no handle) clean under every kernel share / visibility vocabulary (grant route regexes, share path
 * segments, outsider / visibility / public stems; R3-05 review 3: inflected `invitations` / `membership` beside `publish`),
 * and an exact canonical REST `opId` (no folded `:id` dynamic hex/numeric segment; R3-05 review). Anything else stays a
 * candidate. pmr-18e52932a036 / pmr-52de65a75516 (R2): no issuer-verb or redemption-stem wordlist may widen this exemption;
 * an issuer form page and a GET-side redemption link are wire-identical, so every other grant route token stays a candidate. */
function isPublishNavPage(f: FactExchange, pathPart: string): boolean {
  const req = sealedRequestOf(f),
    hdr = (n: string) =>
      Object.entries(f.responseHeaders ?? {}).filter(([k]) => k.trim().toLowerCase() === n),
    ct = hdr('content-type'),
    navWord = (s: string) => singleCaseWord(s) && s !== s.toUpperCase(),
    publish = (s: string) => navWord(s) && s.toLowerCase() === 'publish',
    clean = (s: string) =>
      navWord(s) &&
      !grantRouteSeg(f, s) &&
      !OUTSIDER_RE.test(s.toLowerCase()) &&
      !VIS_SCOPE_RE.test(s.toLowerCase()) &&
      !publicishScalar(s.toLowerCase()) &&
      !detectShareOrGrantSignals({ ...f, pathAndQuery: `/${s}` }).length,
    segs = pathPart.split('/').filter(Boolean)
  return (
    f.transport === 'rest' &&
    !/[?;%#\\]/.test(f.pathAndQuery) &&
    !ambiguousTarget(pathPart) &&
    req !== null &&
    !req.text?.trim() &&
    isHttp2xx(f.status) &&
    f.responseJson === undefined &&
    ct.length === 1 &&
    !ct[0]![1].includes(',') &&
    (ct[0]![1].split(';', 1)[0] ?? '').trim().toLowerCase() === 'text/html' &&
    !hdr('set-cookie').length &&
    !hdr('location').length &&
    !hdr('refresh').length &&
    segs.length > 0 &&
    publish(segs.at(-1)!) &&
    segs.slice(0, -1).every(clean) &&
    f.opId === `${f.method} /${segs.join('/')}`
  )
}
/** A GraphQL response whose `data` keeps >= 1 non-null root field: the operation took effect despite any `errors`. */
export const gqlSurvivingData = (j: unknown): boolean =>
  (Array.isArray(j) ? j : [j]).some(r => {
    const d = r && typeof r === 'object' ? (r as { data?: unknown }).data : null
    return Boolean(
      d &&
      typeof d === 'object' &&
      Object.values(d as Record<string, unknown>).some(v => v !== null && v !== undefined),
    )
  })
/** BH4-02: succeeded state-changing grant. */
export function isEffectiveGrant(fact: FactExchange, explicitFlag?: boolean): boolean {
  const gqlData =
    fact.transport === 'graphql' && isHttp2xx(fact.status) && gqlSurvivingData(fact.responseJson)
  const refused =
    !(isHttp2xx(fact.status) || fact.semanticOutcome === 'ok') ||
    fact.hasTypedDenialError ||
    isDeniedOrNotFoundFact(fact)
  if (!gqlData && refused) return false
  if (!gqlData && fact.semanticOutcome === 'invalid' && !fact.isSubstantive) return false
  const pathPart = fact.pathAndQuery.split('?', 1)[0] ?? ''
  const safeRead = isSafeRead(fact) && explicitFlag !== true
  if (safeRead && (isGrantListing(fact, pathPart) || isPublishNavPage(fact, pathPart))) return false
  // R305-GUARD-AUDIT-R3 / QA-5F6F-N4: a safe-read HOP keeps its route words (`/invitations/<t>` too). R3-05 review: per
  // route token (`isGrantRouteWord`), so `/team-invitations/<t>` / `/invitation_links/<t>` keep the veto as well.
  const hop = isGrantRouteWord(fact, pathPart.split('/').filter(Boolean).slice(0, -1).join('/'))
  if (safeRead && !hop && !safeReadGrantVerb(fact, pathPart)) return false
  return routeGrant(fact, pathPart) || isShareOrGrantFact(fact, explicitFlag, false)
}
const isScalar = (v: unknown): boolean => v === null || typeof v !== 'object'
const isObj = (v: unknown): v is Record<string, unknown> =>
  Boolean(v) && typeof v === 'object' && !Array.isArray(v)
const VIS_SCOPE_RE = /(?:shar|visib|priva|public|audience|exposure|listed|discover)/
/** Single-case (optionally Capitalized) word: mixed-case base52 handles fail (`r305-dv7-review-mixed-case-token-fp`). */
const singleCaseWord = (s: string): boolean => /^(?:[A-Z]+|[A-Z]?[a-z]+)$/.test(s)
/** Id-free metadata, no nested id owners. */
const entityFree = (v: unknown, d = 0): boolean =>
  d > 6 ||
  isScalar(v) ||
  (Array.isArray(v)
    ? v.every(x => entityFree(x, d + 1))
    : !ownsAnyId(v as Record<string, unknown>) &&
      Object.values(v as Record<string, unknown>).every(x => entityFree(x, d + 1)))
const ownsAnyId = (rec: Record<string, unknown>): boolean =>
  Object.keys(rec).some(k => VICTIM_ID_KEYS.has(k.toLowerCase().replace(/[_-]/g, '')))
/** BH4-01: outermost `id` owners + ancestors' wide `ownFields`. C60-S6B: an object past the depth cut may hold another
 * owner, so any cut voids the scope (`null`: the caller scans the whole response), never a silently narrower scope. */
function victimResponseScope(root: unknown, id: string): unknown[] | null {
  const out: unknown[] = []
  let cut = false
  const visit = (node: unknown, d: number): boolean => {
    if (!node || typeof node !== 'object') return false
    if (d > 8) return !(cut = true)
    let hit = false
    if (Array.isArray(node)) {
      for (const x of node) hit = visit(x, d + 1) || hit
      return hit
    }
    const rec = node as Record<string, unknown>
    if (ownsId(rec, id)) return out.push(rec) > 0
    for (const v of Object.values(rec)) hit = visit(v, d + 1) || hit
    if (hit) out.push(ownFields(rec, true))
    return hit
  }
  return visit(root, 0) && !cut ? out : null
}
/** Scalars + share keys; `wide` adds metadata. */
const ownFields = (rec: object, wide: boolean): unknown =>
  Object.fromEntries(
    Object.entries(rec).filter(
      ([k, x]) =>
        isScalar(x) ||
        (Array.isArray(x) && x.every(isScalar)) ||
        VIS_SCOPE_RE.test(k.toLowerCase()) ||
        (wide && isObj(x) && entityFree(x)) ||
        (SHAREY_KEY_RE.test(nk(k)) && (wide || narrowKeep(nk(k), x))),
    ),
  )
const narrowKeep = (n: string, x: unknown): boolean =>
  !n.includes('member') && (!CALLER_RELATION_KEYS.has(n) || callerRelationIsShare(n, x))
/** C29: ONE canary victim object (+container wide) or `null`. */
function canaryScope(root: unknown, canary: string, victimId: string | null): unknown[] | null {
  const hits = new Map<string, unknown[]>()
  let bad = !victimId || !root || typeof root !== 'object'
  const walk = (n: object, path: readonly Record<string, unknown>[], d: number): void => {
    if (d > 8) {
      bad ||= safeSerialize(n).includes(canary)
      return
    }
    const p = isObj(n) ? [...path, n] : path
    for (const v of Object.values(n)) {
      if (v && typeof v === 'object') walk(v, p, d + 1)
      else if (v != null && String(v).includes(canary)) {
        if (!isObj(n)) {
          bad = true
          continue
        }
        const i = p.findIndex(r => ownsId(r, victimId!))
        if (i < 0) {
          bad = true
          continue
        }
        const s = [
          p[i]!,
          ...p
            .slice(0, i)
            .reverse()
            .map((r, k) => ownFields(r, k === 0)),
        ]
        hits.set(safeSerialize(s), s)
      }
    }
  }
  if (!bad) walk(root as object, [], 0)
  const [s] = hits.values()
  return bad || hits.size !== 1 ? null : s!
}
/** C29: affirmative public/shared flag anywhere (unpruned; a cut scan vetoes). */
const pubFlag = (n: unknown, res: Nouns): boolean =>
  scanEntries(
    n,
    (k, v) =>
      VIS_SCOPE_RE.test(k.toLowerCase()) &&
      (visibilityValueIsPublic(k, v, res) === true ||
        (/^(?:is)?shared$/i.test(k) && nonEmptyGrantValue(v))),
  )
/** Caller-relation keys: scalars = reader's own access. */
const CALLER_RELATION_KEYS: ReadonlySet<string> = new Set([
  'permission',
  'permissions',
  'role',
  'roles',
  'access',
  'acl',
])
const STRONG_SHARE_STEMS: readonly string[] = Object.freeze([
  'share',
  'sharing',
  'grant',
  'collaborat',
  'invite',
])
/** Capability keys (`canRead`): reader's own rights. */
const CAPABILITY_KEY_RE =
  /^(?:can|may|has|is|allow|read|write|edit|view|update|delete|create|manage|admin|own|execute|list)/
/** Public-ish scalar, grantee array, `acl`, non-capability map. */
function callerRelationIsShare(norm: string, v: unknown): boolean {
  if (isScalar(v)) return publicishScalar(v)
  if (norm === 'acl') return nonEmptyGrantValue(v)
  if (Array.isArray(v))
    return v.some(
      x => publicishScalar(x) || (Boolean(x) && typeof x === 'object' && nonEmptyGrantValue(x)),
    )
  return Object.entries(v as Record<string, unknown>).some(
    ([k, x]) =>
      !CAPABILITY_KEY_RE.test(k.toLowerCase()) ||
      publicishScalar(x) ||
      (!isScalar(x) && nonEmptyGrantValue(x)),
  )
}
/** Copy sans caller-relation keys. */
function withoutCallerRelation(node: unknown, d = 0): unknown {
  if (d > 8 || !node || typeof node !== 'object') return node
  if (Array.isArray(node)) return node.map(x => withoutCallerRelation(x, d + 1))
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
    if (!CALLER_RELATION_KEYS.has(k.toLowerCase().replace(/[_-]/g, '')))
      out[k] = withoutCallerRelation(v, d + 1)
  }
  return out
}
const responseNodeHasShare = (node: unknown, res: Nouns): boolean =>
  scanEntries(node, (k, v) => {
    const norm = k.toLowerCase().replace(/[_-]/g, '')
    if (visibilityValueIsPublic(k, v, res) === true) return true
    if (CALLER_RELATION_KEYS.has(norm)) return callerRelationIsShare(norm, v)
    return (
      (SHARE_GRANT_KEYS.has(norm) || STRONG_SHARE_STEMS.some(stem => norm.includes(stem))) &&
      nonEmptyGrantValue(v)
    )
  })
/** Share signals inside the victim scope. */
function responseScopeHasShare(scope: readonly unknown[], res: Nouns): boolean {
  return (
    hasShareOrGrantInput({ requestJson: withoutCallerRelation(scope) }) ||
    responseNodeHasShare(scope, res)
  )
}

/** Explicit truthy or public-ish scalar spelling (`true`/`yes`/`on`/`1` or public-ish token). */
export const isExplicitPublicValue = (v: unknown): boolean =>
  v === true || (typeof v === 'string' && (BOOLEAN_LIKE_TRUE.has(nk(v)) || publicishScalar(v)))
/** C26: only an unsent 'pos' audience key is a strippable server default. Key names never decide role or grant
 * semantics here: the live-control gate cannot exclude a grant aimed at the probing tenant (pmr-6a621b81fdb4). */
const defaultableKey = (k: string): boolean => visibilityKeyPolarity(k, undefined) === 'pos'
const isAudienceScalar = (v: unknown): v is AudienceScalar =>
  typeof v === 'string' ||
  typeof v === 'boolean' ||
  (typeof v === 'number' && Number.isSafeInteger(v))
/** Strip key of an audience pair: a string keeps `pk`; a boolean / integer / list is type-tagged (never a string's key). */
export const scalarPk = (k: string, v: AudienceScalar | readonly string[]): string =>
  typeof v === 'string'
    ? pk(k, v)
    : pk(k, `\u0001${Array.isArray(v) ? `list:${JSON.stringify(v)}` : `${typeof v}:${String(v)}`}`)
/** Wire-control strippable pair under a 'pos' key: an enum (never boolean text or a public-ish token), or (C69-SIGNOFF-H1)
 * a boolean / safe integer. The self-denied differential in `tenancy-visibility-wire-control.ts` decides the strip. */
export const wireRefutableVisibilityPair = (k: string, v: unknown): v is AudienceScalar =>
  defaultableKey(k) &&
  !shareyKey(k) &&
  (typeof v === 'string'
    ? isEnumShaped(v) &&
      !BOOLEAN_LIKE_TRUE.has(nk(v)) &&
      !BOOLEAN_LIKE_FALSE.has(nk(v)) &&
      !publicishScalar(v)
    : isAudienceScalar(v))
/** R305-GUARD-AUDIT-R1: a boolean under a 'neg' (privacy) visibility key, never a share key (`private: false`). Its
 * public reading is the mirror of a 'pos' flag's, so the self-denied differential refutes it alike when unsent. */
export const wireRefutablePrivacyFlag = (k: string, v: unknown): v is boolean =>
  typeof v === 'boolean' && !shareyKey(k) && visibilityKeyPolarity(k, undefined) === 'neg'
/**
 * C26: enum pairs server-DEFAULTED on principal_b create (unsent); `null` unless share-free non-read create, anon
 * 401/403 + authed outsider denied on probe target (B10a), no anon/outsider success. Booleans kept.
 */
export function serverDefaultedEnums(
  graph: EvidenceFactGraph,
  pool: readonly OracleExchangeLike[],
  anchor: FactExchange,
  probe: FactExchange,
  raw: OracleExchangeLike,
): ReadonlySet<string> | null {
  const vt = normStr(anchor.tenant),
    sent = sealedRequestOf(anchor),
    body = sent?.text?.trim() ?? ''
  // C60-S6B (:1071): host order through the sealed view (stamps, else completion order; mixed or unsealed: unordered).
  const hv = sealFactCustodyView(graph.exchanges)
  if (
    sent === null ||
    hv === null ||
    !isNamedTenant(vt) ||
    vt === normStr(probe.tenant) ||
    anchor.isReadOperation ||
    anchor.pathAndQuery.includes('%')
  )
    return null
  if (isShareOrGrantFact(anchor, raw.isShareOrGrantMutation, false)) return null
  if (body && (sent.json == null || canonicalBodyText(sent.json) !== canonicalBodyText(body)))
    return null
  const req = (f: FactExchange): string | null => {
    const r = sealedRequestOf(f)
    return r && stableJson([f.actorPersona, f.requestHeaders, r.text])
  }
  // Vetoes keep every exchange the anchor does not surely precede (credits still need `bound`).
  const on = pool
    .map(x => graph.exchangesById.get(oracleFactId(x)))
    .filter(
      (f): f is FactExchange =>
        Boolean(f) &&
        f!.exchangeId !== probe.exchangeId &&
        f!.exchangeId !== anchor.exchangeId &&
        !hv.before(f!, anchor) &&
        f!.operationKey === probe.operationKey &&
        sameBasePath(f!.pathAndQuery, probe.pathAndQuery) &&
        vetoQueryMayAlias(f!.pathAndQuery, probe.pathAndQuery) &&
        vetoBodyMayAlias(f!, probe),
    )
  const anon = on.filter(f => !isNamedTenant(normStr(f.tenant))),
    out = on.filter(f => !anon.includes(f) && normStr(f.tenant) !== vt)
  const cred = (f: FactExchange): string => stableJson(credentialHeaderEntries(f))
  // BH111: a crediting denial (already the probe's operation: `sameConcreteTarget`) witnesses the probe's own state: no
  // committed-or-uncertain mutation by anyone between control and probe, either order (fail closed). R3-05 rounds: request
  // text never proves a mutation spares the probed object (alias id, `+`, case, sibling uuid / slug, alias route).
  const muts = pool.flatMap(x => {
    const m = graph.exchangesById.get(oracleFactId(x))
    return m &&
      m.exchangeId !== probe.exchangeId &&
      m.exchangeId !== anchor.exchangeId &&
      !m.isReadOperation &&
      mutationMayHaveCommitted(m)
      ? [m]
      : []
  })
  // Symmetric: the read-mode anchor -> probe window only vetoes exact-id mutations. Anchored: sent after the anchor
  // completed (success vetoes stay unbounded). R3-05 review: the window spans BOTH arms (a control concurrent with the
  // probe opens it at its own send), so a mutation is spared only before or after every arm (`hv.mayLieIn`).
  const bound = (f: FactExchange): boolean =>
    !isMethodOverridden(probe) &&
    !isMethodOverridden(f) &&
    normStr(f.origin) === normStr(probe.origin) &&
    reqHeaderKey(f, 'host') === reqHeaderKey(probe, 'host') &&
    sameQueryReading(f.pathAndQuery, probe.pathAndQuery) && // QA d3b9c4fcf: an alias vetoes, never credits
    sameExactBodyReading(f, probe) &&
    hv.before(anchor, f) &&
    !muts.some(
      m =>
        m.exchangeId !== f.exchangeId &&
        (hv.before(f, probe) ? hv.mayLieIn(m, f, probe, []) : hv.mayLieIn(m, probe, f, [])),
    )
  // R3-05: credential-free anon refusal; authenticated outsider.
  if (!anon.some(f => bound(f) && isAuthDenied(f) && cred(f) === '[]')) return null
  if (anon.some(f => isHttp2xx(f.status) || f.semanticOutcome === 'ok' || f.isSubstantive))
    return null
  const authd = (f: FactExchange): boolean =>
    cred(f) !== '[]' &&
    (foldStatus(f.status).kind === 'forbidden' || isNotFoundOutcome(f)) &&
    (normStr(f.actorPersona) !== normStr(probe.actorPersona) || cred(f) === cred(probe))
  const rp = req(probe)
  if (!out.some(f => bound(f) && authd(f) && rp !== null && ![null, rp].includes(req(f))))
    return null
  if (
    out.some(f => !isDeniedOrNotFoundFact(f) && (isHttp2xx(f.status) || f.semanticOutcome === 'ok'))
  )
    return null
  const named = new Set([
    nk(probe.tenant ?? ''),
    nk(probe.actorPersona ?? ''),
    ...anchor.pathAndQuery.split(/[/?&=]/).map(nk),
  ])
  const dflt = new Set<string>()
  return collectSent(sent.json, named) &&
    collectSent(anchor.requestHeaders, named) &&
    collectDefaults(anchor.responseJson, named, dflt, defaultableKey)
    ? dflt
    : null
}
