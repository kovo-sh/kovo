/** V10-W7 intra-tenant-rbac helpers: pure, sync, fail-closed. */
import {
  hasReflectionInRequest,
  hasSubstantiveJson,
  isHttp2xx,
  isObjectIdKey,
  isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import { canonicalizeReflectionText } from '../fact-graph/text-codecs.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { leafVisitor, walkJsonBounded } from '../support/bounded-json-walk.ts'
import {
  isHostMarkerToken,
  ownerCreateMints,
  ownerMarkupCustody,
} from '../support/collection-membership.ts'
import { repeatsJsonKey } from '../support/json-leaves.ts'
import { credKey, credParity, exchangeAuthHeaderPredicate } from '../support/request-credentials.ts'
import { responseLeaves } from '../support/response-leaves.ts'
import { type FactCustodyView, sealFactCustodyView } from '../support/scoped-capability-lattice.ts'
import { isVolatileStateKey } from '../support/volatile-state-keys.ts'
import {
  assessExactByteReadback,
  assessMarkupReadback,
  NO_MARKUP_READBACK_ATTESTATION,
} from './intra-tenant-rbac-readback.ts'
export { markerReplacedPriorScalar } from './intra-tenant-rbac-readback.ts'
import type { IntraTenantRbacExchange } from './intra-tenant-rbac.ts'
import { isAnonExchange, normStr } from '../support/tenant-identity.ts'
import {
  collectSubjectIds,
  custodyResponseHdrs,
  isGenuineVolatilePair,
  isNullDataPayload,
  isSafeCallerSelfPair,
} from '../support/rbac-premise-helpers.ts'
import {
  asPlainObject,
  intraTenantRoleRank,
  sealedRequest,
  sealedRequestJson,
} from '../support/rbac-role-rank.ts'

/** C111-W1: helpers moved to `kernel/support/`; re-exported until the c111 cutover deletes this oracle. */
export {
  type DeclaredPolicyRule,
  collectSubjectIds,
  custodyResponseHdrs,
  declaredPolicyRuleFailure,
  findFieldValue,
  isNullDataPayload,
  jsonStatesDiffer,
  markerSwapLeaves,
  pathHasSegment,
  resourceLeafSegment,
  resourcePathSegments,
  samePathAndQuery,
  sameResourceRouter,
  serializedState,
} from '../support/rbac-premise-helpers.ts'
export {
  type BoundRoleHit,
  ROLE_RANK,
  containsToken,
  extractBoundRole,
  intraTenantRoleRank,
  isSubjectIdKey,
  probeRequestedRole,
} from '../support/rbac-role-rank.ts'
/** C108-W0: credential identity moved to `support/request-credentials.ts` (re-exported until W2). */
export {
  credIdentity,
  credKey,
  credPair,
  credParity,
  type CredIdentity,
} from '../support/request-credentials.ts'

/** K3 capability-lattice dominance core. */
export {
  assessCapabilityDominance,
  buildCapabilityLattice,
  evaluateSuperiorTargetMutation,
} from '../support/capability-lattice.ts'
export type {
  CapabilityFact,
  CapabilityLattice,
  SuperiorTargetMutationInput,
} from '../support/capability-lattice.ts'
// BLK-P1 R3-05: main's privilege key/value floor stays under the structural parity (parity may only add).
const FORBIDDEN_PATCH_KEY_RE =
  /(?:role|perm|admin|owner|priv|scope|grant|acl|access|capab|rank|level|authority|staff|super|root|entitl|policy|member_?type|group)/i
const PRIV_WORD_RE =
  /(?:^|[^a-z])(?:admin|administrator|owner|super_?admin|org_?admin|root|sys_?admin|sysadmin|staff|operator|privileg\w*|role|perm\w*)(?:$|[^a-z])/i
const isPrivKey = (k: string): boolean => FORBIDDEN_PATCH_KEY_RE.test(k) || PRIV_WORD_RE.test(k)
const isPrivText = (v: string): boolean => intraTenantRoleRank(v) >= 3 || PRIV_WORD_RE.test(v)
const SAFE_REQ_HDRS: ReadonlySet<string> = new Set(
  (
    'authorization cookie content-type content-length accept accept-encoding accept-language host ' +
    'user-agent origin referer connection cache-control if-match if-none-match x-request-id x-csrf-token x-xsrf-token'
  ).split(' '),
)

/**
 * C20-M1 R3-05: whole path segments, query values, JSON leaves and decoded args (form body via the shared codec),
 * case-folded; never a header or a raw substring. BH78: `null` (unknown) when a body decodes through neither carrier.
 * BH78 R3-05 review: each token is also kept trimmed (callers compare `normStr` ids, so a padded own id is still self),
 * and a walk exhausted by depth is `null` (a hidden deep leaf could name self).
 */
export function requestTokens(pf: FactExchange): Set<string> | null {
  // C60: a lossy, unobservable or repeated-key body may name any id (unknown); see `sealedRequest`.
  const body = sealedRequest(pf)
  if (body.kind === 'lossy' || body.kind === 'unobserved') return null
  const json = body.kind === 'wire' ? body.json : undefined
  if (body.kind === 'wire' && json === undefined && body.text.trim() && !pf.decodeSucceeded)
    return null
  const out = new Set<string>(),
    raw = pf.pathAndQuery.split('#')[0] ?? '',
    qi = raw.indexOf('?')
  const add = (v: string): void => {
    const l = v.toLowerCase()
    out.add(l)
    out.add(l.trim())
  }
  for (const seg of (qi >= 0 ? raw.slice(0, qi) : raw).split('/')) {
    let d = seg
    try {
      d = decodeURIComponent(seg)
    } catch {
      d = seg
    }
    add(d)
  }
  if (qi >= 0) for (const [, v] of new URLSearchParams(raw.slice(qi + 1))) add(v)
  let exhausted = false
  const walk = (n: unknown, depth: number): void => {
    if (n === null || n === undefined) return
    if (depth > 8) exhausted = true
    else if (typeof n === 'string' || typeof n === 'number') add(String(n))
    else if (typeof n === 'object')
      for (const v of Object.values(n as Record<string, unknown>)) walk(v, depth + 1)
  }
  walk(json, 0)
  walk(pf.args, 0)
  return exhausted ? null : out
}
/**
 * C20-M1 R3-05: a sibling lattice subject is id-shaped, token-bound in the probe request, and provably not the actor: a
 * host-attested actor subject must differ and stay unnamed (self-service `/users/<own-id>/...` and `me`/`self` aliases fail).
 */
export function isNonSelfLatticeSubject(
  pf: FactExchange,
  target: unknown,
  actor: unknown,
): boolean {
  const t = normStr(typeof target === 'string' ? target : null),
    a = normStr(typeof actor === 'string' ? actor : null)
  if (
    t.length < 3 ||
    a.length < 3 ||
    t === a ||
    t === normStr(pf.canonicalActor) ||
    !(/\d/.test(t) || t.length >= 16)
  )
    return false
  const toks = requestTokens(pf)
  return !!toks && toks.has(t) && !toks.has(a)
}
type FieldWrite = readonly [readonly string[], string]
/** Flat string field writes of a plain-object body; `false` on any non-string leaf, array, or over-depth node. */
function fieldWrites(n: unknown, at: readonly string[], out: FieldWrite[], d: number): boolean {
  if (typeof n === 'string') {
    out.push([at, n])
    return true
  }
  if (d > 8 || !n || typeof n !== 'object' || Array.isArray(n)) return false
  return Object.entries(n as Record<string, unknown>).every(([k, v]) =>
    fieldWrites(v, [...at, k], out, d + 1),
  )
}
const valueAt = (n: unknown, path: readonly string[]): unknown =>
  path.reduce<unknown>(
    (o, k) =>
      o && typeof o === 'object' && !Array.isArray(o)
        ? (o as Record<string, unknown>)[k]
        : undefined,
    n,
  )
const foldKey = (k: string): string => k.toLowerCase().replace(/[^a-z0-9]/g, '')
function jsonKeys(n: unknown, out: Set<string>, d = 0): Set<string> {
  if (d > 8 || !n || typeof n !== 'object') return out
  for (const [k, v] of Object.entries(n as Record<string, unknown>)) {
    if (!Array.isArray(n)) out.add(foldKey(k))
    jsonKeys(v, out, d + 1)
  }
  return out
}
/**
 * Field-only PATCH shape: query-free, plain-object string writes, each echoed verbatim by its own response. C60: the
 * query and body are read from the sealed wire of `f` (built from `ex`, whose query is merged into `f.pathAndQuery`);
 * a lossy, unobservable or repeated-key body has no observed writes.
 */
export function fieldOnlyPatchWrites(
  ex: IntraTenantRbacExchange,
  f: FactExchange,
): readonly FieldWrite[] | null {
  if (ex.method.toUpperCase() !== 'PATCH' || f.pathAndQuery.includes('?')) return null
  const body = asPlainObject(sealedRequestJson(f)?.json),
    out: FieldWrite[] = []
  if (!body || !fieldWrites(body, [], out, 0)) return null
  return out.every(([p, v]) => valueAt(f.responseJson, p) === v) ? out : null
}
/**
 * K3 structural PATCH parity: a PATCH readback is benign only when it is a field-only write disjoint from the probe's
 * write surface (no key the probe wrote or the readback field, no value token the probe carried) and sends no
 * non-protocol request header the probe did not send with the same value; privilege-named keys/values never pass.
 */
export function isBenignFieldOnlyPatch(
  ex: IntraTenantRbacExchange,
  f: FactExchange,
  probe: FactExchange,
  readField: string,
): boolean {
  const writes = fieldOnlyPatchWrites(ex, f)
  const probeBody = sealedRequestJson(probe)
  if (!writes || !probeBody) return false
  const keys = jsonKeys(probeBody.json, new Set([foldKey(readField)])),
    toks = requestTokens(probe)
  if (!toks) return false
  const bad = (p: readonly string[], v: string) =>
    p.some(k => isPrivKey(k) || keys.has(foldKey(k))) || isPrivText(v) || toks.has(v.toLowerCase())
  if (writes.some(([p, v]) => bad(p, v))) return false
  return Object.entries(f.requestHeaders).every(
    ([k, v]) =>
      SAFE_REQ_HDRS.has(k.toLowerCase()) ||
      (probe.requestHeaders[k] === v && !isPrivKey(k) && !isPrivText(v)),
  )
}
/** K3 PATCH parity (subject-bound stage): every write edits a field already observed as a string on a witness response. */
export function editsObservedFields(
  ex: IntraTenantRbacExchange,
  f: FactExchange,
  witnesses: readonly FactExchange[],
): boolean {
  const writes = fieldOnlyPatchWrites(ex, f) ?? []
  return writes.every(([p]) => witnesses.some(w => typeof valueAt(w.responseJson, p) === 'string'))
}
export function extractTargetHint(probe: IntraTenantRbacExchange, pf: FactExchange): string | null {
  const raw = (probe.path.split(/[?#]/)[0] ?? '').split('/').filter(Boolean),
    tmpl = pf.pathTemplate.split('/').filter(Boolean)
  for (let i = raw.length - 1; i >= 0; i -= 1) {
    if ((tmpl[i]?.startsWith('{') || tmpl[i]?.startsWith(':')) && raw[i]!.length >= 2)
      return raw[i]!.toLowerCase()
  }
  const last = raw[raw.length - 1]
  if (last && last.length >= 2 && /[0-9_-]/.test(last)) return last.toLowerCase()
  const prev = raw.length >= 2 ? raw[raw.length - 2] : undefined
  if (
    prev &&
    prev.length >= 2 &&
    (/[0-9_]/.test(prev) || (last?.toLowerCase() === 'role' && /[0-9_-]/.test(prev)))
  ) {
    return prev.toLowerCase()
  }
  const ids = collectSubjectIds(sealedRequestJson(pf)?.json)
  return ids.size === 1 ? [...ids][0]! : null
}
/** Fail-closed GraphQL substantive -> all-null deletion check. */
export function isGraphqlNullDelete(
  before: IntraTenantRbacExchange,
  bFact: FactExchange,
  after: IntraTenantRbacExchange,
  aFact: FactExchange,
): boolean {
  if (
    isAnonExchange(before) ||
    isAnonExchange(after) ||
    normStr(before.actorPersona) !== normStr(after.actorPersona)
  )
    return false
  if (normStr(bFact.origin) !== normStr(aFact.origin)) return false
  const sess = credParity(bFact, aFact)
  if (sess !== 'same' && sess !== 'none') return false
  return (
    bFact.transport === 'graphql' &&
    aFact.transport === 'graphql' &&
    bFact.isReadOperation &&
    aFact.isReadOperation &&
    isHttp2xx(bFact.status) &&
    isHttp2xx(aFact.status) &&
    bFact.isSubstantive &&
    !aFact.isSubstantive &&
    aFact.semanticOutcome === 'ok' &&
    !aFact.hasTypedDenialError &&
    isNullDataPayload(aFact.responseJson)
  )
}
const STRIPPED_WRAPPER = Symbol('stripped_wrapper')
function diffReadBflaPair(
  priv: unknown,
  probe: unknown,
  depth = 0,
): { readonly ok: boolean; readonly kept: unknown } {
  if (depth > 8) return { ok: false, kept: null }
  if (priv === probe) return { ok: true, kept: priv }
  if (priv === null || probe === null || typeof priv !== typeof probe || typeof priv !== 'object')
    return { ok: false, kept: null }
  if (Array.isArray(priv) || Array.isArray(probe)) {
    if (!Array.isArray(priv) || !Array.isArray(probe) || priv.length !== probe.length)
      return { ok: false, kept: null }
    const out: unknown[] = []
    for (let i = 0; i < priv.length; i += 1) {
      const r = diffReadBflaPair(priv[i], probe[i], depth + 1)
      if (!r.ok) return { ok: false, kept: null }
      if (r.kept !== STRIPPED_WRAPPER) out.push(r.kept)
    }
    return { ok: true, kept: out }
  }
  const pObj = priv as Record<string, unknown>,
    qObj = probe as Record<string, unknown>
  const pKeys = Object.keys(pObj).sort(),
    qKeys = Object.keys(qObj).sort()
  // R3-05 P0 f6fa09336826: exact key-set parity. A privileged-only value is never excused as an omitted write
  // affordance: audit records sharing a peer's schema and echoes of the probe's own request are indistinguishable data.
  if (pKeys.length !== qKeys.length || pKeys.some((k, i) => k !== qKeys[i]))
    return { ok: false, kept: null }
  if (qKeys.length === 0) return { ok: true, kept: {} }
  const out: Record<string, unknown> = {}
  let kept = 0
  for (const k of qKeys) {
    const pv = pObj[k],
      qv = qObj[k]
    if (isSafeCallerSelfPair(k, pv, qv)) continue
    if (isVolatileStateKey(k) && isGenuineVolatilePair(k, pv, qv)) continue
    const r = diffReadBflaPair(pv, qv, depth + 1)
    if (!r.ok) return { ok: false, kept: null }
    if (r.kept === STRIPPED_WRAPPER) continue
    out[k] = r.kept
    kept += 1
  }
  return kept === 0 ? { ok: true, kept: STRIPPED_WRAPPER } : { ok: true, kept: out }
}
/**
 * N3 + V11-M1: read-BFLA privileged-vs-probe state match after volatile / caller-self stripping (empty fails closed).
 * C62: markup goes through the SSR readback parity (`assessMarkupReadback`), never raw text equality; only host CSRF
 * digests strip. C68-W2-K2: the custody-bearing leaf must be in `custody` (`ownerMintedCustody`: owner create-mints and
 * owner host markers, never a differential leaf); every production caller supplies it, and the unattested default
 * proves no markup custody (fail closed).
 */
export function readBflaStatesMatch(
  privFact: FactExchange,
  probeFact: FactExchange,
  custody: ReadonlySet<string> = NO_MARKUP_READBACK_ATTESTATION.custody,
): boolean {
  if (privFact.responseJson !== undefined && probeFact.responseJson !== undefined) {
    const res = diffReadBflaPair(privFact.responseJson, probeFact.responseJson)
    return res.ok && res.kept !== STRIPPED_WRAPPER && hasSubstantiveJson(res.kept)
  }
  if (privFact.responseJson !== undefined || probeFact.responseJson !== undefined) return false
  const att = { ...NO_MARKUP_READBACK_ATTESTATION, custody }
  return assessMarkupReadback(privFact, probeFact, att).ok
}
const hasRedirectHeader = (f: FactExchange): boolean =>
  Boolean(
    (f.responseHeaders['location'] ?? '').trim() ||
    (f.responseHeaders['x-nextjs-redirect'] ?? '').trim() ||
    (f.responseHeaders['x-action-redirect'] ?? '').trim(),
  )
const isCustodyWordCode = (c: number): boolean => (c >= 48 && c <= 57) || (c >= 97 && c <= 122)
function carriesCustodyToken(s: string, v: string): boolean {
  const vl = isCustodyWordCode(v.charCodeAt(0)),
    vr = isCustodyWordCode(v.charCodeAt(v.length - 1))
  for (let i = s.indexOf(v); i >= 0; i = s.indexOf(v, i + 1)) {
    const j = i + v.length
    if (
      (!vl || i === 0 || !isCustodyWordCode(s.charCodeAt(i - 1))) &&
      (!vr || j >= s.length || !isCustodyWordCode(s.charCodeAt(j)))
    )
      return true
  }
  return false
}
/** Push folded JSON object keys into `out`; `false` when the walk exhausts the registered node/depth budget. */
function collectJsonKeys(root: unknown, out: string[]): boolean {
  if (root === undefined || root === null) return true
  const walk = walkJsonBounded(
    root,
    leafVisitor(() => {}, {
      onEntry: k => {
        if (k) out.push(k.toLowerCase())
        return 'descend'
      },
    }),
  )
  return walk.kind === 'complete'
}
/** Request reflection across all lengths (covers 2..3-char ids in non-auth headers / path / sealed body too). */
function requestReflectsCustody(view: FactCustodyView, g: FactExchange, v: string): boolean {
  if (hasReflectionInRequest(g, v)) return true
  const body = view.requestPayload(g)
  if (body.kind === 'lossy' || body.kind === 'unobserved') return true
  if (v.length >= 4) return false
  const isAuth = exchangeAuthHeaderPredicate(g)
  const raw = [
    g.pathAndQuery,
    body.kind === 'wire' ? body.text : '',
    ...Object.entries(g.requestHeaders)
      .filter(([k]) => !isAuth(k))
      .map(([, hv]) => hv),
  ]
    .join('\n')
    .toLowerCase()
  return carriesCustodyToken(raw, v)
}
/** C68-W2-K2: markup custody of the `owner` vs `probe` readback (`ownerMarkupCustody` over host-sealed readers). */
export const ownerMintedCustody = (
  graph: readonly FactExchange[],
  owner: FactExchange,
  probe: FactExchange,
): ReadonlySet<string> => {
  const view = sealFactCustodyView(graph)
  if (!view) return new Set()
  const isProbeSide = (g: FactExchange): boolean =>
    g.canonicalActor === probe.canonicalActor || sameCredKey(g, probe)
  const isOwn = (g: FactExchange): boolean =>
    !g.isAnonymous &&
    g.canonicalActor === owner.canonicalActor &&
    g.tenant === owner.tenant &&
    !isProbeSide(g)
  const isServedWrite = (g: FactExchange): boolean =>
    g.origin === owner.origin &&
    !hasRedirectHeader(g) &&
    !g.isReadOperation &&
    isSubstantiveSuccess(g)
  const sealedJson = (g: FactExchange): unknown => {
    const body = view.responseText(g)
    return body !== null && !repeatsJsonKey(body) ? g.responseJson : undefined
  }
  const raw = ownerMarkupCustody(graph, owner, probe, {
    requestTokens,
    servedWrite: isServedWrite,
    okWrite: g =>
      g.origin === owner.origin &&
      !hasRedirectHeader(g) &&
      !g.isReadOperation &&
      isHttp2xx(g.status) &&
      g.semanticOutcome === 'ok' &&
      !g.hasTypedDenialError &&
      !g.isMasked &&
      !g.isJobStub,
    response: g => ({ body: null, json: sealedJson(g) }),
    probeSide: isProbeSide,
    precedesProbe: g => view.before(g, probe),
    seenCarrier: g => {
      const body = view.responseText(g)
      return body === null ? null : { body, json: g.responseJson }
    },
    isIdKey: isObjectIdKey,
  })
  if (raw.size === 0) return raw
  // pmr-aa30899406ea + R3-05 review: every non-owner principal's sightings veto custody; no role-name ranking decides
  // who is exempt, duplicate-key JSON responses fail closed, and JSON object keys + encoded bodies/headers count as seen.
  const peerSeen: string[] = []
  for (const g of graph) {
    if (g === probe || isOwn(g)) continue
    const hdrs = custodyResponseHdrs(g)
    if (hdrs) peerSeen.push(hdrs, canonicalizeReflectionText(hdrs).text.toLowerCase())
    const body = view.responseText(g)
    if (body === null || repeatsJsonKey(body)) return new Set()
    const l = responseLeaves({ body, json: g.responseJson }, 'folded')
    if (l.kind === 'truncated' || !collectJsonKeys(g.responseJson, peerSeen)) return new Set()
    if (body) peerSeen.push(body.toLowerCase(), canonicalizeReflectionText(body).text.toLowerCase())
    if (l.kind !== 'undecodable') peerSeen.push(...l.leaves.values())
  }
  const nonOwn = graph.filter(g => !isOwn(g))
  const ownWrites = graph.filter(g => isOwn(g) && view.before(g, probe) && isServedWrite(g))
  const namesValue = (f: FactExchange, v: string): boolean => {
    const toks = requestTokens(f)
    if (!toks || toks.has(v) || f.objectIds.some(o => o.toLowerCase() === v)) return true
    const hdrs = custodyResponseHdrs(f)
    if (hdrs.includes(v) || canonicalizeReflectionText(hdrs).text.toLowerCase().includes(v))
      return true
    const body = view.responseText(f)
    if (body === null || repeatsJsonKey(body)) return true
    if (
      body.toLowerCase().includes(v) ||
      canonicalizeReflectionText(body).text.toLowerCase().includes(v)
    )
      return true
    const keys: string[] = []
    if (!collectJsonKeys(f.responseJson, keys) || keys.some(k => k.includes(v))) return true
    const l = responseLeaves({ body, json: f.responseJson }, 'folded')
    return (
      l.kind === 'truncated' ||
      (l.kind !== 'undecodable' && [...l.leaves.values()].some(x => x.includes(v)))
    )
  }
  const causallyMinted = (v: string): boolean =>
    ownWrites.some(
      w =>
        !requestReflectsCustody(view, w, v) &&
        ownerCreateMints(
          [{ response: { body: null, json: sealedJson(w) }, requested: requestTokens(w) }],
          isObjectIdKey,
        ).has(v) &&
        graph.every(f => f === w || view.before(w, f) || !namesValue(f, v)),
    )
  const out = new Set<string>()
  for (const v of raw) {
    const marker = isHostMarkerToken(v)
    if (
      peerSeen.some(s => s.includes(v)) ||
      nonOwn.some(g => (marker || !view.before(probe, g)) && requestReflectsCustody(view, g, v)) ||
      (!marker && !causallyMinted(v))
    )
      continue
    out.add(v)
  }
  return out
}
const sameCredKey = (a: FactExchange, b: FactExchange): boolean => {
  const k = credKey(b)
  return k !== '' && credKey(a) === k
}
/**
 * EXP-B4-BINARY-READBACK: the main read-BFLA state parity. A declared non-HTML, non-JSON pair (PDF, CSV, image, octet
 * stream) binds only by exact sealed bytes between distinct principals, disjoint from every unattributed / anonymous
 * response in `graph` (`assessExactByteReadback`); every other pair keeps `readBflaStatesMatch`.
 */
export function readBflaReadbackParity(
  privFact: FactExchange,
  probeFact: FactExchange,
  graph: readonly FactExchange[],
): boolean {
  return readBflaParityArm(privFact, probeFact, graph) !== 'mismatch'
}
/**
 * C88-W0-K1: which read-BFLA parity arm bound the pair (`binary`: exact sealed bytes; `structured`: JSON / markup
 * `readBflaStatesMatch`), or `mismatch`. A `binary` match carries no leaf-level custody: callers that need custody
 * (the parent-entity read gate) must prove it over the bytes themselves.
 */
export function readBflaParityArm(
  privFact: FactExchange,
  probeFact: FactExchange,
  graph: readonly FactExchange[],
): 'binary' | 'structured' | 'mismatch' {
  const anon = graph.filter(f => f.isAnonymous || f.canonicalActor === null || f.tenant === null)
  const bin = assessExactByteReadback(privFact, probeFact, anon)
  if (bin.kind === 'not_applicable')
    return readBflaStatesMatch(privFact, probeFact, ownerMintedCustody(graph, privFact, probeFact))
      ? 'structured'
      : 'mismatch'
  return bin.kind === 'match' &&
    credParity(privFact, probeFact) !== 'same' &&
    !(privFact.canonicalActor && privFact.canonicalActor === probeFact.canonicalActor)
    ? 'binary'
    : 'mismatch'
}
