/**
 * Intra-tenant RBAC read-BFLA wire parity (moved from `oracles/intra-tenant-rbac-helpers.ts`, rank-2): the request
 * token reader, the owner-minted markup custody and the read-BFLA state-parity arms shared by the dynamic premises.
 * Pure, sync, fail-closed.
 */
import {
  hasReflectionInRequest,
  hasSubstantiveJson,
  isHttp2xx,
  isObjectIdKey,
  isSubstantiveSuccess,
} from '../fact-graph/predicates.ts'
import { canonicalizeReflectionText } from '../fact-graph/text-codecs.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import { isHostMarkerToken, ownerCreateMints, ownerMarkupCustody } from './collection-membership.ts'
import { repeatsJsonKey } from './json-leaves.ts'
import { exchangeAuthHeaderPredicate, principalCredParity } from './request-credentials.ts'
import { responseLeaves } from './response-leaves.ts'
import { type FactCustodyView, sealFactCustodyView } from './scoped-capability-lattice.ts'
import {
  assessExactByteReadback,
  assessMarkupReadback,
  NO_MARKUP_READBACK_ATTESTATION,
} from './rbac-wire-readback.ts'
import {
  type CallerCalibration,
  custodyResponseHdrs,
  jsonDiffPaths,
  NO_CALIBRATION,
  pruneCalibrated,
  withinCalibration,
} from './rbac-premise-helpers.ts'
import { sealedRequest } from './rbac-role-rank.ts'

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
 * N3 + R3-05 K5: read-BFLA privileged-vs-probe state match. JSON: every differing path lies in the empirical caller
 * calibration `dcal` (`D_cal`; empty: exact equality) and the probe keeps substantive JSON outside `D_cal`; no key-name
 * stripping. C62: markup goes through the SSR readback parity (`assessMarkupReadback`), never raw text equality; only
 * host CSRF digests strip. C68-W2-K2: the custody-bearing leaf must be in `custody` (`ownerMintedCustody`); the
 * unattested default proves no markup custody (fail closed).
 */
export function readBflaStatesMatch(
  privFact: FactExchange,
  probeFact: FactExchange,
  custody: ReadonlySet<string> = NO_MARKUP_READBACK_ATTESTATION.custody,
  dcal: CallerCalibration = NO_CALIBRATION,
): boolean {
  if (privFact.responseJson !== undefined && probeFact.responseJson !== undefined) {
    const diff = jsonDiffPaths(privFact.responseJson, probeFact.responseJson)
    return (
      diff !== null &&
      diff.every(p => withinCalibration(p, dcal)) &&
      hasSubstantiveJson(pruneCalibrated(probeFact.responseJson, dcal))
    )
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
const sameCredKey = (a: FactExchange, b: FactExchange): boolean =>
  principalCredParity(a, b) === 'same'
/**
 * EXP-B4-BINARY-READBACK: the main read-BFLA state parity. A declared non-HTML, non-JSON pair (PDF, CSV, image, octet
 * stream) binds only by exact sealed bytes between distinct principals, disjoint from every unattributed / anonymous
 * response in `graph` (`assessExactByteReadback`); every other pair keeps `readBflaStatesMatch` under `dcal`
 * (`validatedPremiseCalibration`, never one rebuilt here for the pair).
 */
export function readBflaReadbackParity(
  privFact: FactExchange,
  probeFact: FactExchange,
  graph: readonly FactExchange[],
  dcal: CallerCalibration,
): boolean {
  return readBflaParityArm(privFact, probeFact, graph, dcal) !== 'mismatch'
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
  dcal: CallerCalibration,
): 'binary' | 'structured' | 'mismatch' {
  const anon = graph.filter(f => f.isAnonymous || f.canonicalActor === null || f.tenant === null)
  const bin = assessExactByteReadback(privFact, probeFact, anon)
  if (bin.kind === 'not_applicable')
    return readBflaStatesMatch(
      privFact,
      probeFact,
      ownerMintedCustody(graph, privFact, probeFact),
      dcal,
    )
      ? 'structured'
      : 'mismatch'
  return bin.kind === 'match' &&
    principalCredParity(privFact, probeFact) === 'distinct' &&
    !(privFact.canonicalActor && privFact.canonicalActor === probeFact.canonicalActor)
    ? 'binary'
    : 'mismatch'
}
