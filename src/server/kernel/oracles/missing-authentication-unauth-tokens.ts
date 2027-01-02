/**
 * CWE-306 `unauthenticated_private_canary` ORACLE-SHAPE-C probe-token provenance (pure, sync, fail-closed; split out of
 * `tenancy-peer-unauth.ts` verbatim): the anonymous probe's decoded request-plane tokens, the unissued-capability gap
 * (no served / out-of-band capability rides the probe beyond the victim object id), and the sealed decoded plane a
 * same-plane named-tenant denial must match. Read by `missing-authentication-unauth-read.ts`.
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { followedLoginBounceLandings } from '../support/anon-replay-refusal.ts'
import { leafVisitor, walkJsonBounded } from '../support/bounded-json-walk.ts'
import { evaluateObligationTree, need } from '../primitives/index.ts'
import { assertNever } from '../wire-body-dispatch.ts'
import {
  decodeUrlencodedPlane,
  requestPlanesWitnessAbsence,
} from '../support/decoded-request-plane.ts'
import type { DeclaredProbeRoute, TenancyCanaryExchange } from '../support/tenancy-types.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { credentialHeaderEntries } from '../support/request-credentials.ts'
import { sealedRequestBody } from '../support/tenancy-wire-primitives.ts'
import { stripErrorSubtrees } from '../support/tenancy-response-leaf-primitives.ts'
import { buildOracleFactGraph } from '../support/shared-authz-bedrock.ts'
import { CAPABILITY_FLOOR_CHARS, sameQueryReading } from '../support/tenancy-visibility-helpers.ts'
import { isAnonExchange, normStr } from '../support/tenant-identity.ts'
import { oracleFactId, safeSerialize } from '../fact-graph/oracle-fact-adapter.ts'
import {
  isRec,
  isStale,
  objPath,
  refIn,
  sealFacts,
} from '../support/missing-authentication-request-authority.ts'

type Ex = TenancyCanaryExchange

export const credParts = (v: string): string[] => [
  v,
  ...v.split(/[;\s]+/),
  ...v.split(/[;\s]+/).map(part => part.slice(part.indexOf('=') + 1)),
]

/** ORACLE-SHAPE-C capability floor: a token of `>= 8` chars may be an issued or out-of-band capability. */
export const capabilitySized = (t: string): boolean => t.trim().length >= CAPABILITY_FLOOR_CHARS
/** Percent-decoded spelling of one path segment (`+` stays literal in a path); `null` on a malformed escape. */
export const segDecoded = (s: string): string | null => {
  const r = decodeUrlencodedPlane(`x=${s.replaceAll('&', '%26')}`, 'literal')
  return r.kind === 'pairs' ? (r.pairs[0]?.[1] ?? null) : null
}
/** Object keys of `root` (bounded walk; an exhausted walk records what it reached: vocabulary only ever narrows). */
const jsonKeys = (root: unknown, out: Set<string>): void => {
  walkJsonBounded(
    root,
    leafVisitor(() => undefined, { onEntry: k => (out.add(k), 'descend') }),
  )
}
/** One request-plane token of the anonymous probe: a path segment, a query / body key, or a query / body value. */
export type ProbeToken = { readonly at: 'segment' | 'key' | 'value'; readonly text: string }
/** The raw path segments of `f`'s request path. */
const rawSegments = (f: FactExchange): string[] => objPath(f).split('/').filter(Boolean)
/**
 * The owner anchor provably authenticated in request headers alone, and sent every pair of `pairs` (`name\nvalue`)
 * itself. A cookie (or query) credential on it means the create may sit behind a guard that never reads those headers.
 * The live recorder scrubs a vault credential off the headers, so an anchor whose credential neither plane shows fails.
 */
function anchorOnHeaderPlane(anchorFact: FactExchange, pairs: ReadonlySet<string>): boolean {
  const sent = new Set(
    Object.entries(anchorFact.requestHeaders).map(
      ([k, v]) => `${k.trim().toLowerCase()}\n${v.trim()}`,
    ),
  )
  const atoms = (anchorFact.wireAuthCustody?.wireCredentialAtoms ?? []).map(a => a.carrier)
  const names = [
    ...credentialHeaderEntries(anchorFact).map(([k]) => k),
    ...anchorFact.attestedAuthHeaders,
  ]
  const carriers = [...atoms, ...names.map(k => (k === 'cookie' ? 'cookie' : 'header'))]
  return (
    [...pairs].every(p => sent.has(p)) && carriers.length > 0 && carriers.every(c => c === 'header')
  )
}
/**
 * `f` is a wire-proven followed login bounce ({@link followedLoginBounceLandings}) that speaks for the probe's own auth
 * layer. An app may guard its HTML pages by cookie and its API by a header, and the page guard ignores that header, so
 * a bounce there says nothing about it. The bounce must therefore be on the owner anchor's operation with the same
 * query reading (and no extra query parameter the probe omitted), the probe's path must be the bounced path itself or
 * its direct child naming `victimId` (`POST /posts` then `GET /posts/7`, never `POST /app` then `GET /app/api?id=7`),
 * and the bounce must hold on both the full round graph (keeping every veto wide) and `freshAuthGraph` (so every
 * credited landing and divergent principal is fresh on the probe's own authority). The owner anchor must also have used
 * the probe's credential plane ({@link anchorOnHeaderPlane} over the probe's header `pairs`): a cookie-guarded parent
 * page bounces a request whose API key its child download accepts. The caller checks `f`'s strict credential-free
 * identity, authority and header parity.
 */
export function bouncedOnProbePlane(
  f: FactExchange,
  graph: EvidenceFactGraph,
  freshAuthGraph: EvidenceFactGraph,
  anchorFact: FactExchange,
  probeFact: FactExchange,
  victimId: string | null,
  pairs: ReadonlySet<string>,
): boolean {
  const bounced = rawSegments(f),
    probed = rawSegments(probeFact)
  const child = probed[bounced.length]
  const samePlane =
    probed.length === bounced.length ||
    (probed.length === bounced.length + 1 &&
      victimId !== null &&
      child !== undefined &&
      (child === victimId || segDecoded(child) === victimId))
  const fHasQuery = (f.pathAndQuery.split('#', 1)[0] ?? '').includes('?')
  const freshFact = freshAuthGraph.exchangesById.get(f.exchangeId)
  return (
    f.operationKey === anchorFact.operationKey &&
    anchorOnHeaderPlane(anchorFact, pairs) &&
    sameQueryReading(f.pathAndQuery, anchorFact.pathAndQuery) &&
    (!fHasQuery || sameQueryReading(f.pathAndQuery, probeFact.pathAndQuery)) &&
    bounced.length > 0 &&
    samePlane &&
    bounced.every((s, i) => s === probed[i]) &&
    freshFact !== undefined &&
    followedLoginBounceLandings(f, graph) !== null &&
    followedLoginBounceLandings(freshFact, freshAuthGraph) !== null
  )
}
/** Subdelimiter- and non-alphanumeric-split runs of one path segment (zero regexes). */
function segSubtokens(s: string): string[] {
  const out: string[] = []
  const splitBy = (isSep: (c: number) => boolean): void => {
    let start = 0
    for (let i = 0; i <= s.length; i += 1) {
      const c = i < s.length ? s.charCodeAt(i) : -1
      if (c === -1 || isSep(c)) {
        if (i > start) out.push(s.slice(start, i))
        start = i + 1
      }
    }
  }
  splitBy(
    c =>
      c === 59 ||
      c === 61 ||
      c === 58 ||
      c === 44 ||
      c === 45 ||
      c === 46 ||
      c === 43 ||
      c === 126 ||
      c === 32,
  )
  splitBy(c => !((c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122)))
  return out
}
/** Object keys declared across 2xx non-probe response JSON (error subtrees excluded). */
export function declaredKeys(facts: readonly FactExchange[]): Set<string> {
  const keys = new Set<string>()
  for (const f of facts) if (isHttp2xx(f.status)) jsonKeys(stripErrorSubtrees(f.responseJson), keys)
  return keys
}
/** True when `v` is a tRPC SuperJSON `{ json, meta }` wrapper whose `meta` channel the tRPC codec drops from `args`. */
const hasSuperJsonMeta = (v: unknown): boolean =>
  isRec(v) &&
  Object.hasOwn(v, 'json') &&
  Object.hasOwn(v, 'meta') &&
  Object.keys(v).every(k => k === 'json' || k === 'meta')
/**
 * True when a non-REST wire JSON envelope carries unmodeled channels (`extensions`, GraphQL directives / comments /
 * variable defaults, SuperJSON `meta`, JSON-RPC non-scalar `id` or truncated batch / positional `params`, or any
 * unmodeled non-REST transport).
 */
function nonRestEnvelopeCarriesExtra(
  transport: string,
  value: unknown,
  victimId: string | null,
): boolean {
  const items = Array.isArray(value) ? value : [value]
  if (transport === 'graphql') {
    if (items.length > 32) return true
    return items.some(item => {
      if (
        !isRec(item) ||
        Object.hasOwn(item, 'extensions') ||
        Object.keys(item).some(k => k !== 'query' && k !== 'variables' && k !== 'operationName') ||
        (item.operationName != null && typeof item.operationName !== 'string')
      )
        return true
      if (typeof item.query === 'string') {
        const q = victimId ? item.query.replaceAll(victimId, '') : item.query
        if (q.includes('@') || q.includes('#') || q.includes('=')) return true
      }
      return false
    })
  }
  if (transport === 'jsonrpc') {
    if (items.length > 32) return true
    return items.some(
      item =>
        !isRec(item) ||
        Object.keys(item).some(
          k => k !== 'jsonrpc' && k !== 'id' && k !== 'method' && k !== 'params',
        ) ||
        (item.id != null && typeof item.id !== 'number' && typeof item.id !== 'string') ||
        (Array.isArray(item.params) && item.params.length > 32),
    )
  }
  if (transport === 'trpc') {
    if (Array.isArray(value)) return true
    return hasSuperJsonMeta(value) || (isRec(value) && Object.values(value).some(hasSuperJsonMeta))
  }
  return true
}
/**
 * ORACLE-SHAPE-C: the probe's request-plane tokens: decoded path segments (malformed or nested percent-escapes are
 * unreadable), decoded query pairs, and body pairs (for REST, an unambiguous wire-JSON document's keys and scalar
 * leaves — duplicate keys and lossy numerals fail closed — else the body's urlencoded pairs whatever media type it
 * claims; for non-REST transports, an unambiguous wire-JSON envelope with no unmodeled channels plus the decoded
 * operation `args`). `null` = an unreadable plane: never provenance-clean.
 */
export function probeTokens(
  probeFact: FactExchange,
  body: { readonly text: string },
  victimId: string | null,
): ProbeToken[] | null {
  const pq = probeFact.pathAndQuery.split('#', 1)[0] ?? '',
    q = pq.indexOf('?')
  const out: ProbeToken[] = []
  for (const s of objPath(probeFact).split('/').filter(Boolean)) {
    const dec = segDecoded(s)
    if (dec === null || segDecoded(dec) !== dec) return null
    out.push({ at: 'segment', text: dec })
  }
  const pairs = (raw: string, plus: 'form' | 'literal'): boolean => {
    if (!raw.split('&').every(part => !part || part.includes('='))) return false
    const r = decodeUrlencodedPlane(raw, plus)
    if (r.kind !== 'pairs') return false
    for (const [k, v] of r.pairs) {
      if (segDecoded(k) !== k || segDecoded(v) !== v) return false
      out.push({ at: 'key', text: k }, { at: 'value', text: v })
    }
    return true
  }
  if (q >= 0) {
    const qRaw = pq.slice(q + 1)
    if (!pairs(qRaw, 'form') || (qRaw.includes('+') && !pairs(qRaw, 'literal'))) return null
  }
  if (probeFact.transport !== 'rest') {
    if (!probeFact.decodeSucceeded) return null
    if (body.text.trim()) {
      const wj = parseWireJsonText(body.text)
      if (wj.kind !== 'unique' || wj.exactNumerals.size > 0) return null
      if (nonRestEnvelopeCarriesExtra(probeFact.transport, wj.value, victimId)) return null
      const items = Array.isArray(wj.value) ? wj.value : [wj.value]
      if (probeFact.transport === 'jsonrpc') {
        for (const item of items)
          if (isRec(item) && typeof item.id === 'string') out.push({ at: 'value', text: item.id })
      } else if (probeFact.transport === 'graphql') {
        for (const item of items)
          if (isRec(item) && typeof item.operationName === 'string' && item.operationName.trim())
            out.push({ at: 'segment', text: item.operationName.trim() })
      }
    }
    const walk = walkJsonBounded(
      probeFact.args,
      leafVisitor(v => void out.push({ at: 'value', text: String(v) }), {
        onEntry: k => {
          const parts = probeFact.transport === 'graphql' ? k.split('.') : [k]
          for (let i = 0; i < parts.length - 1; i += 1)
            if (parts[i]) out.push({ at: 'segment', text: parts[i]! })
          out.push({ at: 'key', text: parts[parts.length - 1] ?? k })
          return 'descend'
        },
      }),
    )
    return walk.kind === 'complete' ? out : null
  }
  if (!body.text.trim()) return out
  const wj = parseWireJsonText(body.text)
  if (
    wj.kind === 'duplicate_key' ||
    (wj.kind === 'invalid_or_truncated' && wj.reason === 'budget_exceeded')
  )
    return null
  if (wj.kind === 'unique') {
    if (wj.exactNumerals.size > 0) return null
    const walk = walkJsonBounded(
      wj.value,
      leafVisitor(v => void out.push({ at: 'value', text: String(v) }), {
        onEntry: k => (out.push({ at: 'key', text: k }), 'descend'),
      }),
    )
    return walk.kind === 'complete' ? out : null
  }
  return pairs(body.text, 'form') ? out : null
}
/** An owner request vouches for route vocabulary only when it completed before the probe was sent. */
const OWNER_ROUTE_BEFORE_PROBE = need(
  { kind: 'before', a: 'owner', b: 'probe' },
  'owner_route_not_before_probe',
)
/** Why the anonymous probe may carry an issued or out-of-band capability ({@link unissuedCapabilityGap}). */
export type UnissuedCapabilityGap =
  | 'unauth_capability_provenance_unproven'
  | 'unauth_path_segment_undeclared'
/**
 * ORACLE-SHAPE-C unissued-capability provenance (fail closed): the anonymous probe may address the victim object by its
 * id anywhere (path segment, query or body value) but carries no other provenance-free text. (1) No segment or value
 * (other than the victim object id) of `>= 8` chars was served by any non-probe exchange of any persona (body text,
 * JSON leaves, header values: an issued share / invite / read key), decoded and case-folded; for non-route segments,
 * subdelimiter / non-alphanumeric pieces are checked too. (2) Residue — a query / body key no 2xx non-probe response
 * JSON declares as schema (a request key or error-body echo never is), or a query / body value other than the victim
 * object id — has unknown origin: capability-sized residue may be an out-of-band capability and fails; sub-floor
 * residue values (and undeclared keys matching any served scalar/header token) must never have been served (an issued
 * short code), and then only a same-plane named-tenant denial credits the private witness (`assessUnauthPrivateWitness` (`missing-authentication-unauth-read.ts`)).
 * (4) Every path segment after the id segment is owner-side route vocabulary: a path segment that a non-stale authenticated
 * victim-tenant request sent on the probe's origin, sealed strictly before the probe. The host replays the probe's own
 * request as the owner after the probe, so a later owner read only echoes the probe and never vouches for a read key; an
 * outsider control mirroring the probe, or an anonymous request, never does either.
 * (5) A path segment the app's own declared route spells out ({@link declaredLiterals}) is a static word, so (1) and (4)
 * pass it. A parameter of that route is still checked: when a declared route of the probe's path length is attested,
 * owner-side vocabulary never clears a capability-sized segment that route does not spell out, even one the owner
 * requested before the probe. The gap names the check that failed: (4) alone is `unauth_path_segment_undeclared`.
 */
export function unissuedCapabilityGap(
  probeFact: FactExchange,
  body: { readonly text: string },
  others: readonly Ex[],
  victimId: string | null,
  victimTenant: string,
  declaredRoute: DeclaredProbeRoute,
): UnissuedCapabilityGap | null {
  const toks = probeTokens(probeFact, body, victimId)
  if (!toks || !victimId) return 'unauth_capability_provenance_unproven'
  const isId = (t: string): boolean => t === victimId
  const facts = buildOracleFactGraph(others).exchanges,
    ownerSide = new Set(
      others
        .filter(
          ex => !isStale(ex) && !isAnonExchange(ex) && normStr(ex.actorTenant) === victimTenant,
        )
        .map(oracleFactId),
    )
  /** `f` completed before the probe was sent (sealed host order; an unsealed or unordered pair fails closed). */
  const beforeProbe = (f: FactExchange): boolean => {
    const v = sealFacts([f, probeFact])
    const arms = { owner: f.exchangeId, probe: probeFact.exchangeId }
    return !!v && evaluateObligationTree(OWNER_ROUTE_BEFORE_PROBE, v, { arms, groups: {} }).ok
  }
  // The served plane through each fact's seal: response wire text, JSON and header values. `servedUnobservable`: some
  // response is unobservable (a cut / truncated wire body, even with pre-parsed JSON beside it, or an unsealable
  // record) and may have served any token.
  const servedPlanes: string[] = []
  const servedBy: ServedPlanes[] = []
  const servedScalars = new Set<string>()
  let servedUnobservable = false
  for (const f of facts) {
    const sv = sealFacts([f]),
      r = refIn(sv, f),
      t = sv && r ? sv.rawBodyText(r, 'response') : null
    const raw = !t
      ? null
      : !('kind' in t)
        ? sv!.read(t)
        : t.suffix === 'envelope_absent' || t.suffix === 'pre_parsed_lossy'
          ? ''
          : null
    if (raw === null) {
      servedUnobservable = true
      break
    }
    const hdrVals = Object.values(f.responseHeaders)
    const planes = [raw, safeSerialize(f.responseJson ?? ''), ...hdrVals]
    servedPlanes.push(...planes)
    servedBy.push({ fact: f, planes })
    const sw = walkJsonBounded(
      f.responseJson,
      leafVisitor(v => {
        const s = String(v).trim().toLowerCase()
        if (s) servedScalars.add(s)
      }),
    )
    if (sw.kind !== 'complete') {
      servedUnobservable = true
      break
    }
    for (const h of hdrVals) {
      const s = h.trim().toLowerCase()
      if (s) servedScalars.add(s)
      for (const sub of segSubtokens(h)) servedScalars.add(sub.toLowerCase())
    }
  }
  const keys = declaredKeys(facts)
  const residue = toks.filter(t =>
    t.at === 'key' ? !keys.has(t.text) : t.at === 'value' && !isId(t.text),
  )
  if (residue.some(t => capabilitySized(t.text))) return 'unauth_capability_provenance_unproven'
  if (
    residue.some(
      t =>
        t.at === 'key' &&
        t.text.trim().length > 0 &&
        (servedUnobservable || servedScalars.has(t.text.trim().toLowerCase())),
    )
  )
    return 'unauth_capability_provenance_unproven'
  const probeSegs = objPath(probeFact).split('/').filter(Boolean)
  const route = new Set(
    facts
      .filter(f => ownerSide.has(f.exchangeId) && f.origin === probeFact.origin && beforeProbe(f))
      .flatMap(f =>
        objPath(f)
          .split('/')
          .filter(Boolean)
          .flatMap(s => {
            const d = segDecoded(s)
            return d === null ? [] : [d]
          }),
      ),
  )
  /** Owner-side vocabulary clears `t`, unless `t` is capability-sized and an attested declared route settles its slot. */
  const routeSettled =
    declaredRoute.kind === 'attested' &&
    probeSegs.length > 0 &&
    declaredRoute.segments.length === probeSegs.length
  const routeAllows = (t: ProbeToken): boolean =>
    route.has(t.text) && !(routeSettled && capabilitySized(t.text))
  const issuedNeedles = residue.flatMap(t =>
    t.at === 'value' && t.text.trim() ? [t.text.trim()] : [],
  )
  const shared = servedUnobservable
    ? new Set<ProbeToken>()
    : sharedTargetPrefix(probeFact, toks, others, servedBy, victimId, victimTenant)
  const declared = declaredLiterals(probeFact, toks, declaredRoute)
  for (const t of toks) {
    if (t.at === 'key' || isId(t.text) || shared.has(t) || declared.has(t)) continue
    if (capabilitySized(t.text)) issuedNeedles.push(t.text.trim())
    if (!routeAllows(t)) {
      for (const sub of segSubtokens(t.text))
        if (!isId(sub) && capabilitySized(sub)) issuedNeedles.push(sub.trim())
    }
  }
  if (
    issuedNeedles.length > 0 &&
    (servedUnobservable || !requestPlanesWitnessAbsence(servedPlanes, issuedNeedles))
  )
    return 'unauth_capability_provenance_unproven'
  const segs = toks.filter(t => t.at === 'segment')
  const at = segs.findIndex(t => t.text === victimId)
  if (at >= 0)
    return segs.slice(at + 1).some(t => !routeAllows(t) && !declared.has(t))
      ? 'unauth_path_segment_undeclared'
      : null
  if (toks.some(t => t.at === 'value' && t.text === victimId)) return null
  // WRU-K1 (fail closed): a probe naming the victim id in no path segment and no query / body value (a listing, or a
  // composite `appId/0` slot) vouches for none of its URL path: every segment must be owner-side route vocabulary. A
  // declared route does not help here: a public listing has one too.
  return probeSegs.some(sg => !route.has(segDecoded(sg) ?? sg))
    ? 'unauth_capability_provenance_unproven'
    : null
}
/**
 * The probe's path-segment tokens its declared route spells out, compared by position: a word sealed for one position
 * never clears another segment, and a route of another length clears none. Query, body and protocol tokens are never one.
 */
export function declaredLiterals(
  probeFact: FactExchange,
  toks: readonly ProbeToken[],
  declaredRoute: DeclaredProbeRoute,
): ReadonlySet<ProbeToken> {
  switch (declaredRoute.kind) {
    case 'unattested':
      return new Set()
    case 'attested': {
      const pathToks = toks.slice(0, objPath(probeFact).split('/').filter(Boolean).length)
      const { segments } = declaredRoute
      if (pathToks.length !== segments.length) return new Set()
      return new Set(pathToks.filter((t, i) => t.at === 'segment' && t.text === segments[i]))
    }
    default:
      return assertNever(declaredRoute)
  }
}
/** The decoded path segments of `f` (`null`: a malformed escape, never matched). */
const decodedSegments = (f: FactExchange): (string | null)[] =>
  objPath(f).split('/').filter(Boolean).map(segDecoded)
/** K10: the owner write completed before an exchange serving the exempt segment was sent (unordered: fails closed). */
const OWNER_WRITE_BEFORE_ISSUANCE = need(
  { kind: 'before', a: 'a', b: 'b' },
  'shared_prefix_owner_write_not_before_issuance',
)
/** One non-probe exchange and its observed served planes (response wire text, JSON and header values). */
interface ServedPlanes {
  readonly fact: FactExchange
  readonly planes: readonly string[]
}
/**
 * The issued-capability needles path segment `t` contributes: itself and its non-id pieces, each only when
 * capability-sized (a sub-floor segment is never an issued-capability needle in the scan, so it has no issuance to order).
 */
const segmentNeedles = (t: string, victimId: string): string[] =>
  [t, ...segSubtokens(t).filter(s => s !== victimId)].filter(capabilitySized)

/**
 * K10: the probe's path-segment tokens BEFORE the victim id segment that are shared route prefix, not an issued
 * capability: the probe's decoded prefix up to and including the segment (`segs[0..i]`) leads the path of BOTH a
 * served (`2xx`, no typed denial) owner-side (victim-tenant, credentialed) write and a credentialed outsider (another
 * tenant) `2xx`, each on the probe's origin, AND that owner write completed in sealed host order strictly before every
 * other exchange that served the segment (or a capability-sized piece of it) was sent. The owner typed it into a landed
 * setup write before any response could have issued it, so it is client-held route vocabulary, never a key the victim
 * was issued (a share token served by `POST /documents/42/share` and only then written under never qualifies, whatever
 * an outsider was served on it: an outsider `2xx` on a capability path is what a capability URL does). A failed owner
 * write, an unordered or straddling pair, or an unsealable transcript exempts nothing. Query and body tokens and every
 * segment after the id are never exempt (`?share=<tok>`, `/documents/42/<readKey>`), and the outsider `403` control on
 * the target stays required by the caller. Empty when the probe's path never names the id.
 */
function sharedTargetPrefix(
  probeFact: FactExchange,
  toks: readonly ProbeToken[],
  others: readonly Ex[],
  servedBy: readonly ServedPlanes[],
  victimId: string,
  victimTenant: string,
): ReadonlySet<ProbeToken> {
  const pathToks = toks.slice(0, objPath(probeFact).split('/').filter(Boolean).length)
  const at = pathToks.findIndex(t => t.at === 'segment' && t.text === victimId)
  if (at <= 0 || pathToks.slice(0, at).some(t => t.at !== 'segment')) return new Set()
  const view = sealFacts(servedBy.map(s => s.fact))
  if (!view) return new Set()
  const tenantOf = new Map(others.map(ex => [oracleFactId(ex), ex] as const))
  const owners: FactExchange[] = []
  const outsiders: (string | null)[][] = []
  for (const { fact: f } of servedBy) {
    const ex = tenantOf.get(f.exchangeId)
    if (!ex || isAnonExchange(ex) || f.origin !== probeFact.origin) continue
    if (!isHttp2xx(f.status) || f.hasTypedDenialError) continue
    const tenant = normStr(ex.actorTenant)
    if (tenant === victimTenant) {
      if (!f.isReadOperation) owners.push(f)
    } else if (tenant) outsiders.push(decodedSegments(f))
  }
  const leadsPath = (p: readonly (string | null)[], n: number): boolean =>
    p.length > n && pathToks.slice(0, n + 1).every((t, i) => p[i] === t.text)
  /** Owner write `w` completed before every other exchange serving segment `n` was sent (sealed host order). */
  const predatesIssuance = (w: FactExchange, n: number): boolean => {
    const needles = segmentNeedles(pathToks[n]!.text, victimId)
    return servedBy.every(
      ({ fact: s, planes }) =>
        s.exchangeId === w.exchangeId ||
        requestPlanesWitnessAbsence(planes, needles) ||
        evaluateObligationTree(OWNER_WRITE_BEFORE_ISSUANCE, view, {
          arms: { a: w.exchangeId, b: s.exchangeId },
          groups: {},
        }).ok,
    )
  }
  const out = new Set<ProbeToken>()
  for (let i = 0; i < at; i += 1) {
    if (!outsiders.some(p => leadsPath(p, i))) break
    if (!owners.some(w => leadsPath(decodedSegments(w), i) && predatesIssuance(w, i))) break
    out.add(pathToks[i]!)
  }
  return out
}

/** ORACLE-SHAPE-C: `f`'s decoded request plane ({@link probeTokens}) through the sealed view; `null` = unreadable. */
export function decodedPlane(
  v: EvidenceView | null,
  f: FactExchange,
  victimId: string,
): ProbeToken[] | null {
  const rb = v ? sealedRequestBody(v, f) : null
  return rb ? probeTokens(f, rb, victimId) : null
}
