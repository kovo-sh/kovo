/**
 * R3-05 `tenancy_canary` boundary extensions (pure, sync, fail-closed):
 *   - same-tenant horizontal peer isolation (`peerIsolation`): an equal, non-elevated peer reading/mutating the victim's
 *     fresh host-minted seed object that is absent from the peer's own collection baseline;
 *   - CWE-306 `unauthenticated_private_canary`: an anonymous read of a fresh seed object whose setup write was
 *     auth-guarded and whose parent collection (or a named non-victim tenant) is denied. DJ-K1: the probe's request
 *     headers carry wire-attested credential provenance (never a header-name wordlist): every pair is host-volatile, the
 *     authority, or carried verbatim, all together, by ONE credential-free anonymous request the server refused `401` on
 *     the probe's authority; an anchor-response id (W5-L3 file body, HTML href) binds only with a peer `403` capability-URL witness.
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { isHttp2xx, isObjectIdKey } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { leafVisitor, walkJsonBounded } from '../support/bounded-json-walk.ts'
import {
  decodeUrlencodedPlane,
  requestPlanesWitnessAbsence,
} from '../support/decoded-request-plane.ts'
import { assessMidTierPeerWitness, peerTierOf } from './tenancy-peer-midtier.ts'
import type { TenancyCanaryExchange, TenancyCanaryInput } from '../support/tenancy-types.ts'
import { requestPlaneParityGap } from '../support/signed-url-exchange.ts'
import { hasQueryConflict, innermostCanaryObjectId, responseLeaf } from './tenancy-context-swap.ts'
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { sealFactTranscript, sealedRequestBody } from './tenancy-location-id.ts'
import {
  rawResponseContainsCanary,
  responseCanaryPresence,
  stripErrorSubtrees,
  targetsExactObject,
} from './tenancy-secondary-fk.ts'
import {
  buildOracleFactGraph,
  sameConcreteObject,
  servedCustodyMayHold,
} from './tenancy-visibility.ts'
import {
  CAPABILITY_FLOOR_CHARS,
  isDeniedOrNotFoundFact,
  isMethodOverridden,
  requestContainsLiteral,
  sameBodyReading,
  sameConcreteTarget,
  sameQueryReading,
} from '../support/tenancy-visibility-helpers.ts'
import { isAnonExchange, isNamedTenant, normStr } from '../support/tenant-identity.ts'
import {
  anonArmOf,
  isAnonReplayRefused,
  isCredentialFreeAnon,
} from '../support/anon-replay-refusal.ts'
import { sealFactCustodyView } from '../evidence-view/custody-view.ts'
import { evaluateObligationTree, need } from '../primitives/index.ts'
import { decodeHtmlAttrPlane } from '../support/html-attr-planes.ts'
import {
  exchangeAuthHeaderPredicate,
  isVolatileTransportHeader,
} from '../support/request-credentials.ts'
import { foldStatus } from '../support/typed-outcome.ts'
import { oracleFactId, safeSerialize } from '../fact-graph/oracle-fact-adapter.ts'

type Ex = TenancyCanaryExchange
/** Concrete object path (query / fragment and trailing slashes dropped) and its own concrete parent collection. */
const objPath = (x: FactExchange): string =>
  (x.pathAndQuery.split(/[?#]/, 1)[0] ?? '').replace(/\/+$/, '')
const concreteParent = (x: FactExchange): string => objPath(x).replace(/\/[^/]+$/, '')
/**
 * ORACLE-SHAPE-C: the REST collection a probe addresses `id` in: the path before the id's segment, or (id in a query
 * value on a bodyless REST read operation) the probe's own path; `null` for any non-REST transport, non-read method, or
 * body-bearing lookup (no REST collection parent). Never a template-equal sibling parent or the object path itself.
 */
const addressedParent = (
  x: FactExchange,
  id: string,
  body: { readonly text: string } | null,
  toks: readonly ProbeToken[] | null,
): string | null => {
  if (x.transport !== 'rest' || !x.isReadOperation || !body || body.text.trim()) return null
  if (capabilitySized(id)) return null // H3-P5 #24: a capability-sized id may be the read key (a capability URL)
  const path = objPath(x),
    at = idSegmentAt(path, id)
  if (at !== undefined) return path.split('/').slice(0, at).join('/')
  return x.pathAndQuery.includes('?') && !!toks?.some(t => t.at === 'value' && t.text === id)
    ? path
    : null
}
/** Index of `id`'s path segment (raw or percent-decoded), or `undefined` (not a non-root segment of `path`). */
const idSegmentAt = (path: string, id: string): number | undefined => {
  const at = path.split('/').findIndex(s => s === id || segDecoded(s) === id)
  return at > 0 ? at : undefined
}
/**
 * BH49 request-plane binding of two same-principal reads (afterRead vs before-read, peer baseline vs probe): same origin,
 * Host and negotiated representation (R3-05: a vendor-versioned Accept re-routes the read; an Accept-Language locale with
 * no translation 404s), no duplicate / conflicting query key, and
 * BH39 `requestPlaneParityGap` over the RAW wire headers (the fact graph keeps one value per lower-cased name, so a
 * case-variant duplicate could hide a swapped tenant selector).
 */
export function sameRequestPlane(a: Ex, af: FactExchange, b: Ex, bf: FactExchange): boolean {
  return (
    normStr(af.origin) === normStr(bf.origin) &&
    ['host', 'accept', 'accept-language'].every(h => rawHdr(a, h) === rawHdr(b, h)) &&
    !hasQueryConflict(a) &&
    !hasQueryConflict(b) &&
    sameQueryReading(af.pathAndQuery, bf.pathAndQuery) &&
    !requestPlaneParityGap(
      { ...af, requestHeaders: a.requestHeaders ?? {} },
      { ...bf, requestHeaders: b.requestHeaders ?? {} },
    )
  )
}
const AUTH_DENIED = Object.freeze({ kind: 'auth_denied' as const })
const factOf = (graph: EvidenceFactGraph, ex: Ex): FactExchange | undefined =>
  graph.exchangesById.get(oracleFactId(ex))
/** C60: one sealed legacy host-window view of the distinct facts `fs` (`null` when the seal refuses them). */
const sealFacts = (fs: readonly (FactExchange | undefined)[]): EvidenceView | null =>
  sealFactTranscript([
    ...new Map(fs.flatMap(f => (f ? [[f.exchangeId, f] as const] : []))).values(),
  ])
const refIn = (v: EvidenceView | null, f: FactExchange): AttestedExchangeRef | null => {
  const r = v?.ref(f.exchangeId)
  return !r || 'kind' in r ? null : r
}
/**
 * C60: `x` provably sent after `open` completed and completed before `close` was sent, in sealed host custody order
 * (`placeIn` = `inside`; never raw completion `seq`). A straddling, mixed-stamp, self-cited or unsealed arm never credits.
 */
function provablyBetween(open: FactExchange, x: FactExchange, close: FactExchange): boolean {
  const v = sealFacts([open, x, close]),
    [ro, rx, rc] = [open, x, close].map(f => refIn(v, f))
  return !!v && !!ro && !!rx && !!rc && v.placeIn(rx, { open: ro, close: rc }) === 'inside'
}
type Rec = Record<string, unknown>
const isRec = (v: unknown): v is Rec => !!v && typeof v === 'object' && !Array.isArray(v)
/**
 * BH91 (R3-05): a peer baseline proves the object is absent from the peer's collection only when the response is provably
 * the whole collection. Decided structurally, never by paging-key names: a cursor, next/prev link, has-more flag of
 * either polarity, page number, page size or total all read alike without their key, so any Link header, a second
 * array, or any envelope leaf besides null, an empty string or a self link (no query) marks the page incomplete. The
 * single row array is never descended; an exhausted bounded walk is unseen, so incomplete. REST baseline requests
 * already carry no query or body (`isCanonical`), so page/limit parameters never reach here. C62: a non-JSON (HTML /
 * text) or scalar body is never proven whole (its pager is markup), so only a bare JSON row array or object qualifies.
 * C62 H1: a non-JSON body is `markup` (never whole; the peer claim then needs the same-object denial witness instead),
 * a JSON scalar stays `partial`.
 */
function baselineShape(ex: Ex, f: FactExchange): 'whole' | 'markup' | 'partial' {
  if (Object.keys(ex.responseHeaders ?? {}).some(k => k.trim().toLowerCase() === 'link'))
    return 'partial'
  if (f.responseJson == null) return 'markup'
  if (!isRec(f.responseJson)) return Array.isArray(f.responseJson) ? 'whole' : 'partial'
  const self = objPath(f)
  let arrays = 0,
    open = false
  const isSelf = (v: string): boolean =>
    !/[?#]/.test(v) &&
    (v.startsWith(f.origin) ? v.slice(f.origin.length) : v).replace(/\/+$/, '') === self
  const walk = walkJsonBounded(
    f.responseJson,
    leafVisitor(
      v => {
        open ||= !(v === '' || (typeof v === 'string' && isSelf(v)))
      },
      {
        onEntry: (_k, v) =>
          open || (Array.isArray(v) && ++arrays > 1)
            ? ((open = true), 'halt')
            : Array.isArray(v)
              ? 'skip'
              : 'descend',
      },
    ),
  )
  return open || walk.kind !== 'complete' ? 'partial' : 'whole'
}

/**
 * Peer tier gate ({@link peerTierOf}): both roles ranked, equal and below admin; a mid-tier pair (above member) needs
 * the exact same role name and, in {@link assessPeerIsolation}, the monotone same-object denial witness. An org
 * admin/owner (or any elevated or unranked role) reading a member's object is legitimate visibility, never a peer IDOR.
 */
export function assessPeerTier(
  victimRole: string | null | undefined,
  attackerRole: string | null | undefined,
): boolean {
  return peerTierOf(victimRole, attackerRole) !== null
}

export interface PeerIsolationInput {
  readonly input: TenancyCanaryInput
  readonly graph: EvidenceFactGraph
  readonly pending: readonly Ex[]
  readonly anon: readonly Ex[]
  readonly anchor: Ex
  readonly probeFact: FactExchange
  readonly attackerPersona: string
  readonly victimId: string
  /** `isCanonicalUnfilteredReadSingle` (injected: tenancy-canary.ts imports this module). */
  readonly isCanonical: (ex: Ex, fact: FactExchange, forbiddenTokens: readonly string[]) => boolean
}

/** Peer negative controls (after the boundary witness); returns the reject code, or null when every control holds. */
export function assessPeerIsolation(w: PeerIsolationInput): string | null {
  const { victimCanary } = w.input
  const isAttacker = (ex: Ex): boolean =>
    !isAnonExchange(ex) && normStr(ex.actorPersona) === w.attackerPersona
  const victim = normStr(w.anchor.actorPersona)
  // Any non-victim principal's other 2xx response listing the fresh object proves a shared team/org resource.
  for (const ex of w.pending) {
    const f = factOf(w.graph, ex)
    if (
      !f ||
      f.exchangeId === w.probeFact.exchangeId ||
      isAnonExchange(ex) ||
      normStr(ex.actorPersona) === victim
    )
      continue
    if (!isHttp2xx(f.status)) continue
    if (targetsExactObject(ex, w.victimId, f)) continue
    const served = (t: string) => servedCustodyMayHold(ex, t) ?? rawResponseContainsCanary(ex, t)
    if (served(victimCanary) || served(w.victimId)) return 'shared_tenant_resource'
  }
  // The peer's own unfiltered read of the probe's concrete parent collection, between the victim anchor and the probe,
  // must exist (and, per the scan above, omit the object): an org-wide collection would list it. BH49: a template-equal
  // sibling parent (numeric / UUID ids collapse to `:id`) trivially omits the object and never stands in for it.
  // C60: the baseline must provably follow the anchor's completion (a read sent before the write committed omits it).
  const b = w.input.attackerBaselineExchange,
    bf = b ? factOf(w.graph, b) : undefined,
    af = factOf(w.graph, w.anchor)
  if (!b || !bf || !af || !isAttacker(b) || !provablyBetween(af, bf, w.probeFact))
    return 'missing_attacker_baseline_control'
  const shape = baselineShape(b, bf),
    base = peerTierOf(w.anchor.actorRole, w.input.probeExchange.actorRole) === 'base'
  // C62 H1: mid-tier peers and markup baselines both need the monotone same-object denial witness.
  const witness =
    shape === 'markup' || !base
      ? assessMidTierPeerWitness({ ...w, pool: w.pending, probe: w.input.probeExchange })
      : null
  if (
    !isHttp2xx(bf.status) ||
    bf.semanticOutcome !== 'ok' ||
    bf.hasTypedDenialError ||
    shape === 'partial' ||
    (shape === 'markup' && base && witness !== null)
  ) {
    return 'missing_attacker_baseline_control'
  }
  if (
    objPath(bf) !== concreteParent(w.probeFact) ||
    !sameRequestPlane(b, bf, w.input.probeExchange, w.probeFact) ||
    !w.isCanonical(b, bf, [w.victimId, victimCanary])
  ) {
    return 'missing_attacker_baseline_control'
  }
  // QA d3b9c4fcf (CREDIT polarity): the anon control binds the probe's own origin/Host authority, single decoded
  // query & body reading, non-overridden method, credential-free anon status, fresh generation, and post-anchor order —
  // never a repeated-key spelling `sameConcreteTarget` (VETO polarity) folds last-wins onto it, or a cross-vhost / stale 401.
  const probeAuth = authorityOf(w.probeFact, rawHdr(w.input.probeExchange, 'host'))
  const anonDenied = w.anon.some(a => {
    const f = factOf(w.graph, a)
    if (
      !f ||
      isStale(a) ||
      authorityOf(f, rawHdr(a, 'host')) !== probeAuth ||
      !isAnonReplayRefused(anonArmOf(a, f), AUTH_DENIED, rawResponseContainsCanary(a, victimCanary))
    )
      return false
    const av = sealFacts([af, f]),
      ra = refIn(av, af),
      rf = refIn(av, f)
    return (
      !!av &&
      !!ra &&
      !!rf &&
      av.order(ra, rf) === 'before' &&
      sameConcreteObject(f, w.probeFact, [w.victimId]) &&
      sameQueryReading(f.pathAndQuery, w.probeFact.pathAndQuery) &&
      sameBodyReading(f, w.probeFact)
    )
  })
  return anonDenied ? witness : 'missing_same_object_anon_control'
}

const credParts = (v: string): string[] => [
  v,
  ...v.split(/[;\s]+/),
  ...v.split(/[;\s]+/).map(part => part.slice(part.indexOf('=') + 1)),
]

/** ORACLE-SHAPE-C capability floor: a token of `>= 8` chars may be an issued or out-of-band capability. */
const capabilitySized = (t: string): boolean => t.trim().length >= CAPABILITY_FLOOR_CHARS
/** Percent-decoded spelling of one path segment (`+` stays literal in a path); `null` on a malformed escape. */
const segDecoded = (s: string): string | null => {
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
type ProbeToken = { readonly at: 'segment' | 'key' | 'value'; readonly text: string }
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
function declaredKeys(facts: readonly FactExchange[]): Set<string> {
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
function probeTokens(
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
/**
 * ORACLE-SHAPE-C unissued-capability provenance (fail closed): the anonymous probe may address the victim object by its
 * id anywhere (path segment, query or body value) but carries no other provenance-free text. (1) No segment or value
 * (other than the victim object id) of `>= 8` chars was served by any non-probe exchange of any persona (body text,
 * JSON leaves, header values: an issued share / invite / read key), decoded and case-folded; for non-route segments,
 * subdelimiter / non-alphanumeric pieces are checked too. (2) Residue — a query / body key no 2xx non-probe response
 * JSON declares as schema (a request key or error-body echo never is), or a query / body value other than the victim
 * object id — has unknown origin: capability-sized residue may be an out-of-band capability and fails; sub-floor
 * residue values (and undeclared keys matching any served scalar/header token) must never have been served (an issued
 * short code), and then only a same-plane named-tenant denial credits the private witness ({@link assessUnauthPrivateWitness}).
 * (4) Every path segment after the id segment is a path segment an authenticated victim-tenant request sent (owner-side
 * route vocabulary; an outsider control mirroring the probe, or an anonymous request, never vouches for a trailing read key).
 */
function unissuedCapabilityGap(
  probeFact: FactExchange,
  body: { readonly text: string },
  others: readonly Ex[],
  victimId: string | null,
  victimTenant: string,
): boolean {
  const toks = probeTokens(probeFact, body, victimId)
  if (!toks || !victimId) return true
  const isId = (t: string): boolean => t === victimId
  const facts = buildOracleFactGraph(others).exchanges,
    ownerSide = new Set(
      others
        .filter(ex => !isAnonExchange(ex) && normStr(ex.actorTenant) === victimTenant)
        .map(oracleFactId),
    )
  // The served plane through each fact's seal: response wire text, JSON and header values. `servedUnobservable`: some
  // response is unobservable (a cut / truncated wire body, even with pre-parsed JSON beside it, or an unsealable
  // record) and may have served any token.
  const servedPlanes: string[] = []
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
    servedPlanes.push(raw, safeSerialize(f.responseJson ?? ''), ...hdrVals)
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
  if (residue.some(t => capabilitySized(t.text))) return true
  if (
    residue.some(
      t =>
        t.at === 'key' &&
        t.text.trim().length > 0 &&
        (servedUnobservable || servedScalars.has(t.text.trim().toLowerCase())),
    )
  )
    return true
  const route = new Set(
    facts
      .filter(f => ownerSide.has(f.exchangeId))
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
  const issuedNeedles = residue.flatMap(t =>
    t.at === 'value' && t.text.trim() ? [t.text.trim()] : [],
  )
  for (const t of toks) {
    if (t.at === 'key' || isId(t.text)) continue
    if (capabilitySized(t.text)) issuedNeedles.push(t.text.trim())
    if (!route.has(t.text)) {
      for (const sub of segSubtokens(t.text))
        if (!isId(sub) && capabilitySized(sub)) issuedNeedles.push(sub.trim())
    }
  }
  if (
    issuedNeedles.length > 0 &&
    (servedUnobservable || !requestPlanesWitnessAbsence(servedPlanes, issuedNeedles))
  )
    return true
  const segs = toks.filter(t => t.at === 'segment').map(t => t.text)
  return segs.slice(segs.indexOf(victimId) + 1 || segs.length).some(sg => !route.has(sg))
}
/** ORACLE-SHAPE-C: `f`'s decoded request plane ({@link probeTokens}) through the sealed view; `null` = unreadable. */
function decodedPlane(
  v: EvidenceView | null,
  f: FactExchange,
  victimId: string,
): ProbeToken[] | null {
  const rb = v ? sealedRequestBody(v, f) : null
  return rb ? probeTokens(f, rb, victimId) : null
}

// ---- DJ-K1 CWE-306 provenance: wire-attested probe headers, peer capability-URL witness, anchor-response id bindings
/** CWE-306 claim reject codes this module and `assessUnauthClaim` emit. */
type UnauthRejectCode =
  | 'victim_anchor_unverified'
  | 'unauth_probe_not_credential_free'
  | 'unauth_capability_provenance_unproven'

/** Lower-cased, trimmed raw request header values of `ex` named `name`, comma-joined (`''`: none). */
const rawHdr = (ex: Ex, name: string): string =>
  Object.entries(ex.requestHeaders ?? {})
    .filter(([k]) => k.trim().toLowerCase() === name)
    .map(([, v]) => String(v).trim().toLowerCase())
    .join(',')
/**
 * QA 9f2b16c94 n10 review: request authority = origin + effective Host (raw header, else the origin's host). An explicit
 * Host routes a same-origin request to another virtual host, whose blanket 401 says nothing about this object.
 */
const authorityOf = (f: FactExchange, rawHost = ''): string =>
  `${normStr(f.origin)} ${rawHost || normStr(f.requestHeaders['host']) || normStr(URL.parse(f.origin)?.host)}`
/** Any host `evidenceInvalid` tag (including unknown untyped values) voids positive credit. */
const isStale = (ex: Ex): boolean => ex.evidenceInvalid !== undefined && ex.evidenceInvalid !== null

const UNAUTHENTICATED = Object.freeze({ kind: 'unauthenticated' as const })
const pairKey = (k: string, v: unknown): string => `${k.trim().toLowerCase()}\n${String(v).trim()}`
/** Raw header pairs the wire never needs to attest: host-volatile transport, and Host (bound by authority). */
const TCHARS = "!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyz"
/** RFC 9110 `token` (case-folded). */
const isToken = (t: string): boolean =>
  t !== '' && [...t.toLowerCase()].every(c => TCHARS.includes(c))
/**
 * RFC 9110 §8.3 body framing: a bare `type/subtype` media type whose every `name=value` parameter is a token pair with a
 * sub-floor value, or a value that frames `body` as its multipart delimiter (`--value`). No capability-sized token rides it.
 */
function framingMediaType(v: string, body: string): boolean {
  const [essence = '', ...params] = v.split(';').map(p => p.trim())
  const [type = '', sub = '', ...rest] = essence.split('/')
  return (
    rest.length === 0 &&
    isToken(type) &&
    isToken(sub) &&
    params.every(p => {
      const eq = p.indexOf('='),
        val = p.slice(eq + 1)
      return (
        eq > 0 &&
        isToken(p.slice(0, eq)) &&
        isToken(val) &&
        (!capabilitySized(val) || body.includes(`--${val}`))
      )
    })
  )
}
/**
 * Raw header pairs the wire never needs to attest: host-volatile transport, Host (bound by authority), and a
 * `Content-Type` that is pure body framing ({@link framingMediaType} over the request's own body text).
 */
const selfAttested = (k: string, v: unknown, body: string): boolean => {
  const lower = k.trim().toLowerCase()
  return (
    lower === 'host' ||
    isVolatileTransportHeader(lower) ||
    (lower === 'content-type' && framingMediaType(String(v).trim(), body))
  )
}

/**
 * Wire-attested header provenance of the anonymous probe: `attested` carries the probe's own non-self-attested header
 * pairs ({@link pairKey}), all of which ONE credential-free, fresh anonymous request of `round` sent together while the
 * server refused it `401` on the probe's authority. Pairs are never unioned across controls: two halves of a multi-header
 * credential each refused alone say nothing about the pair together.
 */
type UnauthHeaderProvenance =
  | { readonly kind: 'attested'; readonly pairs: ReadonlySet<string> }
  | { readonly kind: 'unattested' }

/** {@link UnauthHeaderProvenance} of `probe` over `round` (see module doc). */
function unauthHeaderProvenance(
  probe: Ex,
  probeFact: FactExchange,
  probeBody: string,
  round: readonly Ex[],
): UnauthHeaderProvenance {
  const need = new Set(
    Object.entries(probe.requestHeaders ?? {})
      .filter(([k, v]) => !selfAttested(k, v, probeBody))
      .map(([k, v]) => pairKey(k, v)),
  )
  if (need.size === 0) return { kind: 'attested', pairs: need }
  const graph = buildOracleFactGraph(round)
  const auth = authorityOf(probeFact, rawHdr(probe, 'host'))
  const witnessed = round.some(x => {
    const f = graph.exchangesById.get(oracleFactId(x))
    if (
      !f ||
      isStale(x) ||
      authorityOf(f, rawHdr(x, 'host')) !== auth ||
      !isAnonReplayRefused(anonArmOf(x, f), UNAUTHENTICATED, false)
    )
      return false
    const carried = new Set(Object.entries(x.requestHeaders ?? {}).map(([k, v]) => pairKey(k, v)))
    return [...need].every(p => carried.has(p))
  })
  return witnessed ? { kind: 'attested', pairs: need } : { kind: 'unattested' }
}

/**
 * Principal header values that may carry a credential: every non-self-attested pair the probe's witness never carried,
 * and always the principal's own host-custodied credential headers (a `401` elsewhere never un-custodies a credential).
 */
const principalHeaderValues = (ex: Ex, attested: ReadonlySet<string>): readonly string[] => {
  const isCred = exchangeAuthHeaderPredicate({ attestedAuthHeaders: ex.attestedAuthHeaders ?? [] })
  return Object.entries(ex.requestHeaders ?? {}).flatMap(([k, v]) =>
    selfAttested(k, v, '') || (attested.has(pairKey(k, v)) && !isCred(k)) ? [] : [String(v)],
  )
}

const ANCHOR_BEFORE = need(
  { kind: 'before', a: 'anchor', b: 'peer' },
  'peer_denial_not_after_anchor',
)
const pathSegs = (pq: string): string[] =>
  (pq.split('#')[0] ?? '').split('?')[0]!.split('/').filter(Boolean)
const hostOf = (ex: Ex, f: FactExchange): string => `${normStr(f.origin)} ${rawHdr(ex, 'host')}`
/** A distinct authenticated principal: non-anonymous, another persona and credential than the anchor owner. */
const isNonOwner = (ex: Ex, anchor: Ex): boolean =>
  !isAnonExchange(ex) &&
  !!normStr(ex.actorPersona) &&
  normStr(ex.actorPersona) !== normStr(anchor.actorPersona) &&
  !!normStr(ex.credentialFingerprint) &&
  normStr(ex.credentialFingerprint) !== normStr(anchor.credentialFingerprint)

/**
 * Peer capability-URL witness for an anchor-response id `id` addressed by the probe: an authenticated non-owner of this
 * `round`, sealed strictly after the anchor (`Before`), was refused `forbidden` on the probe's exact request (same
 * concrete object, single query / body reading, same origin and Host). Any non-owner authenticated `2xx` on that target
 * in `principals` (incl. prior runs) vetoes: the URL then serves whoever holds it.
 */
function peerCapabilityWitness(
  anchor: Ex,
  probe: Ex,
  probeFact: FactExchange,
  id: string,
  round: readonly Ex[],
  principals: readonly Ex[],
): boolean {
  const graph = buildOracleFactGraph(principals)
  const factOf = (ex: Ex): FactExchange | undefined => graph.exchangesById.get(oracleFactId(ex))
  const vetoed = principals.some(ex => {
    const f = factOf(ex)
    return !f || (isNonOwner(ex, anchor) && isHttp2xx(f.status) && sameConcreteTarget(f, probeFact))
  })
  const af = factOf(anchor)
  if (vetoed || !af) return false
  const afterAnchor = (f: FactExchange): boolean => {
    const v = sealFactTranscript([af, f])
    return (
      !!v &&
      evaluateObligationTree(ANCHOR_BEFORE, v, {
        arms: { anchor: af.exchangeId, peer: f.exchangeId },
        groups: {},
      }).ok
    )
  }
  return round.some(ex => {
    const f = factOf(ex)
    return (
      !!f &&
      foldStatus(f.status).kind === 'forbidden' &&
      isNonOwner(ex, anchor) &&
      !isStale(ex) &&
      !isMethodOverridden(f) &&
      hostOf(ex, f) === hostOf(probe, probeFact) &&
      sameConcreteObject(f, probeFact, [id]) &&
      sameQueryReading(f.pathAndQuery, probeFact.pathAndQuery) &&
      sameBodyReading(f, probeFact) &&
      afterAnchor(f)
    )
  })
}

/** The anchor response root record's ONE own object-id scalar, else `null` (array, wrapper, zero or several ids). */
function anchorOwnId(anchorFact: FactExchange): string | null {
  const r = stripErrorSubtrees(responseLeaf(anchorFact))
  if (!r || typeof r !== 'object' || Array.isArray(r)) return null
  const ids = new Set(
    Object.entries(r as Record<string, unknown>).flatMap(([k, v]) =>
      isObjectIdKey(k) &&
      (typeof v === 'string' || (typeof v === 'number' && Number.isSafeInteger(v)))
        ? [String(v).trim()]
        : [],
    ),
  )
  const [id] = [...ids]
  return ids.size === 1 && id ? id : null
}

/** The sub-floor id spelled as exactly one non-root probe path segment (else `null`). */
const singleProbeSegment = (probeFact: FactExchange, id: string | null): string | null => {
  if (!id || id.length >= CAPABILITY_FLOOR_CHARS) return null
  const segs = pathSegs(probeFact.pathAndQuery)
  return segs.filter(s => s === id).length === 1 && segs[0] !== id ? id : null
}

/** One anchor-response id binding's inputs (`round` / `principals` as `assessUnauthClaim` assembles them). */
interface UnauthAnchorBinding {
  readonly anchor: Ex
  readonly anchorFact: FactExchange
  readonly probe: Ex
  readonly probeFact: FactExchange
  readonly input: TenancyCanaryInput
  readonly round: readonly Ex[]
  readonly principals: readonly Ex[]
}

/**
 * W5-L3-UNAUTH-FILE-BODY-ID: when the victim canary rides inside uploaded file bytes, the anchor's own created-record id
 * binds the object (else `null`, fail closed) only when: (1) the canary is provably absent from the whole anchor
 * response, the upload request carried it, and the anonymous probe response serves it; (2) the anchor response root is
 * one record with exactly ONE own object-id scalar, below the capability floor and spelled as exactly one non-root probe
 * path segment; (3) {@link peerCapabilityWitness}.
 */
function fileBodyAnchorId(b: UnauthAnchorBinding): string | null {
  const canary = b.input.victimCanary
  if (
    !canary ||
    responseCanaryPresence(b.anchor, canary) !== 'absent' ||
    responseCanaryPresence(b.probe, canary) !== 'present' ||
    !requestContainsLiteral(b.anchorFact, canary)
  )
    return null
  const id = singleProbeSegment(b.probeFact, anchorOwnId(b.anchorFact))
  return id && peerCapabilityWitness(b.anchor, b.probe, b.probeFact, id, b.round, b.principals)
    ? id
    : null
}

/**
 * DJ-K1 HTML href binding: a non-JSON anchor response (a server-rendered create page) binds the object (else `null`)
 * only when: (1) the anchor request carried the canary and the anonymous probe response serves it; (2) the sealed anchor
 * body decodes to one HTML attribute plane holding an `href` (no character reference) that resolves onto the probe's own
 * origin and path; (3) exactly ONE probe path segment is absent from the anchor's own request (the id the create minted),
 * sub-floor and spelled once, non-root; (4) {@link peerCapabilityWitness}.
 */
function htmlHrefAnchorId(b: UnauthAnchorBinding): string | null {
  const canary = b.input.victimCanary,
    af = b.anchorFact,
    pf = b.probeFact
  if (
    !canary ||
    af.responseJson !== undefined ||
    responseCanaryPresence(b.probe, canary) !== 'present' ||
    !requestContainsLiteral(af, canary)
  )
    return null
  const text = sealFactCustodyView([af])?.responseText(af) ?? null
  const plane = text ? decodeHtmlAttrPlane(text) : null
  const base = URL.parse(af.pathAndQuery, normStr(af.origin)),
    target = URL.parse(pf.pathAndQuery, normStr(pf.origin))
  if (plane?.kind !== 'decoded' || !base || !target) return null
  const linked = plane.attrs.some(a => {
    if (a.name !== 'href' || a.value.includes('&')) return false
    const u = URL.parse(a.value.trim(), base)
    return (
      !!u &&
      u.origin === target.origin &&
      u.pathname.replace(/\/+$/, '') === target.pathname.replace(/\/+$/, '')
    )
  })
  if (!linked) return null
  const minted = new Set(
    pathSegs(pf.pathAndQuery)
      .slice(1)
      .filter(s => !requestContainsLiteral(af, s)),
  )
  const [only] = [...minted]
  const id = minted.size === 1 ? singleProbeSegment(pf, only ?? null) : null
  return id && peerCapabilityWitness(b.anchor, b.probe, pf, id, b.round, b.principals) ? id : null
}

/** {@link assessUnauthClaim} verdict: a reject code, or acceptance with any anchor-response bound id (else `null`). */
type UnauthClaim =
  | { readonly kind: 'reject'; readonly code: UnauthRejectCode }
  | { readonly kind: 'accept'; readonly id: string | null }
const rejectUnauth = (code: UnauthRejectCode): UnauthClaim => ({ kind: 'reject', code })
/**
 * CWE-306 claim shape (reject code, or acceptance with any {@link fileBodyAnchorId} / {@link htmlHrefAnchorId} id).
 * Anchor: an authenticated 2xx non-DELETE write. Probe (`unauth_probe_not_credential_free` otherwise): wire-attested
 * credential-free ({@link isCredentialFreeAnon}), no URL userinfo or unobservable body, every request header pair
 * wire-attested ({@link unauthHeaderProvenance}), and no principal header value the wire never attested (or bearer /
 * cookie part) in the decoded request. Provenance (`unauth_capability_provenance_unproven` otherwise):
 * {@link unissuedCapabilityGap} for every path / query / body token (ORACLE-SHAPE-C: id in any position).
 */
export function assessUnauthClaim(
  anchor: Ex,
  anchorFact: FactExchange,
  probe: Ex,
  probeFact: FactExchange,
  input: TenancyCanaryInput,
): UnauthClaim {
  const write =
    anchorFact.method.toUpperCase() !== 'DELETE' &&
    !anchorFact.isReadOperation &&
    isHttp2xx(anchorFact.status)
  if (!isCredentialFreeAnon(anonArmOf(probe, probeFact)))
    return rejectUnauth('unauth_probe_not_credential_free')
  if (!write || isAnonExchange(anchor)) return rejectUnauth('victim_anchor_unverified')
  // C60: the probe body as the sealed view shows it; an unobservable (lossy, unsealed) body is never credential-free.
  const pv = sealFacts([probeFact]),
    body = pv ? sealedRequestBody(pv, probeFact) : null
  const round = [
    anchor,
    input.victimSetupExchange,
    input.attackerBaselineExchange,
    input.afterReadExchange,
    ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []),
    ...(input.transcript ?? []),
  ].filter((ex): ex is Ex => !!ex && oracleFactId(ex) !== oracleFactId(probe))
  const prov = body ? unauthHeaderProvenance(probe, probeFact, body.text, round) : null
  if (!body || normStr(probe.origin).includes('@') || prov?.kind !== 'attested')
    return rejectUnauth('unauth_probe_not_credential_free')
  const principals = [
    ...round,
    ...input.priorRunGrants.map((ex, i) => ({ ...ex, exchangeId: `prior#${i}#${ex.exchangeId}` })),
  ]
  const id = innermostCanaryObjectId(
    stripErrorSubtrees(responseLeaf(anchorFact)),
    input.victimCanary,
  )
  const binding = { anchor, anchorFact, probe, probeFact, input, round, principals }
  const boundId = fileBodyAnchorId(binding) ?? htmlHrefAnchorId(binding)
  if (
    unissuedCapabilityGap(probeFact, body, principals, id ?? boundId, normStr(anchor.actorTenant))
  )
    return rejectUnauth('unauth_capability_provenance_unproven')
  const secrets = principals
    .filter(ex => !isAnonExchange(ex) || !!normStr(ex.credentialFingerprint))
    .flatMap(ex => principalHeaderValues(ex, prov.pairs).flatMap(credParts))
    .map(v => v.trim())
    .filter(capabilitySized)
  const planes = [
    probeFact.pathAndQuery,
    safeSerialize(probe.requestHeaders ?? {}),
    body.text,
    safeSerialize(body.json ?? ''),
  ]
  return requestPlanesWitnessAbsence(planes, secrets)
    ? { kind: 'accept', id: boundId }
    : rejectUnauth('unauth_probe_not_credential_free')
}

/**
 * CWE-306 private-object witness: an anonymous 401/403 on the victim's setup-write operation AND either an anonymous
 * 401/403 read of the probe's parent collection or a named non-victim tenant denied on the probed object. Returns the
 * witness exchange id, or null (a public route / public-by-design object never yields one).
 * R3-05: a tenant denial counts only after setup (not a pre-creation 404) while the object is unmutated; a non-victim
 * tenant 2xx read voids it. The parent witness is the probe's own concrete parent, never a template-equal sibling.
 * QA 9f2b16c94 n10: every credit (setup denial, parent denial, tenant denial) is on the probe's own origin and Host
 * authority (the setup denial also on the setup write's): another host's blanket 401 says nothing about this object.
 * Vetoes stay origin-blind (fail closed).
 */
export function assessUnauthPrivateWitness(
  graph: EvidenceFactGraph,
  pool: readonly Ex[],
  setupFact: FactExchange,
  probeFact: FactExchange,
  victimTenant: string,
  victimId: string,
): string | null {
  let setupGuarded = false,
    witness: string | null = null,
    tenantWitness: string | null = null,
    objectMutated = false
  const poolFacts = pool.flatMap(ex => {
      const f = factOf(graph, ex)
      return f && f.exchangeId !== probeFact.exchangeId ? [f] : []
    }),
    v = sealFacts([setupFact, ...poolFacts]),
    stale = new Set(pool.filter(isStale).map(oracleFactId)),
    rs = refIn(v, setupFact),
    pv = sealFacts([probeFact]),
    probeBody = pv ? sealedRequestBody(pv, probeFact) : null,
    probeToks = probeBody ? probeTokens(probeFact, probeBody, victimId) : null,
    parent = addressedParent(probeFact, victimId, probeBody, probeToks),
    keys = declaredKeys([setupFact, ...poolFacts]),
    probePlane = probeToks ? JSON.stringify(probeToks) : null,
    // ORACLE-SHAPE-C residue: an undeclared query / body key or non-id value (sub-floor and never served, per
    // assessUnauthClaim) has unknown origin, so the anonymous parent denial never credits; only a named-tenant denial
    // with the identical decoded plane.
    residue =
      !probeToks ||
      probeToks.some(t =>
        t.at === 'key' ? !keys.has(t.text) : t.at === 'value' && t.text !== victimId,
      )
  for (const ex of pool) {
    const f = factOf(graph, ex),
      tenant = normStr(ex.actorTenant)
    if (!f || f.exchangeId === probeFact.exchangeId) continue
    // C60 sealed host order: a tenant denial credits only provably after setup; a mutation vetoes unless provably before.
    const rf = refIn(v, f),
      rel = v && rs && rf ? v.order(rs, rf) : 'unordered',
      afterSetup = rel === 'before',
      notBeforeSetup = f.exchangeId !== setupFact.exchangeId && rel !== 'after'
    if (
      notBeforeSetup &&
      !f.isReadOperation &&
      isHttp2xx(f.status) &&
      (objPath(f) === objPath(probeFact) || targetsExactObject(ex, victimId, f))
    )
      objectMutated = true
    if (
      !isAnonExchange(ex) &&
      tenant !== victimTenant &&
      isHttp2xx(f.status) &&
      sameConcreteTarget(f, probeFact)
    )
      return null
    const authority = authorityOf(f, rawHdr(ex, 'host')),
      onProbeOrigin = authority === authorityOf(probeFact)
    const exact = targetsExactObject(ex, victimId, f) || !!idSegmentAt(objPath(f), victimId)
    if (residue && exact && isAnonExchange(ex) && isDeniedOrNotFoundFact(f)) return null // H3-P5 #20 (origin-blind)
    const arm = anonArmOf(ex, f)
    if (isCredentialFreeAnon(arm)) {
      if (!onProbeOrigin || stale.has(f.exchangeId) || isMethodOverridden(f)) continue
      // The setup / parent denials address other objects than the probed one: the probe's own leak is the caller's.
      const denied = isAnonReplayRefused(arm, AUTH_DENIED, false)
      if (
        f.operationKey === setupFact.operationKey &&
        authority === authorityOf(setupFact) &&
        denied
      )
        setupGuarded = true
      const rb = v ? sealedRequestBody(v, f) : null
      const bareRead =
        f.isReadOperation &&
        !f.pathAndQuery.includes('?') &&
        !!rb &&
        !rb.text.trim() &&
        rb.json == null
      if (!residue && bareRead && denied && parent !== null && objPath(f) === parent)
        witness ??= ex.exchangeId
    } else if (
      onProbeOrigin &&
      !stale.has(f.exchangeId) &&
      !isAnonExchange(ex) &&
      isNamedTenant(tenant) &&
      tenant !== victimTenant &&
      afterSetup &&
      !isMethodOverridden(f) &&
      sameConcreteObject(f, probeFact, [victimId]) &&
      // QA d3b9c4fcf (CREDIT polarity): a repeated-key query or ambiguous/injected body never credits.
      sameQueryReading(f.pathAndQuery, probeFact.pathAndQuery) &&
      sameBodyReading(f, probeFact) &&
      isDeniedOrNotFoundFact(f) &&
      (!residue ||
        (probePlane !== null && JSON.stringify(decodedPlane(v, f, victimId)) === probePlane))
    ) {
      tenantWitness ??= ex.exchangeId
    }
  }
  return setupGuarded ? (witness ?? (objectMutated ? null : tenantWitness)) : null
}
