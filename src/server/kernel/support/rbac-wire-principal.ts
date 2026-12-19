/**
 * C49 intra-tenant RBAC principal-identity and guarded-`401` witness helpers for the dynamic premises, and the C50
 * single wordlist-free differential `/me` self-identity owner shared by the kernel premises and the host spine
 * (`live-dynamic-role-premises.ts`, `live-role-denial-ledger.ts` via it).
 *
 * A principal-read response identifies principal A only when it carries one of A's attested custody identifiers (the
 * union of vault / provisioning values: login email, JWT `sub`, login name, API-key owner id, entity-factory record).
 * With same-endpoint responses of distinct principals B (`b != a`), the anchor must be injective (absent from every
 * peer response) and A's self-identity set is every leaf whose value differs from all peers at the same JSON path:
 * shared tenant / scope fields (`a == b`) drop out without any key-name list. Without a peer the whole anchored
 * response is A's self-identity (over-inclusion only fails closed). No key names are read anywhere.
 *
 * C60: every response body and host order is read through a sealed `EvidenceView` (`fact_exchanges`,
 * `legacy_host_window`). A response the view cannot show whole (pre-parsed-only, truncated, repeated JSON key, unsealed)
 * is unseen and fails closed; an exchange the view cannot place keeps the guarded-`401` window veto.
 *
 * Pure, sync, deterministic, zero-regex, fail-closed: no I/O, clocks, randomness, or module-level mutable state.
 */
import { foldPlacementForVeto, sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import type { WireAuthCustodyPlane } from '../../core/ports/kernel-host-ports.ts'
import { responseLeaves, selfIdNorm, type ResponseCarrier } from '../support/response-leaves.ts'
import {
  canonicalAttestedAuthHeaders,
  credentialHeaderEntries,
  nonCredHeadersMatch,
} from '../support/request-credentials.ts'
import {
  foldOutcome,
  foldStatus,
  outcomeIsOk,
  outcomeIsRedirect,
} from '../support/typed-outcome.ts'
import { principalCredParity } from '../support/request-credentials.ts'
import { requestTokens, sameDecodedOperation } from './rbac-wire-readback.ts'
import { normStr } from '../support/tenant-identity.ts'
import type { PrincipalRelation } from './rbac-markup-readback.ts'

export { selfIdNorm }

/**
 * Session-teardown / re-authentication response headers: any of them makes a `401` ambiguous. `WWW-Authenticate` is
 * not listed: RFC 9110 §11.6.1 requires it on every `401`, so only a challenge beyond {@link isBareAuthChallenge} is.
 */
const SESSION_TEARDOWN_HDRS: readonly string[] = Object.freeze([
  'set-cookie',
  'clear-site-data',
  'proxy-authenticate',
])
/** Redirect response headers: a same-principal redirect between the `401` and the probe may be a re-auth hop. */
const REDIRECT_HDRS: readonly string[] = Object.freeze([
  'location',
  'x-nextjs-redirect',
  'x-action-redirect',
])

export interface SelfIdentityInput {
  /** Principal A's 2xx principal-read response (parsed JSON). */
  readonly own: unknown
  /** Same-endpoint 2xx responses of distinct same-tenant principals (B != A); empty => custody-only mode. */
  readonly peers: readonly unknown[]
  /** A's attested vault / provisioning custody identifiers (raw; normalized here). */
  readonly custody: readonly string[]
  /** Never self-identity: the attested tenant and operator-declared persona role strings. */
  readonly excluded: readonly string[]
}
export type SelfIdentity =
  | {
      readonly kind: 'anchored'
      readonly mode: 'differential' | 'custody_only'
      /** Normalized principal-specific leaf values of `own` (always includes the matched anchors). */
      readonly ids: ReadonlySet<string>
      readonly anchors: ReadonlySet<string>
    }
  | {
      readonly kind: 'unanchored'
      readonly reason:
        | 'no_custody_anchor'
        | 'anchor_not_injective'
        | 'budget_exhausted'
        | 'response_undecodable'
        | 'markup_requires_peer'
        | 'markup_record_unaddressed'
    }
type Unanchored = Extract<SelfIdentity, { kind: 'unanchored' }>
const unanchored = (reason: Unanchored['reason']): Unanchored => ({ kind: 'unanchored', reason })

/** Canonical custody anchor set: normalized, non-empty, minus excluded values. */
export function canonicalCustodyAnchors(
  raw: readonly unknown[] | null | undefined,
  excluded: readonly string[] = [],
): readonly string[] {
  const ex = new Set(excluded.map(selfIdNorm).filter(Boolean)),
    out = new Set<string>()
  for (const v of raw ?? []) {
    const n = selfIdNorm(v)
    if (n.length >= 2 && !ex.has(n)) out.add(n)
  }
  return Object.freeze([...out].sort())
}

type Leaves = ReadonlyMap<string, string>
/** A response as the sealed view shows it whole, or `null` (unseen: the view cannot show it whole). */
type SeenCarrier = ResponseCarrier | null
const PRINCIPAL_EPOCH = Object.freeze({ id: 'c60-rbac-principal' })
/** One sealed view over `facts` (deduplicated by id); `null` when the seal refuses them (fail closed). */
function sealFacts(facts: readonly FactExchange[]): EvidenceView | null {
  const exchanges = [...new Map(facts.map(f => [f.exchangeId, f] as const)).values()]
  try {
    return sealLiveEvidenceView({
      kind: 'fact_exchanges',
      epoch: PRINCIPAL_EPOCH,
      custody: 'legacy_host_window',
      exchanges,
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
}
/**
 * The response of `f` read only through `view`: complete raw wire text plus its raw-wire JSON decode. No body is an
 * empty carrier; a pre-parsed-only (lossy) or truncated body, a repeated JSON key (the fold hides a reading), a
 * host-decoded record whose wire text is not JSON, an unsealed exchange or a refused seal is unseen (`null`).
 */
function viewCarrier(view: EvidenceView | null, f: FactExchange): SeenCarrier {
  const ref = view?.ref(f.exchangeId)
  if (!view || !ref || 'kind' in ref) return null
  const text = view.rawBodyText(ref, 'response')
  if ('kind' in text)
    return text.suffix === 'envelope_absent' ? { body: null, json: undefined } : null
  const walk = view.walkPayload(ref, 'response', null)
  if (walk.kind === 'unwalked' && walk.fact.kind === 'contradicted') return null
  const json = view.responseJson(ref)
  // R3-05: a host-decoded record the raw wire cannot reproduce (a framed / non-JSON wire such as a flight stream) is
  // unseen: projecting that wire as one opaque markup text leaf would drop its fields from the self set (fail open).
  if ('kind' in json && f.responseJson !== undefined && f.responseJson !== null) return null
  return { body: view.read(text), json: 'kind' in json ? undefined : view.read(json) }
}
/** Seals `[own, ...peers]` once and reads each response through that view. */
function sealedCarriers(
  own: FactExchange,
  peers: readonly FactExchange[],
): { own: SeenCarrier; peers: SeenCarrier[] } {
  const view = sealFacts([own, ...peers])
  return { own: viewCarrier(view, own), peers: peers.map(g => viewCarrier(view, g)) }
}
/**
 * C62: one own response plus its peers projected to leaves of ONE kind. A truncated walk is `budget_exhausted`; an
 * undecodable (absent / empty / unparseable) or unseen response or a JSON-vs-markup kind split is
 * `response_undecodable` (an undecodable peer never counts as a vacuous all-differing peer).
 */
function projectPair(
  own: SeenCarrier,
  peers: readonly SeenCarrier[],
): { kind: 'json' | 'markup'; own: Leaves; peers: Leaves[] } | Unanchored {
  if (own === null) return unanchored('response_undecodable')
  const o = responseLeaves(own, 'folded')
  if (o.kind === 'truncated') return unanchored('budget_exhausted')
  if (o.kind === 'undecodable') return unanchored('response_undecodable')
  const out: Leaves[] = []
  for (const p of peers) {
    if (p === null) return unanchored('response_undecodable')
    const l = responseLeaves(p, 'folded')
    if (l.kind === 'truncated') return unanchored('budget_exhausted')
    if (l.kind !== o.kind) return unanchored('response_undecodable')
    out.push(l.leaves)
  }
  return { kind: o.kind, own: o.leaves, peers: out }
}

/** Leaves of `own` whose value differs from every peer at the same path (peerless => all), minus `excluded`. */
function differingLeaves(
  own: Leaves,
  peers: readonly Leaves[],
  excluded: ReadonlySet<string>,
  collections: boolean,
): Set<string> {
  const out = new Set<string>()
  for (const [path, v] of own) {
    if (excluded.has(v) || (!collections && path.includes('#'))) continue
    if (peers.every(p => p.get(path) !== v)) out.add(v)
  }
  return out
}

/**
 * Self-identity shadow of an UNANCHORED same-principal singleton read (no custody anchor, so no identity attestation):
 * its principal-specific fields outside any JSON array (collection items never count; every markup leaf counts), by the
 * same `b != a` rule. Callers add it to the self set (fail closed); `null` past the registered walk budget, on an
 * unseen own response, or on an undecodable / unseen / kind-split peer. An undecodable own response carries no field:
 * empty shadow.
 */
function carrierShadowLeaves(
  own: SeenCarrier,
  peers: readonly SeenCarrier[],
  excludedRaw: readonly string[],
): ReadonlySet<string> | null {
  if (own === null) return null
  if (responseLeaves(own, 'folded').kind === 'undecodable') return new Set()
  const pair = projectPair(own, peers)
  if (pair.kind === 'unanchored') return null
  const excluded = new Set(excludedRaw.map(selfIdNorm).filter(Boolean))
  return differingLeaves(pair.own, pair.peers, excluded, pair.kind === 'markup')
}
const jsonCarrier = (json: unknown): ResponseCarrier => ({ body: null, json })

/** Anchored self-identity over projected leaves, or why it is unanchored. */
function anchorLeaves(
  own: Leaves,
  peers: readonly Leaves[],
  custodyRaw: readonly string[],
  excludedRaw: readonly string[],
): SelfIdentity {
  const excluded = new Set(excludedRaw.map(selfIdNorm).filter(Boolean))
  const custody = new Set(canonicalCustodyAnchors(custodyRaw, excludedRaw))
  const peerValues = new Set<string>()
  for (const p of peers) for (const v of p.values()) peerValues.add(v)
  const present = [...own.values()].filter(v => custody.has(v))
  if (present.length === 0) return unanchored('no_custody_anchor')
  const anchors = new Set(present.filter(v => !peerValues.has(v)))
  if (anchors.size === 0) return unanchored('anchor_not_injective')
  const ids = differingLeaves(own, peers, excluded, true)
  for (const a of anchors) ids.add(a)
  return Object.freeze({
    kind: 'anchored',
    mode: peers.length > 0 ? 'differential' : 'custody_only',
    ids,
    anchors,
  })
}

/**
 * Differential self-identity of principal A's JSON response. Fails closed (`unanchored`) when no attested custody
 * anchor is present, when every anchor also appears in a peer response (not principal-specific), when own or a peer is
 * undecodable, or past the walk budget.
 */
export function differentialSelfIdentity(input: SelfIdentityInput): SelfIdentity {
  const pair = projectPair(jsonCarrier(input.own), input.peers.map(jsonCarrier))
  if (pair.kind === 'unanchored') return pair
  return anchorLeaves(pair.own, pair.peers, input.custody, input.excluded)
}

type PeerScope = 'endpoint' | 'template' | 'self_template'
/** Same decoded read operation and route template (template-level: the concrete address may differ). */
const sameTemplateRead = (f: FactExchange, g: FactExchange): boolean =>
  sameDecodedOperation(f, g) && g.pathTemplate === f.pathTemplate && g.isReadOperation
/**
 * Ok 2xx same-origin same-tenant reads around principal read `f`: `endpoint` = distinct principals on `f`'s exact
 * endpoint (the `b != a` differential peers); `template` = distinct principals on `f`'s route template; `self_template`
 * = `f`'s own principal and credential on that template.
 */
function peerResponses(
  f: FactExchange,
  all: readonly FactExchange[],
  scope: PeerScope,
): FactExchange[] {
  return all.filter(g => {
    if (g.exchangeId === f.exchangeId || g.origin !== f.origin || g.tenant !== f.tenant)
      return false
    if (!isHttp2xx(g.status) || !outcomeIsOk(foldOutcome(g))) return false
    // Principal credentials, sealed custody atoms first: a scrubbed / masked / one-sided plane is never a peer or self.
    const parity = principalCredParity(g, f)
    const peer =
      g.canonicalActor !== null && g.canonicalActor !== f.canonicalActor && parity === 'distinct'
    if (scope === 'endpoint')
      return peer && g.method === f.method && g.pathAndQuery === f.pathAndQuery
    if (scope === 'template') return peer && sameTemplateRead(f, g)
    return g.canonicalActor === f.canonicalActor && parity === 'same' && sameTemplateRead(f, g)
  })
}
const endpointCarriers = (f: FactExchange, all: readonly FactExchange[]) =>
  sealedCarriers(f, peerResponses(f, all, 'endpoint'))

/** Decoded concrete path segments at the template's parameter slots (`null`: unaddressed or segment-count split). */
function addressSlots(f: FactExchange): string[] | null {
  const seg = (p: string): string[] =>
    (p.split('#')[0]!.split('?')[0] ?? '').split('/').filter(Boolean)
  const t = seg(f.pathTemplate),
    c = seg(f.pathAndQuery)
  if (t.length !== c.length) return null
  const out: string[] = []
  t.forEach((s, k) => {
    if (!s.startsWith(':') && !s.startsWith('{')) return
    let d = c[k]!
    try {
      d = decodeURIComponent(d)
    } catch {
      d = c[k]!
    }
    out.push(selfIdNorm(d))
  })
  return out.length > 0 ? out : null
}
/** The one slot index where two same-template addresses differ (`-1`: none, several, or arity split). */
function soleDifferingSlot(a: readonly string[], b: readonly string[] | null): number {
  if (!b || a.length !== b.length) return -1
  const diff = a.flatMap((v, k) => (v === b[k] ? [] : [k]))
  return diff.length === 1 ? diff[0]! : -1
}

/** Raw query string of a request (fragment dropped; `''` when absent). */
const queryOf = (x: FactExchange): string => {
  const raw = x.pathAndQuery.split('#')[0] ?? '',
    q = raw.indexOf('?')
  return q < 0 ? '' : raw.slice(q + 1)
}
/** Same decoded operation and the exact same concrete address. */
const exactAddress = (a: FactExchange, b: FactExchange): boolean =>
  sameDecodedOperation(a, b) && a.pathAndQuery === b.pathAndQuery
/** Same decoded operation and the exact same query string (path slots compared separately). */
const sameQuery = (a: FactExchange, b: FactExchange): boolean =>
  sameDecodedOperation(a, b) && queryOf(a) === queryOf(b)
/** Identical rendered leaf-path set: a different layout could put an unrelated leaf at the same path. */
const sameShape = (a: Leaves, b: Leaves): boolean =>
  a.size === b.size && [...a.keys()].every(k => b.has(k))

/**
 * C62 exchange-level addressed-read record custody (markup only; zero DOM-proximity guessing). The record id `X` at
 * one template slot binds as the actor's own record iff, at a leaf path `L` where the actor's same-credential 2xx read of
 * `X` carries an attested custody anchor:
 *  (1) a distinct principal's read of the same template and query addressed by `X'` (only that slot differs) carries its
 *      own value at `L` and no actor anchor anywhere;
 *  (2) `L` is viewer-independent at `X`: a distinct principal's same-shape read of exactly `f`'s address shows the
 *      actor's anchor at `L` (viewer chrome shows each viewer itself, so it can never pass); and
 *  (3) `L` is viewer-independent at a sibling address `X''` (same query, only that slot differs): the actor's and a
 *      distinct principal's same-shape reads of exactly that address agree at `L` on a non-anchor value (so `L` follows
 *      the address, not the session, query, flash state or time).
 * Anything less is `unanchored`. A single viewer's observation of `L` changing is never a witness (R3-05 review).
 */
function markupRecordIdentity(
  f: FactExchange,
  own: Leaves,
  all: readonly FactExchange[],
  custodyRaw: readonly string[],
  excludedRaw: readonly string[],
): SelfIdentity {
  const addr = addressSlots(f)
  const custody = new Set(canonicalCustodyAnchors(custodyRaw, excludedRaw))
  const anchorPaths = [...own].filter(([, v]) => custody.has(v)).map(([p]) => p)
  if (anchorPaths.length === 0) return unanchored('no_custody_anchor')
  if (!addr) return unanchored('markup_record_unaddressed')
  const others = peerResponses(f, all, 'template')
  const selfReads = peerResponses(f, all, 'self_template')
  const view = sealFacts([...others, ...selfReads])
  const memo = new Map<FactExchange, Leaves | Unanchored>()
  const leavesOf = (g: FactExchange): Leaves | Unanchored => {
    const hit = memo.get(g)
    if (hit) return hit
    const c = viewCarrier(view, g)
    const l = c === null ? ({ kind: 'undecodable' } as const) : responseLeaves(c, 'folded')
    const out =
      l.kind === 'truncated'
        ? unanchored('budget_exhausted')
        : l.kind === 'markup'
          ? l.leaves
          : unanchored('response_undecodable')
    memo.set(g, out)
    return out
  }
  const shaped = (g: FactExchange): Leaves | null => {
    const l = leavesOf(g)
    return l instanceof Map && sameShape(l, own) ? l : null
  }
  const peers: Array<{ readonly slot: number; readonly leaves: Leaves }> = []
  for (const g of others) {
    const slot = soleDifferingSlot(addr, addressSlots(g))
    if (slot < 0 || !sameQuery(f, g)) continue
    const l = leavesOf(g)
    if (l instanceof Map) peers.push({ slot, leaves: l })
    else return l as Unanchored
  }
  if (peers.length === 0) return unanchored('markup_requires_peer')
  if (peers.some(p => [...p.leaves.values()].some(v => custody.has(v))))
    return unanchored('anchor_not_injective')
  for (const { slot, leaves } of peers)
    for (const path of anchorPaths) {
      const ownV = own.get(path),
        peerV = leaves.get(path)
      if (!peerV || peerV === ownV) continue
      const atX = others.some(g => exactAddress(f, g) && shaped(g)?.get(path) === ownV)
      const atSibling = selfReads.some(a => {
        const av =
          soleDifferingSlot(addr, addressSlots(a)) === slot && sameQuery(f, a)
            ? shaped(a)?.get(path)
            : undefined
        if (av === undefined || custody.has(av)) return false
        return others.some(g => exactAddress(a, g) && shaped(g)?.get(path) === av)
      })
      if (!atX || !atSibling) continue
      const sid = anchorLeaves(
        own,
        peers.map(p => p.leaves),
        custodyRaw,
        excludedRaw,
      )
      if (sid.kind !== 'anchored') return sid
      const ids = new Set(sid.ids)
      ids.add(addr[slot]!)
      return Object.freeze({ ...sid, mode: 'differential', ids })
    }
  return unanchored('markup_record_unaddressed')
}

/**
 * C50 + C62: self-identity of principal read `f` (shared owner) over its JSON or markup response; custody anchors echoed
 * by `f`'s own request are not attestation. JSON keeps the same-endpoint differential (custody-only when peerless);
 * markup is never custody-only and anchors only through addressed-read record custody ({@link markupRecordIdentity}).
 */
export function principalSelfIdentity(
  f: FactExchange,
  all: readonly FactExchange[],
  custody: readonly string[],
  excluded: readonly string[],
): SelfIdentity {
  const toks = requestTokens(f)
  const kept = toks ? custody.filter(c => !toks.has(normStr(c))) : []
  const seen = endpointCarriers(f, all)
  const pair = projectPair(seen.own, seen.peers)
  if (pair.kind === 'unanchored') return pair
  if (pair.kind === 'json') return anchorLeaves(pair.own, pair.peers, kept, excluded)
  return markupRecordIdentity(f, pair.own, all, kept, excluded)
}

/** C50: principal-specific singleton fields of an unanchored same-principal read (fail-closed self shadow). */
export const principalShadow = (
  f: FactExchange,
  all: readonly FactExchange[],
  excluded: readonly string[],
): ReadonlySet<string> | null => {
  const seen = endpointCarriers(f, all)
  return carrierShadowLeaves(seen.own, seen.peers, excluded)
}

/**
 * C49 Move 1: premise-carried broker-attested custody header names (canonicalized; shaping / volatile names dropped
 * fail-closed) join every fact's own attested set, so custom carriers count as credentials in carrier-kind, credential
 * key and non-credential parity checks. No names => the context is returned unchanged.
 */
export function withAttestedCarriers<C extends { graph: EvidenceFactGraph; pf: FactExchange }>(
  ctx: C,
  raw: readonly unknown[] | null | undefined,
): C {
  const extra = canonicalAttestedAuthHeaders(raw)
  if (extra.length === 0) return ctx
  const ext = (f: FactExchange): FactExchange =>
    Object.freeze({
      ...f,
      attestedAuthHeaders: canonicalAttestedAuthHeaders([...f.attestedAuthHeaders, ...extra]),
    })
  const exchanges = Object.freeze(ctx.graph.exchanges.map(ext))
  const byId = new Map(exchanges.map(f => [f.exchangeId, f] as const))
  return {
    ...ctx,
    graph: Object.freeze({ ...ctx.graph, exchanges, exchangesById: byId }),
    pf: byId.get(ctx.pf.exchangeId) ?? ext(ctx.pf),
  }
}

/**
 * RFC 9110 §11.6.1 `WWW-Authenticate` that names only the protection space: every comma-separated challenge is an
 * `auth-scheme`, alone or with `realm` / `charset` (RFC 7617) params of token or quoted-string value. An absent header
 * is bare. Any other auth-param (RFC 6750 `error`, RFC 9470 `acr_values` / `max_age` step-up, `scope`, Digest `nonce`
 * / `stale`), a token68 (mid-handshake), or text that does not parse is a re-authentication signal: `false`.
 */
function isBareAuthChallenge(header: string): boolean {
  const items: string[] = []
  let cur = '',
    quoted = false
  for (let i = 0; i < header.length; i++) {
    const ch = header[i]!
    if (quoted && ch === '\\') {
      cur += ch + (header[i + 1] ?? '')
      i++
    } else if (ch === ',' && !quoted) {
      items.push(cur)
      cur = ''
    } else {
      if (ch === '"') quoted = !quoted
      cur += ch
    }
  }
  if (quoted) return false
  items.push(cur)
  const isToken = (t: string): boolean =>
    t.length > 0 &&
    [...t].every(
      c =>
        (c >= 'a' && c <= 'z') ||
        (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') ||
        "!#$%&'*+-.^_`|~".includes(c),
    )
  // quoted-string: one opening quote, escapes skipped, its only unescaped closing quote is the last character.
  const isQuoted = (t: string): boolean => {
    if (t.length < 2 || t[0] !== '"') return false
    for (let i = 1; i < t.length; i++) {
      if (t[i] === '\\') i++
      else if (t[i] === '"') return i === t.length - 1
    }
    return false
  }
  // `realm` / `charset` = token | quoted-string (BWS around `=`); any other auth-param is not bare.
  const bareParam = (p: string): boolean => {
    const eq = p.indexOf('='),
      name = p.slice(0, Math.max(eq, 0)).trim().toLowerCase(),
      value = p.slice(eq + 1).trim()
    return eq > 0 && (name === 'realm' || name === 'charset') && (isToken(value) || isQuoted(value))
  }
  let schemes = 0
  for (const raw of items) {
    const item = raw.trim()
    if (item.length === 0) continue
    const spaces = [item.indexOf(' '), item.indexOf('\t')].filter(n => n >= 0),
      sp = spaces.length > 0 ? Math.min(...spaces) : -1,
      eq = item.indexOf('=')
    // `name=value` / `name = value` (no scheme before the `=`) continues the current challenge's param list.
    if (eq >= 0 && (sp < 0 || eq < sp || item.slice(sp, eq).trim().length === 0)) {
      if (schemes === 0 || !bareParam(item)) return false
      continue
    }
    const scheme = sp < 0 ? item : item.slice(0, sp),
      rest = sp < 0 ? '' : item.slice(sp).trim()
    if (!isToken(scheme) || (rest.length > 0 && !bareParam(rest))) return false
    schemes++
  }
  return header.trim().length === 0 || schemes > 0
}

/** Wire-level `401` (never an envelope fold): only a candidate denial until {@link guarded401DenialGap} clears it. */
export const isWire401Denial = (f: FactExchange): boolean => {
  const o = foldOutcome(f)
  return (
    foldStatus(f.status).kind === 'unauthenticated' &&
    o.kind === 'unauthenticated' &&
    o.source === 'wire'
  )
}

/**
 * Carrier kind over the exchange's own principal-credential headers (`credentialHeaderEntries`: canonical vocabulary plus
 * that exchange's broker-attested custody names). An unattested custom header is never a carrier; no carrier => `''`.
 */
function authCarrierKind(f: FactExchange): string {
  const parts: string[] = []
  for (const [rawName, rawValue] of credentialHeaderEntries(f)) {
    const k = rawName.trim().toLowerCase(),
      v = rawValue.trim()
    if (k === 'cookie') {
      const names = new Set<string>()
      for (const c of v.split(';')) {
        const eq = c.indexOf('='),
          n = (eq >= 0 ? c.slice(0, eq) : c).trim()
        if (n) names.add(n)
      }
      parts.push(`cookie:${[...names].sort().join(',')}`)
    } else if (k === 'authorization' || k === 'proxy-authorization') {
      const sp = v.indexOf(' ')
      parts.push(`${k}:${(sp >= 0 ? v.slice(0, sp) : v).toLowerCase()}`)
    } else parts.push(k)
  }
  return parts.sort().join('|')
}

/** Same credential carrier (header set, cookie names, Authorization scheme); an absent carrier never matches. */
export function sameAuthCarrierKind(a: FactExchange, b: FactExchange): boolean {
  const ka = authCarrierKind(a)
  return ka.length > 0 && ka === authCarrierKind(b)
}

/**
 * C49: a wire `401` member denial is an authorization witness only when the session provably survived it. Returns
 * `null` when guards (a)-(d) hold, else the first failing guard; (e) zero intervening grant/mutation is enforced by the
 * caller's shared window check. Callers resolve `alive` as a post-denial non-public same-credential 2xx read.
 * R3-05: any same-principal non-read, redirect, or 2xx read other than the input-free `alive` witness between the 401
 * and the probe (in-session step-up / re-auth) also fails closed. C60: order and the window come only from one sealed `EvidenceView`; an exchange it cannot place (an
 * unsealed, unordered or overlapping arm) counts as inside the window.
 */
export function guarded401DenialGap(
  own: FactExchange,
  mem: FactExchange,
  alive: FactExchange,
  pf: FactExchange,
  all: readonly FactExchange[],
): string | null {
  if (!sameAuthCarrierKind(own, mem) || !sameAuthCarrierKind(mem, alive))
    return '(a) admin allow and member 401 must share one auth carrier kind'
  if (
    SESSION_TEARDOWN_HDRS.some(h => (mem.responseHeaders[h] ?? '').trim().length > 0) ||
    !isBareAuthChallenge(mem.responseHeaders['www-authenticate'] ?? '')
  )
    return '(b) member 401 carries a cookie mutation or a non-bare auth challenge'
  const view = sealFacts([...all, own, mem, alive, pf])
  if (view === null) return '(c) host custody refused to seal the denial window'
  const refOf = (f: FactExchange) => {
    const r = view.ref(f.exchangeId)
    return 'kind' in r ? null : r
  }
  const memRef = refOf(mem),
    aliveRef = refOf(alive),
    pfRef = refOf(pf)
  if (
    !memRef ||
    !aliveRef ||
    view.order(memRef, aliveRef) !== 'before' ||
    alive.canonicalActor !== mem.canonicalActor
  )
    return '(c) post-denial memberAlive under the same principal required'
  if (
    !pfRef ||
    view.order(memRef, pfRef) !== 'before' ||
    !isHttp2xx(pf.status) ||
    !outcomeIsOk(foldOutcome(pf)) ||
    !sameAuthCarrierKind(mem, pf) ||
    !nonCredHeadersMatch(mem, pf)
  )
    return '(d) post-denial probe 2xx with matching non-credential headers required'
  const self = (f: FactExchange): boolean =>
    (mem.canonicalActor !== null && f.canonicalActor === mem.canonicalActor) ||
    principalCredParity(f, mem) === 'same'
  // A same-principal redirect (3xx / redirect header) is a GET-shaped re-auth (magic link, SSO callback): fail closed.
  const redir = (f: FactExchange): boolean =>
    outcomeIsRedirect(foldStatus(f.status)) ||
    REDIRECT_HDRS.some(h => (f.responseHeaders[h] ?? '').trim().length > 0)
  // H3 P10: a same-principal 2xx read can carry a step-up code (`GET ?code=`); only the alive witness itself is exempt,
  // and only as an input-free read (no query, no request body, the 401's exact non-credential header plane).
  const inputFreeAlive = (f: FactExchange): boolean => {
    const r = f.exchangeId === alive.exchangeId && nonCredHeadersMatch(mem, f) ? refOf(f) : null
    if (r === null) return false
    const q = view.query(r),
      body = view.rawBodyText(r, 'request')
    return (
      !('kind' in q) &&
      view.read(q).size === 0 &&
      ('kind' in body ? body.suffix === 'envelope_absent' : view.read(body).length === 0)
    )
  }
  const gap = (f: FactExchange): boolean =>
    !f.isReadOperation || redir(f) || (isHttp2xx(f.status) && !inputFreeAlive(f))
  const window = { open: memRef, close: pfRef }
  const inWindow = (f: FactExchange): boolean => {
    if (f.exchangeId === mem.exchangeId || f.exchangeId === pf.exchangeId) return false
    const r = refOf(f)
    return r === null || foldPlacementForVeto(view.placeIn(r, window))
  }
  if (all.some(f => gap(f) && self(f) && inWindow(f)))
    return '(e) member non-read, redirect or 2xx read between 401 and probe may re-authenticate the session'
  return null
}

/** Intra-tenant RBAC wire types: the recorded exchange view, transcript index entry and dynamic-premise context. */
export interface IntraTenantRbacExchange {
  readonly exchangeId: string
  readonly seq?: number
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly query?: Readonly<Record<string, string>>
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: unknown
  readonly status: number
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody?: string
  readonly responseJson?: unknown
  readonly actorPersona: string | null
  readonly actorTenant: string | null
  readonly actorRole: string | null
  readonly credentialFingerprint?: string | null
  /** Host broker wire-auth custody plane (`OracleExchangeLike.wireAuthCustody`; absent = unattested). */
  readonly wireAuthCustody?: WireAuthCustodyPlane | null
  /** BH83: prove-host event-order stamps; readback windows compare them (`seq` is completion-ordered). */
  readonly sentOrder?: number | null
  readonly doneOrder?: number | null
}
type Ex = IntraTenantRbacExchange
export interface TxEntry {
  readonly ex: Ex
  readonly fact: FactExchange
}
export interface DynamicPremiseContext {
  readonly graph: EvidenceFactGraph
  readonly transcript: readonly Ex[]
  readonly probe: Ex
  readonly pf: FactExchange
  readonly tenant: string
  readonly atLeast: (role: string | null) => boolean
  readonly privControlKey: string | null
  /** Host readback marker (validated host shape) or `null`; the privileged-control window exemption binds to it. */
  readonly readbackMarker: string | null
  /** The run's principal relation (host broker fingerprints joined with principal credential parity). */
  readonly principals: PrincipalRelation
}
