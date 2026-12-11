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
 * Pure, sync, deterministic, zero-regex, fail-closed: no I/O, clocks, randomness, or module-level mutable state.
 */
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  KERNEL_JSON_WALK_MAX_NODES,
} from '../support/bounded-json-walk.ts'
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
import { credKey, requestTokens } from './intra-tenant-rbac-helpers.ts'
import { normStr } from './tenancy-visibility.ts'

/** Session-teardown / re-authentication response headers: any of them makes a `401` ambiguous. */
const SESSION_TEARDOWN_HDRS: readonly string[] = Object.freeze([
  'set-cookie',
  'clear-site-data',
  'www-authenticate',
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
      readonly reason: 'no_custody_anchor' | 'anchor_not_injective' | 'budget_exhausted'
    }

/** Case-folded, trimmed scalar identity text (`''` for non-string / non-number values). */
export const selfIdNorm = (v: unknown): string =>
  typeof v === 'string' || (typeof v === 'number' && Number.isFinite(v))
    ? String(v).trim().toLowerCase()
    : ''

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

/** Path-keyed scalar leaves (`.key` object entries, `#i` array items) or `null` past the registered walk budget. */
function pathLeaves(root: unknown): Map<string, string> | null {
  const out = new Map<string, string>()
  let nodes = 0,
    over = false
  const visit = (node: unknown, path: string, depth: number): void => {
    if (over || node === null || node === undefined) return
    if (typeof node !== 'object') {
      const n = selfIdNorm(node)
      if (n) out.set(path, n)
      return
    }
    if (depth >= KERNEL_JSON_WALK_MAX_DEPTH) {
      over = true
      return
    }
    const entries: Array<[string, unknown]> = Array.isArray(node)
      ? node.map((v, i): [string, unknown] => [`#${i}`, v])
      : Object.entries(node as Record<string, unknown>).map(([k, v]): [string, unknown] => [
          `.${k}`,
          v,
        ])
    for (const [seg, v] of entries) {
      if (over || (nodes += 1) > KERNEL_JSON_WALK_MAX_NODES) {
        over = true
        return
      }
      visit(v, `${path}${seg}`, depth + 1)
    }
  }
  visit(root, '', 0)
  return over ? null : out
}

/** Leaves of `own` whose value differs from every peer at the same JSON path (peerless => all), minus `excluded`. */
function differingLeaves(
  own: ReadonlyMap<string, string>,
  peers: readonly ReadonlyMap<string, string>[],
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
 * its principal-specific fields outside any JSON array (collection items never count), by the same `b != a` rule.
 * Callers add it to the self set (fail closed); `null` past the registered walk budget.
 */
export function principalShadowLeaves(
  input: Omit<SelfIdentityInput, 'custody'>,
): ReadonlySet<string> | null {
  const own = pathLeaves(input.own),
    peers = input.peers.map(pathLeaves)
  if (!own || peers.some(p => p === null)) return null
  const excluded = new Set(input.excluded.map(selfIdNorm).filter(Boolean))
  return differingLeaves(own, peers as Map<string, string>[], excluded, false)
}

/**
 * Differential self-identity of principal A's response. Fails closed (`unanchored`) when no attested custody anchor
 * is present, when every anchor also appears in a peer response (not principal-specific), or past the walk budget.
 */
export function differentialSelfIdentity(input: SelfIdentityInput): SelfIdentity {
  const excluded = new Set(input.excluded.map(selfIdNorm).filter(Boolean))
  const custody = new Set(canonicalCustodyAnchors(input.custody, input.excluded))
  const own = pathLeaves(input.own)
  const peers = input.peers.map(pathLeaves)
  if (!own || peers.some(p => p === null)) return { kind: 'unanchored', reason: 'budget_exhausted' }
  const peerMaps = peers as Map<string, string>[]
  const peerValues = new Set<string>()
  for (const p of peerMaps) for (const v of p.values()) peerValues.add(v)
  const present = [...own.values()].filter(v => custody.has(v))
  if (present.length === 0) return { kind: 'unanchored', reason: 'no_custody_anchor' }
  const anchors = new Set(present.filter(v => !peerValues.has(v)))
  if (anchors.size === 0) return { kind: 'unanchored', reason: 'anchor_not_injective' }
  const ids = differingLeaves(own, peerMaps, excluded, true)
  for (const a of anchors) ids.add(a)
  return Object.freeze({
    kind: 'anchored',
    mode: peerMaps.length > 0 ? 'differential' : 'custody_only',
    ids,
    anchors,
  })
}

/** Same-endpoint ok 2xx responses of distinct same-tenant principals: the `b != a` peers of principal read `f`. */
function peerResponses(f: FactExchange, all: readonly FactExchange[]): unknown[] {
  const fk = credKey(f)
  return all
    .filter(
      g =>
        g.exchangeId !== f.exchangeId &&
        g.origin === f.origin &&
        g.method === f.method &&
        g.pathAndQuery === f.pathAndQuery &&
        g.tenant === f.tenant &&
        g.canonicalActor !== null &&
        g.canonicalActor !== f.canonicalActor &&
        (fk.length === 0 || credKey(g) !== fk) &&
        isHttp2xx(g.status) &&
        outcomeIsOk(foldOutcome(g)),
    )
    .map(g => g.responseJson)
}

/**
 * C50: differential self-identity of principal read `f` (shared owner); custody anchors echoed by `f`'s own request
 * are not attestation.
 */
export function principalSelfIdentity(
  f: FactExchange,
  all: readonly FactExchange[],
  custody: readonly string[],
  excluded: readonly string[],
): SelfIdentity {
  const toks = requestTokens(f)
  return differentialSelfIdentity({
    own: f.responseJson,
    peers: peerResponses(f, all),
    custody: toks ? custody.filter(c => !toks.has(normStr(c))) : [],
    excluded,
  })
}

/** C50: principal-specific singleton fields of an unanchored same-principal read (fail-closed self shadow). */
export const principalShadow = (
  f: FactExchange,
  all: readonly FactExchange[],
  excluded: readonly string[],
): ReadonlySet<string> | null =>
  principalShadowLeaves({ own: f.responseJson, peers: peerResponses(f, all), excluded })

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
 * R3-05: any same-principal non-read or redirect between the 401 and the probe (in-session step-up / re-auth) also
 * fails closed.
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
  if (SESSION_TEARDOWN_HDRS.some(h => (mem.responseHeaders[h] ?? '').trim().length > 0))
    return '(b) member 401 carries a cookie mutation or auth challenge'
  if (alive.seq <= mem.seq || alive.canonicalActor !== mem.canonicalActor)
    return '(c) post-denial memberAlive under the same principal required'
  if (
    pf.seq <= mem.seq ||
    !isHttp2xx(pf.status) ||
    !outcomeIsOk(foldOutcome(pf)) ||
    !sameAuthCarrierKind(mem, pf) ||
    !nonCredHeadersMatch(mem, pf)
  )
    return '(d) post-denial probe 2xx with matching non-credential headers required'
  const mk = credKey(mem)
  const self = (f: FactExchange): boolean =>
    (mem.canonicalActor !== null && f.canonicalActor === mem.canonicalActor) ||
    (mk.length > 0 && credKey(f) === mk)
  // A same-principal redirect (3xx / redirect header) is a GET-shaped re-auth (magic link, SSO callback): fail closed.
  const redir = (f: FactExchange): boolean =>
    outcomeIsRedirect(foldStatus(f.status)) ||
    REDIRECT_HDRS.some(h => (f.responseHeaders[h] ?? '').trim().length > 0)
  const gap = (f: FactExchange): boolean => !f.isReadOperation || redir(f)
  if (all.some(f => f.seq > mem.seq && f.seq < pf.seq && gap(f) && self(f)))
    return '(e) member non-read or redirect between 401 and probe may re-authenticate the session'
  return null
}
