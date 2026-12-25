/**
 * C101-W0-HEADROOM-EXTRACT: live dynamic role-premise witness types and pure candidate helpers, moved verbatim from
 * `live-dynamic-role-premises.ts`.
 */
import type { IntraTenantRbacExchange } from '../../kernel/index.ts'
import {
  canonicalCustodyAnchors,
  differentialSelfIdentity,
} from '../../kernel/support/rbac-wire-principal.ts'
import { responseLeaves } from '../../kernel/support/response-leaves.ts'
import type { DecodedRequest } from '../../protocol/operation-ir.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import type { SameOriginTranscript } from '../coding-prove/prove-host-ports.ts'
import { isConcreteIdValue } from './role-premise-coverage.ts'
import { carrierOf } from './live-dynamic-soft-denial-proof.ts'
import { markupCustodyLeaves } from './markup-custody-leaves.ts'
import { rbacPathAndQuery } from './live-dynamic-read-premises.ts'

/** `visibility_not_found` (DJ-VIS S1): a member GET 404 vs owner 2xx, read only by the visibility premise resolver. */
export type DynamicDenialWitnessKind = 'operation_denial' | 'page_denial' | 'visibility_not_found'

/**
 * The ROLE plane of the denial ledger, by explicit allowlist (CE-11): only an `operation_denial` / `page_denial` witness
 * is a role denial. Exhaustive at compile time (a kind added to the ledger must be placed here) and fail closed at
 * runtime (an unlisted kind is never a role witness). A `visibility_not_found` (ownership or visibility 404) is never a
 * role denial: it never orders personas, never surfaces as a role pair and never feeds a role-order / tenant-global
 * dominance consumer (only the visibility premise resolver reads it).
 */
export function isRoleDenialWitness(w: { readonly kind: DynamicDenialWitnessKind }): boolean {
  switch (w.kind) {
    case 'operation_denial':
    case 'page_denial':
      return true
    case 'visibility_not_found':
      return false
    default: {
      const unlisted: never = w.kind
      return unlisted === undefined
    }
  }
}

export interface LiveDynamicDenialWitness {
  readonly kind: DynamicDenialWitnessKind
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly tenant: string
  readonly ownerExchange: RecordedRequestExchange
  readonly memberExchange: RecordedRequestExchange
  readonly memberAliveExchange: RecordedRequestExchange | null
  /** C50: the member's broker/vault-attested custody identifiers (email, JWT `sub`, provisioning ids). */
  readonly memberCustody: readonly string[]
  /** C49 Move 1: canonical broker-attested custody header names carried by the witness exchanges. */
  readonly attestedAuthHeaders: readonly string[]
  /**
   * Audit #1 P0-2: `memberAlive` rode the denial's own known session generation and the denial was no detected expiry
   * (a 401 / redirect denial is a role witness only then; refresh / re-login never bridges generations).
   */
  readonly aliveSameGeneration: boolean
  readonly routeModuleId?: string
  readonly routeExclusiveVerified?: boolean
  readonly sharedScopeIds?: readonly string[]
  /**
   * P0-1: present only on a rank-free soft-200 candidate (the member's 2xx template differs from the owner's on the
   * same request): the ledger's other template receipts / owner replays of that member. The resolver proves the soft
   * denial rank-aware with `assessSoftDenial` before injecting them; the kernel re-derives it from the transcript.
   */
  readonly softCorroboration?: readonly RecordedRequestExchange[]
}

export interface ResolveDynamicPremiseInput {
  readonly probe: IntraTenantRbacExchange
  readonly probeReq: DecodedRequest
  readonly allExchanges: readonly IntraTenantRbacExchange[]
  readonly witnesses: readonly LiveDynamicDenialWitness[] | undefined
  readonly roleOf: (
    persona: string | null | undefined,
  ) =>
    | { readonly role: string | null; readonly roleRank: number; readonly tenant: string | null }
    | undefined
  readonly probeRank: number
  readonly tenant: string
  /**
   * DJ-SDR S2: the ledger's COMPLETE same-origin transcript (`ProveRoleWitnessPort.sameOriginExchanges`): a soft-200
   * proof vetoes over every hop the host recorded on the witness origin and fails closed on `truncated`.
   */
  readonly sameOriginExchanges: (origin: string) => SameOriginTranscript
}

export const norm = (s: string | null | undefined): string =>
  typeof s === 'string' ? s.trim().toLowerCase() : ''

export function pathSegs(raw: string): string[] {
  const out: string[] = []
  for (const seg of raw.split('#', 1)[0]!.split('?', 1)[0]!.split('/')) {
    if (!seg) continue
    try {
      out.push(decodeURIComponent(seg).trim().toLowerCase())
    } catch {
      out.push(seg.trim().toLowerCase())
    }
  }
  return out
}

/** An empty listing: `[]`, or an object whose own value is one (`{ items: [] }`, `{ data: [], total: 0 }`). */
export const isEmptyListing = (json: unknown): boolean => {
  const empty = (v: unknown): boolean => Array.isArray(v) && v.length === 0
  return (
    empty(json) || (json !== null && typeof json === 'object' && Object.values(json).some(empty))
  )
}

export function samePathAndQueryStr(a: string, b: string): boolean {
  const canon = (s: string) => {
    const clean = s.split('#')[0] ?? '',
      qi = clean.indexOf('?')
    const target = qi >= 0 ? clean.slice(0, qi) : clean
    let end = target.length
    while (end > 0 && target[end - 1] === '/') end--
    const path = target.slice(0, end) || '/'
    const qp =
      qi >= 0
        ? [...new URLSearchParams(clean.slice(qi + 1)).entries()]
            .sort()
            .map(([k, v]) => `${k}=${v}`)
            .join('&')
        : ''
    return `${path}?${qp}`
  }
  return canon(a) === canon(b)
}

/**
 * C50: the member's self-identity from its `memberAlive` read via the shared kernel owner (`differentialSelfIdentity`).
 * Peers are same-endpoint 2xx reads by other same-tenant principals; custody echoed by the alive request is dropped.
 * `actorSubject` is the smallest injective custody anchor; `null` = unanchored (fail closed).
 */
export type AliveRead = Pick<
  RecordedRequestExchange,
  'exchangeId' | 'origin' | 'method' | 'pathAndQuery' | 'persona' | 'responseJson' | 'responseBody'
>
export function aliveSelfIdentity(
  alive: AliveRead,
  custody: readonly string[],
  all: readonly IntraTenantRbacExchange[],
  tenant: string,
): { readonly actorSubject: string; readonly selfIds: ReadonlySet<string> } | null {
  const excluded = [tenant, ...all.map(e => norm(e.actorRole))],
    aliveActor = norm(alive.persona),
    echo = new Set(pathSegs(alive.pathAndQuery))
  const qi = alive.pathAndQuery.indexOf('?')
  if (qi >= 0)
    for (const [, v] of new URLSearchParams(alive.pathAndQuery.slice(qi + 1))) echo.add(norm(v))
  const page = all.filter(
    e =>
      e.exchangeId !== alive.exchangeId &&
      normalizeOrigin(e.origin) === normalizeOrigin(alive.origin) &&
      e.method.toUpperCase() === alive.method.toUpperCase() &&
      samePathAndQueryStr(rbacPathAndQuery(e), alive.pathAndQuery) &&
      e.status >= 200 &&
      e.status < 300,
  )
  const peers = page
    .filter(
      e =>
        norm(e.actorPersona).length > 0 &&
        norm(e.actorPersona) !== aliveActor &&
        norm(e.actorTenant) === tenant,
    )
    .map(e => carrierOf(e.responseJson, e.responseBody))
  const own = carrierOf(alive.responseJson, alive.responseBody)
  // FIX-C10V9: an id-free markup `memberAlive` anchors only as the kernel's custody-anchored 2-read stable differential.
  if (responseLeaves(own, 'folded').kind === 'markup')
    return peers.length > 0 ? markupAliveSelf(alive, page, custody, tenant, aliveActor) : null
  const anchors = canonicalCustodyAnchors(custody, excluded).filter(c => !echo.has(c))
  const sid = differentialSelfIdentity({
    own: own.json,
    peers: peers.map(p => p.json),
    custody: anchors,
    excluded,
  })
  if (sid.kind !== 'anchored') return null
  const actorSubject = [...sid.anchors].sort()[0]
  return actorSubject ? { actorSubject, selfIds: new Set([...sid.ids, ...anchors]) } : null
}

/** Same-page reads of others never show the anchor; a same-persona second read repeats it at the same leaf path. */
function markupAliveSelf(
  alive: AliveRead,
  page: readonly IntraTenantRbacExchange[],
  custody: readonly string[],
  tenant: string,
  actor: string,
): { readonly actorSubject: string; readonly selfIds: ReadonlySet<string> } | null {
  const base = { pathAndQuery: alive.pathAndQuery, custody, excluded: [tenant] }
  const mine = markupCustodyLeaves({ ...base, body: alive.responseBody ?? '' })
  const reads = page.flatMap(e => {
    const l = markupCustodyLeaves({ ...base, body: e.responseBody ?? '' })
    return l.kind === 'markup' ? [{ self: norm(e.actorPersona) === actor, e, l }] : []
  })
  if (mine.kind !== 'markup' || reads.length !== page.length) return null
  const seen = new Set(reads.flatMap(r => (r.self ? [] : [...r.l.values])))
  const twins = reads.filter(r => r.self && norm(r.e.actorTenant) === tenant)
  const stable = [...mine.anchored].filter(
    ([k, v]) => !seen.has(v) && twins.some(t => t.l.anchored.get(k) === v),
  )
  const actorSubject = stable.map(([, v]) => v).sort()[0]
  const selfIds = new Set([...mine.values].filter(v => !seen.has(v) && v !== tenant))
  return actorSubject ? { actorSubject, selfIds } : null
}

export function collectProbeTokens(probe: IntraTenantRbacExchange): Set<string> {
  const out = new Set<string>([
    ...pathSegs(probe.path),
    ...Object.values(probe.query ?? {}).map(norm),
  ])
  const walk = (n: unknown, d: number): void => {
    if (d > 6 || n === null || n === undefined) return
    if (typeof n === 'string' || typeof n === 'number') out.add(norm(String(n)))
    else if (typeof n === 'object')
      for (const v of Object.values(n as Record<string, unknown>)) walk(v, d + 1)
  }
  const rb = probe.requestBody
  walk(
    carrierOf(
      rb && typeof rb === 'object' ? rb : undefined,
      typeof rb === 'string' ? rb : undefined,
    ).json,
    0,
  )
  return out
}

/** A witness that passed the witness-level checks, bound to its `memberAlive` read and the actor's self-identity. */
export interface EligibleWitness {
  readonly w: LiveDynamicDenialWitness
  readonly ownerRole: string
  readonly aliveId: string
  readonly aliveSource: 'ledger' | 'round'
  readonly aliveSameGeneration: boolean
  readonly actorSubject: string
  readonly selfIds: ReadonlySet<string>
}

/**
 * C52: the probe persona's own id-free GET 2xx reads inside the proof round (same origin + tenant, never the probe),
 * in round order: `memberAlive` candidates when a ledger witness carries none (custody anchoring decided per witness).
 */
export function roundAliveCandidates(
  input: Pick<ResolveDynamicPremiseInput, 'probe' | 'allExchanges'>,
  probeOrigin: string,
  probeActor: string,
  tenant: string,
): readonly {
  readonly exchangeId: string
  readonly seq: number | null
  readonly read: AliveRead
}[] {
  return [...input.allExchanges]
    .filter(
      e =>
        e.exchangeId !== input.probe.exchangeId &&
        e.method.toUpperCase() === 'GET' &&
        e.status >= 200 &&
        e.status < 300 &&
        normalizeOrigin(e.origin) === probeOrigin &&
        norm(e.actorPersona) === probeActor &&
        norm(e.actorTenant) === tenant &&
        !pathSegs(e.path).some(isConcreteIdValue),
    )
    .sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0))
    .map(e => ({
      exchangeId: e.exchangeId,
      seq: typeof e.seq === 'number' ? e.seq : null,
      read: {
        exchangeId: e.exchangeId,
        origin: e.origin,
        method: e.method,
        pathAndQuery: rbacPathAndQuery(e),
        persona: e.actorPersona ?? '',
        ...(e.responseJson !== undefined ? { responseJson: e.responseJson } : {}),
        ...(typeof e.responseBody === 'string' ? { responseBody: e.responseBody } : {}),
      },
    }))
}
