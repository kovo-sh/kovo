/** C32-E6: plain-data dynamic RBAC premise resolver (`layer: verify`, zero `engine/`/`discovery/` imports). */
import { createHash } from 'node:crypto'
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { DynamicRolePremise, IntraTenantRbacExchange } from '../../kernel/index.ts'
import {
  canonicalCustodyAnchors,
  differentialSelfIdentity,
} from '../../kernel/oracles/intra-tenant-rbac-principal.ts'
import {
  assessSoftDenial,
  responseTemplate,
  type SoftDenialSample,
} from '../../kernel/oracles/intra-tenant-rbac-soft-denial.ts'
import { canonicalAttestedAuthHeaders } from '../../kernel/support/request-credentials.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  isSemanticSuccess,
  type DecodedRequest,
} from '../../protocol/operation-ir.ts'
import { parseJsonSafe } from '../../protocol/slot-codec-framings.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import { isConcreteIdValue } from './role-premise-coverage.ts'

export type DynamicDenialWitnessKind = 'operation_denial' | 'page_denial'
export type DynamicPremiseEvalHook = (
  counter: string,
  detail: {
    readonly kind: 'server_page_gate' | 'dynamic_sibling_denial'
    readonly confirmed: boolean
    readonly rejectedBy: string | null
  },
) => void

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

export interface DynamicPremiseResolution {
  readonly premise: DynamicRolePremise
  readonly injectedExchanges: readonly RecordedRequestExchange[]
  /**
   * Where `memberAliveId` came from: the ledger witness's own post-denial read, or (C52) the probe persona's
   * custody-anchored read inside the proof round (recorded after every injected witness, so after the denial).
   */
  readonly aliveSource: 'ledger' | 'round'
}

/**
 * First structural check a live dynamic premise failed, ordered by how far the best witness got (raw host fact for
 * rejection hints; never a verdict input). Witness-level codes come from the witness that progressed furthest;
 * shape-level codes (`sibling_*` / `page_*`) name the first sibling check that failed across eligible witnesses.
 */
export type DynamicPremiseUnresolvedReason =
  | 'probe_is_read_operation'
  | 'missing_probe_tenant'
  | 'missing_probe_actor'
  | 'no_denial_witnesses'
  | 'no_witness_for_probe_origin_tenant'
  | 'no_witness_for_probe_persona'
  | 'owner_does_not_outrank_probe'
  | 'missing_member_active_exchange'
  | 'missing_actor_subject'
  | 'page_route_not_probe_route'
  | 'page_owner_response_not_page'
  | 'page_route_exclusivity_unverified'
  | 'sibling_not_get'
  | 'member_sibling_not_403_or_2xx'
  | 'sibling_not_read_operation'
  | 'sibling_same_operation_as_probe'
  | 'sibling_path_not_prefix'
  | 'sibling_entity_id_ineligible'
  | 'sibling_response_lists_items'
  | 'sibling_collection_missing_probe_id'

/** `{ premise, unresolved }`: a resolved premise (+ witness exchanges to inject), or the first failed check. */
export type DynamicPremiseOutcome =
  | (DynamicPremiseResolution & { readonly unresolved: null })
  | {
      readonly premise: null
      readonly injectedExchanges: readonly []
      readonly aliveSource: null
      readonly unresolved: DynamicPremiseUnresolvedReason
    }

const unresolvedOutcome = (unresolved: DynamicPremiseUnresolvedReason): DynamicPremiseOutcome => ({
  premise: null,
  injectedExchanges: [],
  aliveSource: null,
  unresolved,
})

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
}

const norm = (s: string | null | undefined): string =>
  typeof s === 'string' ? s.trim().toLowerCase() : ''
const normOrigin = (s: string): string => s.trim().toLowerCase().replace(/\/+$/, '')

/** Secret-free SHA-256 fingerprint of a persona's session or principal identity. */
export function personaCredentialFingerprint(p: ResolvedPersona): string {
  const material =
    p.session?.value?.trim() || `${p.id || p.handle}\u0000${p.loginConfig?.email ?? ''}`
  return createHash('sha256').update(material).digest('hex').slice(0, 32)
}

function parseJsonBody(raw: unknown): unknown {
  if (raw && typeof raw === 'object') return raw
  if (typeof raw !== 'string') return undefined
  const parsed = parseJsonSafe(raw)
  return parsed.ok ? parsed.value : undefined
}

function pathSegs(raw: string): string[] {
  const out: string[] = []
  for (const seg of (raw.split(/[?#]/)[0] ?? '').split('/')) {
    if (!seg) continue
    try {
      out.push(decodeURIComponent(seg).trim().toLowerCase())
    } catch {
      out.push(seg.trim().toLowerCase())
    }
  }
  return out
}

/** `sib` is an ancestor-or-self path prefix of `probe` (the REST sibling tiers' shared structural precondition). */
const isAncestorPrefix = (sib: readonly string[], probe: readonly string[]): boolean =>
  sib.length > 0 && sib.length <= probe.length && sib.every((s, i) => s === probe[i])

function samePathAndQueryStr(a: string, b: string): boolean {
  const canon = (s: string) => {
    const clean = s.split('#')[0] ?? '',
      qi = clean.indexOf('?')
    const path = (qi >= 0 ? clean.slice(0, qi) : clean).replace(/\/+$/, '') || '/'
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
 * C50 host gate for the live ledger: `responseJson` is custody-anchored for a principal (the shared kernel owner,
 * custody-only: the ledger has no same-endpoint peers at record time; the kernel re-checks with peers).
 */
export function isCustodyAnchoredRead(
  responseJson: unknown,
  custody: readonly string[],
  tenant: string,
): boolean {
  if (custody.length === 0) return false
  const excluded = tenant ? [tenant] : []
  return (
    differentialSelfIdentity({ own: responseJson, peers: [], custody, excluded }).kind ===
    'anchored'
  )
}

/** P0-1 ledger prefilter: the recorded response's template identity (`null` = undecodable, never a candidate). */
export const recordedResponseTemplate = (
  ex: Pick<RecordedRequestExchange, 'responseBody' | 'responseJson'>,
): string | null => responseTemplate(ex.responseBody ?? '', ex.responseJson)

const REDIRECT_HEADERS: ReadonlySet<string> = new Set([
  'location',
  'x-nextjs-redirect',
  'x-action-redirect',
])
function softSample(
  ex: RecordedRequestExchange,
  seq: number,
  outranks: (persona: string) => boolean,
): SoftDenialSample {
  const persona = norm(ex.persona),
    principal = persona === 'anonymous' ? '' : persona,
    body = ex.responseBody ?? ''
  const redirect = Object.entries(ex.responseHeaders ?? {}).some(
    ([k, v]) => REDIRECT_HEADERS.has(k.toLowerCase()) && v.trim() !== '',
  )
  const dRes = decodeProtocolResponse(
    {
      origin: ex.origin,
      method: ex.method,
      path: ex.pathAndQuery,
      headers: ex.requestHeaders,
      body: ex.requestBody,
    },
    { status: ex.status, headers: ex.responseHeaders, body },
  )
  return {
    id: ex.exchangeId,
    seq,
    principal,
    outranks: principal !== '' && outranks(principal),
    ok2xx: ex.status >= 200 && ex.status < 300 && !redirect,
    substantive: isSemanticSuccess(dRes) && dRes.hasSubstantiveData && body.trim().length > 0,
    request: ex,
    responseBody: body,
    responseJson: ex.responseJson ?? parseJsonBody(body),
  }
}

/**
 * P0-1: prove a soft-200 candidate witness over the ledger's corroboration plus the round's own exchanges (the kernel
 * sees exactly these: ledger hops first, round hops after). Returns the ledger exchanges to inject in recorded order,
 * or `null` when the differential witness does not hold.
 */
function provenSoftDenial(
  w: LiveDynamicDenialWitness,
  input: ResolveDynamicPremiseInput,
  tenant: string,
): readonly RecordedRequestExchange[] | null {
  const outranks = (persona: string): boolean => {
    const info = input.roleOf(persona)
    return !!info?.role && info.roleRank > input.probeRank && norm(info.tenant) === tenant
  }
  const origin = normOrigin(w.origin),
    roundIds = new Set(input.allExchanges.map(e => e.exchangeId))
  const ledger = new Map<string, RecordedRequestExchange>()
  for (const e of [w.ownerExchange, w.memberExchange, ...(w.softCorroboration ?? [])])
    if (!roundIds.has(e.exchangeId)) ledger.set(e.exchangeId, e)
  const recorded = [...ledger.values()].sort((a, b) => a.timestampMs - b.timestampMs)
  const round = [...input.allExchanges]
    .filter(e => normOrigin(e.origin) === origin)
    .sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0))
    .map((e): RecordedRequestExchange => ({
      exchangeId: e.exchangeId,
      origin: e.origin,
      method: e.method,
      pathAndQuery:
        e.query && Object.keys(e.query).length > 0
          ? `${e.path}?${new URLSearchParams(e.query).toString()}`
          : e.path,
      persona: e.actorPersona ?? 'anonymous',
      status: e.status,
      ...(e.requestHeaders ? { requestHeaders: { ...e.requestHeaders } } : {}),
      ...(typeof e.requestBody === 'string' ? { requestBody: e.requestBody } : {}),
      ...(e.responseHeaders ? { responseHeaders: { ...e.responseHeaders } } : {}),
      ...(typeof e.responseBody === 'string' ? { responseBody: e.responseBody } : {}),
      ...(e.responseJson !== undefined ? { responseJson: e.responseJson } : {}),
      timestampMs: e.seq ?? 0,
    }))
  const samples = [...recorded, ...round].map((e, i) => softSample(e, i, outranks))
  const v = assessSoftDenial(w.memberExchange.exchangeId, samples)
  if (!v.ok) return null
  const cited = new Set([
    ...v.corroboratingIds,
    w.ownerExchange.exchangeId,
    w.memberExchange.exchangeId,
  ])
  return recorded.filter(e => cited.has(e.exchangeId))
}

/** C49 Move 1: canonical broker-attested custody header names (kernel predicate; shaping / volatile names dropped). */
export const attestedAuthHeaderNames = (
  raw: readonly unknown[] | null | undefined,
): readonly string[] => canonicalAttestedAuthHeaders(raw)

/**
 * C50: the member's self-identity from its `memberAlive` read via the shared kernel owner (`differentialSelfIdentity`).
 * Peers are same-endpoint 2xx reads by other same-tenant principals; custody echoed by the alive request is dropped.
 * `actorSubject` is the smallest injective custody anchor; `null` = unanchored (fail closed).
 */
type AliveRead = Pick<
  RecordedRequestExchange,
  'origin' | 'method' | 'pathAndQuery' | 'persona' | 'responseJson' | 'responseBody'
>
function aliveSelfIdentity(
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
  const peers = all
    .filter(e => {
      const pq =
        e.query && Object.keys(e.query).length > 0
          ? `${e.path}?${new URLSearchParams(e.query).toString()}`
          : e.path
      return (
        normOrigin(e.origin) === normOrigin(alive.origin) &&
        e.method.toUpperCase() === alive.method.toUpperCase() &&
        samePathAndQueryStr(pq, alive.pathAndQuery) &&
        e.status >= 200 &&
        e.status < 300 &&
        norm(e.actorPersona).length > 0 &&
        norm(e.actorPersona) !== aliveActor &&
        norm(e.actorTenant) === tenant
      )
    })
    .map(e => e.responseJson ?? parseJsonBody(e.responseBody))
  const anchors = canonicalCustodyAnchors(custody, excluded).filter(c => !echo.has(c))
  const sid = differentialSelfIdentity({
    own: alive.responseJson ?? parseJsonBody(alive.responseBody),
    peers,
    custody: anchors,
    excluded,
  })
  if (sid.kind !== 'anchored') return null
  const actorSubject = [...sid.anchors].sort()[0]
  return actorSubject ? { actorSubject, selfIds: new Set([...sid.ids, ...anchors]) } : null
}

function collectItemIds(node: unknown, out = new Set<string>(), d = 0): Set<string> {
  if (d > 3 || !node || typeof node !== 'object') return out
  const ownId = (r: Record<string, unknown>) => {
    for (const k of ['id', '_id', 'uuid']) {
      const v = r[k]
      if (typeof v === 'string' || typeof v === 'number') {
        const s = norm(String(v))
        if (s.length >= 2 && s.length <= 128) return s
      }
    }
    return null
  }
  if (Array.isArray(node)) {
    for (const el of node) {
      if (!el || typeof el !== 'object' || Array.isArray(el)) continue
      const r = el as Record<string, unknown>,
        id =
          ownId(r) ??
          (r.node && typeof r.node === 'object' && !Array.isArray(r.node)
            ? ownId(r.node as Record<string, unknown>)
            : null)
      if (id) out.add(id)
    }
    return out
  }
  for (const v of Object.values(node as Record<string, unknown>))
    if (v && typeof v === 'object') collectItemIds(v, out, d + 1)
  return out
}

function collectProbeTokens(probe: IntraTenantRbacExchange): Set<string> {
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
  walk(parseJsonBody(probe.requestBody), 0)
  return out
}

const decodeRec = (ex: RecordedRequestExchange): DecodedRequest =>
  decodeProtocolRequest({
    origin: ex.origin,
    method: ex.method,
    path: ex.pathAndQuery,
    ...(ex.requestHeaders ? { headers: ex.requestHeaders } : {}),
    ...(ex.requestJson !== undefined
      ? { body: ex.requestJson }
      : ex.requestBody !== undefined
        ? { body: ex.requestBody }
        : {}),
  })

/** A witness that passed the witness-level checks, bound to its `memberAlive` read and the actor's self-identity. */
interface EligibleWitness {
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
function roundAliveCandidates(
  input: ResolveDynamicPremiseInput,
  probeOrigin: string,
  probeActor: string,
  tenant: string,
): readonly { readonly exchangeId: string; readonly read: AliveRead }[] {
  return [...input.allExchanges]
    .filter(
      e =>
        e.exchangeId !== input.probe.exchangeId &&
        e.method.toUpperCase() === 'GET' &&
        e.status >= 200 &&
        e.status < 300 &&
        normOrigin(e.origin) === probeOrigin &&
        norm(e.actorPersona) === probeActor &&
        norm(e.actorTenant) === tenant &&
        !pathSegs(e.path).some(isConcreteIdValue),
    )
    .sort((a, b) => (a.seq ?? 0) - (b.seq ?? 0))
    .map(e => ({
      exchangeId: e.exchangeId,
      read: {
        origin: e.origin,
        method: e.method,
        pathAndQuery:
          e.query && Object.keys(e.query).length > 0
            ? `${e.path}?${new URLSearchParams(e.query).toString()}`
            : e.path,
        persona: e.actorPersona ?? '',
        ...(e.responseJson !== undefined ? { responseJson: e.responseJson } : {}),
        ...(typeof e.responseBody === 'string' ? { responseBody: e.responseBody } : {}),
      },
    }))
}

/**
 * Resolve a host-attested Tier-1 (`server_page_gate`) or Tier-2 (`dynamic_sibling_denial`) premise, else name the
 * first structural check that failed (`unresolved`).
 */
export function resolveLiveDynamicRolePremise(
  input: ResolveDynamicPremiseInput,
): DynamicPremiseOutcome {
  const { probe, probeReq, witnesses, roleOf, probeRank } = input
  // The ledger keys tenants case-folded; the prove host passes the persona's declared spelling.
  const tenant = norm(input.tenant)
  if (probeReq.isReadOperation) return unresolvedOutcome('probe_is_read_operation')
  if (!tenant) return unresolvedOutcome('missing_probe_tenant')
  if (!probe.actorPersona) return unresolvedOutcome('missing_probe_actor')
  if (!witnesses?.length) return unresolvedOutcome('no_denial_witnesses')
  const probeOrigin = normOrigin(probe.origin),
    probeActor = norm(probe.actorPersona)
  const probeEffectRank: 1 | 2 = probe.method.toUpperCase() === 'DELETE' ? 2 : 1
  const probePq =
    probe.query && Object.keys(probe.query).length > 0
      ? `${probe.path}?${new URLSearchParams(probe.query).toString()}`
      : probe.path
  const probeSegs = pathSegs(probePq),
    probeToks = collectProbeTokens(probe)
  // Witness-level checks run in `depth` order; the deepest failure any witness reached is the reported code.
  const furthest: { depth: number; reason: DynamicPremiseUnresolvedReason } = {
    depth: -1,
    reason: 'no_witness_for_probe_origin_tenant',
  }
  const failAt = (depth: number, reason: DynamicPremiseUnresolvedReason): [] => {
    if (depth > furthest.depth) Object.assign(furthest, { depth, reason })
    return []
  }
  // Liveness misses of ancestor-prefix witnesses: one post-denial active-session read away from eligibility.
  const prefixMiss: { depth: number; reason: DynamicPremiseUnresolvedReason | null } = {
    depth: -1,
    reason: null,
  }
  const livenessMiss = (
    w: LiveDynamicDenialWitness,
    depth: 3 | 4,
    reason: DynamicPremiseUnresolvedReason,
  ) => {
    if (depth > prefixMiss.depth && isAncestorPrefix(pathSegs(w.pathAndQuery), probeSegs))
      Object.assign(prefixMiss, { depth, reason })
    return failAt(depth, reason)
  }
  const roundAlive = roundAliveCandidates(input, probeOrigin, probeActor, tenant)
  const eligible = witnesses.flatMap((w): EligibleWitness[] => {
    if (normOrigin(w.origin) !== probeOrigin || norm(w.tenant) !== tenant)
      return failAt(0, 'no_witness_for_probe_origin_tenant')
    if (norm(w.memberExchange.persona) !== probeActor)
      return failAt(1, 'no_witness_for_probe_persona')
    const ownerInfo = roleOf(w.ownerExchange.persona)
    if (!ownerInfo?.role || ownerInfo.roleRank <= probeRank || norm(ownerInfo.tenant) !== tenant)
      return failAt(2, 'owner_does_not_outrank_probe')
    const ledgerAlive = w.memberAliveExchange
    const ledgerSelf = ledgerAlive
      ? aliveSelfIdentity(ledgerAlive, w.memberCustody, input.allExchanges, tenant)
      : null
    if (ledgerAlive && ledgerSelf) {
      const { actorSubject, selfIds } = ledgerSelf
      return [
        {
          w,
          ownerRole: ownerInfo.role,
          aliveId: ledgerAlive.exchangeId,
          aliveSource: 'ledger',
          aliveSameGeneration: w.aliveSameGeneration,
          actorSubject,
          selfIds,
        },
      ]
    }
    // C52: the ledger only pairs a member read AFTER the denial (a run's `/me` read usually precedes it). The probe
    // persona's custody-anchored id-free read inside the proof round is recorded after every injected witness, so the
    // untouched kernel re-validates it as the post-denial `memberAlive`; its session generation is unknown, so a 401
    // witness never bridges through it (`aliveSameGeneration: false`).
    for (const r of roundAlive) {
      const self = aliveSelfIdentity(r.read, w.memberCustody, input.allExchanges, tenant)
      if (!self) continue
      const { actorSubject, selfIds } = self
      return [
        {
          w,
          ownerRole: ownerInfo.role,
          aliveId: r.exchangeId,
          aliveSource: 'round',
          aliveSameGeneration: false,
          actorSubject,
          selfIds,
        },
      ]
    }
    if (!ledgerAlive && roundAlive.length === 0)
      return livenessMiss(w, 3, 'missing_member_active_exchange')
    return livenessMiss(w, 4, 'missing_actor_subject')
  })
  if (eligible.length === 0) return unresolvedOutcome(furthest.reason)
  // First sibling-shape check that failed across eligible witnesses (diagnostic only).
  // Hand-off misses (a page witness off the probe route, a listing sibling the same-entity tier skips) yield to the
  // next tier's more specific miss.
  const shape: { first: DynamicPremiseUnresolvedReason | null } = { first: null }
  const handOff = (r: DynamicPremiseUnresolvedReason | null): boolean =>
    r === null || r.startsWith('page_') || r === 'sibling_response_lists_items'
  const miss = (reason: DynamicPremiseUnresolvedReason): void => {
    if (handOff(shape.first) && !(shape.first !== null && handOff(reason))) shape.first = reason
  }
  const isPageResponse = (ex: RecordedRequestExchange): boolean => {
    const ct = (
      Object.entries(ex.responseHeaders ?? {}).find(
        ([k]) => k.toLowerCase() === 'content-type',
      )?.[1] ?? ''
    ).toLowerCase()
    return !ct || ct.includes('html') || ct.includes('x-component') || ct.includes('text/plain')
  }
  // Audit #1 P0-2: 403 / typed 2xx denials stand alone; a 401 (Tier 2) or a 401 / redirect page denial (Tier 1) is a
  // role witness only when the same session generation provably survived it (expiry / login redirect never pass).
  // P0-1: a soft-200 candidate is a denial only once its differential witness holds (proved once per witness).
  const softMemo = new Map<LiveDynamicDenialWitness, readonly RecordedRequestExchange[] | null>()
  const softProof = (w: LiveDynamicDenialWitness): readonly RecordedRequestExchange[] | null => {
    if (!w.softCorroboration) return null
    if (!softMemo.has(w)) softMemo.set(w, provenSoftDenial(w, input, tenant))
    return softMemo.get(w) ?? null
  }
  const strictAuthz = (e: EligibleWitness, tier1: boolean): boolean => {
    if (e.w.softCorroboration) return softProof(e.w) !== null
    const s = e.w.memberExchange.status
    if (s === 403) return true
    if (tier1) return e.aliveSameGeneration
    return (s >= 200 && s < 300) || (s === 401 && e.aliveSameGeneration)
  }
  const witnessExchanges = (e: EligibleWitness): RecordedRequestExchange[] =>
    e.w.softCorroboration
      ? [...(softProof(e.w) ?? [])]
      : e.aliveSource === 'ledger' && e.w.memberAliveExchange
        ? [e.w.ownerExchange, e.w.memberExchange, e.w.memberAliveExchange]
        : [e.w.ownerExchange, e.w.memberExchange]
  const custodyOf = (w: LiveDynamicDenialWitness, actorSubject: string) => ({
    actorSubject,
    actorCustody: [...w.memberCustody],
    ...(w.attestedAuthHeaders.length > 0
      ? { attestedAuthHeaders: [...w.attestedAuthHeaders] }
      : {}),
  })
  // 1) Tier 1: server_page_gate (Next.js Server Actions or HTML/RSC page gate on exact same route)
  for (const e of eligible) {
    const { w, ownerRole, aliveId, actorSubject, selfIds } = e
    if (w.kind !== 'page_denial') continue
    if (!strictAuthz(e, true)) {
      miss('member_sibling_not_403_or_2xx')
      continue
    }
    if (w.method.toUpperCase() !== 'GET' || !samePathAndQueryStr(w.pathAndQuery, probePq)) {
      miss('page_route_not_probe_route')
      continue
    }
    if (probeReq.transport !== 'next-action' && !isPageResponse(w.ownerExchange)) {
      miss('page_owner_response_not_page')
      continue
    }
    // Route exclusivity is a witness fact, never inferred from transport shape: absent/false => no premise.
    if (w.routeExclusiveVerified !== true) {
      miss('page_route_exclusivity_unverified')
      continue
    }
    const targetSubject = [...probeToks].find(
      t =>
        t.length >= 2 &&
        !selfIds.has(t) &&
        t !== tenant &&
        t !== probeActor &&
        !probeSegs.includes(t),
    )
    return {
      unresolved: null,
      premise: {
        kind: 'server_page_gate',
        hostVerified: true,
        operationKey: probeReq.operationKey,
        requiredRole: ownerRole,
        ownerPageId: w.ownerExchange.exchangeId,
        memberDeniedPageId: w.memberExchange.exchangeId,
        memberAliveId: aliveId,
        routeExclusiveVerified: true,
        probeEffectRank,
        ...(targetSubject ? { targetSubject } : {}),
        ...custodyOf(w, actorSubject),
      },
      injectedExchanges: witnessExchanges(e),
      aliveSource: e.aliveSource,
    }
  }
  if (probeReq.transport === 'rest') {
    for (const e of eligible) {
      const { w, ownerRole, aliveId, actorSubject, selfIds } = e
      if (w.method.toUpperCase() !== 'GET') {
        miss('sibling_not_get')
        continue
      }
      if (!strictAuthz(e, false)) {
        miss('member_sibling_not_403_or_2xx')
        continue
      }
      const sib = decodeRec(w.ownerExchange),
        sc = pathSegs(w.pathAndQuery),
        eid = sc[sc.length - 1] ?? ''
      if (sib.transport !== 'rest' || !sib.isReadOperation) {
        miss('sibling_not_read_operation')
        continue
      }
      if (sib.operationKey === probeReq.operationKey) {
        miss('sibling_same_operation_as_probe')
        continue
      }
      if (
        sc.length < 2 ||
        sc.length > probeSegs.length ||
        !sc.every((s, i) => s === probeSegs[i])
      ) {
        miss('sibling_path_not_prefix')
        continue
      }
      if (
        eid.length < 2 ||
        eid.length > 128 ||
        !isConcreteIdValue(eid) ||
        eid === tenant ||
        selfIds.has(eid) ||
        eid === probeActor
      ) {
        miss('sibling_entity_id_ineligible')
        continue
      }
      if (
        collectItemIds(w.ownerExchange.responseJson ?? parseJsonBody(w.ownerExchange.responseBody))
          .size > 0
      ) {
        miss('sibling_response_lists_items')
        continue
      }
      return {
        unresolved: null,
        premise: {
          kind: 'dynamic_sibling_denial',
          hostVerified: true,
          operationKey: probeReq.operationKey,
          requiredRole: ownerRole,
          scope: 'same_owner_entity',
          ownerSibId: w.ownerExchange.exchangeId,
          memberSibId: w.memberExchange.exchangeId,
          memberAliveId: aliveId,
          sibEffectRank: 0,
          probeEffectRank,
          entityId: eid,
          ...custodyOf(w, actorSubject),
        },
        injectedExchanges: witnessExchanges(e),
        aliveSource: e.aliveSource,
      }
    }
  }
  for (const e of eligible) {
    const { w, ownerRole, aliveId, actorSubject, selfIds } = e
    if (!strictAuthz(e, false)) {
      miss('member_sibling_not_403_or_2xx')
      continue
    }
    const sib = decodeRec(w.ownerExchange)
    if (!sib.isReadOperation || sib.transport !== probeReq.transport) {
      miss('sibling_not_read_operation')
      continue
    }
    if (sib.operationKey === probeReq.operationKey) {
      miss('sibling_same_operation_as_probe')
      continue
    }
    const itemIds = collectItemIds(
      w.ownerExchange.responseJson ?? parseJsonBody(w.ownerExchange.responseBody),
    )
    if (itemIds.size === 0) {
      miss('sibling_collection_missing_probe_id')
      continue
    }
    let matchedId: string | undefined,
      routeModuleId = w.routeModuleId
    if (sib.transport === 'rest') {
      const sc = pathSegs(w.pathAndQuery),
        cand = probeSegs[sc.length] ?? ''
      if (
        sc.length === 0 ||
        probeSegs.length !== sc.length + 1 ||
        !sc.every((s, i) => s === probeSegs[i])
      ) {
        miss('sibling_path_not_prefix')
        continue
      }
      if (!itemIds.has(cand) || selfIds.has(cand) || cand === tenant || cand === probeActor) {
        miss('sibling_collection_missing_probe_id')
        continue
      }
      matchedId = cand
      if (!routeModuleId && sc.length === 1 && sc[0]!.length >= 4) routeModuleId = sc[0]!
    } else {
      matchedId = [...itemIds].find(
        id => !selfIds.has(id) && id !== tenant && id !== probeActor && probeToks.has(id),
      )
      if (!matchedId) {
        miss('sibling_collection_missing_probe_id')
        continue
      }
    }
    return {
      unresolved: null,
      premise: {
        kind: 'dynamic_sibling_denial',
        hostVerified: true,
        operationKey: probeReq.operationKey,
        requiredRole: ownerRole,
        scope: 'collection_read_gate',
        ownerSibId: w.ownerExchange.exchangeId,
        memberSibId: w.memberExchange.exchangeId,
        memberAliveId: aliveId,
        sibEffectRank: 0,
        probeEffectRank,
        entityId: matchedId,
        ...custodyOf(w, actorSubject),
        ...(routeModuleId ? { routeModuleId } : {}),
        ...(w.sharedScopeIds?.length ? { sharedScopeIds: w.sharedScopeIds } : {}),
      },
      injectedExchanges: witnessExchanges(e),
      aliveSource: e.aliveSource,
    }
  }
  // An off-prefix eligible witness never masks the deeper liveness miss of the best ancestor-prefix witness.
  const shapeMiss = shape.first ?? 'sibling_collection_missing_probe_id'
  const masked =
    shapeMiss === 'sibling_path_not_prefix' &&
    !eligible.some(e => isAncestorPrefix(pathSegs(e.w.pathAndQuery), probeSegs))
  return unresolvedOutcome((masked ? prefixMiss.reason : null) ?? shapeMiss)
}
