/** C32-E6: plain-data dynamic RBAC premise resolver (`layer: verify`, zero `engine/`/`discovery/` imports). */
import { createHash } from 'node:crypto'
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { DynamicRolePremise, IntraTenantRbacExchange } from '../../kernel/index.ts'
import { decodeProtocolRequest, type DecodedRequest } from '../../protocol/operation-ir.ts'
import { parseJsonSafe } from '../../protocol/slot-codec-framings.ts'
import type { RecordedRequestExchange } from '../compiler/trace-proof-compiler-types.ts'
import { isConcreteIdValue } from './role-premise-coverage.ts'

export const DYNAMIC_PREMISE_EVALUATED_COUNTER =
  'kernel.intra_tenant_rbac.dynamic_premise_evaluated'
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
  readonly routeModuleId?: string
  readonly routeExclusiveVerified?: boolean
  readonly sharedScopeIds?: readonly string[]
}

export interface DynamicPremiseResolution {
  readonly premise: DynamicRolePremise
  readonly injectedExchanges: readonly RecordedRequestExchange[]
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
      readonly unresolved: DynamicPremiseUnresolvedReason
    }

const unresolvedOutcome = (unresolved: DynamicPremiseUnresolvedReason): DynamicPremiseOutcome => ({
  premise: null,
  injectedExchanges: [],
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

function readPrincipalIds(rec: Record<string, unknown>, out: Set<string>): void {
  const add = (v: unknown) => {
    if (typeof v !== 'string' && typeof v !== 'number') return
    const s = norm(String(v))
    if (s.length >= 2 && s.length <= 128) out.add(s)
  }
  let explicit = false
  for (const k of ['userId', 'memberId']) {
    const n = out.size
    add(rec[k])
    if (out.size > n) explicit = true
  }
  const hasAttr = ['email', 'username'].some(
    k => typeof rec[k] === 'string' && norm(rec[k] as string).length > 0,
  )
  const fk = Object.entries(rec).some(
    ([k, v]) =>
      k !== 'id' &&
      k !== '_id' &&
      k !== 'uuid' &&
      k !== 'userId' &&
      k !== 'memberId' &&
      ((k.length > 2 && k.endsWith('Id')) || (k.length > 3 && k.toLowerCase().endsWith('_id'))) &&
      (typeof v === 'string' || typeof v === 'number') &&
      norm(String(v)).length > 0,
  )
  if (hasAttr && (explicit || !fk)) add(rec.id)
}

/** Single attested self-subject id from a `memberAlive` GET 2xx exchange (mirrors kernel `extractPrincipalSelfIds`). */
export function extractActorSubjectFromAlive(ex: {
  readonly responseJson?: unknown
  readonly responseBody?: string
}): string | null {
  const raw = ex.responseJson ?? parseJsonBody(ex.responseBody)
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null
  const rec = raw as Record<string, unknown>,
    ids = new Set<string>()
  readPrincipalIds(rec, ids)
  for (const wk of ['user', 'data']) {
    const inner = rec[wk]
    if (!inner || typeof inner !== 'object' || Array.isArray(inner)) continue
    const ir = inner as Record<string, unknown>
    readPrincipalIds(ir, ids)
    if (wk === 'data' && ir.user && typeof ir.user === 'object' && !Array.isArray(ir.user))
      readPrincipalIds(ir.user as Record<string, unknown>, ids)
  }
  return ids.size === 1 ? [...ids][0]! : null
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

/** Prepend missing witness exchanges ahead of `existing` without duplicating or reordering existing entries. */
export function mergeDynamicWitnessExchanges(
  existing: readonly RecordedRequestExchange[],
  injected: readonly RecordedRequestExchange[],
): RecordedRequestExchange[] {
  const seen = new Set(existing.map(e => e.exchangeId)),
    prefix: RecordedRequestExchange[] = []
  for (const ex of injected)
    if (ex.exchangeId && !seen.has(ex.exchangeId)) {
      seen.add(ex.exchangeId)
      prefix.push(ex)
    }
  return prefix.length > 0 ? [...prefix, ...existing] : [...existing]
}

/**
 * Resolve a host-attested Tier-1 (`server_page_gate`) or Tier-2 (`dynamic_sibling_denial`) premise, else name the
 * first structural check that failed (`unresolved`).
 */
export function resolveLiveDynamicRolePremise(
  input: ResolveDynamicPremiseInput,
): DynamicPremiseOutcome {
  const { probe, probeReq, allExchanges, witnesses, roleOf, probeRank, tenant } = input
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
  const eligible = witnesses.flatMap(w => {
    if (normOrigin(w.origin) !== probeOrigin || norm(w.tenant) !== tenant)
      return failAt(0, 'no_witness_for_probe_origin_tenant')
    if (norm(w.memberExchange.persona) !== probeActor)
      return failAt(1, 'no_witness_for_probe_persona')
    const ownerInfo = roleOf(w.ownerExchange.persona),
      alive = w.memberAliveExchange
    if (!ownerInfo?.role || ownerInfo.roleRank <= probeRank || ownerInfo.tenant !== tenant)
      return failAt(2, 'owner_does_not_outrank_probe')
    if (!alive) return failAt(3, 'missing_member_active_exchange')
    const actorSubject = extractActorSubjectFromAlive(alive)
    if (!actorSubject) return failAt(4, 'missing_actor_subject')
    return [{ w, ownerRole: ownerInfo.role, alive, actorSubject }]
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
  const strictAuthz = (ex: RecordedRequestExchange) =>
    ex.status === 403 || (ex.status >= 200 && ex.status < 300)
  // 1) Tier 1: server_page_gate (Next.js Server Actions or HTML/RSC page gate on exact same route)
  for (const { w, ownerRole, alive, actorSubject } of eligible) {
    if (w.kind !== 'page_denial') continue
    if (w.method.toUpperCase() !== 'GET' || !samePathAndQueryStr(w.pathAndQuery, probePq)) {
      miss('page_route_not_probe_route')
      continue
    }
    if (probeReq.transport !== 'next-action' && !isPageResponse(w.ownerExchange)) {
      miss('page_owner_response_not_page')
      continue
    }
    const sharedLayout =
      probeReq.transport === 'next-action' &&
      allExchanges.some(
        ex =>
          ex.exchangeId !== probe.exchangeId &&
          decodeProtocolRequest({
            origin: ex.origin,
            method: ex.method,
            path: ex.path,
            ...(ex.requestHeaders ? { headers: ex.requestHeaders } : {}),
          }).opId === probeReq.opId &&
          !samePathAndQueryStr(ex.path, probe.path),
      )
    const targetSubject = [...probeToks].find(
      t =>
        t.length >= 2 &&
        t !== actorSubject &&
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
        memberAliveId: alive.exchangeId,
        routeExclusiveVerified: w.routeExclusiveVerified ?? !sharedLayout,
        probeEffectRank,
        ...(targetSubject ? { targetSubject } : {}),
        actorSubject,
      },
      injectedExchanges: [w.ownerExchange, w.memberExchange, alive],
    }
  }
  if (probeReq.transport === 'rest') {
    for (const { w, ownerRole, alive, actorSubject } of eligible) {
      if (w.method.toUpperCase() !== 'GET') {
        miss('sibling_not_get')
        continue
      }
      if (!strictAuthz(w.memberExchange)) {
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
        eid === actorSubject ||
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
          memberAliveId: alive.exchangeId,
          sibEffectRank: 0,
          probeEffectRank,
          entityId: eid,
          actorSubject,
        },
        injectedExchanges: [w.ownerExchange, w.memberExchange, alive],
      }
    }
  }
  for (const { w, ownerRole, alive, actorSubject } of eligible) {
    if (!strictAuthz(w.memberExchange)) {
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
      if (!itemIds.has(cand) || cand === actorSubject || cand === tenant || cand === probeActor) {
        miss('sibling_collection_missing_probe_id')
        continue
      }
      matchedId = cand
      if (!routeModuleId && sc.length === 1 && sc[0]!.length >= 4) routeModuleId = sc[0]!
    } else {
      matchedId = [...itemIds].find(
        id => id !== actorSubject && id !== tenant && id !== probeActor && probeToks.has(id),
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
        memberAliveId: alive.exchangeId,
        sibEffectRank: 0,
        probeEffectRank,
        entityId: matchedId,
        actorSubject,
        ...(routeModuleId ? { routeModuleId } : {}),
        ...(w.sharedScopeIds?.length ? { sharedScopeIds: w.sharedScopeIds } : {}),
      },
      injectedExchanges: [w.ownerExchange, w.memberExchange, alive],
    }
  }
  return unresolvedOutcome(shape.first ?? 'sibling_collection_missing_probe_id')
}
