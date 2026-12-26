// @closed-union
/** C32-E6: plain-data dynamic RBAC premise resolver (`layer: verify`, zero `engine/`/`discovery/` imports). */
import { createHash } from 'node:crypto'
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { DynamicRolePremise } from '../../kernel/index.ts'
import {
  collectCollectionItemPrimaryIds,
  isSerialEntityId,
} from '../../kernel/support/rbac-wire-premise-kit.ts'
import { differentialSelfIdentity } from '../../kernel/support/rbac-wire-principal.ts'
import {
  responseTemplate,
  type SoftDenialUnprovenCode,
} from '../../kernel/support/rbac-wire-soft-denial.ts'
import { isReadPremiseDenial } from '../../kernel/support/rbac-wire-read-premise.ts'
import { repeatsJsonKey } from '../../kernel/support/json-leaves.ts'
import { foldOutcome } from '../../kernel/support/typed-outcome.ts'
import { canonicalAttestedAuthHeaders } from '../../kernel/support/request-credentials.ts'
import { decodeProtocolRequest, type DecodedRequest } from '../../protocol/operation-ir.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import { isConcreteIdValue } from './role-premise-coverage.ts'
import { isWireTypedEnvelopeDenial } from './live-wire-typed-denial.ts'
import { carrierOf, provenSoftDenial, type SoftProof } from './live-dynamic-soft-denial-proof.ts'
import {
  rbacPathAndQuery,
  resolveLiveReadFramingPremise,
  resolveLiveVisibilityItemCollectionPremise,
  type ReadPremiseUnresolvedReason,
} from './live-dynamic-read-premises.ts'
import { htmlPageFormTargets } from '../../kernel/support/rbac-wire-visibility-denial.ts'
import {
  norm,
  pathSegs,
  samePathAndQueryStr,
  aliveSelfIdentity,
  collectProbeTokens,
  isEmptyListing,
  isRoleDenialWitness,
  roundAliveCandidates,
  type LiveDynamicDenialWitness,
  type ResolveDynamicPremiseInput,
  type AliveRead,
  type EligibleWitness,
} from './live-dynamic-role-premises-helpers.ts'
import { attestHostVerifiedPremise } from '../../core/host-verified-premise.ts'
export type {
  DynamicDenialWitnessKind,
  LiveDynamicDenialWitness,
  ResolveDynamicPremiseInput,
} from './live-dynamic-role-premises-helpers.ts'

export type DynamicPremiseEvalHook = (
  counter: string,
  detail: {
    readonly kind: 'server_page_gate' | 'dynamic_sibling_denial'
    readonly confirmed: boolean
    readonly rejectedBy: string | null
  },
) => void

export interface DynamicPremiseResolution {
  readonly premise: DynamicRolePremise
  readonly injectedExchanges: readonly RecordedRequestExchange[]
  /**
   * Where `memberAliveId` came from: the ledger witness's own post-denial read, (C52) the probe persona's
   * custody-anchored read inside the proof round (recorded after every injected witness, so after the denial), or
   * `none` for a read probe's `same_handler_read_framing` premise (its post-probe re-denial replaces liveness).
   */
  readonly aliveSource: 'ledger' | 'round' | 'none'
}

/**
 * First structural check a live dynamic premise failed, ordered by how far the best witness got (raw host fact for
 * rejection hints; never a verdict input). Witness-level codes come from the witness that progressed furthest;
 * shape-level codes (`sibling_*` / `page_*`) name the first sibling check that failed across eligible witnesses.
 */
export type DynamicPremiseUnresolvedReason =
  | Exclude<ReadPremiseUnresolvedReason, 'read_premise_probe_not_read'>
  | SoftDenialUnprovenCode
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
  | 'collection_gate_probe_not_delete'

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

/** Secret-free SHA-256 fingerprint of a persona's session or principal identity. */
export function personaCredentialFingerprint(p: ResolvedPersona): string {
  const material =
    p.session?.value?.trim() || `${p.id || p.handle}\u0000${p.loginConfig?.email ?? ''}`
  return createHash('sha256').update(material).digest('hex').slice(0, 32)
}

/**
 * C10V13-P1-4: the ledger's member denial leg, the kernel read-premise contract (`isReadPremiseDenial`): a wire 403, or
 * a REST 400 / 422 whose raw body (no repeated JSON key) the typed fold reads `forbidden`. A plain 400 never passes.
 * Gen10-W2: a `2xx` GraphQL / tRPC typed-envelope `forbidden` ({@link isWireTypedEnvelopeDenial}, the sealed leg the
 * kernel re-checks) over the complete raw body; a broker-cut body or one only kept pre-parsed fails closed.
 */
export function isWireAuthzDenial(
  ex: Pick<RecordedRequestExchange, 'status' | 'responseHeaders'> & {
    responseBody?: string | null
  },
  decodedRequest: DecodedRequest,
): boolean {
  const body = ex.responseBody
  if (typeof body === 'string' && repeatsJsonKey(body)) return false
  if (ex.status >= 200 && ex.status < 300) return isWireTypedEnvelopeDenial(ex, decodedRequest)
  const res = { status: ex.status, responseHeaders: ex.responseHeaders }
  return isReadPremiseDenial(typeof body === 'string' ? { ...res, responseBody: body } : res, {
    decodedRequest,
  })
}

/** `sib` is an ancestor-or-self path prefix of `probe` (the REST sibling tiers' shared structural precondition). */
const isAncestorPrefix = (sib: readonly string[], probe: readonly string[]): boolean =>
  sib.length > 0 && sib.length <= probe.length && sib.every((s, i) => s === probe[i])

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

/** C49 Move 1: canonical broker-attested custody header names (kernel predicate; shaping / volatile names dropped). */
export const attestedAuthHeaderNames = (
  raw: readonly unknown[] | null | undefined,
): readonly string[] => canonicalAttestedAuthHeaders(raw)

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

/**
 * A recorded exchange the live ledger would index as an authz denial (its `forbidden` member leg): a wire 403, or an
 * {@link isWireAuthzDenial} of the exchange's own decoded operation.
 */
export const isRecordedAuthzDenial = (ex: RecordedRequestExchange): boolean =>
  ex.status === 403 || isWireAuthzDenial(ex, decodeRec(ex))

/**
 * The ledger witnesses whose owner AND member exchanges precede the probe in host fact-log order (the order the kernel
 * transcript is merged by, so `denial_witness_not_before_probe` never sees them): a post-probe re-witness (parallel
 * traffic on the sibling route) never shadows a valid pre-probe one. An unsequenced probe keeps every witness (the
 * transcript merge then fails closed on it); an unsequenced witness exchange never passes a sequenced probe.
 */
export function witnessesBeforeProbe(
  witnesses: readonly LiveDynamicDenialWitness[],
  probeExchangeId: string,
  factLogSeqOf: (exchangeId: string) => number | null,
): readonly LiveDynamicDenialWitness[] {
  const probeSeq = factLogSeqOf(probeExchangeId)
  if (probeSeq === null) return witnesses
  const before = (ex: RecordedRequestExchange): boolean => {
    const seq = factLogSeqOf(ex.exchangeId)
    return seq !== null && seq < probeSeq
  }
  return witnesses.filter(w => before(w.ownerExchange) && before(w.memberExchange))
}

/** The kernel effect rank of a write probe's method: `2` for a durable `DELETE`, else `1` (reads settle on read premises). */
export const probeEffectRankOf = (method: string): 1 | 2 =>
  method.toUpperCase() === 'DELETE' ? 2 : 1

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
  if (!tenant) return unresolvedOutcome('missing_probe_tenant')
  if (!probe.actorPersona) return unresolvedOutcome('missing_probe_actor')
  if (!witnesses?.length) return unresolvedOutcome('no_denial_witnesses')
  // C62-W2-H3: a READ probe settles only on a read premise (same-handler framing). The C68-W2-K2 parent-entity read
  // gate is retired (R3-05 live clean-twin FP_P0: a parent-route 403 never proves a child-route role guard).
  // DJ-VIS S1: else the visibility parity premise (item 404 / 403 vs owner, filtered list, full-record `?ids=R` read).
  if (probeReq.isReadOperation) {
    const read = resolveLiveReadFramingPremise(input)
    const vis = read.premise === null ? resolveLiveVisibilityItemCollectionPremise(input) : read
    if (vis.premise !== null) {
      const { premise, injectedExchanges, aliveSource } = vis
      return { premise, injectedExchanges, aliveSource, unresolved: null }
    }
    const deeper =
      vis.unresolved !== 'read_premise_probe_not_read' &&
      vis.unresolved !== 'visibility_no_not_found_witness'
    const why = deeper ? vis.unresolved : (read.unresolved ?? vis.unresolved)
    return unresolvedOutcome(
      why === 'read_premise_probe_not_read' ? 'read_premise_no_same_handler_denial' : why,
    )
  }
  const probeOrigin = normalizeOrigin(probe.origin),
    probeActor = norm(probe.actorPersona)
  const probeEffectRank = probeEffectRankOf(probe.method)
  const probePq = rbacPathAndQuery(probe)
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
  // Deepest liveness miss of an ancestor-prefix witness: one post-denial active-session read from eligibility.
  const prefixMiss = { depth: -1, reason: null as DynamicPremiseUnresolvedReason | null }
  const livenessMiss = (w: LiveDynamicDenialWitness, depth: 3 | 4): [] => {
    const reason = depth === 3 ? 'missing_member_active_exchange' : 'missing_actor_subject'
    if (depth > prefixMiss.depth && isAncestorPrefix(pathSegs(w.pathAndQuery), probeSegs))
      Object.assign(prefixMiss, { depth, reason })
    return failAt(depth, reason)
  }
  const roundAlive = roundAliveCandidates(input, probeOrigin, probeActor, tenant)
  // DJ-VIS S1: a `visibility_not_found` (GET 404) witness never binds a write-probe tier.
  const roleWitnesses = witnesses.filter(isRoleDenialWitness)
  if (roleWitnesses.length === 0) return unresolvedOutcome('no_denial_witnesses')
  const eligible = roleWitnesses.flatMap((w): EligibleWitness[] => {
    if (normalizeOrigin(w.origin) !== probeOrigin || norm(w.tenant) !== tenant)
      return failAt(0, 'no_witness_for_probe_origin_tenant')
    if (norm(w.memberExchange.persona) !== probeActor)
      return failAt(1, 'no_witness_for_probe_persona')
    const ownerInfo = roleOf(w.ownerExchange.persona)
    if (!ownerInfo?.role || ownerInfo.roleRank <= probeRank || norm(ownerInfo.tenant) !== tenant)
      return failAt(2, 'owner_does_not_outrank_probe')
    // The kernel's `memberAlive` is an id-free self read: an id-bearing ledger read (an unrelated object path) yields to
    // the round's id-free identity reads instead of binding that object's id as the actor's subject.
    const ledgerAlive =
      w.memberAliveExchange && !pathSegs(w.memberAliveExchange.pathAndQuery).some(isConcreteIdValue)
        ? w.memberAliveExchange
        : null
    // C52: the ledger only pairs a member read AFTER the denial (a run's `/me` read usually precedes it). The probe
    // persona's custody-anchored id-free read inside the proof round is recorded after every injected witness, so the
    // untouched kernel re-validates it as the post-denial `memberAlive`; its session generation is unknown, so a 401
    // witness never bridges through it (`aliveSameGeneration: false`). A denial the round itself carries is not
    // "every injected witness": only a read strictly after it can be the kernel's post-denial `memberAlive`.
    const memInRound = input.allExchanges.find(e => e.exchangeId === w.memberExchange.exchangeId)
    const postDenial = memInRound
      ? roundAlive.filter(
          r => r.seq !== null && memInRound.seq !== undefined && r.seq > memInRound.seq,
        )
      : roundAlive
    const candidates = [
      ...(ledgerAlive
        ? [{ exchangeId: ledgerAlive.exchangeId, read: ledgerAlive, ledger: true }]
        : []),
      ...postDenial.map(r => ({ exchangeId: r.exchangeId, read: r.read, ledger: false })),
    ]
    // An identity self read (one record) is preferred over a collection listing as the liveness read: a listing's
    // many records rarely anchor the actor alone. Order within each group is unchanged (ledger first, then round order).
    const lists = (r: AliveRead): boolean =>
      collectCollectionItemPrimaryIds(carrierOf(r.responseJson, r.responseBody).json).size > 0
    for (const c of [
      ...candidates.filter(c => !lists(c.read)),
      ...candidates.filter(c => lists(c.read)),
    ]) {
      const self = aliveSelfIdentity(c.read, w.memberCustody, input.allExchanges, tenant)
      if (!self) continue
      return [
        {
          w,
          ownerRole: ownerInfo.role,
          aliveId: c.exchangeId,
          aliveSource: c.ledger ? 'ledger' : 'round',
          aliveSameGeneration: c.ledger ? w.aliveSameGeneration : false,
          actorSubject: self.actorSubject,
          selfIds: self.selfIds,
        },
      ]
    }
    return livenessMiss(w, candidates.length > 0 ? 4 : 3)
  })
  if (eligible.length === 0) return unresolvedOutcome(furthest.reason)
  // C68-W2-K2 (h3): a hard wire 403 leads soft / 401 / 2xx denials, then the freshest window (stale never shadows).
  // A typed `2xx` envelope denial (GraphQL / tRPC) is as hard as a wire 403: the kernel's sealed leg admits both.
  const typedDenied = (ex: RecordedRequestExchange): boolean =>
    isWireTypedEnvelopeDenial(ex, decodeRec(ex))
  const hard = (w: LiveDynamicDenialWitness) =>
    +(!w.softCorroboration && (w.memberExchange.status === 403 || typedDenied(w.memberExchange)))
  const windowOpen = (w: LiveDynamicDenialWitness): number =>
    Math.min(w.ownerExchange.timestampMs, w.memberExchange.timestampMs)
  eligible.sort((a, b) => hard(b.w) - hard(a.w) || windowOpen(b.w) - windowOpen(a.w))
  // DEEPEST sibling-shape check any eligible witness reached (diagnostic only): `depth` is the check's position in its
  // tier, so a later-stage miss (e.g. the probe's own record as the sibling entity) is never hidden behind an earlier
  // witness's first-check miss; ties keep the first. Hand-off misses (a page witness off the probe route, a listing
  // sibling the same-entity tier skips) sit at depth 0 and yield to the next tier's more specific miss. The probe's own
  // parent listing that only lacks the probe's id is the deepest miss (8): one fresh owner listing from a premise, so it
  // is never hidden behind the entity tier's id miss (7), which the same listing also hits on its route word.
  const shape: { first: DynamicPremiseUnresolvedReason | null; depth: number } = {
    first: null,
    depth: -1,
  }
  const miss = (reason: DynamicPremiseUnresolvedReason, depth: number): void => {
    if (depth > shape.depth) Object.assign(shape, { first: reason, depth })
  }
  // DJ-VIS S1: the owner page's one `<form>` posts to the probe (the kernel re-derives the full form binding).
  const pageFormTargetsProbe = (w: LiveDynamicDenialWitness): boolean => {
    const body = w.ownerExchange.responseBody
    if (probeReq.transport !== 'rest' || typeof body !== 'string') return false
    try {
      const page = new URL(w.pathAndQuery, w.origin).href
      return htmlPageFormTargets(body, page, probe.method, new URL(probePq, probe.origin).href)
    } catch {
      return false
    }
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
  const softMemo = new Map<LiveDynamicDenialWitness, SoftProof>()
  const softProof = (w: LiveDynamicDenialWitness): SoftProof => {
    const hit = softMemo.get(w) ?? provenSoftDenial(w, input)
    softMemo.set(w, hit)
    return hit
  }
  // A failed soft-200 proof names the kernel's own unproven code (two refusals on different operations, ...).
  const authzMiss = (e: EligibleWitness): DynamicPremiseUnresolvedReason => {
    const soft = e.w.softCorroboration ? softProof(e.w) : null
    return soft && !soft.ok ? soft.code : 'member_sibling_not_403_or_2xx'
  }
  const strictAuthz = (e: EligibleWitness, tier1: boolean): boolean => {
    if (e.w.softCorroboration) return softProof(e.w).ok
    // A wire 403, or a 4xx the kernel's own fold reads `forbidden` (a REST 400 / 422 structured denial code).
    const s = e.w.memberExchange.status
    if (s === 403 || (s >= 400 && foldOutcome(e.w.memberExchange).kind === 'forbidden')) return true
    if (typedDenied(e.w.memberExchange)) return true
    if (tier1) return e.aliveSameGeneration
    return (s >= 200 && s < 300) || (s === 401 && e.aliveSameGeneration)
  }
  const witnessExchanges = (e: EligibleWitness): RecordedRequestExchange[] => {
    const soft = e.w.softCorroboration ? softProof(e.w) : null
    return soft
      ? soft.ok
        ? [...soft.exchanges]
        : []
      : e.aliveSource === 'ledger' && e.w.memberAliveExchange
        ? [e.w.ownerExchange, e.w.memberExchange, e.w.memberAliveExchange]
        : [e.w.ownerExchange, e.w.memberExchange]
  }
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
      miss(authzMiss(e), 2)
      continue
    }
    if (
      w.method.toUpperCase() !== 'GET' ||
      !(samePathAndQueryStr(w.pathAndQuery, probePq) || pageFormTargetsProbe(w))
    ) {
      miss('page_route_not_probe_route', 0)
      continue
    }
    if (probeReq.transport !== 'next-action' && !isPageResponse(w.ownerExchange)) {
      miss('page_owner_response_not_page', 0)
      continue
    }
    // Route exclusivity is a witness fact, never inferred from transport shape: absent/false => no premise.
    if (w.routeExclusiveVerified !== true) {
      miss('page_route_exclusivity_unverified', 0)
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
        hostVerified: attestHostVerifiedPremise('server_page_gate'),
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
      const sc = pathSegs(w.pathAndQuery),
        eid = sc[sc.length - 1] ?? '',
        method = w.method.toUpperCase(),
        write = method !== 'GET'
      // C62-W1-K3 write-ancestor tier: a denied WRITE on E itself licenses only a rank-2 DELETE of ONE literal facet
      // directly below E (`/E/<facet>`); a deeper item / id facet is its own resource with its own ACL.
      const facet = probeSegs[sc.length] ?? ''
      if (
        write &&
        (probeEffectRank !== 2 ||
          probeSegs.length !== sc.length + 1 ||
          isConcreteIdValue(facet) ||
          probeSegs.indexOf(eid) !== sc.length - 1)
      ) {
        miss('sibling_not_get', 1)
        continue
      }
      if (!strictAuthz(e, false)) {
        miss(authzMiss(e), 2)
        continue
      }
      const sib = decodeRec(w.ownerExchange)
      if (sib.transport !== 'rest' || sib.isReadOperation === write) {
        miss('sibling_not_read_operation', 3)
        continue
      }
      if (sib.operationKey === probeReq.operationKey) {
        miss('sibling_same_operation_as_probe', 4)
        continue
      }
      if (
        sc.length < 2 ||
        sc.length > probeSegs.length ||
        !sc.every((s, i) => s === probeSegs[i])
      ) {
        miss('sibling_path_not_prefix', 5)
        continue
      }
      if (
        !isSerialEntityId(eid) ||
        !isConcreteIdValue(eid) ||
        eid === tenant ||
        selfIds.has(eid) ||
        eid === probeActor
      ) {
        miss('sibling_entity_id_ineligible', 7)
        continue
      }
      const ownerJson = carrierOf(w.ownerExchange.responseJson, w.ownerExchange.responseBody).json
      if (collectCollectionItemPrimaryIds(ownerJson).size > 0) {
        miss('sibling_response_lists_items', 0)
        continue
      }
      return {
        unresolved: null,
        premise: {
          kind: 'dynamic_sibling_denial',
          hostVerified: attestHostVerifiedPremise('dynamic_sibling_denial'),
          operationKey: probeReq.operationKey,
          requiredRole: ownerRole,
          scope: 'same_owner_entity',
          ownerSibId: w.ownerExchange.exchangeId,
          memberSibId: w.memberExchange.exchangeId,
          memberAliveId: aliveId,
          sibEffectRank: write ? (method === 'DELETE' ? 2 : 1) : 0,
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
    // R3-05 D1 (kernel parity): a denied ID-free listing gates only a rank-2 durable delete, never a rank-1 write.
    if (probeEffectRank !== 2) {
      miss('collection_gate_probe_not_delete', 0)
      continue
    }
    if (!strictAuthz(e, false)) {
      miss(authzMiss(e), 2)
      continue
    }
    const sib = decodeRec(w.ownerExchange)
    if (!sib.isReadOperation || sib.transport !== probeReq.transport) {
      miss('sibling_not_read_operation', 3)
      continue
    }
    if (sib.operationKey === probeReq.operationKey) {
      miss('sibling_same_operation_as_probe', 4)
      continue
    }
    const listing = carrierOf(w.ownerExchange.responseJson, w.ownerExchange.responseBody).json
    const itemIds = collectCollectionItemPrimaryIds(listing)
    if (itemIds.size === 0) {
      const parent = pathSegs(w.pathAndQuery)
      const emptyParentListing =
        sib.transport === 'rest' &&
        probeSegs.length === parent.length + 1 &&
        isAncestorPrefix(parent, probeSegs) &&
        !isConcreteIdValue(parent.at(-1) ?? '') &&
        isEmptyListing(listing)
      miss('sibling_collection_missing_probe_id', emptyParentListing ? 8 : 5)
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
        miss('sibling_path_not_prefix', 5)
        continue
      }
      if (!itemIds.has(cand) || selfIds.has(cand) || cand === tenant || cand === probeActor) {
        // A listed id that is the actor's own (or the tenant's) is no stale listing: no refresh can bind it.
        miss('sibling_collection_missing_probe_id', itemIds.has(cand) ? 6 : 8)
        continue
      }
      matchedId = cand
      if (!routeModuleId && sc.length === 1 && sc[0]!.length >= 4) routeModuleId = sc[0]!
    } else {
      matchedId = [...itemIds].find(
        id => !selfIds.has(id) && id !== tenant && id !== probeActor && probeToks.has(id),
      )
      if (!matchedId) {
        miss('sibling_collection_missing_probe_id', 6)
        continue
      }
    }
    return {
      unresolved: null,
      premise: {
        kind: 'dynamic_sibling_denial',
        hostVerified: attestHostVerifiedPremise('dynamic_sibling_denial'),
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
