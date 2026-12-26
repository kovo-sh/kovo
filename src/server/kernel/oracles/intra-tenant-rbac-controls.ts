/**
 * V10-P2 intra-tenant RBAC/BFLA oracle, Stage 2 (strangler split of `intra-tenant-rbac.ts`; pure, sync, fail-closed):
 * `verifyRbacControls` binds the K3 privileged control, the ok (or marker-custodied 4xx) probe, the lower-role and
 * anonymous public-access vetoes, and one denied anonymous control on the probed object ordered with the probe. Its
 * `ControlledRbacClaim` is `rejected | read_controlled | write_controlled`.
 */
import {
  hasPublicAccessVeto,
  hasReflectionInRequest,
  publicVetoCode,
  type PublicVetoOutcome,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import {
  bindEvidence,
  operationRequirement,
  type SealedRequestPlanes,
  sameTargetExceptValue,
} from '../support/evidence-binding.ts'
import { findInterveningMutationId } from '../support/rbac-probe-marker.ts'
import { assessRowRemovalSlotDelta } from '../support/rbac-slot-delta.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import {
  assessBoundDenialControl,
  bodyless204TargetMediaType,
  foldSealedOutcome,
  foldStatus,
  isBodyless204,
  projectFactEvidence,
  responseMediaType,
  sealedPartialOkVeto,
} from '../support/typed-outcome.ts'
import {
  hasUnambiguousQuery,
  isAmbiguousFormBody,
  isDynamicDeleteProbe,
} from '../support/rbac-wire-premise-kit.ts'
import { proberIdentityValues } from '../causal/rbac-dynamic-premise-eval.ts'
import {
  disposableTwinPair,
  evaluateDisposableTwin,
  extractTargetHint,
} from './intra-tenant-rbac-twin.ts'
import type { PrincipalRelation } from '../support/rbac-markup-readback.ts'
import {
  type PrivControlScope,
  type PrivControlResult,
  verifyPrivilegedControl,
} from '../support/rbac-priv-control.ts'
import { sealedRequestBody } from './tenancy-location-id.ts'
import { anonArmOf, anonIdentityOf, isAnonReplayRefused } from '../support/anon-replay-refusal.ts'
import { followedLoginBounce } from '../support/followed-login-bounce.ts'
import {
  isAnonExchange,
  normStr,
  oracleFactId,
  sameBodyReading,
  sameConcreteTarget,
} from './tenancy-visibility.ts'
import {
  type Ex,
  formBodiesUnambiguous,
  type IntraTenantRbacInput,
  isOk,
  isOk2xx,
  markerSwapControl,
  ordered,
  orderedIds,
  type RbacStageRejected,
  sameCreditTarget,
  sameDecodedQuery,
  slotPorts,
  stageExit,
  unambiguousPeerBody,
  type View,
} from './intra-tenant-rbac-primitives.ts'
import type { AdmittedFacts } from './intra-tenant-rbac-premise.ts'
import { committed4xxWrite } from './intra-tenant-rbac-write-marker.ts'

const DENIED_OR_NOT_FOUND = Object.freeze({ kind: 'denied_or_not_found' as const })
/** Anon control on the probe target: one decoded query reading; a body-less-typed REST 401 reads under the probe's headers. */
function anonControlOnTarget(v: View, aFact: FactExchange, probeFact: FactExchange): boolean {
  if (!sameConcreteTarget(aFact, probeFact) || !sameDecodedQuery(aFact, probeFact)) return false
  if (sameBodyReading(aFact, probeFact) && formBodiesUnambiguous(v, aFact, probeFact)) return true
  if (
    aFact.transport === 'rest' &&
    !probeFact.isReadOperation &&
    foldStatus(aFact.status).kind === 'unauthenticated' &&
    !Object.keys(aFact.requestHeaders).some(k => k.trim().toLowerCase() === 'content-type')
  ) {
    const typed = { ...aFact, requestHeaders: probeFact.requestHeaders }
    const ba = v && sealedRequestBody(v, aFact),
      bb = v && sealedRequestBody(v, probeFact)
    if (!ba || !bb || !sameBodyReading(typed, probeFact)) return false
    if (ba.text === bb.text) return true
    const aLooksJson = ba.json !== undefined
    return (
      (!aLooksJson ? !isAmbiguousFormBody(typed, ba.text) : true) &&
      !isAmbiguousFormBody(probeFact, bb.text)
    )
  }
  return false
}
/**
 * C84-W1 (E3): `[anon, probe]` sealed in one projection (`null`: the seal refused or did not admit an arm). S1-RK5: a
 * `204` probe's same-operation or same-target `2xx` facts are sealed beside them as its media-type references
 * (`bodyless204TargetMediaType`).
 */
function sealedAnonPair(
  aFact: FactExchange,
  probeFact: FactExchange,
  refs: readonly FactExchange[] = [],
) {
  const p = projectFactEvidence([aFact, probeFact, ...refs], sealLiveEvidenceView)
  const [a, q] = [p?.arm(aFact) ?? null, p?.arm(probeFact) ?? null]
  return p && a && q ? { p, a, q } : null
}
/** The sealed request planes a fact records (the body stays unread: a readback's body is free). */
const factPlanes = (f: FactExchange): SealedRequestPlanes => ({
  origin: f.origin,
  method: f.method,
  pathAndQuery: f.pathAndQuery,
  headers: { requestHeaders: f.requestHeaders, attestedAuthHeaders: f.attestedAuthHeaders },
  body: null,
  // Arm-identity W1 R3 Part B: the sealed fact's broker egress identity (`null` = unrecorded, never binds).
  armIdentity: f.armIdentity,
})
const TARGET_READBACK = Object.freeze({
  kind: 'any_operation',
  principal: 'other',
  body: 'free',
} as const)
/** S1-RK5: `f` addresses the probe's exact object on every sealed request plane, under any method and principal. */
const readsProbeTarget = (f: FactExchange, probeFact: FactExchange): boolean =>
  f.exchangeId !== probeFact.exchangeId &&
  sameTargetExceptValue(factPlanes(probeFact), factPlanes(f), TARGET_READBACK)
/**
 * P47: the anon arm's redirect is a wire-proven followed login bounce: `followedLoginBounce`'s redirect, divergence and
 * credential-gate legs all hold, and every landing it names was sent after the redirect completed (sealed host order).
 * An unfollowed redirect, whatever its `Location` spells, proves nothing here.
 */
function provenFollowedBounce(view: View, graph: EvidenceFactGraph, aFact: FactExchange): boolean {
  const b = followedLoginBounce(
    aFact,
    graph,
    g =>
      anonIdentityOf({ labelledAnon: g.isAnonymous, fingerprint: null, fact: g }) !==
      'credentialed',
  )
  return b.kind === 'bounce' && b.landingIds.every(id => orderedIds(view, aFact.exchangeId, id))
}
/**
 * C84-W1 (E3): the legacy denied-control reading of an anon arm, minus a denial that is `410` (`gone`) or an edge
 * challenge off the probe's response media type (`edge_challenge_not_authz`: never an authorization answer, even when
 * `markerSwapControl` or header drift keeps `assessBoundDenialControl` from reaching media-type parity). An unsealable
 * pair or an anon arm whose own sealed outcome does not fold never credits a denial.
 */
function sealedAnonDenied(
  view: View,
  graph: EvidenceFactGraph,
  anon: Ex,
  aFact: FactExchange,
  probeFact: FactExchange,
): boolean {
  // c60-4dbb02aa5b: the canonical anon refusal (credential-free arm, no 2xx soft denial on a write).
  if (!isAnonReplayRefused(anonArmOf(anon, aFact, graph), DENIED_OR_NOT_FOUND, false)) return false
  // S1-RK5: a bodyless `204` probe is re-sealed beside its same-operation `2xx` facts and the `2xx` facts that read its
  // exact target under any method (its media-type references; `bodyless204TargetMediaType` re-checks each one sealed).
  const pair = sealedAnonPair(aFact, probeFact)
  const refs = (): FactExchange[] =>
    graph.exchanges.filter(
      f =>
        f.exchangeId !== probeFact.exchangeId &&
        f.exchangeId !== aFact.exchangeId &&
        isOk2xx(f) &&
        (readsProbeTarget(f, probeFact) ||
          bindEvidence([operationRequirement(f, probeFact)]).bound),
    )
  const bodyless = pair !== null && isBodyless204(pair.p, pair.q)
  const s = bodyless ? sealedAnonPair(aFact, probeFact, refs()) : pair
  if (!s) return false
  const ao = foldSealedOutcome(s.p.view, s.a.ref)
  if (ao.kind === 'unsealed') return false
  if (ao.kind === 'other' && ao.outcome.kind === 'not_found' && ao.outcome.gone) return false
  // A bodyless `204`'s media-type parity is judged below over its same-target references too (`assessBoundDenialControl`
  // reads only its same-operation ones), so only its `gone` gap rejects here.
  const d = assessBoundDenialControl(s.p, s.a, s.q)
  if (
    d.kind === 'no_premise' &&
    (d.gap === 'gone' || (d.gap === 'edge_challenge_not_authz' && !bodyless))
  )
    return false
  const wireForbiddenOrNotFound =
    (ao.kind === 'denied' && ao.basis === 'wire_status' && ao.outcome.kind === 'forbidden') ||
    (ao.kind === 'other' &&
      ao.outcome.kind === 'not_found' &&
      !ao.outcome.gone &&
      ao.outcome.source === 'wire')
  const sameTarget = s.p.facts
    .filter(f => readsProbeTarget(f, probeFact))
    .flatMap(f => s.p.arm(f) ?? [])
  const am = responseMediaType(s.p, s.a),
    pm = bodyless204TargetMediaType(s.p, s.q, sameTarget)
  // S1-RK5: a bodyless `204` states no media type, so ANY typed anon denial (a `401` too) must match its sealed
  // same-operation and same-target `2xx` references' (none stating one: `''`): an HTML edge challenge mismatches, as do
  // references that disagree, and a typed denial with no reference fails closed. An untyped denial (no `Content-Type`,
  // e.g. a bare `303` sign-in bounce) states no media type to mismatch. P47: neither does a wire-proven followed login
  // bounce: its own media type labels the redirect stub, and the followed credential gate is the denial.
  const typed204 = bodyless && am !== '' && !provenFollowedBounce(view, graph, aFact)
  if ((wireForbiddenOrNotFound || typed204) && (am === null || pm === null || am !== pm))
    return false
  return true
}
/**
 * C84-W1 (E3): the fact-graph public veto, plus an anon arm on the probe's sealed operation that served data beside
 * envelope errors (`sealedPartialOkVeto`: a typed or pathless envelope error never hides the served rows).
 */
function anonPublicAccessVeto(
  graph: EvidenceFactGraph,
  probeKey: string,
  anons: readonly Ex[],
): PublicVetoOutcome {
  const legacy = hasPublicAccessVeto(graph, { probeExchangeId: probeKey })
  const probeFact = graph.exchangesById.get(probeKey)
  if (!probeFact || (!legacy.ok && publicVetoCode(legacy, 'public') === 'public')) return legacy
  const served = anons.some(anon => {
    const aFact = graph.exchangesById.get(oracleFactId(anon))
    const s = aFact && aFact !== probeFact ? sealedAnonPair(aFact, probeFact) : null
    if (!s || 'kind' in s.p.view.bind(s.a.ref, s.q.ref, ['operation'], { baseline: null }))
      return false
    return sealedPartialOkVeto(s.p, s.a)
  })
  return served
    ? { ok: false, rejectedBy: 'sealed_partial_ok', failedStage: 'public_access_veto' }
    : legacy
}
/** K4: a REST DELETE's verified collection-removal slot delta proves the delete, so it may lift the `eff` twin ban. */
function restDeleteSlotGone(
  view: View,
  graph: EvidenceFactGraph,
  input: IntraTenantRbacInput,
  probe: Ex,
  pf: FactExchange,
): boolean {
  const [b, a] = [input.beforeReadExchange, input.afterReadExchange].map(
    x => x && graph.exchangesById.get(oracleFactId(x)),
  )
  if (!b || !a || pf.transport !== 'rest' || pf.method.toUpperCase() !== 'DELETE') return false
  const target = extractTargetHint(probe, pf)
  return (
    assessRowRemovalSlotDelta(graph.exchanges, pf, b, a, target, slotPorts(view)).kind ===
    'verified'
  )
}
/**
 * Read probe: an anon denial sent before it reads the same state when the sealed window between is mutation-quiet. R3-05:
 * the window covers every write the kernel was handed (transcript, controls, anon arms, cited arms), not only the
 * transcript, so a write passed only as a control never hides inside it.
 */
function quietEarlierReadAnon(
  v: View,
  g: EvidenceFactGraph,
  input: IntraTenantRbacInput,
  pf: FactExchange,
  cand: Ex,
): boolean {
  const probe = input.probeExchange
  const handed = [
    ...(input.transcript ?? []),
    ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []),
    ...[
      input.privilegedControlExchange,
      input.beforeReadExchange,
      input.afterReadExchange,
      input.capabilityUnlockBeforeExchange,
      input.capabilityUnlockAfterExchange,
    ].flatMap(x => (x ? [x] : [])),
  ]
  return (
    pf.isReadOperation &&
    ordered(v, cand, probe) &&
    !findInterveningMutationId(v, g, handed, [cand], probe, new Set())
  )
}

/**
 * RBAC-GUARD-ANCHOR-ROUTE-BINDING-FP + C62-W1-K3 + C68-W1-K1: every premise kind, read or write, is contradicted when an
 * explicit same-tenant control NOT proven at or above the required role (never the probe) was served 2xx on the probed
 * operation. Quantified over proof, not rank: unknown, opaque, or `anon`-labeled roles and unresolved same-tenant
 * personas are never proven, so they veto rather than falling through `isAnonExchange` / `hasPublicAccessVeto`.
 */
function lowerRoleControlServed(
  graph: EvidenceFactGraph,
  input: IntraTenantRbacInput,
  pf: FactExchange,
  tenant: string,
  atReq: (role: string | null) => boolean,
): boolean {
  return (input.controlExchanges ?? []).some(c => {
    const f = graph.exchangesById.get(oracleFactId(c))
    return (
      !!f &&
      f.exchangeId !== pf.exchangeId &&
      normStr(c.actorTenant) === tenant &&
      !atReq(c.actorRole) &&
      f.operationKey === pf.operationKey &&
      isOk2xx(f)
    )
  })
}
type PrivBinding = PrivControlScope & {
  readonly probe: Ex
  readonly principals: PrincipalRelation
  readonly markerSwap: (f: FactExchange) => boolean
}
/** K3 privileged control (support kernel) bound to this oracle's exact-target, peer-analog and twin readings. */
function privControl(input: IntraTenantRbacInput, c: PrivBinding): PrivControlResult {
  const { view, graph, probe, pf, tenant } = c,
    priv = input.privilegedControlExchange,
    br = input.beforeReadExchange
  return verifyPrivilegedControl({
    ...c,
    priv,
    windowBefore: input.capabilityUnlockBeforeExchange ?? input.beforeReadExchange,
    beforeRead: input.beforeReadExchange,
    before: (a, b) => orderedIds(view, a, b),
    sameTarget: f => sameCreditTarget(view, f, pf) || c.markerSwap(f),
    peerAnalog: f =>
      bindEvidence([operationRequirement(f, pf)]).bound &&
      [f, pf].every(x => hasUnambiguousQuery(x.pathAndQuery) && unambiguousPeerBody(view, x)),
    disposableTwin: f =>
      priv && disposableTwinPair(f, pf)
        ? evaluateDisposableTwin(
            graph,
            priv,
            f,
            probe,
            pf,
            tenant,
            proberIdentityValues(graph, pf, tenant),
            c.principals,
            (br && graph.exchangesById.get(oracleFactId(br))) ?? null,
          )
        : null,
    targetHint: extractTargetHint(probe, pf),
  })
}

/** The write-probe control facts Stage 3 settles its readback against. */
export interface WriteControls {
  readonly isOrgDelete: boolean
  readonly deleteEffectProbe: boolean
  readonly slotGone: boolean
  readonly usedPeerControl: boolean
  readonly dTwin: Extract<PrivControlResult, { kind: 'ok' }>['twin'] | undefined
  readonly dynDel: boolean
  readonly delProbe: boolean
  readonly allAnon: readonly Ex[]
}
/** Stage 2 outcome: a settled reject, a controlled read probe, or a controlled write probe. */
export type ControlledRbacClaim =
  | RbacStageRejected
  | (AdmittedFacts & { readonly kind: 'read_controlled'; readonly anonControlId: string })
  | (AdmittedFacts &
      WriteControls & { readonly kind: 'write_controlled'; readonly anonControlId: string })

/** Stage 2: privileged control, probe outcome, lower-role / public vetoes and the denied anonymous control. */
export function verifyRbacControls(
  c: AdmittedFacts & { readonly kind: 'read_probe' | 'write_probe' },
): ControlledRbacClaim {
  const { input, graph, view, probe, probeKey, probeFact, tenant, principals, fail } = c
  const { premiseKind, eff, evBase, transcript } = c
  const { lat, atLeast } = c.roles
  const reject = stageExit(fail)
  const isOrgDelete =
    (premiseKind === 'role_defining_mutation' || premiseKind === 'whitebox_guard') &&
    input.premise!.hostVerified === true &&
    eff === 'org_delete' &&
    !probeFact.isReadOperation
  const windowBefore = input.capabilityUnlockBeforeExchange ?? input.beforeReadExchange
  const mark = input.readbackMarker
  const deleteEffectProbe =
    isOrgDelete || (premiseKind === 'role_defining_mutation' && eff === 'owner_invite_or_remove')
  // Marker-swap twin (never delete effects) only while no non-probe exchange carries the marker.
  const twin = (f: FactExchange) =>
    !deleteEffectProbe &&
    markerSwapControl(f, probeFact, mark) &&
    !graph.exchanges.some(g => g.exchangeId !== probeKey && hasReflectionInRequest(g, mark!))
  const slotGone = restDeleteSlotGone(view, graph, input, probe, probeFact)
  const privRes = privControl(input, {
    view,
    graph,
    lattice: lat,
    probe,
    pf: probeFact,
    tenant,
    atLeast: atLeast(c.requiredRole),
    allowPeerOrgDelete: isOrgDelete,
    allowTwin: !deleteEffectProbe && (!eff || slotGone),
    markerSwap: twin,
    principals,
  })
  if (privRes.kind !== 'ok') return reject(privRes.code, privRes.reason, evBase)
  const usedPeerControl = privRes.usedPeerControl,
    dTwin = privRes.twin ?? undefined
  // C26-W2: disposable-twin control proves only via delete custody on its own minted target.
  const dynDel = isDynamicDeleteProbe(input.premise!, probeFact)
  const delProbe = deleteEffectProbe || dTwin !== undefined || dynDel
  if (!isOk(probeFact) && (delProbe || !committed4xxWrite(view, input, graph, probeFact)))
    return reject('probe_not_ok', `probe "${probeFact.semanticOutcome}"`, evBase)
  if (lowerRoleControlServed(graph, input, probeFact, tenant, atLeast(c.requiredRole)))
    return reject('public_operation_veto', 'lower-role control served the probed route', evBase)

  const allAnon = [
    ...(input.anonExchanges ?? []),
    ...(input.controlExchanges ?? []).filter(isAnonExchange),
    ...transcript.filter(isAnonExchange),
  ]
  // R3-05 N7: anon denial must be ordered with the probe (a read probe also takes a quiet earlier one).
  const anonControlSeqOk = (cand: Ex): boolean =>
    delProbe
      ? !!windowBefore && ordered(view, windowBefore, cand) && ordered(view, cand, probe)
      : ordered(view, probe, cand) || quietEarlierReadAnon(view, graph, input, probeFact, cand)
  const pubVeto = anonPublicAccessVeto(graph, probeKey, allAnon)
  if (!pubVeto.ok)
    return reject(
      publicVetoCode(pubVeto, 'public_operation_veto'),
      `anonymous public access veto (${pubVeto.rejectedBy})`,
      evBase,
    )
  let anonControlId: string | null = null
  const seenAnon = new Set<string>()
  for (const anon of allAnon) {
    const aKey = oracleFactId(anon)
    if (seenAnon.has(aKey) || aKey === probeKey) continue
    seenAnon.add(aKey)
    const aFact = graph.exchangesById.get(aKey)
    if (!aFact) continue
    if (
      !probeFact.isReadOperation &&
      isOk2xx(aFact) &&
      aFact.operationKey === probeFact.operationKey
    ) {
      return reject(
        'public_operation_veto',
        `anonymous ${anon.exchangeId} succeeded on overlapping op`,
        evBase,
      )
    }
    if (
      !anonControlId &&
      bindEvidence([operationRequirement(probeFact, aFact)]).bound && // C-BIND-2 decoded operation
      (anonControlOnTarget(view, aFact, probeFact) || twin(aFact)) &&
      sealedAnonDenied(view, graph, anon, aFact, probeFact) &&
      anonControlSeqOk(anon)
    )
      anonControlId = anon.exchangeId
  }
  if (!anonControlId)
    return reject(
      'missing_anon_denied_control',
      `no denied anonymous control on the probed object for ${probeFact.operationKey}`,
      evBase,
    )
  if (c.kind === 'read_probe') return { ...c, kind: 'read_controlled', anonControlId }
  return {
    ...c,
    kind: 'write_controlled',
    anonControlId,
    isOrgDelete,
    deleteEffectProbe,
    slotGone,
    usedPeerControl,
    dTwin,
    dynDel,
    delProbe,
    allAnon,
  }
}
