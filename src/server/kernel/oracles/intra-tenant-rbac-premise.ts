/**
 * V10-P2 intra-tenant RBAC/BFLA oracle, Stage 1 (strangler split of `intra-tenant-rbac.ts`; pure, sync, fail-closed):
 * `admitRbacClaim` admits Stage 0's transcript custody only with a host-verified role premise the actor is proven
 * below (wire proof, never a role-name ladder), bound to the target tenant. Its `AdmittedRbacClaim` is
 * `rejected | read_probe | write_probe`. `inWindowGrant` is the premise's in-window share / grant veto (Stage 3).
 */
import type { DynamicPremiseContext } from '../support/rbac-wire-principal.ts'
import { isHttp2xx, isHttpAuthDenied, isSubstantiveSuccess } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { isPlatformScopeToken } from '../../core/auth/declared-role-rank.ts'
import { findInterveningMutationId, HOST_MARKER_RE } from '../support/rbac-probe-marker.ts'
import type { CapabilityLattice } from '../support/capability-lattice.ts'
import { principalCredParity } from '../support/request-credentials.ts'
import {
  containsToken,
  type DynamicCheckResult,
  resourceLeafSegment,
  resourcePathSegments,
  sameResourceRouter,
} from '../support/rbac-wire-premise-kit.ts'
import { isBenignFieldOnlyPatch, isNonSelfLatticeSubject } from '../support/rbac-wire-readback.ts'
import {
  isDynamicRolePremise,
  proberIdentityValues,
  validateDynamicPremise,
} from '../causal/rbac-dynamic-premise-eval.ts'
import { namesProber } from './intra-tenant-rbac-twin.ts'
import { missingControlUnsat } from '../primitives/missing-control-unsat.ts'
import { jsonPathLeaves } from '../support/response-leaves.ts'
import { sealedRequestBody } from '../support/tenancy-wire-primitives.ts'
import { sealedResponseJsonReadings } from '../support/principal-planes.ts'
import { isMethodOverridden } from '../support/tenancy-visibility-helpers.ts'
import { isReadbackFieldReset } from '../support/rbac-priv-control.ts'
import { citationOf, preControlGrantVetoes } from './tenancy-prior-grant-scope.ts'
import type { PrincipalRelation } from '../support/rbac-markup-readback.ts'
import { isRefusedExchange } from '../support/canonical-refusal.ts'
import {
  isAnonExchange,
  isEffectiveGrant,
  isNamedTenant,
  normStr,
  oracleFactId,
} from './tenancy-visibility.ts'
import {
  type CalibratedCapabilityPremise,
  type CapabilityGuardBinding,
  type Ex,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
  isOk2xx,
  LATTICE,
  ordered,
  orderedIds,
  type RbacFail,
  type RbacStageRejected,
  type RoleDefiningEffectKind,
  sameSealedBody,
  sameSymmetricTarget,
  stageExit,
  type TypedReject,
  type View,
  windowed,
} from './intra-tenant-rbac-primitives.ts'

const EFFECT_FIELD_RE: Readonly<Record<RoleDefiningEffectKind, RegExp>> = Object.freeze({
  role_change: /role/i,
  owner_invite_or_remove: /(?:owner|member|collaborat|invite|membership)/i,
  billing_change: /(?:plan|billing|invoice|payment|subscription|seat)/i,
  org_delete: /(?:org|deleted|deletion)/i,
  sso_config_change: /(?:sso|saml|oidc|idp|config)/i,
  api_key_rotation: /(?:key|token|secret|credential|rotat)/i,
})
const ROLE_DEFINING_KINDS: ReadonlySet<string> = new Set(Object.keys(EFFECT_FIELD_RE))
function hasCrossTenantDenial(
  graph: EvidenceFactGraph,
  controls: readonly Ex[],
  probeTenant: string,
  probeOpKey: string,
): boolean {
  for (const c of controls) {
    const ct = normStr(c.actorTenant)
    if (!isNamedTenant(ct) || ct === probeTenant) continue
    const cFact = graph.exchangesById.get(oracleFactId(c))
    if (cFact && cFact.operationKey === probeOpKey && isRefusedExchange(cFact)) return true
  }
  return false
}

/**
 * C68-W1-K1 / WRU-K4c: the probe actor's order against a required role, read from proof only. `below` only on a
 * behavioral `latticeRoleOrder` domination over an exact holder or a sealed wire dominance witness
 * (`sealWireRoleOrderDominance`) that no lattice counter cell or reverse edge refutes; `not_below` on the actor's own
 * role, an exact holder the actor dominates, or a lattice counter cell / wire refutation, never on a role-name ladder;
 * every pair the lattice and the wire witnesses leave silent is a premise gap (`uncalibrated_opaque`), never a
 * refutation; a lattice the order would read that is past a physical ceiling is `lattice_unobserved` (its empty edge
 * set would silence the veto).
 */
export type RoleOrder = 'below' | 'not_below' | 'uncalibrated_opaque' | 'lattice_unobserved'
/** The probe actor's proven role order (Stage 0, the orchestrator's `actorRoleOrder`). */
export interface ActorRoleOrder {
  readonly actor: string
  readonly over: (r: string) => boolean
  readonly roleOrder: (r: string) => RoleOrder
  readonly lat: CapabilityLattice
  readonly atLeast: (reqRole: string) => (r: string | null) => boolean
}

const no = (code: string, reason: string) => ({ ok: false as const, code, reason })
const routeOf = (f: FactExchange): string => `${f.method.toUpperCase()} ${f.pathTemplate}`
const guardBound = (g: CapabilityGuardBinding, token: string): boolean =>
  !!g &&
  typeof g === 'object' &&
  g.kind === 'single_deny_exit_capability' &&
  !!g.route &&
  !!g.guard?.trim() &&
  !!g.file?.trim() &&
  Number.isInteger(g.line) &&
  g.line > 0 &&
  g.token === token
/**
 * C68-W2-K3 (h1): the opaque token `T` separates the two principals on Route A and guards Route B. Both guard facts
 * apply ONE guard callee over byte-equal `T` (never a role-name substring match), on distinct routes, Route B on the
 * probe. Route A calibrates `T`: the `requiredRole` principal served 2xx, the probe principal (same credential) denied
 * on the same target, then alive. The stricter `whitebox_opaque_guard_parity` custody carries over: a same-principal,
 * same-credential, pre-probe Route A denial binding Route B's resource, whose exact target the owner was served. A
 * session-scoped capability calibrated on another resource never binds the probed one. No commit-capable write may
 * land between the first denial and the probe.
 */
function calibratedCapabilityFailure(
  p: CalibratedCapabilityPremise,
  reqRole: string,
  c: DynamicPremiseContext,
  view: View,
): { code: string; reason: string } | null {
  const t = p.capabilityToken,
    { pf, probe, graph } = c,
    bad = (code: string, reason: string) => ({ code, reason })
  if (
    typeof t !== 'string' ||
    !t ||
    !guardBound(p.probeGuard, t) ||
    !guardBound(p.calibrationGuard, t) ||
    p.probeGuard.guard !== p.calibrationGuard.guard ||
    p.probeGuard.route === p.calibrationGuard.route ||
    p.probeGuard.route !== routeOf(pf)
  )
    return bad(
      'invalid_calibrated_capability_premise',
      'one verified guard over T on Routes A and B',
    )
  const pair = (id: string) => {
    const x = c.transcript.find(e => e.exchangeId === id)
    const f = x && graph.exchangesById.get(oracleFactId(x))
    return x && f ? ([x, f] as const) : null
  }
  const [o, d, a, w] = [p.ownerGrantedId, p.memberDeniedId, p.memberAliveId, p.deniedWitnessId].map(
    pair,
  )
  const member = (x: Ex, f: FactExchange): boolean =>
    normStr(x.actorPersona) === normStr(probe.actorPersona) &&
    normStr(x.actorTenant) === c.tenant &&
    principalCredParity(f, pf) === 'same' &&
    ordered(view, x, probe)
  const denied = (f: FactExchange): boolean => isHttpAuthDenied(f.status) && !f.isSubstantive
  // QA 4c9322568: Route A's owner/denial pair binds one decoded query & body reading symmetrically; dup/case/numeral folds never pass.
  const onTarget = (x: FactExchange, y: FactExchange): boolean =>
    bindEvidence([operationRequirement(x, y)]).bound &&
    sameSymmetricTarget(view, x, y) &&
    sameSealedBody(view, x, y)
  const owner = (x: Ex, f: FactExchange): boolean =>
    !isAnonExchange(x) &&
    normStr(x.actorTenant) === c.tenant &&
    normStr(x.actorPersona) !== normStr(probe.actorPersona) &&
    normStr(x.actorRole) === reqRole &&
    principalCredParity(f, pf) === 'distinct' &&
    isOk2xx(f) &&
    isSubstantiveSuccess(f) &&
    ordered(view, x, probe)
  if (!o || !d || !owner(...o) || routeOf(o[1]) !== p.calibrationGuard.route)
    return bad('calibration_pair_unbound', 'Route A owner 2xx under T required')
  if (!member(...d) || !denied(d[1]) || !onTarget(o[1], d[1]))
    return bad('calibration_pair_unbound', 'Route A probe-principal denial on the owner target')
  if (!a || !member(...a) || !a[1].isReadOperation || !isOk2xx(a[1]) || !ordered(view, d[0], a[0]))
    return bad('calibration_session_unproven', 'post-denial alive read required')
  const r = normStr(p.resourceId)
  const ownerOn = (f: FactExchange) =>
    c.transcript.some(x => {
      const g = graph.exchangesById.get(oracleFactId(x))
      return (
        !!g &&
        normStr(x.actorPersona) === normStr(o[0].actorPersona) &&
        owner(x, g) &&
        onTarget(g, f)
      )
    })
  const sameResourcePath = (x: FactExchange, y: FactExchange, id: string): boolean => {
    if (x.transport !== 'rest' || y.transport !== 'rest') return false
    const px = resourcePathSegments(x),
      py = resourcePathSegments(y)
    return (
      !!px &&
      !!py &&
      px.length === py.length &&
      px.every((s, i) => s === py[i]) &&
      resourceLeafSegment(x) === id
    )
  }
  if (
    !w ||
    !r ||
    !member(...w) ||
    !denied(w[1]) ||
    routeOf(w[1]) !== p.calibrationGuard.route ||
    !sameResourcePath(pf, w[1], r) ||
    !ownerOn(w[1])
  )
    return bad('calibrated_witness_not_resource_bound', 'Route-B resource-bound denial required')
  if (!ordered(view, w[0], a[0]))
    return bad('calibration_session_unproven', 'post-denial alive read required')
  const cited = new Set([d, a, w].map(e => oracleFactId(e![0])))
  return findInterveningMutationId(view, graph, c.transcript, [d[0], w[0]], probe, cited)
    ? bad('calibration_window_mutated', 'write between the Route A denial and the probe')
    : null
}
function validatePremise(
  premise: IntraTenantRolePremise | null | undefined,
  roleOrder: (role: string) => RoleOrder,
  pf: FactExchange,
  dynCtx: (reqRole: string) => DynamicPremiseContext,
  view: View,
): { ok: true; requiredRole: string } | Extract<DynamicCheckResult, { ok: false }> {
  if (!premise || typeof premise !== 'object')
    return no('missing_role_restriction_premise', 'explicit role premise required')
  if (premise.hostVerified !== true)
    return no('unverified_role_restriction_premise', 'hostVerified: true required')
  if (
    premise.operationKey !== pf.operationKey ||
    (premise.opId !== undefined && premise.opId !== pf.opId)
  )
    return no('premise_operation_mismatch', 'premise operationKey/opId mismatch')
  const reqRole = normStr(premise.requiredRole),
    rank = reqRole ? roleOrder(reqRole) : 'not_below'
  if (rank === 'lattice_unobserved')
    return no('capability_lattice_unobserved', 'capability lattice past a physical ceiling')
  if (rank === 'uncalibrated_opaque')
    return no('uncalibrated_opaque_capability', `opaque role unordered below ${reqRole}`)
  if (rank !== 'below') return no('actor_role_not_below_required', `actor not below ${reqRole}`)
  if (premise.kind === 'whitebox_guard') {
    // C20-M1: sibling = lattice write on non-self subject; C21: `route` only for tenant_resource_admin, under an
    // admin-tier guard bound to the probe's resource router. WAVE-BL12: the guard tier is a reading of the declared guard
    // role (the closed `PersonaPrivilege` `admin` / `owner` tiers or the platform-scope token, like `containsToken` over
    // its source), never the actor's order (wire-proved above).
    const tra = premise.effectKind === 'tenant_resource_admin'
    const sib =
      (premise.scope === 'sibling' || (tra && premise.scope === 'route')) &&
      Object.hasOwn(LATTICE, premise.effectKind!) &&
      !pf.isReadOperation &&
      isNonSelfLatticeSubject(pf, premise.targetSubject, premise.actorSubject) &&
      (!tra ||
        ((reqRole === 'admin' || reqRole === 'owner' || isPlatformScopeToken(reqRole)) &&
          sameResourceRouter(premise.routeTemplate, pf, premise.targetSubject, premise.scope)))
    if (
      !premise.file.trim() ||
      !Number.isInteger(premise.line) ||
      premise.line <= 0 ||
      !premise.symbol.trim() ||
      (premise.scope !== 'target' && !sib) ||
      !containsToken(premise.guardPattern, reqRole) ||
      (!sib && premise.routeTemplate !== undefined && premise.routeTemplate !== pf.pathTemplate) ||
      (!sib &&
        premise.effectKind !== undefined &&
        (!ROLE_DEFINING_KINDS.has(premise.effectKind) || pf.isReadOperation))
    ) {
      return no('invalid_whitebox_guard_premise', 'guard must bind target route and role')
    }
  } else if (premise.kind === 'schema_role_annotation') {
    if (
      !premise.schemaRef.trim() ||
      !premise.annotation.trim() ||
      !containsToken(premise.annotation, reqRole) ||
      (premise.operationRef !== pf.opId && premise.operationRef !== pf.operationKey)
    ) {
      return no('invalid_schema_role_premise', 'schema annotation must name role and op')
    }
  } else if (premise.kind === 'role_defining_mutation') {
    if (
      !ROLE_DEFINING_KINDS.has(premise.effectKind) ||
      pf.isReadOperation ||
      !premise.changedField.trim() ||
      !EFFECT_FIELD_RE[premise.effectKind].test(premise.changedField)
    ) {
      return no('invalid_role_defining_mutation_premise', 'effectKind/changedField mismatch')
    }
  } else if (premise.kind === 'calibrated_capability') {
    const r = calibratedCapabilityFailure(premise, reqRole, dynCtx(reqRole), view)
    if (r) return no(r.code, r.reason)
  } else if (isDynamicRolePremise(premise)) {
    const r = validateDynamicPremise(premise, dynCtx(reqRole))
    if (!r.ok) return r
  } else return no('unknown_premise_kind', 'unsupported premise kind')
  return { ok: true, requiredRole: reqRole }
}

/**
 * K3 (read by Stage 3 once the state proof holds): the role premise holds through the window only while no
 * effective share / grant not surely outside control -> probe re-scopes the probe actor (fail closed), and no grant
 * sealed before the control vetoes as a prior grant (`preControlGrantVetoes`); a
 * declared before-arm is exempt only as a safe read or a benign field-only PATCH (no role, privilege or probe field).
 * So is a baseline reset: the probe's request rewriting only its readback field, surely before the before-read (whose
 * baseline observes it like any prior target state) and naming no attested prober identity (ambiguous: fail closed).
 */
export function inWindowGrant(
  input: IntraTenantRbacInput,
  view: View,
  graph: EvidenceFactGraph,
  pf: FactExchange,
  tenant: string,
): { readonly msg: string; readonly typed: TypedReject } | null {
  const pk = oracleFactId(input.privilegedControlExchange!),
    probeKey = pf.exchangeId,
    br = input.beforeReadExchange,
    ids = proberIdentityValues(graph, pf, tenant),
    p = input.premise,
    staticPremise = !p || (p.kind !== 'calibrated_capability' && !isDynamicRolePremise(p))
  const reset = (f: FactExchange): boolean =>
    ids !== null &&
    br !== undefined &&
    isReadbackFieldReset(view, f, pf, (input.readbackField ?? '').trim()) &&
    orderedIds(view, f.exchangeId, oracleFactId(br)) &&
    !namesProber(f, ids)
  // W2A-B P0-3 discharges (sealed host order only): the premise's prober unlock-before denial completed after `f` (the
  // prober was still refused once `f` landed), or `f` is a 2xx POST minting the probe's / control's own target object
  // (a served leaf is a whole target path segment its own request never carried: server-minted) that names no
  // wire-attested prober identity (none attested: veto).
  const ub = input.capabilityUnlockBeforeExchange,
    ubf = ub === undefined ? undefined : graph.exchangesById.get(oracleFactId(ub))
  const deniedAfter = (f: FactExchange): boolean =>
    ubf !== undefined &&
    ubf.canonicalActor !== null &&
    ubf.canonicalActor === pf.canonicalActor &&
    isHttpAuthDenied(ubf.status) &&
    orderedIds(view, f.exchangeId, ubf.exchangeId)
  const cf = graph.exchangesById.get(pk)
  const targetSegs = new Set(
    [pf, cf].flatMap(t =>
      t ? t.pathAndQuery.split('?', 1)[0]!.split('#', 1)[0]!.split('/').filter(Boolean) : [],
    ),
  )
  /** `v` is absent from `f`'s request (path decoded, sealed body raw and decoded): the server minted it (unread: no). */
  const serverMinted = (f: FactExchange, v: string): boolean => {
    const body = view === null ? null : sealedRequestBody(view, f)
    let path: string
    try {
      path = decodeURIComponent(f.pathAndQuery)
    } catch {
      return false // an undecodable target may address `v` (fail closed)
    }
    return (
      body !== null &&
      ![f.pathAndQuery, path, body.text, JSON.stringify(body.json ?? null)].some(t => t.includes(v))
    )
  }
  /** Discharge polarity: EVERY sealed response reading serves a minted target leaf (a cut / unread reading: no). */
  const proofObjectMint = (f: FactExchange): boolean => {
    const rs = sealedResponseJsonReadings(f)
    const mints = (json: unknown): boolean => {
      const leaves = json === undefined ? null : jsonPathLeaves(json)
      return (
        leaves !== null && [...leaves.values()].some(v => targetSegs.has(v) && serverMinted(f, v))
      )
    }
    return (
      ids !== null &&
      ids.size > 0 &&
      f.method.toUpperCase() === 'POST' &&
      isHttp2xx(f.status) &&
      !isMethodOverridden(f) &&
      rs.kind === 'read' &&
      rs.readings.length > 0 &&
      rs.readings.every(mints) &&
      !namesProber(f, ids)
    )
  }
  const benignArm = (x: Ex | undefined, f: FactExchange): boolean =>
    x !== undefined &&
    oracleFactId(x) === f.exchangeId &&
    (f.isReadOperation || isBenignFieldOnlyPatch(x, f, pf, (input.readbackField ?? 'role').trim()))
  const grant = graph.exchanges.find(
    f =>
      f.exchangeId !== pk &&
      f.exchangeId !== probeKey &&
      !benignArm(input.beforeReadExchange, f) &&
      !benignArm(input.capabilityUnlockBeforeExchange, f) &&
      isEffectiveGrant(f) &&
      !reset(f) &&
      // W2A-B P0-3: under a static premise a grant sealed before the control is a prior grant (the run-wide classifier),
      // never skipped. A wire premise's own denial witness already bounds its window (a grant before it left the prober
      // denied; one after it lies in the denial -> probe window that premise vetoes).
      (!orderedIds(view, f.exchangeId, pk) ||
        (staticPremise &&
          !deniedAfter(f) &&
          !proofObjectMint(f) &&
          preControlGrantVetoes(input, f.exchangeId, input.privilegedControlExchange!, tenant))) &&
      !orderedIds(view, probeKey, f.exchangeId),
  )
  if (!grant) return null
  const msg = `share/grant ${grant.exchangeId}`
  return { msg, typed: { citations: citationOf('grant', grant.exchangeId, 'in_window') } }
}
/** Stage 0 transcript custody: an attributed actor over a sequenced, integrity-checked host-complete transcript. */
export interface TranscriptCustody {
  readonly input: IntraTenantRbacInput
  /** `input.transcript`, proven an array (host-complete). */
  readonly transcript: readonly Ex[]
  readonly fail: RbacFail
  readonly probe: Ex
  readonly probeKey: string
  readonly probeFact: FactExchange
  readonly tenant: string
  readonly actorRole: string
  readonly graph: EvidenceFactGraph
  readonly view: View
  readonly principals: PrincipalRelation
  readonly roles: ActorRoleOrder
}
/** The facts every admitted claim carries into Stage 2 (every member required; an absent effect is `undefined`). */
export interface AdmittedFacts extends TranscriptCustody {
  readonly dynCtx: (reqRole: string) => DynamicPremiseContext
  readonly requiredRole: string
  readonly premiseKind: IntraTenantRolePremise['kind']
  readonly eff: string | undefined
  readonly isDynPremise: boolean
  readonly evBase: {
    readonly tenant: string
    readonly actorRole: string
    readonly requiredRole: string
    readonly premiseKind: IntraTenantRolePremise['kind']
  }
}
/** Stage 1 outcome: a settled reject, or an admitted read / write probe. */
export type AdmittedRbacClaim =
  | RbacStageRejected
  | (AdmittedFacts & { readonly kind: 'read_probe' | 'write_probe' })

/** Stage 1: the validated role premise and the target-tenant binding over Stage 0's transcript custody. */
export function admitRbacClaim(custody: TranscriptCustody): AdmittedRbacClaim {
  const { input, transcript, fail, probe, probeFact, tenant, actorRole, graph, view } = custody
  const { principals, roles } = custody
  const reject = stageExit(fail)
  const controls = [
    ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []),
    ...transcript,
  ]
  const dynCtx = (reqRole: string): DynamicPremiseContext => ({
    graph,
    transcript,
    probe,
    pf: probeFact,
    tenant,
    atLeast: roles.atLeast(reqRole),
    privControlKey: input.privilegedControlExchange
      ? oracleFactId(input.privilegedControlExchange)
      : null,
    readbackMarker: HOST_MARKER_RE.test(input.readbackMarker ?? '') ? input.readbackMarker! : null,
    principals,
  })
  const prem = validatePremise(input.premise, roles.roleOrder, probeFact, dynCtx, view)
  if (!prem.ok) {
    const crossOnly =
      input.premise?.hostVerified !== true &&
      (prem.code === 'missing_role_restriction_premise' ||
        prem.code === 'unverified_role_restriction_premise') &&
      hasCrossTenantDenial(graph, controls, tenant, probeFact.operationKey)
    // W0C: an absent premise is the missing role-denial witness of the probe persona plus its member-alive read.
    const absent =
      !crossOnly && prem.code === 'missing_role_restriction_premise'
        ? {
            obligationUnsat: missingControlUnsat(
              prem.code,
              ['role_denial_witness', 'member_alive'],
              [probe.exchangeId],
            ),
          }
        : {}
    return reject(
      crossOnly ? 'cross_tenant_denial_not_role_premise' : prem.code,
      crossOnly ? 'cross-tenant denial is not a role premise' : prem.reason,
      { tenant, actorRole, premiseKind: input.premise?.kind ?? null },
      { ...windowed(prem), ...absent },
    )
  }
  const premiseKind = input.premise!.kind,
    eff = (input.premise as { effectKind?: string }).effectKind
  // DJ-VIS S1: the read-only visibility premise settles read parity; on a write probe its readback rejects.
  const isDynPremise =
    premiseKind === 'server_page_gate' ||
    premiseKind === 'dynamic_sibling_denial' ||
    premiseKind === 'visibility_item_collection_parity' ||
    premiseKind === 'wire_role_dominance'
  const evBase = { tenant, actorRole, requiredRole: prem.requiredRole, premiseKind }
  if (!input.targetTenant)
    return reject('missing_target_tenant_binding', 'targetTenant required', evBase)
  if (normStr(input.targetTenant) !== tenant)
    return reject('target_tenant_mismatch', 'target tenant mismatch', evBase)
  return {
    ...custody,
    kind: probeFact.isReadOperation ? 'read_probe' : 'write_probe',
    dynCtx,
    requiredRole: prem.requiredRole,
    premiseKind,
    eff,
    isDynPremise,
    evBase,
  }
}
