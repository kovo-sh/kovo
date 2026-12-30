/**
 * C95-S1E / P3-W0-A `causal_authz` KIS capsule (`schemaVersion: 3`, `kis-causal-capsule-upcast.ts`): the exact
 * id-addressed `CausalProofRequest` (any family: the cross-tenant delta, the intra-tenant role families and every C95
 * W2 adapter family) a live `kernel.evaluateCausalProof` settled, as plain data (every field is JSON: the kernel seals the ledger and mints every
 * arm itself on each evaluation, so replay hands the UNCHANGED kernel the same request and re-derives the same verdict).
 * A pre-P3 cross-tenant capsule is the same `CrossTenantDeltaRequest` arm, so it replays byte-for-byte unchanged; one
 * recorded before Gap 2A Blocker 2 names no `canaryCustody` and is refused whole (never defaulted to either custody).
 *
 * The structural gate here refuses a corrupted capsule whole (never coerced, never partially replayed); the verdict
 * projection is shared by capture and replay so a recorded and a replayed verdict key compare byte-for-byte.
 */
import {
  visibilityDenialArms,
  type CausalProofFacadeResult,
  type CausalProofRequest,
  type CrossTenantDeltaRequest,
  type VisibilityDenial,
} from '../../kernel/index.ts'
import {
  ablationArmIds,
  isCredentialAblation,
  isReadReplayEffect,
  isRevocationScope,
  scopeArmIds,
} from './kis-causal-temporal.ts'
import {
  isAnchor,
  isCanaryCustody,
  isCodecPath,
  isDbBracket,
  isLedgerFact,
  isMint,
  isRound,
  isTenancy,
} from './kis-causal-capsule-upcast.ts'
import { isRec, isStr, isStrList } from './kis-capsule-arms.ts'
import { isJwtWireCarrier, isPrivateLeafReadEffect } from './kis-causal-jwt.ts'
import { refusalControlsOf } from '../../kernel/causal/effects/exported-artifact-read-effect.ts'
import { isExportedArtifactRound } from './kis-causal-exported-artifact.ts'
import { isChildLink, isRehomeMove } from './kis-causal-rehome.ts'
import { isCredentialStanding } from './kis-causal-standing.ts'
import { obligationMissCode } from './kis-obligation-code.ts'
import {
  ANON_MUTATIONS,
  AUTHZ_EFFECTS,
  BOUNDARY_DIMENSIONS,
  CAUSAL_FAMILIES,
  closedTagOf,
  DISCLOSURES,
  INTRA_CONTROLS,
  PROBE_FIELDS,
  VISIBILITY_DENIALS,
} from './kis-closed-tags.ts'

/** The causal kernel input as persisted (already plain data: no Map / Set / brand / symbol survives or is needed). */
export type KisCausalProofInput = CausalProofRequest

/** The persisted capsule's oracle tag (never a legacy family name, so no exchange-family hydrator guesses at it). */
export const KIS_CAUSAL_ORACLE = 'causal_authz' as const
export { KIS_CAUSAL_SCHEMA_VERSION } from './kis-causal-capsule-upcast.ts'

/** Structural gate of a persisted cross-tenant delta request (the pre-P3 capsule shape, unchanged). */
function isCrossTenantCapsule(
  v: Record<string, unknown>,
): v is Record<string, unknown> & CrossTenantDeltaRequest {
  if (!isStr(v.probe) || !isStr(v.create) || !isStr(v.anon)) return false
  if (!Array.isArray(v.ledger) || !v.ledger.every(isLedgerFact)) return false
  if (!isCodecPath(v.entityPath) || !isCodecPath(v.fieldPath)) return false
  if (!Array.isArray(v.hostMints) || !v.hostMints.every(isMint)) return false
  if (!Array.isArray(v.rounds) || !v.rounds.every(isRound) || !isStrList(v.otherWrites))
    return false
  if (!isRec(v.outsider) || !isStr(v.outsider.exchangeId) || !isTenancy(v.outsider.tenancy))
    return false
  if (v.dbRowDiff !== undefined && !isDbBracket(v.dbRowDiff)) return false
  return isTenancy(v.victimTenancy) && isAnchor(v.anchor) && isCanaryCustody(v.canaryCustody)
}

/** Structural gate of a persisted causal capsule body: every field the kernel reads has its declared shape. */
export function isKisCausalCapsule(v: unknown): v is KisCausalProofInput {
  if (!isRec(v) || !isStr(v.family) || !Array.isArray(v.ledger) || !v.ledger.every(isLedgerFact))
    return false
  const family = closedTagOf(CAUSAL_FAMILIES, v.family)
  switch (family) {
    case 'tenancy_canary':
    case 'field_scope_rls':
    case 'tenancy_numeric_delta':
      return isCrossTenantCapsule(v)
    case 'unrecognized':
      return false
    default:
      return isFamilyCapsule(family, v)
  }
}

// ---- P3-W0-A family capsules (every cited arm is a string id; leaf inputs are plain records) ----

type FamilyRequest = Exclude<KisCausalProofInput, CrossTenantDeltaRequest>
type Boundary = Extract<FamilyRequest, { readonly boundary: unknown }>['boundary']
type Disclosure = Extract<FamilyRequest, { readonly family: 'sensitive_disclosure' }>['disclosure']

const isNum = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v)
const isRoleOrder = (v: unknown): boolean =>
  v === 'outranks_actor' || v === 'same_rank' || v === 'below_actor' || v === 'unranked'
const isPremise = (v: unknown): boolean =>
  isRec(v) &&
  v.kind === 'same_epoch_union' &&
  isStr(v.aOut) &&
  isStr(v.aTerminal) &&
  isStr(v.bIn) &&
  isStr(v.bProbe) &&
  isStrList(v.restorativeWrites)
const isRestore = (v: unknown): boolean =>
  isRec(v) &&
  (v.kind === 'closed' ||
    v.kind === 'held_open' ||
    (v.kind === 'quarantined' && (v.by === 'custody_anchor' || v.by === 'persona')))
const isToggle = (v: unknown): boolean =>
  isRec(v) &&
  isStr(v.enforcedBefore) &&
  isStr(v.toggleOff) &&
  isStr(v.relaxed) &&
  isStr(v.toggleOn) &&
  isStr(v.enforcedAfter) &&
  isStrList(v.otherWrites) &&
  isRestore(v.restore)
const isAnonControl = (v: unknown): boolean => isRec(v) && v.kind === 'anon_denied' && isStr(v.ctrl)

function isIntraControl(v: unknown): boolean {
  if (!isRec(v)) return false
  const tag = closedTagOf(INTRA_CONTROLS, v.kind)
  switch (tag) {
    case 'role_denied':
      return isStr(v.ctrl) && isTenancy(v.tenancy)
    case 'sibling_op_denied':
      return isStr(v.ctrl)
    case 'capability_dominance': {
      const d = v.dominance
      return (
        isRec(d) &&
        d.kind === 'wire_witnessed' &&
        isStr(d.served) &&
        isStr(d.denied) &&
        isTenancy(d.tenancy)
      )
    }
    case 'policy_toggle_diff':
      return isToggle(v.toggle)
    case 'same_request_withheld':
      return isStr(v.served) && isStr(v.withheld) && isTenancy(v.tenancy)
    case 'unrecognized':
      return false
    default:
      return assertNever(tag)
  }
}
/** C108: the peer's typed visibility denial (`kernel/causal/visibility-denial.ts`), id-cited. */
function isVisibilityDenial(v: unknown): boolean {
  if (!isRec(v)) return false
  const tag = closedTagOf(VISIBILITY_DENIALS, v.kind)
  switch (tag) {
    case 'bound_denial':
      return isStr(v.ctrl)
    case 'corroborated_row_withheld':
      return isStr(v.canonical) && isStr(v.list) && isCodecPath(v.entityPath)
    case 'unrecognized':
      return false
    default:
      return assertNever(tag)
  }
}
const isPeerEntitlement = (v: Record<string, unknown>): boolean =>
  v.kind === 'outranked_peer_denied' &&
  isVisibilityDenial(v.peer) &&
  isTenancy(v.peerTenancy) &&
  isRoleOrder(v.peerRole) &&
  isStr(v.actorScopeTwinDenial)
/** C101 M2: the 2-role projection custody (its arms ride the `same_request_withheld` control). */
const isWithheldEntitlement = (v: Record<string, unknown>): boolean =>
  v.kind === 'role_withheld_projection' && isRoleOrder(v.victimRole)
const isIntraEntitlement = (v: unknown): boolean =>
  isRec(v) &&
  isStr(v.victim) &&
  isTenancy(v.victimTenancy) &&
  (isPeerEntitlement(v) || isWithheldEntitlement(v))

function isBoundary(v: unknown): boolean {
  if (!isRec(v) || !isStr(v.probe) || !isRec(v.control) || !isRec(v.entitlement)) return false
  const c = v.control
  const e = v.entitlement
  const tag = closedTagOf(BOUNDARY_DIMENSIONS, v.dimension)
  switch (tag) {
    case 'authn':
      return isAnonControl(c) && e.kind === 'credential_custody' && isCredentialStanding(e.standing)
    case 'cross_tenant':
      // The live producer's `crossTenantBoundaryOf` cites `peer_denied` or `canonical_op_denied` (+ `peerOwn`).
      return (
        (c.kind === 'peer_denied' || (c.kind === 'canonical_op_denied' && isStr(c.peerOwn))) &&
        isStr(c.ctrl) &&
        isTenancy(c.tenancy) &&
        e.kind === 'victim_tenancy' &&
        isStr(e.victim) &&
        isTenancy(e.tenancy)
      )
    case 'intra_tenant_role':
      return isIntraControl(c) && isIntraEntitlement(e)
    case 'unrecognized':
      return false
    default:
      return assertNever(tag)
  }
}

const isDelta = (v: unknown): boolean =>
  isRec(v) &&
  v.kind === 'typed_state_delta' &&
  isStr(v.create) &&
  isCodecPath(v.entityPath) &&
  isCodecPath(v.fieldPath) &&
  Array.isArray(v.hostMints) &&
  v.hostMints.every(isMint) &&
  Array.isArray(v.rounds) &&
  v.rounds.every(isRound) &&
  isStrList(v.otherWrites)
/** C101 M3: an anonymous update's typed delta or a twin delete, every arm a cited id. */
function isAnonMutation(v: unknown): boolean {
  if (!isRec(v)) return false
  const tag = closedTagOf(ANON_MUTATIONS, v.kind)
  switch (tag) {
    case 'update':
      return isDelta(v.delta)
    case 'delete':
      return (
        [v.create, v.ownerBefore, v.ownerAfter, v.twinCreate, v.twinAfter].every(isStr) &&
        isCodecPath(v.entityPath) &&
        isStrList(v.otherWrites)
      )
    case 'create': {
      // KU-3: the row-insert stage verifies every read itself; the gate pins only the cited ids.
      const b = v.bracket
      const ids = [v.create, v.ownerBefore, v.ownerAfter, v.ownerAuthAfter]
      return (
        [...ids, v.siblingGuard, v.siblingGuardServed].every(isStr) &&
        isRec(b) &&
        b.kind === 'db_row_insert' &&
        isStr(b.anonSafeGetExchangeId) &&
        isStr(b.negControlExchangeId)
      )
    }
    case 'unrecognized':
      return false
    default:
      return assertNever(tag)
  }
}
const isAnonReadControl = (v: unknown): boolean =>
  isRec(v) && v.kind === 'anon_read_denied' && isStr(v.anonRead) && isStr(v.outsiderRead)
const isSecretMint = (v: unknown): boolean =>
  isRec(v) && isStr(v.mintId) && isStr(v.alphabet) && isNum(v.length) && isStr(v.value)
const isSite = (v: unknown): boolean =>
  isRec(v) && isCodecPath(v.entityPath) && isCodecPath(v.fieldPath)
const isTarget = (v: unknown): boolean =>
  isRec(v) && isStr(v.privileged) && isStr(v.lowBefore) && isStr(v.exposure) && isStr(v.anonControl)

const isViewerBaseline = (v: unknown): boolean =>
  isRec(v) &&
  ((v.kind === 'observed' && isStr(v.arm)) ||
    (v.kind === 'created_by_plant' && isCodecPath(v.entityPath)))

function isDisclosure(v: unknown): boolean {
  if (!isRec(v) || !isStrList(v.otherWrites)) return false
  const tag = closedTagOf(DISCLOSURES, v.kind)
  switch (tag) {
    case 'secret_mint':
      return (
        isSecretMint(v.mint) &&
        isStr(v.plant) &&
        isViewerBaseline(v.viewerBaseline) &&
        isStr(v.exposure) &&
        isCodecPath(v.fieldPath) &&
        isStr(v.anonControl)
      )
    case 'projection_differential':
      return (
        isSite(v.privilegedSite) &&
        isSite(v.exposureSite) &&
        Array.isArray(v.targets) &&
        v.targets.length >= 2 &&
        v.targets.every(isTarget)
      )
    case 'unrecognized':
      return false
    default:
      return assertNever(tag)
  }
}
function isEffect(v: unknown): boolean {
  if (!isRec(v)) return false
  const tag = closedTagOf(AUTHZ_EFFECTS, v.kind)
  switch (tag) {
    case 'typed_state_delta':
      return isDelta(v)
    case 'count_dose': {
      const w = v.witness
      const m = isRec(w) ? w.magnitude : null
      return (
        isRec(w) &&
        isStr(w.baseline) &&
        isStr(w.readback) &&
        isStrList(w.doses) &&
        isStrList(w.otherWrites) &&
        isRec(m) &&
        m.kind === 'host_randomized' &&
        isNum(m.dose) &&
        isNum(m.lo) &&
        isNum(m.hi) &&
        Array.isArray(w.counter) &&
        w.counter.every(k => isStr(k) || isNum(k)) &&
        (w.direction === 'increase' || w.direction === 'decrease')
      )
    }
    case 'read_disclosure':
      return isDisclosure(v.disclosure)
    case 'unrecognized':
      return false
    default:
      return assertNever(tag)
  }
}

const isSmallDomainTarget = (v: unknown): boolean => {
  if (!isRec(v)) return false
  if (v.kind === 'existence') return v.link === undefined || (isRec(v.link) && isChildLink(v.link))
  if (v.kind === 'rehome') return isRehomeMove(v.move)
  // CC-R3 opt-in DOM text: one element id over closed members (never a link).
  if (v.kind === 'html_dom_text') return isStr(v.id) && isStrList(v.members) && v.link === undefined
  const d = v.domain
  return (
    v.kind === 'field' &&
    isCodecPath(v.fieldPath) &&
    isRec(d) &&
    (d.kind === 'boolean' ||
      d.kind === 'reference' ||
      (d.kind === 'enum' && isStrList(d.members)) ||
      (d.kind === 'small_integer' && isNum(d.min) && isNum(d.max)))
  )
}
/**
 * CC-R3 `P_cal` / `P_cal2`: a REST/JSON command's calibration custody (two owner command cycles), every field required;
 * DJ-3 `P_term` adds the untouched control `C0` (its create and both reads), absent or whole.
 */
const isCalibratedCommand = (v: Record<string, unknown>): boolean => {
  const c = v.calibration
  const cycle = (x: unknown) => isRec(x) && isStr(x.submission) && isStr(x.after)
  const control = (x: unknown) =>
    x === undefined || (isRec(x) && [x.create, x.before, x.after].every(isStr))
  return (
    isStr(v.afterAgain) &&
    isRec(c) &&
    isStr(c.create) &&
    isStr(c.before) &&
    Array.isArray(c.cycles) &&
    c.cycles.length === 2 &&
    c.cycles.every(cycle) &&
    control(c.control)
  )
}
/** Gap 2A: an action-button probe's calibration custody (`CalibratedSubmitterField` of cited ids), every field required. */
const isCalibratedSubmitter = (v: Record<string, unknown>): boolean => {
  const c = v.calibration
  return (
    [v.formKey, v.submitterName, v.submitterValue, v.afterAgain].every(isStr) &&
    isRec(c) &&
    [c.create, c.before, c.submission, c.after].every(isStr)
  )
}
/** Where the probe's body carries the intended value (a closed `kind`: anything else refuses the capsule). */
function isProbeField(v: unknown): boolean {
  if (!isRec(v)) return false
  const tag = closedTagOf(PROBE_FIELDS, v.kind)
  switch (tag) {
    case 'none':
      return true
    case 'request_path':
      return isCodecPath(v.path)
    case 'calibrated_submitter':
      return isCalibratedSubmitter(v)
    case 'calibrated_command':
      return isCalibratedCommand(v)
    case 'unrecognized':
      return false
    default:
      return assertNever(tag)
  }
}
/** K6: a small-domain transition, every arm a cited id and the owner re-read required. */
const isSmallDomainTransition = (v: unknown): boolean =>
  isRec(v) &&
  v.kind === 'small_domain_transition' &&
  [v.create, v.ownerBefore, v.ownerAfter, v.anonControl, v.outsiderControl].every(isStr) &&
  isCodecPath(v.entityPath) &&
  isSmallDomainTarget(v.target) &&
  isRec(v.stability) &&
  v.stability.kind === 're_read' &&
  isStr(v.stability.arm) &&
  isProbeField(v.probeField) &&
  isTenancy(v.outsiderTenancy) &&
  isStrList(v.otherWrites)

const isHandle = (v: unknown): boolean =>
  isRec(v) && ((v.kind === 'string' && isStr(v.value)) || (v.kind === 'number' && isNum(v.value)))
/**
 * PGT5-K6: the cross-tenant custody: host tenancy, the REQUIRED run-wide ledger, an optional entity tenant. The
 * fresh-tenant premise is sealed `unattested` (CC-W1A): replay never re-mints a host provisioning attestation from bytes.
 */
const isCrossCustody = (v: unknown): boolean =>
  isRec(v) &&
  isTenancy(v.victimTenancy) &&
  isRec(v.runWide) &&
  Array.isArray(v.runWide.priorRunExchanges) &&
  v.runWide.priorRunExchanges.every(isLedgerFact) &&
  isKinded(v.runWide.freshTenant, 'unattested') &&
  (v.entityTenant === undefined ||
    (isRec(v.entityTenant) &&
      isCodecPath(v.entityTenant.tenantPath) &&
      isHandle(v.entityTenant.victimTenant) &&
      isHandle(v.entityTenant.actorTenant)))

/** A plain leaf-input record with a closed `kind` discriminant the leaf's own ADT fails closed on. */
const isKinded = (v: unknown, ...kinds: readonly string[]): boolean =>
  isRec(v) && kinds.includes(String(v.kind))

function isFamilyBody(family: FamilyRequest['family'], v: Record<string, unknown>): boolean {
  switch (family) {
    case 'intra_tenant_rbac':
    case 'repeated_transition':
      return (
        isStr(v.probe) &&
        isIntraControl(v.control) &&
        isIntraEntitlement(v.entitlement) &&
        // An authz family's role custody is the outranked-peer denial (the projection pair is read-disclosure only).
        isKinded(v.entitlement, 'outranked_peer_denied') &&
        !isKinded(v.control, 'same_request_withheld') &&
        isEffect(v.effect)
      )
    case 'small_domain_transition':
      // PGT5-K6: the cross-tenant arm is tagged by its custody key (its denials are the effect's own controls).
      if ('crossTenant' in v)
        return isStr(v.probe) && isCrossCustody(v.crossTenant) && isSmallDomainTransition(v.effect)
      return (
        isStr(v.probe) &&
        isIntraControl(v.control) &&
        isIntraEntitlement(v.entitlement) &&
        isKinded(v.entitlement, 'outranked_peer_denied') &&
        !isKinded(v.control, 'same_request_withheld') &&
        isSmallDomainTransition(v.effect)
      )
    case 'sensitive_disclosure':
      return isBoundary(v.boundary) && isDisclosure(v.disclosure)
    case 'stream_wire_event':
      return v.kind === 'async_poll'
        ? isStr(v.carrier) &&
            isBoundary(v.boundary) &&
            isEffect(v.effect) &&
            Array.isArray(v.absences) &&
            v.absences.every(
              a =>
                isKinded(a, 'ws_frame', 'sse_event', 'aux_mail') &&
                isRec(a) &&
                isStr(a.carrier) &&
                isStr(a.termination),
            )
        : v.kind === 'event_plane' &&
            isStr(v.carrier) &&
            isStr(v.victimWrite) &&
            isRec(v.entitlement) &&
            isStr(v.entitlement.ownerRead) &&
            isStr(v.entitlement.actorRead) &&
            isRec(v.event) &&
            isRec(v.event.canary) &&
            isStr(v.event.canary.value)
    case 'browser_exec': {
      const f = v.frame
      const frame =
        isRec(f) &&
        (f.kind === 'opaque_origin_frame' ||
          (f.kind === 'app_origin_frame' && isStr(f.frameLoad)) ||
          (f.kind === 'csp_violation_report' && isStr(f.report)))
      const delivery =
        v.delivery === 'direct_navigation' || v.delivery === 'authorized_stored_write'
          ? isStr(v.probe) &&
            isStr(v.controlTwin) &&
            (v.delivery === 'direct_navigation' || isStr(v.write))
          : v.delivery === 'stored_write' &&
            isBoundary(v.boundary) &&
            isDelta(v.sink) &&
            frame &&
            isKinded(v.nonce, 'settled_prior', 'prior_unsettled')
      return (
        delivery &&
        isRec(v.sinkCustody) &&
        isRec(v.sinkCustody.mint) &&
        isStr(v.sinkCustody.mint.nonce) &&
        (isKinded(v.sinkCustody.execution, 'stored', 'reflected', 'dom') ||
          (isKinded(v.sinkCustody.execution, 'cross_origin_message') &&
            v.delivery === 'direct_navigation' &&
            isRec(v.sinkCustody.execution) &&
            isRec(v.sinkCustody.execution.message)))
      )
    }
    case 'oob_custody': {
      const w = v.window
      const window =
        isRec(w) &&
        (w.kind === 'direct_trigger' || (w.kind === 'stored_trigger' && isStr(w.trigger)))
      return (
        isStr(v.probe) &&
        window &&
        isRec(v.callback) &&
        isKinded(v.callback.canary, 'host_minted', 'model_supplied')
      )
    }
    case 'blind_exec':
      return (
        isStr(v.probe) &&
        isStr(v.literalControl) &&
        isRec(v.exec) &&
        isKinded(v.exec.challenge, 'host_minted', 'model_supplied') &&
        isKinded(v.exec.control, 'observed', 'missing')
      )
    case 'temporal_revocation': {
      const w = v.effectWitness
      const witness =
        isRec(w) &&
        (w.kind === 'revocation_pending' ||
          (w.kind === 'served_then_denied' && isStr(w.servedBefore) && isStr(w.deniedAfter)))
      return (
        isStr(v.revoke) &&
        witness &&
        isStr(v.postRevokeReplay) &&
        isRevocationScope(v.revocationScope) &&
        isCredentialAblation(v.credentialAblation) &&
        isAnonControl(v.control) &&
        (isEffect(v.effect) || isReadReplayEffect(v.effect))
      )
    }
    case 'jwt_oauth_bypass':
      return (
        isStr(v.probe) &&
        isJwtWireCarrier(v.carrier) &&
        isKinded(v.forgery, 'host_forged', 'model_supplied') &&
        isAnonControl(v.control) &&
        (isEffect(v.effect) || isPrivateLeafReadEffect(v.effect))
      )
    case 'missing_authentication':
      return isStr(v.probe) && isAnonReadControl(v.control) && isAnonMutation(v.mutation)
    case 'mixed_op_race':
      return (
        Array.isArray(v.racers) &&
        v.racers.length >= 2 &&
        isStrList(v.racers) &&
        Array.isArray(v.twins) &&
        v.twins.every(isStrList) &&
        isRec(v.race) &&
        isKinded(v.race.stateCustody, 'forked_equal', 'in_place_chain') &&
        isKinded(v.race.invariant, 'single_winner', 'conserved_quantity')
      )
    case 'exported_artifact_read':
      return isExportedArtifactRound(v)
    default:
      return assertNever(family)
  }
}

/** A family capsule: every premise a cited same-epoch union, its family body well-shaped. */
function isFamilyCapsule(family: FamilyRequest['family'], v: Record<string, unknown>): boolean {
  return Array.isArray(v.premises) && v.premises.every(isPremise) && isFamilyBody(family, v)
}

const boundaryControls = (b: Boundary): readonly string[] => {
  const c = b.control
  switch (c.kind) {
    case 'anon_denied':
      return []
    case 'peer_denied':
    case 'role_denied':
    case 'sibling_op_denied':
      return [c.ctrl]
    case 'canonical_op_denied':
      return [c.ctrl, c.peerOwn]
    case 'capability_dominance':
      return [c.dominance.denied]
    case 'policy_toggle_diff':
      return [c.toggle.enforcedBefore, c.toggle.enforcedAfter]
    case 'same_request_withheld':
      return [c.withheld]
    default:
      return assertNever(c)
  }
}
const disclosureAnon = (d: Disclosure): readonly string[] =>
  d.kind === 'secret_mint' ? [d.anonControl] : d.targets.map(t => t.anonControl)

/**
 * One host mint of a causal request and the arm cited as sending it. `effect`: a state-delta marker the probe writes;
 * `planted_secret`: the secret a disclosure claims to leak; `host`: any other host value (`kis-causal-canaries.ts`).
 */
interface CausalMint {
  readonly role: 'effect' | 'planted_secret' | 'host'
  readonly value: string
  readonly sentBy: string | null
}

/** Every host-minted string of the request (a header value it merely carries is no mint). */
export function causalRequestMints(c: KisCausalProofInput): readonly CausalMint[] {
  const deltaMints = (d: Pick<CrossTenantDeltaRequest, 'hostMints' | 'rounds'>): CausalMint[] =>
    d.hostMints.flatMap(({ mintId, value }): CausalMint[] => {
      const sentBy = d.rounds.find(r => r.mintId === mintId)?.write ?? null
      return typeof value === 'string' ? [{ role: 'effect', value, sentBy }] : []
    })
  const secretMints = (d: Disclosure): CausalMint[] =>
    d.kind === 'secret_mint'
      ? [{ role: 'planted_secret', value: d.mint.value, sentBy: d.plant }]
      : []
  const host = (...values: readonly string[]): CausalMint[] =>
    values.map(value => ({ role: 'host', value, sentBy: null }))
  const effectMints = (e: Extract<KisCausalProofInput, { readonly effect: unknown }>['effect']) =>
    e.kind === 'typed_state_delta'
      ? deltaMints(e)
      : e.kind === 'read_disclosure'
        ? secretMints(e.disclosure)
        : []
  switch (c.family) {
    case 'tenancy_canary':
    case 'field_scope_rls':
    case 'tenancy_numeric_delta':
      return deltaMints(c)
    case 'intra_tenant_rbac':
    case 'repeated_transition':
    case 'temporal_revocation':
      return effectMints(c.effect)
    case 'small_domain_transition':
      return []
    case 'jwt_oauth_bypass':
      return [
        ...effectMints(c.effect),
        ...(c.forgery.kind === 'host_forged' ? host(c.forgery.token) : []),
      ]
    case 'sensitive_disclosure':
      return secretMints(c.disclosure)
    case 'stream_wire_event':
      return c.kind === 'async_poll' ? effectMints(c.effect) : host(c.event.canary.value)
    case 'browser_exec':
      return c.delivery === 'stored_write'
        ? [...deltaMints(c.sink), ...host(c.sinkCustody.mint.nonce)]
        : host(c.sinkCustody.mint.nonce)
    case 'oob_custody': {
      const ctl = c.callback.control
      const canaries = [c.callback.canary, ...(ctl.kind === 'observed' ? [ctl.canary] : [])]
      return canaries.flatMap(k => (k.kind === 'host_minted' ? host(k.value) : []))
    }
    case 'blind_exec': {
      const ch = c.exec.challenge
      const ctl = c.exec.control
      return [
        ...(ch.kind === 'host_minted' ? host(...ch.fragments, ch.evaluated) : []),
        ...(ctl.kind === 'observed' && ctl.literal.kind === 'host_minted'
          ? host(ctl.literal.value)
          : []),
      ]
    }
    case 'mixed_op_race': {
      const inv = c.race.invariant
      if (inv.kind !== 'single_winner') return []
      return [inv.burst, ...inv.sequential].flatMap(run =>
        host(...run.slots.map(s => s.canary.value)),
      )
    }
    case 'missing_authentication':
      return c.mutation.kind === 'update' ? deltaMints(c.mutation.delta) : []
    case 'exported_artifact_read':
      return [{ role: 'planted_secret', value: c.canary.value, sentBy: c.plant }]
    default:
      return assertNever(c)
  }
}

/** The capsule's claim ids (probe, anchor, controls, anonymous controls) per family; `transcript` is the ledger. */
export function causalCapsuleClaimsOf(c: KisCausalProofInput): {
  readonly probe: string
  readonly anchor: string | null
  readonly controls: readonly string[]
  readonly anonControls: readonly string[]
} {
  const claims = (
    probe: string,
    anchor: string | null,
    controls: readonly string[],
    anon: readonly string[] = [],
  ) => ({
    probe,
    anchor,
    controls,
    anonControls: anon,
  })
  switch (c.family) {
    case 'tenancy_canary':
    case 'field_scope_rls':
    case 'tenancy_numeric_delta':
      return claims(c.probe, c.create, [c.outsider.exchangeId], [c.anon])
    case 'intra_tenant_rbac':
    case 'repeated_transition':
      return claims(c.probe, c.entitlement.victim, peerControlIds(c.entitlement))
    case 'small_domain_transition':
      return claims(
        c.probe,
        c.effect.create,
        [
          ...('crossTenant' in c ? [] : peerControlIds(c.entitlement)),
          c.effect.outsiderControl,
          // CC-R4 Item 3: a canonical outsider's capability twin is a cited control arm.
          ...(c.effect.outsiderPeerOwn === undefined ? [] : [c.effect.outsiderPeerOwn]),
        ],
        [c.effect.anonControl],
      )
    case 'sensitive_disclosure':
      return claims(
        c.boundary.probe,
        null,
        boundaryControls(c.boundary),
        disclosureAnon(c.disclosure),
      )
    case 'browser_exec':
      return c.delivery === 'stored_write'
        ? claims(c.boundary.probe, c.sink.create, boundaryControls(c.boundary))
        : claims(c.probe, null, [c.controlTwin])
    case 'stream_wire_event':
      return c.kind === 'async_poll'
        ? claims(
            c.carrier,
            c.boundary.probe,
            c.absences.map(a => a.carrier),
          )
        : claims(c.carrier, c.victimWrite, [])
    case 'oob_custody':
      return claims(c.probe, c.window.kind === 'stored_trigger' ? c.window.trigger : null, [])
    case 'blind_exec':
      return claims(c.probe, null, [c.literalControl])
    case 'temporal_revocation':
      return claims(
        c.postRevokeReplay,
        c.revoke,
        [
          ...scopeArmIds(c.revocationScope),
          ...ablationArmIds(c.credentialAblation ?? { kind: 'single_atom' }),
        ],
        [c.control.ctrl],
      )
    case 'jwt_oauth_bypass':
      return claims(c.probe, null, [], [c.control.ctrl])
    case 'mixed_op_race':
      return claims(c.racers[0], null, c.twins.flat())
    case 'missing_authentication':
      return claims(
        c.probe,
        c.mutation.kind === 'update' ? c.mutation.delta.create : c.mutation.create,
        [c.control.outsiderRead],
        [c.control.anonRead],
      )
    case 'exported_artifact_read': {
      const refusals = refusalControlsOf(c.probeCustody)
      return claims(
        c.probe,
        c.plant,
        refusals === null ? [] : [refusals.outsiderSourceDenied, refusals.outsiderExportDenied],
        [
          c.anonPlantDenied,
          c.anonExportDenied,
          c.anonSourceDenied,
          c.anonSourceDeniedAfter,
          ...(c.probeCustody.kind === 'outsider_tenant' ? [c.probeCustody.anonProbeDenied] : []),
        ],
      )
    }
    default:
      return assertNever(c)
  }
}

/** C108: an outranked peer's cited denial arms and the actor's scope twin (every one a control of the claim). */
function peerControlIds(e: {
  readonly peer: VisibilityDenial<string>
  readonly actorScopeTwinDenial: string
}): readonly string[] {
  return [...visibilityDenialArms(e.peer).all, e.actorScopeTwinDenial]
}

function assertNever(x: never): never {
  throw new TypeError(`kis: unhandled causal capsule arm ${JSON.stringify(x)}`)
}

/** The kernel's own leaf reason of a miss (its `:arm` suffix cut); `null`: confirmed, or an obligation-tree miss. */
export function causalLeafReasonOf(r: CausalProofFacadeResult): string | null {
  if (r.ok || 'cause' in r.unsat) return null
  return r.unsat.reason.split(':', 1)[0] || null
}

/** The one verdict projection of a causal evaluation (capture and replay both key on it). */
export function causalKisVerdictOf(r: CausalProofFacadeResult): {
  readonly confirmed: boolean
  readonly reasonCode: string | null
  readonly reason: string
} {
  // Projects the kernel's own `ok` bit (no host-minted verdict literal).
  if (r.ok) return { confirmed: r.ok, reasonCode: null, reason: r.verdict.reason }
  const u = r.unsat
  const miss =
    'cause' in u
      ? obligationMissCode(u)
      : u.kind === 'adapter'
        ? `${u.family}:${u.reason}`
        : `${u.primitive}:${u.reason}`
  return { confirmed: false, reasonCode: r.rejectCode, reason: `causal ${r.rejectCode} (${miss})` }
}
