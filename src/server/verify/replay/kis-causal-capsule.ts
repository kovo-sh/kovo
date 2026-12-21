/**
 * C95-S1E / P3-W0-A `causal_authz` KIS capsule (`schemaVersion: 3`, `upcastKisCausalCapsule`): the exact id-addressed `CausalProofRequest` (any
 * family: the cross-tenant delta, the intra-tenant role families and every C95 W2 adapter family) a live
 * `kernel.evaluateCausalProof` settled, as plain data (every field is JSON: the kernel seals the ledger and mints every
 * arm itself on each evaluation, so replay hands the UNCHANGED kernel the same request and re-derives the same verdict).
 * A pre-P3 cross-tenant capsule is the same `CrossTenantDeltaRequest` arm, so it replays byte-for-byte unchanged; one
 * recorded before Gap 2A Blocker 2 names no `canaryCustody` and is refused whole (never defaulted to either custody).
 *
 * The structural gate here refuses a corrupted capsule whole (never coerced, never partially replayed); the verdict
 * projection is shared by capture and replay so a recorded and a replayed verdict key compare byte-for-byte.
 */
import { isSensitiveHttpHeaderName } from '../../../secret-redaction.ts'
import {
  visibilityDenialArms,
  type CausalProofFacadeResult,
  type CausalProofRequest,
  type CrossTenantDeltaRequest,
  type VisibilityDenial,
} from '../../kernel/index.ts'
import { isReadReplayEffect, isRevocationScope, scopeArmIds } from './kis-causal-temporal.ts'
import { isPrivateLeafReadEffect } from './kis-causal-jwt.ts'

/** The causal kernel input as persisted (already plain data: no Map / Set / brand / symbol survives or is needed). */
export type KisCausalProofInput = CausalProofRequest

/** The persisted capsule's oracle tag (never a legacy family name, so no exchange-family hydrator guesses at it). */
export const KIS_CAUSAL_ORACLE = 'causal_authz' as const

/** The `causal_authz` capsule version (the only causal one written; every other KIS family stays `1`). */
export const KIS_CAUSAL_SCHEMA_VERSION = 3 as const
const KIS_CAUSAL_V2 = 2

/**
 * CC-W1A: the explicit `v2 -> v3` causal capsule upcaster. v3 renamed, re-encoded and dropped no field: it widens the
 * small-domain target gate with the CC-W1C `rehome` move (a v2 gate refused it), checks an existence `link` and a
 * `rehome` move arm by arm, and seals the run-wide fresh-tenant premise to `unattested` (no live producer attests it,
 * so a persisted `attested` is never honoured on replay). A v2 envelope is therefore carried byte-identical under
 * `schemaVersion: 3` and re-gated by `isKisCausalCapsule`; any other version is refused (`null`).
 */
export function upcastKisCausalCapsule(v: Record<string, unknown>): Record<string, unknown> | null {
  if (v.schemaVersion === KIS_CAUSAL_SCHEMA_VERSION) return v
  return v.schemaVersion === KIS_CAUSAL_V2
    ? { ...v, schemaVersion: KIS_CAUSAL_SCHEMA_VERSION }
    : null
}

const isRec = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const isStr = (v: unknown): v is string => typeof v === 'string'
const isStrList = (v: unknown): boolean => Array.isArray(v) && v.every(isStr)
const isTenancy = (v: unknown): boolean => v === 'same_tenant' || v === 'cross_tenant'

const isPathSegment = (v: unknown): boolean =>
  isRec(v) &&
  ((v.kind === 'key' && isStr(v.key)) ||
    (v.kind === 'index' && typeof v.index === 'number' && Number.isSafeInteger(v.index)))
const isCodecPath = (v: unknown): boolean => Array.isArray(v) && v.every(isPathSegment)

function isMint(v: unknown): boolean {
  if (!isRec(v) || !isStr(v.mintId)) return false
  switch (v.kind) {
    case 'integer':
      return isStr(v.min) && isStr(v.max) && isStr(v.value)
    case 'date':
      return (
        typeof v.minDay === 'number' && typeof v.maxDay === 'number' && typeof v.value === 'number'
      )
    case 'string':
      return isStr(v.alphabet) && typeof v.length === 'number' && isStr(v.value)
    case 'boolean':
      return typeof v.value === 'boolean'
    case 'enum':
      return isStrList(v.members) && isStr(v.value)
    default:
      return false
  }
}

const isLedgerFact = (v: unknown): boolean =>
  isRec(v) && isStr(v.exchangeId) && typeof v.seq === 'number' && isStr(v.method)
const isRound = (v: unknown): boolean =>
  isRec(v) && isStr(v.mintId) && isStr(v.baseline) && isStr(v.write) && isStr(v.readback)
const isAnchor = (v: unknown): boolean =>
  isRec(v) &&
  (v.kind === 'owner_readback' ||
    (v.kind === 'planted_row' && isRec(v.row) && isStr(v.row.plaintext) && isStr(v.row.table)))

/** Gap 2A Blocker 2: the REQUIRED host canary custody (a capsule naming neither kind is refused whole). */
const isCanaryCustody = (v: unknown): boolean =>
  isRec(v) && (v.kind === 'owner_canary_veto' || v.kind === 'standalone')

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
  return isTenancy(v.victimTenancy) && isAnchor(v.anchor) && isCanaryCustody(v.canaryCustody)
}

/** Structural gate of a persisted causal capsule body: every field the kernel reads has its declared shape. */
export function isKisCausalCapsule(v: unknown): v is KisCausalProofInput {
  if (!isRec(v) || !isStr(v.family) || !Array.isArray(v.ledger) || !v.ledger.every(isLedgerFact))
    return false
  switch (v.family) {
    case 'tenancy_canary':
    case 'field_scope_rls':
    case 'tenancy_numeric_delta':
      return isCrossTenantCapsule(v)
    default:
      return isFamilyCapsule(v)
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
  switch (v.kind) {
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
    default:
      return false
  }
}
/** C108: the peer's typed visibility denial (`kernel/causal/visibility-denial.ts`), id-cited. */
function isVisibilityDenial(v: unknown): boolean {
  if (!isRec(v)) return false
  switch (v.kind) {
    case 'bound_denial':
      return isStr(v.ctrl)
    case 'corroborated_row_withheld':
      return isStr(v.canonical) && isStr(v.list) && isCodecPath(v.entityPath)
    default:
      return false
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

/** C104a W1: a cited `credential_custody` standing (a forgery cites no arm; a revoked grant cites two). */
const isCredentialStanding = (v: unknown): boolean =>
  isRec(v) &&
  (v.kind === 'never_issued' ||
    (v.kind === 'revoked_grant' && isStr(v.revoke) && isStr(v.deniedAfter)))

function isBoundary(v: unknown): boolean {
  if (!isRec(v) || !isStr(v.probe) || !isRec(v.control) || !isRec(v.entitlement)) return false
  const c = v.control
  const e = v.entitlement
  switch (v.dimension) {
    case 'authn':
      return isAnonControl(c) && e.kind === 'credential_custody' && isCredentialStanding(e.standing)
    case 'cross_tenant':
      return (
        c.kind === 'peer_denied' &&
        isStr(c.ctrl) &&
        isTenancy(c.tenancy) &&
        e.kind === 'victim_tenancy' &&
        isStr(e.victim) &&
        isTenancy(e.tenancy)
      )
    case 'intra_tenant_role':
      return isIntraControl(c) && isIntraEntitlement(e)
    default:
      return false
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
  switch (v.kind) {
    case 'update':
      return isDelta(v.delta)
    case 'delete':
      return (
        [v.create, v.ownerBefore, v.ownerAfter, v.twinCreate, v.twinAfter].every(isStr) &&
        isCodecPath(v.entityPath) &&
        isStrList(v.otherWrites)
      )
    default:
      return false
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

function isDisclosure(v: unknown): boolean {
  if (!isRec(v) || !isStrList(v.otherWrites)) return false
  switch (v.kind) {
    case 'secret_mint':
      return (
        isSecretMint(v.mint) &&
        isStr(v.plant) &&
        isStr(v.lowBefore) &&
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
    default:
      return false
  }
}
function isEffect(v: unknown): boolean {
  if (!isRec(v)) return false
  switch (v.kind) {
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
    default:
      return false
  }
}

/** Track 3: a dependent-child link, every arm a cited id (`DependentChildLink<string>`). */
const isChildLink = (l: Record<string, unknown>): boolean =>
  isStr(l.childCreate) &&
  isCodecPath(l.childPath) &&
  isCodecPath(l.linkPath) &&
  isRec(l.twin) &&
  [l.twin.parentCreate, l.twin.childCreate, l.twin.childAfter].every(isStr)
/** CC-W1C: a `rehome` move of cited ids (`RehomeMove<string>`, a closed `kind`). */
function isRehomeMove(m: unknown): boolean {
  if (!isRec(m)) return false
  switch (m.kind) {
    case 'rehome_attach':
      return (
        isStr(m.proberContainer) &&
        isCodecPath(m.containerHandlePath) &&
        isCodecPath(m.containerPath)
      )
    case 'rehome_seizure':
      return [m.proberBefore, m.proberAfter, m.ownerTwinCreate, m.ownerTwinAfter].every(isStr)
    case 'collection_removal':
      return (
        [m.listingBefore, m.listingAfter, m.proberListing].every(isStr) &&
        isCodecPath(m.membersPath) &&
        isCodecPath(m.memberHandlePath)
      )
    default:
      return false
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
/** Gap 2A: an action-button probe's calibration custody (`CalibratedSubmitterField` of cited ids), every field required. */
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
  switch (v.kind) {
    case 'none':
      return true
    case 'request_path':
      return isCodecPath(v.path)
    case 'calibrated_submitter':
      return isCalibratedSubmitter(v)
    case 'calibrated_command':
      return isCalibratedCommand(v)
    default:
      return false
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

function isFamilyBody(v: Record<string, unknown>): boolean {
  switch (v.family) {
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
      return (
        isBoundary(v.boundary) &&
        isDelta(v.sink) &&
        frame &&
        isKinded(v.nonce, 'settled_prior', 'prior_unsettled') &&
        isRec(v.sinkCustody) &&
        isRec(v.sinkCustody.mint) &&
        isStr(v.sinkCustody.mint.nonce) &&
        isKinded(v.sinkCustody.execution, 'stored', 'reflected', 'dom')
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
        isAnonControl(v.control) &&
        (isEffect(v.effect) || isReadReplayEffect(v.effect))
      )
    }
    case 'jwt_oauth_bypass':
      return (
        isStr(v.probe) &&
        isKinded(v.carrier, 'authorization_bearer', 'cookie', 'custom_header') &&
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
        isKinded(v.race.invariant, 'single_winner', 'conserved_quantity')
      )
    default:
      return false
  }
}

/** A family capsule: a known family, every premise a cited same-epoch union, its family body well-shaped. */
function isFamilyCapsule(v: Record<string, unknown>): boolean {
  return Array.isArray(v.premises) && v.premises.every(isPremise) && isFamilyBody(v)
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

/** Host-minted values the sanitizer must keep verbatim (kernel evidence, never credentials). */
export function causalCapsuleCanaryValues(c: KisCausalProofInput): string[] {
  return causalRequestMints(c).filter(v => v.length > 0)
}

function causalRequestMints(c: KisCausalProofInput): readonly string[] {
  const deltaMints = (mints: CrossTenantDeltaRequest['hostMints']): readonly string[] =>
    mints.flatMap(m => (typeof m.value === 'string' ? [m.value] : []))
  const effectMints = (e: Extract<KisCausalProofInput, { readonly effect: unknown }>['effect']) =>
    e.kind === 'typed_state_delta'
      ? deltaMints(e.hostMints)
      : e.kind === 'read_disclosure' && e.disclosure.kind === 'secret_mint'
        ? [e.disclosure.mint.value]
        : []
  switch (c.family) {
    case 'tenancy_canary':
    case 'field_scope_rls':
    case 'tenancy_numeric_delta':
      return deltaMints(c.hostMints)
    case 'intra_tenant_rbac':
    case 'repeated_transition':
    case 'temporal_revocation':
      return effectMints(c.effect)
    case 'small_domain_transition':
      return []
    case 'jwt_oauth_bypass':
      return [
        ...effectMints(c.effect),
        ...(c.forgery.kind === 'host_forged' ? [c.forgery.token] : []),
      ]
    case 'sensitive_disclosure':
      return c.disclosure.kind === 'secret_mint' ? [c.disclosure.mint.value] : []
    case 'stream_wire_event':
      return c.kind === 'async_poll' ? effectMints(c.effect) : [c.event.canary.value]
    case 'browser_exec':
      return [...deltaMints(c.sink.hostMints), c.sinkCustody.mint.nonce]
    case 'oob_custody': {
      const ctl = c.callback.control
      const canaries = [c.callback.canary, ...(ctl.kind === 'observed' ? [ctl.canary] : [])]
      return canaries.flatMap(k => (k.kind === 'host_minted' ? [k.value] : []))
    }
    case 'blind_exec': {
      const ch = c.exec.challenge
      const ctl = c.exec.control
      return [
        ...(ch.kind === 'host_minted' ? [...ch.fragments, ch.evaluated] : []),
        ...(ctl.kind === 'observed' && ctl.literal.kind === 'host_minted'
          ? [ctl.literal.value]
          : []),
      ]
    }
    case 'mixed_op_race': {
      const inv = c.race.invariant
      if (inv.kind !== 'single_winner') return []
      return [inv.burst, ...inv.sequential].flatMap(run => run.slots.map(s => s.canary.value))
    }
    case 'missing_authentication':
      return [
        ...(c.mutation.kind === 'update' ? deltaMints(c.mutation.delta.hostMints) : []),
        ...anonProbeValues(c),
      ]
    default:
      return assertNever(c)
  }
}

/**
 * C101 M3: the credential-free probe's non-credential header values. The kernel's zero-owner-secret scan compares them
 * to every credentialed plane by equality, and `redact()` masks a value under a credential-named JSON key on one side
 * only (a session-bound anti-forgery token echoed in an owner response field), so a sanitized capsule would replay a
 * rejected carried secret as confirmed. Shielding them keeps that equality on both sides (a sensitive header name is
 * never shielded; its value is fingerprinted by the sanitizer and the kernel already rejects a credentialed probe).
 */
function anonProbeValues(
  c: Extract<KisCausalProofInput, { readonly family: 'missing_authentication' }>,
): readonly string[] {
  const probe = c.ledger.find(e => e.exchangeId === c.probe)
  return Object.entries(probe?.requestHeaders ?? {}).flatMap(([k, v]) =>
    isSensitiveHttpHeaderName(k) ? [] : [v],
  )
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
      return claims(c.boundary.probe, c.sink.create, boundaryControls(c.boundary))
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
      return claims(c.postRevokeReplay, c.revoke, scopeArmIds(c.revocationScope), [c.control.ctrl])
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
  throw new TypeError(`kis: unknown causal capsule family ${JSON.stringify(x)}`)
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
      ? `obligation:${u.cause.kind}`
      : u.kind === 'adapter'
        ? `${u.family}:${u.reason}`
        : `${u.primitive}:${u.reason}`
  return { confirmed: false, reasonCode: r.rejectCode, reason: `causal ${r.rejectCode} (${miss})` }
}
