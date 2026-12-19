/**
 * C95 K2-W3: the authorization convergence bridge (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex,
 * zero-wordlist). `settleCausalAuthz` settles the authz families on `evaluateCausalProof`:
 *  - `cross_tenant` (`tenancy_canary`, `field_scope_rls`, `tenancy_numeric_delta`): the outsider `NegControl` plus a
 *    REQUIRED anonymous denial of the same request (a public or shared anchor serves anyone, so an outsider denial
 *    alone never shows a tenant line), host persona custody of the victim's tenant (the victim is derived from the
 *    effect, never declared twice), and an owner readback or a host-planted row anchor.
 *  - `intra_tenant_role` (`intra_tenant_rbac`, `repeated_transition`): the dimension-typed control, the host-ranked
 *    `ActorEntitlement<'intra_tenant_role'>` (an outranking same-tenant peer bound-denied the probe's own request) and
 *    the premise handoffs (`verifyConfirmedPremise`), all judged by the evaluator.
 * The evaluator runs first and unchanged: this bridge never credits anything it did not, it only adds vetoes, each a
 * fail-closed obligation over ONE sealed projection:
 *  - `control_state_stale`: every denial arm (outsider, anon, role / sibling denial, dominance denial, entitlement
 *    peer) is recorded after the victim's create, and no poisoning exchange lies between it and the probe (an owner
 *    share or re-grant after the denial makes it a stale contrast);
 *  - `effect_entity_regranted`: no poisoning exchange between the victim's create and the first baseline (an owner
 *    grant there makes the later write sanctioned);
 *  - `effect_window_intruded`: no poisoning exchange between the first baseline and the last readback;
 *  - `readback_not_owner`: a cross-tenant readback is the victim creator's own read (host-attested owner readback);
 *  - `outsider_is_victim`: the cross-tenant outsider's principal is contradicted against the victim's (a third party);
 *  - intra-tenant (every caller, QA-36471066E n2): `peer_is_owner` (CE-05 maker-checker) and the dose binding (CE-06:
 *    served same-object > 1-bit draws; n6: the counter read addresses the probe's target or an ancestor of it).
 * The poisoning set is derived, never declared: every exchange of the host ledger (the broker's complete origin record
 * over the proof span) that the proof does not name, unless it is a decoded safe read answered without a redirect and
 * without `Set-Cookie`. R3-05: a redirect-answered safe read (with or without credentials, with or without a cookie) is
 * the capability-link shape (an email-bound invite-accept link redeemed server-side), so it poisons. An undecodable
 * operation or an unobserved header plane poisons (fail closed). A `planted_row` anchor additionally binds the host
 * seed exactly: the create response's handle IS the planted primary key (typed, positional), every round read addresses
 * it as an exact request path segment, and the first baseline holds the planted plaintext at the field path.
 * Failures keep the evaluator's typed UNSAT: `rejectCode` is a `CausalRejectCode` (already lattice-classified), and
 * `unsat.nextMove` is the obligation IR's injective cause move or the stage's single primitive move, so host
 * auto-arming can supply the missing control, readback or quiet window without glue.
 */
import { sealLiveEvidenceView } from '../../evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../../fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../../fact-graph/types.ts'
import { all, evaluateObligationTree, need, quiet } from '../../primitives/obligation-core.ts'
import {
  foldSealedOutcome,
  outcomeAdmits,
  outcomeIsClientRejection,
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import { credentialHeaderEntries } from '../../support/request-credentials.ts'
import {
  boundedContains,
  causalGrantProvenanceVeto,
  FRESH_TENANTS_UNATTESTED,
  type FreshTenantAttestation,
  type ProvenanceExchange,
} from '../../support/tenancy-grant-provenance.ts'
import { decodeOnce } from '../../support/compute-expr-wire.ts'
import { crossTenantGrantWindow, type CrossTenantGrantWindowInput } from './grant-window-hops.ts'
import type { HostDeltaMint } from '../delta-witness.ts'
import type { CodecPath } from '../entity-binding.ts'
import { createdLocationNames } from '../entity-request-custody.ts'
import {
  evaluateCausalProof,
  type CausalEffect,
  type CausalPrimitiveMiss,
  type CausalProofEvaluation,
  type CausalProofSpec,
  type CausalRejectCode,
  type CausalStageMoveByCode,
  type CausalUnsat,
  type SmallDomainTransitionEffect,
} from '../evaluator.ts'
import { dischargeNegControl, type NegControlReject, type PersonaTenancy } from '../neg-control.ts'
import type { PremiseHandoff } from '../premise-chain.ts'
import { visibilityDenialArms } from '../visibility-entitlement.ts'
import {
  assertNever,
  effectWindow,
  denialArms,
  servedControlArms,
  poisons,
  sealedResponseJson,
  sealedLeafAt,
  pathSegments,
  citeDelta,
  entityOriginOf,
  bodyText,
  isPlantedReadAnchor,
  armMayTouchPlantedRow,
  isCleanClientRejection,
  controlFirstMiss,
  victimTenancyOf,
  type AuthzFamily,
  type PlantedRow,
  type AuthzCausalInput,
  type AuthzCausalSettlement,
  type Fail,
  type EffectWindow,
  type EntityTenantBinding,
  type CrossTenantDeltaRequest,
  type Arms,
} from './authz-causal-bridge-helpers.ts'
export { poisons } from './authz-causal-bridge-helpers.ts'
export type {
  CrossTenantAuthzFamily,
  IntraTenantRoleAuthzFamily,
  IntraTenantBridgeControl,
  IntraTenantBridgeEntitlement,
  AuthzFamily,
  PlantedRow,
  VictimAnchor,
  AuthzCausalInput,
  AuthzCausalSettlement,
  CitedDeltaRound,
  CitedTypedStateDelta,
  RunWideProvenance,
  EntityTenantBinding,
  CrossTenantDeltaRequest,
} from './authz-causal-bridge-helpers.ts'

/** The one boundary each family claims (a decoded or cast input pairing any other fails closed). */
const FAMILY_DIMENSION: { readonly [F in AuthzFamily]: AuthzCausalInput['dimension'] } =
  Object.freeze({
    tenancy_canary: 'cross_tenant',
    field_scope_rls: 'cross_tenant',
    tenancy_numeric_delta: 'cross_tenant',
    intra_tenant_rbac: 'intra_tenant_role',
    repeated_transition: 'intra_tenant_role',
  })

// Mirror of the evaluator's stage moves (typed by its exported table, so a drift is a `tsc` error).
const STAGE_MOVE: CausalStageMoveByCode = Object.freeze({
  causal_spec_malformed: 'cite_projected_arms',
  causal_boundary_uncontrolled: 'witness_dimension_control',
  causal_effect_unwitnessed: 'redraw_host_entropy',
  causal_premise_unmet: 'reobserve_premise',
})

const fail = (rejectCode: CausalRejectCode, unsat: CausalUnsat): Fail =>
  Object.freeze({ ok: false, confirmed: false, rejectCode, unsat })
const primitiveMiss = (
  code: CausalRejectCode,
  primitive: CausalPrimitiveMiss['primitive'],
  reason: string,
): Fail =>
  fail(
    code,
    Object.freeze({ ok: false, kind: 'primitive', primitive, reason, nextMove: STAGE_MOVE[code] }),
  )

const CONTROL_AFTER_CREATE = all(
  need({ kind: 'before', a: 'create', b: 'ctrl' }, 'control_state_stale'),
)
const CONTROL_FIRST = all(need({ kind: 'before', a: 'ctrl', b: 'probe' }, 'control_state_stale'))
const CONTROL_QUIET_FIRST = all(quiet('ctrl', 'probe', 'poison', 'control_state_stale'))
const CONTROL_QUIET_LATER = all(
  need({ kind: 'before', a: 'probe', b: 'ctrl' }, 'control_state_stale'),
  quiet('probe', 'ctrl', 'poison', 'control_state_stale'),
)
const ENTITY_QUIET = all(quiet('create', 'baseline', 'poison', 'effect_entity_regranted'))
const EFFECT_QUIET = all(quiet('baseline', 'readback', 'poison', 'effect_window_intruded'))
/**
 * R3-05: the outsider is a THIRD principal. The victim is truthfully cross-tenant to the actor too, so the victim's own
 * denial (an owner locked out of their own submission that any other user may edit) shows no tenant line.
 */
const OUTSIDER_NOT_VICTIM = all(
  need(
    { kind: 'neg_control', a: 'victim', ctrl: 'ctrl', dimension: 'principal' },
    'outsider_is_victim',
  ),
)
const OWNER_READBACK = all(
  need({ kind: 'same', a: 'create', b: 'readback', axis: ['principal'] }, 'readback_not_owner'),
)

function boundaryMiss(reject: NegControlReject): Fail {
  if (reject.reason === 'obligation_unsat')
    return fail('causal_boundary_uncontrolled', reject.unsat)
  const reason =
    reject.reason === 'control_not_denied' ? `control_not_denied:${reject.gap}` : reject.reason
  return primitiveMiss('causal_boundary_uncontrolled', 'neg_control', reason)
}

function obligation(
  p: FactEvidenceProjection,
  code: CausalRejectCode,
  spec:
    | typeof CONTROL_AFTER_CREATE
    | typeof CONTROL_QUIET_FIRST
    | typeof CONTROL_QUIET_LATER
    | typeof ENTITY_QUIET
    | typeof EFFECT_QUIET
    | typeof OUTSIDER_NOT_VICTIM
    | typeof OWNER_READBACK,
  arms: Readonly<Record<string, string>>,
  poison: readonly string[],
): Fail | null {
  const r = evaluateObligationTree(spec, p.view, { arms, groups: { poison } })
  return r.ok ? null : fail(code, r)
}

/** Every denial still holds at the probe: recorded after the create, no poisoning exchange between it and the probe. */
function staleControlMiss(
  p: FactEvidenceProjection,
  probeArm: CustodyArm,
  denials: readonly CustodyArm[],
  window: EffectWindow,
  poison: readonly string[],
): Fail | null {
  const probe = probeArm.fact.exchangeId
  for (const ctrl of denials) {
    const arms = { ctrl: ctrl.fact.exchangeId, probe }
    if (window.create !== null) {
      const created = { ...arms, create: window.create.fact.exchangeId }
      const miss = obligation(p, 'causal_boundary_uncontrolled', CONTROL_AFTER_CREATE, created, [])
      if (miss !== null) return miss
    }
    const first = evaluateObligationTree(CONTROL_FIRST, p.view, { arms, groups: {} }).ok
    const miss = obligation(
      p,
      'causal_boundary_uncontrolled',
      first ? CONTROL_QUIET_FIRST : CONTROL_QUIET_LATER,
      arms,
      poison,
    )
    if (miss !== null) return miss
  }
  return null
}

/** The window from the victim's create through the last readback holds no poisoning exchange. */
function effectWindowMiss(
  p: FactEvidenceProjection,
  window: EffectWindow,
  poison: readonly string[],
): Fail | null {
  const span = {
    baseline: window.baseline.fact.exchangeId,
    readback: window.readback.fact.exchangeId,
  }
  if (window.create !== null) {
    const arms = { create: window.create.fact.exchangeId, baseline: span.baseline }
    const miss = obligation(p, 'causal_effect_unwitnessed', ENTITY_QUIET, arms, poison)
    if (miss !== null) return miss
  }
  return obligation(p, 'causal_effect_unwitnessed', EFFECT_QUIET, span, poison)
}

const plantedMiss = (reason: string): Fail =>
  primitiveMiss('causal_effect_unwitnessed', 'typed_state_delta', reason)

/** The host seed's planted row is exactly the delta's victim entity, read by its primary key, holding the plaintext. */
function plantedRowMiss(
  p: FactEvidenceProjection,
  row: PlantedRow,
  effect: Extract<CausalEffect, { readonly kind: 'typed_state_delta' }>,
  reads: readonly CustodyArm[],
): Fail | null {
  if (row.table.length === 0 || row.plaintext.length === 0)
    return primitiveMiss('causal_spec_malformed', 'spec', 'planted_row_unnamed')
  // The evaluator already bound the create's handle at `entityPath` (identifier-shaped); it must BE the planted key.
  const handle = sealedLeafAt(p, effect.create, effect.entityPath)
  if (handle === null || handle.kind !== row.pk.kind || handle.value !== row.pk.value)
    return plantedMiss('planted_pk_unbound')
  const pk = String(row.pk.value)
  if (!reads.every(r => pathSegments(r.fact.pathAndQuery).includes(pk)))
    return plantedMiss('planted_pk_segment_unbound')
  const first = effect.rounds[0]
  if (first === undefined) return plantedMiss('planted_plaintext_unread')
  const planted = sealedLeafAt(p, first.baseline, effect.fieldPath)
  return planted !== null && planted.kind === 'string' && planted.value === row.plaintext
    ? null
    : plantedMiss('planted_plaintext_unread')
}

/**
 * Cross-tenant anchors: the outsider a third principal (never the victim), an anon denial of the same request, every
 * readback the owner's own, a planted row if named.
 */
function crossTenantMiss(
  p: FactEvidenceProjection,
  input: Extract<AuthzCausalInput, { readonly dimension: 'cross_tenant' }>,
  window: EffectWindow,
): Fail | null {
  const third = {
    victim: window.victim.fact.exchangeId,
    ctrl: input.outsider.ctrl.fact.exchangeId,
  }
  const victimDenied = obligation(p, 'causal_boundary_uncontrolled', OUTSIDER_NOT_VICTIM, third, [])
  if (victimDenied !== null) return victimDenied
  const anon = dischargeNegControl(
    p,
    { dimension: 'authn', probe: input.probe },
    { kind: 'anon_denied', ctrl: input.anon },
  )
  if (!anon.ok) return boundaryMiss(anon.reject)
  const unordered = controlFirstMiss(p, input, window.victim)
  if (unordered !== null) return unordered
  const effect = input.effect
  if (effect.kind !== 'typed_state_delta') return null
  for (const round of effect.rounds) {
    const arms = { create: effect.create.fact.exchangeId, readback: round.readback.fact.exchangeId }
    const miss = obligation(p, 'causal_effect_unwitnessed', OWNER_READBACK, arms, [])
    if (miss !== null) return miss
  }
  switch (input.anchor.kind) {
    case 'owner_readback':
      return null
    case 'planted_row':
      return plantedRowMiss(p, input.anchor.row, effect, window.reads)
    default:
      return assertNever(input.anchor)
  }
}

/** The family's evaluator spec (the cross-tenant victim is the effect's own victim arm, never declared twice). */
function evaluateFamily(
  input: AuthzCausalInput,
  window: EffectWindow,
  p: FactEvidenceProjection,
): CausalProofEvaluation {
  switch (input.dimension) {
    case 'cross_tenant': {
      const spec: CausalProofSpec<'cross_tenant'> = {
        claim: { dimension: 'cross_tenant', probe: input.probe },
        control: input.outsider,
        entitlement: victimTenancyOf(input, window.victim),
        effect: input.effect,
        premises: input.premises,
      }
      return evaluateCausalProof(spec, p)
    }
    case 'intra_tenant_role': {
      const spec: CausalProofSpec<'intra_tenant_role'> = {
        claim: { dimension: 'intra_tenant_role', probe: input.probe },
        control: input.control,
        entitlement: input.entitlement,
        effect: input.effect,
        premises: input.premises,
      }
      return evaluateCausalProof(spec, p)
    }
    default:
      return assertNever(input)
  }
}

/** Spec integrity the evaluator does not see: family/dimension pairing, entity origin custody, owned anon/ledger, complete ledger. */
function specMiss(
  p: FactEvidenceProjection,
  input: AuthzCausalInput,
  named: ReadonlySet<string>,
): Fail | null {
  const family: AuthzFamily = input.family
  if (!Object.hasOwn(FAMILY_DIMENSION, family) || FAMILY_DIMENSION[family] !== input.dimension)
    return primitiveMiss('causal_spec_malformed', 'spec', 'family_dimension_mismatch')
  // R3-05: host_planted entity custody requires a cross-tenant planted_row anchor naming the exact same primary key.
  if (
    input.effect.kind === 'typed_state_delta' &&
    input.effect.entityOrigin.kind === 'host_planted'
  ) {
    const pk = input.effect.entityOrigin.pk
    const matches =
      input.dimension === 'cross_tenant' &&
      input.anchor.kind === 'planted_row' &&
      input.anchor.row.pk.kind === pk.kind &&
      input.anchor.row.pk.value === pk.value
    if (!matches) return primitiveMiss('causal_spec_malformed', 'spec', 'entity_origin_mismatch')
  }
  if (input.dimension === 'cross_tenant' && !p.owns(input.anon))
    return primitiveMiss('causal_spec_malformed', 'spec', 'arm_foreign')
  if (!input.ledger.every(arm => p.owns(arm)))
    return primitiveMiss('causal_spec_malformed', 'spec', 'arm_foreign')
  const recorded = new Set(input.ledger.map(arm => arm.fact.exchangeId))
  return [...named].every(id => recorded.has(id))
    ? null
    : primitiveMiss('causal_spec_malformed', 'spec', 'ledger_incomplete')
}

/**
 * R3-05: a host-planted row existed before the run started (its `create` is a victim read, not a birth), so
 * `ENTITY_QUIET` (`anchor..baseline`) misses any pre-anchor owner share / grant / redirect that authorized the probe.
 * Veto any unnamed non-refused poisoning exchange not surely after `anchor` that may address or redirect onto `pk`.
 */
function preAnchorPlantedRowMiss(
  p: FactEvidenceProjection,
  effect: CausalEffect,
  ledger: readonly CustodyArm[],
  named: ReadonlySet<string>,
): Fail | null {
  if (!isPlantedReadAnchor(p, effect)) return null
  const anchor = effect.create
  const pk = effect.entityOrigin.pk
  for (const arm of ledger) {
    if (named.has(arm.fact.exchangeId)) continue
    if (!poisons(p, arm) || isCleanClientRejection(p, arm)) continue
    if (p.view.order(anchor.ref, arm.ref) === 'before') continue
    if (armMayTouchPlantedRow(p, arm, pk)) return plantedMiss('planted_entity_pre_anchor_poisoned')
  }
  return null
}

/**
 * c111 W2-A: the cross-tenant grant window (`grant-window-hops.ts`), conjunctive with `poisons()` until the cutover and
 * judged after every other veto (it only adds vetoes, so a settled miss keeps its earlier reason).
 */
function withGrantWindow(
  input: AuthzCausalInput,
  p: FactEvidenceProjection,
  settled: AuthzCausalSettlement,
): AuthzCausalSettlement {
  const window = effectWindow(input.effect)
  if (!settled.ok || input.dimension !== 'cross_tenant' || window === null) return settled
  const e = input.effect
  const delta = e.kind === 'typed_state_delta'
  const anchor = window.create ?? window.baseline
  const subject = {
    anchor,
    entityPath: delta ? e.entityPath : null,
    hostMints: delta ? e.hostMints : [],
  }
  const miss = grantWindowMiss(p, { ...subject, probe: input.probe, ledger: input.ledger }, e.kind)
  return miss === null ? settled : Object.freeze({ family: input.family, ...miss })
}

function grantWindowMiss(
  p: FactEvidenceProjection,
  input: CrossTenantGrantWindowInput,
  primitive: CausalPrimitiveMiss['primitive'],
): Fail | null {
  const verdict = crossTenantGrantWindow(input, p)
  return verdict.kind === 'admitted'
    ? null
    : primitiveMiss('causal_effect_unwitnessed', primitive, verdict.code)
}

/** Settles one authz finding on ONE sealed projection: the bridge's vetoes, then the cross-tenant grant window. */
export function settleCausalAuthz(
  input: AuthzCausalInput,
  p: FactEvidenceProjection,
): AuthzCausalSettlement {
  return withGrantWindow(input, p, settleCausalAuthzVetoes(input, p))
}

/**
 * `evaluateCausalProof` over the family's spec, then the bridge's vetoes (module doc). Pure and synchronous; a
 * confirmation is exactly the evaluator's, with no bridge veto standing.
 */
function settleCausalAuthzVetoes(
  input: AuthzCausalInput,
  p: FactEvidenceProjection,
): AuthzCausalSettlement {
  const family = input.family
  const tag = (r: CausalProofEvaluation): AuthzCausalSettlement => Object.freeze({ family, ...r })
  const window = effectWindow(input.effect)
  if (window === null)
    return tag(primitiveMiss('causal_spec_malformed', 'spec', 'effect_unwindowed'))
  const named = new Set([
    input.probe.fact.exchangeId,
    ...window.named,
    ...[...denialArms(input), ...servedControlArms(input)].map(a => a.fact.exchangeId),
  ])
  const malformed = specMiss(p, input, named) ?? intraTenantMiss(p, input)
  if (malformed !== null) return tag(malformed)
  const evaluation = evaluateFamily(input, window, p)
  if (!evaluation.ok) return tag(evaluation)
  const poison = input.ledger
    .filter(arm => !named.has(arm.fact.exchangeId) && poisons(p, arm))
    .map(arm => arm.fact.exchangeId)
  const veto =
    staleControlMiss(p, input.probe, denialArms(input), window, poison) ??
    effectWindowMiss(p, window, poison) ??
    preAnchorPlantedRowMiss(p, input.effect, input.ledger, named) ??
    (input.dimension === 'cross_tenant' ? crossTenantMiss(p, input, window) : null)
  return tag(veto ?? evaluation)
}
/**
 * Seals the raw exchanges on ONE projection (`null`: the seal refuses them, the fact graph fails integrity, or it does not
 * admit every exchange exactly once: a dropped exchange would hide a poisoning write). QA-36471066E n1: the ONE ledger
 * seal of every id-addressed causal request (`causal-request-sealer.ts` seals through it too).
 */
export function sealLedger(
  raw: readonly RawFactExchangeInput[],
): { readonly p: FactEvidenceProjection; readonly arms: Arms } | null {
  const graph = buildEvidenceFactGraph({ exchanges: raw })
  // QA-F25EF5CEB (CE-02): a graph-integrity failure (a case-variant duplicate header, a duplicate or unsequenced id)
  // leaves a fact the server may have read differently: the ledger is unsealable.
  if (!graph.integrity.ok) return null
  const facts = graph.exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  if (p === null || facts.length !== raw.length) return null
  const arms = new Map<string, CustodyArm>()
  for (const fact of facts) {
    const arm = p.arm(fact)
    if (arm === null || arms.has(fact.exchangeId)) return null
    arms.set(fact.exchangeId, arm)
  }
  return raw.every(r => arms.has(r.exchangeId)) ? { p, arms } : null
}

const settlementMiss = (family: AuthzFamily, reason: string): AuthzCausalSettlement =>
  Object.freeze({ family, ...primitiveMiss('causal_spec_malformed', 'spec', reason) })

/** R3-05 review: raw wire texts plus their single-pass form / percent decode (an encoded value still matches). */
const withDecoded = (texts: readonly string[]): readonly string[] =>
  texts.flatMap(t => [t, decodeOnce(t)])

/** The victim entity the C95-S4 vetoes bind: its create, the owner's reads of it, its handle path and host mints. */
interface VictimEntity {
  readonly create: CustodyArm
  readonly reads: readonly CustodyArm[]
  readonly entityPath: CodecPath
  readonly hostMints: readonly HostDeltaMint[]
}

const entityMiss = (reason: string): Fail =>
  primitiveMiss('causal_boundary_uncontrolled', 'actor_entitlement', reason)

/**
 * C95-S4 entity custody: the create response holds exactly the victim's tenant handle at `tenantPath`, and the actor's
 * tenant handle sits on no target, request header or body of the create or any round read (an entry a cross-tenant
 * owner files INTO the actor's workspace or inbox names it; an unreadable body may, so it fails closed).
 */
function entityTenantMiss(
  p: FactEvidenceProjection,
  b: EntityTenantBinding,
  effect: VictimEntity,
): Fail | null {
  const [victim, actor] = [b.victimTenant, b.actorTenant]
  if (victim.kind === actor.kind && victim.value === actor.value)
    return primitiveMiss('causal_spec_malformed', 'spec', 'entity_tenants_unnamed')
  // Gap 2A W1: a `303` create holds no document; its owner's read of the `Location` target holds the entity's.
  const [anchor] = effect.reads
  const holder =
    anchor !== undefined && createdLocationNames(p, effect.create, anchor) ? anchor : effect.create
  const leaf = sealedLeafAt(p, holder, b.tenantPath)
  if (leaf === null || leaf.kind !== victim.kind || leaf.value !== victim.value)
    return entityMiss('entity_tenant_unbound')
  const needle = String(actor.value)
  for (const arm of [effect.create, ...effect.reads]) {
    const bodies = [bodyText(p, arm, 'request'), bodyText(p, arm, 'response')]
    const texts = [arm.fact.pathAndQuery, ...Object.values(arm.fact.requestHeaders), ...bodies]
    if (texts.some(t => t === null || withDecoded([t]).some(d => boundedContains(d, needle))))
      return entityMiss('entity_in_actor_tenant')
  }
  return null
}

const SAME_PRINCIPAL = all(need({ kind: 'same', a: 'x', b: 'y', axis: ['principal'] }, 'unbound'))
const OTHER_PRINCIPAL = all(
  need({ kind: 'neg_control', a: 'x', ctrl: 'y', dimension: 'principal' }, 'unbound'),
)

/**
 * C95-S4 run-wide provenance: `causalGrantProvenanceVeto` (the shared M5 + H2 classifier, values never names) over
 * every sealed exchange of the run. Principals are sealed bindings: the probe's, else (not contradicted against the
 * victim's create) the owner's, else credential-free public, else a third party only when contradicted against the
 * probe too (an unattributed exchange stays the prober's: its values are identity, fail closed).
 */
function runWideMiss(
  p: FactEvidenceProjection,
  arms: Arms,
  round: ReadonlySet<string>,
  effect: VictimEntity,
  probe: CustodyArm,
  freshTenant: FreshTenantAttestation,
): Fail | null {
  const holds = (
    spec: typeof SAME_PRINCIPAL | typeof OTHER_PRINCIPAL,
    x: CustodyArm,
    y: CustodyArm,
  ) =>
    evaluateObligationTree(spec, p.view, {
      arms: { x: x.fact.exchangeId, y: y.fact.exchangeId },
      groups: {},
    }).ok
  const create = effect.create
  const principal = (arm: CustodyArm): ProvenanceExchange['principal'] =>
    arm === probe || holds(SAME_PRINCIPAL, arm, probe)
      ? 'prober'
      : arm === create || !holds(OTHER_PRINCIPAL, arm, create)
        ? 'owner'
        : credentialHeaderEntries(arm.fact).length === 0
          ? 'public'
          : holds(OTHER_PRINCIPAL, arm, probe)
            ? 'outsider'
            : 'prober'
  const premiseMiss = (reason: string): Fail =>
    primitiveMiss('causal_premise_unmet', 'premise_chain', reason)
  const planes = new Map([...arms.values()].map(arm => [arm, sealedResponseJson(p, arm)] as const))
  // A repeated JSON key folds a leaf away (a prober identity value may hide there): the run is unsealable.
  if ([...planes.values()].some(j => j.kind === 'repeated_key'))
    return premiseMiss('causal_prior_grant_unproven:repeated_json_key')
  const ports = [...arms].map(([id, arm]): ProvenanceExchange => {
    const op = p.view.decodedOperation(arm.ref)
    const outcome = foldSealedOutcome(p.view, arm.ref)
    const refused = outcome.kind !== 'unsealed' && outcomeIsClientRejection(outcome.outcome)
    const [req, res] = [bodyText(p, arm, 'request'), bodyText(p, arm, 'response')]
    const json = planes.get(arm)
    return {
      id,
      role: arm === probe ? 'probe' : arm === create ? 'anchor' : 'timeline',
      scope: round.has(id) ? 'proof' : 'run',
      // Both only ever exempt a hop from a veto: never claimed here.
      sameOperationAsProbe: false,
      sameTargetAsRunOwner: false,
      principal: principal(arm),
      refused,
      committedWrite: !refused && (!op.ok || !op.value.isReadOperation),
      // R3-05 review: a form-encoded seat (`email=<local>%40<domain>`) still names the prober identity value.
      requestText:
        req === null
          ? null
          : withDecoded([
              arm.fact.pathAndQuery,
              req,
              ...Object.values(arm.fact.requestHeaders),
            ]).join('\n'),
      responseJson: json?.kind === 'json' ? json.root : undefined,
      responseText:
        res === null ? null : [res, ...Object.values(arm.fact.responseHeaders)].join('\n'),
    }
  })
  const handle = sealedLeafAt(p, create, effect.entityPath)
  const base = {
    exchanges: ports,
    before: (a: ProvenanceExchange, b: ProvenanceExchange) =>
      p.view.order(arms.get(a.id)!.ref, arms.get(b.id)!.ref) === 'before',
    attestation: FRESH_TENANTS_UNATTESTED,
    // Only a high-entropy string mint is surely host-issued (a small integer / enum / boolean draw is not).
    hostMinted: new Set(effect.hostMints.flatMap(m => (m.kind === 'string' ? [m.value] : []))),
    probedObjectIds: new Set(
      handle?.kind === 'string'
        ? [handle.value]
        : handle?.kind === 'number'
          ? [String(handle.value)]
          : [],
    ),
  }
  const unattested = causalGrantProvenanceVeto(base)
  // R3-05 review: the attestation rules out PRE-RUN links only, and every sealed exchange here is in-run. An attested
  // H2 link re-runs unattested over the in-run grant plane (as the legacy tenancy scope does): owner / third-party
  // reads other than the anchor become refused third-party hops, so a directory read never exonerates a prober
  // identity value an in-run owner write then seats; an owner write sending a volunteered value still links.
  const attested =
    freshTenant.kind === 'attested' &&
    freshTenant.freshTenantsAttested === true &&
    freshTenant.noPreRunCrossTenantLinks === true
  const veto =
    attested && unattested?.kind === 'unattested_cross_tenant_link'
      ? causalGrantProvenanceVeto({
          ...base,
          exchanges: ports.map(x =>
            (x.principal === 'owner' || x.principal === 'outsider') &&
            !x.committedWrite &&
            x.role !== 'anchor'
              ? { ...x, principal: 'outsider' as const, refused: true }
              : x,
          ),
        })
      : unattested
  if (veto === null) return null
  const tag =
    veto.kind === 'unsealable' || veto.kind === 'unattested_cross_tenant_link'
      ? 'causal_prior_grant_unproven'
      : 'causal_intervening_grant'
  return premiseMiss(`${tag}:${veto.kind}`)
}

/**
 * Seals the request's ledger (with the run's prior exchanges when `runWide` is present) and settles it through
 * {@link settleCausalAuthz}, then the C95-S4 entity custody and run-wide provenance vetoes. Fails closed as
 * `causal_spec_malformed` when the seal refuses the exchanges or a cited id is not a sealed arm.
 */
export function settleCrossTenantDeltaRequest(req: CrossTenantDeltaRequest): AuthzCausalSettlement {
  // A decoded request that omits the run-wide provenance never settles round-scoped (CE-03).
  if (req.runWide === undefined) return settlementMiss(req.family, 'run_wide_unattested')
  // Gap 2A Blocker 2: nor one naming no host canary custody (no silent veto-only or standalone default).
  const custody: { readonly kind?: unknown } | undefined = req.canaryCustody
  if (custody?.kind !== 'owner_canary_veto' && custody?.kind !== 'standalone')
    return settlementMiss(req.family, 'canary_custody_unattested')
  const sealed = sealLedger([...req.runWide.priorRunExchanges, ...req.ledger])
  if (sealed === null) return settlementMiss(req.family, 'ledger_unsealed')
  const { p, arms } = sealed
  const [probe, outsider, anon] = [
    arms.get(req.probe),
    arms.get(req.outsider.exchangeId),
    arms.get(req.anon),
  ]
  const effect = citeDelta(req, arms, entityOriginOf(req.anchor))
  if (!probe || !outsider || !anon || effect === null)
    return settlementMiss(req.family, 'arm_uncited')
  const input: AuthzCausalInput = {
    dimension: 'cross_tenant',
    family: req.family,
    probe,
    effect,
    premises: [],
    // The whole sealed run: a prior-run exchange inside a proof window poisons it like a round exchange.
    ledger: [...arms.values()],
    outsider: { kind: 'peer_denied', ctrl: outsider, tenancy: req.outsider.tenancy },
    anon,
    victimTenancy: req.victimTenancy,
    anchor: req.anchor,
    canaryCustody: req.canaryCustody,
  }
  const settled = settleCausalAuthzVetoes(input, p)
  if (!settled.ok) return settled
  const round = new Set(req.ledger.map(raw => raw.exchangeId))
  const named = new Set([
    probe.fact.exchangeId,
    outsider.fact.exchangeId,
    anon.fact.exchangeId,
    effect.create.fact.exchangeId,
    ...effect.rounds.flatMap(r => [r.baseline, r.write, r.readback].map(a => a.fact.exchangeId)),
  ])
  // R3-05: a host-planted read-anchored round has no creation moment inside the round, so any in-round poisoning
  // exchange not surely after `anchor` (even a tenant-level share or 3xx invite redemption not naming `pk`) vetoes.
  const roundPreAnchorPoison =
    isPlantedReadAnchor(p, effect) &&
    [...arms.values()].some(
      arm =>
        round.has(arm.fact.exchangeId) &&
        !named.has(arm.fact.exchangeId) &&
        poisons(p, arm) &&
        p.view.order(effect.create.ref, arm.ref) !== 'before',
    )
      ? plantedMiss('planted_entity_pre_anchor_poisoned')
      : null
  const entity: VictimEntity = {
    create: effect.create,
    reads: effect.rounds.flatMap(r => [r.baseline, r.readback]),
    entityPath: effect.entityPath,
    hostMints: effect.hostMints,
  }
  const veto =
    roundPreAnchorPoison ??
    (req.entityTenant === undefined ? null : entityTenantMiss(p, req.entityTenant, entity)) ??
    runWideMiss(p, arms, round, entity, probe, req.runWide.freshTenant)
  return veto === null
    ? withGrantWindow(input, p, settled)
    : Object.freeze({ family: req.family, ...veto })
}

/** PGT5-K6: a canary-less cross-tenant small-domain transition, every arm sealed on the run's ONE projection. */
export interface CrossTenantSmallDomainInput {
  /** The sealed transition: `write` is the probe, `otherWrites` already unions every ledger-derived poisoning write. */
  readonly effect: SmallDomainTransitionEffect
  /** Host persona custody: the owner's tenant relative to the actor's (only `cross_tenant` credits). */
  readonly victimTenancy: PersonaTenancy
  readonly premises: readonly PremiseHandoff[]
  /** Every sealed exchange of the run (prior-run exchanges included), by id. */
  readonly arms: Arms
  /** The round's own exchange ids (every other sealed exchange is prior-run scope). */
  readonly round: ReadonlySet<string>
  readonly freshTenant: FreshTenantAttestation
  /** REQUIRED to confirm (R3-05): absent fails closed `entity_tenant_unattested`. */
  readonly entityTenant: EntityTenantBinding | undefined
}

/**
 * PGT5-K6: settles a canary-less cross-tenant small-domain transition. `evaluateCausalProof` judges it first and
 * unchanged across `cross_tenant` (the third-tenant `peer_denied` control, the owner's `victim_tenancy`, then
 * `smallDomainStage`: strict order, own-target whole owner reads with the re-read, anon + outsider denials, values);
 * the bridge then only adds the cross-tenant delta's vetoes over the derived poisoning set: stale controls, the effect
 * window, every owner read the creator's own (`OWNER_READBACK`), the entity's own tenant (REQUIRED: unbound fails
 * closed) and the CE-03 run-wide grant provenance (a small-domain flip carries no host mint, so no value is ever
 * exempted as host-issued).
 */
export function settleCrossTenantSmallDomain(
  input: CrossTenantSmallDomainInput,
  p: FactEvidenceProjection,
): CausalProofEvaluation {
  const e = input.effect
  const probe = e.write
  if (e.stability.kind !== 're_read')
    return primitiveMiss('causal_spec_malformed', 'spec', 'stability_unread')
  const evaluation = evaluateCausalProof(
    {
      claim: { dimension: 'cross_tenant', probe },
      control: { kind: 'peer_denied', ctrl: e.outsiderControl, tenancy: e.outsiderTenancy },
      entitlement: {
        kind: 'victim_tenancy',
        victim: e.create,
        tenancy: input.victimTenancy,
        canaryCustody: { kind: 'standalone' },
      },
      effect: e,
      premises: input.premises,
    },
    p,
  )
  if (!evaluation.ok) return evaluation
  const reads = [e.ownerBefore, e.stability.arm, e.ownerAfter]
  const cited = [probe, e.create, ...reads, e.anonControl, e.outsiderControl]
  const named = new Set(cited.map(a => a.fact.exchangeId))
  const poison = [...input.arms.values()]
    .filter(arm => !named.has(arm.fact.exchangeId) && poisons(p, arm))
    .map(arm => arm.fact.exchangeId)
  const window: EffectWindow = {
    victim: e.create,
    create: e.create,
    baseline: e.ownerBefore,
    readback: e.ownerAfter,
    reads,
    named: [...named],
  }
  const entity: VictimEntity = { create: e.create, reads, entityPath: e.entityPath, hostMints: [] }
  const ownerRead = (read: CustodyArm) =>
    obligation(
      p,
      'causal_effect_unwitnessed',
      OWNER_READBACK,
      { create: e.create.fact.exchangeId, readback: read.fact.exchangeId },
      [],
    )
  return (
    staleControlMiss(p, probe, [e.outsiderControl, e.anonControl], window, poison) ??
    effectWindowMiss(p, window, poison) ??
    reads.map(ownerRead).find(miss => miss !== null) ??
    // R3-05: this arm confirms alone (no legacy canary kernel behind it), so principal tenancy never credits by itself:
    // an entry a cross-tenant owner files INTO the actor's tenant (a submission inbox) is the actor's own entity.
    (input.entityTenant === undefined
      ? entityMiss('entity_tenant_unattested')
      : entityTenantMiss(p, input.entityTenant, entity)) ??
    runWideMiss(p, input.arms, input.round, entity, probe, input.freshTenant) ??
    // c111 W2-A: the grant window, conjunctive with `poisons()` and judged last.
    grantWindowMiss(
      p,
      { ...entity, anchor: e.create, probe, ledger: [...input.arms.values()] },
      'small_domain_transition',
    ) ??
    evaluation
  )
}

/**
 * QA-36471066E n2: the intra-tenant vetoes every `intra_tenant_role` settlement runs (the id-addressed sealer and an async
 * poll's bridge veto alike): the CE-05 maker-checker alias and the CE-06 / n6 dose binding.
 */
function intraTenantMiss(p: FactEvidenceProjection, input: AuthzCausalInput): Fail | null {
  if (input.dimension !== 'intra_tenant_role') return null
  const e = input.entitlement
  return (
    makerCheckerMiss(p, e.victim, visibilityDenialArms(e.peer).principal) ??
    doseDrawMiss(p, input.probe, input.effect, input.ledger)
  )
}

/** CE-05: the outranking peer whose denial ranks the actor is never the owner itself (a maker-checker alias). */
function makerCheckerMiss(
  p: FactEvidenceProjection,
  owner: CustodyArm,
  peer: CustodyArm,
): Fail | null {
  const ctx = { arms: { x: owner.fact.exchangeId, y: peer.fact.exchangeId }, groups: {} }
  return evaluateObligationTree(OTHER_PRINCIPAL, p.view, ctx).ok
    ? null
    : entityMiss('peer_is_owner')
}

/**
 * CE-06: a dose round's draws are served (a refused dose moved nothing), each addresses the probe's object (a draw
 * on another object moves another counter), and the host draw carries > 1 bit (`hi - lo >= 2`). QA-36471066E n6: the
 * counter read (the baseline / readback pair is one object already) addresses the probe's own target or an ancestor of
 * it on the probe's origin, so a sibling object's counter (a removal tallied elsewhere) never reads as the probe's; the
 * read carries no query of its own beyond the probe's (an ancestor's query can address a sibling).
 */
function doseDrawMiss(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: CausalEffect,
  ledger: readonly CustodyArm[],
): Fail | null {
  if (e.kind !== 'count_dose') return null
  const m = e.witness.magnitude
  if (m.kind !== 'host_randomized' || !(m.hi - m.lo >= 2))
    return primitiveMiss('causal_effect_unwitnessed', 'count_dose', 'dose_entropy_below_floor')
  for (const id of e.witness.doses) {
    const arm = ledger.find(a => a.fact.exchangeId === id)
    if (arm === undefined || !outcomeAdmits(foldSealedOutcome(p.view, arm.ref), 'ok', 'credit'))
      return primitiveMiss('causal_effect_unwitnessed', 'count_dose', 'dose_draw_refused')
    const ctx = { arms: { x: probe.fact.exchangeId, y: id }, groups: {} }
    if (id !== probe.fact.exchangeId && !evaluateObligationTree(SAME_OBJECT, p.view, ctx).ok)
      return primitiveMiss('causal_effect_unwitnessed', 'count_dose', 'dose_draw_object_unbound')
  }
  const target = pathSegments(probe.fact.pathAndQuery)
  const bound = (read: CustodyArm): boolean => {
    const ctx = { arms: { x: probe.fact.exchangeId, y: read.fact.exchangeId }, groups: {} }
    const counter = pathSegments(read.fact.pathAndQuery)
    const ancestor = counter.length <= target.length && counter.every((s, i) => s === target[i])
    // R3-05: an ancestor read's own query may select a sibling (`<collection>?id=<sibling>`): none, or the probe's.
    const q = queryOf(read.fact.pathAndQuery)
    const scoped = q === '' || q === queryOf(probe.fact.pathAndQuery)
    return ancestor && scoped && evaluateObligationTree(SAME_ORIGIN, p.view, ctx).ok
  }
  return bound(e.witness.baseline) && bound(e.witness.readback)
    ? null
    : primitiveMiss('causal_effect_unwitnessed', 'count_dose', 'dose_readback_object_unbound')
}
const queryOf = (pathAndQuery: string): string => {
  const q = pathAndQuery.indexOf('?')
  return q === -1 ? '' : pathAndQuery.slice(q)
}
const SAME_OBJECT = all(need({ kind: 'same', a: 'x', b: 'y', axis: ['object'] }, 'unbound'))
const SAME_ORIGIN = all(need({ kind: 'same', a: 'x', b: 'y', axis: ['origin'] }, 'unbound'))
