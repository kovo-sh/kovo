/**
 * C95 K2-W3: the authorization convergence bridge (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex,
 * zero-wordlist). `settleCausalAuthz` settles the authz families on `evaluateCausalProof`:
 *  - `cross_tenant` (`tenancy_canary`, `field_scope_rls`, `tenancy_numeric_delta`): the outsider `NegControl` plus a
 *    REQUIRED anonymous denial of the same request (a public or shared anchor serves anyone, so an outsider denial
 *    alone never shows a tenant line), host persona custody of principal_b's tenant (principal_b is derived from the
 *    effect, never declared twice), and an owner readback or a host-planted row anchor.
 *  - `intra_tenant_role` (`intra_tenant_rbac`, `repeated_transition`): the dimension-typed control, the host-ranked
 *    `ActorEntitlement<'intra_tenant_role'>` (an outranking same-tenant peer bound-denied the probe's own request) and
 *    the premise handoffs (`verifyConfirmedPremise`), all judged by the evaluator.
 * The evaluator runs first and unchanged: this bridge never credits anything it did not, it only adds vetoes, each a
 * fail-closed obligation over ONE sealed projection:
 *  - `control_state_stale`: every denial arm (outsider, anon, role / sibling denial, dominance denial, entitlement
 *    peer) is recorded after principal_b's create, and no poisoning exchange lies between it and the probe (an owner
 *    share or re-grant after the denial makes it a stale contrast);
 *  - `effect_entity_regranted`: no poisoning exchange between principal_b's create and the first baseline (an owner
 *    grant there makes the later write sanctioned);
 *  - `effect_window_intruded`: no poisoning exchange between the first baseline and the last readback;
 *  - `readback_not_owner`: a cross-tenant readback is the principal_b creator's own read (host-attested owner readback);
 *  - `outsider_is_victim`: the cross-tenant outsider's principal is contradicted against principal_b's (a third party);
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
 * auto-arming can supply the missing control, readback or quiet window without glue. The id-addressed cross-tenant
 * delta and the small-domain transition settle here too, from `authz-causal-bridge-cross-tenant.ts`.
 */
import { sealLiveEvidenceView } from '../../evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../../fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../../fact-graph/types.ts'
import { all, evaluateObligationTree, need, quiet } from '../../primitives/obligation-core.ts'
import {
  foldSealedOutcome,
  outcomeAdmits,
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import {
  crossTenantGrantWindow,
  NO_ISSUED_EXEMPTIONS,
  type CrossTenantGrantWindowInput,
} from './grant-window-hops.ts'
import {
  evaluateCausalProof,
  type CausalEffect,
  type CausalPrimitiveMiss,
  type CausalProofEvaluation,
  type CausalProofSpec,
  type CausalRejectCode,
  type CausalStageMoveByCode,
  type CausalUnsat,
} from '../evaluator.ts'
import { dischargeNegControl, type NegControlReject } from '../neg-control.ts'
import { refusedControlCommittedMiss } from '../principal-echo.ts'
import { visibilityDenialArms } from '../visibility-entitlement.ts'
import {
  assertNever,
  effectWindow,
  denialArms,
  servedControlArms,
  poisons,
  sealedLeafAt,
  pathSegments,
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
export const primitiveMiss = (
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
 * R3-05: the outsider is a THIRD principal. principal_b is truthfully cross-tenant to the actor too, so principal_b's own
 * denial (an owner locked out of their own submission that any other user may edit) shows no tenant line.
 */
const OUTSIDER_NOT_VICTIM = all(
  need(
    { kind: 'neg_control', a: 'victim', ctrl: 'ctrl', dimension: 'principal' },
    'outsider_is_victim',
  ),
)
export const OWNER_READBACK = all(
  need({ kind: 'same', a: 'create', b: 'readback', axis: ['principal'] }, 'readback_not_owner'),
)

function boundaryMiss(reject: NegControlReject): Fail {
  if (reject.reason === 'obligation_unsat')
    return fail('causal_boundary_uncontrolled', reject.unsat)
  const reason =
    reject.reason === 'control_not_denied' ? `control_not_denied:${reject.gap}` : reject.reason
  return primitiveMiss('causal_boundary_uncontrolled', 'neg_control', reason)
}

export function obligation(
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
export function staleControlMiss(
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
export function effectWindowMiss(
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

export const plantedMiss = (reason: string): Fail =>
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
export function withGrantWindow(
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
  const miss = grantWindowMiss(
    p,
    {
      ...subject,
      probe: input.probe,
      ledger: input.ledger,
      issuedExemptions: NO_ISSUED_EXEMPTIONS,
    },
    e.kind,
  )
  return miss === null ? settled : Object.freeze({ family: input.family, ...miss })
}

export function grantWindowMiss(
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
export function settleCausalAuthzVetoes(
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
    (input.dimension === 'cross_tenant' ? crossTenantMiss(p, input, window) : null) ??
    committedControlMiss(p, input)
  return tag(veto ?? evaluation)
}

/**
 * R3-05 (`principal-echo.ts` H3): a role arm carries no host re-read anchor, so an owner read of the probe round's
 * baseline request after an unsafe role or peer denial and before the probe that already reads the minted leaf shows a
 * refused replay committed. Judged last, after every evaluator stage and bridge veto (a multiply-broken round keeps its
 * earlier reason).
 */
function committedControlMiss(p: FactEvidenceProjection, input: AuthzCausalInput): Fail | null {
  if (input.dimension !== 'intra_tenant_role' || input.effect.kind !== 'typed_state_delta')
    return null
  const e = input.effect
  const round = e.rounds.find(r => r.write.fact.exchangeId === input.probe.fact.exchangeId)
  if (round === undefined) return null
  const controls = [...denialArms(input), ...servedControlArms(input)]
  const miss = refusedControlCommittedMiss(p, input.probe, round, e.fieldPath, controls)
  return miss === null ? null : primitiveMiss('causal_boundary_uncontrolled', 'neg_control', miss)
}
/** `raw`'s host timeline as the fact-graph builder, the one reader of raw `seq`, judges and sorts it (no wire plane). */
const timelineOf = (raw: readonly RawFactExchangeInput[]) =>
  buildEvidenceFactGraph({
    exchanges: raw.map(x => ({
      ...x,
      ...{ requestHeaders: null, requestBody: null, requestJson: undefined },
      ...{ responseHeaders: null, responseBody: null, responseJson: undefined },
      responseBinary: null,
    })),
  })

/**
 * The run's ONE sealable timeline: its prior-run exchanges and the round's own, merged on the shared run-wide `seq` axis
 * (a sibling's hop may land between two round hops, so neither list need end before the other starts). Every fact is
 * kept with its host stamps, so an interleaved write still poisons the window it landed in. `null` (the caller's
 * `ledger_unsealed`): either list is not strictly sequenced on its own, or the two share a `seq` or an `exchangeId`.
 */
export function mergeRunLedger(
  prior: readonly RawFactExchangeInput[],
  round: readonly RawFactExchangeInput[],
): readonly RawFactExchangeInput[] | null {
  if (![prior, round].every(list => timelineOf(list).integrity.ok)) return null
  const all = [...prior, ...round]
  const byId = new Map(all.map(x => [x.exchangeId, x] as const))
  const merged = timelineOf(all).exchanges.flatMap(f => byId.get(f.exchangeId) ?? [])
  return merged.length === all.length && timelineOf(merged).integrity.ok ? merged : null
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

/**
 * The sealed run's exchanges from the round's first hop on (`run` in sealed `seq` order): the round's own and every
 * sibling hop `mergeRunLedger` interleaved with them. A planted row has no creation moment on the run, so its in-round
 * pre-anchor veto reads this window: a sibling's tenant-wide grant landing there is as unattributable as the round's own.
 */
export function roundWindowIds(
  run: readonly CustodyArm[],
  round: ReadonlySet<string>,
): ReadonlySet<string> {
  const ids = run.map(arm => arm.fact.exchangeId)
  const first = ids.findIndex(id => round.has(id))
  return new Set(first < 0 ? ids : ids.slice(first))
}

export const entityMiss = (reason: string): Fail =>
  primitiveMiss('causal_boundary_uncontrolled', 'actor_entitlement', reason)
export const SAME_PRINCIPAL = all(
  need({ kind: 'same', a: 'x', b: 'y', axis: ['principal'] }, 'unbound'),
)
export const OTHER_PRINCIPAL = all(
  need({ kind: 'neg_control', a: 'x', ctrl: 'y', dimension: 'principal' }, 'unbound'),
)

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
 * on another object moves another counter); the host draw's support (`hi - lo >= 2`) is `verifyCountDose`'s, which the
 * evaluator runs on every `count_dose` effect after this veto. QA-36471066E n6: the counter read (the baseline /
 * readback pair is one object already) addresses the probe's own target or an ancestor of it on the probe's origin, so
 * a sibling object's counter (a removal tallied elsewhere) never reads as the probe's; the read carries no query of its
 * own beyond the probe's (an ancestor's query can address a sibling).
 */
function doseDrawMiss(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  e: CausalEffect,
  ledger: readonly CustodyArm[],
): Fail | null {
  if (e.kind !== 'count_dose') return null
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
