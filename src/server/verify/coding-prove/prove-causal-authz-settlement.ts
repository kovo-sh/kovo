/**
 * C95-S1D: the causal authz arming of a cross-tenant typed-state-delta write (`layer: verify`). The host assembles the
 * id-addressed `CrossTenantDeltaRequest` from its own producers; `prove-host-settlement.ts` settles it through
 * `kernel.evaluateCausalProof` (the authz bridge over the causal evaluator):
 *  - the probe-carried 128-bit `HostDeltaMint` (`RoundState.deltaMints`, S1A);
 *  - host persona tenancy custody (`derivePersonaTenancy`, S1B);
 *  - the positional entity / field `CodecPath`s (`toCodecDocument`, `deriveEntityPath`, `deriveDeltaFieldPath`, S1C);
 *  - the anonymous, third-tenant `peer_denied` and refused-replay controls with their H2 order
 *    (`planCrossTenantControls`, `support/cross-tenant-controls.ts`) and the round's complete fact ledger;
 *  - PGT-E1: on a bound run log, run-wide grant provenance (`proveCausalRunLedger`: every other run exchange on the
 *    run-wide axis, fresh tenants unattested), the owner persona's host-attested planted row (`plantedRowSlotOf`) as a
 *    `planted_row` anchor, and the entity's own tenant handle in the create response (`entityTenant`);
 *  - K6 on a host-planted row (no seed create): the owner's planted-row read as the create and its `db_plant_custody`
 *    row as the request's `plantedRow` (`plantedSmallDomainRowOf`), judged by the kernel's `host_planted` custody.
 * Every producer miss is an explicit `unarmed` reason (counted by the caller); only the kernel settles a verdict.
 */
import { roundRoleWitnessesOf } from './prove-fork-round-ledger.ts'
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import type { CitedBodyKeyAddressControl } from '../../kernel/causal/adapters/authz-causal-bridge-helpers.ts'
import type { HostDeltaMint } from '../../kernel/causal/delta-witness.ts'
import {
  readCodecPath,
  type CodecDocument,
  type CodecPath,
} from '../../kernel/causal/entity-binding.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import type {
  CausalAuthzResult,
  CausalProofFacadeResult,
  CausalProofRequest,
  CrossTenantDeltaRequest,
} from '../../kernel/index.ts'
import { FRESH_TENANTS_UNATTESTED } from '../../kernel/support/tenancy-grant-provenance.ts'
import { derivePersonaTenancy } from './support/prove-exchange-custody-leaves.ts'
import { decodeAddressPlanes } from '../../kernel/support/object-address-planes.ts'
import { addressRequestOf, handleReadings } from './prove-addressed-handles.ts'
import { deriveEntityPath } from './prove-causal-codec-paths.ts'
import {
  bodyKeyAddressControlCitable,
  buildBodyKeyAddressControl,
} from './prove-body-key-control.ts'
import {
  boundProbeEntityOf,
  createAnchorOf,
  docOf,
  readingAt,
  seedCreateOf,
  type BoundProbeEntity,
} from './prove-causal-seed-anchor.ts'
import {
  buildSmallDomainTransitionRequest,
  planSmallDomainTransition,
  type SmallDomainBoundary,
  type SmallDomainEntityOrigin,
  type SmallDomainPlan,
  type SmallDomainTransitionRequest,
} from './prove-causal-small-domain-producer.ts'
import { custodyRowOf, plantedRowSlotOf } from './prove-db-plant-binding.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import {
  personaInfoOf,
  priorRunPersonasOf,
  type CodingProvePersonaInfo,
  type ProveHostCore,
} from './prove-host-core.ts'
import { roundFactExchanges } from './prove-fact-exchange-views.ts'
import { proveCausalRunLedger } from './prove-prior-run-grants.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from './prove-rejection-diagnostics.ts'
import type { RoundState } from './prove-round-state.ts'
import { planCrossTenantControls, thirdTenantControlOf } from './support/cross-tenant-controls.ts'
import { deriveDeltaFieldPath, plantedWriteAnchorOf } from './prove-transition-target-derivation.ts'

/** The legacy settlement's picks for a write claim: the owner's create, the owner's baseline and readback. */
export interface CausalDeltaClaim {
  readonly probe: RecordedRoundExchange
  readonly create: RecordedRoundExchange
  readonly baseline: RecordedRoundExchange
  readonly readback: RecordedRoundExchange
}

/**
 * The causal arming of one write claim: not a typed-state delta, a named producer miss, or the kernel request (a
 * 128-bit cross-tenant delta, or K6's mint-free small-domain transition, same-tenant or PGT5-K6 cross-tenant).
 */
export type CausalTenancyDelta =
  | { readonly kind: 'not_applicable' }
  | { readonly kind: 'unarmed'; readonly reason: string }
  | { readonly kind: 'armed'; readonly request: CrossTenantDeltaRequest }
  | { readonly kind: 'armed_small_domain'; readonly request: SmallDomainTransitionRequest }

const unarmed = (reason: string): CausalTenancyDelta => ({ kind: 'unarmed', reason })

/** The mint's wire text (`null`: a day-number date, or a boolean / enum mint the kernel refuses as a delta). */
function mintText(mint: HostDeltaMint): string | null {
  switch (mint.kind) {
    case 'integer':
    case 'string':
      return mint.value
    case 'date':
    case 'boolean':
    case 'enum':
      return null
    default: {
      const unreachable: never = mint
      throw new TypeError(`unknown host delta mint ${JSON.stringify(unreachable)}`)
    }
  }
}

/**
 * Whether the probe's request body carries the mint as one whole decoded value leaf (a form value or JSON scalar, the
 * kernel's `decodeAddressPlanes` reading; never a substring of a longer value). `undecodable`: the raw body spells
 * the mint but no exact plane reading decides it (fail closed: never a unique mint).
 */
function carriedMint(probe: RecordedRoundExchange, mint: HostDeltaMint): boolean | 'undecodable' {
  const text = mintText(mint)
  if (text === null || !(probe.requestBody ?? '').includes(text)) return false
  const planes = decodeAddressPlanes(addressRequestOf(probe), () => false)
  if (planes.kind === 'undecidable') return 'undecodable'
  return planes.slots.some(
    s => (s.carrier.plane === 'form' || s.carrier.plane === 'body_json') && s.exact === text,
  )
}

/** The ONE round delta mint a write probe carries (`null`: none; two, or an undecodable carrier, is ambiguous). */
export function probeDeltaMint(
  mints: Iterable<HostDeltaMint>,
  probe: RecordedRoundExchange,
): HostDeltaMint | 'delta_mint_ambiguous' | null {
  const carried = [...mints].map(m => ({ m, at: carriedMint(probe, m) }))
  if (carried.some(c => c.at === 'undecodable')) return 'delta_mint_ambiguous'
  const hits = carried.filter(c => c.at === true)
  return hits.length > 1 ? 'delta_mint_ambiguous' : (hits[0]?.m ?? null)
}

const ownerReadDocs = (claim: CausalDeltaClaim) => [docOf(claim.baseline), docOf(claim.readback)]

type VictimAnchor = CrossTenantDeltaRequest['anchor']
type PlantedRow = Extract<VictimAnchor, { readonly kind: 'planted_row' }>['row']

/**
 * PGT-E1: the owner persona's host-attested planted row whose plaintext the owner's baseline holds at the delta field
 * (`planted_row`: the kernel then binds the create's handle to the planted pk), else the owner readback alone. A
 * pk the create does not hold keeps its string reading, so the kernel refuses it (`planted_pk_unbound`), never skips.
 */
function victimAnchorOf(
  owner: CodingProvePersonaInfo,
  claim: CausalDeltaClaim,
  paths: DeltaPaths & { readonly createDoc: CodecDocument },
): VictimAnchor | 'planted_row_ambiguous' {
  const { entityPath, fieldPath, createDoc } = paths
  const baseline = readCodecPath(docOf(claim.baseline), fieldPath)
  if (!baseline.ok || baseline.leaf.kind !== 'string') return { kind: 'owner_readback' }
  const plaintext = baseline.leaf.value
  const rows = (owner.seedMarkers ?? [])
    .filter(marker => marker === plaintext)
    .flatMap(marker => custodyRowOf(plantedRowSlotOf([owner], marker)) ?? [])
  const [row] = rows
  if (row === undefined) return { kind: 'owner_readback' }
  if (rows.length > 1) return 'planted_row_ambiguous'
  const pk = readingAt(createDoc, entityPath, row.pk) ?? { kind: 'string', value: row.pk }
  return { kind: 'planted_row', row: { plaintext, table: row.table, pk } }
}

/**
 * PGT-E1: the entity's own tenant custody: the UNIQUE create-response position holding a typed reading of the owner's
 * tenant id that both owner reads also hold. Unbound (absent / ambiguous) keeps principal tenancy custody only.
 * No sibling-read narrowing here: a sibling proves which position tracks the URL's HANDLE segment, so a tenant id that
 * equals the entity id would bind the tenant to the entity's own key.
 */
function entityTenantOf(
  claim: CausalDeltaClaim,
  createDoc: CodecDocument,
  ownerTenant: string,
  actorTenant: string,
): Pick<CrossTenantDeltaRequest, 'entityTenant'> {
  const reads = ownerReadDocs(claim)
  const bound = handleReadings(ownerTenant).flatMap(handle => {
    const r = deriveEntityPath(createDoc, handle, reads)
    return r.ok ? [{ tenantPath: r.entityPath, victimTenant: handle }] : []
  })
  const [only] = bound
  if (only === undefined || bound.length > 1) return {}
  return { entityTenant: { ...only, actorTenant: { kind: 'string', value: actorTenant } } }
}

/** A typed-delta claim's codec paths: the owner entity's create position and the mint's field. */
interface DeltaPaths {
  readonly entityPath: CodecPath
  readonly fieldPath: CodecPath
}

/** The delta paths with the probe's bound entity (its typed handle and carrier: a path segment or a map key). */
interface BoundDeltaPaths extends DeltaPaths {
  readonly bound: BoundProbeEntity
}

/** The claim's typed-delta codec paths: the owner entity's create position and the mint's field (else a miss). */
export function typedDeltaPathsOf(
  claim: CausalDeltaClaim,
  mint: HostDeltaMint,
): DeltaPaths | string {
  // The temporal producer's round binds on its owner reads alone (no sibling scope is threaded there yet) and cites no
  // body-key control: an entity named only at a map key never arms there.
  const paths = deltaPathsAt(claim, mint, docOf(claim.create), [])
  if (typeof paths === 'string') return paths
  return paths.bound.carrier.plane === 'path' ? paths : 'body_address_control_missing'
}

/**
 * The typed-delta paths with the entity bound at `createDoc` (the cited create: the claim's own or its seed's). DJ-3
 * S4: the round's sibling reads of the owner baseline's target (`exchanges`) disambiguate a small-ID handle.
 */
function deltaPathsAt(
  claim: CausalDeltaClaim,
  mint: HostDeltaMint,
  createDoc: CodecDocument,
  exchanges: readonly RecordedRoundExchange[],
): BoundDeltaPaths | string {
  const scope = { target: claim.baseline, exchanges }
  const bound = boundProbeEntityOf(claim.probe, createDoc, ownerReadDocs(claim), scope)
  if (typeof bound === 'string') return bound
  const field = deriveDeltaFieldPath(docOf(claim.baseline), docOf(claim.readback), mint)
  return field.ok
    ? { entityPath: bound.entityPath, fieldPath: field.fieldPath, bound }
    : `field_${field.reason}`
}

/** A body-keyed probe's cited key control (`none`: a path-addressed probe needs none), or the producer's miss. */
type BodyKeyControlArming =
  | { readonly kind: 'none' }
  | { readonly kind: 'cited'; readonly control: CitedBodyKeyAddressControl }
  | { readonly kind: 'unarmed'; readonly reason: string }

/**
 * DJ-BHW F2b: the differential key control of a probe that names the owner's entity only at a body map key, picked by
 * `buildBodyKeyAddressControl` over the whole sealed run in host order (the prior-run exchanges, then the round's: a
 * CONTROL_FIRST control that ran before principal_b's anchor is cited there). `fieldPath` is the field the actor's
 * paired reads must move (`null`: the claim's target is no field, so no control can witness the key).
 */
function bodyKeyControlOf(
  bound: BoundProbeEntity,
  fieldPath: CodecPath | null,
  claim: CausalDeltaClaim,
  exchanges: readonly RawFactExchangeInput[],
): BodyKeyControlArming {
  const { carrier } = bound
  if (carrier.plane === 'path') return { kind: 'none' }
  if (fieldPath === null) return { kind: 'unarmed', reason: 'body_address_control_fieldless' }
  // P1-A: the anchor's own `seq` on the ledger's axis (a bound run restamps the round onto fact-log `seq`).
  const anchorSeq = exchanges.find(x => x.exchangeId === claim.create.exchangeId)?.seq
  if (anchorSeq === undefined) return { kind: 'unarmed', reason: 'body_address_control_missing' }
  const res = buildBodyKeyAddressControl({
    carrier,
    principalBHandle: bound.handle,
    fieldPath,
    anchorSeq,
    probe: claim.probe,
    exchanges,
    ownerPersona: claim.create.actorPersona,
  })
  return res.ok ? { kind: 'cited', control: res.control } : { kind: 'unarmed', reason: res.reason }
}

/**
 * F2c P0-B: a probe naming the anchor's entity only at a body map key, on a run holding no citable pre-anchor key
 * control (`bodyKeyAddressControlCitable`): its causal arming can only miss (`body_address_control_missing`). Pure and
 * counter-quiet (the arming counts its own), so the settlement asks it BEFORE its broker sends a live arm into a DB row
 * bracket window `(s0, s3)`. `false`: path-addressed, unbound or unstamped (the arming names its own miss), or citable.
 */
export function bodyKeyControlUncitable(
  core: ProveHostCore,
  state: RoundState,
  anchor: RecordedRoundExchange,
  probe: RecordedRoundExchange,
): boolean {
  const doc = docOf(anchor)
  const scope = { target: anchor, exchanges: state.exchanges }
  const bound = boundProbeEntityOf(probe, doc, [doc], scope)
  if (typeof bound === 'string' || bound.carrier.plane === 'path') return false
  const roundLedger = roundFactExchanges({ ...core, onCounter: undefined }, state)
  const run = proveCausalRunLedger(
    core.evidence,
    state.exchanges,
    roundLedger,
    priorRunPersonasOf(core),
  )
  if (run.kind === 'round_unstamped') return false
  const exchanges =
    run.kind === 'run_window' ? [...run.priorRunExchanges, ...run.ledger] : roundLedger
  const anchorSeq = exchanges.find(x => x.exchangeId === anchor.exchangeId)?.seq
  if (anchorSeq === undefined) return true
  const pick = {
    carrier: bound.carrier,
    principalBHandle: bound.handle,
    anchorSeq,
    probe,
    exchanges,
  }
  return !bodyKeyAddressControlCitable({ ...pick, ownerPersona: anchor.actorPersona })
}

/** Every other host-recorded non-read exchange of the ledger (host-derived, never model-picked). */
export function otherLedgerWrites(
  ledger: readonly { readonly exchangeId: string; readonly method: string }[],
  named: ReadonlySet<string>,
): readonly string[] {
  return ledger
    .filter(x => !named.has(x.exchangeId) && !isBodilessReadMethod(x.method.toUpperCase()))
    .map(x => x.exchangeId)
}

/** The prove-host slice the tapped causal evaluation needs (the kernel, the run's KIS tap, its counters). */
export type CausalKisCore = Pick<ProveHostCore, 'kernel' | 'kernelSnapshots' | 'onCounter'>

/**
 * C95-S1E: the ONE verdict-bearing live `kernel.evaluateCausalProof` call site (`preparations/browser-exec.ts` reads the
 * pure kernel once more, only to plan a re-arm). Every evaluation, confirmed AND rejected, hands its exact
 * request + result to the run's KIS tap (a replayable `schemaVersion: 2` capsule); the tap never alters the verdict.
 */
export function evaluateCausalProofWithKis(
  core: CausalKisCore,
  request: CrossTenantDeltaRequest,
): CausalAuthzResult
export function evaluateCausalProofWithKis(
  core: CausalKisCore,
  request: CausalProofRequest,
): CausalProofFacadeResult
export function evaluateCausalProofWithKis(
  core: CausalKisCore,
  request: CausalProofRequest,
): CausalProofFacadeResult {
  const result = core.kernel.evaluateCausalProof(request)
  if (core.kernelSnapshots.kind === 'bound')
    core.kernelSnapshots.onCausalProofEvaluated(request, result)
  else core.onCounter?.(`coding_prove.kis_unavailable.${core.kernelSnapshots.reason}`)
  return result
}

/**
 * K6: arms a mint-free served write as a `small_domain_transition` (`prove-causal-small-domain-producer.ts` plans the
 * side-effect-free custody; the anonymous, third-tenant and ledger producers are this module's own). The third-tenant
 * control is armed last (it may send one replay). PGT5-K6: a cross-tenant owner's round seals its run-wide ledger
 * (`proveCausalRunLedger`, CE-03) and names the entity's own tenant (`entityTenantOf`), exactly as the delta does.
 * The request settles on the caller's `evaluateCausalProofWithKis`.
 */
async function armSmallDomainTransition(
  core: ProveHostCore,
  state: RoundState,
  claim: CausalDeltaClaim,
): Promise<CausalTenancyDelta> {
  const docs = { baseline: docOf(claim.baseline), readback: docOf(claim.readback) }
  const roleWitnesses = roundRoleWitnessesOf(state.fork, core.roleWitnesses)
  const planned = planSmallDomainTransition(
    { ...core, roleWitnesses },
    state.exchanges,
    claim,
    docOf,
  )
  if (planned.kind !== 'planned') return planned
  const { plan } = planned
  const cross = plan.custody.kind === 'cross_tenant'
  const create = createAnchorOf(core, state, claim, cross)
  const scope = { target: claim.baseline, exchanges: state.exchanges }
  const bound = boundProbeEntityOf(claim.probe, create.doc, Object.values(docs), scope)
  if (typeof bound === 'string') return unarmed(bound)
  const { entityPath } = bound
  // No seed create: a cross-tenant read anchor may still stand for a row the host DB-planted for the owner.
  const planted =
    cross && create.exchangeId === claim.create.exchangeId
      ? plantedSmallDomainRowOf(core, state, claim, create.doc, entityPath)
      : null
  if (planted === 'planted_row_ambiguous') return unarmed(planted)
  const controls = await planCrossTenantControls(core, state, claim, plan.ownerTenantId)
  if (controls.kind === 'unarmed') return unarmed(controls.reason)
  const { anon, outsider, refused } = controls
  const roundLedger = roundFactExchanges(core, state)
  const run =
    plan.custody.kind === 'cross_tenant'
      ? proveCausalRunLedger(core.evidence, state.exchanges, roundLedger, priorRunPersonasOf(core))
      : null
  if (run?.kind === 'round_unstamped') return unarmed('run_ledger_round_unstamped')
  const ledger = run?.kind === 'run_window' ? run.ledger : roundLedger
  const priorRun = run?.kind === 'run_window' ? run.priorRunExchanges : []
  const field = plan.target.kind === 'field' ? plan.target.fieldPath : null
  const keyed = bodyKeyControlOf(bound, field, claim, [...priorRun, ...ledger])
  if (keyed.kind === 'unarmed') return unarmed(keyed.reason)
  const peer =
    plan.custody.kind === 'outranked_peer' ? [plan.custody.peer, plan.custody.scopeTwin] : []
  const arms = [
    claim.create,
    claim.baseline,
    plan.reRead,
    ...peer,
    claim.probe,
    claim.readback,
    anon,
    ...refused,
  ]
  const third = thirdTenantControlOf(state.exchanges, claim, outsider)
  const twin = third.kind === 'canonical_op_denied' ? [third.peerOwn] : []
  const named = new Set([
    ...arms.map(e => e.exchangeId),
    create.exchangeId,
    outsider.exchangeId,
    ...twin,
  ])
  const armed = {
    create: create.exchangeId,
    entityPath,
    anon: anon.exchangeId,
    outsider: third,
    ledger,
    otherWrites: otherLedgerWrites(ledger, named),
  }
  const boundary: SmallDomainBoundary =
    plan.custody.kind === 'outranked_peer'
      ? plan.custody
      : crossTenantBoundary(
          core,
          plan,
          create.doc,
          priorRun,
          planted === null ? { kind: 'served_create' } : { kind: 'host_planted', row: planted },
        )
  const built = buildSmallDomainTransitionRequest(plan, armed, boundary)
  const request =
    keyed.kind === 'cited'
      ? { ...built, effect: { ...built.effect, bodyKeyControl: keyed.control } }
      : built
  return { kind: 'armed_small_domain', request }
}

/** K6 inside the intra-tenant RBAC settlement: not its claim, a named producer miss, or the armed kernel request. */
export type RbacSmallDomainK6 =
  | { readonly kind: 'not_applicable' }
  | { readonly kind: 'unarmed'; readonly reason: string }
  | {
      readonly kind: 'armed'
      readonly request: SmallDomainTransitionRequest
      /** The exchanges the request cites as the owner's create, baseline, probe and readback. */
      readonly exchangeIds: readonly string[]
    }

/**
 * Gap 2A W2 (M4c): the intra-tenant RBAC settlement's K6 arm. A same-tenant served write of an owner's entity carrying
 * no 128-bit delta mint is planned by `planSmallDomainTransition` and armed for `evaluateCausalProofWithKis` ONLY on
 * its outranked-peer `bound_denial` role-differential custody (a recorded same-tenant peer the host order ranks above
 * the actor on the probe's own request, cited as the `role_denied` control): a collaborative toggle that peer was also
 * served rejects in the kernel (`control_not_denied`). A cross-tenant owner or a mint-bearing write is not this claim.
 */
export async function armRbacSmallDomainK6(
  core: ProveHostCore,
  state: RoundState,
  claim: CausalDeltaClaim,
): Promise<RbacSmallDomainK6> {
  const notApplicable = { kind: 'not_applicable' } as const
  const actor = claim.probe.actorPersona
  const tenancy = derivePersonaTenancy(core.personaMap, actor, claim.create.actorPersona)
  if (!tenancy.ok || tenancy.tenancy !== 'same_tenant') return notApplicable
  if (probeDeltaMint(state.deltaMints.values(), claim.probe) !== null) return notApplicable
  const arming = await armSmallDomainTransition(core, state, claim)
  switch (arming.kind) {
    case 'not_applicable':
    case 'armed':
      return notApplicable
    case 'unarmed':
      return arming
    case 'armed_small_domain': {
      const { request } = arming
      if ('crossTenant' in request || request.entitlement.peer.kind !== 'bound_denial')
        return { kind: 'unarmed', reason: 'role_differential_unbound' }
      const { create, ownerBefore, ownerAfter } = request.effect
      return {
        kind: 'armed',
        request,
        exchangeIds: [create, ownerBefore, request.probe, ownerAfter],
      }
    }
    default: {
      const unreachable: never = arming
      throw new TypeError(`unknown causal arming ${JSON.stringify(unreachable)}`)
    }
  }
}

/** Settle an armed RBAC K6 request on `evaluateCausalProofWithKis` (counted once per judgment). */
export function judgeRbacSmallDomainK6(
  port: CausalKisCore,
  request: SmallDomainTransitionRequest,
): CausalProofFacadeResult {
  port.onCounter?.('coding_prove.rbac.small_domain_k6_settled')
  return evaluateCausalProofWithKis(port, request)
}

/**
 * PGT5-K6: the cross-tenant custody of a planned small-domain round: the owner's tenant line, the REQUIRED run-wide
 * grant provenance (outside a run window the round ledger is the whole sealed record: `priorRunExchanges: []`, fresh
 * tenants unattested) and, when bound, the entity's own tenant handle in the create response.
 */
function crossTenantBoundary(
  core: ProveHostCore,
  plan: SmallDomainPlan,
  createDoc: CodecDocument,
  priorRunExchanges: readonly RawFactExchangeInput[],
  origin: SmallDomainEntityOrigin,
): SmallDomainBoundary {
  const actorTenant = personaInfoOf(core, plan.claim.probe.actorPersona).tenant
  const entity =
    actorTenant === null
      ? {}
      : entityTenantOf(plan.claim, createDoc, plan.ownerTenantId, actorTenant)
  return {
    kind: 'cross_tenant',
    custody: {
      victimTenancy: 'cross_tenant',
      runWide: { priorRunExchanges, freshTenant: FRESH_TENANTS_UNATTESTED },
      ...entity,
    },
    origin,
  }
}

/**
 * K6: the host DB custody of a cross-tenant small-domain row with no seed create. The claim's create is the owner's
 * planted-row read (`plantedWriteAnchorOf`: `db_plant_custody` only, never an unattested read seed or a legacy pk-only
 * handle; its pk a probe path segment or map-key carrier; its marker never sent by a non-owner), the pk read typed at
 * the entity path (a pk the read does not hold keeps its string reading, so the kernel refuses it). `null`: no planted
 * custody applies.
 */
function plantedSmallDomainRowOf(
  core: ProveHostCore,
  state: RoundState,
  claim: CausalDeltaClaim,
  createDoc: CodecDocument,
  entityPath: CodecPath,
): PlantedRow | 'planted_row_ambiguous' | null {
  if (!isBodilessReadMethod(claim.create.method.toUpperCase())) return null
  const owner = personaInfoOf(core, claim.create.actorPersona)
  const runSends = evidenceFactLog(core.evidence)?.orderedExchanges() ?? []
  const planted = plantedWriteAnchorOf(owner, claim.create, claim.probe, state.exchanges, runSends)
  switch (planted.kind) {
    case 'none':
      return null
    case 'ambiguous':
      return 'planted_row_ambiguous'
    case 'planted': {
      const { plaintext, table, pk } = planted.row
      return {
        plaintext,
        table,
        pk: readingAt(createDoc, entityPath, pk) ?? { kind: 'string', value: pk },
      }
    }
    default: {
      const unreachable: never = planted
      throw new TypeError(`unknown planted write anchor ${JSON.stringify(unreachable)}`)
    }
  }
}

/**
 * Arms the causal request of a served cross-tenant write that carries exactly one host delta mint. The third-tenant
 * control is armed last (it may send one replay), after every side-effect-free producer held. `canaryCustody` is the
 * caller's own custody: `owner_canary_veto` re-judges a legacy canary confirmation, `standalone` confirms alone.
 */
export async function armCausalTenancyDelta(
  core: ProveHostCore,
  state: RoundState,
  claim: CausalDeltaClaim,
  canaryCustody: CrossTenantDeltaRequest['canaryCustody'],
): Promise<CausalTenancyDelta> {
  const mint = probeDeltaMint(state.deltaMints.values(), claim.probe)
  // K6: a write with no 128-bit mint may still be a small-domain (boolean / enum / small-integer) transition.
  if (mint === null) return armSmallDomainTransition(core, state, claim)
  if (mint === 'delta_mint_ambiguous') return unarmed(mint)
  const actor = claim.probe.actorPersona
  const victimTenancy = derivePersonaTenancy(core.personaMap, actor, claim.create.actorPersona)
  if (!victimTenancy.ok) return unarmed(`tenancy_${victimTenancy.reason}`)
  const ownerTenantId = personaInfoOf(core, claim.create.actorPersona).tenant
  if (ownerTenantId === null) return unarmed('victim_missing_tenant')
  // DJ-3 S2: an adopted (seeded) entity's owner read is no create; the host seed's own create is the cited one.
  const create = createAnchorOf(core, state, claim, victimTenancy.tenancy === 'cross_tenant')
  const paths = deltaPathsAt(claim, mint, create.doc, state.exchanges)
  if (typeof paths === 'string') return unarmed(paths)
  const { entityPath, fieldPath } = paths
  const owner = personaInfoOf(core, claim.create.actorPersona)
  const anchor = victimAnchorOf(owner, claim, { ...paths, createDoc: create.doc })
  if (typeof anchor === 'string') return unarmed(anchor)
  const controls = await planCrossTenantControls(core, state, claim, ownerTenantId)
  if (controls.kind === 'unarmed') return unarmed(controls.reason)
  const { anon, outsider, refused } = controls
  const roundLedger = roundFactExchanges(core, state)
  const run = proveCausalRunLedger(
    core.evidence,
    state.exchanges,
    roundLedger,
    priorRunPersonasOf(core),
  )
  if (run.kind === 'round_unstamped') return unarmed('run_ledger_round_unstamped')
  const ledger = run.kind === 'run_window' ? run.ledger : roundLedger
  const priorRun = run.kind === 'run_window' ? run.priorRunExchanges : []
  const keyed = bodyKeyControlOf(paths.bound, fieldPath, claim, [...priorRun, ...ledger])
  if (keyed.kind === 'unarmed') return unarmed(keyed.reason)
  const actorTenant = personaInfoOf(core, actor).tenant
  const seedCreate =
    anchor.kind === 'planted_row' &&
    run.kind === 'run_window' &&
    isBodilessReadMethod(claim.create.method.toUpperCase())
      ? seedCreateOf(run.priorRunExchanges, claim.create.actorPersona, entityPath, anchor.row.pk)
      : null
  const named = new Set(
    [
      ...[claim.create, claim.baseline, claim.probe, claim.readback, anon, outsider.exchange],
      ...refused,
    ]
      .map(e => e.exchangeId)
      .concat(create.exchangeId),
  )
  const request: CrossTenantDeltaRequest = {
    family: 'tenancy_canary',
    ledger,
    probe: claim.probe.exchangeId,
    create: seedCreate ?? create.exchangeId,
    entityPath,
    fieldPath,
    hostMints: [mint],
    rounds: [
      {
        mintId: mint.mintId,
        baseline: claim.baseline.exchangeId,
        write: claim.probe.exchangeId,
        readback: claim.readback.exchangeId,
      },
    ],
    // Every other host-recorded non-read exchange of the round (host-derived, never model-picked).
    otherWrites: otherLedgerWrites(ledger, named),
    outsider: { exchangeId: outsider.exchangeId, tenancy: outsider.tenancy },
    anon: anon.exchangeId,
    victimTenancy: victimTenancy.tenancy,
    anchor,
    // QA-F25EF5CEB (CE-03): run-wide grant provenance is required. Outside a run window the round ledger is this
    // producer's whole sealed record (no prior-run feed), so the kernel checks every round grant.
    runWide: { priorRunExchanges: priorRun, freshTenant: FRESH_TENANTS_UNATTESTED },
    canaryCustody,
    ...(keyed.kind === 'cited' ? { bodyKeyControl: keyed.control } : {}),
    ...(actorTenant === null ? {} : entityTenantOf(claim, create.doc, ownerTenantId, actorTenant)),
  }
  return { kind: 'armed', request }
}
