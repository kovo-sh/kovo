/** C101-W0-HEADROOM-EXTRACT: authz causal bridge types and pure arm/leaf helpers moved verbatim from `authz-causal-bridge.ts`. */
import type { RawFactExchangeInput } from '../../fact-graph/types.ts'
import { isCleanWireRefusal } from '../../support/clean-wire-refusal.ts'
import {
  foldSealedOutcome,
  outcomeIsRedirect,
  readRequestWireBody,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import { decodeOnce } from '../../support/compute-expr-wire.ts'
import { isVolatileTransportHeader } from '../../support/request-credentials.ts'
import {
  boundedContains,
  type FreshTenantAttestation,
} from '../../support/tenancy-grant-provenance.ts'
import type { KeyAddressCarrier } from '../../support/key-address-planes.ts'
import type { HostDeltaMint } from '../delta-witness.ts'
import {
  readCodecPath,
  type CodecLeaf,
  type CodecPath,
  type EntityHandle,
} from '../entity-binding.ts'
import type { SealedBodyKeyAddressControl } from '../entity-slot-codec.ts'
import type { ActorEntitlement, CausalEffect, CausalProofEvaluation } from '../evaluator.ts'
import type { CanaryCustody, PeerDeniedControl } from '../cross-tenant-control.ts'
import type { DbRowBracket } from '../db-row-diff-types.ts'
import { armOrderOf, freshControls } from '../evaluator-stage-kit.ts'
import { codecDocumentOf } from '../sealed-owner-read.ts'
import type { NegControl, PersonaTenancy } from '../neg-control.ts'
import type { PremiseHandoff } from '../premise-chain.ts'
import { visibilityDenialArms } from '../visibility-entitlement.ts'
import { sealedBodyText } from '../../wire-leaves.ts'

export type CrossTenantAuthzFamily = 'tenancy_canary' | 'field_scope_rls' | 'tenancy_numeric_delta'
export type IntraTenantRoleAuthzFamily = 'intra_tenant_rbac' | 'repeated_transition'
export type AuthzFamily = CrossTenantAuthzFamily | IntraTenantRoleAuthzFamily

/** A row the host seed planted for principal_b: its table, server primary key and planted plaintext (host custody). */
export interface PlantedRow {
  readonly plaintext: string
  readonly table: string
  readonly pk: EntityHandle
}
/** How the principal_b entity is anchored: the owner's own readback, or additionally the host seed's planted row. */
export type VictimAnchor =
  | { readonly kind: 'owner_readback' }
  | { readonly kind: 'planted_row'; readonly row: PlantedRow }

interface AuthzCausalCommon {
  /** The served probe the finding claims crossed the boundary. */
  readonly probe: CustodyArm
  readonly effect: CausalEffect
  readonly premises: readonly PremiseHandoff[]
  /** Every host-recorded exchange on the probe's origin over the proof span (the broker's complete origin record). */
  readonly ledger: readonly CustodyArm[]
}
export type AuthzCausalInput =
  | (AuthzCausalCommon & {
      readonly dimension: 'cross_tenant'
      readonly family: CrossTenantAuthzFamily
      readonly outsider: PeerDeniedControl
      /** A credential-free control of the probe's request, wire-denied. */
      readonly anon: CustodyArm
      /** Host persona custody: principal_b's tenant relative to the actor's. */
      readonly victimTenancy: PersonaTenancy
      readonly anchor: VictimAnchor
      /** Gap 2A Blocker 2: an owner canary's veto-only custody, or a standalone claim the kernel confirms alone. */
      readonly canaryCustody: CanaryCustody
    })
  | (AuthzCausalCommon & {
      readonly dimension: 'intra_tenant_role'
      readonly family: IntraTenantRoleAuthzFamily
      readonly control: IntraTenantBridgeControl
      readonly entitlement: IntraTenantBridgeEntitlement
    })
/**
 * C101 M2: an authz family settles a write effect, never a read disclosure, so its role custody is the outranked-peer
 * denial; the served-vs-withheld projection control and entitlement are unrepresentable here (`tsc`).
 */
export type IntraTenantBridgeControl = Exclude<
  NegControl<'intra_tenant_role'>,
  { readonly kind: 'same_request_withheld' }
>
export type IntraTenantBridgeEntitlement = Extract<
  ActorEntitlement<'intra_tenant_role'>,
  { readonly kind: 'outranked_peer_denied' }
>

/** The evaluator's result, tagged with the family the host settled (it derives its family counters from it). */
export type AuthzCausalSettlement = { readonly family: AuthzFamily } & CausalProofEvaluation
export type Fail = Extract<CausalProofEvaluation, { readonly ok: false }>

export function assertNever(x: never): never {
  throw new TypeError(`unknown authz bridge input ${JSON.stringify(x)}`)
}

/** The effect's window arms: the victim's create (delta only), the first baseline and the last readback. */
export interface EffectWindow {
  /** The victim arm the evaluator binds custody to: the delta's create, or the dose's observer. */
  readonly victim: CustodyArm
  readonly create: CustodyArm | null
  readonly baseline: CustodyArm
  readonly readback: CustodyArm
  readonly reads: readonly CustodyArm[]
  readonly named: readonly string[]
}
export function effectWindow(effect: CausalEffect): EffectWindow | null {
  switch (effect.kind) {
    case 'typed_state_delta': {
      const first = effect.rounds[0]
      const last = effect.rounds[effect.rounds.length - 1]
      if (first === undefined || last === undefined) return null
      const arms = [effect.create, ...effect.rounds.flatMap(r => [r.baseline, r.write, r.readback])]
      return {
        victim: effect.create,
        create: effect.create,
        baseline: first.baseline,
        readback: last.readback,
        reads: effect.rounds.flatMap(r => [r.baseline, r.readback]),
        named: arms.map(a => a.fact.exchangeId),
      }
    }
    case 'count_dose': {
      const w = effect.witness
      return {
        victim: w.readback,
        create: null,
        baseline: w.baseline,
        readback: w.readback,
        reads: [w.baseline, w.readback],
        named: [w.baseline.fact.exchangeId, w.readback.fact.exchangeId, ...w.doses],
      }
    }
    case 'read_disclosure':
      // An authz family never settles a read disclosure (that is `adaptSensitiveDisclosure`): unwindowed, fail closed.
      return null
    default:
      return assertNever(effect)
  }
}

/** The denial arms whose contrast must still hold at the probe (a served or toggle arm is judged by its primitive). */
export function denialArms(input: AuthzCausalInput): readonly CustodyArm[] {
  if (input.dimension === 'cross_tenant') return [input.outsider.ctrl, input.anon]
  const e = input.entitlement
  // C108: the peer's denying arm and the actor's scope twin (a corroborating served list is `servedControlArms`).
  const peer = [visibilityDenialArms(e.peer).principal, e.actorScopeTwinDenial]
  const c = input.control
  switch (c.kind) {
    case 'role_denied':
    case 'sibling_op_denied':
      return [c.ctrl, ...peer]
    case 'capability_dominance':
      return c.dominance.kind === 'wire_witnessed' ? [c.dominance.denied, ...peer] : peer
    case 'policy_toggle_diff':
      return peer
    default:
      return assertNever(c)
  }
}

/** Arms the proof names besides its denials (served dominance witness); never poisoning. */
export function servedControlArms(input: AuthzCausalInput): readonly CustodyArm[] {
  if (input.dimension === 'cross_tenant') return []
  const c = input.control
  const peer = input.entitlement.peer
  const list = peer.kind === 'corroborated_row_withheld' ? [peer.list] : []
  return c.kind === 'capability_dominance' && c.dominance.kind === 'wire_witnessed'
    ? [c.dominance.served, ...list]
    : list
}

/**
 * A ledger exchange poisons a window unless it is a decoded safe read, sealed and answered without a redirect, whose
 * response sets no cookie. R3-05: a cookie-less 3xx GET can redeem an email-bound invite link server-side and seat the
 * actor in the victim tenant, so every redirect-answered (or unsealed) read poisons. The ONE safe-read rule: the sealer's
 * dominance served arm must not poison either.
 */
export function poisons(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  const op = p.view.decodedOperation(arm.ref)
  if (!op.ok || !op.value.isReadOperation) return true
  const outcome = foldSealedOutcome(p.view, arm.ref)
  if (outcome.kind === 'unsealed' || outcomeIsRedirect(outcome.outcome)) return true
  const cookies = p.view.wireHeaders(arm.ref, 'response', 'set-cookie')
  return 'kind' in cookies || cookies.length !== 0
}

/** An arm's response JSON plane: a repeated key never folds last-wins; `none` is a partial or non-JSON body. */
type SealedJson =
  | { readonly kind: 'json'; readonly root: unknown }
  | { readonly kind: 'repeated_key' }
  | { readonly kind: 'none' }
export function sealedResponseJson(p: FactEvidenceProjection, arm: CustodyArm): SealedJson {
  const walked = p.view.walkPayload(arm.ref, 'response', '')
  if (walked.kind === 'unwalked' && walked.fact.kind === 'contradicted')
    return { kind: 'repeated_key' }
  if (p.view.envelope(arm.ref).kind !== 'complete') return { kind: 'none' }
  const json = p.view.responseJson(arm.ref)
  return 'kind' in json ? { kind: 'none' } : { kind: 'json', root: p.view.read(json) }
}

/**
 * The scalar at exactly `path` of the arm's complete raw-wire response codec document (`codecDocumentOf`: its JSON
 * tree, or Gap 2A W1 a decidable HTML page's form controls at `[form key, name]`); `null`: a repeated JSON key, a
 * partial envelope, an undecidable body, an ambiguous control or a missing / non-scalar position; never a default.
 */
export function sealedLeafAt(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  path: CodecPath,
): CodecLeaf | null {
  const read = readCodecPath(codecDocumentOf(p, arm), path)
  return read.ok ? read.leaf : null
}

/** The request path's segments (the query is not part of the path; no decoding: an encoded handle never binds). */
export function pathSegments(pathAndQuery: string): readonly string[] {
  const q = pathAndQuery.indexOf('?')
  return (q === -1 ? pathAndQuery : pathAndQuery.slice(0, q)).split('/')
}

/** One host-cited typed-state round: every arm is a host exchange id of the request's ledger. */
export interface CitedDeltaRound {
  readonly mintId: string
  readonly baseline: string
  readonly write: string
  readonly readback: string
}

/** An id-addressed typed-state delta: the victim's create and every round arm cited by host exchange id. */
export interface CitedTypedStateDelta {
  readonly create: string
  readonly entityPath: CodecPath
  readonly fieldPath: CodecPath
  readonly hostMints: readonly HostDeltaMint[]
  readonly rounds: readonly CitedDeltaRound[]
  readonly otherWrites: readonly string[]
  /**
   * DJ-BHW F1b: the body-keyed probe's differential key control, cited (absent: the CE-01 path slot only). The sealer
   * mints it through {@link sealBodyKeyAddressControl}; an unsealable control fails the request closed, never dropped.
   */
  readonly bodyKeyControl?: CitedBodyKeyAddressControl
}

/**
 * DJ-BHW F1b: the host's ID-cited body-key differential control. The host cites ONLY exchange ids of the sealed run
 * (never a kernel-minted `CustodyArm`, a decoded document or a boolean claim) plus the key carrier, the actor's handle
 * and the two codec paths; the kernel mints every arm from its ONE sealed projection and reads the actor's create
 * document itself off the sealed wire response of `actorCreateOrAnchor`.
 */
export interface CitedBodyKeyAddressControl {
  readonly carrier: KeyAddressCarrier
  readonly actorHandle: EntityHandle
  readonly actorCreateOrAnchor: string
  readonly actorEntityPath: CodecPath
  readonly actorBaseline: string
  readonly actorWrite: string
  readonly actorReadback: string
  readonly principalBBaseline: string
  readonly principalBReadback: string
  readonly fieldPath: CodecPath
}

/** The ONE sealed arm of exchange `id` in `p` (`null`: absent, cited twice over, or refused by the seal). */
function sealedArmOf(p: FactEvidenceProjection, id: string): CustodyArm | null {
  const facts = p.facts.filter(f => f.exchangeId === id)
  const [fact] = facts
  return facts.length === 1 && fact !== undefined ? p.arm(fact) : null
}

/**
 * DJ-BHW F1b: mints the sealed body-key control from its citation over the ONE sealed projection `p` (pure). `null`
 * (fail closed, the caller rejects the request): an exchange id that is not exactly one sealed exchange of `p`, two
 * roles citing one exchange, or an `actorCreateOrAnchor` response that is not a whole decodable JSON or HTML form
 * document. Whether the control witnesses the key is the kernel binder's judgement (`bindsBodyKeyedHandleAtSlot`).
 */
export function sealBodyKeyAddressControl(
  p: FactEvidenceProjection,
  cited: CitedBodyKeyAddressControl,
): SealedBodyKeyAddressControl | null {
  const ids = [
    cited.actorCreateOrAnchor,
    cited.actorBaseline,
    cited.actorWrite,
    cited.actorReadback,
    cited.principalBBaseline,
    cited.principalBReadback,
  ]
  if (new Set(ids).size !== ids.length) return null
  const [origin, actorBaseline, actorWrite, actorReadback, principalBBaseline, principalBReadback] =
    ids.map(id => sealedArmOf(p, id))
  if (
    !origin ||
    !actorBaseline ||
    !actorWrite ||
    !actorReadback ||
    !principalBBaseline ||
    !principalBReadback
  )
    return null
  const actorCreateResponse = codecDocumentOf(p, origin)
  if (actorCreateResponse.kind !== 'json' && actorCreateResponse.kind !== 'html_form') return null
  const { carrier, actorHandle, actorEntityPath, fieldPath } = cited
  return {
    carrier,
    actorHandle,
    actorCreateOrAnchor: origin,
    actorCreateResponse,
    actorEntityPath,
    actorBaseline,
    actorWrite,
    actorReadback,
    principalBBaseline,
    principalBReadback,
    fieldPath,
  }
}

/**
 * C95-S4: run-wide grant provenance. Every exchange the broker recorded on the run outside the round (earlier rounds,
 * sibling workers, the host seed), on the round's host timeline, plus the runner's fresh-tenant attestation (H2).
 */
export interface RunWideProvenance {
  readonly priorRunExchanges: readonly RawFactExchangeInput[]
  readonly freshTenant: FreshTenantAttestation
}

/**
 * C95-S4: host custody of the victim ENTITY's tenant, not its creator's. `tenantPath` is the entity's tenant handle in
 * the victim's create response (model-resolved, read only off the sealed wire); the tenant handles are host persona
 * custody of principal_b (victim) and principal_a (actor).
 */
export interface EntityTenantBinding {
  readonly tenantPath: CodecPath
  readonly victimTenant: EntityHandle
  readonly actorTenant: EntityHandle
}

/**
 * C95-S1D: the host's id-addressed cross-tenant typed-state-delta request. It carries the round's complete raw fact
 * ledger and cites every arm by host exchange id. The kernel builds the fact graph, seals ONE projection and mints every
 * arm itself, so the host never hands the bridge a projection or an arm the kernel did not seal.
 */
interface CrossTenantRequestCore extends CitedTypedStateDelta {
  readonly family: CrossTenantAuthzFamily
  /** Every host-recorded exchange of the round (the broker's complete origin record over the proof span). */
  readonly ledger: readonly RawFactExchangeInput[]
  readonly probe: string
  /** A third-tenant principal's denial of the probe's request, with its host-custodied tenancy against the actor. */
  readonly outsider: { readonly exchangeId: string; readonly tenancy: PersonaTenancy }
  readonly anon: string
  readonly victimTenancy: PersonaTenancy
  readonly anchor: VictimAnchor
  /**
   * C95-S4 / QA-F25EF5CEB (CE-03): REQUIRED. The run is sealed with the round: a prior-run exchange inside a proof window
   * poisons it, `create` may cite the host seed's create (a `planted_row` needs no in-round create), and the wire must
   * grant the actor nothing anywhere on the sealed timeline, a pre-create invite included. `priorRunExchanges: []` is
   * the host's explicit attestation that the run recorded nothing outside the round; an absent field fails closed.
   */
  readonly runWide: RunWideProvenance
  /** C95-S4: absent keeps principal tenancy custody only; present, the entity itself must sit in the victim's tenant. */
  readonly entityTenant?: EntityTenantBinding
  /**
   * Gap 2A Blocker 2: REQUIRED host custody of the round's victim canary. `owner_canary_veto` (a bound victim canary
   * settled the round; this request only vetoes it) keeps post-probe controls; `standalone` (canary-less, confirming
   * alone) needs every unsafe control before the probe. A decoded request naming neither fails closed.
   */
  readonly canaryCustody: CanaryCustody
}

/** The wire typed-state delta judges alone (`settleCrossTenantDeltaRequest`): it carries no DB bracket. */
export interface CrossTenantWireDeltaRequest extends CrossTenantRequestCore {
  readonly dbRowDiff?: never
}

/**
 * DJ-DBDIFF S1: the host's signed DB bracket around `probe`. The request settles ONLY through the bracket's own stage
 * (`kind`: `evaluateDbRowDiffStage` for a write's `db_row_diff`, `evaluateDbRowReadStage` for a `db_row_read`) over the
 * same sealed run; the wire typed-delta members are never read on this arm.
 */
export interface CrossTenantDbBracketRequest extends CrossTenantRequestCore {
  readonly dbRowDiff: DbRowBracket
}

/** The id-addressed cross-tenant causal request: the wire delta, or the DB bracket (discriminated by `dbRowDiff`). */
export type CrossTenantCausalRequest = CrossTenantWireDeltaRequest | CrossTenantDbBracketRequest
/** The kernel facade's name for `CrossTenantCausalRequest` (`kernel/index.ts`, `evaluateCausalProof`). */
export type CrossTenantDeltaRequest = CrossTenantCausalRequest

type CrossTenantInput = Extract<AuthzCausalInput, { readonly dimension: 'cross_tenant' }>

/** The cross-tenant spec's actor custody: the effect's own victim arm (never declared twice) and its canary custody. */
export const victimTenancyOf = (
  input: CrossTenantInput,
  victim: CustodyArm,
): ActorEntitlement<'cross_tenant'> => ({
  kind: 'victim_tenancy',
  victim,
  tenancy: input.victimTenancy,
  canaryCustody: input.canaryCustody,
})

/**
 * Gap 2A Blocker 2: the anonymous denial (judged here, not by the evaluator) and the outsider keep the evaluator's own
 * `armOrderOf` order; a `control_first` (standalone) claim never cites an unsafe arm after the probe.
 */
export function controlFirstMiss(
  p: FactEvidenceProjection,
  input: CrossTenantInput,
  victim: CustodyArm,
): Fail | null {
  const order = armOrderOf(
    input.effect,
    victimTenancyOf(input, victim),
    input.probe,
    'host_controls',
  )
  if (order.kind === 'either_side') return null
  return freshControls(p, input.probe, [input.outsider.ctrl, input.anon], input.effect, order)
}

export type DeltaEffect = Extract<CausalEffect, { readonly kind: 'typed_state_delta' }>
export type Arms = ReadonlyMap<string, CustodyArm>

/**
 * The entity origin a cross-tenant delta's anchor names: a `planted_row` anchor carries the host DB custody of the
 * victim's planted primary key (`host_planted`); an owner readback keeps the served create (`served_create`).
 */
export function entityOriginOf(anchor: VictimAnchor): DeltaEffect['entityOrigin'] {
  switch (anchor.kind) {
    case 'owner_readback':
      return { kind: 'served_create' }
    case 'planted_row':
      return { kind: 'host_planted', pk: anchor.row.pk }
    default:
      return assertNever(anchor)
  }
}

/** The cited delta as sealed arms (`null`: an id that is not a sealed arm). */
export function citeDelta(
  d: CitedTypedStateDelta,
  arms: Arms,
  entityOrigin: DeltaEffect['entityOrigin'],
): DeltaEffect | null {
  const create = arms.get(d.create)
  const rounds = d.rounds.map(r => {
    const [baseline, write, readback] = [
      arms.get(r.baseline),
      arms.get(r.write),
      arms.get(r.readback),
    ]
    return baseline && write && readback ? { mintId: r.mintId, baseline, write, readback } : null
  })
  if (!create || rounds.some(r => r === null) || !d.otherWrites.every(id => arms.has(id)))
    return null
  const { entityPath, fieldPath, hostMints, otherWrites } = d
  const cited = rounds.filter(r => r !== null)
  return {
    kind: 'typed_state_delta',
    create,
    entityOrigin,
    entityPath,
    fieldPath,
    hostMints,
    rounds: cited,
    otherWrites,
  }
}

/** The raw body text of one plane (`''`: no body; `null`: lossy, truncated or unobserved, never a false reading). */
export function bodyText(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  plane: 'request' | 'response',
): string | null {
  return sealedBodyText(p.view, arm.ref, plane)
}

/** Whether `effect` is a `host_planted` typed-state delta whose entity anchor is a served read (not a served create). */
export function isPlantedReadAnchor(
  p: FactEvidenceProjection,
  effect: CausalEffect,
): effect is DeltaEffect & {
  readonly entityOrigin: { readonly kind: 'host_planted'; readonly pk: EntityHandle }
} {
  if (effect.kind !== 'typed_state_delta' || effect.entityOrigin.kind !== 'host_planted')
    return false
  const op = p.view.decodedOperation(effect.create.ref)
  return op.ok && op.value.isReadOperation
}

/** Whether `text` (or any decoded fixpoint pass of it) carries `needle` at token boundaries (case-folded). */
function textCarriesBounded(text: string, needle: string): boolean {
  let cur = text
  for (;;) {
    if (boundedContains(cur.toLowerCase(), needle)) return true
    const next = decodeOnce(cur)
    if (next === cur) return false
    cur = next
  }
}

/** Whether any key or scalar of a decoded JSON value carries `needle` (bounded, case-folded). */
function jsonCarriesBounded(root: unknown, needle: string): boolean {
  const stack: unknown[] = [root]
  while (stack.length > 0) {
    const node = stack.pop()
    if (typeof node === 'string' || typeof node === 'number') {
      if (textCarriesBounded(String(node), needle)) return true
    } else if (Array.isArray(node)) {
      stack.push(...node)
    } else if (typeof node === 'object' && node !== null) {
      for (const [k, v] of Object.entries(node)) {
        if (textCarriesBounded(k, needle)) return true
        stack.push(v)
      }
    }
  }
  return false
}

/**
 * R3-05: whether a pre-anchor poisoning exchange may have addressed or redirected onto a host-planted row `pk`.
 * Fails closed (`true`) on an unreadable/truncated request body, an unobserved response `Location` header, or an
 * undecoded `\u` escape; otherwise checks bounded case-folded text across target, non-volatile request headers,
 * request body (and its decoded JSON tree), and response `Location`.
 */
export function armMayTouchPlantedRow(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  pk: EntityHandle,
): boolean {
  const reqBody = bodyText(p, arm, 'request')
  if (reqBody === null) return true
  const loc = p.view.wireHeaders(arm.ref, 'response', 'location')
  if ('kind' in loc) return true
  const needle = String(pk.value).toLowerCase()
  const reqHeaders = Object.entries(arm.fact.requestHeaders)
    .filter(([k]) => !isVolatileTransportHeader(k.trim().toLowerCase()))
    .map(([, v]) => v)
  const texts = [arm.fact.pathAndQuery, reqBody, ...reqHeaders, ...loc.map(h => p.view.read(h))]
  if (texts.some(t => textCarriesBounded(t, needle))) return true
  if (reqBody.includes('\\u')) {
    const wire = readRequestWireBody(reqBody, undefined)
    return wire.kind === 'raw_wire' && wire.decoded.ok
      ? jsonCarriesBounded(wire.decoded.value, needle)
      : true
  }
  return false
}

/**
 * R3-05 / EP-W0: whether `arm` is a clean client rejection without `Set-Cookie` (a refused prior-round write that mutated
 * nothing and minted no cookie): the shared {@link isCleanWireRefusal} over the sealed envelope (complete REST 4xx, no
 * override, partial RPC result, redirect or `Authorization`), plus no sealed `Set-Cookie` (cookie names never excuse one).
 */
export function isCleanClientRejection(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  if (!isCleanWireRefusal(arm.fact, 'client_rejection', p.view.envelope(arm.ref).kind)) return false
  const cookies = p.view.wireHeaders(arm.ref, 'response', 'set-cookie')
  return !('kind' in cookies) && cookies.length === 0
}
