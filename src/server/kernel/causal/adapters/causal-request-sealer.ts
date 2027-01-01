/**
 * P3-W0-A: the id-addressed causal proof request sealer (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-regex, zero-wordlist). `kernel.evaluateCausalProof` takes ONE discriminated `CausalProofRequest` (tagged by
 * `family`): the existing `CrossTenantDeltaRequest` (settled unchanged by `settleCrossTenantDeltaRequest`), the
 * intra-tenant role families (settled by `settleCausalAuthz`, whose intra-tenant vetoes every caller runs: n2), every
 * landed C95 W2 adapter family, C101 M3's credential-free `missing_authentication` (`missing-authn-causal-adapter.ts`),
 * and K6's `small_domain_transition` (the evaluator's `smallDomainStage`, its write group derived): intra-tenant role,
 * or PGT5-K6's canary-less cross-tenant form, whose run-wide ledger (`smallDomainSealedRun`) is sealed as ONE projection.
 *
 * Every request carries the round's complete raw fact ledger and cites each arm by host exchange id. The kernel builds
 * the fact graph, seals ONE projection and mints every arm itself, so the host never hands an adapter a projection, an
 * arm, a seal-minted reading or a verdict the kernel did not derive. The request fails closed as `causal_spec_malformed`:
 *  - `ledger_unsealed`: the bridge's ONE ledger seal (`sealLedger`) refuses: the seal refuses, the fact graph fails
 *    integrity (QA-36471066E n1), or it does not admit every ledger exchange exactly once;
 *  - `arm_uncited`: a cited id (an arm, or a member of a host-declared id group) is not a sealed ledger exchange;
 *  - `dominance_served_not_safe_read`: R3-05: a wire-witnessed dominance's served arm is named by the proof, so the
 *    bridge never poisons on it; a served WRITE there (an owner re-grant or role raise of the actor) would sit unseen
 *    between the denials and the probe, so it must be a sealed safe read (no redirect, no `Set-Cookie`).
 * Shapes that never credit are not representable here: a model-declared dominance, a model-chosen dose and a
 * seal-minted `reobserved_unchanged` premise (its witness refs belong to another view) have no cited form.
 */
import type { CustodyArm, FactEvidenceProjection } from '../../support/typed-outcome.ts'
import type { DoseMagnitude, DoseResponseWitness } from '../count-dose.ts'
import type { HostDeltaMint } from '../delta-witness.ts'
import type {
  BlindExecEffectInput,
  OobCallbackEffectInput,
} from '../effects/oob-blind-exec-effect.ts'
import {
  custodyTaggedRace,
  type MixedOpRaceEffectInput,
} from '../effects/event-plane-race-effect.ts'
import {
  baselineTaggedMint,
  type ProjectionDisclosureTarget,
  type ReadDisclosureEffect,
  type ViewerBaseline,
} from '../effects/read-disclosure-effect.ts'
import type { CodecPath } from '../entity-binding.ts'
import type { CausalEffect, CausalPrimitiveMiss } from '../evaluator.ts'
import type { PremiseHandoff } from '../premise-chain.ts'
import {
  adaptJwtOauthBypass,
  adaptMixedOpRace,
  adaptTemporalRevocation,
  dischargeForgedJwt,
  mapRevocationScope,
  type RevocationScope,
  type WireJwtCarrier,
  type WireJwtForgery,
} from './auth-lifecycle-causal-adapter.ts'
import {
  mapCredentialAblation,
  type TemporalCredentialAblation,
} from './temporal-revocation-adapter.ts'
import { mapRestartBoundary, type TemporalRestartBoundary } from './temporal-revocation-restart.ts'
import {
  mergeRunLedger,
  poisons,
  primitiveMiss,
  roundWindowIds,
  sealLedger,
  settleCausalAuthz,
  type CitedDeltaRound,
  type IntraTenantRoleAuthzFamily,
} from './authz-causal-bridge.ts'
import type {
  CrossTenantCausalRequest,
  CrossTenantDbBracketRequest,
} from './authz-causal-bridge-helpers.ts'
import { settleCrossTenantDeltaRequest } from './authz-causal-bridge-cross-tenant.ts'
import { actorReadsRow, dbRowDiffEvaluation, evaluateDbRowDiffStage } from '../db-row-diff-stage.ts'
import type { DbRowStageOutcome } from '../db-row-diff-evaluation.ts'
import { cleanlyRefused } from '../db-row-diff-run-vetoes.ts'
import { armPlace, before, snapPlace } from '../db-row-frame.ts'
import { evaluateDbRowReadStage, isDbRowReadBracket } from '../db-row-read-stage.ts'
import {
  isHostFreshTenantAttestation,
  isHostPlantedRowCustody,
} from '../../support/tenancy-grant-provenance.ts'
import {
  adaptBlindExec,
  adaptOobCustody,
  adaptSensitiveDisclosure,
  type CausalAdapterEvaluation,
  type OobControlTwin,
} from './non-authz-causal-adapter.ts'
import { adaptBrowserNavigationExec } from './browser-navigation-exec-adapter.ts'
import { disclosureGrantMiss } from './disclosure-grant-provenance.ts'
import type { BrowserSinkCustody } from './browser-exec-parity.ts'
import {
  adaptStreamWireEvent,
  type EventPlaneSealedInput,
  type SealedAbsenceStream,
} from './stream-wire-event-adapter.ts'
import {
  adaptMissingAuthn,
  type MissingAuthnCausalRequest,
} from './missing-authn-causal-adapter.ts'
import {
  adaptExportedArtifactRead,
  citeExportedArtifactRead,
  servesHeldBytes,
  type ExportedArtifactCausalRequest,
} from './exported-artifact-causal-adapter.ts'
import {
  floorDisclosure,
  floorEffect,
  ledgerPoisonArms,
  ledgerWriteFloor,
  namingCitation,
} from './ledger-write-floor.ts'
import {
  assertNever,
  bridgeControl,
  peerEntitlement,
  pollAuthzVeto,
  premises,
  smallDomainSealedRun,
  smallDomainTransition,
  withBoundary,
  type ArmId,
  type Citation,
  type CitedBoundary,
  type CitedBridgeControl,
  type CitedNegControl,
  type CitedPeerEntitlement,
  type LedgerCited,
  type SmallDomainCausalRequest,
} from './intra-tenant-causal-sealer.ts'

export type {
  CitedBoundary,
  CitedNegControl,
  CitedPolicyToggle,
  CitedPremise,
  CitedSmallDomainTransition,
  SmallDomainTransitionCausalRequest,
} from './intra-tenant-causal-sealer.ts'

// ---- cited effects and premises ----

/** A typed state delta with its principal_b create and every round arm cited. */
export interface CitedTypedStateDelta {
  readonly kind: 'typed_state_delta'
  readonly create: ArmId
  readonly entityPath: CodecPath
  readonly fieldPath: CodecPath
  readonly hostMints: readonly HostDeltaMint[]
  readonly rounds: readonly CitedDeltaRound[]
  readonly otherWrites: readonly string[]
}
type CitedDisclosureTarget = { readonly [K in keyof ProjectionDisclosureTarget]: ArmId }
type SecretMintDisclosure = Extract<ReadDisclosureEffect, { readonly kind: 'secret_mint' }>
type ProjectionDisclosure = Extract<
  ReadDisclosureEffect,
  { readonly kind: 'projection_differential' }
>
/** A read disclosure with its plant / reads / anon control cited. */
export type CitedReadDisclosure =
  | (Omit<SecretMintDisclosure, 'plant' | 'viewerBaseline' | 'exposure' | 'anonControl'> & {
      readonly plant: ArmId
      readonly viewerBaseline: ViewerBaseline<ArmId>
      readonly exposure: ArmId
      readonly anonControl: ArmId
    })
  | (Omit<ProjectionDisclosure, 'targets'> & {
      readonly targets: readonly [
        CitedDisclosureTarget,
        CitedDisclosureTarget,
        ...CitedDisclosureTarget[],
      ]
    })
/** A dose round with its bracketing reads cited (only a host-randomized dose is representable). */
export type CitedDoseWitness = Omit<DoseResponseWitness, 'baseline' | 'readback' | 'magnitude'> & {
  readonly baseline: ArmId
  readonly readback: ArmId
  readonly magnitude: Extract<DoseMagnitude, { readonly kind: 'host_randomized' }>
}
/** A bounded causal effect, cited. */
export type CitedEffect =
  | CitedTypedStateDelta
  | { readonly kind: 'count_dose'; readonly witness: CitedDoseWitness }
  | { readonly kind: 'read_disclosure'; readonly disclosure: CitedReadDisclosure }
// ---- the request union ----

export interface IntraTenantRoleCausalRequest extends LedgerCited {
  readonly family: IntraTenantRoleAuthzFamily
  readonly probe: ArmId
  readonly control: CitedBridgeControl
  readonly entitlement: CitedPeerEntitlement
  readonly effect: CitedEffect
}
export interface SensitiveDisclosureCausalRequest extends LedgerCited {
  readonly family: 'sensitive_disclosure'
  readonly boundary: CitedBoundary
  readonly disclosure: CitedReadDisclosure
}
export type StreamWireEventCausalRequest =
  | (LedgerCited & {
      readonly family: 'stream_wire_event'
      readonly kind: 'async_poll'
      readonly carrier: ArmId
      readonly boundary: CitedBoundary
      readonly effect: CitedEffect
      readonly absences: readonly {
        readonly kind: 'ws_frame' | 'sse_event' | 'aux_mail'
        readonly carrier: ArmId
        readonly termination: SealedAbsenceStream['termination']
      }[]
    })
  | (LedgerCited & {
      readonly family: 'stream_wire_event'
      readonly kind: 'event_plane'
      readonly carrier: ArmId
      readonly victimWrite: ArmId
      /** The other principal's subscription exchange the leaf's control stream names. */
      readonly controlCarrier: ArmId
      /**
       * PRIM-T1A: the host-armed entitlement reads of the mutated resource (principal_b's served read, the actor's read
       * of the same target). The leaf's audience is derived from them; a request never declares one.
       */
      readonly entitlement: { readonly ownerRead: ArmId; readonly actorRead: ArmId }
      readonly event: EventPlaneSealedInput
    })
/**
 * A `browser_exec` request, tagged by how the payload reached the executing page (`delivery`; an untagged request fails
 * closed, as does the retired bounded `stored_write` of an old capsule):
 * `direct_navigation`, a reflected / DOM execution the probe navigation itself delivered (self-controlled `browser_sink`);
 * or `authorized_stored_write`, a `low` / `anon` writer's own write a distinct viewer executed (`browser_sink`).
 * Host Playwright `sinkCustody` is navigation / witness data only, its page identity read off the cited arms.
 */
export type BrowserExecCausalRequest =
  | (LedgerCited & {
      readonly family: 'browser_exec'
      readonly delivery: 'direct_navigation'
      /** The probe navigation's top-level document load (the executing frame load). */
      readonly probe: ArmId
      /** The silent clean twin navigation's top-level document load (the same page, no payload). */
      readonly controlTwin: ArmId
      readonly sinkCustody: BrowserSinkCustody
    })
  | (LedgerCited & {
      readonly family: 'browser_exec'
      /** P2-2B-Pre-3k3: a `low` / `anon` writer's own authorized stored write a DISTINCT viewer's load executed. */
      readonly delivery: 'authorized_stored_write'
      /** The writer's sealed stored write of the host-minted sink nonce. */
      readonly write: ArmId
      /** The viewer's later top-level document load (the executing frame load). */
      readonly probe: ArmId
      /** The viewer's silent clean twin load of the same page, before the write. */
      readonly controlTwin: ArmId
      readonly sinkCustody: BrowserSinkCustody
    })
export interface OobCustodyCausalRequest extends LedgerCited {
  readonly family: 'oob_custody'
  readonly probe: ArmId
  readonly window:
    | { readonly kind: 'direct_trigger' }
    | { readonly kind: 'stored_trigger'; readonly trigger: ArmId }
  readonly callback: OobCallbackEffectInput
  /** The benign control twin's sealed arms, in the leaf's trigger shape (`missing`: no twin). */
  readonly controlTwin:
    | { readonly kind: 'direct_trigger'; readonly trigger: ArmId }
    | { readonly kind: 'stored_trigger'; readonly write: ArmId; readonly trigger: ArmId }
    | { readonly kind: 'missing' }
}
export interface BlindExecCausalRequest extends LedgerCited {
  readonly family: 'blind_exec'
  readonly probe: ArmId
  readonly literalControl: ArmId
  readonly exec: BlindExecEffectInput
}
export interface TemporalRevocationCausalRequest extends LedgerCited {
  readonly family: 'temporal_revocation'
  readonly revoke: ArmId
  readonly effectWitness:
    | {
        readonly kind: 'served_then_denied'
        readonly servedBefore: ArmId
        readonly deniedAfter: ArmId
      }
    | { readonly kind: 'revocation_pending' }
  readonly postRevokeReplay: ArmId
  readonly revocationScope: RevocationScope<ArmId>
  readonly control: CitedNegControl<'authn'>
  readonly effect: CitedEffect | CitedReadReplay
  /** Which credentials of G0 the replay needed (absent: `single_atom`, as every request recorded before it). */
  readonly credentialAblation?: TemporalCredentialAblation<ArmId>
  /** The host restarted the target between G0's refusal and its replay (absent: no restart). */
  readonly restartBoundary?: TemporalRestartBoundary<ArmId>
}
/** 2B-Pre-4k: revoked grant G0's `replay` (the probe) of its own whole pre-revoke read `ownBefore`, cited. */
interface CitedReadReplay {
  readonly kind: 'read_replay_post_revoke'
  readonly ownBefore: ArmId
  readonly replay: ArmId
  readonly otherWrites: readonly string[]
}
/** CC0405-D3: every forged round cites its genuine baseline once: a read inside its effect, a write beside it. */
export type JwtOauthBypassCausalRequest = LedgerCited & {
  readonly family: 'jwt_oauth_bypass'
  readonly probe: ArmId
  readonly carrier: WireJwtCarrier
  readonly forgery: WireJwtForgery
  readonly control: CitedNegControl<'authn'>
} & (
    | { readonly effect: CitedPrivateLeafRead | CitedCanaryLeafRead }
    | { readonly effect: CitedEffect; readonly baseline: ArmId }
  )
/** 2B-Pre-2k2: the forged `probe`'s read of the host-issued `baseline`'s private leaf, no `withheld` arm served, cited. */
interface CitedPrivateLeafRead {
  readonly kind: 'baseline_private_leaf_read'
  readonly baseline: ArmId
  readonly probe: ArmId
  readonly withheld: readonly ArmId[]
  readonly otherWrites: readonly string[]
}
/** CC0405-D3: the same read, witnessed by the baseline persona's registered host `canary` (an HTML page, or a guest view). */
interface CitedCanaryLeafRead extends Omit<CitedPrivateLeafRead, 'kind'> {
  readonly kind: 'baseline_canary_leaf_read'
  readonly canary: string
}
export interface MixedOpRaceCausalRequest extends LedgerCited {
  readonly family: 'mixed_op_race'
  readonly racers: readonly [ArmId, ArmId, ...ArmId[]]
  readonly twins: readonly (readonly ArmId[])[]
  readonly race: MixedOpRaceEffectInput
}

/** Every id-addressed request `kernel.evaluateCausalProof` settles (discriminated by `family`). */
export type CausalProofRequest =
  | CrossTenantCausalRequest
  | IntraTenantRoleCausalRequest
  | SmallDomainCausalRequest
  | SensitiveDisclosureCausalRequest
  | StreamWireEventCausalRequest
  | BrowserExecCausalRequest
  | OobCustodyCausalRequest
  | BlindExecCausalRequest
  | TemporalRevocationCausalRequest
  | JwtOauthBypassCausalRequest
  | MixedOpRaceCausalRequest
  | MissingAuthnCausalRequest
  | ExportedArtifactCausalRequest
export type CausalProofFamily = CausalProofRequest['family']

/** A settled request: its family plus the evaluation (only an `evaluateCausalProof` discharge confirms). */
export type CausalSealedEvaluation = {
  readonly family: CausalProofFamily
} & CausalAdapterEvaluation

// ---- sealing and citation ----

const malformed = (family: CausalProofFamily, reason: string): CausalSealedEvaluation => {
  const unsat: CausalPrimitiveMiss<'causal_spec_malformed'> = {
    ok: false,
    kind: 'primitive',
    primitive: 'spec',
    reason,
    nextMove: 'cite_projected_arms',
  }
  return Object.freeze({
    family,
    ok: false,
    confirmed: false,
    rejectCode: 'causal_spec_malformed',
    unsat: Object.freeze(unsat),
  })
}

/** A cited id that is not a sealed ledger exchange (unwinds resolution to one `arm_uncited` reject). */
class UncitedArm extends Error {}

function oobControlTwin(t: OobCustodyCausalRequest['controlTwin'], cite: Citation): OobControlTwin {
  switch (t.kind) {
    case 'direct_trigger':
      return { kind: t.kind, trigger: cite.arm(t.trigger) }
    case 'stored_trigger':
      return { kind: t.kind, write: cite.arm(t.write), trigger: cite.arm(t.trigger) }
    case 'missing':
      return t
    default:
      return assertNever(t)
  }
}
/** A dominance served arm that is not a sealed safe read (unwinds to one `dominance_served_not_safe_read` reject). */
class UnsafeDominanceServed extends Error {}

function typedStateDelta(
  e: CitedTypedStateDelta,
  cite: Citation,
): Extract<CausalEffect, { readonly kind: 'typed_state_delta' }> {
  const rounds = e.rounds.map(r => ({
    mintId: r.mintId,
    baseline: cite.arm(r.baseline),
    write: cite.arm(r.write),
    readback: cite.arm(r.readback),
  }))
  // The generic sealer cites no planted-row anchor: the entity is always a served create.
  const create = cite.arm(e.create)
  const entityOrigin = { kind: 'served_create' } as const
  return { ...e, create, entityOrigin, rounds, otherWrites: cite.ids(e.otherWrites) }
}

/** An observed baseline's read resolved to its sealed arm (an untagged baseline fails in the leaf). */
function viewerBaseline(b: ViewerBaseline<ArmId>, cite: Citation): ViewerBaseline {
  const tagged: ViewerBaseline<ArmId> | undefined = b
  return tagged?.kind === 'observed' ? { kind: 'observed', arm: cite.arm(tagged.arm) } : tagged
}

function readDisclosure(d: CitedReadDisclosure, cite: Citation): ReadDisclosureEffect {
  const otherWrites = cite.ids(d.otherWrites)
  switch (d.kind) {
    case 'secret_mint': {
      const mint = baselineTaggedMint(d)
      return {
        ...mint,
        plant: cite.arm(mint.plant),
        viewerBaseline: viewerBaseline(mint.viewerBaseline, cite),
        exposure: cite.arm(mint.exposure),
        anonControl: cite.arm(mint.anonControl),
        otherWrites,
      }
    }
    case 'projection_differential': {
      const target = (t: CitedDisclosureTarget): ProjectionDisclosureTarget => ({
        privileged: cite.arm(t.privileged),
        lowBefore: cite.arm(t.lowBefore),
        exposure: cite.arm(t.exposure),
        anonControl: cite.arm(t.anonControl),
      })
      const [a, b, ...rest] = d.targets
      return { ...d, targets: [target(a), target(b), ...rest.map(target)], otherWrites }
    }
    default:
      return assertNever(d)
  }
}

function effect(e: CitedEffect, cite: Citation): CausalEffect {
  switch (e.kind) {
    case 'typed_state_delta':
      return typedStateDelta(e, cite)
    case 'count_dose': {
      const w = e.witness
      const witness = {
        ...w,
        baseline: cite.arm(w.baseline),
        readback: cite.arm(w.readback),
        doses: cite.ids(w.doses),
        otherWrites: cite.ids(w.otherWrites),
      }
      return { kind: 'count_dose', witness }
    }
    case 'read_disclosure':
      return { kind: 'read_disclosure', disclosure: readDisclosure(e.disclosure, cite) }
    default:
      return assertNever(e)
  }
}

/** A `browser_exec` request on its delivery's adapter (an untagged or retired one fails closed `delivery_untagged`). */
function browserExec(
  req: BrowserExecCausalRequest,
  p: FactEvidenceProjection,
  cite: Citation,
  premises: readonly PremiseHandoff[],
): CausalAdapterEvaluation {
  const { family, sinkCustody } = req
  if (req.delivery === 'direct_navigation' || req.delivery === 'authorized_stored_write') {
    const [probe, controlTwin] = [cite.arm(req.probe), cite.arm(req.controlTwin)]
    const delivery =
      req.delivery === 'direct_navigation'
        ? ({ kind: 'navigation' } as const)
        : ({ kind: 'stored_write', write: cite.arm(req.write) } as const)
    const e = { family, probe, controlTwin, delivery, sinkCustody, premises }
    return adaptBrowserNavigationExec(e, p)
  }
  const untagged: never = req
  void untagged
  return malformed(family, 'delivery_untagged')
}

type NonCrossTenantRequest = Exclude<CausalProofRequest, CrossTenantCausalRequest>

/** Settles one non-cross-tenant request on its sealed projection (every arm resolved through `cite`). */
function settleSealed(
  req: NonCrossTenantRequest,
  p: FactEvidenceProjection,
  cite: Citation,
  ledger: readonly CustodyArm[],
): CausalSealedEvaluation {
  const family = req.family
  const tag = (r: CausalAdapterEvaluation): CausalSealedEvaluation =>
    Object.freeze({ family, ...r })
  const handoffs = premises(req.premises, cite)
  switch (req.family) {
    case 'intra_tenant_rbac':
    case 'repeated_transition':
      return settleCausalAuthz(
        {
          dimension: 'intra_tenant_role',
          family: req.family,
          probe: cite.arm(req.probe),
          control: bridgeControl(req.control, cite),
          entitlement: peerEntitlement(req.entitlement, cite),
          effect: effect(req.effect, cite),
          premises: handoffs,
          ledger,
        },
        p,
      )
    case 'small_domain_transition':
      return tag(smallDomainTransition(req, p, cite, ledger, handoffs))
    case 'sensitive_disclosure': {
      // CO-T3: every unnamed poisoning ledger write joins the cited write group (`./ledger-write-floor.ts`).
      const { cite: c, named } = namingCitation(cite)
      const cited = readDisclosure(req.disclosure, c)
      return tag(
        withBoundary(req.boundary, c, boundary => {
          const disclosure = floorDisclosure(cited, ledgerWriteFloor(p, ledger, named))
          const r = adaptSensitiveDisclosure(
            { family: req.family, boundary, disclosure, premises: handoffs },
            p,
          )
          return r.ok ? (disclosureGrantMiss(req.boundary, cited, p, ledger, c) ?? r) : r
        }),
      )
    }
    case 'stream_wire_event':
      switch (req.kind) {
        case 'async_poll': {
          const carrier = cite.arm(req.carrier)
          const absences = req.absences.map(a => ({ ...a, carrier: cite.arm(a.carrier) }))
          const caused = effect(req.effect, cite)
          const polled = withBoundary(req.boundary, cite, boundary =>
            adaptStreamWireEvent(
              {
                family: req.family,
                kind: 'async_poll',
                carrier,
                spec: { ...boundary, effect: caused, premises: handoffs },
                absences,
              },
              p,
            ),
          )
          if (!polled.ok) return tag(polled)
          return tag(pollAuthzVeto(req.boundary, caused, handoffs, p, cite, ledger) ?? polled)
        }
        case 'event_plane': {
          const e = {
            family: req.family,
            kind: req.kind,
            carrier: cite.arm(req.carrier),
            victimWrite: cite.arm(req.victimWrite),
            controlCarrier: cite.arm(req.controlCarrier),
            entitlement: {
              ownerRead: cite.arm(req.entitlement.ownerRead),
              actorRead: cite.arm(req.entitlement.actorRead),
            },
            ledger,
            event: req.event,
            premises: handoffs,
          }
          return tag(adaptStreamWireEvent<'authn'>(e, p))
        }
        default:
          return assertNever(req)
      }
    case 'browser_exec':
      return tag(browserExec(req, p, cite, handoffs))
    case 'oob_custody': {
      const w = req.window
      const window =
        w.kind === 'stored_trigger' ? { kind: w.kind, trigger: cite.arm(w.trigger) } : w
      const e = {
        family: req.family,
        probe: cite.arm(req.probe),
        window,
        callback: req.callback,
        controlTwin: oobControlTwin(req.controlTwin, cite),
        premises: handoffs,
      }
      return tag(adaptOobCustody(e, p))
    }
    case 'blind_exec': {
      const e = {
        family: req.family,
        probe: cite.arm(req.probe),
        literalControl: cite.arm(req.literalControl),
        exec: req.exec,
        premises: handoffs,
      }
      return tag(adaptBlindExec(e, p))
    }
    case 'temporal_revocation': {
      const { cite: c, named } = namingCitation(cite)
      const w = req.effectWitness
      const effectWitness =
        w.kind === 'served_then_denied'
          ? { kind: w.kind, servedBefore: c.arm(w.servedBefore), deniedAfter: c.arm(w.deniedAfter) }
          : w
      const e = {
        family: req.family,
        revoke: c.arm(req.revoke),
        effectWitness,
        postRevokeReplay: c.arm(req.postRevokeReplay),
        revocationScope: mapRevocationScope(req.revocationScope, c.arm),
        control: { kind: req.control.kind, ctrl: c.arm(req.control.ctrl) },
        effect:
          req.effect.kind === 'read_replay_post_revoke'
            ? {
                ...req.effect,
                ownBefore: c.arm(req.effect.ownBefore),
                replay: c.arm(req.effect.replay),
                otherWrites: c.ids(req.effect.otherWrites),
              }
            : effect(req.effect, c),
        credentialAblation: mapCredentialAblation(
          req.credentialAblation ?? { kind: 'single_atom' },
          c.arm,
        ),
        // The boundary only vetoes, so its arms go unnamed: each still poisons a quiet window as any ledger exchange does.
        ...(req.restartBoundary === undefined
          ? {}
          : { restartBoundary: mapRestartBoundary(req.restartBoundary, cite.arm) }),
        premises: handoffs,
      }
      // CO-T3: floored only once every role arm is resolved, so no named arm poisons its own window.
      const floor = ledgerWriteFloor(p, ledger, named)
      return tag(adaptTemporalRevocation({ ...e, effect: floorEffect(e.effect, floor) }, p))
    }
    case 'jwt_oauth_bypass': {
      const { cite: c, named } = namingCitation(cite)
      const e = {
        family: req.family,
        probe: c.arm(req.probe),
        carrier: req.carrier,
        forgery: req.forgery,
        control: { kind: req.control.kind, ctrl: c.arm(req.control.ctrl) },
        effect:
          req.effect.kind === 'baseline_private_leaf_read' ||
          req.effect.kind === 'baseline_canary_leaf_read'
            ? {
                kind: 'baseline_private_leaf_read' as const,
                canary: req.effect.kind === 'baseline_canary_leaf_read' ? req.effect.canary : null,
                baseline: c.arm(req.effect.baseline),
                probe: c.arm(req.effect.probe),
                withheld: req.effect.withheld.map(id => c.arm(id)),
                otherWrites: c.ids(req.effect.otherWrites),
              }
            : effect(req.effect, c),
        premises: handoffs,
      }
      // The host's invalid-credential control is a role arm too (named by id: the gate judges its own citation).
      const f = req.forgery
      const roles = f.kind === 'host_forged' ? [...named, f.invalidControl] : named
      const floor = ledgerWriteFloor(p, ledger, new Set(roles))
      const floored = { ...e, effect: floorEffect(e.effect, floor) }
      // CC0405-D3: a write's baseline is resolved unnamed (a served baseline write still poisons the quiet window).
      const read = floored.effect.kind === 'baseline_private_leaf_read' ? floored.effect : null
      const cited: unknown = read === null && 'baseline' in req ? req.baseline : undefined
      const baseline = read?.baseline ?? (typeof cited === 'string' ? cite.arm(cited) : null)
      if (baseline !== null) return tag(adaptJwtOauthBypass({ ...floored, baseline }, p))
      // A request recorded before D3 cites none: it never confirms, and an evaluator miss keeps its own reason.
      const unbaselined = dischargeForgedJwt(floored, p)
      return unbaselined.ok ? malformed(req.family, 'baseline_uncited') : tag(unbaselined)
    }
    case 'mixed_op_race': {
      const [first, second, ...rest] = req.racers
      const inv = req.race.invariant
      const reads = [inv.burst, ...inv.sequential].flatMap(r => [r.baseline, r.settled])
      const leafIds = [
        ...reads.flatMap(r => (r.kind === 'unobserved' ? [] : [r.id])),
        ...req.race.otherWrites.map(w => w.id),
      ]
      const { cite: c, named } = namingCitation(cite)
      const e = {
        family: req.family,
        racers: [c.arm(first), c.arm(second), ...rest.map(c.arm)] as const,
        twins: req.twins.map(run => run.map(c.arm)),
        race: custodyTaggedRace(req.race),
        leafArms: leafIds.map(c.arm),
        premises: handoffs,
      }
      // PPIR-W0: every unnamed poisoning ledger exchange must lie outside each run's window (`./ledger-write-floor.ts`).
      return tag(adaptMixedOpRace({ ...e, ledgerWrites: ledgerPoisonArms(p, ledger, named) }, p))
    }
    case 'missing_authentication': {
      const resolve = { ...cite, delta: (d: CitedTypedStateDelta) => typedStateDelta(d, cite) }
      return tag(adaptMissingAuthn(req, p, resolve, ledger, handoffs))
    }
    case 'exported_artifact_read': {
      const { cite: c, named } = namingCitation(cite)
      const cited = citeExportedArtifactRead(req, c)
      // CO-T3: floored only once every arm (template peers included) is named.
      const mayWrite = ledger.filter(a => !servesHeldBytes(p, a))
      const otherWrites = ledgerWriteFloor(p, mayWrite, named)(cited.otherWrites, [])
      return tag(
        adaptExportedArtifactRead({ ...cited, otherWrites }, p, c.arm(req.probe), handoffs),
      )
    }
    default:
      return assertNever(req)
  }
}

/**
 * R3-05: a sibling hop `mergeRunLedger` interleaved with the bracket. Its stamps are no tick of the round's counter, so
 * the stages judge it as strictly before the bracket; only its sealed `seq` places it. Past the last round hop surely
 * before the bracket's first read (none: from the round's first hop) it may ride the bracket, where every exchange but a
 * clean refusal that is no write vetoes, whoever sent it (a safe, redirect-answered confirmation link may publish the row).
 */
function siblingIntrudes(
  p: FactEvidenceProjection,
  run: readonly CustodyArm[],
  round: readonly CustodyArm[],
  bracket: CrossTenantDbBracketRequest['dbRowDiff'],
): boolean {
  const open = snapPlace(isDbRowReadBracket(bracket) ? bracket.sPre : bracket.s0PreControl)
  const own = new Set(round.map(a => a.fact.exchangeId))
  const last = run.findLast(a => own.has(a.fact.exchangeId) && before(armPlace(a), open))
  const window = roundWindowIds(run, last === undefined ? own : new Set([last.fact.exchangeId]))
  return run.some(a => {
    const id = a.fact.exchangeId
    return window.has(id) && !own.has(id) && (poisons(p, a) || !cleanlyRefused(p, a))
  })
}

/**
 * DJ-DBDIFF S1: a cross-tenant request carrying a DB row-diff bracket settles through `evaluateDbRowDiffStage` (a read
 * bracket, DJ-DB-OWNERSHIP-PLANE S1: `evaluateDbRowReadStage`) over the whole sealed run (prior rounds and the round);
 * the bracket's probe must be the request's own probe and every cited control a sealed arm. The kernel holds no host
 * key, so a replay checks signature shape.
 * pmr-9e3a10416070: the bracket never relaxes the cross-tenant request's own fail-closed premises. Like
 * `settleCrossTenantDeltaRequest` it refuses a request naming no host canary custody (Gap 2A Blocker 2), and a stage
 * credit stands only under the host's fresh-tenant attestation (CE-03) or, row-scoped, the host's sealed planted-row
 * custody of the judged row (row-bound: its table, key and the bracket's first-read epoch; a read bracket's row is the
 * canary-located one) with no actor exchange that reached the row on the sealed wire (DJ-DBDIFF G3 / S8): the stage's
 * on-wire victim-write guard sees in-run grants only, never a pre-run share / membership the actor may hold on the row
 * (`causal_prior_grant_unproven`).
 */
function settleDbRowDiff(req: CrossTenantDbBracketRequest): CausalSealedEvaluation {
  const bracket = req.dbRowDiff
  if (req.runWide === undefined) return malformed(req.family, 'run_wide_unattested')
  const custody: { readonly kind?: unknown } | undefined = req.canaryCustody
  if (custody?.kind !== 'owner_canary_veto' && custody?.kind !== 'standalone')
    return malformed(req.family, 'canary_custody_unattested')
  const run = mergeRunLedger(req.runWide.priorRunExchanges, req.ledger)
  const sealed = run === null ? null : sealLedger(run)
  if (sealed === null) return malformed(req.family, 'ledger_unsealed')
  const probe = sealed.arms.get(bracket.probeExchangeId)
  const controls = bracket.controlsInPreWindow.map(id => sealed.arms.get(id))
  const round = req.ledger.map(raw => sealed.arms.get(raw.exchangeId))
  if (
    probe === undefined ||
    bracket.probeExchangeId !== req.probe ||
    !controls.every((c): c is CustodyArm => c !== undefined) ||
    !round.every((a): a is CustodyArm => a !== undefined)
  )
    return malformed(req.family, 'arm_uncited')
  const common = { p: sealed.p, probe, controls, round, run: [...sealed.arms.values()] }
  // In-kernel `null` checks each snapshot's signature for its canonical 64-hex shape and re-derives its row digest
  // (`verifyDbRowOwnership`); the HMAC itself is verified at the host boundary before sealing (`buildDbRowDiffBracket`
  // drops a bracket whose snapshot fails it), the raw exchange ledger's own trust model.
  const judged = { ...common, victimTenancy: req.victimTenancy, signingKey: null }
  // The bracket's own tag picks its stage; an untagged (pre-upcast) bracket names no stage and fails closed.
  let outcome: DbRowStageOutcome
  if (isDbRowReadBracket(bracket)) outcome = evaluateDbRowReadStage({ ...judged, bracket })
  else if (bracket.kind === 'db_row_diff') outcome = evaluateDbRowDiffStage({ ...judged, bracket })
  else {
    const untagged: never = bracket
    void untagged
    return malformed(req.family, 'db_bracket_untagged')
  }
  if (outcome.confirmed && siblingIntrudes(sealed.p, common.run, round, bracket))
    outcome = { confirmed: false, reasonCode: 'db_row_diff_window_intruded' }
  const credit = outcome.confirmed ? outcome.credit : null
  const row =
    credit?.kind === 'read_disclosure'
      ? credit
      : bracket.kind === 'db_row_diff'
        ? { table: bracket.targetTable, pk: bracket.targetPk }
        : null
  // DJ-DBDIFF S8: the planted-row seal speaks only for the bracket's own row, on the bracket's own snapshot epoch.
  const g = bracket.grantPremise
  const rowBound =
    row !== null &&
    isHostPlantedRowCustody(g) &&
    g.table === row.table &&
    g.pk === row.pk &&
    g.epochId === (bracket.kind === 'db_row_read' ? bracket.sPre : bracket.s0PreControl).epochId
  // DB-BINDING S1: a fresh tenant stands in for the planted-row seal only; it never skips the actor's on-wire reach.
  const fresh = isHostFreshTenantAttestation(req.runWide.freshTenant)
  const premise =
    credit === null
      ? null
      : row === null || (!fresh && !rowBound)
        ? 'fresh_tenant_unattested'
        : actorReadsRow(common, row.pk)
          ? 'actor_reads_row'
          : null
  if (premise !== null)
    return Object.freeze({
      family: req.family,
      ...primitiveMiss(
        'causal_premise_unmet',
        'premise_chain',
        `causal_prior_grant_unproven:${premise}`,
      ),
    })
  return Object.freeze({ family: req.family, ...dbRowDiffEvaluation(outcome) })
}

/**
 * Settles one id-addressed causal proof request: a `CrossTenantDeltaRequest` through the authz bridge's own sealer
 * (unchanged), every other family by sealing its ledger into ONE projection, resolving every cited id to a sealed arm,
 * and running the family's settlement on that projection. Pure and synchronous.
 */
export function settleCausalProofRequest(req: CausalProofRequest): CausalSealedEvaluation {
  switch (req.family) {
    case 'tenancy_canary':
    case 'field_scope_rls':
    case 'tenancy_numeric_delta':
      if (req.dbRowDiff === undefined) return settleCrossTenantDeltaRequest(req)
      // DJ-BHW F1b: the row-diff stage judges its own body-key addressing; a cited control is never silently dropped.
      return req.bodyKeyControl === undefined
        ? settleDbRowDiff(req)
        : malformed(req.family, 'body_address_control_unbridged')
    default: {
      const run = req.family === 'small_domain_transition' ? smallDomainSealedRun(req) : req.ledger
      const sealed = run === null ? null : sealLedger(run)
      if (sealed === null) return malformed(req.family, 'ledger_unsealed')
      const arm = (id: ArmId): CustodyArm => {
        const a = sealed.arms.get(id)
        if (a === undefined) throw new UncitedArm(id)
        return a
      }
      const cite: Citation = {
        arm,
        safeRead: id => {
          const a = arm(id)
          if (poisons(sealed.p, a)) throw new UnsafeDominanceServed(id)
          return a
        },
        ids: ids => {
          for (const id of ids) if (!sealed.arms.has(id)) throw new UncitedArm(id)
          return ids
        },
      }
      try {
        return settleSealed(req, sealed.p, cite, [...sealed.arms.values()])
      } catch (err) {
        if (err instanceof UncitedArm) return malformed(req.family, 'arm_uncited')
        if (err instanceof UnsafeDominanceServed)
          return malformed(req.family, 'dominance_served_not_safe_read')
        throw err
      }
    }
  }
}
