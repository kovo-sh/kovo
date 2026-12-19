/**
 * Tenancy auto-armer family (`layer: verify`, C105 W0 + C104b Change 1): routes a tenancy settlement's kernel rejection
 * to the ONE host armer that can supply the missing wire fact, then lets the untouched kernel judge again.
 *
 * - `intervening_share_or_grant`: the fresh-object clean-anchor re-anchor (`grantVetoReanchorPort`); only a
 *   `recovered` sub-round replaces the round's verdict.
 * - `collection_audience_unscoped` (B10a): a listing read whose victim FK the kernel binds only beside a NAMED
 *   third-tenant denial of the probe's exact request plane, strictly after the probe. The host arms that control
 *   (`armThirdTenantDenialControl`, anchored at the probe's host seq so only a post-probe denial counts): a principal of
 *   a tenant that is neither the victim owner's nor the prober's (host persona custody) replays the probe's exact read
 *   once, recorded on the round as `role: 'control'`; the round is then re-settled ONCE with `SUB_ROUND_POLICY` (no
 *   further arming). The kernel still re-checks the whole witness (`scopesAudience`: own credential, 403 / not-found,
 *   identical non-credential headers and sealed body, host order) and `outsiderServedListing` still vetoes, so a third
 *   tenant served the listing never scopes it (0 FP). Counts `coding_prove.tenancy.third_tenant_control_brokered` once
 *   the replay is sent, then exactly one `coding_prove.tenancy.third_tenant_control.<outcome>` terminal counter.
 *
 * Any other rejection, and every settlement under `SUB_ROUND_POLICY`, keeps the round's own verdict.
 *
 * `planTenancyNegControls` is the tenancy family of the unified negative-control planner (`prove-neg-control-planner.ts`,
 * pure): the pre-kernel host controls each tenancy settlement path brokers, in the order the host sends them.
 */
import type { TenancyCanaryInput } from '../../../../kernel/index.ts'
import { isAnonExchange } from '../../../../kernel/support/tenant-identity.ts'
import { assertNever } from '../../../../run-status.ts'
import type {
  ForeignPeerControlInput,
  ForeignPeerControlOutcome,
} from '../../prove-causal-arm-broker.ts'
import type { FreshReanchorClaim, FreshReanchorPolicy } from '../../prove-fresh-object-reanchor.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'
import type { RoundExecutionResult, RoundState } from '../../prove-round-state.ts'
import {
  armerCounterSinkOf,
  isReplayableReadProbe,
  type ArmerCounterSink,
} from '../../support/prove-armer-helpers.ts'
import type { NegControlArm } from '../../prove-neg-control-planner.ts'
import type { SmallIntFkControlPremise } from '../../prove-secondary-fk-int-control.ts'
import { anonReplayArm, armThirdTenantDenialControl } from './auth-and-controls.ts'
import {
  grantVetoReanchorPort,
  SUB_ROUND_POLICY,
  type GrantVetoReanchor,
  type PolicySettle,
} from './matrix-and-reanchor.ts'

const BROKERED_COUNTER = 'coding_prove.tenancy.third_tenant_control_brokered'
const AUDIENCE_COUNTER_PREFIX = 'coding_prove.tenancy.third_tenant_control'

/** A rejected tenancy settlement's kernel code and the custody facts its armers read. */
export interface TenancyRejectionClaim extends FreshReanchorClaim {
  readonly rejectedBy: string | null
  /** Host-custodied tenant of the bound victim owner (`null`: unattested, never armed). */
  readonly victimTenant: string | null
}

/** The host ports the tenancy armers send and re-settle through (`tenancyAutoArmPorts` in production). */
export interface TenancyAutoArmPorts {
  readonly onCounter: ArmerCounterSink
  /** A snapshot of the round's recorded exchanges, in host order. */
  readonly recorded: () => readonly RecordedProveExchange[]
  readonly armOutsiderControl: (
    input: ForeignPeerControlInput,
  ) => Promise<ForeignPeerControlOutcome>
  readonly reanchor: GrantVetoReanchor
  /** Re-settles the SAME round (its brokered control included) with `SUB_ROUND_POLICY`. */
  readonly resettle: () => Promise<RoundExecutionResult>
}

/** The armer's verdict: a replacement settlement, or the round keeps its own. */
export type TenancyAutoArm =
  | { readonly kind: 'settled'; readonly result: RoundExecutionResult }
  | { readonly kind: 'kept' }

const KEPT: TenancyAutoArm = Object.freeze({ kind: 'kept' })

/** Why no B10a control was brokered (the `ineligible` counter suffix). */
type AudienceControlIneligible =
  | 'non_read_mode'
  | 'unreplayable_probe'
  | 'victim_tenant_unattested'
  | 'control_already_recorded'
  | 'prober_tenant_unattested'
  | 'no_foreign_tenant_persona'
  | 'replay_failed'

type AudienceControlOutcome =
  | { readonly kind: 'resettled'; readonly result: RoundExecutionResult }
  | { readonly kind: 'outsider_served' }
  | { readonly kind: 'ineligible'; readonly reason: AudienceControlIneligible }

/** The production ports over `state`: the third-tenant control joins the round; `settle` is the caller's settlement. */
export function tenancyAutoArmPorts(
  core: ProveHostCore,
  state: RoundState,
  settle: PolicySettle,
): TenancyAutoArmPorts {
  return {
    onCounter: armerCounterSinkOf(core),
    recorded: () => [...state.exchanges],
    armOutsiderControl: input => armThirdTenantDenialControl(core, state, input),
    reanchor: grantVetoReanchorPort(core, state, settle),
    resettle: () => settle(state, SUB_ROUND_POLICY),
  }
}

/** Routes a tenancy rejection to its host armer (see the module doc); `SUB_ROUND_POLICY` never arms. */
export async function autoArmTenancyRejection(
  claim: TenancyRejectionClaim,
  policy: FreshReanchorPolicy,
  ports: TenancyAutoArmPorts,
): Promise<TenancyAutoArm> {
  if (policy.kind === 'sub_round') return KEPT
  switch (claim.rejectedBy) {
    case 'intervening_share_or_grant': {
      const fresh = await ports.reanchor(claim, policy)
      return fresh.kind === 'recovered' ? { kind: 'settled', result: fresh.result } : KEPT
    }
    case 'collection_audience_unscoped': {
      const outcome = await audienceControlOutcome(claim, ports)
      const suffix = outcome.kind === 'ineligible' ? `ineligible.${outcome.reason}` : outcome.kind
      ports.onCounter(`${AUDIENCE_COUNTER_PREFIX}.${suffix}`)
      return outcome.kind === 'resettled' ? { kind: 'settled', result: outcome.result } : KEPT
    }
    default:
      return KEPT
  }
}

async function audienceControlOutcome(
  claim: TenancyRejectionClaim,
  ports: TenancyAutoArmPorts,
): Promise<AudienceControlOutcome> {
  const ineligible = (reason: AudienceControlIneligible) =>
    ({ kind: 'ineligible', reason }) as const
  const { probe } = claim
  if (claim.mode !== 'read') return ineligible('non_read_mode')
  if (!isReplayableReadProbe(probe)) return ineligible('unreplayable_probe')
  if (claim.victimTenant === null || claim.victimTenant === '')
    return ineligible('victim_tenant_unattested')
  const recorded = ports.recorded()
  const control = await ports.armOutsiderControl({
    ownerTenantId: claim.victimTenant,
    proberPersona: probe.actorPersona,
    probe,
    // B10a credits only a strictly post-probe denial: an earlier one is never reused as the control.
    anchorSeq: probe.seq,
    recorded,
  })
  const replayed = (exchangeId: string): boolean => !recorded.some(e => e.exchangeId === exchangeId)
  if (control.ok) {
    // A post-probe denial the kernel already saw and still refused: re-settling cannot change the verdict.
    if (control.source === 'recorded') return ineligible('control_already_recorded')
    ports.onCounter(BROKERED_COUNTER)
    return { kind: 'resettled', result: await ports.resettle() }
  }
  switch (control.reason) {
    case 'peer_not_denied':
      if (replayed(control.exchangeId)) ports.onCounter(BROKERED_COUNTER)
      // A third tenant served the probed listing: an all-authenticated audience, never scoped (the rejection stands).
      return { kind: 'outsider_served' }
    case 'prober_tenant_unattested':
    case 'no_foreign_tenant_persona':
    case 'replay_failed':
      return ineligible(control.reason)
    default:
      return assertNever(control)
  }
}

/** A tenancy settlement path's negative-control request (the facts its pre-kernel host controls are planned from). */
export type TenancyNegControlRequest =
  | {
      readonly family: 'tenancy_canary'
      readonly mode: TenancyCanaryInput['mode']
      readonly probe: RecordedProveExchange
      /** The victim object is a host-minted (or adopted) canary, not a no-mint baseline. */
      readonly victimMinted: boolean
      /** Host-minted plaintexts the same-object control keeps verbatim (victim id, the probe's mutation canary). */
      readonly keepSecrets: readonly string[]
    }
  | {
      readonly family: 'handle_squat'
      readonly probe: RecordedProveExchange
      readonly keepSecrets: readonly string[]
    }
  | {
      readonly family: 'secondary_fk'
      readonly probe: RecordedProveExchange
      readonly fkControl: SmallIntFkControlPremise
    }

/**
 * The tenancy family's planned controls, in host send order:
 *  - `tenancy_canary`: the same-object anonymous replay (pre-probe for `delete`, whose kernel judges the dispatch-time
 *    control; post-probe otherwise). A minted victim's credential-free anonymous read probe IS that request, so a
 *    byte-equal replay could only self-veto: none is planned;
 *  - `handle_squat`: the post-probe anonymous replay keeping the squat's minted secrets;
 *  - `secondary_fk`: the canary-blank post-probe anonymous replay, then the small-int unissued-id control (kernel leg
 *    c), which the int-control planner skips itself for a non-small-int premise.
 */
export function planTenancyNegControls(req: TenancyNegControlRequest): readonly NegControlArm[] {
  switch (req.family) {
    case 'tenancy_canary': {
      const { mode, probe } = req
      const anonRead =
        mode === 'read' && isAnonExchange(probe) && probe.credentialFingerprint === null
      if (req.victimMinted && anonRead) return []
      const placement = mode === 'delete' ? 'before_probe' : 'after_probe'
      return [anonReplayArm(probe, { placement, keepSecrets: req.keepSecrets })]
    }
    case 'handle_squat':
      return [anonReplayArm(req.probe, { placement: 'after_probe', keepSecrets: req.keepSecrets })]
    case 'secondary_fk':
      return [
        anonReplayArm(req.probe, { placement: 'after_probe', keepSecrets: [] }),
        Object.freeze({ kind: 'small_int_fk_unissued', probe: req.probe, premise: req.fkControl }),
      ]
    default:
      return assertNever(req)
  }
}
