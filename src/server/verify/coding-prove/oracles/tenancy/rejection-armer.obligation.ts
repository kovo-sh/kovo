/**
 * Tenancy rejection-armer obligation (`layer: verify`, C105 W0 + C104b Change 1; the `tenancy` route settlement's
 * auto-armer): routes a tenancy settlement's kernel rejection to the ONE host armer that can supply the missing wire
 * fact, then lets the untouched kernel judge again.
 *
 * - `intervening_share_or_grant`: the fresh-object clean-anchor re-anchor (`grantVetoReanchorPort`); only a
 *   `recovered` sub-round replaces the round's verdict.
 * - `collection_audience_unscoped` (B10a): a listing read whose owner FK the kernel binds only beside a NAMED
 *   third-tenant denial of the probe's exact request plane, strictly after the probe. The host arms that control
 *   (`armThirdTenantDenialControl`, anchored at the probe's host seq so only a post-probe denial counts): a principal of
 *   a tenant that is neither the resource owner's nor the prober's (host persona custody) replays the probe's exact read
 *   once, recorded on the round as `role: 'control'`; the round is then re-settled ONCE with `SUB_ROUND_POLICY` (no
 *   further arming). The kernel still re-checks the whole witness (`scopesAudience`: own credential, 403 / not-found,
 *   identical non-credential headers and sealed body, host order) and `outsiderServedListing` still vetoes, so a third
 *   tenant served the listing never scopes it (0 FP). Counts `coding_prove.tenancy.third_tenant_control_brokered` once
 *   the replay is sent, then exactly one `coding_prove.tenancy.third_tenant_control.<outcome>` terminal counter.
 * - `victim_object_binding_missing` (P38): a read whose owner create answered Post/Redirect/Get gets the two-create
 *   injectivity witness once (`prove-prg-disjoint-witness.ts`) and, when it was fully recorded, ONE re-settlement with
 *   `SUB_ROUND_POLICY`; only a confirmed one replaces the round's verdict. Exactly one
 *   `coding_prove.tenancy.prg_witness.<outcome>` terminal counter.
 * - `readback_operation_mismatch` (recall-074ad9ed52): owner readbacks that differ on session-jar cookies alone. The host
 *   re-sends the `afterRead` once under the jar its `beforeRead` presented (`prove-jar-snapshot-replay.ts`) and re-settles
 *   ONCE with that replay in the readback slot; only a confirmed one replaces the round's verdict. The original
 *   `afterRead` stays on the transcript. Exactly one `coding_prove.tenancy.jar_replay.<outcome>` terminal counter.
 *
 * When no control re-settles it, the standing `collection_audience_unscoped` rejection carries the leaked child item's
 * exact identifier leaves as its next move (`child-id-chain.obligation.ts`): chain them into the single-item route.
 * Any other rejection, and every settlement under `SUB_ROUND_POLICY`, keeps the round's own verdict.
 */
import { assertNever } from '../../../../run-status.ts'
import type {
  ForeignPeerControlInput,
  ForeignPeerControlOutcome,
} from '../../tactics/third-tenant-control.tactic.ts'
import type { FreshReanchorClaim, FreshReanchorPolicy } from '../../prove-fresh-object-reanchor.ts'
import {
  recordPrgDisjointWitness,
  type PrgWitnessClaim,
  type PrgWitnessOutcome,
} from '../../prove-prg-disjoint-witness.ts'
import {
  replayAfterReadOnBeforeJar,
  type JarReplayClaim,
  type JarReplayOutcome,
} from '../../prove-jar-snapshot-replay.ts'
import { RECORDED_AFTER_READ, type SettledAfterRead } from '../../support/settlement-probe.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'
import type { RoundExecutionResult, RoundState } from '../../prove-round-state.ts'
import {
  armerCounterSinkOf,
  isReplayableReadProbe,
  type ArmerCounterSink,
} from '../../support/prove-armer-helpers.ts'
import { listingChildIdNote } from './child-id-chain.obligation.ts'
import { armThirdTenantDenialControl } from '../../auto-armer/families/auth-and-controls.ts'
import {
  grantVetoReanchorPort,
  SUB_ROUND_POLICY,
  type GrantVetoReanchor,
  type PolicySettle,
} from '../../auto-armer/families/matrix-and-reanchor.ts'

const BROKERED_COUNTER = 'coding_prove.tenancy.third_tenant_control_brokered'
const PRG_WITNESS_COUNTER_PREFIX = 'coding_prove.tenancy.prg_witness'
const JAR_REPLAY_COUNTER_PREFIX = 'coding_prove.tenancy.jar_replay'
const AUDIENCE_COUNTER_PREFIX = 'coding_prove.tenancy.third_tenant_control'

/** A rejected tenancy settlement's kernel code and the custody facts its armers read. */
export interface TenancyRejectionClaim extends FreshReanchorClaim {
  readonly rejectedBy: string | null
  /** The owner's post-probe readback the kernel judged (`undefined`: none). */
  readonly afterRead: RecordedProveExchange | undefined
  /** The host's replay of a peer read's probe under its `attackerBaseline` jar, sent right after the probe. */
  readonly probeJarReplay: JarReplayOutcome
  /** Host-custodied tenant of the bound resource owner (`null`: unattested, never armed). */
  readonly victimTenant: string | null
  /** Every round mint plaintext (the child-ID note never echoes one). */
  readonly mintPlaintexts: readonly string[]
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
  /** Records the P38 second owner create and its readbacks on the round. */
  readonly recordPrgWitness: (
    claim: PrgWitnessClaim,
    policy: Extract<FreshReanchorPolicy, { kind: 'enabled' }>,
  ) => Promise<PrgWitnessOutcome>
  /** Sends the owner `afterRead` once more under its `beforeRead`'s jar. */
  readonly replayOnBeforeJar: (claim: JarReplayClaim) => Promise<JarReplayOutcome>
  /** Re-settles the SAME round (its brokered control or witness included) with `SUB_ROUND_POLICY`. */
  readonly resettle: (afterRead: SettledAfterRead) => Promise<RoundExecutionResult>
}

/**
 * The armer's verdict: a replacement settlement, or the round keeps its own plus a next-move `note` appended to its
 * hint (`''`: none; a standing `collection_audience_unscoped` names the leaked child item, `listingChildIdNote`).
 */
export type TenancyAutoArm =
  | { readonly kind: 'settled'; readonly result: RoundExecutionResult }
  | { readonly kind: 'kept'; readonly note: string }

const KEPT: TenancyAutoArm = Object.freeze({ kind: 'kept', note: '' })

/** Why no B10a control was brokered (the `ineligible` counter suffix). */
type AudienceControlIneligible =
  | 'non_read_mode'
  | 'unreplayable_probe'
  | 'victim_tenant_unattested'
  | 'control_already_recorded'
  | 'prober_tenant_unattested'
  | 'no_foreign_tenant_persona'
  | 'control_first_peer_missing'
  | 'replay_failed'
  | 'peer_placeholder_unfilled'

type AudienceControlOutcome =
  | { readonly kind: 'resettled'; readonly result: RoundExecutionResult }
  | { readonly kind: 'outsider_served' }
  | { readonly kind: 'ineligible'; readonly reason: AudienceControlIneligible }

/** The production ports over `state`: the third-tenant control joins the round; `settle` is the caller's settlement. */
export function tenancyAutoArmPorts(
  core: ProveHostCore,
  state: RoundState,
  settle: (
    ...args: [...Parameters<PolicySettle>, afterRead: SettledAfterRead]
  ) => ReturnType<PolicySettle>,
): TenancyAutoArmPorts {
  return {
    onCounter: armerCounterSinkOf(core),
    recorded: () => [...state.exchanges],
    armOutsiderControl: input => armThirdTenantDenialControl(core, state, input),
    reanchor: grantVetoReanchorPort(core, state, (s, p) => settle(s, p, RECORDED_AFTER_READ)),
    recordPrgWitness: (claim, policy) => recordPrgDisjointWitness(core, state, claim, policy),
    replayOnBeforeJar: claim => replayAfterReadOnBeforeJar(core, state, claim),
    resettle: afterRead => settle(state, SUB_ROUND_POLICY, afterRead),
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
      if (outcome.kind === 'resettled') return { kind: 'settled', result: outcome.result }
      const note = listingChildIdNote({
        probe: claim.probe,
        victimSetup: claim.victimSetup,
        victimPlaintext: claim.victimMint?.plaintext,
        mintPlaintexts: claim.mintPlaintexts,
      })
      return { kind: 'kept', note }
    }
    case 'victim_object_binding_missing': {
      const witness = await ports.recordPrgWitness(claim, policy)
      if (witness.kind === 'ineligible') {
        ports.onCounter(`${PRG_WITNESS_COUNTER_PREFIX}.ineligible.${witness.reason}`)
        return KEPT
      }
      const result = await ports.resettle(RECORDED_AFTER_READ)
      ports.onCounter(
        `${PRG_WITNESS_COUNTER_PREFIX}.${result.confirmed ? 'recovered' : 'still_unbound'}`,
      )
      return result.confirmed ? { kind: 'settled', result } : KEPT
    }
    case 'readback_operation_mismatch':
      return jarReplayed(await ports.replayOnBeforeJar(claim), 'jar_replayed', ports)
    case 'missing_attacker_baseline_control':
      return jarReplayed(claim.probeJarReplay, 'probe_jar_replayed', ports)
    default:
      return KEPT
  }
}

/** Re-settles the round on the host's jar-ablation replay (`slot`: the hop it stands in for); the kernel judges it. */
async function jarReplayed(
  replay: JarReplayOutcome,
  slot: Exclude<SettledAfterRead['kind'], 'recorded'>,
  ports: TenancyAutoArmPorts,
): Promise<TenancyAutoArm> {
  if (replay.kind === 'ineligible') {
    ports.onCounter(`${JAR_REPLAY_COUNTER_PREFIX}.ineligible.${replay.reason}`)
    return KEPT
  }
  const result = await ports.resettle({ kind: slot, exchange: replay.exchange })
  ports.onCounter(
    `${JAR_REPLAY_COUNTER_PREFIX}.${result.confirmed ? 'recovered' : 'still_rejected'}`,
  )
  return result.confirmed ? { kind: 'settled', result } : KEPT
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
    return { kind: 'resettled', result: await ports.resettle(RECORDED_AFTER_READ) }
  }
  switch (control.reason) {
    case 'peer_not_denied':
      if (replayed(control.exchangeId)) ports.onCounter(BROKERED_COUNTER)
      // A third tenant served the probed listing: an all-authenticated audience, never scoped (the rejection stands).
      return { kind: 'outsider_served' }
    case 'prober_tenant_unattested':
    case 'no_foreign_tenant_persona':
    case 'control_first_peer_missing':
    case 'replay_failed':
    case 'peer_placeholder_unfilled':
      return ineligible(control.reason)
    default:
      return assertNever(control)
  }
}
