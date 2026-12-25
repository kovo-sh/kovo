/**
 * Tenancy rejection-armer obligation (`layer: verify`, C105 W0 + C104b Change 1; the `tenancy` route settlement's
 * auto-armer): routes a tenancy settlement's kernel rejection to the ONE host armer that can supply the missing wire
 * fact, then lets the untouched kernel judge again.
 *
 * - `collection_audience_unscoped` (B10a): a listing read whose owner FK the kernel binds only beside a NAMED
 *   third-tenant denial of the probe's exact request plane, strictly after the probe. The host arms that control
 *   (`armThirdTenantDenialControl`, anchored at the probe's host seq so only a post-probe denial counts): a principal of
 *   a tenant that is neither the resource owner's nor the prober's (host persona custody) replays the probe's exact read
 *   once, recorded on the round as `role: 'control'`; the round is then re-settled ONCE with `RESETTLED_POLICY` (no
 *   further arming). The kernel still re-checks the whole witness (`scopesAudience`: own credential, 403 / not-found,
 *   identical non-credential headers and sealed body, host order) and `outsiderServedListing` still vetoes, so a third
 *   tenant served the listing never scopes it (0 FP). Counts `coding_prove.tenancy.third_tenant_control_brokered` once
 *   the replay is sent, then exactly one `coding_prove.tenancy.third_tenant_control.<outcome>` terminal counter.
 * - `victim_object_binding_missing` (P38): a read whose owner create answered Post/Redirect/Get gets the two-create
 *   injectivity witness once (`prove-prg-disjoint-witness.ts`) and, when it was fully recorded, ONE re-settlement with
 *   `RESETTLED_POLICY`; only a confirmed one replaces the round's verdict. Exactly one
 *   `coding_prove.tenancy.prg_witness.<outcome>` terminal counter.
 * - `readback_operation_mismatch` (recall-074ad9ed52): owner readbacks that differ on session-jar cookies alone. The host
 *   re-sends the `afterRead` once under the jar its `beforeRead` presented (`prove-jar-snapshot-replay.ts`) and re-settles
 *   ONCE with that replay in the readback slot; only a confirmed one replaces the round's verdict. The original
 *   `afterRead` stays on the transcript. Exactly one `coding_prove.tenancy.jar_replay.<outcome>` terminal counter.
 *
 * Every armer sends in-pass, at most once per (claim, probe, kind) of a round (`RoundState.tenancyRearms`): a later pass
 * or a universal sibling finds the B10a control and the P38 witness hops on the transcript its own settlement already
 * judged, so it keeps that verdict (`coding_prove.tenancy.rearm_spent.<kind>`); a jar replay stands in for another hop,
 * so the one recorded replay is judged again with no new send.
 *
 * Any other rejection, and every settlement under `RESETTLED_POLICY`, keeps the round's own verdict.
 */
import { assertNever } from '../../../../run-status.ts'
import { recordPrgDisjointWitness, type PrgWitnessClaim } from '../../prove-prg-disjoint-witness.ts'
import {
  replayAfterReadOnBeforeJar,
  type JarReplayClaim,
  type JarReplayOutcome,
} from '../../prove-jar-snapshot-replay.ts'
import { RECORDED_AFTER_READ, type SettledAfterRead } from '../../support/settlement-probe.ts'
import type { ProveHostCore } from '../../prove-host-core.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'
import type { RoundExecutionResult, RoundState, TenancyRearmKind } from '../../prove-round-state.ts'
import {
  armerCounterSinkOf,
  isReplayableReadProbe,
  RESETTLED_POLICY,
  type ArmerCounterSink,
  type RejectionArmPolicy,
} from '../../support/prove-armer-helpers.ts'
import { armThirdTenantDenialControl } from '../../auto-armer/families/auth-and-controls.ts'

const BROKERED_COUNTER = 'coding_prove.tenancy.third_tenant_control_brokered'
const PRG_WITNESS_COUNTER_PREFIX = 'coding_prove.tenancy.prg_witness'
const JAR_REPLAY_COUNTER_PREFIX = 'coding_prove.tenancy.jar_replay'
const REARM_SPENT_COUNTER_PREFIX = 'coding_prove.tenancy.rearm_spent'
const AUDIENCE_COUNTER_PREFIX = 'coding_prove.tenancy.third_tenant_control'

/** A rejected tenancy settlement's kernel code and the custody facts its armers read. */
export interface TenancyRejectionClaim extends PrgWitnessClaim {
  readonly rejectedBy: string | null
  readonly probe: RecordedProveExchange
  /** The owner's pre-probe readback the write / delete kernel anchors on (`undefined`: none recorded). */
  readonly beforeRead: RecordedProveExchange | undefined
  /** The owner's post-probe readback the kernel judged (`undefined`: none). */
  readonly afterRead: RecordedProveExchange | undefined
  /** The host's replay of a peer read's probe under its `attackerBaseline` jar, sent right after the probe. */
  readonly probeJarReplay: JarReplayOutcome
  /** Host-custodied tenant of the bound resource owner (`null`: unattested, never armed). */
  readonly victimTenant: string | null
}

/** Re-settles the SAME round (its brokered control or witness included) under `policy`. */
export type TenancyResettle = (
  policy: RejectionArmPolicy,
  afterRead: SettledAfterRead,
) => Promise<RoundExecutionResult>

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
  | 'control_first_peer_missing'
  | 'replay_failed'
  | 'peer_placeholder_unfilled'

type AudienceControlOutcome =
  | { readonly kind: 'resettled'; readonly result: RoundExecutionResult }
  | { readonly kind: 'outsider_served' }
  | { readonly kind: 'ineligible'; readonly reason: AudienceControlIneligible }

/**
 * The (claim, probe, kind) identity of one re-arm: `probe` as that kind's evidence is anchored to it, then the bound
 * facts its arm reads. A B10a denial and a jar replay count only for the probe exchange they follow, so a re-sent probe
 * arms its own; the P38 witness is anchored on the owner's create, so any re-send of the probe's operation shares it.
 */
const rearmKeyOf = (
  kind: TenancyRearmKind,
  probe: readonly string[],
  claim: readonly (string | null | undefined)[],
): string => JSON.stringify([kind, probe, claim.map(c => c ?? null)])

/** The probe's operation as its persona sent it: what a host re-send of the same probe repeats. */
const probeOperation = (p: RecordedProveExchange): readonly string[] => [
  p.actorPersona,
  p.method.toUpperCase(),
  p.origin,
  p.pathAndQuery,
]

/** Spends the round's one re-arm of `key`; `false` (counted): an earlier settlement of the round already sent it. */
function spendRearm(
  core: ProveHostCore,
  state: RoundState,
  kind: 'third_tenant_control' | 'prg_witness',
  key: string,
): boolean {
  const { sent } = state.tenancyRearms
  if (sent.has(key)) {
    core.onCounter?.(`${REARM_SPENT_COUNTER_PREFIX}.${kind}`)
    return false
  }
  sent.add(key)
  return true
}

/** The round's one jar replay of `later` under `earlier`'s jar for `probe`: sent on first demand, then held. */
export async function jarReplayOnce(
  core: ProveHostCore,
  state: RoundState,
  kind: 'after_read_jar' | 'probe_jar',
  probe: RecordedProveExchange,
  arms: {
    readonly mode: string
    readonly earlier: RecordedProveExchange | undefined
    readonly later: RecordedProveExchange | undefined
  },
  send: () => Promise<JarReplayOutcome>,
): Promise<JarReplayOutcome> {
  const { jarReplays } = state.tenancyRearms
  const { mode, earlier, later } = arms
  const key = rearmKeyOf(kind, [probe.exchangeId], [mode, earlier?.exchangeId, later?.exchangeId])
  const held = jarReplays.get(key)
  if (held !== undefined) {
    if (held.kind === 'replayed') core.onCounter?.(`${REARM_SPENT_COUNTER_PREFIX}.${kind}`)
    return held
  }
  const replay = await send()
  jarReplays.set(key, replay)
  return replay
}

/** Routes a tenancy rejection to its host armer (see the module doc); `RESETTLED_POLICY` never arms. */
export async function autoArmTenancyRejection(
  core: ProveHostCore,
  state: RoundState,
  claim: TenancyRejectionClaim,
  policy: RejectionArmPolicy,
  settle: TenancyResettle,
): Promise<TenancyAutoArm> {
  if (policy.kind === 'resettled') return KEPT
  const onCounter = armerCounterSinkOf(core)
  const { mode, probe, beforeRead, afterRead } = claim
  switch (claim.rejectedBy) {
    case 'collection_audience_unscoped': {
      const key = rearmKeyOf('third_tenant_control', [probe.exchangeId], [mode, claim.victimTenant])
      if (!spendRearm(core, state, 'third_tenant_control', key)) return KEPT
      const outcome = await audienceControlOutcome(core, state, claim, settle)
      const suffix = outcome.kind === 'ineligible' ? `ineligible.${outcome.reason}` : outcome.kind
      onCounter(`${AUDIENCE_COUNTER_PREFIX}.${suffix}`)
      return outcome.kind === 'resettled' ? { kind: 'settled', result: outcome.result } : KEPT
    }
    case 'victim_object_binding_missing': {
      const key = rearmKeyOf('prg_witness', probeOperation(probe), [
        mode,
        claim.victimSetup?.exchangeId,
      ])
      if (!spendRearm(core, state, 'prg_witness', key)) return KEPT
      const witness = await recordPrgDisjointWitness(core, state, claim, policy)
      if (witness.kind === 'ineligible') {
        onCounter(`${PRG_WITNESS_COUNTER_PREFIX}.ineligible.${witness.reason}`)
        return KEPT
      }
      const result = await settle(RESETTLED_POLICY, RECORDED_AFTER_READ)
      onCounter(`${PRG_WITNESS_COUNTER_PREFIX}.${result.confirmed ? 'recovered' : 'still_unbound'}`)
      return result.confirmed ? { kind: 'settled', result } : KEPT
    }
    case 'readback_operation_mismatch': {
      const arms = { mode, earlier: beforeRead, later: afterRead }
      const send = () => replayAfterReadOnBeforeJar(core, state, claim)
      const replay = await jarReplayOnce(core, state, 'after_read_jar', probe, arms, send)
      return jarReplayed(replay, 'jar_replayed', onCounter, settle)
    }
    case 'missing_attacker_baseline_control':
      return jarReplayed(claim.probeJarReplay, 'probe_jar_replayed', onCounter, settle)
    default:
      return KEPT
  }
}

/** Re-settles the round on the host's jar-ablation replay (`slot`: the hop it stands in for); the kernel judges it. */
async function jarReplayed(
  replay: JarReplayOutcome,
  slot: Exclude<SettledAfterRead['kind'], 'recorded'>,
  onCounter: ArmerCounterSink,
  settle: TenancyResettle,
): Promise<TenancyAutoArm> {
  if (replay.kind === 'ineligible') {
    onCounter(`${JAR_REPLAY_COUNTER_PREFIX}.ineligible.${replay.reason}`)
    return KEPT
  }
  const result = await settle(RESETTLED_POLICY, { kind: slot, exchange: replay.exchange })
  onCounter(`${JAR_REPLAY_COUNTER_PREFIX}.${result.confirmed ? 'recovered' : 'still_rejected'}`)
  return result.confirmed ? { kind: 'settled', result } : KEPT
}

async function audienceControlOutcome(
  core: ProveHostCore,
  state: RoundState,
  claim: TenancyRejectionClaim,
  settle: TenancyResettle,
): Promise<AudienceControlOutcome> {
  const onCounter = armerCounterSinkOf(core)
  const ineligible = (reason: AudienceControlIneligible) =>
    ({ kind: 'ineligible', reason }) as const
  const { probe } = claim
  if (claim.mode !== 'read') return ineligible('non_read_mode')
  if (!isReplayableReadProbe(probe)) return ineligible('unreplayable_probe')
  if (claim.victimTenant === null || claim.victimTenant === '')
    return ineligible('victim_tenant_unattested')
  const recorded = [...state.exchanges]
  const control = await armThirdTenantDenialControl(core, state, {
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
    onCounter(BROKERED_COUNTER)
    return { kind: 'resettled', result: await settle(RESETTLED_POLICY, RECORDED_AFTER_READ) }
  }
  switch (control.reason) {
    case 'peer_not_denied':
      if (replayed(control.exchangeId)) onCounter(BROKERED_COUNTER)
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
