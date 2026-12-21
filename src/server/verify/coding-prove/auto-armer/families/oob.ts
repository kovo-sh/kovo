/**
 * OOB auto-armer family (C105 Change 5): the host escalation ladder for an OOB probe flow the kernel rejected as
 * `oob_external_blind_webhook_only` (the target fetched the live callback, but no boundary was attested).
 *
 *   - Tier A `live -> json`: a plain `live` readback carrier is first re-sent as the broker's JSON readback
 *     (`<broker>/r/<token>.json`), so a JSON-only importer that refused the HTML readback can echo the secret.
 *   - Tier B `redirect -> imds -> internal`: each rung needs a `bound` socket-verified `InternalSentinelPort` and is
 *     admitted by the broker's attested address class (a co-bound sentinel reports `externalIsPrivate: null`, so it
 *     admits redirect + imds only, never a blind `internal` hit).
 *   - `https` (a TLS-only fetcher): only the private internal TLS sentinel (`internal_https`) can reach it, so the
 *     ladder declines with `tls_sentinel_absent` when the sentinel has no TLS listener.
 *
 * Planning is pure; the executor mints, replays and attests through an explicit port, and every verdict is the
 * untouched kernel's (an exhausted ladder relays the original rejection verbatim).
 */
import {
  attestOobAddressClass,
  type OobAddressClassAttestation,
} from '../../../../kernel/support/oob-custody-trigger.ts'
import type { OobAddressClass } from '../../../../kernel/support/oob-custody-trigger.ts'
import { assertNever } from '../../../../run-status.ts'
import type { InternalSentinelPort, ProveOobCarrier, ProveOobMint } from '../../prove-host-ports.ts'
import type { ProveOobRoundAttestation } from '../../prove-oob-custody.ts'
import { oobRoundDrainReject } from '../../oob-round-drain.ts'

/** The fixed Tier-B ladder: a followed 3xx, the metadata sentinel, then the internal service sentinel. */
const OOB_TIER_B_LADDER = [
  'redirect',
  'imds',
  'internal',
] as const satisfies readonly ProveOobCarrier[]
type TierBStep = (typeof OOB_TIER_B_LADDER)[number]

/** One escalation rung: the carrier minted on the run broker and replayed in the probe carrier's place. */
export type OobEscalationStep = 'json' | TierBStep | 'internal_https'

/** Why a blind-webhook round gets no host escalation. */
export type OobEscalationDecline =
  | 'carrier_not_escalatable'
  | 'tls_sentinel_absent'
  | 'internal_sentinel_unavailable'
  | 'none_admitted'

export type OobEscalationPlan =
  | { readonly kind: 'ladder'; readonly steps: readonly OobEscalationStep[] }
  | { readonly kind: 'declined'; readonly reason: OobEscalationDecline }

const declined = (reason: OobEscalationDecline): OobEscalationPlan => ({ kind: 'declined', reason })
const ladder = (steps: readonly OobEscalationStep[]): OobEscalationPlan => ({
  kind: 'ladder',
  steps,
})

const DISJOINT = 'disjoint_public_external_private_internal'

/** Whether the broker's attested address class lets Tier-B `step` ever confirm. */
function admitsTierB(step: TierBStep, att: OobAddressClassAttestation): boolean {
  switch (step) {
    case 'redirect':
      // A followed 3xx needs only the internal sentinel base attested private.
      return att === DISJOINT || att === 'cohosted_private_internal'
    case 'imds':
      return true
    case 'internal':
      return att === DISJOINT
    default:
      return assertNever(step, 'TierBStep')
  }
}

/**
 * The escalation rungs for a probe that carried `probeCarrier`: Tier A (`live -> json`) needs only the external
 * broker readback; Tier B needs a `bound` internal sentinel; an `https` probe needs its TLS listener. A probe that
 * already rode a Tier-B / inert carrier is left as is.
 */
export function planOobEscalation(
  probeCarrier: ProveOobCarrier,
  sentinel: InternalSentinelPort,
  att: OobAddressClassAttestation,
): OobEscalationPlan {
  const tierB =
    sentinel.kind === 'bound' ? OOB_TIER_B_LADDER.filter(step => admitsTierB(step, att)) : []
  const tierBOnly = (): OobEscalationPlan =>
    tierB.length > 0
      ? ladder(tierB)
      : declined(sentinel.kind === 'bound' ? 'none_admitted' : 'internal_sentinel_unavailable')
  switch (probeCarrier) {
    case 'live':
      return ladder(['json', ...tierB])
    case 'json':
      return tierBOnly()
    case 'https':
      if (sentinel.kind === 'unavailable') return declined('internal_sentinel_unavailable')
      if (!sentinel.tls) return declined('tls_sentinel_absent')
      return att === DISJOINT ? ladder(['internal_https']) : declined('none_admitted')
    case 'inert':
    case 'imds':
    case 'internal':
    case 'internal_https':
    case 'internal_tcp':
    case 'redirect':
      return declined('carrier_not_escalatable')
    default:
      return assertNever(probeCarrier, 'ProveOobCarrier')
  }
}

/** The host-arm I/O of one escalating round (the probe carriage, single-hop or stored flow, is resolved by the caller). */
export interface OobEscalationPort {
  readonly internalSentinel: () => InternalSentinelPort
  readonly addressClass: () => OobAddressClass
  /** Mint `carrier` on the run broker; null when the broker refuses it (the caller counts the refusal). */
  readonly mint: (carrier: ProveOobCarrier) => ProveOobMint | null
  /** Replay the probe with `mint` swapped in; true iff the recorded arm carries it and no longer the probe token. */
  readonly replay: (mint: ProveOobMint) => Promise<boolean>
  /** Re-settle the round inside its ONE drain window (`OobHostArmPort.attest`): a rung never reopens the window. */
  readonly attest: () => Promise<ProveOobRoundAttestation>
  readonly onCounter: (name: string) => void
}

/**
 * Escalate a blind-webhook rejection of a probe flow that carried `probeCarrier`: walk the planned rungs, each a
 * fresh broker mint replayed in the probe's place then re-settled by the kernel; the first non-rejected verdict wins.
 */
export async function escalateOobArms(
  port: OobEscalationPort,
  probeCarrier: ProveOobCarrier,
  rejected: Extract<ProveOobRoundAttestation, { kind: 'rejected' }>,
): Promise<ProveOobRoundAttestation> {
  const att = attestOobAddressClass(port.addressClass())
  const plan = planOobEscalation(probeCarrier, port.internalSentinel(), att)
  if (plan.kind === 'declined') {
    port.onCounter(`coding_prove.auto_armer.oob_escalation_declined.${plan.reason}`)
    return rejected
  }
  for (const step of plan.steps) {
    const counter = `coding_prove.auto_armer.oob_escalation.${step}`
    const mint = port.mint(step)
    if (!mint) continue
    if (!(await port.replay(mint))) {
      port.onCounter(`${counter}.not_carried`)
      continue
    }
    port.onCounter('coding_prove.auto_armer.oob_escalation_sent')
    const next = await port.attest()
    // A rung whose own carrier base cannot route (`drain_rejected`) moves on to the next rung, like a rejection.
    if (next.kind === 'drain_rejected') {
      port.onCounter(`${counter}.${oobRoundDrainReject(next.witness)[0]}`)
      continue
    }
    if (next.kind !== 'rejected') return next
    port.onCounter(`${counter}.${next.reasonCode}`)
  }
  // Every rung rejected: the round settles on the kernel's own verdict over the script's probe (relayed verbatim).
  return rejected
}
