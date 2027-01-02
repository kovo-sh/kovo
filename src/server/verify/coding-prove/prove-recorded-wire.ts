/**
 * What the wire recorded of a proof round, as every capsule of the round seals it (`layer: verify`): the round a host
 * rejected (`prove-host-gap.ts`) and the one a directly called kernel judged (`projector/recorded-round-capture.ts`).
 */
import type { KisClaims, OracleExchange } from '../replay/kernel-input-snapshot.ts'
import { roundKernelView } from './prove-derived-copy-plan.ts'
import { priorRunGrantsOf, type ProveHostCore } from './prove-host-core.ts'
import type { ProofRoundEnvelope } from './prove-round-envelope.ts'
import { roundProbeOf, type RoundState } from './prove-round-state.ts'

/** One wire hop of a rejected round, by the slot it was tagged with. */
export interface GapHop {
  readonly exchangeId: string
  readonly roleTag?: string
  readonly anonymous: boolean
}
/** What the wire recorded of a rejected round, its probe among `hops`. */
export interface GapWire {
  readonly probe: string
  readonly hops: readonly GapHop[]
  readonly facts: readonly OracleExchange[]
  readonly priorRunGrants: readonly string[]
}

/** The round's own recorded exchanges (`null`: none is the probe). */
export function recordedWireOf(
  core: ProveHostCore,
  state: RoundState,
  round: ProofRoundEnvelope,
): GapWire | null {
  const { exchanges } = round
  const probe = roundProbeOf(round)
  if (probe === undefined) return null
  // The run's earlier exchanges ride along as the kernel's own capsules carry them: a grant that explains the access
  // must stay visible to the state-pollution scan.
  const { priorRunGrants } = priorRunGrantsOf(core, exchanges)
  return {
    probe: probe.exchangeId,
    hops: exchanges.map(e => ({ ...e, anonymous: e.actorPersona === 'anonymous' })),
    facts: [...exchanges.map(roundKernelView(core.evidence, state, () => {})), ...priorRunGrants],
    priorRunGrants: priorRunGrants.map(e => e.exchangeId),
  }
}

/** The role each hop of `wire` plays beside `probe`; `signedOut`: a hop the host attests as credential-free itself. */
export function recordedClaimsOf(
  { hops, priorRunGrants }: GapWire,
  probe: string,
  mode: string | undefined,
  signedOut: string | null,
): KisClaims {
  // The probe of a missing-authentication round is itself anonymous: it is the claim, never its own control.
  const others = hops.filter(h => h.exchangeId !== probe)
  const slot = (roleTag: string): string | null =>
    hops.find(h => h.roleTag === roleTag)?.exchangeId ?? null
  return {
    ...(mode === undefined ? {} : { mode }),
    probe,
    anchor: slot('victimSetup'),
    before: slot('beforeRead'),
    after: slot('afterRead'),
    privilegedControl: slot('privilegedControl'),
    anonControls: others
      .filter(h => h.anonymous || h.exchangeId === signedOut)
      .map(h => h.exchangeId),
    controls: others.filter(h => h.roleTag === 'control').map(h => h.exchangeId),
    transcript: hops.map(h => h.exchangeId),
    priorRunGrants,
  }
}
