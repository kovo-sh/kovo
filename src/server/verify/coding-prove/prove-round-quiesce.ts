/**
 * The ONE origin quiesce admission of every broker entry a coding prove round makes: `kovo.http` hops, `kovo.ws`
 * conversations and `kovo.browser` page subrequests alike resolve it here, so no round transport can enter the broker
 * on a foreign per-hop lease and park behind the round's own exclusive hold (`roundQuiesceLeaseOf`).
 */
import { roundQuiesceLeaseOf, type ProveHostCore } from './prove-host-core.ts'
import { effectiveRoundSignal } from './prove-round-lifecycle.ts'
import type { RoundState } from './prove-round-state.ts'

/**
 * Origin quiesce admission of one round broker entry: a proof hop rides its round's held `EXCLUSIVE_PROVE` lease
 * (`round_lease`, re-entered on the broker, so the round never waits on itself); an explore hop, an origin outside the
 * round's approved scope (a page's passive asset host), or a proof round whose quiesce port is unbound (counted by the
 * prove host) enters on the broker's own per-hop lease.
 */
export type ProveHopQuiesce =
  | { readonly kind: 'hop_lease' }
  | { readonly kind: 'round_lease'; readonly leaseToken: string }

/** A round's admission resolver for the origin a broker entry targets (`kovo.browser` subrequests). */
export type ProveRoundQuiesceOf = (origin: string) => Promise<ProveHopQuiesce>

const HOP_LEASE: ProveHopQuiesce = Object.freeze({ kind: 'hop_lease' })

/** The admission of one broker entry the round makes on `origin` (see {@link ProveHopQuiesce}). */
export async function roundHopQuiesceOf(
  core: ProveHostCore,
  state: Pick<RoundState, 'explore' | 'session' | 'clock'>,
  origin: string,
  signal: AbortSignal,
): Promise<ProveHopQuiesce> {
  if (state.explore || !core.allowedOrigins.has(origin)) return HOP_LEASE
  const leaseToken = await roundQuiesceLeaseOf(core, state, origin, signal)
  return leaseToken === null ? HOP_LEASE : { kind: 'round_lease', leaseToken }
}

/** `kovo.browser`'s per-subrequest admission: {@link roundHopQuiesceOf} under the round's effective signal. */
export function roundBrowserQuiesceOf(core: ProveHostCore, state: RoundState): ProveRoundQuiesceOf {
  return origin => roundHopQuiesceOf(core, state, origin, effectiveRoundSignal(state.signal))
}
