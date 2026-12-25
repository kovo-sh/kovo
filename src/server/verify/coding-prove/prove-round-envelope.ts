/**
 * The proof-round envelope (`layer: verify`): one immutable reading of a round, taken in one synchronous turn from its
 * recorded exchanges, canary ledger and the live run fact log.
 *
 * Seal it right before the judgment that reads it and never hold it across an `await`: a settlement send grows the
 * transcript, and a sibling worker can promote a guest cookie to a principal session (or turn a serial origin
 * concurrent) while the round waits, so a kept envelope would hand the kernel custody the run has since refuted. There
 * is no cache to go stale: every call reads the round and the log again.
 */
import {
  roundFactExchanges,
  roundMintedCanaries,
  type HostCanaryMint,
} from './prove-fact-exchange-views.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { RoundProbeSource } from './prove-round-probe.ts'
import type { RoundState } from './prove-round-state.ts'
import type { ProveCanaryMint } from './support/prove-exchange-custody-leaves.ts'

/** Live counter: envelopes sealed for a settlement (a diagnostic projection seals without counting). */
export const ROUND_ENVELOPE_SEALED = 'coding_prove.round_envelope.sealed'

/** One round as a settlement reads it: later sends, mints and adjudications never reach a sealed envelope. */
export interface ProofRoundEnvelope extends RoundProbeSource<RecordedProveExchange> {
  readonly canaries: readonly ProveCanaryMint[]
  /** The exchanges as kernel fact inputs, with the custody the run fact log attests at the seal. */
  readonly factExchanges: readonly ReturnType<typeof roundFactExchanges>[number][]
  /** Every sent `victimCanary` bound to the exchange that first carried it. */
  readonly mintedCanaries: readonly HostCanaryMint[]
}

/** Seal the round as it stands now (synchronous and uncached: see the module doc). */
export function sealRoundEnvelope(core: ProveHostCore, state: RoundState): ProofRoundEnvelope {
  core.onCounter?.(ROUND_ENVELOPE_SEALED)
  return Object.freeze({
    exchanges: Object.freeze([...state.exchanges]),
    probeAdjudication: state.probeAdjudication,
    canaries: Object.freeze([...state.canaries]),
    factExchanges: Object.freeze(roundFactExchanges(core, state)),
    mintedCanaries: Object.freeze(roundMintedCanaries(state)),
  })
}
