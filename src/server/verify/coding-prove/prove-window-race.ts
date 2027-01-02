/**
 * Which rounds are run once more because other traffic disturbed their origin window (`layer: verify`). A replay is
 * judged by the same kernel on its own window, so it never confirms what a first attempt could not.
 *
 * A round that settled `foreign_mutations_in_window` is replayed only when every writer is a recorded request outside the
 * round that stands on the run's dispatch list ({@link WindowRace} `parallel_worker`). Such a writer can still race a held lease: a WebSocket gives up its place at the barrier once it is open, so the lease is granted beside
 * it and its record lands in the window. The replay starts after that record, under a lease of its own.
 *
 * Any other writer is `unattributed`, and the reject stands: an unanswered request may be the round's own and may still
 * be applied later, a sign-in never waits at the barrier, and a record without a dispatch has no known sender.
 */
import type { QuiesceHoldKind } from '../../boundary/transport/origin-quiesce-barrier.ts'

/** Who wrote inside a proof window beside the round. */
export type WindowRace = 'none' | 'parallel_worker' | 'unattributed'

/** The race of one window: of its `foreign` mutations, `recorded` came from recorded, dispatched requests. */
export const windowRaceOf = (foreign: number, recorded: number, maybeMore: boolean): WindowRace => {
  if (foreign === 0) return 'none'
  return recorded === foreign && !maybeMore ? 'parallel_worker' : 'unattributed'
}

/** Add one window's race to its round: a single unattributed writer rules the replay out. */
export function noteWindowRace(round: { windowRace: WindowRace }, race: WindowRace): void {
  if (race !== 'none' && round.windowRace !== 'unattributed') round.windowRace = race
}

/** Whether a round asks for a replay under an exclusive lease, and what disturbed it. */
export type QuietLeaseAsk =
  | { readonly kind: 'nothing' }
  | {
      readonly kind: 'quiet_lease'
      readonly hold: QuiesceHoldKind
      readonly disturbed: 'burst' | 'window'
    }
export const NO_REPLAY: QuietLeaseAsk = Object.freeze({ kind: 'nothing' })

/** The lease a disturbed round asks for. `claimed`: the hold its oracle takes; `race`: that of its proof windows. */
export function quietLeaseAskOf(
  claimed: QuiesceHoldKind | null,
  burstContaminated: boolean,
  race: WindowRace,
): QuietLeaseAsk {
  if (burstContaminated && claimed !== 'exclusive_burst')
    return { kind: 'quiet_lease', hold: 'exclusive_burst', disturbed: 'burst' }
  return race === 'parallel_worker'
    ? { kind: 'quiet_lease', hold: claimed ?? 'exclusive_prove', disturbed: 'window' }
    : NO_REPLAY
}
