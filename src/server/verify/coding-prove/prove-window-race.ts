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
import type { ProveHostCore } from './prove-host-core.ts'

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

/** The lease a disturbed round is replayed under (`null`: it is not replayed). `claimed`: the hold its oracle takes. */
export function quietReplayHoldOf(
  core: Pick<ProveHostCore, 'onCounter'>,
  claimed: QuiesceHoldKind | null,
  out: { readonly burstContaminated: boolean; readonly windowRace: WindowRace },
): QuiesceHoldKind | null {
  if (out.burstContaminated && claimed !== 'exclusive_burst') {
    core.onCounter?.('coding_prove.quiesce.exclusive_burst_replay')
    return 'exclusive_burst'
  }
  if (out.windowRace !== 'parallel_worker') return null
  core.onCounter?.('coding_prove.quiesce.window_race_replay')
  return claimed ?? 'exclusive_prove'
}
