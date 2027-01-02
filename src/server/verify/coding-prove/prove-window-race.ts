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
import type { UnrecordedDispatch } from './prove-origin-dispatch-ledger.ts'
import type { RoundState } from './prove-round-state.ts'
import { recordProveNote } from './prove-sandbox-api.ts'

/** Who wrote inside a proof window beside the round. */
export type WindowRace = 'none' | 'parallel_worker' | 'unattributed'

/** Every foreign mutation one window counted, by what the host knows of its sender. */
export interface ForeignWriters {
  /** The methods of the recorded requests outside the round that stand on the dispatch list. */
  readonly recorded: readonly string[]
  /** The methods of the recorded requests that no dispatch covers: nobody knows when they were sent. */
  readonly unplaced: readonly string[]
  /** The dispatches without a record: under way, ended without an answer, or a sign-in not credited to the round. */
  readonly unrecorded: readonly UnrecordedDispatch[]
  /** The counts may have missed a mutation (the kernel rejects the window as uncertain, whatever they say). */
  readonly uncertain: boolean
  /** The app never finished an exchange that overlaps the window, so it may still write for it. */
  readonly unfinished: boolean
}

export const NO_FOREIGN_WRITERS: ForeignWriters = Object.freeze({
  recorded: [],
  unplaced: [],
  unrecorded: [],
  uncertain: false,
  unfinished: false,
})

/** The number the kernel proof carries: every writer counts, whatever its class. */
export const foreignMutationCountOf = (w: ForeignWriters): number =>
  w.recorded.length + w.unplaced.length + w.unrecorded.length

function windowRaceOf(w: ForeignWriters): WindowRace {
  const foreign = foreignMutationCountOf(w)
  if (foreign === 0) return 'none'
  const isKnown = w.recorded.length === foreign && !w.uncertain && !w.unfinished
  return isKnown ? 'parallel_worker' : 'unattributed'
}

/** The label of the host note that tells the script's author who wrote inside a proof window of the round. */
export const FOREIGN_WRITERS_NOTE = 'foreign_writers_in_window'

/** One line per class of writer: the methods and counts only, and what a second run of the script would meet. */
function foreignWritersText(w: ForeignWriters, session: string): string {
  const requests = w.unrecorded.filter(d => d.sentBy.kind === 'request')
  const signIns = w.unrecorded.filter(d => d.sentBy.kind === 'sign_in')
  const isOwn = ({ sentBy }: UnrecordedDispatch) =>
    sentBy.kind === 'sign_in' && sentBy.owner.kind === 'round' && sentBy.owner.session === session
  const isOpen = (d: UnrecordedDispatch) => d.settledAfterSeq === null
  const methodsOf = (of: readonly UnrecordedDispatch[]) => of.map(d => d.method)
  const line = (methods: readonly string[], what: string) =>
    methods.length === 0
      ? []
      : [`${methods.length} ${what} (${[...new Set(methods)].sort().join(', ')})`]
  return [
    ...line(w.recorded, 'recorded from outside this round'),
    ...line(w.unplaced, 'recorded with no known send time or sender'),
    ...line(
      methodsOf(requests.filter(isOpen)),
      'still unanswered, from this script (not awaited) or another worker: a new run collides again until it ends',
    ),
    ...line(
      methodsOf(requests.filter(d => !isOpen(d))),
      'ended without an answer: if this script sent it, every run repeats the collision until the script drops it',
    ),
    ...line(
      methodsOf(signIns.filter(isOwn)),
      'sign-in of this script: every run repeats the collision until it ends before the first request of the proof',
    ),
    ...line(
      methodsOf(signIns.filter(d => !isOwn(d))),
      'sign-in from outside this script: a new run collides only if one runs beside it again',
    ),
    ...(w.unfinished
      ? ['a WebSocket ended without a close from the app, which may still write']
      : []),
    ...(windowRaceOf(w) === 'parallel_worker'
      ? ['all of them have finished, so the same script can run again unchanged']
      : []),
  ].join('; ')
}

/**
 * Add one window's race to its round, and name its writers in the round's notes. A single unattributed writer rules the
 * replay out, so the first window that had one keeps the note.
 */
export function noteWindowRace(
  { choreography, notes, session }: Pick<RoundState, 'choreography' | 'notes' | 'session'>,
  writers: ForeignWriters,
): void {
  const race = windowRaceOf(writers)
  if (race === 'none' || choreography.windowRace === 'unattributed') return
  choreography.windowRace = race
  recordProveNote(notes, FOREIGN_WRITERS_NOTE, foreignWritersText(writers, session))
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
