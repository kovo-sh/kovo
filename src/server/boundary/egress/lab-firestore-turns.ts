/**
 * A change that a page makes at the lab's Firestore, and what it has to do before it leaves: in a scan it waits until no test holds the
 * data, and is marked for as long as it may be made. Who waits and marks, and at which address: `boundary/browser/lab-data-turns.ts`.
 * When the turn of a change begins and ends: `lab-vendor-route.ts`.
 */
import { assertNever } from '../../../shared/run-status.ts'

/** Whatever form it came in, the one `commit` that makes the same change. */
export interface AskedChange {
  /** The `writes` of that `commit`. */
  readonly writes: readonly unknown[]
  /** The path below `documents` of each document that it changes. A new one without an id: the path of its collection. */
  readonly documents: readonly (readonly string[])[]
  /** ` in <place>`: where the first of them is, as a message may say it; or nothing. */
  readonly told: string
}

/**
 * Why a change does not leave. `no_address`: the scan has no address for this data; `visit`: the visit allows no such change;
 * `not_allowed`: the scan has no approval for it, or its account none for the address; `shared_account`: it names an account that every
 * test of the scan uses; `own_account`: it names the account of its page; `ended_session`: a change like it ended a session of the scan
 * before; `signed_out`: its account cannot sign in any more; `no_turn`: a test held the data for too long; `no_room`: the scan sends
 * nothing more there for now, as the answers were errors or it has sent too much; `stopped`: the run or the round was stopped; `over`:
 * the page is gone.
 */
export type WhyNoTurn =
  | 'no_address'
  | 'visit'
  | 'not_allowed'
  | 'shared_account'
  | 'own_account'
  | 'ended_session'
  | 'signed_out'
  | 'no_turn'
  | 'no_room'
  | 'stopped'
  | 'over'

/** The same in words, as the end of a sentence. */
export function whyNoTurn(why: WhyNoTurn): string {
  switch (why) {
    case 'no_address':
      return 'the project has no address at which a scan asks for this data'
    case 'visit':
      return 'this visit does not allow it'
    case 'not_allowed':
      return "the scan may not make it at the address of the lab's Firestore"
    case 'shared_account':
      return 'it is about an account that every test of the scan uses'
    case 'own_account':
      return "it is about the page's own account, and other tests of the scan sign in with that"
    case 'ended_session':
      return 'a change like it ended a session of the scan before'
    case 'signed_out':
      return 'its account cannot sign in any more'
    case 'no_turn':
      return 'a test of the scan held the data for too long'
    case 'no_room':
      return "the scan sends no more requests to the lab's Firestore for now: it had too many of them, or too many errors"
    case 'stopped':
      return 'the scan, or the part of it that the page belongs to, was stopped'
    case 'over':
      return 'the page was closed before that'
    default:
      return assertNever(why)
  }
}

export type ChangeTurn =
  | { readonly kind: 'refused'; readonly why: WhyNoTurn }
  /** `over`: to be called once, when the change has its answer or nobody will hear of one. */
  | { readonly kind: 'begun'; readonly over: () => void }

export interface ChangeTurns {
  /**
   * Resolves when `change` may leave, or may not; the end of `signal` ends the waiting. Once it has left it goes on until its answer is
   * here. `cut` ends it before that: for whoever gives the turn to call, when nobody of theirs may ask anything any more.
   */
  begin(change: AskedChange, signal: AbortSignal, cut: () => void): Promise<ChangeTurn>
}

/** Outside a scan nobody holds the data, and nobody asks who changed it. So a change ends with its browser. */
export const OUTSIDE_SCAN: ChangeTurns = Object.freeze({
  begin: async (_change, signal, cut) => {
    signal.addEventListener('abort', cut, { once: true })
    if (signal.aborted) cut()
    return { kind: 'begun', over: () => signal.removeEventListener('abort', cut) }
  },
} satisfies ChangeTurns)
