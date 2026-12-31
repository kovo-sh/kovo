/**
 * The marks of Kovo's own sign-ins on the ordered lists of the scans they may disturb. A sign-in sends past a scan's
 * broker, so the scan's list (`OriginDispatchLedger`) would not know that somebody wrote to the app during a proof. While
 * a sign-in may write, every active scan that can reach one of the account's origins has an open mark: a proof round that
 * overlaps it is not confirmed on it. The sign-in itself waits for nobody, since a proof may be waiting for its session.
 *
 * Which run a sign-in names plays no part: a check of an account names none, and another run's sign-in writes to the same
 * app. Who asked for it does ({@link SignInAsker}): a round's own finished sign-in may count as that round's own write.
 * A scan that starts while a sign-in is under way gets its mark then. One list serves the whole server process, which holds
 * this module twice (`module-copy-brand.ts`).
 */
import type { EgressUniverse } from '../../core/ids/exchange-universe.ts'

/**
 * Who asked for a sign-in. `round`: the script of one proof round (`user.loginAs`), named by the place that ran it.
 * `host`: everybody else, a check of an account and the renewal of a session included, whichever run they name.
 */
export type SignInAsker =
  | { readonly kind: 'round'; readonly runId: string; readonly session: string }
  | { readonly kind: 'host' }

export const ASKED_BY_HOST: SignInAsker = Object.freeze({ kind: 'host' })

/** How the writes of a sign-in ended. `answered`: the app has answered each. `unknown`: it may still apply one of them. */
export type SignInEnd = 'answered' | 'unknown'

/** Ends the time in which a sign-in may write. Idempotent: the first call counts. */
export type EndSignInWrites = (end: SignInEnd) => void

/** What stands on a scan's ordered list for one write (`OriginDispatchLedger.signIn`). */
interface ListedWrite {
  admitted(): void
  settle(end: SignInEnd): void
}

/** One scan, or one repeat of a proof, with an ordered list of its own. */
export interface MarkedScan {
  readonly runId: string
  /** Whether a proof of this scan may read `origin`. */
  readonly covers: (origin: string) => boolean
  readonly listSignIn: (
    origin: string,
    universe: EgressUniverse,
    askedBy: SignInAsker,
  ) => ListedWrite
}

interface WritingSignIn {
  readonly origins: readonly string[]
  readonly universe: EgressUniverse
  readonly askedBy: SignInAsker
  readonly marks: Map<MarkedScan, readonly ListedWrite[]>
}

export class SignInMarks {
  readonly #scans = new Set<MarkedScan>()
  readonly #writing = new Set<WritingSignIn>()

  /** From now until the returned (idempotent) call, `scan` gets a mark for every sign-in that may write to it. */
  watch(scan: MarkedScan): () => void {
    this.#scans.add(scan)
    for (const signIn of this.#writing) mark(signIn, scan)
    return () => {
      if (!this.#scans.delete(scan)) return
      for (const signIn of this.#writing) unmark(signIn, scan, 'unknown')
    }
  }

  /** A sign-in may write to `origins` of `universe` from now until the returned (idempotent) call. */
  begin(
    origins: Iterable<string>,
    universe: EgressUniverse,
    askedBy: SignInAsker,
  ): EndSignInWrites {
    const once = [...new Set(origins)]
    const signIn: WritingSignIn = { origins: once, universe, askedBy, marks: new Map() }
    this.#writing.add(signIn)
    for (const scan of this.#scans) mark(signIn, scan)
    return end => {
      this.#writing.delete(signIn)
      for (const scan of [...signIn.marks.keys()]) unmark(signIn, scan, end)
    }
  }

  /** Whether run `runId` has a list to mark right now. */
  watches(runId: string): boolean {
    return [...this.#scans].some(scan => scan.runId === runId)
  }
}

function mark(signIn: WritingSignIn, scan: MarkedScan): void {
  const writes = signIn.origins.filter(scan.covers).map(origin => {
    const write = scan.listSignIn(origin, signIn.universe, signIn.askedBy)
    write.admitted()
    return write
  })
  signIn.marks.set(scan, writes)
}

function unmark(signIn: WritingSignIn, scan: MarkedScan, end: SignInEnd): void {
  for (const write of signIn.marks.get(scan) ?? []) write.settle(end)
  signIn.marks.delete(scan)
}

const SERVER_MARKS = Symbol.for('kovo.signInMarks')

/** The one list of active scans and sign-ins of this server process. */
export function serverSignInMarks(): SignInMarks {
  const g = globalThis as Record<symbol, SignInMarks | undefined>
  return (g[SERVER_MARKS] ??= new SignInMarks())
}
