/**
 * The marks of Kovo's own sign-ins on the ordered lists of the scans they may disturb. A sign-in sends past a scan's
 * broker, so the scan's list (`OriginDispatchLedger`) would not know that somebody wrote to the app during a proof. While
 * a sign-in may write, every active scan that can reach one of the account's origins has an open mark: a proof round that
 * overlaps it is not confirmed on it. The sign-in itself waits for nobody, since a proof may be waiting for its session.
 *
 * Which run a sign-in names plays no part: a check of an account names none, and another run's sign-in writes to the same
 * app. A scan that starts while a sign-in is under way gets its mark then. One list serves the whole server process, which
 * holds this module twice (`module-copy-brand.ts`).
 */
import type { EgressUniverse } from '../../core/ids/exchange-universe.ts'

/** What stands on a scan's ordered list for one write (`OriginDispatch`). */
interface ListedWrite {
  admitted(): void
  settle(): void
}

/** One scan, or one repeat of a proof, with an ordered list of its own. */
export interface MarkedScan {
  readonly runId: string
  /** Whether a proof of this scan may read `origin`. */
  readonly covers: (origin: string) => boolean
  readonly dispatch: (origin: string, method: string, universe: EgressUniverse) => ListedWrite
}

interface WritingSignIn {
  readonly origins: readonly string[]
  readonly universe: EgressUniverse
  readonly marks: Map<MarkedScan, readonly ListedWrite[]>
}

/** A sign-in is a series of writes that nobody lists one by one: its mark stands for all of them. */
const SIGN_IN_METHOD = 'POST'

export class SignInMarks {
  readonly #scans = new Set<MarkedScan>()
  readonly #writing = new Set<WritingSignIn>()

  /** From now until the returned (idempotent) call, `scan` gets a mark for every sign-in that may write to it. */
  watch(scan: MarkedScan): () => void {
    this.#scans.add(scan)
    for (const signIn of this.#writing) mark(signIn, scan)
    return () => {
      if (!this.#scans.delete(scan)) return
      for (const signIn of this.#writing) unmark(signIn, scan)
    }
  }

  /** A sign-in may write to `origins` of `universe` from now until the returned (idempotent) call. */
  begin(origins: Iterable<string>, universe: EgressUniverse): () => void {
    const signIn: WritingSignIn = { origins: [...new Set(origins)], universe, marks: new Map() }
    this.#writing.add(signIn)
    for (const scan of this.#scans) mark(signIn, scan)
    return () => {
      this.#writing.delete(signIn)
      for (const scan of [...signIn.marks.keys()]) unmark(signIn, scan)
    }
  }

  /** Whether run `runId` has a list to mark right now. */
  watches(runId: string): boolean {
    return [...this.#scans].some(scan => scan.runId === runId)
  }
}

function mark(signIn: WritingSignIn, scan: MarkedScan): void {
  const writes = signIn.origins.filter(scan.covers).map(origin => {
    const write = scan.dispatch(origin, SIGN_IN_METHOD, signIn.universe)
    write.admitted()
    return write
  })
  signIn.marks.set(scan, writes)
}

function unmark(signIn: WritingSignIn, scan: MarkedScan): void {
  for (const write of signIn.marks.get(scan) ?? []) write.settle()
  signIn.marks.delete(scan)
}

const SERVER_MARKS = Symbol.for('kovo.signInMarks')

/** The one list of active scans and sign-ins of this server process. */
export function serverSignInMarks(): SignInMarks {
  const g = globalThis as Record<symbol, SignInMarks | undefined>
  return (g[SERVER_MARKS] ??= new SignInMarks())
}
