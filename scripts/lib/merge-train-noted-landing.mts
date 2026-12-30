/**
 * How a merge-train ticket is landed, for force-land (merge-train-force-land.mts) and for every batch landing
 * (merge-batch-land-group.mts):
 *   1. under a short queue lock, read the tickets again, refuse if one moved, and note on each that this process is
 *      landing it (`beginLanding`, merge-train-landing-note.mts);
 *   2. push without the lock;
 *   3. under a short lock, settle them landed (`settle`), or put them back as they stood (`release`).
 */
import { landingNoteOf, noteLanding } from './merge-train-landing-note.mts'
import { type TrainQueue, endLandingNote, log, withQueue } from './merge-train-queue-store.mts'
import type { markLandedIn } from './merge-train-settlement.mts'

interface LandingHead {
  readonly branch: string
  readonly sha: string
}

export interface NotedLanding {
  /** Settle every noted ticket landed at `landedSha`; the reason per ticket that is not. Never throws: main moved. */
  settle(landedSha: string): ReadonlyMap<string, string>
  /** Nothing landed (or its settle failed): the tickets stand as before. Why they do not, or null; never throws. */
  release(): string | null
}

const errText = (err: unknown) => (err instanceof Error ? err.message : String(err))

/**
 * Step 1. `block` reads the queue under the lock: any entry in its map refuses the whole landing and nothing is noted.
 * Of `heads`, the tickets in a state of `from` at exactly that head are noted (a branch without one lands unticketed).
 * Throws when the queue cannot be locked, read or written: nothing is noted then either.
 */
export function beginLanding<B>(o: {
  readonly file: string
  readonly heads: readonly LandingHead[]
  readonly from: readonly string[]
  readonly block: (q: TrainQueue) => ReadonlyMap<string, B>
  readonly markLanded: typeof markLandedIn
}):
  | { readonly kind: 'blocked'; readonly blocked: ReadonlyMap<string, B> }
  | { readonly kind: 'noted'; readonly landing: NotedLanding } {
  const { file, markLanded } = o
  const noted: LandingHead[] = []
  const blocked = withQueue(file, q => {
    const why = o.block(q)
    if (why.size) return why
    const at = new Date().toISOString()
    for (const { branch, sha } of o.heads) {
      const e = q.entries.find(x => x.branch === branch && x.sha === sha)
      if (!e || !o.from.includes(e.state)) continue
      noteLanding(e, at)
      noted.push({ branch, sha })
    }
    return why
  })
  if (blocked.size) return { kind: 'blocked', blocked }
  const settle = (landedSha: string) => {
    const unsettled = new Map<string, string>()
    if (!noted.length) return unsettled
    try {
      withQueue(file, (q, done) => {
        for (const { branch, sha } of noted)
          if (!markLanded(q, done, branch, sha, { landedSha, from: ['in_flight'] }))
            unsettled.set(branch, 'it moved')
      })
    } catch (err) {
      for (const { branch } of noted) unsettled.set(branch, errText(err))
    }
    return unsettled
  }
  const release = () => {
    if (!noted.length) return null
    try {
      withQueue(file, q => {
        for (const e of q.entries)
          if (noted.some(n => n.branch === e.branch) && landingNoteOf(e)?.pid === process.pid)
            for (const line of endLandingNote(q, e)) log(line)
      })
      return null
    } catch (err) {
      return errText(err)
    }
  }
  return { kind: 'noted', landing: { settle, release } }
}
