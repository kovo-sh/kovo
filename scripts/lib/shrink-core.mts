/**
 * The one counterexample shrinking core (pure: no I/O, clock or randomness of its own).
 *
 *  - `ddminCore`: Zeller-Hildebrandt delta debugging as a generator. It yields each candidate subset and is resumed with
 *    that candidate's verdict, so the same algorithm drives a synchronous kernel (`ddminSync`) and a real replay (`ddmin`).
 *  - `fixpointShrink`: rewrite passes under a strictly decreasing lexicographic measure, for witnesses whose parts are not a
 *    flat list.
 *  - `assertWitness`: the independent re-check. A shrinker's verdicts are memoized and its replays may be flaky, so the final
 *    witness is replayed once more, and one that no longer reproduces throws with its repro line instead of being reported.
 */

/** How a failure is replayed: from a seed, or, when no draw is involved, from the case itself. */
export type ShrinkRepro =
  | { readonly kind: 'seeded'; readonly seed: string; readonly command: string }
  | { readonly kind: 'unseeded'; readonly caseId: string }

export function renderRepro(repro: ShrinkRepro): string {
  switch (repro.kind) {
    case 'seeded':
      return `repro (--seed ${repro.seed}): ${repro.command}`
    case 'unseeded':
      return `repro (no seed): ${repro.caseId}`
    default:
      return repro satisfies never
  }
}

/** The shrunk witness did not reproduce its failure on an independent replay. */
export class ShrinkWitnessError extends Error {
  readonly repro: ShrinkRepro
  constructor(what: string, repro: ShrinkRepro) {
    super(`shrink: the minimal witness of ${what} does not reproduce; ${renderRepro(repro)}`)
    this.name = 'ShrinkWitnessError'
    this.repro = repro
  }
}

export function assertWitness(reproduced: boolean, what: string, repro: ShrinkRepro): void {
  if (!reproduced) throw new ShrinkWitnessError(what, repro)
}

/**
 * Zeller `ddmin`: yields candidate subsets (in item order), is resumed with "does it still fail?", and returns a 1-minimal
 * failing subset. The caller vouches that `items` itself fails.
 */
export function* ddminCore<T>(items: readonly T[]): Generator<readonly T[], T[], boolean> {
  let current = [...items]
  if (current.length === 0 || (yield [])) return []
  let n = 2
  while (current.length >= 2) {
    const size = Math.ceil(current.length / n)
    const chunks: T[][] = []
    for (let i = 0; i < current.length; i += size) chunks.push(current.slice(i, i + size))
    let next: { readonly kept: T[]; readonly n: number } | null = null
    for (const kept of chunks)
      if (yield kept) {
        next = { kept, n: 2 }
        break
      }
    // With two chunks each complement is the other chunk, already judged above.
    if (next === null && chunks.length > 2)
      for (const chunk of chunks) {
        const kept = chunks.filter(c => c !== chunk).flat()
        if (yield kept) {
          next = { kept, n: Math.max(n - 1, 2) }
          break
        }
      }
    if (next !== null) {
      current = next.kept
      n = next.n
    } else if (n >= current.length) break
    else n = Math.min(current.length, n * 2)
  }
  return current
}

/** `ddminCore` over a synchronous test. */
export function ddminSync<T>(items: readonly T[], test: (subset: readonly T[]) => boolean): T[] {
  const search = ddminCore(items)
  let step = search.next()
  while (!step.done) step = search.next(test(step.value))
  return step.value
}

/** `ddminCore` over an asynchronous test, one candidate at a time. */
export async function ddmin<T>(
  items: readonly T[],
  test: (subset: readonly T[]) => Promise<boolean>,
): Promise<T[]> {
  const search = ddminCore(items)
  let step = search.next()
  while (!step.done) step = search.next(await test(step.value))
  return step.value
}

/** Every split of `items` into a removed contiguous chunk of n/2, n/4, ..., 1 items and the rest. */
export function* chunkRemovals<T>(
  items: readonly T[],
): Generator<{ readonly kept: readonly T[]; readonly removed: readonly T[] }> {
  for (let size = Math.floor(items.length / 2); size >= 1; size = Math.floor(size / 2))
    for (let from = 0; from < items.length; from += size)
      yield {
        kept: items.filter((_, i) => i < from || i >= from + size),
        removed: items.slice(from, from + size),
      }
}

export interface FixpointSpec<T> {
  /** Candidate rewrites of a witness, in the order they are tried. */
  readonly passes: readonly ((witness: T) => Iterable<T>)[]
  /** Fixed-length lexicographic size; `tieBreak` orders equal sizes. */
  readonly measure: (witness: T) => readonly number[]
  readonly tieBreak: (witness: T) => string
  readonly holds: (candidate: T) => boolean
}

/**
 * Take, pass by pass, every candidate that is strictly smaller and still holds, until one whole round takes none. A pass
 * resumes where its last candidate landed instead of restarting; the rounds repeat, so no early candidate is missed.
 */
export function fixpointShrink<T>(initial: T, spec: FixpointSpec<T>): T {
  let current = initial
  let size = spec.measure(current)
  const smaller = (candidate: T, measure: readonly number[]): boolean => {
    for (const [i, x] of measure.entries()) if (x !== size[i]) return x < size[i]!
    return spec.tieBreak(candidate) < spec.tieBreak(current)
  }
  /** Take the first eligible candidate of `pass` from index `from` on; its index, or `null`. */
  const step = (pass: (witness: T) => Iterable<T>, from: number): number | null => {
    let index = -1
    for (const candidate of pass(current)) {
      if (++index < from) continue
      const measure = spec.measure(candidate)
      if (!smaller(candidate, measure) || !spec.holds(candidate)) continue
      ;[current, size] = [candidate, measure]
      return index
    }
    return null
  }
  for (let progress = true; progress;) {
    progress = false
    for (const pass of spec.passes)
      for (let at = step(pass, 0); at !== null; at = step(pass, at)) progress = true
  }
  return current
}
