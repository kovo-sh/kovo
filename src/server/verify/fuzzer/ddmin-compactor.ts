/**
 * Zeller `ddmin` delta-debugging input minimizer (Zeller & Hildebrandt, "Simplifying and Isolating
 * Failure-Inducing Input", TSE 2002).
 *
 * Pure and deterministic: the only effect is the caller-supplied `test` port, every candidate is memoized by
 * `key`, and the candidate order is fixed (subsets first, then complements), so identical inputs and an identical
 * predicate always yield the identical minimal witness. The predicate may be backed by live wire sends; it reports
 * `halt` (budget spent, abort, open circuit) and `ddmin` stops at once with the smallest reproducing input so far.
 */

/** One predicate verdict for a candidate input. */
export type DdminTestOutcome =
  | { readonly kind: 'reproduces' }
  | { readonly kind: 'differs' }
  | { readonly kind: 'halt'; readonly reason: string }

export interface DdminRequest<T> {
  /** The full input; the caller guarantees it reproduces (ddmin never re-tests it). */
  readonly items: readonly T[]
  /** Structural predicate: does this candidate preserve the property being minimized? */
  readonly test: (candidate: readonly T[]) => Promise<DdminTestOutcome>
  /** Memoization key of a candidate (e.g. `candidate.join('')` for characters). */
  readonly key: (candidate: readonly T[]) => string
}

export type DdminResult<T> =
  | { readonly kind: 'minimal'; readonly items: readonly T[]; readonly tests: number }
  | {
      readonly kind: 'halted'
      readonly items: readonly T[]
      readonly tests: number
      readonly reason: string
    }

/** Split `items` into `n` contiguous chunks of near-equal size (the first `len % n` chunks get one extra item). */
function partition<T>(items: readonly T[], n: number): T[][] {
  const chunks: T[][] = []
  const base = Math.floor(items.length / n)
  const extra = items.length % n
  let start = 0
  for (let i = 0; i < n; i += 1) {
    const size = base + (i < extra ? 1 : 0)
    chunks.push(items.slice(start, start + size))
    start += size
  }
  return chunks
}

/** 1-minimal reduction of `items` under `test` (every single-chunk removal of the result stops reproducing). */
export async function ddmin<T>(req: DdminRequest<T>): Promise<DdminResult<T>> {
  const memo = new Map<string, DdminTestOutcome>()
  let tests = 0
  let current: readonly T[] = req.items
  let n = 2

  const probe = async (candidate: readonly T[]): Promise<DdminTestOutcome> => {
    const k = req.key(candidate)
    const cached = memo.get(k)
    if (cached !== undefined) return cached
    tests += 1
    const outcome = await req.test(candidate)
    if (outcome.kind !== 'halt') memo.set(k, outcome)
    return outcome
  }

  while (current.length >= 2) {
    const chunks = partition(current, Math.min(n, current.length))
    let next: { readonly items: readonly T[]; readonly n: number } | null = null
    for (const chunk of chunks) {
      const outcome = await probe(chunk)
      if (outcome.kind === 'halt')
        return { kind: 'halted', items: current, tests, reason: outcome.reason }
      if (outcome.kind === 'reproduces') {
        next = { items: chunk, n: 2 }
        break
      }
    }
    if (next === null && chunks.length > 2) {
      for (let i = 0; i < chunks.length; i += 1) {
        const complement = chunks.flatMap((c, j) => (j === i ? [] : c))
        const outcome = await probe(complement)
        if (outcome.kind === 'halt')
          return { kind: 'halted', items: current, tests, reason: outcome.reason }
        if (outcome.kind === 'reproduces') {
          next = { items: complement, n: Math.max(chunks.length - 1, 2) }
          break
        }
      }
    }
    if (next !== null) {
      current = next.items
      n = next.n
      continue
    }
    if (chunks.length >= current.length) break
    n = Math.min(current.length, chunks.length * 2)
  }
  return { kind: 'minimal', items: current, tests }
}
