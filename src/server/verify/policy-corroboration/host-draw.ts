/**
 * Host randomness for the Tier 2 Judged brief: the per-call confidence permutation, the persona / tenant token assignment,
 * and the case-file exchange order are each drawn by the host (OS entropy live, a recorded seed for exact replay).
 */
import { randomInt } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'

/** Where the host draws brief randomness from: OS entropy, or a recorded seed for exact replay. */
export type HostRandomSource =
  | { readonly kind: 'crypto' }
  | { readonly kind: 'seeded'; readonly seed: number }

/** A uniform integer draw in `[0, maxExclusive)`. */
export type HostDraw = (maxExclusive: number) => number

export function hostDrawOf(source: HostRandomSource): HostDraw {
  switch (source.kind) {
    case 'crypto':
      return maxExclusive => randomInt(maxExclusive)
    case 'seeded': {
      let state = source.seed >>> 0 // mulberry32: a deterministic replay of one recorded draw sequence
      return maxExclusive => {
        state = (state + 0x6d2b79f5) >>> 0
        let t = state
        t = Math.imul(t ^ (t >>> 15), t | 1)
        t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
        return Math.floor((((t ^ (t >>> 14)) >>> 0) / 4294967296) * maxExclusive)
      }
    }
    default:
      return assertNever(source, 'HostRandomSource')
  }
}

/** Fisher-Yates over the host draw (the input is never mutated). */
export function shuffled<T>(items: readonly T[], draw: HostDraw): T[] {
  const out = [...items]
  for (let i = out.length - 1; i > 0; i--) {
    const j = draw(i + 1)
    ;[out[i], out[j]] = [out[j]!, out[i]!]
  }
  return out
}
