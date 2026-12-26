/**
 * The one seeded PRNG of the fuzz, shrink and simulation tooling (pure: no I/O, clock or ambient randomness).
 *
 * `mulberry32` is the raw 32-bit stream and `createRng` the combinators over it. A mutation chain draws each link from its
 * own `LinkSeed`, keyed by what the link IS (`rootSeed`, `caseId`, `transformId`, `occurrence`) and never by where it sits,
 * so a shrinker that deletes one link leaves every retained link's draws untouched.
 */
declare const PRNG_SEED: unique symbol
declare const LINK_SEED: unique symbol
/** An unsigned 32-bit root seed. */
export type PrngSeed32 = number & { readonly [PRNG_SEED]: true }
/** The derived seed of one chain link. */
export type LinkSeed = number & { readonly [LINK_SEED]: true }

/** `n` as a 32-bit seed (the low 32 bits of any safe integer); anything else throws. */
export function prngSeed32(n: number): PrngSeed32 {
  if (!Number.isSafeInteger(n)) throw new RangeError(`seed must be an integer, got ${n}`)
  return (n >>> 0) as PrngSeed32
}

/** Parse a `--seed` value, decimal or `0x` hex; `0` is a real seed and a malformed or out-of-range one throws. */
export function parsePrngSeed(text: string): PrngSeed32 {
  const n = /^(?:0x[0-9a-f]+|\d+)$/i.test(text) ? Number(text) : Number.NaN
  if (!(n <= 0xffff_ffff))
    throw new RangeError(`--seed must be a decimal or 0x-hex uint32, got ${JSON.stringify(text)}`)
  return prngSeed32(n)
}

/** The spelling every repro line prints, read back by `parsePrngSeed`. */
export const formatPrngSeed = (seed: number): string =>
  `0x${prngSeed32(seed).toString(16).padStart(8, '0')}`

/** 32-bit FNV-1a over the first UTF-16 unit of each code point. */
export const fnv1a = (s: string): number =>
  [...s].reduce((h, c) => Math.imul(h ^ c.charCodeAt(0), 0x01000193), 0x811c9dc5) >>> 0

/**
 * One seed per link of `chain`, in order. `occurrence` counts the earlier links of the same transform, so links of
 * different transforms never influence each other's seed.
 */
export function linkSeedsOf(
  rootSeed: number,
  caseId: string,
  chain: readonly string[],
): readonly LinkSeed[] {
  const seen = new Map<string, number>()
  return chain.map(transformId => {
    const occurrence = seen.get(transformId) ?? 0
    seen.set(transformId, occurrence + 1)
    const identity = fnv1a(JSON.stringify([caseId, transformId, occurrence]))
    return ((rootSeed ^ identity) >>> 0) as LinkSeed
  })
}

/** mulberry32: tiny, fast, well-distributed 32-bit PRNG (deterministic for a given seed). */
export function mulberry32(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

/** Uniform element of a non-empty list drawn from a raw `mulberry32` stream (one draw per call). */
export function pick<T>(next: () => number, xs: readonly T[]): T {
  if (xs.length === 0) throw new Error('pick() on empty list')
  return xs[Math.floor(next() * xs.length)]!
}

export interface Rng {
  readonly seed: number
  /** Uniform float in [0, 1). */
  next: () => number
  /** Uniform integer in [lo, hi] (inclusive). */
  int: (lo: number, hi: number) => number
  bool: (p?: number) => boolean
  pick: <T>(xs: readonly T[]) => T
  /** Random subset (stable relative order) with size in [min, max]. */
  subset: <T>(xs: readonly T[], min?: number, max?: number) => T[]
  /** Fisher-Yates shuffled copy. */
  shuffle: <T>(xs: readonly T[]) => T[]
  /** Synthetic lowercase alphanumeric canary ID (`<prefix>_<len chars>`), always containing a digit and a letter. */
  canaryId: (prefix: string, len?: number) => string
  /** Fork an independent deterministic stream (for per-case reproducibility). */
  fork: (salt: number) => Rng
}

const ALNUM = 'abcdefghjkmnpqrstvwxyz23456789'

export function createRng(seed: number): Rng {
  const next = mulberry32(seed)
  const int = (lo: number, hi: number): number => lo + Math.floor(next() * (hi - lo + 1))
  const shuffle = <T,>(xs: readonly T[]): T[] => {
    const out = [...xs]
    for (let i = out.length - 1; i > 0; i--) {
      const j = Math.floor(next() * (i + 1))
      ;[out[i], out[j]] = [out[j]!, out[i]!]
    }
    return out
  }
  return {
    seed,
    next,
    int,
    bool: (p = 0.5) => next() < p,
    pick: xs => pick(next, xs),
    subset: (xs, min = 0, max = xs.length) => {
      const n = int(Math.min(min, xs.length), Math.min(max, xs.length))
      const kept = shuffle(xs.map((_, i) => i)).slice(0, n)
      return kept.sort((a, b) => a - b).map(i => xs[i]!)
    },
    shuffle,
    canaryId: (prefix, len = 8) => {
      let s = ''
      for (let i = 0; i < len; i++) s += ALNUM[Math.floor(next() * ALNUM.length)]!
      // Guarantee a digit + a letter so dynamic-segment / opaque-ID heuristics see a real handle.
      s = `${ALNUM[int(0, 21)]!}${s.slice(1, -1)}${int(2, 9)}`
      return prefix ? `${prefix}_${s}` : s
    },
    fork: salt =>
      createRng((Math.imul(seed ^ 0x9e3779b9, 0x85ebca6b) + Math.imul(salt + 1, 0xc2b2ae35)) >>> 0),
  }
}
