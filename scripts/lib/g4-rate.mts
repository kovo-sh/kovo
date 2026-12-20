/** G4 audit statistics: exact `(k, n)` tallies with a 95% Clopper-Pearson interval. */

function logChoose(n: number, k: number): number {
  let s = 0
  for (let i = 1; i <= k; i++) s += Math.log(n - k + i) - Math.log(i)
  return s
}

/** `P(X <= k)` for `X ~ Binomial(n, p)`. */
function binomCdf(k: number, n: number, p: number): number {
  if (k < 0) return 0
  if (k >= n) return 1
  if (p <= 0) return 1
  if (p >= 1) return 0
  let sum = 0
  for (let i = 0; i <= k; i++)
    sum += Math.exp(logChoose(n, i) + i * Math.log(p) + (n - i) * Math.log1p(-p))
  return Math.min(1, sum)
}

function bisect(f: (p: number) => boolean): number {
  let lo = 0,
    hi = 1
  for (let i = 0; i < 80; i++) {
    const mid = (lo + hi) / 2
    if (f(mid)) hi = mid
    else lo = mid
  }
  return (lo + hi) / 2
}

/** Exact two-sided 95% Clopper-Pearson interval for `k` successes in `n` trials. */
export function clopperPearson(k: number, n: number): readonly [number, number] {
  if (n === 0) return [0, 1]
  const a = 0.025
  const lo = k === 0 ? 0 : bisect(p => 1 - binomCdf(k - 1, n, p) >= a)
  const hi = k === n ? 1 : bisect(p => binomCdf(k, n, p) <= a)
  return [lo, hi]
}

export interface G4Rate {
  readonly k: number
  readonly n: number
  readonly rate: number
  readonly ci95: readonly [number, number]
  /** Per item (or app) `(k, n)`. */
  readonly items: Readonly<Record<string, { readonly k: number; readonly n: number }>>
}

export class G4Tally {
  readonly #items = new Map<string, { k: number; n: number }>()
  add(item: string, hit: boolean): void {
    const t = this.#items.get(item) ?? { k: 0, n: 0 }
    t.n += 1
    if (hit) t.k += 1
    this.#items.set(item, t)
  }
  rate(): G4Rate {
    let k = 0,
      n = 0
    for (const t of this.#items.values()) ((k += t.k), (n += t.n))
    const items = Object.fromEntries(
      [...this.#items].sort(([a], [b]) => a.localeCompare(b)).map(([id, t]) => [id, { ...t }]),
    )
    return { k, n, rate: n === 0 ? 0 : k / n, ci95: clopperPearson(k, n), items }
  }
}

/** The exact union of per-shard rates over disjoint item keys (a shared key sums its `(k, n)`). */
export function mergeG4Rates(rates: readonly G4Rate[]): G4Rate {
  const tally = new G4Tally()
  for (const r of rates)
    for (const [id, t] of Object.entries(r.items))
      for (let i = 0; i < t.n; i++) tally.add(id, i < t.k)
  return tally.rate()
}
