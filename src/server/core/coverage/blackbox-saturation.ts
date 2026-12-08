/**
 * Replay-proof black-box discovery saturation (C39-W0-B): Good-Turing sample coverage `C = 1 - f1 / N` and the
 * Chao1 species-richness lower bound over distinct discovery species (endpoints, API links, form actions, GraphQL
 * types, server-action ids, resource ids).
 *
 * Replay-proof: an observation is the distinct pair `(source, species)`, where `source` is the request that
 * revealed the species. Re-requesting the same endpoint N times re-yields the same pairs, so it never inflates
 * `N`, never turns a singleton into a doubleton, and can never fake saturation. A species' frequency is the number
 * of DISTINCT sources that revealed it, so it only reaches 2+ when independent parts of the app link to it.
 *
 * Saturation is threshold-free: the run is saturated once it has observations and no singleton remains
 * (`f1 = 0` ⇒ `C = 1` and `Chao1 = S_obs`), i.e. every species was corroborated by a second source.
 */

/** Structural edge shape (`ResponseDiscoveryEdge` from the black-box response frontier extractor satisfies it). */
export interface SaturationEdge {
  readonly species: string
  readonly source: string
}

export interface BlackBoxSaturationStats {
  /** S_obs: distinct species observed. */
  readonly distinctSpecies: number
  /** f1: species revealed by exactly one distinct source. */
  readonly singletons: number
  /** f2: species revealed by exactly two distinct sources. */
  readonly doubletons: number
  /** N: distinct `(source, species)` observations (identical replays excluded). */
  readonly observations: number
  /** Identical `(source, species)` replays ignored (structured evidence that replays cannot inflate `N`). */
  readonly replaysIgnored: number
  /** Good-Turing sample coverage `1 - f1 / N` (`0` before any observation). */
  readonly gtC: number
  /** Bias-corrected Chao1 lower bound on total species richness. */
  readonly chao1LowerBound: number
  readonly isSaturated: boolean
}

/** Serializable estimator state for `--resume-run`. */
export interface BlackBoxSaturationSnapshot {
  readonly version: 1
  readonly species: ReadonlyArray<readonly [species: string, sources: readonly string[]]>
  readonly replaysIgnored: number
}

/** Chao1 lower bound; uses the bias-corrected form when no doubletons exist (`f2 = 0`). */
export function chao1LowerBound(distinct: number, f1: number, f2: number): number {
  return f2 > 0 ? distinct + (f1 * f1) / (2 * f2) : distinct + (f1 * (f1 - 1)) / 2
}

export class BlackBoxSaturationEstimator {
  private readonly sourcesBySpecies = new Map<string, Set<string>>()
  private replays = 0

  /** Record one edge; returns `true` when it is a new `(source, species)` observation, `false` for a replay. */
  observe(edge: SaturationEdge): boolean {
    let sources = this.sourcesBySpecies.get(edge.species)
    if (!sources) {
      sources = new Set()
      this.sourcesBySpecies.set(edge.species, sources)
    }
    if (sources.has(edge.source)) {
      this.replays += 1
      return false
    }
    sources.add(edge.source)
    return true
  }

  getStats(): BlackBoxSaturationStats {
    let singletons = 0
    let doubletons = 0
    let observations = 0
    for (const sources of this.sourcesBySpecies.values()) {
      observations += sources.size
      if (sources.size === 1) singletons += 1
      else if (sources.size === 2) doubletons += 1
    }
    const distinctSpecies = this.sourcesBySpecies.size
    return {
      distinctSpecies,
      singletons,
      doubletons,
      observations,
      replaysIgnored: this.replays,
      gtC: observations > 0 ? 1 - singletons / observations : 0,
      chao1LowerBound: chao1LowerBound(distinctSpecies, singletons, doubletons),
      isSaturated: observations > 0 && singletons === 0,
    }
  }

  toSnapshot(): BlackBoxSaturationSnapshot {
    const species = [...this.sourcesBySpecies.entries()]
      .map(([key, sources]) => [key, [...sources].sort()] as const)
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    return { version: 1, species, replaysIgnored: this.replays }
  }

  /** Rebuild from a snapshot; fails closed on an unknown version or malformed rows. */
  static fromSnapshot(snapshot: BlackBoxSaturationSnapshot): BlackBoxSaturationEstimator {
    if (snapshot.version !== 1)
      throw new Error(`unsupported saturation snapshot version: ${String(snapshot.version)}`)
    if (!Number.isInteger(snapshot.replaysIgnored) || snapshot.replaysIgnored < 0) {
      throw new Error(
        'malformed saturation snapshot: replaysIgnored must be a non-negative integer',
      )
    }
    const estimator = new BlackBoxSaturationEstimator()
    for (const row of snapshot.species) {
      const [species, sources] = row
      if (typeof species !== 'string' || !Array.isArray(sources) || sources.length === 0) {
        throw new Error(
          'malformed saturation snapshot: each species row needs a name and >= 1 source',
        )
      }
      for (const source of sources) {
        if (typeof source !== 'string')
          throw new Error('malformed saturation snapshot: non-string source')
        estimator.observe({ species, source })
      }
    }
    estimator.replays = snapshot.replaysIgnored
    return estimator
  }

  /** Drop all per-run state (run-scoped disposal). */
  dispose(): void {
    this.sourcesBySpecies.clear()
    this.replays = 0
  }
}
