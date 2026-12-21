/**
 * Burned held-out seed hygiene (split from `bench-ledger.ts`): enforces the committed
 * `benchmarks/realistic-bench/BURNED_SEEDS` burn list and draws fresh unburned salted seeds.
 */
import { existsSync, readFileSync } from 'node:fs'
import { isAbsolute, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  listHeldoutSeedsWithIndices,
  type SeedDomain,
} from '../benchmarks/realistic-bench/generator/seeds.ts'
import {
  loadExposedSeedState,
  recordExposedHeldoutSeeds,
} from './lib/heldout-exposed-seed-store.ts'

export const BURNED_SEEDS_PATH = 'benchmarks/realistic-bench/BURNED_SEEDS'
export const CERTIFYING_MIN_HELDOUT_SEEDS = 3
/** Seeds at or above this floor are salted held-out seeds; anything below is a public, reproducible dev seed. */
export const HELDOUT_SEED_FLOOR = 1_000_000

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

// Burned held-out seeds & fresh unburned seed drawing
// ---------------------------------------------------------------------------

export function resolveRepoPath(p: string, repoRoot: string = REPO_ROOT): string {
  return isAbsolute(p) ? p : resolve(repoRoot, p)
}

/** Parse `benchmarks/realistic-bench/BURNED_SEEDS` into a set of burned integer seeds. */
export function loadBurnedSeeds(
  burnedPath: string = BURNED_SEEDS_PATH,
  repoRoot: string = REPO_ROOT,
): Set<number> {
  const abs = resolveRepoPath(burnedPath, repoRoot)
  if (!existsSync(abs)) return new Set()
  const out = new Set<number>()
  const text = readFileSync(abs, 'utf8')
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim()
    if (!line) continue
    const n = Number(line)
    if (!Number.isInteger(n) || n <= 0) {
      throw new Error(`Invalid burned seed entry '${line}' in ${abs}`)
    }
    out.add(n)
  }
  return out
}

export class BurnedSeedError extends Error {
  readonly burnedSeeds: number[]
  constructor(message: string, burnedSeeds: number[]) {
    super(message)
    this.name = 'BurnedSeedError'
    this.burnedSeeds = burnedSeeds
  }
}

/**
 * Reject burned held-out seeds (e.g. `1000042`) for certification runs.
 * Explicit `allowBurnedDev: true` permits dev-2 debugging and returns `certifying: false`.
 */
export function assertNoBurnedSeeds(
  seeds: readonly number[],
  opts: {
    allowBurnedDev?: boolean
    burnedPath?: string
    repoRoot?: string
    context?: string
  } = {},
): { burned: number[]; certifying: boolean } {
  const burnedSet = loadBurnedSeeds(opts.burnedPath, opts.repoRoot)
  const burned = [...new Set(seeds.filter(s => burnedSet.has(s)))].sort((a, b) => a - b)
  if (burned.length === 0) {
    return { burned: [], certifying: true }
  }
  if (opts.allowBurnedDev) {
    return { burned, certifying: false }
  }
  const prefix = opts.context ? `${opts.context}: ` : ''
  throw new BurnedSeedError(
    `${prefix}refusing burned held-out seed(s) [${burned.join(', ')}] listed in ${BURNED_SEEDS_PATH} ` +
      '(demoted to dev-2 only). Draw fresh unburned salted seeds for certification, or pass ' +
      '--allow-burned-dev for non-certifying dev-2 debugging.',
    burned,
  )
}

export interface DrawHeldoutSeedsOptions {
  /** HMAC domain (`'certify'` default; `'smoke'` uses a disjoint domain that never consumes certifying indices). */
  domain?: SeedDomain
  /** Optional explicit start index (overrides exposure registry when provided). */
  startIndex?: number
  /** Explicit exposure registry path; omitted = host-wide store + legacy checkout history (`defaultExposedSeedsPath`). */
  exposedPath?: string
  /** When true on `'certify'` domain, appends an exposure record immediately. */
  recordExposure?: boolean
  /** Certificate identifier stored with the exposure record. */
  certificateId?: string
  /** Optional git SHA stored with the exposure record. */
  gitSha?: string
}

export interface DrawHeldoutSeedsResult {
  seeds: number[]
  domain: SeedDomain
  startIndex: number
  endIndex: number
}

/**
 * Draw `count` fresh unburned salted held-out seeds (`>= 1_000_000`) together with HMAC index bounds.
 * Certifying draws start strictly after `highestIndex` in the exposure log and skip burned/exposed seeds.
 * Smoke draws use the separate `'smoke'` HMAC domain so smoke runs never burn certifying seeds.
 */
export function drawUnburnedHeldoutSeedsWithMeta(
  count: number = CERTIFYING_MIN_HELDOUT_SEEDS,
  salt?: string,
  burnedPath: string = BURNED_SEEDS_PATH,
  repoRoot: string = REPO_ROOT,
  opts: DrawHeldoutSeedsOptions = {},
): DrawHeldoutSeedsResult {
  if (!Number.isInteger(count) || count < 1) {
    throw new Error(`drawUnburnedHeldoutSeeds: count must be a positive integer (got ${count})`)
  }
  const domain: SeedDomain = opts.domain ?? 'certify'
  const burned = loadBurnedSeeds(burnedPath, repoRoot)
  const exposedState =
    domain === 'certify'
      ? loadExposedSeedState(opts.exposedPath, repoRoot)
      : {
          schemaVersion: 1 as const,
          highestIndex: -1,
          exposedSeeds: new Set<number>(),
          records: [],
        }
  const startIndex =
    opts.startIndex !== undefined
      ? opts.startIndex
      : domain === 'certify'
        ? exposedState.highestIndex + 1
        : 0

  let request = count + burned.size + exposedState.exposedSeeds.size + 4
  for (let attempt = 0; attempt < 8; attempt += 1) {
    const candidates = listHeldoutSeedsWithIndices(request, salt, { startIndex, domain })
    const fresh = candidates.filter(
      entry =>
        !burned.has(entry.seed) &&
        (domain !== 'certify' || !exposedState.exposedSeeds.has(entry.seed)),
    )
    if (fresh.length >= count) {
      const selected = fresh.slice(0, count)
      const seeds = selected.map(s => s.seed)
      const endIndex = selected[selected.length - 1]!.index
      if (opts.recordExposure && domain === 'certify') {
        recordExposedHeldoutSeeds(
          {
            certificateId: opts.certificateId ?? `draw-${Date.now()}`,
            domain,
            startIndex: selected[0]!.index,
            endIndex,
            seeds,
            ...(opts.gitSha ? { gitSha: opts.gitSha } : {}),
            overlap: 'refuse',
          },
          opts.exposedPath,
          repoRoot,
        )
      }
      return { seeds, domain, startIndex: selected[0]!.index, endIndex }
    }
    request *= 2
  }
  throw new Error(`drawUnburnedHeldoutSeeds: unable to draw ${count} unburned held-out seeds`)
}

/**
 * Draw `count` fresh unburned salted held-out seeds (`>= 1_000_000`) via `listSeeds`,
 * skipping any seed present in `benchmarks/realistic-bench/BURNED_SEEDS` or previously exposed
 * in certifying runs (draws start strictly after the highest recorded exposed index).
 */
export function drawUnburnedHeldoutSeeds(
  count: number = CERTIFYING_MIN_HELDOUT_SEEDS,
  salt?: string,
  burnedPath: string = BURNED_SEEDS_PATH,
  repoRoot: string = REPO_ROOT,
  opts: DrawHeldoutSeedsOptions = {},
): number[] {
  return drawUnburnedHeldoutSeedsWithMeta(count, salt, burnedPath, repoRoot, opts).seeds
}
