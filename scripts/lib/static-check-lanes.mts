/**
 * The ONE static-check lane partitioner (`node scripts/run-static-checks.ts --shard k/n`). Both callers that run the
 * registry in parallel lanes go through it: the merge gate (`scripts/lib/gate-static.sh`, lane plan via
 * `--print-lanes n`) and pre-enqueue (`scripts/lib/pre-enqueue-static-ratchets.mts`). Pure: no I/O, no clock.
 *
 * Longest-first (LPT) bin packing: checks sorted by weight (descending; ties by check id, then registry index) each go
 * to the least-loaded lane (ties: the lower lane). Every registry index lands in exactly one lane; a lane runs its
 * checks in registry order (neighbouring checks share parsed trees) and reports each under its registry index, so
 * sibling lanes share one log dir.
 */
import { specId, type StaticCheckSpec } from './static-check-specs.mts'

export interface StaticCheckShard {
  /** 1-based lane number. */
  k: number
  n: number
}

/** Lanes per run on both paths (the gate's `KOVO_GATE_STATIC_LANES` default, clamped to its CPUs). */
export const STATIC_LANE_CONCURRENCY = 4

/**
 * Node argument of every lane process (`gate-static.sh` passes the same one). A lane keeps the parsed trees its checks
 * share: on 2027-01-01 the lane with the repo invariants needed 4.5-5.5 GB on main, above Node's default heap limit
 * (about 4.3 GB), and every pre-enqueue check ended without a verdict (SIGABRT). On the command line it also wins over
 * a smaller heap inherited through NODE_OPTIONS.
 */
// kovo-cap: physical:static_lane_heap (raises V8's default heap limit; worker-gate.sh gives tsc the same 8 GB at most)
export const STATIC_LANE_HEAP_ARG = '--max-old-space-size=8192'

/**
 * Wall time of each check, by check id: the mean of a run alone and a run in one process with every other check (shared
 * parses), on a pool worker, 2026-12-31. A check declared in several parts (`--shard`) is listed with the time of its
 * slowest part, and each of its registry rows weighs that much.
 */
const MEASURED_WEIGHT_MS: ReadonlyMap<string, number> = new Map([
  ['check-repo-invariants', 17800],
  ['check-unwired', 12700],
  ['check-prose-coaching-ratchet', 6200],
  ['check-zero-contention-registries', 6100],
  ['check-lossless-binding-firewall', 5900],
  ['check-security-optional', 5800],
  ['check-direct-db-writes', 5700],
  ['check-handle-teardown', 4700],
  ['check-adt-boundary-bans', 3500],
  ['check-layer-boundaries', 3300],
  ['check-exhaustive', 3100],
  ['check-prod-deps', 2800],
  ['check-v8-contamination', 2800],
  ['check-kernel-evidence-firewall', 2400],
  ['check-experiments', 2300],
  ['check-kernel-identity-primitives', 1900],
  ['check-host-order-window', 1900],
  ['check-test-live-state', 1900],
  ['check-kernel-purity', 1900],
  ['check-pool-lease-held', 1500],
  ['check-no-oss-vuln-leaks', 1400],
  ['check-plain-object-wire-keys', 1000],
  ['check-kernel-obligation-ir', 900],
  ['check-no-semantic-regex', 900],
  ['check-brand-casts', 900],
  ['check-adt-primitive-debt', 800],
  ['check-architecture-ratchets', 800],
  ['check-no-arbitrary-caps', 800],
  ['check-status-literals', 700],
  ['check-unified-custody-and-address', 700],
  ['check-boundaries-fast', 400],
  ['check-seam-reachability', 400],
  ['check-state-dir-reads', 300],
  ['check-bl-heuristic-ratchet', 300],
  ['check-fixture-contamination', 200],
  ['check-no-prose-regex', 200],
  ['check-test-signal', 200],
  ['check-port-optionality', 200],
])
/** Every check not listed: the measured ones left out took about this long. */
const DEFAULT_WEIGHT_MS = 100

const weightMs = (spec: StaticCheckSpec): number =>
  MEASURED_WEIGHT_MS.get(specId(spec)) ?? DEFAULT_WEIGHT_MS

/** Parse `--shard <k>/<n>` (1 <= k <= n). */
export function parseStaticCheckShard(value: string): StaticCheckShard {
  const m = /^([1-9]\d*)\/([1-9]\d*)$/.exec(value.trim())
  const k = m ? Number(m[1]) : NaN
  const n = m ? Number(m[2]) : NaN
  if (!m || k > n)
    throw new Error(`--shard must be <k>/<n> with 1 <= k <= n (got ${JSON.stringify(value)})`)
  return { k, n }
}

/** The lane (1-based) of every spec, in registry order. A lane is empty only when n > specs.length. */
export function staticCheckLanes(specs: readonly StaticCheckSpec[], n: number): number[] {
  if (!Number.isInteger(n) || n < 1)
    throw new Error(`static-check lane count must be a positive integer (got ${n})`)
  const ranked = specs
    .map((spec, index) => ({ index, id: specId(spec), weight: weightMs(spec) }))
    .sort(
      (a, b) =>
        b.weight - a.weight || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0) || a.index - b.index,
    )
  const load = new Array<number>(n).fill(0)
  const laneOf = new Array<number>(specs.length)
  for (const { index, weight } of ranked) {
    let lane = 0
    for (let k = 1; k < n; k += 1) if (load[k]! < load[lane]!) lane = k
    load[lane] = load[lane]! + weight
    laneOf[index] = lane + 1
  }
  return laneOf
}

/** Registry indices lane `k` of `n` owns, ascending. */
export function staticCheckShardIndices(
  specs: readonly StaticCheckSpec[],
  { k, n }: StaticCheckShard,
): number[] {
  return staticCheckLanes(specs, n).flatMap((lane, index) => (lane === k ? [index] : []))
}
