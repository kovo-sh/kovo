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

/** Approximate wall times of the slowest checks (TS7 AST audit), by check id. */
const MEASURED_WEIGHT_MS: ReadonlyMap<string, number> = new Map([
  ['check-lossless-binding-firewall', 4000],
  ['check-test-signal', 2000],
  ['check-no-arbitrary-caps', 2000],
  ['check-kernel-evidence-firewall', 1500],
  ['check-no-semantic-regex', 1250],
  ['check-seam-reachability', 1250],
])
/** Every unmeasured check weighs the same. */
const DEFAULT_WEIGHT_MS = 500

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
