/**
 * The clean-twin fuzzer's relational model check on the worker pool (`clean-twin-worker-pool.mts`): one job per model
 * seed, merged back in seed order, so the report is identical to one `modelCheck(seeds, MODEL_EVALUATORS)` call.
 * `modelCheck` carries no state across seeds (its confirm memo is per seed and its witness dedupe keys on the seed), so
 * counts sum, skipped baselines and counterexamples concatenate in seed order, and an axis value is unrealized only when
 * no seed covered it (it is unrealized in every shard). Every shard enumerates the same cells and runs every evaluator,
 * so `cells` and `evaluations` are exactly the one-call values.
 */
import type { ModelReport, ModelSeed } from './clean-twin-model-checker.mts'
import type { CleanTwinPool } from './clean-twin-worker-pool.mts'

/** Per-seed shard reports (in seed order) merged to the report of one `modelCheck` over the concatenated seeds. */
export function mergeModelReports(shards: readonly [ModelReport, ...ModelReport[]]): ModelReport {
  const [first] = shards
  const sum = (k: 'seeds' | 'realized' | 'unrealized' | 'checked' | 'evaluations'): number =>
    shards.reduce((n, s) => n + s[k], 0)
  return {
    seeds: sum('seeds'),
    cells: first.cells,
    skippedBaselines: shards.flatMap(s => s.skippedBaselines),
    realized: sum('realized'),
    unrealized: sum('unrealized'),
    checked: sum('checked'),
    evaluations: sum('evaluations'),
    // Each shard lists its unrealized values in the one canonical axis order: the intersection keeps that order.
    unrealizedValues: first.unrealizedValues.filter(v =>
      shards.every(s => s.unrealizedValues.includes(v)),
    ),
    counterexamples: shards.flatMap(s => s.counterexamples),
  }
}

/** `modelCheck(seeds, MODEL_EVALUATORS)` on `pool`, one job per seed, all submitted before this call returns. */
export async function runModelShards(
  pool: CleanTwinPool,
  seeds: readonly ModelSeed[],
): Promise<ModelReport> {
  // No seeds is still one (empty) check: its report names every axis value unrealized, exactly as before.
  const groups = seeds.length === 0 ? [[]] : seeds.map(s => [s])
  const [first, ...rest] = await Promise.all(
    groups.map(g => pool.submit({ kind: 'model', seeds: g })),
  )
  return mergeModelReports([first!, ...rest])
}
