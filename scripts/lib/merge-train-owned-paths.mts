/**
 * Train-owned generated JSONs (operator decision AUTO-REGEN-GENERATED-JSONS a): registry rows whose
 * `baseReset !== 'none'`. The merge train resets each to the base copy and rebuilds it on the composed tip
 * (merge-train-generated-reset.mts), so a branch's conflicting copy is discarded anyway: the enqueue precheck
 * (merge-train-land.mts) and the dispatcher's target sync (kovo-dispatch-target-branch.mts) never bounce on one.
 * Derived read-only from GENERATED_JSON_REGISTRY; never a second hand-kept list.
 *
 * `union-regen` rows are excluded: buildTip resolves them by a structural three-way merge first
 * (merge-train-manifest-conflict.mts `resolveRow`), where a divergent scalar stays a conflict (CONFLICT_DEFERRED),
 * and taking main's copy would drop the branch's ticketed adds the base reset carries. A conflict that survives
 * the generated-JSON merge driver there is a real one, so it still fails closed.
 *
 * The `timings-union` row (the fast-test timing seed) is train-owned for conflicts only: buildTip resolves it by the
 * per-key merge that never conflicts (merge-train-conflict-stages.mts `resolveTimingsSeed`), though the train never
 * re-syncs it per batch (`baseReset: 'none'`).
 *
 * `RETIRED_GENERATED_PATHS` are train-owned for conflicts too: the train takes main's side, its copy or its
 * deletion (merge-train-retired-paths.mts), and so does a target sync.
 */
import { GENERATED_JSON_REGISTRY, RETIRED_GENERATED_PATHS } from './merge-train-regen-registry.mts'

export const TRAIN_OWNED_PATHS: ReadonlySet<string> = new Set([
  ...RETIRED_GENERATED_PATHS,
  ...GENERATED_JSON_REGISTRY.filter(r => {
    const res = r.resolution
    return res.kind === 'timings-union' || (res.baseReset !== 'none' && res.kind !== 'union-regen')
  }).map(r => r.path),
])

/** Split conflicted paths into the train-owned ones (waivable) and the rest (real conflicts). */
export function splitTrainOwned(files: readonly string[]): { owned: string[]; others: string[] } {
  return {
    owned: files.filter(f => TRAIN_OWNED_PATHS.has(f)),
    others: files.filter(f => !TRAIN_OWNED_PATHS.has(f)),
  }
}
