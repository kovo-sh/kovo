/**
 * Merge-stage readers of the merge train's generated-JSON conflict resolver (merge-train-manifest-conflict.mts): the
 * stage-1/2/3 blob of a conflicted path and the fast-test timing seed's per-key union. A stage that is absent or a
 * side that is no timing seed throws `MergeContentConflict` (the conflict verdict); any other throw is an infra fault
 * (merge-train-thrown-fail.mts).
 */
import { spawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import {
  mergeTimingsSeed,
  parseTimingsSeed,
  writeTimingsSeedAtomic,
} from './fast-test-timings-refresh.mts'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { trainGitEnv } from './merge-batch-landing.mts'
import { MergeContentConflict } from './merge-train-thrown-fail.mts'

type Env = Record<string, string | undefined>

/** Stage-1/2/3 blob text of a conflicted path; throws the conflict verdict when a stage is absent (add/add, delete). */
export function stageText(wt: string, stage: 1 | 2 | 3, path: string, env: Env): string {
  const r = spawnSync('git', ['show', `:${stage}:${path}`], {
    cwd: wt,
    encoding: 'utf8',
    env: ensureKovoTmpEnv({ ...env, ...trainGitEnv(env) }),
    maxBuffer: 64 << 20,
  })
  if (r.status !== 0) throw new MergeContentConflict(`${path}: merge stage ${stage} unavailable`)
  return r.stdout
}

/**
 * Per-key three-way merge of timing seeds: a key only one side changed (added, re-weighted or deleted) takes that
 * side; a key both sides set differently takes the larger weight (deterministic, order-free); both sides' keys are
 * kept (union).
 */
function mergeTimingsSides(
  base: ReadonlyMap<string, number>,
  ours: ReadonlyMap<string, number>,
  theirs: ReadonlyMap<string, number>,
): Map<string, number> {
  const out = new Map<string, number>()
  for (const key of new Set([...ours.keys(), ...theirs.keys()])) {
    const [b, o, t] = [base.get(key), ours.get(key), theirs.get(key)]
    const v = o === t || t === b ? o : o === b ? t : Math.max(o ?? 0, t ?? 0)
    if (v !== undefined) out.set(key, v)
  }
  return out
}

/** A timing-seed stage parsed by the refresh module's own parser; a side that is no seed is the conflict verdict. */
function stageSeed(wt: string, n: 1 | 2 | 3, path: string, env: Env): Map<string, number> {
  const text = stageText(wt, n, path, env)
  try {
    return parseTimingsSeed(text, path)
  } catch (err) {
    throw new MergeContentConflict(
      `${path} stage ${n} is no timing seed: ${(err as Error)?.message}`,
    )
  }
}

/**
 * Resolve the conflicted timing seed in `wt` through the refresh module's own parser and writer: stages parsed by
 * `parseTimingsSeed`, keys of test files absent from the merged tree pruned and code-unit sorted by
 * `mergeTimingsSeed`, published in the canonical `{ version: 1, files }` form by `writeTimingsSeedAtomic`.
 */
export function resolveTimingsSeed(path: string, wt: string, env: Env): string {
  const [base, ours, theirs] = ([1, 2, 3] as const).map(n => stageSeed(wt, n, path, env))
  const union = mergeTimingsSides(base!, ours!, theirs!)
  const { files } = mergeTimingsSeed(union, new Map(), f => existsSync(join(wt, f)))
  writeTimingsSeedAtomic(join(wt, path), files)
  return ''
}
