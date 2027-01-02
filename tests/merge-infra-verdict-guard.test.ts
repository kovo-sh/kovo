/**
 * Guard for the infra-fault-as-verdict class on git seams (QA bug hunt 6552abd0b): every git runner whose exit
 * callers read as a verdict (merge-tree / merge 1 = conflict, show-ref 1 = missing) reports a run with no exit
 * status of its own as its shell status (merge-infra-verdict `exitStatus(spawnSyncExit(r))`) or a typed ChildExit,
 * never `status ?? 1`; and merge-batch's compose / preflight merges route through merge-batch-git-verdict.mts.
 * Static source reads only (< 5s).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'

const ROOT = join(import.meta.dirname, '..')
const src = (rel: string) => readFileSync(join(ROOT, rel), 'utf8')

/** The steps of merge-batch.mjs `runBatch`: every ban on merge-batch.mjs covers them too. */
const MERGE_BATCH_STEPS = [
  'scripts/lib/merge-batch-run-state.mts',
  'scripts/lib/merge-batch-red-waiver.mts',
  'scripts/lib/merge-batch-preflight.mts',
  'scripts/lib/merge-batch-group-gate.mts',
  'scripts/lib/merge-batch-land-group.mts',
  'scripts/lib/merge-batch-settle-red.mts',
  'scripts/lib/merge-batch-finish.mts',
]

const NO_STATUS_AS_EXIT_1 = ['status ?? 1', 'status || 1']

for (const rel of [
  'scripts/lib/kovo-dispatch-kernel-overlap.mts',
  'scripts/lib/pre-enqueue-check.mts',
  'scripts/lib/fork-diff.mts',
  'scripts/lib/merge-batch-default-gate.mts',
  'scripts/lib/merge-batch-git-verdict.mts',
  'scripts/lib/empty-implement-branch.mts',
  'scripts/merge-batch.mjs',
  ...MERGE_BATCH_STEPS,
]) {
  test(`${rel}: a git run with no exit status is never mapped to exit 1`, () => {
    const text = src(rel)
    for (const p of NO_STATUS_AS_EXIT_1)
      assert.ok(!text.includes(p), `${rel} maps a missing status: ${p}`)
  })
}

test('job-done and pre-enqueue git runners report the shell status of a faulted run', () => {
  for (const rel of [
    'scripts/lib/kovo-dispatch-kernel-overlap.mts',
    'scripts/lib/fork-diff.mts', // the runner of pre-enqueue-check.mts
  ])
    assert.ok(
      src(rel).includes('exitStatus(spawnSyncExit(r))'),
      `${rel} must use exitStatus(spawnSyncExit(r))`,
    )
  assert.ok(src('scripts/lib/merge-batch-git.mts').includes('exit: spawnSyncExit(r)'))
})

test('merge-batch reads merge-tree / preflight merge verdicts only through merge-batch-git-verdict.mts', () => {
  const mb = src('scripts/merge-batch.mjs')
  const buildTip = src('scripts/lib/merge-batch-build-tip.mts')
  for (const banned of [
    "'merge-tree'",
    "['merge', '--no-edit'",
    'mergeTreeConflictPaths',
    'resolveManifestConflictDetached(',
  ]) {
    assert.ok(!mb.includes(banned), `merge-batch.mjs reads a raw verdict seam: ${banned}`)
    for (const step of MERGE_BATCH_STEPS)
      assert.ok(!src(step).includes(banned), `${step} reads a raw verdict seam: ${banned}`)
    assert.ok(!buildTip.includes(banned), `buildTip reads a raw verdict seam: ${banned}`)
  }
  for (const [rel, used] of [
    ['scripts/lib/merge-batch-preflight.mts', 'preflightMergeStep('],
    ['scripts/lib/merge-batch-group-gate.mts', 'built.faults'],
  ] as const)
    assert.ok(src(rel).includes(used), `${rel} must route through ${used}`)
  assert.ok(buildTip.includes('composeMergeStep('), 'buildTip must route through composeMergeStep(')
})

test('isEmptyImplementBranch settles empty only from a classified git verdict', () => {
  const text = src('scripts/lib/empty-implement-branch.mts')
  assert.ok(
    !text.includes('.code !== 0) return true'),
    'a non-zero show-ref is not "missing" by itself',
  )
  assert.ok(text.includes('gateVerdict('))
})
