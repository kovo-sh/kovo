/**
 * The pre-enqueue `tsc` memo stays on for shard 1's `--checks-only` half (pre-enqueue-tree-memo.mts): a sharded check
 * hits and records on the same key as an unsharded one; only a test-only shard (no typecheck) never opens it.
 * Pure, in-process: the memo, the tree check and the static ratchets are fakes.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { GATE_TSC_MEMO, type MemoCheck } from '../scripts/lib/gate-memo.mts'
import { conclusive, inconclusive } from '../scripts/lib/merge-infra-verdict.mts'
import type { PreEnqueueResult } from '../scripts/lib/pre-enqueue-check.mts'
import { noCpuLimit } from '../scripts/lib/pre-enqueue-test-cpu.mts'
import { memoCheckMergedTree } from '../scripts/lib/pre-enqueue-tree-memo.mts'

type Seams = NonNullable<Parameters<typeof memoCheckMergedTree>[4]>
type Deps = Parameters<typeof memoCheckMergedTree>[3]
type Shard = Deps['shard']

const MAIN = 'a'.repeat(40)
const stats = (selected: number, deferredBuild: number, selection: string) => ({
  elapsedMs: 1,
  selected,
  deferredBuild,
  selection,
})
const pass = (tsc: string): PreEnqueueResult => ({ ok: true, tsc, ...stats(0, 0, 'x') })

function harness(opts: { hit: boolean; tree?: PreEnqueueResult; staticFailure?: boolean }) {
  const calls = { opened: 0, hits: [] as string[], passes: [] as string[], statics: 0 }
  const shards: Shard[] = []
  const seams = {
    open: () => {
      calls.opened++
      return {
        tree: 't',
        hit: (check: MemoCheck) => (calls.hits.push(check.id), opts.hit),
        pass: (check: MemoCheck) => void calls.passes.push(check.id),
      }
    },
    check: (_wt: string, _prep: unknown, _stats: unknown, deps: Deps) => {
      shards.push(deps.shard)
      return conclusive(opts.tree ?? pass(deps.shard === 'tests' ? 'skipped:shard' : 'ok'))
    },
    statics: () => {
      calls.statics++
      const failure = {
        reason: 'static' as const,
        detail: 'ratchet',
        failedFiles: [],
        firstError: 'ratchet',
      }
      return conclusive({
        checks: 1,
        cancel: () => undefined,
        settle: () => conclusive(opts.staticFailure ? failure : null),
      })
    },
  } as unknown as Seams
  return { calls, shards, seams }
}

const checksOnly = (): Shard => ({ kind: 'tsc-and-tests', checksPassed: () => undefined })
const run = (shard: Shard, seams: Seams) =>
  memoCheckMergedTree(
    '/wt',
    { main: MAIN, changedFiles: [] },
    stats,
    {
      ...{ git: () => ({ code: 0, stdout: '' }), env: { KOVO_POOL_REMOTE: '1' }, tests: [], shard },
      cpuLimitOf: noCpuLimit,
    },
    seams,
  )

test('shard 1 checks-only: a memo hit skips the typecheck (statics + test half only)', () => {
  const h = harness({ hit: true })
  const r = run(checksOnly(), h.seams)
  assert.equal(h.calls.opened, 1)
  assert.deepEqual(h.calls.hits, [GATE_TSC_MEMO.id])
  assert.equal(h.calls.statics, 1)
  assert.deepEqual(h.shards, ['tests'])
  assert.equal(r.kind === 'conclusive' && r.value.ok && r.value.tsc, 'memo-hit')
})

test('shard 1 checks-only: a miss runs the full check and records its clean tsc pass', () => {
  const h = harness({ hit: false })
  const shard = checksOnly()
  const r = run(shard, h.seams)
  assert.deepEqual(h.shards, [shard])
  assert.deepEqual(h.calls.passes, [GATE_TSC_MEMO.id]) // the merge gate's exact `tsc` row check
  assert.equal(r.kind === 'conclusive' && r.value.ok && r.value.tsc, 'ok')
})

test('fail closed: a failing / skipped / inconclusive check is never recorded; a static failure blocks a hit', () => {
  const failing = harness({
    hit: false,
    tree: {
      ok: false,
      reason: 'tsc',
      detail: 'e',
      failedFiles: [],
      firstError: 'e',
      ...stats(0, 0, 'x'),
    },
  })
  assert.equal(run(checksOnly(), failing.seams).kind, 'conclusive')
  assert.deepEqual(failing.calls.passes, [])
  const skipped = harness({ hit: false, tree: pass('skipped:no-tsconfig') })
  run(checksOnly(), skipped.seams)
  assert.deepEqual(skipped.calls.passes, [])
  const faulted = harness({ hit: false })
  faulted.seams = { ...faulted.seams, check: () => inconclusive('crash', 'lost') }
  assert.equal(run(checksOnly(), faulted.seams).kind, 'inconclusive')
  assert.deepEqual(faulted.calls.passes, [])
  const ratchet = harness({ hit: true, staticFailure: true })
  const r = run(checksOnly(), ratchet.seams)
  assert.equal(r.kind === 'conclusive' && !r.value.ok && r.value.reason, 'static')
  assert.deepEqual(ratchet.shards, [], 'no test half after a static failure')
})

test('unsharded checks keep the memo; a test-only shard never opens it', () => {
  const unsharded = harness({ hit: true })
  run(undefined, unsharded.seams)
  assert.equal(unsharded.calls.opened, 1)
  const testOnly = harness({ hit: true })
  const r = run('tests', testOnly.seams)
  assert.equal(testOnly.calls.opened, 0)
  assert.deepEqual(testOnly.shards, ['tests'])
  assert.equal(r.kind === 'conclusive' && r.value.ok && r.value.tsc, 'skipped:shard')
})
