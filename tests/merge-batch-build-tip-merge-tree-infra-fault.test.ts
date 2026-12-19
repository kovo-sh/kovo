/**
 * QA bug hunt 6552abd0b #2: merge-batch `buildTip` must take only merge-tree's own exit 1 as a conflict. A killed
 * merge-tree, or one exiting outside {0, 1}, is a typed infra fault (`faults`), never a CONFLICT_DEFERRED
 * "non-manifest conflict" (the old --name-only re-probe exited 0 on the clean merge and filed it as one). Real
 * process: the real buildTip with a PATH shim `git` faulting only `merge-tree`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { gitFaultRepo, type ShimFault } from './helpers/git-fault-shim.ts'

const { buildTip } = (await import(
  new URL('../scripts/merge-batch.mjs', import.meta.url).href
)) as {
  buildTip: (
    repo: string,
    base: string,
    branches: { name: string; sha: string }[],
  ) => {
    included: { name: string }[]
    conflicts: { name: string; reason: string }[]
    faults: { name: string; fault: string; detail: string }[]
  }
}

for (const [fault, kind] of [
  ['kill', 'crash'],
  [2, 'no_verdict'],
] as const satisfies readonly (readonly [ShimFault, string])[]) {
  test(`a merge-tree ending ${fault} is a ${kind} fault, never a conflict`, t => {
    const f = gitFaultRepo(t, { conflict: false })
    const [base, sha] = [f.sha('main'), f.sha('feature')]
    f.shim('merge-tree', fault)
    const built = buildTip(f.repo, base, [{ name: 'agents/feature', sha }])
    assert.deepEqual(built.conflicts, [])
    assert.deepEqual(built.included, [])
    assert.equal(built.faults.length, 1)
    assert.equal(built.faults[0]!.name, 'agents/feature')
    assert.equal(built.faults[0]!.fault, kind)
  })
}

test('a real merge-tree conflict is still a non-manifest conflict', t => {
  const f = gitFaultRepo(t, { conflict: true })
  const built = buildTip(f.repo, f.sha('main'), [{ name: 'agents/feature', sha: f.sha('feature') }])
  assert.deepEqual(built.faults, [])
  assert.deepEqual(
    built.conflicts.map(c => [c.name, c.reason]),
    [['agents/feature', 'non-manifest conflict']],
  )
})

test('a clean merge composes the tip', t => {
  const f = gitFaultRepo(t, { conflict: false })
  const built = buildTip(f.repo, f.sha('main'), [{ name: 'agents/feature', sha: f.sha('feature') }])
  assert.deepEqual(built.faults, [])
  assert.deepEqual(built.conflicts, [])
  assert.deepEqual(
    built.included.map(b => b.name),
    ['agents/feature'],
  )
})
