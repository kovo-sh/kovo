/**
 * QA bug hunt 6552abd0b #3: `isEmptyImplementBranch` settles `empty` only on git's own verdicts (show-ref exit 1:
 * missing; a tree-equal tip). A show-ref with no exit status (signal, spawn failure) or an undocumented exit is
 * `inconclusive`, never a live branch settled empty. Real git through the production job-done runner (`defaultGit`)
 * with a PATH shim faulting `show-ref`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { isEmptyImplementBranch } from '../scripts/lib/empty-implement-branch.mts'
import { defaultGit } from '../scripts/lib/kovo-dispatch-kernel-overlap.mts'
import { gitFaultRepo } from './helpers/git-fault-shim.ts'

const job = (branch: string, baseSha: string) => ({ branch, baseSha })

test('a killed show-ref is inconclusive, never empty', t => {
  const f = gitFaultRepo(t, { conflict: false })
  const base = f.sha('main~1')
  f.shim('show-ref', 'kill')
  const r = isEmptyImplementBranch(job('feature', base), f.repo, defaultGit)
  assert.equal(r.kind, 'inconclusive')
  assert.equal(r.kind === 'inconclusive' && r.fault, 'crash')
})

test('a show-ref exiting outside {0, 1} is inconclusive', t => {
  const f = gitFaultRepo(t, { conflict: false })
  f.shim('show-ref', 128)
  const r = isEmptyImplementBranch(job('feature', f.sha('main~1')), f.repo, defaultGit)
  assert.equal(r.kind === 'inconclusive' && r.fault, 'no_verdict')
})

test('a git spawn failure is inconclusive', t => {
  const f = gitFaultRepo(t, { conflict: false })
  const base = f.sha('main~1')
  process.env.PATH = f.dir // no git on PATH: ENOENT
  const r = isEmptyImplementBranch(job('feature', base), f.repo, defaultGit)
  assert.equal(r.kind === 'inconclusive' && r.fault, 'spawn')
})

test('a real missing ref is still empty; a branch with own content is not', t => {
  const f = gitFaultRepo(t, { conflict: false })
  const base = f.sha('main~1')
  assert.deepEqual(isEmptyImplementBranch(job('gone', base), f.repo, defaultGit), { kind: 'empty' })
  assert.deepEqual(isEmptyImplementBranch(job('feature', base), f.repo, defaultGit), {
    kind: 'not_empty',
  })
})
