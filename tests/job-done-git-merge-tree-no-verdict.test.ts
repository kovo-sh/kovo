/**
 * QA bug hunt 6552abd0b #1: the job-done git runner (kovo-dispatch-kernel-overlap `defaultGit`) must report a git run
 * with no exit status of its own as its shell status (128+n / 127), never git's exit 1: otherwise `mergedCommit`
 * reads a killed `merge-tree` as a conflict with zero files. Real process: a PATH shim `git` that SIGKILLs itself
 * on `merge-tree` and delegates every other call to the real git.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { defaultGit } from '../scripts/lib/kovo-dispatch-kernel-overlap.mts'
import { mergedCommit } from '../scripts/lib/pre-enqueue-merged-commit.mts'
import { gitFaultRepo } from './helpers/git-fault-shim.ts'

test('a killed merge-tree through the job-done git runner is inconclusive, never a zero-file conflict', t => {
  const f = gitFaultRepo(t, { conflict: false })
  const [main, tip] = [f.sha('main'), f.sha('feature')]
  f.shim('merge-tree', 'kill')
  const r = defaultGit(f.repo, ['merge-tree', '--write-tree', main, tip])
  assert.equal(r.code, 128 + 9, 'SIGKILL is shell status 137, never exit 1')
  const merged = mergedCommit(defaultGit, f.repo, main, tip)
  assert.ok('inconclusive' in merged, `expected inconclusive, got ${JSON.stringify(merged)}`)
  assert.equal(merged.inconclusive.fault, 'crash')
})

test('a spawn failure through the job-done git runner is status 127, never exit 1', t => {
  const f = gitFaultRepo(t, { conflict: false })
  process.env.PATH = f.dir // no git on PATH: ENOENT
  assert.equal(defaultGit(f.repo, ['rev-parse', 'HEAD']).code, 127)
})

test('a real merge-tree conflict through the job-done git runner is still a conflict', t => {
  const f = gitFaultRepo(t, { conflict: true })
  const merged = mergedCommit(defaultGit, f.repo, f.sha('main'), f.sha('feature'))
  assert.deepEqual(merged, { conflict: ['a.txt'] })
})
