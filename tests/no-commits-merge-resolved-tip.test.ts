/**
 * QA bug-hunt b6536c6c8 (P1): a branch with its own commits plus a main merge whose tip tree equals main must not settle
 * as already-on-main from tree equality alone. It needs the same evidence as a cited sha: its own commits touch the
 * lease and the brief's `## Deliverable Check` passes on the tip; otherwise `unverified` / `empty_unexpected` (exit 1).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { classifyNoCommits, noCommitsResult } from '../scripts/lib/no-commits-outcome.mts'
import { isEmptyImplementBranch } from '../scripts/lib/empty-implement-branch.mts'
import { commit, noCommitsFixture, sh } from './helpers/no-commits-fixture.ts'

const fixtures: Array<ReturnType<typeof noCommitsFixture>> = []
after(() => fixtures.forEach(f => f.dispose()))

/** agents/feat commits `src/b.ts`, main lands the same tree, then agents/feat merges main (tip tree == main). */
function mergeResolved() {
  const f = noCommitsFixture()
  fixtures.push(f)
  sh(f.repo, 'checkout', '-q', 'agents/feat')
  commit(f.repo, 'src/b.ts', 'export const b = 2\n', 'feat: b')
  sh(f.repo, 'checkout', '-q', 'main')
  commit(f.repo, 'src/b.ts', 'export const b = 2\n', 'feat: b (landed by a sibling)')
  sh(f.repo, 'checkout', '-q', 'agents/feat')
  sh(f.repo, 'merge', '-q', '--no-edit', 'main')
  sh(f.repo, 'checkout', '-q', 'main')
  return f
}
const holdsB = { must_exist: [{ kind: 'file', path: 'src/b.ts' }], must_not_exist: [] }

describe('merge-resolved tip', () => {
  it('own commits + main merge with an equal tree and NO manifest is unverified, never exit 0', async () => {
    const f = mergeResolved()
    const j = f.job(f.brief(null), ['src/**'])
    assert.equal(isEmptyImplementBranch(j, f.repo, f.deps.git).kind, 'empty')
    const out = await classifyNoCommits(j, null, f.deps)
    assert.equal(out.kind, 'unverified')
    assert.equal(noCommitsResult(out).exit, 1)
    assert.match(noCommitsResult(out).detail, /^unverified-already-on-main: merge-resolved /)
  })

  it('a lease-less job is unverified even when the manifest holds', async () => {
    const f = mergeResolved()
    const out = await classifyNoCommits(f.job(f.brief(holdsB), null), null, f.deps)
    assert.equal(out.kind, 'unverified')
  })

  it('own commits outside the lease fail closed', async () => {
    const f = mergeResolved()
    const out = await classifyNoCommits(f.job(f.brief(holdsB), ['scripts/**']), null, f.deps)
    assert.equal(out.kind, 'empty_unexpected')
    assert.match(noCommitsResult(out).detail, /touch no leased file/)
  })

  it('own commits touching the lease with a passing manifest settle already_on_main', async () => {
    const f = mergeResolved()
    const out = await classifyNoCommits(f.job(f.brief(holdsB), ['src/b.ts']), null, f.deps)
    assert.equal(out.kind, 'already_on_main')
    assert.equal(out.kind === 'already_on_main' && out.verifiedBy, 'merge_resolved_to_main')
    assert.equal(noCommitsResult(out).exit, 0)
  })
})
