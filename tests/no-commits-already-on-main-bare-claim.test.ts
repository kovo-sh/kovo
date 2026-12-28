/**
 * QA bug-hunt b6536c6c8 (P1): a bare `ALREADY_ON_MAIN: <sha>` must never settle a job. The cited sha has to be a commit
 * made after the job's dispatch base (never the base or older main history) that touches the job's lease, and with no
 * `## Deliverable Check` manifest (or no lease) the outcome is `unverified` (exit 1), never `already_on_main`.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { classifyNoCommits, noCommitsResult } from '../scripts/lib/no-commits-outcome.mts'
import { commit, noCommitsFixture, sh } from './helpers/no-commits-fixture.ts'

const fixtures: Array<ReturnType<typeof noCommitsFixture>> = []
after(() => fixtures.forEach(f => f.dispose()))
const fresh = () => {
  const f = noCommitsFixture()
  fixtures.push(f)
  return f
}
const holdsB = { must_exist: [{ kind: 'file', path: 'src/b.ts' }], must_not_exist: [] }

describe('ALREADY_ON_MAIN bare claim', () => {
  it('citing the dispatch base itself (or older history) never settles, manifest or not', async () => {
    const f = fresh()
    for (const promptFile of [
      f.brief(null),
      f.brief({ must_exist: [{ kind: 'file', path: 'src/a.ts' }], must_not_exist: [] }),
    ]) {
      const out = await classifyNoCommits(
        f.job(promptFile, ['src/**']),
        `ALREADY_ON_MAIN: ${f.base}`,
        f.deps,
      )
      assert.equal(out.kind, 'empty_unexpected')
      assert.equal(noCommitsResult(out).exit, 1)
      assert.match(noCommitsResult(out).detail, /not a commit made after base/)
    }
  })

  it('a post-base main commit with no deliverable manifest is unverified, never ok', async () => {
    const f = fresh()
    const landed = commit(f.repo, 'src/b.ts', 'export const b = 2\n', 'sibling lands b')
    const out = await classifyNoCommits(
      f.job(f.brief(null), ['src/b.ts']),
      `ALREADY_ON_MAIN: ${landed}`,
      f.deps,
    )
    assert.equal(out.kind, 'unverified')
    assert.deepEqual(noCommitsResult(out).exit, 1)
    assert.match(
      noCommitsResult(out).detail,
      /^unverified-already-on-main: .*no ## Deliverable Check/,
    )
  })

  it('a lease-less job cannot prove the lease touch: unverified', async () => {
    const f = fresh()
    const landed = commit(f.repo, 'src/b.ts', 'export const b = 2\n', 'sibling lands b')
    const out = await classifyNoCommits(
      f.job(f.brief(holdsB), null),
      `ALREADY_ON_MAIN: ${landed}`,
      f.deps,
    )
    assert.equal(out.kind, 'unverified')
  })

  it('a post-base commit that touches none of the lease fails closed even when the manifest holds', async () => {
    const f = fresh()
    const landed = commit(f.repo, 'docs/readme.md', 'hi\n', 'unrelated')
    commit(f.repo, 'src/b.ts', 'export const b = 2\n', 'b')
    const out = await classifyNoCommits(
      f.job(f.brief(holdsB), ['src/b.ts']),
      `ALREADY_ON_MAIN: ${landed}`,
      f.deps,
    )
    assert.equal(out.kind, 'empty_unexpected')
    assert.match(noCommitsResult(out).detail, /touch no leased file/)
  })

  it('a post-base main commit touching the lease whose manifest holds on main settles exit 0', async () => {
    const f = fresh()
    const landed = commit(f.repo, 'src/b.ts', 'export const b = 2\n', 'sibling lands b')
    const out = await classifyNoCommits(
      f.job(f.brief(holdsB), ['src/**']),
      `ALREADY_ON_MAIN: ${landed}`,
      f.deps,
    )
    assert.deepEqual(out, {
      kind: 'already_on_main',
      verifiedBy: 'cited_ancestor_and_deliverable',
      citedSha: landed,
    })
    assert.equal(noCommitsResult(out).exit, 0)
  })

  it('a CI heal claim is never trusted bare: no manifest, a red main, or a commit that fixed nothing', async () => {
    const f = fresh()
    const landed = commit(f.repo, 'src/b.ts', 'export const b = 2\n', 'the fix')
    const later = commit(f.repo, 'src/c.ts', 'export const c = 3\n', 'not the fix')
    const claim = (promptFile: string, sha: string) =>
      classifyNoCommits(
        { ...f.job(promptFile, null), baseSha: later, alreadyFixedAfterSha: f.base },
        `ALREADY_ON_MAIN: ${sha}`,
        f.deps,
      )
    assert.equal((await claim(f.brief(holdsB), landed)).kind, 'already_on_main')
    assert.equal((await claim(f.brief(null), landed)).kind, 'unverified')
    const red = { must_exist: [{ kind: 'file', path: 'src/nope.ts' }], must_not_exist: [] }
    const stillRed = await claim(f.brief(red), landed)
    assert.equal(stillRed.kind, 'empty_unexpected')
    assert.match(noCommitsResult(stillRed).detail, /deliverable check failed/)
    const unrelated = await claim(f.brief(holdsB), later)
    assert.equal(unrelated.kind, 'empty_unexpected')
    assert.match(noCommitsResult(unrelated).detail, /already passes before it .*not the fix/)
  })

  it('a post-base commit that never reached main fails closed', async () => {
    const f = fresh()
    sh(f.repo, 'checkout', '-q', '-b', 'side')
    const side = commit(f.repo, 'src/b.ts', 'export const b = 2\n', 'side')
    sh(f.repo, 'checkout', '-q', 'main')
    const out = await classifyNoCommits(
      f.job(f.brief(holdsB), ['src/**']),
      `ALREADY_ON_MAIN: ${side}`,
      f.deps,
    )
    assert.equal(out.kind, 'empty_unexpected')
    assert.match(noCommitsResult(out).detail, /not an ancestor of main/)
  })
})
