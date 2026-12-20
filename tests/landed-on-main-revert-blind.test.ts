/**
 * Proof (P1 candidate `revert-blind-landing`): `landedOnMain` must not report a branch as landed once main carries a
 * revert of it (git's `This reverts commit <sha>` line or the merge train's `Revert-of:` trailer), matching the
 * revert-aware `branchLandedOnMainline` probe the DAG dependsOn edges use. Clean twin: a merged, un-reverted branch
 * stays `landed` via `merge` on both probes.
 */
import { describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { landedOnMain, spawnGitRun } from '../scripts/lib/landed-on-main.mts'
import { branchLandedOnMainline } from '../scripts/lib/kovo-dispatch-dag-landed.mts'
import { REVERT_OF_TRAILER_KEY } from '../scripts/lib/merge-train-red-revert-record.mts'

const BRANCH = 'agents/x'

function repo(t: TestContext) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'landed-revert-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', dir, ...args], {
      encoding: 'utf8',
      env: {
        ...process.env,
        GIT_AUTHOR_NAME: 't',
        GIT_AUTHOR_EMAIL: 't@example.invalid',
        GIT_COMMITTER_NAME: 't',
        GIT_COMMITTER_EMAIL: 't@example.invalid',
        GIT_CONFIG_NOSYSTEM: '1',
        HOME: dir,
      },
    })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(dir, 'a.txt'), 'base\n')
  git('add', '.')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  git('checkout', '-q', '-b', BRANCH)
  writeFileSync(join(dir, 'x.txt'), 'feature\n')
  git('add', '.')
  git('commit', '-q', '-m', 'feature x')
  const tip = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  writeFileSync(join(dir, 'b.txt'), 'other\n')
  git('add', '.')
  git('commit', '-q', '-m', 'other main work')
  git('merge', '-q', '--no-ff', '-m', `Merge ${BRANCH}`, BRANCH)
  const merge = git('rev-parse', 'HEAD')
  return { dir, git, base, tip, merge }
}

const query = (tip: string) => ({
  branch: BRANCH,
  tipRefs: [`refs/heads/${BRANCH}`],
  mainRefs: ['refs/heads/main'],
  landingRecords: [],
  witnessedTip: null,
  freshness: { kind: 'exact-tip', tip } as const,
})

describe('landedOnMain is revert-aware (agrees with branchLandedOnMainline)', () => {
  it('clean twin: a merged, un-reverted branch is landed via merge on both probes', t => {
    const { dir, base, tip } = repo(t)
    const v = landedOnMain(query(tip), spawnGitRun(dir))
    assert.equal(v.kind, 'landed')
    assert.equal(v.kind === 'landed' && v.via, 'merge')
    assert.equal(
      branchLandedOnMainline({ repoRoot: dir, branch: BRANCH, baseSha: base }).kind,
      'landed',
    )
  })

  it("git revert of the merge ('This reverts commit') is not a landing", t => {
    const { dir, git, base, tip } = repo(t)
    git('revert', '--no-edit', '-m', '1', 'HEAD')
    assert.match(git('log', '-1', '--format=%B'), /This reverts commit [0-9a-f]{40}/)
    const dag = branchLandedOnMainline({ repoRoot: dir, branch: BRANCH, baseSha: base })
    assert.deepEqual(dag, { kind: 'not_landed', reason: 'reverted_on_mainline' })
    const v = landedOnMain(query(tip), spawnGitRun(dir))
    assert.notEqual(v.kind, 'landed', `reverted branch judged ${JSON.stringify(v)}`)
  })

  it(`merge-train red revert ('${REVERT_OF_TRAILER_KEY} <pre>..<post>') is not a landing`, t => {
    const { dir, git, base, tip, merge } = repo(t)
    const pre = git('rev-parse', `${merge}^1`)
    git('revert', '--no-commit', '-m', '1', merge)
    git('commit', '-q', '-m', `red revert ${BRANCH}\n\n${REVERT_OF_TRAILER_KEY} ${pre}..${merge}`)
    const dag = branchLandedOnMainline({ repoRoot: dir, branch: BRANCH, baseSha: base })
    assert.deepEqual(dag, { kind: 'not_landed', reason: 'reverted_on_mainline' })
    const v = landedOnMain(query(tip), spawnGitRun(dir))
    assert.notEqual(v.kind, 'landed', `red-reverted branch judged ${JSON.stringify(v)}`)
  })
})
