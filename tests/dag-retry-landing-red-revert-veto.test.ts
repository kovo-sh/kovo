/**
 * Proof (P1 candidate 7): a merge-train red-revert of a retry landing must veto `retryStreamLandedOnMainline`.
 *
 * The red-revert (`merge-train-red-revert.mts` buildRevert) does not use `git revert`: it commits a tree-level revert
 * whose body reads `This reverts merge landing <branch>, ...` plus a `Revert-of: <pre>..<culprit>` trailer, and that
 * commit lands on main as `Merge agents/revert-<culprit8>`. The landed-upstream probe must treat the culprit merge as
 * undone, exactly as it does for `git revert -m 1 <merge>`. Clean twin: the same landing without the revert stays
 * landed.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { retryStreamLandedOnMainline } from '../scripts/lib/kovo-dispatch-dag-landed.mts'

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
  GIT_CONFIG_NOSYSTEM: '1',
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', args, { cwd, env: GIT_ENV, encoding: 'utf8' }).trim()

function repoWithRetryLanding() {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-dag-red-revert-veto-')))
  roots.push(dir)
  git(dir, 'init', '-q', '-b', 'main')
  writeFileSync(join(dir, 'a.txt'), 'a\n')
  git(dir, 'add', '.')
  git(dir, 'commit', '-q', '-m', 'init')
  const branch = 'agents/foo-r2'
  git(dir, 'checkout', '-q', '-b', branch, 'main')
  writeFileSync(join(dir, 'foo.txt'), 'x\n')
  git(dir, 'add', '.')
  git(dir, 'commit', '-q', '-m', 'work')
  git(dir, 'checkout', '-q', 'main')
  const pre = git(dir, 'rev-parse', 'HEAD')
  git(dir, 'merge', '-q', '--no-ff', '-m', `Merge ${branch} (merge batch)`, branch)
  const culprit = git(dir, 'rev-parse', 'HEAD')
  return { dir, branch, pre, culprit }
}

/** The red-revert's commit exactly as buildRevert writes it, landed through the merge train as a `--no-ff` merge. */
function landRedRevert(dir: string, branch: string, pre: string, culprit: string) {
  const subject = git(dir, 'log', '-1', '--format=%s', culprit)
  const msg =
    `Revert "${subject}"\n\nThis reverts merge landing ${branch}, reversing\n` +
    `changes made to ${pre} by ${pre}..${culprit}.\n\nRed-revert: gate red\n` +
    `Revert-of: ${pre}..${culprit}\n`
  const tree = git(dir, 'rev-parse', `${pre}^{tree}`)
  const sha = git(dir, 'commit-tree', tree, '-p', culprit, '-m', msg)
  const revertBranch = `agents/revert-${culprit.slice(0, 8)}`
  git(dir, 'update-ref', `refs/heads/${revertBranch}`, sha)
  git(dir, 'merge', '-q', '--no-ff', '-m', `Merge ${revertBranch} (merge batch)`, revertBranch)
}

describe('retryStreamLandedOnMainline honours the merge-train red-revert', () => {
  const since = new Date(Date.now() - 60_000).toISOString()

  it('clean twin: an unreverted retry landing satisfies the edge', () => {
    const { dir } = repoWithRetryLanding()
    assert.equal(
      retryStreamLandedOnMainline({ repoRoot: dir, stream: 'foo', since }),
      'agents/foo-r2',
    )
  })

  it('a red-reverted retry landing (Revert-of: <pre>..<merge>) no longer satisfies the edge', () => {
    const { dir, branch, pre, culprit } = repoWithRetryLanding()
    landRedRevert(dir, branch, pre, culprit)
    assert.equal(git(dir, 'show', 'HEAD:a.txt'), 'a')
    assert.throws(() => git(dir, 'show', 'HEAD:foo.txt'))
    assert.equal(retryStreamLandedOnMainline({ repoRoot: dir, stream: 'foo', since }), null)
  })
})
