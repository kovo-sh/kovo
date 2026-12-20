/**
 * Proof (P1 candidate 6): `branchLandedOnMainline` must be revert-aware. A `git revert -m 1` of the landing merge, or
 * the merge train's red-revert (`Revert-of: <pre>..<merge>` landed as `Merge agents/revert-<M8>`), leaves the branch
 * tip an ancestor of main, yet its code is gone: the probe must answer `not_landed`. Clean twins: an unreverted
 * landing, an unrelated revert, and a reapplied (reverted-revert) landing stay `landed`.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { branchLandedOnMainline } from '../scripts/lib/kovo-dispatch-dag-landed.mts'
import { revertOfTrailer } from '../scripts/lib/merge-train-red-revert-record.mts'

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

function commitFile(dir: string, file: string, msg: string) {
  writeFileSync(join(dir, file), `${msg}\n`)
  git(dir, 'add', '.')
  git(dir, 'commit', '-q', '-m', msg)
}

/** `main` with `agents/foo` (one own commit beyond `baseSha`) merged `--no-ff` as the merge train lands it. */
function landedRepo() {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-branch-landed-revert-')))
  roots.push(dir)
  git(dir, 'init', '-q', '-b', 'main')
  commitFile(dir, 'a.txt', 'init')
  const baseSha = git(dir, 'rev-parse', 'HEAD')
  const branch = 'agents/foo'
  git(dir, 'checkout', '-q', '-b', branch)
  commitFile(dir, 'foo.txt', 'work')
  git(dir, 'checkout', '-q', 'main')
  commitFile(dir, 'b.txt', 'other landing')
  const pre = git(dir, 'rev-parse', 'HEAD')
  git(dir, 'merge', '-q', '--no-ff', '-m', `Merge ${branch} (merge batch)`, branch)
  const merge = git(dir, 'rev-parse', 'HEAD')
  return { dir, branch, baseSha, pre, merge }
}

const probe = (r: { dir: string; branch: string; baseSha: string }) =>
  branchLandedOnMainline({ repoRoot: r.dir, branch: r.branch, baseSha: r.baseSha })

describe('branchLandedOnMainline is revert-aware', () => {
  it('clean twin: an unreverted landing is landed', () => {
    const r = landedRepo()
    assert.equal(probe(r).kind, 'landed')
  })

  it('a git revert -m 1 of the landing merge is not landed', () => {
    const r = landedRepo()
    git(r.dir, 'revert', '--no-edit', '-m', '1', r.merge)
    assert.deepEqual(probe(r), { kind: 'not_landed', reason: 'reverted_on_mainline' })
  })

  it('the merge-train red-revert (Revert-of: <pre>..<merge>) is not landed', () => {
    const r = landedRepo()
    const msg = `Revert "Merge ${r.branch}"\n\nRed-revert: gate red\n${revertOfTrailer(r.pre, r.merge)}\n`
    const sha = git(r.dir, 'commit-tree', `${r.pre}^{tree}`, '-p', r.merge, '-m', msg)
    const revertBranch = `agents/revert-${r.merge.slice(0, 8)}`
    git(r.dir, 'update-ref', `refs/heads/${revertBranch}`, sha)
    git(r.dir, 'merge', '-q', '--no-ff', '-m', `Merge ${revertBranch} (merge batch)`, revertBranch)
    assert.throws(() => git(r.dir, 'show', 'HEAD:foo.txt'))
    assert.deepEqual(probe(r), { kind: 'not_landed', reason: 'reverted_on_mainline' })
  })

  it('a revert on origin/main vetoes a stale local main', () => {
    const r = landedRepo()
    git(r.dir, 'revert', '--no-edit', '-m', '1', r.merge)
    git(r.dir, 'update-ref', 'refs/remotes/origin/main', 'HEAD')
    git(r.dir, 'reset', '-q', '--hard', r.merge)
    assert.deepEqual(probe(r), { kind: 'not_landed', reason: 'reverted_on_mainline' })
  })

  it('clean twins: an unrelated revert and a reapplied landing stay landed', () => {
    const r = landedRepo()
    commitFile(r.dir, 'c.txt', 'unrelated')
    git(r.dir, 'revert', '--no-edit', 'HEAD')
    assert.equal(probe(r).kind, 'landed')
    git(r.dir, 'revert', '--no-edit', '-m', '1', r.merge)
    assert.equal(probe(r).kind, 'not_landed')
    git(r.dir, 'revert', '--no-edit', 'HEAD')
    assert.equal(probe(r).kind, 'landed')
  })
})
