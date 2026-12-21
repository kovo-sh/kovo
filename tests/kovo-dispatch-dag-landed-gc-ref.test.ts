/**
 * QA 0c835546a: housekeeping branch GC deletes merged `agents/*` refs. `branchLandedOnMainline` must then decide from
 * the durable merge-train merge commit on main (`Merge <branch>[ ...]`), not read `missing` forever; with no such
 * evidence it reports `unknown` (fail closed), and `pending-signoffs.mts overdue --check-git` (real process) still
 * surfaces the open milestone after the GC.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { branchLandedOnMainline } from '../scripts/lib/kovo-dispatch-dag-landed.mts'

const LEDGER_CLI = resolve(import.meta.dirname, '../scripts/pending-signoffs.mts')
const root = mkdtempSync(join(tmpdir(), 'dag-landed-gc-'))
after(() => rmSync(root, { recursive: true, force: true }))
let seq = 0

const GIT_ENV = {
  PATH: process.env.PATH ?? '',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
}

function repo() {
  const dir = join(root, `case-${++seq}`)
  mkdirSync(join(dir, 'repo'), { recursive: true })
  const cwd = join(dir, 'repo')
  const git = (...args: string[]): string => {
    const r = spawnSync('git', ['-C', cwd, ...args], {
      env: { ...GIT_ENV, HOME: dir },
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(cwd, 'a.txt'), 'a\n')
  git('add', '.')
  git('commit', '-qm', 'base')
  const base = git('rev-parse', 'HEAD')
  const work = (branch: string, file: string): void => {
    git('checkout', '-qb', branch, base)
    writeFileSync(join(cwd, file), `${file}\n`)
    git('add', '.')
    git('commit', '-qm', `work ${file}`)
    git('checkout', '-q', 'main')
  }
  const mergeAndGc = (branch: string): string => {
    git('merge', '-q', '--no-ff', '-m', `Merge ${branch} (merge batch)`, branch)
    git('branch', '-D', branch)
    return git('rev-parse', 'HEAD')
  }
  return { dir, cwd, git, base, work, mergeAndGc }
}

describe('branchLandedOnMainline after the branch ref was garbage-collected', () => {
  it('a merged branch whose ref was deleted reads as landed from the mainline merge commit', () => {
    const r = repo()
    r.work('agents/gc-a', 'b.txt')
    const tip = r.git('rev-parse', 'refs/heads/agents/gc-a')
    r.mergeAndGc('agents/gc-a')
    assert.equal(r.git('branch', '--list', 'agents/gc-a'), '')
    assert.deepEqual(
      branchLandedOnMainline({ repoRoot: r.cwd, branch: 'agents/gc-a', baseSha: r.base }),
      { kind: 'landed', ref: 'refs/heads/main', tip },
    )
  })

  it('a deleted ref with no merge evidence is unknown, never landed', () => {
    const r = repo()
    r.work('agents/gc-b', 'c.txt')
    r.git('branch', '-D', 'agents/gc-b')
    assert.deepEqual(
      branchLandedOnMainline({ repoRoot: r.cwd, branch: 'agents/gc-b', baseSha: r.base }),
      { kind: 'unknown', reason: 'ref_gone_no_merge_evidence' },
    )
  })

  it('a sibling branch merge never stands in for the deleted branch', () => {
    const r = repo()
    r.work('agents/gc-c-r2', 'd.txt')
    r.work('agents/gc-c', 'e.txt')
    r.mergeAndGc('agents/gc-c-r2')
    r.git('branch', '-D', 'agents/gc-c')
    assert.equal(
      branchLandedOnMainline({ repoRoot: r.cwd, branch: 'agents/gc-c', baseSha: r.base }).kind,
      'unknown',
    )
  })

  it('a reverted landing stays not landed after the ref is gone', () => {
    const r = repo()
    r.work('agents/gc-d', 'f.txt')
    const merge = r.mergeAndGc('agents/gc-d')
    r.git('revert', '--no-edit', '-m', '1', merge)
    assert.deepEqual(
      branchLandedOnMainline({ repoRoot: r.cwd, branch: 'agents/gc-d', baseSha: r.base }),
      { kind: 'not_landed', reason: 'reverted_on_mainline' },
    )
  })

  it('overdue --check-git (real process) surfaces the open milestone after branch GC', () => {
    const r = repo()
    const env = {
      PATH: process.env.PATH ?? '',
      HOME: r.dir,
      KOVO_POOL_OFF: '1',
      KOVO_PENDING_SIGNOFFS_PATH: join(r.dir, 'ledger', 'pending-signoffs.jsonl'),
    }
    const cli = (...args: string[]) =>
      spawnSync(process.execPath, [LEDGER_CLI, ...args], { env, encoding: 'utf8' })
    r.work('agents/gc-e', 'g.txt')
    const reg = cli('register', '--room', 'gc-room', '--milestone', 'm', '--branches', 'agents/gc-e')
    assert.equal(reg.status, 0, reg.stderr)
    const based = cli('register', '--room', 'gc-room', '--milestone', 'm', '--base', r.base)
    assert.equal(based.status, 0, based.stderr)
    const check = () => cli('overdue', '--check-git', '--repo', r.cwd).stdout
    assert.equal(check(), 'no overdue sign-offs\n')
    r.mergeAndGc('agents/gc-e')
    assert.match(check(), /^OVERDUE reason=branches_landed open {2}room=gc-room {2}milestone=m/)
  })
})
