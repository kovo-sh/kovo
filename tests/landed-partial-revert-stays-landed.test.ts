/**
 * QA 558fcd95b defect 2: gate repairs and P0 fix-forwards write a full-sha `Revert-of: <merge>` trailer on PARTIAL
 * reverts (a subset of the landing's files). The one landed-on-main predicate (landed-on-main.mts) counts a landing
 * reverted only when a live mainline commit undoes its WHOLE change, so a partial revert keeps it landed and its
 * milestone still reaches SIGNOFF_DUE (dispatch settle in-process, `pending-signoffs.mts overdue --check-git` as a
 * real process). Twins: the same trailer on a revert undoing every file vetoes the landing on every path.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { branchLandedOnMainline } from '../scripts/lib/kovo-dispatch-dag-landed.mts'
import { createDispatchSignoffs } from '../scripts/lib/kovo-dispatch-signoff.mts'
import { landedOnMain, spawnGitRun } from '../scripts/lib/landed-on-main.mts'
import { REVERT_OF_TRAILER_KEY } from '../scripts/lib/merge-train-red-revert-record.mts'
import { loadPendingSignoffs } from '../scripts/pending-signoffs.mts'

const REPO = resolve(fileURLToPath(new URL('..', import.meta.url)))
const LEDGER_CLI = join(REPO, 'scripts', 'pending-signoffs.mts')
const STREAM = 'partial-x'
const BRANCH = `agents/${STREAM}`

const root = realpathSync(mkdtempSync(join(tmpdir(), 'landed-partial-revert-')))
after(() => rmSync(root, { recursive: true, force: true }))
let seq = 0

/** A two-file landing merged --no-ff onto main (and origin/main). */
function landedRepo() {
  const dir = join(root, `case-${++seq}`)
  mkdirSync(join(dir, 'repo'), { recursive: true })
  const repo = join(dir, 'repo')
  const env = {
    PATH: process.env.PATH ?? '',
    HOME: dir,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@example.invalid',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@example.invalid',
  }
  const git = (...args: string[]): string => {
    const r = spawnSync('git', ['-C', repo, ...args], { env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'a.txt'), 'a\n')
  git('add', '.')
  git('commit', '-qm', 'base')
  const base = git('rev-parse', 'HEAD')
  git('checkout', '-qb', BRANCH)
  writeFileSync(join(repo, 'one.txt'), 'one\n')
  writeFileSync(join(repo, 'two.txt'), 'two\n')
  git('add', '.')
  git('commit', '-qm', 'work')
  const tip = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  git('merge', '-q', '--no-ff', '-m', `Merge ${BRANCH} (merge batch)`, BRANCH)
  const merge = git('rev-parse', 'HEAD')
  /** A fix-forward deleting `files` (full-sha trailer, the gate-repair shape), synced to origin/main. */
  const revertFiles = (...files: string[]) => {
    git('rm', '-q', ...files)
    git('commit', '-qm', `fix-forward ${files.join(',')}\n\n${REVERT_OF_TRAILER_KEY} ${merge}`)
    git('update-ref', 'refs/remotes/origin/main', 'HEAD')
  }
  git('update-ref', 'refs/remotes/origin/main', 'HEAD')
  return { dir, repo, base, tip, revertFiles }
}

type Landed = ReturnType<typeof landedRepo>

const exactTip = (r: Landed) =>
  landedOnMain(
    {
      branch: BRANCH,
      tipRefs: [`refs/heads/${BRANCH}`],
      mainRefs: ['refs/heads/main', 'refs/remotes/origin/main'],
      landingRecords: [],
      witnessedTip: null,
      freshness: { kind: 'exact-tip', tip: r.tip },
    },
    spawnGitRun(r.repo),
  )

/** Settle a dispatched milestone over the repo; returns the ledger status and the say lines. */
function settleMilestone(r: Landed) {
  const ledger = join(r.dir, 'ledger', 'pending-signoffs.jsonl')
  const env = { KOVO_PENDING_SIGNOFFS_PATH: ledger }
  const lines: string[] = []
  const job = { stream: STREAM, mode: 'implement', originRoom: 'room-p', milestoneId: 'm' }
  const s = createDispatchSignoffs([job], { env, say: l => lines.push(l) })
  s.launch({ runId: 'run-1', baseSha: r.base })
  s.settle({ repoRoot: r.repo })
  return { status: loadPendingSignoffs(ledger)[0]?.status, lines, env, ledger }
}

/** `pending-signoffs.mts overdue --check-git` as a real process over a freshly registered milestone. */
function checkGit(r: Landed): string {
  const env = {
    PATH: process.env.PATH ?? '',
    HOME: r.dir,
    KOVO_POOL_OFF: '1',
    KOVO_PENDING_SIGNOFFS_PATH: join(r.dir, 'cli-ledger', 'pending-signoffs.jsonl'),
  }
  const cli = (...args: string[]) => {
    const p = spawnSync(process.execPath, [LEDGER_CLI, ...args], { cwd: REPO, env, encoding: 'utf8' })
    assert.equal(p.status, 0, p.stderr)
    return p.stdout
  }
  cli('register', '--room', 'room-p', '--milestone', 'm', '--branches', BRANCH, '--base', r.base)
  return cli('overdue', '--check-git', '--repo', r.repo)
}

describe('a partial Revert-of: revert keeps the landing landed', () => {
  it('single-file fix-forward: landed on every probe, milestone reaches SIGNOFF_DUE', () => {
    const r = landedRepo()
    r.revertFiles('one.txt')
    const v = exactTip(r)
    assert.equal(v.kind, 'landed', JSON.stringify(v))
    assert.equal(v.kind === 'landed' && v.via, 'merge')
    const where = { repoRoot: r.repo, branch: BRANCH, baseSha: r.base }
    assert.equal(branchLandedOnMainline(where).kind, 'landed')
    const settled = settleMilestone(r)
    assert.equal(settled.status, 'SIGNOFF_DUE', settled.lines.join('\n'))
    assert.ok(settled.lines.some(l => l.includes('SIGNOFF_DUE room=room-p milestone=m')))
    assert.match(checkGit(r), /^OVERDUE reason=branches_landed open {2}room=room-p {2}milestone=m/)
  })

  it('twin: the same trailer on a revert of every file vetoes the landing on every probe', () => {
    const r = landedRepo()
    r.revertFiles('one.txt', 'two.txt')
    const v = exactTip(r)
    assert.deepEqual(v, { kind: 'pending', tip: r.tip, reason: 'reverted_on_mainline' })
    assert.deepEqual(branchLandedOnMainline({ repoRoot: r.repo, branch: BRANCH, baseSha: r.base }), {
      kind: 'not_landed',
      reason: 'reverted_on_mainline',
    })
    const settled = settleMilestone(r)
    assert.equal(settled.status, 'open')
    assert.ok(settled.lines.some(l => l.includes(`SIGNOFF_PENDING room=room-p milestone=m unlanded=${BRANCH}`)))
    assert.equal(checkGit(r), 'no overdue sign-offs\n')
  })
})
