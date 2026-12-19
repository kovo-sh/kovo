/**
 * QA bug-hunt 77b38ef76 part B: the backlog drainer's claim reconcile and the merge-train orphan lock's landed diff
 * both judge "landed" through the ONE landed-on-main primitive, so a fast-forward landing (no merge commit names the
 * branch) counts. Real git in a temp repo; no network, no LLM.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { TestContext } from 'node:test'
import { reconcileMergedClaims } from '../scripts/lib/coord-backlog-drainer.mts'
import { readBacklog, writeFileAtomic } from '../scripts/lib/coord-backlog.mts'
import type { BacklogItem } from '../scripts/lib/coord-backlog.mts'
import { landedChangedFiles } from '../scripts/lib/merge-train-orphan-lock.mts'

const GIT_ENV = {
  ...process.env,
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_AUTHOR_NAME: 'fixture',
  GIT_AUTHOR_EMAIL: 'fixture@example.invalid',
  GIT_COMMITTER_NAME: 'fixture',
  GIT_COMMITTER_EMAIL: 'fixture@example.invalid',
}
const at = '2026-12-01T00:00:00.000Z'
const claimed = (id: string): BacklogItem => ({
  id,
  source: 'defensive-qa',
  track: 'qa',
  priority: 'p1',
  urgency: 'pull',
  summary: 'Check the fixture contracts.',
  files: [`notes/${id}.md`],
  status: 'claimed',
  claimedBy: 'coord-backlog-drainer',
  createdAt: at,
  updatedAt: at,
})

function fixture(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'drainer-ff-landing-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', root, ...args], { env: GIT_ENV, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  const commit = (file: string) => {
    writeFileSync(join(root, file), `${file}\n`)
    git('add', '-A')
    git('commit', '-q', '-m', `edit ${file}`)
  }
  git('init', '-q', '-b', 'main')
  commit('base.txt')
  /** `agents/<id>` cut from main with one commit per file; back on main afterwards. Returns the tip. */
  const branch = (id: string, files: string[]) => {
    git('switch', '-q', '-c', `agents/${id}`)
    for (const f of files) commit(f)
    git('switch', '-q', 'main')
    return git('rev-parse', `agents/${id}`)
  }
  const backlog = join(root, 'state', 'coord-backlog.jsonl')
  const queue = join(root, 'state', 'merge-train-queue.json')
  const writeQueue = (entries: object[]) =>
    writeFileAtomic(queue, JSON.stringify({ schema: 'kovo.merge-train-queue/v1', entries }))
  return { root, git, commit, branch, backlog, queue, writeQueue }
}

test('a fast-forward landing reconciles its claim; unlanded and zero-commit claims stay', t => {
  const fx = fixture(t)
  const ghost = fx.branch('ghost', [])
  const ff = fx.branch('ff', ['ff-a.txt', 'ff-b.txt'])
  fx.branch('pending', ['pending.txt'])
  fx.git('merge', '-q', '--ff-only', 'agents/ff')
  fx.commit('later.txt')
  assert.equal(fx.git('log', '--merges', '--format=%H', 'main'), '', 'no merge commit names ff')
  assert.notEqual(ghost, ff)
  writeFileAtomic(
    fx.backlog,
    ['ghost', 'ff', 'pending'].map(id => `${JSON.stringify(claimed(id))}\n`).join(''),
  )
  const { reconciled } = reconcileMergedClaims(fx.backlog, fx.root, {
    write: true,
    trainQueue: fx.queue,
  })
  assert.deepEqual(reconciled, [{ id: 'ff', sha: ff }])
  assert.deepEqual(
    readBacklog(fx.backlog).map(row => [row.id, row.status, row.landedSha ?? null]),
    [
      ['ghost', 'claimed', null],
      ['ff', 'done', ff],
      ['pending', 'claimed', null],
    ],
  )
})

test('a deleted fast-forwarded branch reconciles only through the train MERGED record of its tip', t => {
  const fx = fixture(t)
  const ff = fx.branch('gone', ['gone.txt'])
  fx.git('merge', '-q', '--ff-only', 'agents/gone')
  fx.git('branch', '-q', '-D', 'agents/gone')
  writeFileAtomic(fx.backlog, `${JSON.stringify(claimed('gone'))}\n`)
  const reconcile = () =>
    reconcileMergedClaims(fx.backlog, fx.root, { write: false, trainQueue: fx.queue }).reconciled
  assert.deepEqual(reconcile(), [], 'no ref and no record: fail closed')
  fx.writeQueue([{ branch: 'agents/gone', sha: ff, state: 'failed', status: 'CONFLICT' }])
  assert.deepEqual(reconcile(), [], 'a non-MERGED ticket is no landing')
  fx.writeQueue([{ branch: 'agents/gone', sha: ff, state: 'landed', status: 'MERGED' }])
  assert.deepEqual(reconcile(), [{ id: 'gone', sha: ff }])
})

test('the orphan lock sees a fast-forward landing’s changed files (and a merge landing’s)', t => {
  const fx = fixture(t)
  const ff = fx.branch('ff', ['ff-a.txt', 'ff-b.txt'])
  const merged = fx.branch('merged', ['merged.txt'])
  const pending = fx.branch('pending', ['pending.txt'])
  fx.git('merge', '-q', '--ff-only', 'agents/ff')
  fx.commit('later.txt')
  fx.git('merge', '-q', '--no-ff', '-m', 'Merge integration batch', 'agents/merged')
  assert.deepEqual(landedChangedFiles(fx.root, { branch: 'agents/ff', sha: ff }), [
    'ff-a.txt',
    'ff-b.txt',
  ])
  assert.deepEqual(landedChangedFiles(fx.root, { branch: 'agents/merged', sha: merged }), [
    'merged.txt',
  ])
  // The merge landing needs no live ref: the ticket sha the train witnessed is enough.
  fx.git('branch', '-q', '-D', 'agents/merged')
  assert.deepEqual(landedChangedFiles(fx.root, { branch: 'agents/merged', sha: merged }), [
    'merged.txt',
  ])
  assert.equal(landedChangedFiles(fx.root, { branch: 'agents/pending', sha: pending }), null)
  // A fast-forward whose ref no longer names the ticket sha has no reflog fork point: no base, fail closed.
  fx.git('branch', '-q', '-f', 'agents/ff', 'main')
  assert.equal(landedChangedFiles(fx.root, { branch: 'agents/ff', sha: ff }), null)
  assert.equal(
    landedChangedFiles(fx.root, { branch: 'agents/ff', sha: 'f'.repeat(40) }),
    null,
    'an unknown sha is unreadable, never a landing',
  )
})
