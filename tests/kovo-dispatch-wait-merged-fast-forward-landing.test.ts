/**
 * QA bug-hunt 1fcb55c19: the merge train fast-forwards a branch that already contains main (merge-batch `buildTip`),
 * so its landed tip sits ON main's first-parent chain with no merge subject. `createGitMergeChecker` must report it
 * merged (the tip is an ancestor of main); a freshly cut branch with no own commits (its tip was already on main
 * when the wait first saw it) must still stay pending. Real git against a throwaway bare `origin`.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  createGitMergeChecker,
  waitForMergedBranches,
} from '../scripts/lib/kovo-dispatch-wait-merged.mts'

/** A freshness anchor older than every fixture commit. */
const PAST = '2000-01-01T00:00:00.000Z'

const env = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@localhost',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@localhost',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', args, {
    cwd,
    env,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim()

function repos(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-wait-merged-ff-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const origin = join(root, 'origin.git')
  const work = join(root, 'work')
  const watcher = join(root, 'watcher')
  git(root, 'init', '-q', '--bare', '-b', 'main', origin)
  git(root, 'clone', '-q', origin, work)
  git(work, 'checkout', '-qb', 'main')
  const commit = (file: string) => {
    writeFileSync(join(work, file), file)
    git(work, 'add', file)
    git(work, 'commit', '-qm', file)
  }
  commit('base')
  git(work, 'push', '-q', 'origin', 'main')
  git(root, 'clone', '-q', origin, watcher)
  return { work, watcher, commit }
}

test('a fast-forward-landed tip (on main first-parent chain, no merge subject) is merged', async t => {
  const { work, watcher, commit } = repos(t)
  git(work, 'branch', 'agents/fresh')
  git(work, 'checkout', '-qb', 'agents/ff')
  commit('ff-1')
  commit('ff-2')
  git(work, 'push', '-q', 'origin', 'agents/ff', 'agents/fresh')

  const check = createGitMergeChecker({
    registeredAt: PAST,
    repoDir: watcher,
    landingRecords: async () => [],
    log: () => {},
  })
  assert.equal((await check('agents/ff', 1)).kind, 'pending')
  assert.equal((await check('agents/fresh', 1)).kind, 'pending')

  // The train's landing: main fast-forwards onto the branch tip, then later work lands on top.
  git(work, 'checkout', '-q', 'main')
  git(work, 'merge', '-q', '--ff-only', 'agents/ff')
  commit('later')
  git(work, 'push', '-q', 'origin', 'main')
  const tip = git(work, 'rev-parse', 'agents/ff')
  assert.equal(
    git(work, 'log', '--first-parent', '--format=%H', 'main').split('\n').includes(tip),
    true,
  )

  assert.deepEqual(await check('agents/ff', 2), { kind: 'merged', via: 'ancestry', tip })
  // The fresh cut (tip already on main when first seen) is still not a landing.
  assert.equal((await check('agents/fresh', 2)).kind, 'pending')
})

test('waitForMergedBranches unblocks on a fast-forward landing mid-wait', async t => {
  const { work, watcher, commit } = repos(t)
  git(work, 'checkout', '-qb', 'agents/ff')
  commit('ff-1')
  git(work, 'push', '-q', 'origin', 'agents/ff')
  const lines: string[] = []
  let landed = false
  const r = await waitForMergedBranches({
    branches: 'agents/ff',
    repoDir: watcher,
    pollMs: 1,
    timeoutMs: 4_000,
    checkMerged: createGitMergeChecker({
      registeredAt: PAST,
      repoDir: watcher,
      landingRecords: async () => [],
      log: () => {},
    }),
    log: l => lines.push(l),
    sleep: async () => {
      if (landed) return
      landed = true
      git(work, 'checkout', '-q', 'main')
      git(work, 'merge', '-q', '--ff-only', 'agents/ff')
      git(work, 'push', '-q', 'origin', 'main')
    },
  })
  assert.equal(r.status, 'satisfied', lines.join('\n'))
  assert.ok(
    lines.some(l => l.startsWith('WAIT_MERGED_BRANCH_LANDED') && l.includes('"via":"ancestry"')),
  )
})
