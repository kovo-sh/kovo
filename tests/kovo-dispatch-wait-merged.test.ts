/**
 * TURN-KILLER-AUTOMATIONS b: `waitForMergedBranches` — `$0` git-only wait for branches to land on main.
 * Fake-clock cases inject `checkMerged`; the loopback case drives the real git checker against a
 * throwaway bare `origin` (ancestry landing, fresh-cut guard, merge-batch subject fallback, missing branch).
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  createGitMergeChecker,
  waitForMergedBranches,
  WaitMergedUsageError,
  type CheckMerged,
  type MergeCheck,
} from '../scripts/lib/kovo-dispatch-wait-merged.mts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

/** A freshness anchor older than every fixture commit. */
const PAST = '2000-01-01T00:00:00.000Z'

function fakeClock() {
  let t = 1_000
  const sleeps: number[] = []
  return {
    now: () => t,
    sleeps,
    sleep: async (ms: number) => {
      sleeps.push(ms)
      t += ms
    },
  }
}

const PENDING: MergeCheck = { kind: 'pending', tip: 'abc' }
const MERGED: MergeCheck = { kind: 'merged', via: 'ancestry', tip: 'abc' }

describe('waitForMergedBranches (injected checker, fake clock)', () => {
  it('(a) already-merged branch returns immediately without sleeping', async () => {
    const clock = fakeClock()
    const lines: string[] = []
    const r = await waitForMergedBranches({
      branches: 'agents/a',
      repoDir: '.',
      pollMs: 500,
      timeoutMs: 10_000,
      checkMerged: () => MERGED,
      ...clock,
      log: l => lines.push(l),
    })
    assert.deepEqual(r, { status: 'satisfied', branches: ['agents/a'], rounds: 1, elapsedMs: 0 })
    assert.deepEqual(clock.sleeps, [])
    assert.match(lines[0]!, /^WAIT_MERGED_START \{"branches":\["agents\/a"\]/)
    assert.match(lines.at(-1)!, /^WAIT_MERGED_SATISFIED /)
  })

  it('(b) branch landing on poll 3 unblocks; landed branches are not re-checked', async () => {
    const clock = fakeClock()
    const calls: Array<[string, number]> = []
    const check: CheckMerged = (branch, round) => {
      calls.push([branch, round])
      return branch === 'agents/b' && round >= 3 ? MERGED : branch === 'agents/c' ? MERGED : PENDING
    }
    const lines: string[] = []
    const r = await waitForMergedBranches({
      branches: ['agents/b', 'agents/c', 'agents/b'],
      repoDir: '.',
      pollMs: 200,
      timeoutMs: 60_000,
      checkMerged: check,
      ...clock,
      log: l => lines.push(l),
    })
    assert.equal(r.status, 'satisfied')
    assert.equal(r.rounds, 3)
    assert.deepEqual(clock.sleeps, [200, 200])
    assert.deepEqual(calls, [
      ['agents/b', 1],
      ['agents/c', 1],
      ['agents/b', 2],
      ['agents/b', 3],
    ])
    assert.equal(lines.filter(l => l.startsWith('WAIT_MERGED_BRANCH_LANDED')).length, 2)
  })

  it('(c) timeout fails closed with the pending list; last sleep is clipped to the budget', async () => {
    const clock = fakeClock()
    const lines: string[] = []
    const r = await waitForMergedBranches({
      branches: ['agents/x'],
      repoDir: '.',
      pollMs: 400,
      timeoutMs: 1_000,
      checkMerged: () => PENDING,
      ...clock,
      log: l => lines.push(l),
    })
    assert.deepEqual(r, { status: 'timeout', pending: ['agents/x'], rounds: 4, elapsedMs: 1_000 })
    assert.deepEqual(clock.sleeps, [400, 400, 200])
    assert.match(lines.at(-1)!, /^WAIT_MERGED_TIMEOUT \{"pending":\["agents\/x"\]/)
  })

  it('(d) AbortSignal aborts cleanly mid-wait with real timers', async () => {
    const ac = new AbortController()
    const lines: string[] = []
    const started = Date.now()
    setTimeout(() => ac.abort(), 30)
    const r = await waitForMergedBranches({
      branches: 'agents/slow',
      repoDir: '.',
      pollMs: 60_000,
      timeoutMs: 600_000,
      signal: ac.signal,
      checkMerged: () => PENDING,
      log: l => lines.push(l),
    })
    assert.equal(r.status, 'aborted')
    assert.deepEqual(r.status === 'aborted' && r.pending, ['agents/slow'])
    checkPerfBudget({
      file: import.meta.filename,
      name: 'wait-merged-abort',
      ms: Date.now() - started,
      budgetMs: 2_000,
    })
    assert.match(lines.at(-1)!, /^WAIT_MERGED_ABORTED /)
  })

  it('missing branch fails closed immediately; usage errors throw', async () => {
    const clock = fakeClock()
    const r = await waitForMergedBranches({
      branches: 'agents/gone',
      repoDir: '.',
      pollMs: 100,
      timeoutMs: 1_000,
      checkMerged: () => ({ kind: 'missing' }),
      ...clock,
      log: () => {},
    })
    assert.equal(r.status, 'missing')
    const base = { repoDir: '.', pollMs: 1, timeoutMs: 1, checkMerged: () => MERGED, log: () => {} }
    for (const branches of [[], '', ' x', '-x'] as const)
      await assert.rejects(waitForMergedBranches({ ...base, branches }), WaitMergedUsageError)
    await assert.rejects(
      waitForMergedBranches({ ...base, branches: 'a', pollMs: 0 }),
      WaitMergedUsageError,
    )
  })
})

describe('createGitMergeChecker (real git, loopback bare origin)', () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-wait-merged-')))
  after(() => rmSync(root, { recursive: true, force: true }))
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
  const commit = (cwd: string, file: string) => {
    writeFileSync(join(cwd, file), file)
    git(cwd, 'add', file)
    git(cwd, 'commit', '-qm', file)
  }

  it('lands via ancestry or a tip-bound landing record (never a bare subject); fresh cut stays pending', async () => {
    const origin = join(root, 'origin.git')
    const work = join(root, 'work')
    const watcher = join(root, 'watcher')
    git(root, 'init', '-q', '--bare', '-b', 'main', origin)
    git(root, 'clone', '-q', origin, work)
    git(work, 'checkout', '-qb', 'main')
    commit(work, 'base')
    git(work, 'push', '-q', 'origin', 'main')
    git(root, 'clone', '-q', origin, watcher)

    // fresh cut (no own commits) + a branch with work, both pushed but unmerged
    git(work, 'branch', 'agents/fresh')
    git(work, 'checkout', '-qb', 'agents/feat')
    commit(work, 'feat')
    git(work, 'checkout', '-qb', 'agents/squashed', 'main')
    commit(work, 'squashed')
    git(work, 'push', '-q', 'origin', 'agents/fresh', 'agents/feat', 'agents/squashed')

    const lines: string[] = []
    const records: { branch: string; sha: string }[] = []
    const landingRecords = async () => records
    const check = createGitMergeChecker({
      registeredAt: PAST,
      repoDir: watcher,
      landingRecords,
      log: l => lines.push(l),
    })
    const squashedTip = git(work, 'rev-parse', 'agents/squashed')
    assert.equal((await check('agents/fresh', 1)).kind, 'pending')
    assert.equal((await check('agents/feat', 1)).kind, 'pending')
    assert.equal((await check('agents/squashed', 1)).kind, 'pending') // witnessed off main
    assert.deepEqual(await check('agents/never-pushed', 1), { kind: 'missing' })

    // land agents/feat as a real merge commit; land agents/squashed via a merge-batch-style subject only
    git(work, 'checkout', '-q', 'main')
    commit(work, 'main-advance')
    git(work, 'merge', '-q', '--no-ff', '-m', 'Merge agents/feat (merge batch)', 'agents/feat')
    commit(work, 'squashed-content')
    git(work, 'commit', '-q', '--amend', '-m', 'Merge agents/squashed (merge batch)')
    git(work, 'push', '-q', 'origin', 'main')
    git(work, 'push', '-q', 'origin', '--delete', 'agents/squashed')

    const feat = await check('agents/feat', 2)
    assert.equal(feat.kind === 'merged' && feat.via, 'ancestry')
    // A `Merge agents/squashed (merge batch)` subject alone is no landing; a fresh checker never saw the tip.
    assert.equal((await check('agents/squashed', 2)).kind, 'pending')
    const fresh = createGitMergeChecker({
      registeredAt: PAST,
      repoDir: watcher,
      landingRecords,
      log: () => {},
    })
    assert.deepEqual(await fresh('agents/squashed', 1), { kind: 'missing' })
    records.push({ branch: 'agents/squashed', sha: squashedTip }) // the train's MERGED record for this tip
    const squashed = await check('agents/squashed', 3)
    assert.deepEqual(squashed, { kind: 'merged', via: 'landing-record', tip: squashedTip })
    assert.equal((await check('agents/fresh', 3)).kind, 'pending')

    const r = await waitForMergedBranches({
      branches: ['agents/feat'],
      repoDir: watcher,
      pollMs: 10,
      timeoutMs: 1_000,
      checkMerged: createGitMergeChecker({
        registeredAt: PAST,
        repoDir: watcher,
        landingRecords,
        log: l => lines.push(l),
      }),
      log: l => lines.push(l),
    })
    assert.equal(r.status, 'satisfied')
    assert.ok(!lines.some(l => l.startsWith('WAIT_MERGED_FETCH_FAILED')), lines.join('\n'))

    const bad = createGitMergeChecker({
      registeredAt: PAST,
      repoDir: watcher,
      remote: 'nope',
      landingRecords,
      log: l => lines.push(l),
    })
    await assert.rejects(Promise.resolve(bad('agents/feat', 1)), /main ref absent/)
    assert.match(lines.at(-1)!, /^WAIT_MERGED_FETCH_FAILED \{"remote":"nope"/)
  })
})
