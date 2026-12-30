/**
 * The consumer dies (SIGKILL) while it lands a revert. Whatever the moment, the next wakes end where an undisturbed
 * attempt does: the reverts that reached main re-open their tickets, once, and one that did not is built and landed again.
 * Each wake is a real process over a real repo, origin, queue, lock and ledger (helpers/red-revert-consumer.ts).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { type TestContext, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { pinnedGateRuns } from '../scripts/lib/merge-train-red-revert-landing.mts'
import {
  readRedRevertRecord,
  redRevertStatusLine,
} from '../scripts/lib/merge-train-red-revert-record.mts'
import type { WakeSpec } from './helpers/red-revert-consumer.ts'
import { OTHER, TEST_FILE, tickets, twoRedRig } from './helpers/red-revert-rig.ts'

const CONSUMER = fileURLToPath(new URL('./helpers/red-revert-consumer.ts', import.meta.url))
const ONE = { 'agents/culprit': 'landed', 'agents/breaks-other': 'REVERTED_RED' }
const NONE = { 'agents/culprit': 'landed', 'agents/breaks-other': 'landed' }
const BOTH = { 'agents/culprit': 'REVERTED_RED', 'agents/breaks-other': 'REVERTED_RED' }

/** `main`, also on origin, red by one landing or by two whose reverts only pass a gate together. */
function killRig(t: TestContext, reds: 'one' | 'two') {
  const r = twoRedRig(t, reds === 'one' ? [TEST_FILE] : [])
  r.stamp(r.fixHead, [OTHER])
  const { repo } = r.deps
  const origin = join(repo, '..', 'origin.git')
  r.git('init', '-q', '--bare', '-b', 'main', origin)
  r.git('remote', 'add', 'origin', origin)
  r.git('push', '-q', 'origin', 'main')
  const { stateDir, queueFile, lockFile } = r
  let nowMs = r.clock.nowMs
  /** One consumer wake; it must die exactly when `killAt` names a moment. */
  const wake = (
    killAt: string | null = null,
    more: Partial<WakeSpec> = {},
    env: Record<string, string> = {},
  ) => {
    nowMs += 3_600_000
    const paths = { repo, stateDir, queueFile, lockFile, green: r.deps.greenBound() ?? '' }
    const how = { tests: [TEST_FILE, OTHER], nowMs, killAt, gateWaitsFor: null, ...more }
    const spec: WakeSpec = { ...paths, ...how }
    const p = spawnSync(process.execPath, [CONSUMER, JSON.stringify(spec)], {
      encoding: 'utf8',
      env: { ...process.env, ...env },
    })
    r.lines.push(...p.stdout.split('\n').filter(Boolean))
    const ended = killAt === null ? [0, null] : [null, 'SIGKILL']
    assert.deepEqual([p.status, p.signal], ended, `${p.stderr}\n${r.log()}`)
    return p.stdout
  }
  const count = (prefix: string) => r.lines.filter(l => l.startsWith(prefix)).length
  const onOrigin = () =>
    [TEST_FILE, OTHER].map(f => r.git('--git-dir', origin, 'show', `main:${f}`))
  const states = () => {
    const { 'agents/fix-forward': fix, ...rest } = tickets(r)
    assert.equal(fix, 'landed')
    return rest
  }
  const revertBranches = () => r.git('for-each-ref', 'refs/heads/agents/revert-*')
  return { ...r, wake, count, onOrigin, states, revertBranches }
}

const CASES = [
  { reds: 'one', reopened: ONE, green: ['fixed', 'ok'], reverts: 1 },
  { reds: 'two', reopened: BOTH, green: ['ok', 'ok'], reverts: 2 },
] as const

for (const { reds, reopened, green, reverts } of CASES) {
  for (const moment of ['pushed', 'landed'])
    test(`killed once the revert is ${moment} (${reds} culprit): the next wake re-opens every reverted ticket, once`, t => {
      const r = killRig(t, reds)
      r.wake(moment)
      assert.deepEqual(r.onOrigin(), green, 'the revert is on origin')
      r.wake()
      assert.deepEqual(r.states(), reopened, r.log())
      const queue = readFileSync(r.queueFile, 'utf8')
      r.wake()
      assert.equal(readFileSync(r.queueFile, 'utf8'), queue)
      assert.equal(r.count('RED_REVERT_TICKET_REOPENED'), reverts, r.log())
      assert.equal(r.count('RED_REVERT_REVERTED'), 1, r.log())
      assert.equal(existsSync(r.lockFile), false, 'main is green: the lock is cleared')
    })

  for (const moment of ['RED_REVERT_LANDING ', 'gate'])
    test(`killed before the push at "${moment.trim()}" (${reds} culprit): nothing re-opens, and the next wake lands the revert`, t => {
      const r = killRig(t, reds)
      r.wake(moment)
      const seen = r.wake('RED_REVERT_START')
      assert.doesNotMatch(seen, /TICKET_REOPENED/)
      assert.deepEqual(r.states(), NONE)
      assert.equal(r.revertBranches(), '', 'the left-over branch is gone')
      r.wake()
      assert.deepEqual(r.onOrigin(), green, r.log())
      assert.deepEqual(r.states(), reopened, r.log())
      assert.equal(existsSync(r.lockFile), false)
      assert.equal(r.count('RED_REVERT_FAIL_CLOSED'), 0, r.log())
    })
}

test('killed between the two gates of a joint revert: the first one is dropped, and both land', t => {
  const r = killRig(t, 'two')
  r.wake('RED_REVERT_JOINS')
  r.wake()
  assert.deepEqual(r.onOrigin(), ['ok', 'ok'], r.log())
  assert.deepEqual(r.states(), BOTH, r.log())
})

test('the red lock is already gone when the next wake finds the landed revert', t => {
  const r = killRig(t, 'two')
  r.wake('pushed')
  rmSync(r.lockFile)
  r.wake()
  assert.deepEqual(r.states(), BOTH, r.log())
})

test('killed again while a wake settles the landed revert: every ticket is still re-opened once', t => {
  const r = killRig(t, 'two')
  r.wake('pushed')
  r.wake('RED_REVERT_TICKET_REOPENED') // after the first of two
  r.wake('RED_REVERT_TICKET_REOPENED')
  r.wake()
  assert.deepEqual(r.states(), BOTH, r.log())
  const outcomes = r.lines.filter(l => l.startsWith('RED_REVERT_TICKET_REOPENED'))
  assert.equal(outcomes.filter(l => l.endsWith('outcome=reopened')).length, 2, r.log())
})

test('killed twice before the push, and while a wake settles that: the revert still lands', t => {
  const r = killRig(t, 'one')
  r.wake('gate')
  r.wake('RED_REVERT_LANDING_OBSERVED')
  r.wake('gate')
  r.wake()
  assert.deepEqual(r.onOrigin(), ['fixed', 'ok'], r.log())
  assert.deepEqual(r.states(), ONE, r.log())
  assert.equal(r.count('RED_REVERT_FAIL_CLOSED'), 0, r.log())
})

test('killed before the revert branch exists: the entry alone blocks nothing', t => {
  const r = killRig(t, 'one')
  r.wake('gate')
  const [ref = ''] = r
    .git('for-each-ref', '--format=%(refname)', 'refs/heads/agents/revert-*')
    .split('\n')
  r.git('update-ref', '-d', ref)
  r.wake()
  assert.deepEqual(r.states(), ONE, r.log())
})

test('a gate that outlives its killed consumer is waited for, and its landing re-opens the ticket', async t => {
  const r = killRig(t, 'one')
  const go = join(r.stateDir, 'go')
  r.wake('gate', { gateWaitsFor: go })
  assert.match(r.wake(), /RED_REVERT_LANDING_UNREAD .*still runs/)
  const [branch = '', sha = ''] = r
    .git('for-each-ref', '--format=%(refname:short) %(objectname)', 'refs/heads/agents/revert-*')
    .split(' ')
  assert.ok(pinnedGateRuns(branch, sha), 'its branch is left alone')
  assert.equal(r.count('RED_REVERT_START'), 1, 'no second attempt beside it')
  writeFileSync(go, '')
  while (pinnedGateRuns(branch, sha)) await new Promise(done => setTimeout(done, 20))
  assert.deepEqual(r.onOrigin(), ['fixed', 'ok'], 'it landed the revert')
  r.wake()
  assert.deepEqual(r.states(), ONE, r.log())
})

test('the revert commit is flushed to disk before the entry that names it', t => {
  const r = killRig(t, 'one')
  const traces = join(r.stateDir, 'git-traces') // git writes one file per process there
  mkdirSync(traces)
  r.wake('gate', {}, { GIT_TRACE2_EVENT: traces })
  const commits = readdirSync(traces)
    .map(f => readFileSync(join(traces, f), 'utf8'))
    .filter(text => text.includes('"commit-tree"'))
  assert.equal(commits.length, 1)
  assert.match(commits[0] ?? '', /"hardware-flush"/)
})

test('while the gate runs, --status names the revert that is not read yet', t => {
  const r = killRig(t, 'two')
  r.wake('gate')
  assert.match(
    redRevertStatusLine(readRedRevertRecord(r.stateDir)) ?? '',
    /^ {2}RED_REVERT_INTERRUPTED reason=landing_unknown .*landing_unread:agents\/breaks-other ticket=landing_unread:agents\/culprit /,
  )
})
