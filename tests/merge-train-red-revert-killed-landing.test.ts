/**
 * The consumer dies (SIGKILL) while it lands a revert. Whatever the moment, the next wakes end where an undisturbed
 * attempt does: the reverts that reached main re-open their tickets, once, and one that did not is built and landed again.
 * Each wake that dies is a real process, over a real repo, origin, queue, lock and ledger (helpers/red-revert-consumer.ts);
 * one that ends by itself runs here, after the dead one, and has only what that left on disk.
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
import { type WakeSpec, wake as wakeHere } from './helpers/red-revert-consumer.ts'
import { OTHER, TEST_FILE, tickets, twoRedRig } from './helpers/red-revert-rig.ts'

const CONSUMER = fileURLToPath(new URL('./helpers/red-revert-consumer.ts', import.meta.url))
const ONE = { 'agents/culprit': 'landed', 'agents/breaks-other': 'REVERTED_RED' }
const NONE = { 'agents/culprit': 'landed', 'agents/breaks-other': 'landed' }
const BOTH = { 'agents/culprit': 'REVERTED_RED', 'agents/breaks-other': 'REVERTED_RED' }

/** `main`, also on origin, red by one landing or by two whose reverts only pass a gate together. */
function killRig(t: TestContext, reds: 'one' | 'two') {
  const r = twoRedRig(t, reds === 'one' ? [TEST_FILE] : [], true)
  r.stamp(r.fixHead, [OTHER])
  const { repo } = r.deps
  const { stateDir, queueFile, lockFile } = r
  let nowMs = r.clock.nowMs
  /** One consumer wake; it must die exactly when `killAt` names a moment. */
  const wake = async (
    killAt: string | null = null,
    more: Partial<WakeSpec> = {},
    env: Record<string, string> = {},
  ) => {
    nowMs += 3_600_000
    const paths = { repo, stateDir, queueFile, lockFile, green: r.deps.greenBound() ?? '' }
    const how = { tests: [TEST_FILE, OTHER], nowMs, killAt, gateWaitsFor: null, ...more }
    const spec: WakeSpec = { ...paths, ...how }
    if (killAt === null) {
      assert.deepEqual(env, {}, 'a wake in this process has its environment')
      const said: string[] = []
      await wakeHere(spec, line => void (said.push(line), r.lines.push(line)))
      return said.join('\n')
    }
    const p = spawnSync(process.execPath, [CONSUMER, JSON.stringify(spec)], {
      encoding: 'utf8',
      env: { ...process.env, ...env },
    })
    r.lines.push(...p.stdout.split('\n').filter(Boolean))
    assert.deepEqual([p.status, p.signal], [null, 'SIGKILL'], `${p.stderr}\n${r.log()}`)
    return p.stdout
  }
  const count = (prefix: string) => r.lines.filter(l => l.startsWith(prefix)).length
  const onOrigin = () =>
    [TEST_FILE, OTHER].map(f => r.git('--git-dir', r.originDir, 'show', `main:${f}`))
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
    test(`killed once the revert is ${moment} (${reds} culprit): the next wake re-opens every reverted ticket, once`, async t => {
      const r = killRig(t, reds)
      await r.wake(moment)
      assert.deepEqual(r.onOrigin(), green, 'the revert is on origin')
      await r.wake()
      assert.deepEqual(r.states(), reopened, r.log())
      const queue = readFileSync(r.queueFile, 'utf8')
      await r.wake()
      assert.equal(readFileSync(r.queueFile, 'utf8'), queue)
      assert.equal(r.count('RED_REVERT_TICKET_REOPENED'), reverts, r.log())
      assert.equal(r.count('RED_REVERT_REVERTED'), 1, r.log())
      assert.equal(existsSync(r.lockFile), false, 'main is green: the lock is cleared')
    })

  for (const moment of ['RED_REVERT_LANDING ', 'gate'])
    test(`killed before the push at "${moment.trim()}" (${reds} culprit): nothing re-opens, and the next wake lands the revert`, async t => {
      const r = killRig(t, reds)
      await r.wake(moment)
      const seen = await r.wake('RED_REVERT_START')
      assert.doesNotMatch(seen, /TICKET_REOPENED/)
      assert.deepEqual(r.states(), NONE)
      assert.equal(r.revertBranches(), '', 'the left-over branch is gone')
      await r.wake()
      assert.deepEqual(r.onOrigin(), green, r.log())
      assert.deepEqual(r.states(), reopened, r.log())
      assert.equal(existsSync(r.lockFile), false)
      assert.equal(r.count('RED_REVERT_FAIL_CLOSED'), 0, r.log())
    })
}

test('killed between the two gates of a joint revert: the first one is dropped, and both land', async t => {
  const r = killRig(t, 'two')
  await r.wake('RED_REVERT_JOINS')
  await r.wake()
  assert.deepEqual(r.onOrigin(), ['ok', 'ok'], r.log())
  assert.deepEqual(r.states(), BOTH, r.log())
})

test('the red lock is already gone when the next wake finds the landed revert', async t => {
  const r = killRig(t, 'two')
  await r.wake('pushed')
  rmSync(r.lockFile)
  await r.wake()
  assert.deepEqual(r.states(), BOTH, r.log())
})

test('killed again while a wake settles the landed revert: every ticket is still re-opened once', async t => {
  const r = killRig(t, 'two')
  await r.wake('pushed')
  await r.wake('RED_REVERT_TICKET_REOPENED') // after the first of two
  await r.wake('RED_REVERT_TICKET_REOPENED')
  await r.wake()
  assert.deepEqual(r.states(), BOTH, r.log())
  const outcomes = r.lines.filter(l => l.startsWith('RED_REVERT_TICKET_REOPENED'))
  assert.equal(outcomes.filter(l => l.endsWith('outcome=reopened')).length, 2, r.log())
})

test('killed twice before the push, and while a wake settles that: the revert still lands', async t => {
  const r = killRig(t, 'one')
  await r.wake('gate')
  await r.wake('RED_REVERT_LANDING_OBSERVED')
  await r.wake('gate')
  await r.wake()
  assert.deepEqual(r.onOrigin(), ['fixed', 'ok'], r.log())
  assert.deepEqual(r.states(), ONE, r.log())
  assert.equal(r.count('RED_REVERT_FAIL_CLOSED'), 0, r.log())
})

test('killed before the revert branch exists: the entry alone blocks nothing', async t => {
  const r = killRig(t, 'one')
  await r.wake('gate')
  const [ref = ''] = r
    .git('for-each-ref', '--format=%(refname)', 'refs/heads/agents/revert-*')
    .split('\n')
  r.git('update-ref', '-d', ref)
  await r.wake()
  assert.deepEqual(r.states(), ONE, r.log())
})

test('a gate that outlives its killed consumer is waited for, and its landing re-opens the ticket', async t => {
  const r = killRig(t, 'one')
  const go = join(r.stateDir, 'go')
  await r.wake('gate', { gateWaitsFor: go })
  assert.match(await r.wake(), /RED_REVERT_LANDING_UNREAD .*still runs/)
  const [branch = '', sha = ''] = r
    .git('for-each-ref', '--format=%(refname:short) %(objectname)', 'refs/heads/agents/revert-*')
    .split(' ')
  assert.ok(pinnedGateRuns(branch, sha), 'its branch is left alone')
  assert.equal(r.count('RED_REVERT_START'), 1, 'no second attempt beside it')
  writeFileSync(go, '')
  while (pinnedGateRuns(branch, sha)) await new Promise(done => setTimeout(done, 20))
  assert.deepEqual(r.onOrigin(), ['fixed', 'ok'], 'it landed the revert')
  await r.wake()
  assert.deepEqual(r.states(), ONE, r.log())
})

test('the revert commit is flushed to disk before the entry that names it', async t => {
  const r = killRig(t, 'one')
  const traces = join(r.stateDir, 'git-traces') // git writes one file per process there
  mkdirSync(traces)
  await r.wake('gate', {}, { GIT_TRACE2_EVENT: traces })
  const commits = readdirSync(traces)
    .map(f => readFileSync(join(traces, f), 'utf8'))
    .filter(text => text.includes('"commit-tree"'))
  assert.equal(commits.length, 1)
  assert.match(commits[0] ?? '', /"hardware-flush"/)
})

test('while the gate runs, --status names the revert that is not read yet', async t => {
  const r = killRig(t, 'two')
  await r.wake('gate')
  assert.match(
    redRevertStatusLine(readRedRevertRecord(r.stateDir)) ?? '',
    /^ {2}RED_REVERT_INTERRUPTED reason=landing_unknown .*landing_unread:agents\/breaks-other ticket=landing_unread:agents\/culprit /,
  )
})
