/**
 * A pre-queue check that waits for its Linux worker starts on tests-only machines (scripts/lib/pre-enqueue-mac-first.mts).
 * The real check in a process of its own over a scripted pool (helpers/placed-check-rig.ts).
 */
import assert from 'node:assert/strict'
import { readdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import type { SentGateFailures } from '../scripts/lib/gate-failure-history.mts'
import { readLeaseSnapshot } from '../scripts/lib/pool-leases.mjs'
import { planRefusal } from '../scripts/lib/pre-enqueue-mac-first.mts'
import { formatPlanLine } from '../scripts/lib/pre-enqueue-plan-overlap.mts'
import {
  allRan,
  BRANCH,
  kinds,
  MAC2,
  onMacs,
  rigFor as checkRig,
  TESTS,
} from './helpers/placed-check-rig.ts'
import { startForTest } from './helpers/spawn-async.ts'
import {
  KERNEL_FILE,
  LINUX,
  MAC,
  PRIMARY,
  ranOn,
  type RigRun,
} from './helpers/tests-only-fanout-rig.ts'

const planOf = (tests: readonly string[]) =>
  formatPlanLine({ plan: { tests: [...tests], selection: 'graph' }, planMs: 1 })

/** A branch of the kernel lane: its type check and static checks stay on the worker (tests/mac-checks.test.ts has them on the machines). */
const rigFor = (t: TestContext, o: { readonly taken: boolean; readonly macs?: 0 }) =>
  checkRig(t, { ...o, change: { [KERNEL_FILE]: '// k\n' } })

describe('a check whose worker is taken', { concurrency: 3 }, () => {
  test('tests start and finish on the machines; the worker then runs no test', async t => {
    const { result, stderr, before, runs } = await rigFor(t, { taken: true }).check({}, allRan)
    assert.ok(result.ok && !result.skipped, stderr)
    assert.deepEqual(kinds(before, 'checks'), [], 'no worker yet')
    assert.equal(kinds(before, 'plan').length, 1)
    assert.deepEqual([...onMacs(before)].sort(), [...TESTS].sort())
    assert.deepEqual(kinds(runs, 'checks'), [PRIMARY])
    assert.deepEqual(ranOn(runs, PRIMARY), [], 'nothing was left for the worker')
    assert.deepEqual([...(result.ran ?? [])].sort(), [...TESTS].sort())
    assert.ok((result.testsBeforePrimaryMs ?? 0) > 0)
    assert.match(stderr, /place_wait_ms=[1-9]\d* .* tests_before_primary_ms=[1-9]\d*/)
    assert.match(stderr, /POST_JOB_PLACEMENT_WAIT job=work kind=pre-enqueue-check/)
  })

  test('a file that fails or skips cases on a machine is open until the worker ran it', async t => {
    const macs = { fail: ['tests/f1.test.ts'], skip: ['tests/f2.test.ts'] }
    const script = { [MAC]: macs, [MAC2]: macs }
    const { result, stderr, runs } = await rigFor(t, { taken: true }).check(script, allRan)
    assert.ok(result.ok && !result.skipped, stderr)
    assert.deepEqual(ranOn(runs, PRIMARY).sort(), ['tests/f1.test.ts', 'tests/f2.test.ts'])
  })

  test('a file that fails on the worker too fails the branch, with the output of the worker', async t => {
    const bad = { fail: ['tests/f1.test.ts'] }
    const script = { [PRIMARY]: bad, [MAC]: bad, [MAC2]: bad } as const
    const { result, stderr } = await rigFor(t, { taken: true }).check(script, allRan)
    assert.ok(!result.ok, stderr)
    assert.deepEqual(result.failedFiles, ['tests/f1.test.ts'])
    assert.equal(result.detail, `boom on ${PRIMARY}`)
  })

  test('a red type check after green tests fails the branch', async t => {
    const script = { [PRIMARY]: { checks: 'fail' } } as const
    const { result, stderr } = await rigFor(t, { taken: true }).check(script, allRan)
    assert.ok(!result.ok, stderr)
    assert.equal(result.reason, 'tsc')
  })

  test('no worker within the wait: inconclusive, whatever the machines proved', async t => {
    const rig = rigFor(t, { taken: true })
    rig.env.KOVO_POST_JOB_REMOTE_WAIT_MAX_MS = '12000'
    const { result, stderr, runs } = await rig.check({})
    assert.ok(result.ok && /^infra-inconclusive:unplaced /.test(result.skipped ?? ''), stderr)
    assert.ok(onMacs(runs).length > 0, stderr)
    assert.deepEqual(kinds(runs, 'checks'), [])
    assert.match(stderr, /PRE_ENQUEUE_MAC_FIRST abandoned/)
  })

  test('the worker joins a running queue, and a file no such machine may run waits for it', async t => {
    const rig = rigFor(t, { taken: true })
    const only = 'tests/f3.test.ts'
    const blob = rig.git('rev-parse', `${BRANCH}:${only}`)
    // The record of an earlier check: this content skipped cases on such a machine.
    const state = join(rig.dir, 'state')
    writeFileSync(
      join(state, 'tests-only-second-runs.jsonl'),
      `${JSON.stringify({ file: only, blob })}\n`,
    )
    const hold = { holdFor: `${PRIMARY}:stream` }
    const script = { [MAC]: hold, [MAC2]: hold }
    const started = (runs: readonly RigRun[]) => kinds(runs, 'stream').length > 0
    const { result, stderr, runs } = await rig.check(script, started)
    assert.ok(result.ok && !result.skipped, stderr)
    const worker = ranOn(runs, PRIMARY)
    assert.ok(worker.includes(only) && worker.length > 1, `the worker pulled tests too: ${worker}`)
    assert.ok(onMacs(runs).length > 0 && !onMacs(runs).includes(only))
    assert.match(stderr, /PRE_ENQUEUE_PRIMARY_JOIN/)
  })

  test('a file only the plan of the worker names runs there, and the pass covers it', async t => {
    const all = [...TESTS, 'tests/more.test.ts']
    const script = { [PRIMARY]: { plan: planOf(all) } }
    const { result, stderr, runs } = await rigFor(t, { taken: true }).check(script, allRan)
    assert.ok(result.ok && !result.skipped, stderr)
    assert.deepEqual(ranOn(runs, PRIMARY), ['tests/more.test.ts'])
    assert.deepEqual([...(result.ran ?? [])].sort(), all.sort())
    assert.match(stderr, /PRE_ENQUEUE_PLAN_MISSED files=1/)
  })

  test('a machine that dies over the plan is passed over: another one plans', async t => {
    const rig = rigFor(t, { taken: true })
    const dying = { [MAC]: { plan: '' } }
    const { result, stderr, runs } = await rig.check({ ...dying }, allRan)
    assert.ok(result.ok && !result.skipped, stderr)
    assert.equal(kinds(runs, 'plan').at(-1), MAC2)
  })

  test('the worker comes before the plan: it plans itself, and the machines join as peers', async t => {
    const slow = { holdPlanFor: `${PRIMARY}:checks` }
    const script = { [MAC]: slow, [MAC2]: slow }
    const planning = (runs: readonly RigRun[]) => kinds(runs, 'plan').length > 0
    const { result, stderr, runs } = await rigFor(t, { taken: true }).check(script, planning)
    assert.ok(result.ok && !result.skipped, stderr)
    assert.equal(kinds(runs, 'plan').length, 1)
    assert.deepEqual(kinds(runs, 'checks'), [PRIMARY], 'plan and checks in one run')
    assert.equal(result.testsBeforePrimaryMs, 0)
  })

  test('the coordinator dies: what it started ends and gives its leases back', async t => {
    const rig = rigFor(t, { taken: true })
    const hold = { holdFor: `${PRIMARY}:stream` }
    writeFileSync(rig.scriptPath, JSON.stringify({ [MAC]: hold, [MAC2]: hold }))
    writeFileSync(rig.runsLog, '')
    const args = ['--input-type=module', '-e', rig.program]
    const { child, output } = startForTest(t, process.execPath, args, {
      cwd: rig.local,
      env: rig.env,
    })
    const held = () =>
      readLeaseSnapshot({ env: rig.env }).leases.filter(l => l.jobKind !== 'generic')
    while (kinds(rig.runs(), 'stream').length === 0) {
      assert.equal(child.exitCode, null, output())
      await delay(50)
    }
    assert.ok(held().length > 0)
    child.kill('SIGKILL')
    // The ledger still counts the leases of a live owner: they go when that process ends its work.
    while (held().length > 0) await delay(50)
    const left = () => readdirSync(join(rig.dir, 'tmp')).filter(f => f.includes('mac-first'))
    while (left().length > 0) await delay(50)
  })

  test('no machine gives a usable plan: the worker plans, as without them', async t => {
    // One names a file that is not there, the other one leaves out a changed test.
    const wrong = {
      [MAC]: { plan: planOf([...TESTS, 'tests/none.test.ts']) },
      [MAC2]: { plan: planOf(TESTS.slice(1)) },
    }
    const refusedTwice = (runs: readonly RigRun[]) =>
      runs.filter(r => r.kind === 'plan' && r.phase === 'end').length === 2
    const rig = rigFor(t, { taken: true })
    const { result, stderr, runs } = await rig.check({ ...wrong }, refusedTwice)
    assert.ok(result.ok && !result.skipped, stderr)
    assert.match(stderr, /PLAN_REFUSED node=rig-mac .*no tests\/none\.test\.ts/)
    assert.deepEqual([...(result.ran ?? [])].sort(), [...TESTS].sort())
    assert.deepEqual(kinds(runs, 'checks'), [PRIMARY], 'plan and checks in one run')
  })
})

test('a worker that is free at once, or no such machine at all: nothing starts early', async t => {
  await Promise.all(
    [{ taken: false } as const, { taken: true, macs: 0 } as const].map(async o => {
      const rig = rigFor(t, o)
      const at = Date.now() + 1500
      const { result, stderr, runs } = await rig.check(
        {},
        o.taken ? () => Date.now() > at : undefined,
      )
      assert.ok(result.ok && !result.skipped, stderr)
      assert.deepEqual(kinds(runs, 'plan'), [])
      assert.deepEqual(kinds(runs, 'checks'), [PRIMARY])
      assert.equal(result.testsBeforePrimaryMs, undefined)
      assert.doesNotMatch(stderr, /MAC_FIRST|tests_before_primary_ms/)
      const files = ranOn(runs, PRIMARY).length + ranOn(runs, LINUX).length + onMacs(runs).length
      assert.equal(files, TESTS.length)
    }),
  )
})

test('planRefusal: what a selection can never be', t => {
  const rig = rigFor(t, { taken: false })
  const tip = rig.tip()
  const none = { overlap: [], recent: [], recentOnce: [], unreadable: 0 }
  const gateFailures: SentGateFailures = { kind: 'sent', ...none }
  const req = { repo: rig.local, main: rig.main, tip, merged: tip, gateFailures }
  const why = (tests: readonly string[], over: Partial<typeof req> = {}) =>
    planRefusal({ ...req, ...over }, { tests: [...tests], selection: 'graph' }, {})
  assert.equal(why(TESTS), null)
  assert.match(why([...TESTS, TESTS[0]!]) ?? '', /twice/)
  assert.match(why(TESTS.slice(0, 3)) ?? '', /no fan-out/)
  assert.match(why([...TESTS, 'tests/none.test.ts']) ?? '', /has no tests\/none/)
  assert.match(why([...TESTS.slice(1), 'tests/x/../f0.test.ts']) ?? '', /no fan-out/)
  // A later commit changes one more test: the plan has to hold that one and a recorded failure, no other.
  const overlap = { ...gateFailures, overlap: [TESTS[0]!] }
  rig.change({ 'tests/extra.test.ts': '// extra\n' })
  const later = { main: tip, tip: rig.tip(), merged: rig.tip() }
  const without = [...TESTS.slice(1), 'tests/extra.test.ts']
  assert.equal(why(without, later), null)
  assert.match(why(without, { ...later, gateFailures: overlap }) ?? '', /leaves out tests\/f0/)
  assert.match(why(TESTS, later) ?? '', /leaves out tests\/extra/)
})
