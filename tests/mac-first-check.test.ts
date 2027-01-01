/**
 * A pre-queue check starts on tests-only machines, also one whose Linux worker is taken (scripts/lib/pre-enqueue-mac-first.mts).
 * The real check in a process of its own over a scripted pool (helpers/placed-check-rig.ts).
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import type { SentGateFailures } from '../scripts/lib/gate-failure-history.mts'
import { planRefusal } from '../scripts/lib/pre-enqueue-mac-first.mts'
import {
  allRan,
  kinds,
  MAC2,
  onMacs,
  rigFor as checkRig,
  TESTS,
} from './helpers/placed-check-rig.ts'
import { KERNEL_FILE, LINUX, MAC, PRIMARY, ranOn } from './helpers/tests-only-fanout-rig.ts'

/** A branch of the kernel lane: its type check and static checks stay on the worker (tests/mac-checks.test.ts has them on the machines). */
const rigFor = (
  t: TestContext,
  o: { readonly taken: boolean; readonly macs?: 0; readonly movesDate?: true },
) => checkRig(t, { ...o, change: { [KERNEL_FILE]: '// k\n' } })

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
    const waitMs = 300_000
    const rig = rigFor(t, { taken: true, movesDate: true })
    rig.env.KOVO_POST_JOB_REMOTE_WAIT_MAX_MS = String(waitMs)
    // The wait is over once every test is green; the worker stays taken.
    const { result, stderr, runs } = await rig.check({}, seen => {
      if (allRan(seen)) rig.advanceDate(waitMs)
      return false
    })
    assert.ok(result.ok && /^infra-inconclusive:unplaced /.test(result.skipped ?? ''), stderr)
    assert.ok(onMacs(runs).length > 0, stderr)
    assert.deepEqual(kinds(runs, 'checks'), [])
    assert.match(stderr, /PRE_ENQUEUE_MAC_FIRST abandoned/)
  })
})

test('no such machine at all: nothing starts early', async t => {
  const rig = rigFor(t, { taken: true, macs: 0 })
  // What starts early starts before the check waits for a worker, which the pool's journal tells.
  const journal = join(rig.dir, 'state/pool-events.jsonl')
  const waits = () => existsSync(journal) && readFileSync(journal, 'utf8').includes('"type":"wait"')
  const { result, stderr, runs } = await rig.check({}, waits)
  assert.ok(result.ok && !result.skipped, stderr)
  assert.deepEqual(kinds(runs, 'plan'), [])
  assert.deepEqual(kinds(runs, 'checks'), [PRIMARY])
  assert.equal(result.testsBeforePrimaryMs, undefined)
  assert.doesNotMatch(stderr, /MAC_FIRST|tests_before_primary_ms/)
  assert.equal(ranOn(runs, PRIMARY).length + ranOn(runs, LINUX).length, TESTS.length)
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
