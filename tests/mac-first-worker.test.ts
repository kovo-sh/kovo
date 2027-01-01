/**
 * When the Linux worker of a pre-queue check comes while tests-only machines already work on it, or never comes
 * (scripts/lib/pre-enqueue-mac-first.mts). The real check as in tests/mac-first-check.test.ts.
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { MAC_WAIT_MS } from '../scripts/lib/pre-enqueue-mac-wait.mts'
import {
  allRan,
  BRANCH,
  kinds,
  MAC2,
  onMacs,
  rigFor as checkRig,
  TESTS,
} from './helpers/placed-check-rig.ts'
import {
  KERNEL_FILE,
  LINUX,
  MAC,
  PRIMARY,
  ranOn,
  type RigRun,
} from './helpers/tests-only-fanout-rig.ts'

/** A branch of the kernel lane: its type check and static checks stay on the worker (tests/mac-checks.test.ts has them on the machines). */
const rigFor = (
  t: TestContext,
  o: { readonly taken: boolean; readonly macs?: 0; readonly movesDate?: true },
) => checkRig(t, { ...o, change: { [KERNEL_FILE]: '// k\n' } })

describe('a check whose worker is taken', { concurrency: 3 }, () => {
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
    const started = (runs: readonly RigRun[]) => {
      if (kinds(runs, 'stream').length === 0) return false
      rig.advance(MAC_WAIT_MS)
      return true
    }
    const { result, stderr, runs } = await rig.check(script, started)
    assert.ok(result.ok && !result.skipped, stderr)
    const worker = ranOn(runs, PRIMARY)
    assert.ok(worker.includes(only) && worker.length > 1, `the worker pulled tests too: ${worker}`)
    assert.ok(onMacs(runs).length > 0 && !onMacs(runs).includes(only))
    assert.match(stderr, /PRE_ENQUEUE_PRIMARY_JOIN/)
  })

  test('the worker comes before the plan of a machine: it runs the checks, and that plan is used', async t => {
    const slow = { holdPlanFor: `${PRIMARY}:checks` }
    const script = { [MAC]: slow, [MAC2]: slow }
    const planning = (runs: readonly RigRun[]) => kinds(runs, 'plan').length > 0
    const { result, stderr, runs } = await rigFor(t, { taken: true }).check(script, planning)
    assert.ok(result.ok && !result.skipped, stderr)
    assert.equal(kinds(runs, 'plan').length, 1)
    assert.deepEqual(kinds(runs, 'checks'), [PRIMARY], 'plan and checks in one run')
    assert.equal(result.testsBeforePrimaryMs, 0)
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
