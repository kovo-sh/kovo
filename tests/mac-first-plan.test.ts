/**
 * Who plans a pre-queue check that starts on tests-only machines, and what becomes of its work when the coordinator dies
 * (scripts/lib/pre-enqueue-mac-first.mts). The real check as in tests/mac-first-check.test.ts.
 */
import assert from 'node:assert/strict'
import { readdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { readLeaseSnapshot } from '../scripts/lib/pool-leases.mjs'
import { formatPlanLine } from '../scripts/lib/pre-enqueue-plan-overlap.mts'
import { allRan, kinds, MAC2, rigFor as checkRig, TESTS } from './helpers/placed-check-rig.ts'
import { startForTest } from './helpers/spawn-async.ts'
import { KERNEL_FILE, MAC, PRIMARY, ranOn, type RigRun } from './helpers/tests-only-fanout-rig.ts'

const planOf = (tests: readonly string[]) =>
  formatPlanLine({ plan: { tests: [...tests], selection: 'graph' }, planMs: 1 })

/** A branch of the kernel lane: its type check and static checks stay on the worker (tests/mac-checks.test.ts has them on the machines). */
const rigFor = (
  t: TestContext,
  o: { readonly taken: boolean; readonly macs?: 0; readonly movesDate?: true },
) => checkRig(t, { ...o, change: { [KERNEL_FILE]: '// k\n' } })

describe('a check whose worker is taken', { concurrency: 3 }, () => {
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
