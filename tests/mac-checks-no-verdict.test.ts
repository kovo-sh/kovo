/**
 * A checks step on a tests-only machine that gives no verdict, and the branches whose step no such machine gets
 * (scripts/lib/pre-enqueue-mac-checks.mts). The real check as in tests/mac-checks.test.ts.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { MAC_WAIT_MS } from '../scripts/lib/pre-enqueue-mac-wait.mts'
import { allRan, kinds, MAC2, onMacs, rigFor, TESTS } from './helpers/placed-check-rig.ts'
import {
  KERNEL_FILE,
  MAC,
  PRIMARY,
  ranOn,
  type ChecksAnswer,
  type RigRun,
} from './helpers/tests-only-fanout-rig.ts'

const MACS = [MAC, MAC2]
const atWorker = (runs: readonly RigRun[]) => runs.filter(r => r.node === PRIMARY)
const checksOnMachines = (runs: readonly RigRun[], n: number) =>
  kinds(runs, 'checks').filter(node => MACS.includes(node)).length === n

describe('the checks step while no worker is free', { concurrency: 3 }, () => {
  test('the machine dies during the step: another one runs it', async t => {
    const script = { checksInTurn: ['die', 'pass'] } as const
    const { result, stderr, runs } = await rigFor(t, { taken: true }).check(script)
    assert.ok(result.ok && !result.skipped, stderr)
    assert.deepEqual([...kinds(runs, 'checks')].sort(), [...MACS].sort())
    assert.deepEqual(atWorker(runs), [])
  })

  for (const pair of [
    ['twice', 'forged'],
    ['skipped', 'vague'],
  ] satisfies ChecksAnswer[][])
    test(`${pair.join(' and ')}: no verdict, the worker runs the step`, async t => {
      const free = (runs: readonly RigRun[]) => checksOnMachines(runs, 2)
      const { result, stderr, runs } = await rigFor(t, { taken: true }).check(
        { checksInTurn: pair },
        free,
      )
      assert.ok(result.ok && !result.skipped, stderr)
      assert.deepEqual(kinds(runs, 'checks').slice(2), [PRIMARY])
      assert.equal(stderr.match(/CHECKS_FIRST node=\S+ verdict=none/g)?.length, 2, stderr)
      assert.equal(result.checksNodeOs, 'linux')
    })

  test('a branch of the kernel lane: the step waits for the worker', async t => {
    const change = { [KERNEL_FILE]: '// k\n' }
    const rig = rigFor(t, { taken: true, change })
    const { result, stderr, runs } = await rig.check({ checksInTurn: ['pass', 'pass'] }, allRan)
    assert.ok(result.ok && !result.skipped, stderr)
    assert.deepEqual(kinds(runs, 'checks'), [PRIMARY])
    assert.match(stderr, /PRE_ENQUEUE_CHECKS_LINUX_ONLY reason=kernel lane/)
    assert.equal(result.checksNodeOs, 'linux')
  })

  test('no machine takes the plan in time while one has the step: the worker plans, and checks nothing', async t => {
    const script = {
      checksInTurn: ['pass'],
      [MAC]: { holdChecksFor: `${PRIMARY}:plan` },
    } as const
    const rig = rigFor(t, { taken: true, probes: { [MAC2]: null } })
    const free = (runs: readonly RigRun[]) => {
      if (!checksOnMachines(runs, 1)) return false
      rig.advance(MAC_WAIT_MS)
      return true
    }
    const { result, stderr, runs } = await rig.check(script, free)
    assert.ok(result.ok && !result.skipped, stderr)
    assert.ok(checksOnMachines(runs, 1) && kinds(runs, 'checks').length === 1)
    assert.deepEqual(kinds(runs, 'plan'), [PRIMARY])
    assert.equal(result.checksNodeOs, 'darwin')
    assert.equal(ranOn(runs, PRIMARY).length + onMacs(runs).length, TESTS.length)
  })
})
