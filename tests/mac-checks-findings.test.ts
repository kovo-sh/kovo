/**
 * What becomes of a finding of the type check or a static check on a tests-only machine: a second run decides
 * (scripts/lib/pre-enqueue-mac-checks.mts). The real check as in tests/mac-checks.test.ts.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { kinds, MAC2, rigFor } from './helpers/placed-check-rig.ts'
import { MAC, PRIMARY, type RigRun } from './helpers/tests-only-fanout-rig.ts'

const MACS = [MAC, MAC2]
const atWorker = (runs: readonly RigRun[]) => runs.filter(r => r.node === PRIMARY)
const checksOnMachines = (runs: readonly RigRun[], n: number) =>
  kinds(runs, 'checks').filter(node => MACS.includes(node)).length === n

describe('the checks step while no worker is free', { concurrency: 3 }, () => {
  for (const [answer, reason, file] of [
    ['tsc', 'tsc', 'tests/f1.test.ts'],
    ['static', 'static', 'tests/f2.test.ts'],
  ] as const)
    test(`${answer}: the same finding on a second machine fails the branch without a worker`, async t => {
      const script = { checksInTurn: [answer, answer] }
      const { result, stderr, runs } = await rigFor(t, { taken: true }).check(script)
      assert.ok(!result.ok, stderr)
      assert.equal(result.reason, reason)
      assert.deepEqual(result.failedFiles, [file])
      assert.ok(result.detail.includes(file), result.detail)
      assert.doesNotMatch(result.detail, /MARK_ER/, 'no marker of a machine is relayed')
      assert.deepEqual([...kinds(runs, 'checks')].sort(), [...MACS].sort())
      assert.deepEqual(atWorker(runs), [])
      assert.equal(result.checksNodeOs, 'darwin')
      assert.match(stderr, /PRE_ENQUEUE_FAIL job=work .*checks_node_os=darwin/)
    })

  for (const second of ['pass', 'static', 'lose'] as const)
    test(`a type error the second machine answers with ${second}: the worker decides`, async t => {
      const script = { checksInTurn: ['tsc', second] } as const
      const free = (runs: readonly RigRun[]) => checksOnMachines(runs, 2)
      const { result, stderr, runs } = await rigFor(t, { taken: true }).check(script, free)
      assert.ok(result.ok && !result.skipped, stderr)
      assert.equal(kinds(runs, 'checks').at(-1), PRIMARY)
      assert.equal(result.checksNodeOs, 'linux')
    })

  test('a type error on a machine, and the worker is the second one: its own verdict counts', async t => {
    const rig = rigFor(t, { taken: true })
    const script = { checksInTurn: ['tsc'], [PRIMARY]: { checks: 'fail' } } as const
    const free = (runs: readonly RigRun[]) => checksOnMachines(runs, 2)
    const { result, stderr } = await rig.check(script, free)
    assert.ok(!result.ok, stderr)
    assert.equal(result.reason, 'tsc')
    assert.equal(result.checksNodeOs, 'linux')
  })
})
