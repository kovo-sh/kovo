/**
 * Two tests-only machines whose checks steps do not agree, or give no verdict: the worker decides
 * (scripts/lib/pre-enqueue-mac-checks.mts). The real check as in tests/mac-checks.test.ts.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { kinds, MAC2, rigFor } from './helpers/placed-check-rig.ts'
import { MAC, PRIMARY, type ChecksAnswer, type RigRun } from './helpers/tests-only-fanout-rig.ts'

const MACS = [MAC, MAC2]
const checksOnMachines = (runs: readonly RigRun[], n: number) =>
  kinds(runs, 'checks').filter(node => MACS.includes(node)).length === n

describe('the checks step while no worker is free', { concurrency: 3 }, () => {
  for (const second of ['pass', 'static', 'lose'] as const)
    test(`a type error the second machine answers with ${second}: the worker decides`, async t => {
      const script = { checksInTurn: ['tsc', second] } as const
      const free = (runs: readonly RigRun[]) => checksOnMachines(runs, 2)
      const { result, stderr, runs } = await rigFor(t, { taken: true }).check(script, free)
      assert.ok(result.ok && !result.skipped, stderr)
      assert.equal(kinds(runs, 'checks').at(-1), PRIMARY)
      assert.equal(result.checksNodeOs, 'linux')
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
})
