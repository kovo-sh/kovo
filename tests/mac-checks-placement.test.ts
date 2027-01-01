/**
 * Which machine gets the checks step of a pre-queue check, and what the others do meanwhile
 * (scripts/lib/pre-enqueue-mac-checks.mts). The real check as in tests/mac-checks.test.ts.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { MAC_WAIT_MS } from '../scripts/lib/pre-enqueue-mac-wait.mts'
import { allRan, kinds, MAC2, onMacs, rigFor, TESTS } from './helpers/placed-check-rig.ts'
import { KERNEL_FILE, MAC, PRIMARY, ranOn, type RigRun } from './helpers/tests-only-fanout-rig.ts'

const MACS = [MAC, MAC2]
const atWorker = (runs: readonly RigRun[]) => runs.filter(r => r.node === PRIMARY)
const checksOnMachines = (runs: readonly RigRun[], n: number) =>
  kinds(runs, 'checks').filter(node => MACS.includes(node)).length === n
const ended = (runs: readonly RigRun[], kind: RigRun['kind']) =>
  runs.filter(r => r.kind === kind && r.phase === 'end').length

describe('the checks step while no worker is free', { concurrency: 3 }, () => {
  test('a machine that gave its answer runs tests while the step waits for one that is offline', async t => {
    // The step ends once the other machine has a shard; that shard goes on only once this machine has one too.
    const after = (other: string) => ({
      holdChecksFor: `${other}:stream`,
      holdFor: `${other}:stream`,
    })
    const script = { checksInTurn: ['lose'], [MAC]: after(MAC2), [MAC2]: after(MAC) } as const
    const rig = rigFor(t, { taken: true, offline: 'rig-mac-3' })
    const { result, stderr, before } = await rig.check(script, allRan)
    assert.ok(result.ok && !result.skipped, stderr)
    assert.deepEqual([...kinds(before, 'stream')].sort(), [...MACS].sort())
    assert.equal(ended(before, 'stream'), 2, 'the first shard did not wait in vain')
    assert.equal(result.checksNodeOs, 'linux')
  })

  test('gateDisabled is for merge gates: such a machine takes the step', async t => {
    const rig = rigFor(t, { taken: true })
    const pool = JSON.parse(rig.env.KOVO_COMPUTE_POOL ?? '') as { nodes: { testsOnly?: true }[] }
    const nodes = pool.nodes.map(n => (n.testsOnly ? { ...n, gateDisabled: true } : n))
    rig.env.KOVO_COMPUTE_POOL = JSON.stringify({ nodes })
    const { result, stderr, runs } = await rig.check({ checksInTurn: ['pass'] })
    assert.ok(result.ok && !result.skipped, stderr)
    assert.deepEqual(atWorker(runs), [])
    assert.equal(result.checksNodeOs, 'darwin')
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
