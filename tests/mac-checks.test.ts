/**
 * The type check and static checks of a waiting pre-queue check run on tests-only machines
 * (scripts/lib/pre-enqueue-mac-checks.mts). The real check in a process of its own over a scripted pool
 * (helpers/placed-check-rig.ts); `checksInTurn` is what the first, second, ... such step of a check answers.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  linuxOnlyReason,
  redEvidence,
  settledWithoutWorker,
  trackedFiles,
} from '../scripts/lib/pre-enqueue-mac-checks.mts'
import type { MacFirst } from '../scripts/lib/pre-enqueue-mac-first.mts'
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
const OPEN = 'tests/f1.test.ts'
const atWorker = (runs: readonly RigRun[]) => runs.filter(r => r.node === PRIMARY)
const checksOnMachines = (runs: readonly RigRun[], n: number) =>
  kinds(runs, 'checks').filter(node => MACS.includes(node)).length === n
/** The most runs that `node` had at one time. */
const mostAtOnce = (runs: readonly RigRun[], node: string) => {
  let now = 0
  return Math.max(
    0,
    ...runs.filter(r => r.node === node).map(r => (now += r.phase === 'start' ? 1 : -1)),
  )
}
const ended = (runs: readonly RigRun[], kind: RigRun['kind']) =>
  runs.filter(r => r.kind === kind && r.phase === 'end').length

describe('the checks step while no worker is free', { concurrency: 3 }, () => {
  test('all green on the machines: the check passes without a worker, and its wait ends', async t => {
    const script = { checksInTurn: ['pass'] } as const
    const { result, stderr, runs } = await rigFor(t, { taken: true }).check(script)
    assert.ok(result.ok && !result.skipped, stderr)
    assert.deepEqual(atWorker(runs), [])
    assert.equal(kinds(runs, 'checks').length, 1)
    assert.deepEqual([...onMacs(runs)].sort(), [...TESTS].sort())
    assert.deepEqual([...(result.ran ?? [])].sort(), [...TESTS].sort())
    assert.equal(result.tsc, 'ok')
    assert.equal(result.checksNodeOs, 'darwin')
    assert.equal(result.phasesMs?.tsc, 7)
    assert.match(stderr, /PRE_ENQUEUE_CHECK job=work ok=1 .* checks_node_os=darwin/)
    assert.match(stderr, /host=none reason=unplaced \(settled_without_node\)/)
  })

  test('one open file: the worker runs that file and nothing else', async t => {
    const macs = { fail: [OPEN] }
    const script = { checksInTurn: ['pass'], [MAC]: macs, [MAC2]: macs } as const
    const free = (runs: readonly RigRun[]) => allRan(runs) && ended(runs, 'checks') === 1
    const { result, stderr, runs } = await rigFor(t, { taken: true }).check(script, free)
    assert.ok(result.ok && !result.skipped, stderr)
    assert.deepEqual(
      atWorker(runs).map(r => [r.kind, r.phase, ...r.files]),
      [
        ['retry', 'start', OPEN],
        ['retry', 'end', OPEN],
      ],
    )
    assert.equal(result.checksNodeOs, 'darwin')
  })

  test('one machine whose memory takes one lease: the step and a test shard never run at once', async t => {
    const rig = rigFor(t, { taken: true, probes: { [MAC2]: null } })
    const { result, stderr, runs } = await rig.check({ checksInTurn: ['pass'] })
    assert.ok(result.ok && !result.skipped, stderr)
    assert.equal(kinds(runs, 'checks').length, 1)
    assert.equal(ranOn(runs, MAC).length, TESTS.length)
    assert.equal(mostAtOnce(runs, MAC), 1)
    assert.deepEqual(atWorker(runs), [])
  })

  test('a machine with memory for both runs the step beside its tests', async t => {
    // 64 cores, 256 GiB. The step ends only once a shard started on the same machine.
    const roomy = '0.00 0.00 64 268435456 268435456 0 0 0 0'
    const rig = rigFor(t, { taken: true, probes: { [MAC]: roomy, [MAC2]: null } })
    const script = { checksInTurn: ['pass'], [MAC]: { holdChecksFor: `${MAC}:stream` } } as const
    const { result, stderr, runs } = await rig.check(script)
    assert.ok(result.ok && !result.skipped, stderr)
    assert.ok(mostAtOnce(runs, MAC) > 1, JSON.stringify(runs))
    assert.deepEqual(atWorker(runs), [])
  })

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

  test('the worker comes before a plan while a machine has the step: it plans, and checks nothing', async t => {
    const held = { holdPlanFor: `${PRIMARY}:plan`, holdChecksFor: `${PRIMARY}:plan` }
    const script = { checksInTurn: ['pass'], [MAC]: held, [MAC2]: held } as const
    const free = (runs: readonly RigRun[]) => checksOnMachines(runs, 1)
    const { result, stderr, runs } = await rigFor(t, { taken: true }).check(script, free)
    assert.ok(result.ok && !result.skipped, stderr)
    assert.ok(checksOnMachines(runs, 1) && kinds(runs, 'checks').length === 1)
    assert.equal(kinds(runs, 'plan').at(-1), PRIMARY)
    assert.equal(result.checksNodeOs, 'darwin')
    assert.equal(ranOn(runs, PRIMARY).length + onMacs(runs).length, TESTS.length)
  })
})

test('a worker that is free at once takes the step', async t => {
  const script = { checksInTurn: ['pass', 'pass'] } as const
  const { result, stderr, runs } = await rigFor(t, { taken: false }).check(script)
  assert.ok(result.ok && !result.skipped, stderr)
  assert.deepEqual(kinds(runs, 'checks'), [PRIMARY])
  assert.equal(result.checksNodeOs, 'linux')
})

test('linuxOnlyReason: changed npm manifests and paths that differ only in case', t => {
  const rig = rigFor(t, { taken: false })
  const base = rig.tip()
  const why = (tip: string, tracked = trackedFiles(rig.local, tip)) =>
    linuxOnlyReason({ repo: rig.local, main: base, tip, merged: tip }, tracked)
  rig.change({ 'tests/f0.test.ts': '// changed\n' })
  assert.equal(why(rig.tip()), null)
  assert.match(why(rig.tip(), ['src/a/x.ts', 'src/A/y.ts']) ?? '', /src\/a and src\/A/)
  rig.change({ 'package-lock.json': '{}\n' })
  assert.equal(why(rig.tip()), 'npm manifest: package-lock.json')
})

test('redEvidence: only a finding with a file of the commit and a message', () => {
  const tracked = new Set(['src/a.ts', 'scripts/check-x.ts', 'tests/FOO_BAR.test.ts'])
  const of = (reason: 'tsc' | 'static' | 'host-deps', detail: string) => {
    const stats = { elapsedMs: 1, selected: 0, deferredBuild: 0, selection: 'x' }
    const firstError = detail.split('\n')[0]!
    return redEvidence(
      { ok: false, reason, detail, failedFiles: [], firstError, ...stats },
      tracked,
    )
  }
  assert.deepEqual(of('tsc', 'src/a.ts(1,2): error TS2322: no'), ['src/a.ts'])
  assert.deepEqual(of('tsc', 'src/gone.ts(1,2): error TS2322: no'), [])
  assert.deepEqual(of('tsc', 'src/a.ts: out of memory'), [])
  assert.deepEqual(of('static', '== x (node scripts/check-x.ts)\nspawn ENOENT'), [])
  assert.deepEqual(of('static', '== x (node scripts/check-x.ts)\n - src/a.ts:3 is bad.'), [
    'src/a.ts',
  ])
  assert.deepEqual(of('static', 'tests/FOO_BAR.test.ts: bad'), ['tests/FOO_BAR.test.ts'])
  assert.deepEqual(of('static', 'src/a.ts'), [], 'no message')
  assert.deepEqual(of('host-deps', 'src/a.ts(1,2): error TS2322: no'), [])
})

test('settledWithoutWorker: a pass whose Docker suites are still to run keeps its wait', t => {
  const rig = rigFor(t, { taken: false })
  const over = (verdict: ReturnType<MacFirst['settled']>, tip: string) =>
    settledWithoutWorker({
      fanout: () => ({ settled: () => verdict, join: () => null, abandon: () => undefined }),
      range: () => ({ repo: rig.local, main: rig.main, merged: tip }),
      env: rig.env,
    })()
  assert.equal(over('pass', rig.tip()), true)
  assert.equal(over(null, rig.tip()), false)
  rig.change({ Dockerfile: 'FROM scratch\n' })
  assert.equal(over('pass', rig.tip()), false)
  assert.equal(over('fail', rig.tip()), true)
})
