// @isolated: runs scripts in this process (helpers/scripts-in-test-process.ts replaces globals)
/**
 * A pool of one ordinary machine (the primary) and one tests-only machine, over the real fan-out CLI: a file the
 * tests-only machine skipped cases of must still get a verdict, because the healthy primary can run it.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import {
  type Fanned,
  fanoutRig,
  headOf,
  LINUX,
  MAC,
  PRIMARY,
} from './helpers/tests-only-fanout-rig.ts'

type Rig = ReturnType<typeof fanoutRig>
/** Nothing else of the rig's pool is registered, busy or offline. */
function without(rig: Rig, ...names: readonly string[]): Rig {
  const { nodes } = JSON.parse(String(rig.env.KOVO_COMPUTE_POOL)) as { nodes: { name: string }[] }
  rig.env.KOVO_COMPUTE_POOL = JSON.stringify({ nodes: nodes.filter(n => !names.includes(n.name)) })
  return rig
}
const primaryAndTestsOnly = (t: TestContext) => without(fanoutRig(t, { here: true }), LINUX)

/** `single-node`: the fan-out stood aside, so its caller runs the whole check on the primary. */
const verdictOf = (out: Fanned): string => {
  if (out.kind === 'inconclusive') return `none (${out.detail})`
  const value = out.value as typeof out.value | null
  if (!value) return 'single-node'
  return value.result.ok ? 'pass' : 'fail'
}

describe('the primary is the only ordinary machine', { concurrency: 3 }, () => {
  test('a healthy branch gets a verdict when the tests-only machine skips cases of a file', async t => {
    const rig = primaryAndTestsOnly(t)
    const verdicts: string[] = []
    // Twice: a check that learned nothing hands the same file to the same machine again.
    for (let i = 0; i < 2; i++) {
      const { out, stderr } = await rig.fanout({ [MAC]: { skip: 'first' } })
      t.diagnostic(stderr)
      verdicts.push(verdictOf(out))
    }
    for (const v of verdicts)
      assert.ok(v === 'pass' || v === 'single-node', `verdicts: ${JSON.stringify(verdicts)}`)
    // Every other fan-out here runs in this process; the CLI itself, started as one, answers on its stdout.
    const cli = await without(fanoutRig(t), LINUX, MAC).fanout({})
    assert.deepEqual([verdictOf(cli.out), cli.runs], ['single-node', []], cli.stderr)
  })

  test('a file that fails on the primary is a conclusive branch failure', async t => {
    const rig = primaryAndTestsOnly(t)
    const { out, runs, stderr } = await rig.fanout({
      [MAC]: { skip: 'first' },
      // As processes: the exit code of a red run is the scheduler's own.
      [PRIMARY]: { fail: 'first', ownProcess: true },
    })
    const verdict = verdictOf(out)
    if (verdict === 'single-node') return t.skip('no fan-out: the single-node check decides')
    assert.equal(verdict, 'fail', stderr)
    assert.ok(out.kind === 'conclusive')
    const { result } = out.value
    assert.ok(!result.ok && result.failedFiles.includes(headOf(runs, PRIMARY)[0]), stderr)
  })

  test('a file the tests-only machine skips and the primary fails never passes', async t => {
    const rig = primaryAndTestsOnly(t)
    const [file] = headOf((await rig.fanout({})).runs, MAC)
    if (!file) return t.skip('the tests-only machine got no file')
    const { out } = await rig.fanout({ [MAC]: { skip: [file] }, [PRIMARY]: { fail: [file] } })
    t.diagnostic(verdictOf(out))
    assert.notEqual(verdictOf(out), 'pass')
  })

  test('a file that skips cases on both machines passes, as in a check without tests-only machines', async t => {
    const rig = primaryAndTestsOnly(t)
    const [file] = headOf((await rig.fanout({})).runs, MAC)
    assert.ok(file, 'the tests-only machine got a file')
    const { out, stderr } = await rig.fanout({
      [MAC]: { skip: [file] },
      [PRIMARY]: { skip: [file] },
    })
    assert.equal(verdictOf(out), 'pass', stderr)
    assert.ok(out.kind === 'conclusive' && out.value.result.ok)
    assert.ok(out.value.result.ran?.includes(file), stderr)
    assert.deepEqual(
      rig.record().map(r => [r.file, r.why, r.second.node, r.second.skipped]),
      [[file, 'skipped', PRIMARY, 1]],
    )
  })

  test('another machine is registered but offline: the primary decides after its own shard', async t => {
    const rig = fanoutRig(t, { here: true, probes: { [LINUX]: null } })
    const { out, runs, stderr } = await rig.fanout({ [MAC]: { fail: 'first' } })
    assert.equal(verdictOf(out), 'pass', stderr)
    const at = (kind: string, phase: string) =>
      runs.findIndex(r => r.node === PRIMARY && r.kind === kind && r.phase === phase)
    assert.ok(at('stream', 'end') < at('retry', 'start'), 'one test run at a time')
    assert.deepEqual(runs[at('retry', 'start')]?.files, [headOf(runs, MAC)[0]])
    assert.deepEqual(
      rig.record().map(r => [r.file, r.second.node]),
      [[headOf(runs, MAC)[0], PRIMARY]],
    )
  })
})
