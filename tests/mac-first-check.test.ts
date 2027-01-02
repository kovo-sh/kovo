/**
 * A pre-queue check starts on tests-only machines, also one whose Linux worker is taken (scripts/lib/pre-enqueue-mac-first.mts).
 * The real check in a process of its own over a scripted pool (helpers/placed-check-rig.ts).
 */
import assert from 'node:assert/strict'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import type { SentGateFailures } from '../scripts/lib/gate-failure-history.mts'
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
import { KERNEL_FILE, MAC, PRIMARY, ranOn } from './helpers/tests-only-fanout-rig.ts'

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
})

/** Affected tests over the budget of the check. */
const EXTRA = ['tests/x0.test.ts', 'tests/x1.test.ts', 'tests/x2.test.ts']
const PLAN = formatPlanLine({
  plan: { tests: [...TESTS], selection: 'graph', extra: EXTRA },
  planMs: 1,
})
const gateFailed = (branch: string, over: object = {}) => ({
  ...{ branch, state: 'failed', updatedAt: '2026-01-01T00:00:00.000Z' },
  failure: { status: 'GATE_FAILED', failedTests: [TESTS[0]] },
  ...over,
})
const extraRig = (
  t: TestContext,
  o: { readonly train: readonly object[]; readonly macs?: 0 } = { train: [gateFailed(BRANCH)] },
) =>
  checkRig(t, {
    ...{ taken: false, ...o },
    onMain: Object.fromEntries(EXTRA.map(f => [f, `// ${f}\n`])),
  })
type Answers = Readonly<Record<string, object>>
/** Every node plans the same; the checks step passes on the machines. */
const answers = (by: Answers = {}) => ({
  checksInTurn: ['pass'] as const,
  ...Object.fromEntries([PRIMARY, MAC, MAC2].map(n => [n, { plan: PLAN, ...by[n] }])),
})
const extrasOf = (files: readonly string[]) => files.filter(f => EXTRA.includes(f)).sort()

describe('a check whose branch has an open merge-gate failure', { concurrency: 3 }, () => {
  test('files over the budget that fail are in one report with the failing file of the plan', async t => {
    const bad = { fail: [TESTS[1]!, EXTRA[0]!, EXTRA[2]!] }
    const script = answers({ [PRIMARY]: bad, [MAC]: bad, [MAC2]: bad })
    const { result, stderr, runs } = await extraRig(t).check(script)
    assert.ok(!result.ok, stderr)
    assert.deepEqual(result.failedFiles, [TESTS[1], EXTRA[0], EXTRA[2]])
    assert.equal(result.firstError, `boom on ${PRIMARY}`, 'the second run decides')
    assert.deepEqual(extrasOf(onMacs(runs)), EXTRA)
    assert.deepEqual(extrasOf(ranOn(runs, PRIMARY)), [EXTRA[0], EXTRA[2]])
    assert.match(stderr, /^PRE_ENQUEUE_FAIL .* extra_files=\d+\/\d+ extra_why=open_gate_failure$/m)
  })

  test('a file a machine leaves open stays with the gate: the check passes without a worker', async t => {
    const open = { skip: [EXTRA[1]!] }
    const script = answers({ [MAC]: open, [MAC2]: open })
    const { result, stderr, runs } = await extraRig(t).check(script)
    assert.ok(result.ok && !result.skipped, stderr)
    assert.deepEqual(extrasOf(onMacs(runs)), EXTRA)
    assert.deepEqual(ranOn(runs, PRIMARY), [])
    assert.equal(result.neededWorker, false)
    assert.deepEqual([...(result.ran ?? [])].sort(), [...TESTS].sort(), 'no extra file is attested')
    assert.match(stderr, /^PRE_ENQUEUE_CHECK .* extra_files=3\/3 extra_why=open_gate_failure$/m)
  })

  test('a file that fails on a machine only does not fail the check', async t => {
    const bad = { fail: [EXTRA[0]!] }
    const script = answers({ [MAC]: bad, [MAC2]: bad })
    const { result, stderr, runs } = await extraRig(t).check(script)
    assert.ok(result.ok && !result.skipped, stderr)
    assert.deepEqual(ranOn(runs, PRIMARY), [EXTRA[0]])
  })

  test('without a machine the worker runs the same files as ever', async t => {
    const rig = extraRig(t, { train: [gateFailed(BRANCH)], macs: 0 })
    const { result, stderr, runs } = await rig.check(answers())
    assert.ok(result.ok && !result.skipped, stderr)
    assert.deepEqual(ranOn(runs, PRIMARY).sort(), [...TESTS].sort())
    assert.match(stderr, / extra_files=0\/3 /)
  })

  test('a merge gate that waits for a machine keeps the extra files off', async t => {
    const rig = extraRig(t)
    const board = join(rig.dir, 'pool-tests-only-gates')
    mkdirSync(board)
    const gate = { owner: 'gate', pid: process.pid, job: 'merge-gate', priority: 'normal' }
    const waits = JSON.stringify({ ...gate, since: Date.now(), nodes: [MAC, MAC2] })
    writeFileSync(join(board, 'gate.json'), waits)
    const { result, stderr, runs } = await rig.check(answers())
    assert.ok(result.ok && !result.skipped, stderr)
    assert.deepEqual([...onMacs(runs)].sort(), [...TESTS].sort())
    assert.match(stderr, / extra_files=0\/3 /)
  })

  test('the failure of another branch, or one from before a landing, widens nothing', async t => {
    const landed = { branch: BRANCH, state: 'landed', updatedAt: '2026-01-02T00:00:00.000Z' }
    const train = [
      gateFailed('agents/other'),
      gateFailed(BRANCH, { branch: `${BRANCH}-b`, stream: 'work' }),
      landed,
    ]
    const { result, stderr, runs } = await extraRig(t, { train }).check(answers())
    assert.ok(result.ok && !result.skipped, stderr)
    assert.deepEqual([...onMacs(runs)].sort(), [...TESTS].sort())
    assert.doesNotMatch(stderr, /extra_files/)
  })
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
  const extra = (...files: string[]) =>
    planRefusal(req, { tests: [...TESTS], selection: 'graph', extra: files }, {})
  assert.match(extra(TESTS[0]!) ?? '', /twice/)
  assert.match(extra('tests/none.test.ts') ?? '', /has no tests\/none/)
  // A later commit changes one more test: the plan has to hold that one and a recorded failure, no other.
  const overlap = { ...gateFailures, overlap: [TESTS[0]!] }
  rig.change({ 'tests/extra.test.ts': '// extra\n' })
  const later = { main: tip, tip: rig.tip(), merged: rig.tip() }
  const without = [...TESTS.slice(1), 'tests/extra.test.ts']
  assert.equal(why(without, later), null)
  assert.match(why(without, { ...later, gateFailures: overlap }) ?? '', /leaves out tests\/f0/)
  assert.match(why(TESTS, later) ?? '', /leaves out tests\/extra/)
})
