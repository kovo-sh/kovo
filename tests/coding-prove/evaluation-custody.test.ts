/**
 * Which stored snapshot a verdict links to (`prove-evaluation-identity.ts`; <5s, $0). The real run port
 * (`seamKernelSnapshotPort`), save thread and kernel over an in-memory store: evaluations of one probe keep their own
 * snapshots whatever the save order, and a missing or mismatched snapshot is never replaced by another evaluation's.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { seamKernelSnapshotPort } from '../../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { ContractViolationError } from '../../src/server/core/contracts/index.ts'
import { createKernel } from '../../src/server/kernel/index.ts'
import type { KernelInputSnapshotInsert } from '../../src/server/store.ts'
import {
  createEvaluationLedger,
  mintEvaluationId,
  type SnapshotId,
  tapsOfEvaluation,
} from '../../src/server/verify/coding-prove/prove-evaluation-identity.ts'
import type { EvaluationTaps } from '../../src/server/verify/coding-prove/prove-host-port-seams.ts'
import { openJudgeBuffer } from '../../src/server/verify/coding-prove/projector/judge-buffer.ts'
import {
  judgeKernelWithKis,
  type JudgePort,
} from '../../src/server/verify/coding-prove/projector/kernel-kis-judge.ts'
import { runGrantIsolationCustodyOf } from '../../src/server/verify/coding-prove/prove-prior-run-custody.ts'
import { judgeRecordedTenancy } from '../helpers/recorded-tenancy-round.ts'
import { anonymousItemRead } from '../helpers/anonymous-read-round.ts'
import { createTestExecutionSeam } from '../helpers/seam-test-factory.ts'
import { withKisReadBack } from '../helpers/kis-read-back.ts'

const ONE_SNAPSHOT = 'verify.prove.one_snapshot_per_evaluation'
const breaches = (err: unknown): boolean =>
  err instanceof ContractViolationError && String(err.violation.id) === ONE_SNAPSHOT
const NO_CUSTODY = runGrantIsolationCustodyOf(undefined, '')

/** The run's real snapshot port over a store that names each row as `idOf` says (`null`: the insert fails). */
function run(idOf: (nth: number) => string | null = nth => `kis-${nth}`) {
  const outcomes = new Map<string, string>()
  const counters = new Map<string, number>()
  let inserts = 0
  const storage = withKisReadBack({
    insertKernelInputSnapshot: (insert: KernelInputSnapshotInsert) => {
      const id = idOf(++inserts)
      if (id === null) throw new TypeError('database is locked')
      outcomes.set(id, insert.outcome)
      return { ...insert, id, attemptIndex: inserts, createdAt: '' }
    },
    event: () => {},
    recordProofAttempt: () => {},
    run: (id: string) => ({ id, approvedPersonaIds: [] }),
  })
  const persistSwarmLead = () => assert.fail('the KIS tap never persists a swarm lead')
  const kis = seamKernelSnapshotPort(
    createTestExecutionSeam({ storage, swarmRuntime: { personas: new Map(), persistSwarmLead } }),
    'run',
    name => void counters.set(name, (counters.get(name) ?? 0) + 1),
    1024 * 1024,
  )
  assert.ok(kis.port.kind === 'bound')
  const port: JudgePort = {
    kernel: createKernel(),
    kernelSnapshots: kis.port,
    onCounter: undefined,
  }
  /** One judged evaluation of `probe`, exactly as a custody builder makes it. */
  const judge =
    (probe: string, confirmed: boolean) =>
    (on: JudgePort = port): void => {
      const input = anonymousItemRead(probe, confirmed)
      const { verdict } = judgeKernelWithKis(on, {
        family: 'tenancy_canary',
        evaluate: () => judgeRecordedTenancy(input),
        veto: () => null,
        capture: judged => ({
          kind: 'codec',
          seal: (taps: EvaluationTaps) =>
            taps.onTenancyCanaryEvaluated(input, judged.verdict, NO_CUSTODY, new Map()),
        }),
      })
      assert.equal(verdict.confirmed, confirmed)
    }
  return { kis, port, bound: kis.port, judge, outcomes, count: (n: string) => counters.get(n) ?? 0 }
}

/** `run`, closed with the test. */
function openRun(t: TestContext, idOf?: (nth: number) => string | null) {
  const r = run(idOf)
  t.after(r.kis.close)
  return r
}

describe('evaluations of one probe keep their own snapshots', () => {
  for (const order of [
    [true, false],
    [false, true],
  ] as const)
    test(`saved ${order.map(c => (c ? 'confirmed' : 'rejected')).join(', then ')}`, async t => {
      const { kis, judge, outcomes, count } = openRun(t)
      for (const confirmed of order) judge('p', confirmed)()
      await kis.saved()
      assert.equal(count('kis.evaluation_linked'), 2)
      for (const [confirmed, outcome] of [
        [true, 'confirmed'],
        [false, 'rejected'],
      ] as const) {
        const link = kis.linkage.linkOf('p', confirmed, [])
        assert.ok(link.kind === 'linked')
        assert.equal(outcomes.get(link.kisId), outcome)
      }
    })

  test('interleaved probes and a held judge buffer never cross', async t => {
    const { kis, port, judge, outcomes } = openRun(t)
    const buffer = openJudgeBuffer(port)
    buffer.judge(judge('held', true))
    buffer.hold(judge('dropped', true))
    judge('other', false)()
    judge('held', false)()
    buffer.commit()
    await kis.saved()
    assert.equal(outcomes.size, 3)
    const held = kis.linkage.linkOf('held', true, [])
    assert.ok(held.kind === 'linked' && outcomes.get(held.kisId) === 'confirmed')
    assert.equal(kis.linkage.linkOf('dropped', true, []).kind, 'uncaptured')
    // `other` was only ever rejected: a confirmation claimed on it links to nothing.
    assert.equal(kis.linkage.linkOf('other', true, []).kind, 'uncaptured')
  })
})

describe('fail closed', () => {
  test('a confirmed verdict never links to a snapshot that rejected', async t => {
    const { kis, judge } = openRun(t)
    judge('p', false)()
    await kis.saved()
    assert.deepEqual(kis.linkage.linkOf('p', true, []), {
      kind: 'uncaptured',
      reason: 'snapshot_verdict_mismatch',
    })
  })

  test('a confirmation whose snapshot was lost links to nothing, not to its sibling', async t => {
    const { kis, judge } = openRun(t, nth => (nth === 1 ? null : `kis-${nth}`))
    judge('p', true)()
    judge('p', false)()
    await kis.saved()
    assert.equal(kis.linkage.linkOf('p', true, []).kind, 'uncaptured')
    assert.equal(kis.linkage.linkOf('p', false, []).kind, 'linked')
  })

  test('a rejection the host made over a confirmed evaluation still links that evaluation', async t => {
    const { kis, judge } = openRun(t)
    judge('p', true)()
    await kis.saved()
    assert.equal(kis.linkage.linkOf('p', false, []).kind, 'linked')
  })

  test('one snapshot answering for two evaluations fails the run', async () => {
    const { kis, judge } = run(() => 'kis-same')
    judge('p', true)()
    judge('q', true)()
    await assert.rejects(kis.saved(), breaches)
    await kis.close()
  })

  test('one evaluation accounted for twice fails the run', async () => {
    const { kis, bound } = run()
    const input = anonymousItemRead('p', true)
    const taps = tapsOfEvaluation(bound, mintEvaluationId())
    for (let i = 0; i < 2; i++)
      taps.onTenancyCanaryEvaluated(input, judgeRecordedTenancy(input), NO_CUSTODY, new Map())
    await assert.rejects(kis.saved(), breaches)
    await kis.close()
  })

  test('a refused binding leaves the ledger as it was', () => {
    const ledger = createEvaluationLedger()
    const [first, second] = [mintEvaluationId(), mintEvaluationId()]
    const snapshotId = 'kis-1' as SnapshotId
    const capsule = { kind: 'capsule', snapshotId, confirmed: true } as const
    ledger.bindEvaluation(first, ['p', 'p'], capsule)
    assert.throws(() => ledger.bindEvaluation(second, ['q'], capsule), breaches)
    assert.throws(() => ledger.bindEvaluation(first, ['q'], { kind: 'kernel_direct' }), breaches)
    assert.deepEqual(ledger.evaluationsOn('p'), [capsule])
    assert.deepEqual(ledger.evaluationsOn('q'), [])
    assert.deepEqual(ledger.snapshotOf('q', false, []), { kind: 'missing' })
  })
})
