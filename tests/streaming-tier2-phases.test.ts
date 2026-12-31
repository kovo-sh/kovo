/**
 * Rung 1 (hermetic, `$0`): the streaming Tier 2 coordinator where the order of two events decides what it does. Real session,
 * real `Store`, sealed capsules and git intake; only the reviewer is scripted.
 *   1. passes: a lead whose operation is under review waits for the end of that review, between passes and within one, and a
 *      stop before that end leaves it to the close;
 *   2. the pin: a stop, a close or a failure before and after the intake is pinned;
 *   3. the reviewer: what the close takes over, and what `abandon` and `dispose` cut before and after it began.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync, renameSync } from 'node:fs'
import { describe, test, type TestContext } from 'node:test'
import { closeRunSession } from '../src/server/orchestration/run-session-close.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import {
  createStreamingTier2Coordinator,
  TIER2_STREAM_FAULT_EVENT,
} from '../src/server/orchestration/streaming-tier2-coordinator.ts'
import type { AttorneyInvocation } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { closeScan, onPath, probedBy, REVOKE, stripped } from './helpers/close-scan.ts'
import { backendOf, scripted } from './helpers/post-loop-close.ts'

const DONE = {
  ...({ workerStatus: 'complete', workerOutcome: 'done', turnsUsed: 1 } as const),
  ...({ partialReport: true, runStatus: 'complete', threatModel: null, sweep: null } as const),
}
const ABSTAINS: AttorneyInvocation = { kind: 'no_verdict', detail: 'scripted abstain' }
const DECODED = 'seam.evidence.capsules_decoded'
/** Another question about the operation of `stripped()`, on a probe of its own: a second lead on it. */
const sameOperation = () => ({ ...probedBy(stripped(), 'viewer_a'), oracle: 'intra_tenant_rbac' })

async function until(what: string, ready: () => boolean): Promise<void> {
  const deadline = performance.now() + 10_000
  while (!ready()) {
    assert.ok(performance.now() < deadline, `never happened: ${what}`)
    await new Promise(resolve => setTimeout(resolve, 5))
  }
}
/** Well past the turns a pass would take. */
const quiet = () => new Promise(resolve => setTimeout(resolve, 60))

/** A session with its coordinator, not started. The n-th review answers once `answer(n)` is called; a cut one never does. */
async function opened(t: TestContext, signal?: AbortSignal, readsForClose = true) {
  const s = await closeScan(t)
  const session = s.open('ahead', signal, { backend: backendOf(() => ''), profiles: [] })
  const asked: string[] = []
  const cut: string[] = []
  const gates: PromiseWithResolvers<AttorneyInvocation>[] = []
  const gateOf = (nth: number) => (gates[nth] ??= Promise.withResolvers<AttorneyInvocation>())
  const on = { bind: (): boolean => true }
  const bound: string[] = []
  let torndown = 0
  const reviewer = scripted(({ leadId }, reviewed) => {
    const path = s.leads().find(l => l.id === leadId)!.pathTemplate
    const name = path.split('/').at(-1)!
    reviewed.addEventListener('abort', () => cut.push(name))
    return gateOf(asked.push(name) - 1).promise
  })
  const stream = createStreamingTier2Coordinator(session, (_input, health) => {
    bound.push(health)
    if (!on.bind()) return { kind: 'unavailable', reason: 'no_sandbox_backend' }
    const it = reviewer()
    assert.ok(it.kind === 'bound')
    return { ...it, close: async () => void (torndown += 1) }
  })
  // Without it the close reads the run by the session's own coordinator, and leaves this one alone until the drain.
  if (readsForClose) Object.defineProperty(session, 'tier2Stream', { value: stream })
  t.after(() => stream.dispose())
  const eventsOf = (kind: string) => s.storage.eventsOfKinds(s.runId, [kind]).map(e => e.detail)
  return {
    ...{ s, session, stream, asked, cut, bound, on, eventsOf },
    answer: (nth: number) => gateOf(nth).resolve(ABSTAINS),
    torndown: () => torndown,
    decoded: () => (session.graph.trace.snapshot() as Record<string, number>)[DECODED] ?? 0,
    faults: () => eventsOf(TIER2_STREAM_FAULT_EVENT).map(d => d['step']),
    pins: () => {
      const parent = session.intakeSnapshotParent
      return existsSync(parent) ? readdirSync(parent) : []
    },
    close: async (beforeDrain: () => void = () => undefined) => {
      await closeRunSession(
        session,
        DONE,
        () => undefined,
        null,
        (_s, reviewed, parent, released) => {
          beforeDrain()
          return stream.drainAndFinalize(reviewed, parent, released)
        },
      )
      assert.deepEqual(eventsOf('seam.close.step_failed'), [])
    },
  }
}

describe('1. a lead whose operation is under review', () => {
  test('is argued once that review ends', async t => {
    const run = await opened(t)
    run.stream.start()
    run.s.seal(stripped())
    run.s.seal(sameOperation())
    await until('the first is argued', () => run.asked.length === 1)
    await quiet()
    assert.equal(run.asked.length, 1, 'the other waits')
    run.answer(0)
    await until('the other is argued', () => run.asked.length === 2)
  })

  test('is left to the close when the close begins before that end', async t => {
    const run = await opened(t)
    run.stream.start()
    run.s.seal(stripped())
    run.s.seal(sameOperation())
    await until('the first is argued', () => run.asked.length === 1)
    await quiet()
    await run.stream.handOverHistory()
    run.answer(0)
    await quiet()
    assert.equal(run.asked.length, 1)
  })

  /** The pass that binds the reviewer stands still at its next step, with one review open and one case left to open. */
  const heldPass = async (t: TestContext) => {
    const run = await opened(t)
    const real = globalThis.setImmediate
    const step = Promise.withResolvers<() => void>()
    run.on.bind = () => {
      t.mock.method(
        globalThis,
        'setImmediate',
        (next: () => void) => {
          step.resolve(next)
          return real(() => undefined)
        },
        { times: 1 },
      )
      return true
    }
    for (const capsule of [stripped(), sameOperation(), onPath(stripped(), REVOKE)])
      run.s.seal(capsule)
    run.stream.start()
    const goOn = await step.promise
    await until('the first is argued', () => run.asked.length === 1)
    assert.deepEqual(run.asked, ['rotate'])
    return { ...run, goOn }
  }

  test('is argued by the next pass when that review ends within the pass that left it', async t => {
    const run = await heldPass(t)
    run.answer(0)
    await quiet()
    assert.deepEqual(run.asked, ['rotate'])
    run.goOn()
    // The review of the other operation never ends, so it is not what asks for the next pass.
    await until('all are argued', () => run.asked.length === 3)
    assert.deepEqual(run.asked, ['rotate', 'revoke', 'rotate'])
  })

  test('is left to the close when a stop comes first within that pass', async t => {
    const run = await heldPass(t)
    const history = run.stream.handOverHistory()
    assert.ok(history instanceof Promise, 'the pass still holds the history')
    run.answer(0)
    await quiet()
    run.goOn()
    assert.equal((await history).capsules.length, 3)
    await quiet()
    assert.deepEqual(run.asked, ['rotate'], 'the pass opened nothing more, and none follows it')
  })
})

test('1b. a stop in the turn of a seal reads nothing', async t => {
  const run = await opened(t)
  run.stream.start()
  run.s.seal(stripped())
  await until('the first is argued', () => run.asked.length === 1)
  await quiet()
  run.s.seal(onPath(stripped(), REVOKE))
  assert.ok(!(run.stream.handOverHistory() instanceof Promise), 'no pass is under way')
  await quiet()
  assert.deepEqual([run.asked.length, run.decoded()], [1, 1])
})

describe('2. the pin', () => {
  test('a close that begins before the intake is pinned argues the leads on that pin', async t => {
    const run = await opened(t)
    run.stream.start()
    run.s.seal(stripped())
    run.answer(0)
    await run.close()
    assert.deepEqual([run.asked, run.bound], [['rotate'], ['fresh']])
    assert.deepEqual([run.faults(), run.pins(), run.torndown()], [[], [], 1])
  })

  test('one that is there only after the stop starts no pass, and is the one the close uses', async t => {
    const run = await opened(t)
    run.stream.start()
    run.s.seal(stripped())
    await run.stream.handOverHistory()
    await quiet()
    assert.deepEqual([run.asked, run.decoded()], [[], 0])
    run.answer(0)
    await run.close()
    assert.deepEqual([run.asked, run.bound, run.faults()], [['rotate'], ['fresh'], []])
  })

  test('a dispose before it cuts the pin; one after it does not', async t => {
    const early = await opened(t)
    early.stream.start()
    early.s.seal(stripped())
    await early.stream.dispose()
    await quiet()
    assert.deepEqual([early.faults(), early.pins(), early.decoded()], [['pin_intake'], [], 0])

    const late = await opened(t)
    late.stream.start()
    late.s.seal(stripped())
    await until('it is argued', () => late.asked.length === 1)
    await late.stream.dispose()
    assert.deepEqual([late.faults(), late.pins(), late.cut], [[], [], ['rotate']])
    assert.equal(late.torndown(), 1)
  })

  /** Starts the coordinator while its repo is away, so its pin fails; the repo is back when this returns. */
  const startUnpinnable = ({ session, stream }: Awaited<ReturnType<typeof opened>>): void => {
    const { repoDir } = session
    assert.ok(repoDir !== null)
    renameSync(repoDir, `${repoDir}.away`)
    stream.start()
    renameSync(`${repoDir}.away`, repoDir)
  }
  test('one that failed before the close is taken again by the close', async t => {
    const run = await opened(t)
    startUnpinnable(run)
    run.s.seal(stripped())
    run.answer(0)
    await until('the pin fails', () => run.faults().length === 1)
    await run.close()
    assert.deepEqual([run.faults(), run.asked, run.pins()], [['pin_intake'], ['rotate'], []])
  })
  test('one the close took before it failed is not', async t => {
    const run = await opened(t, undefined, false)
    run.s.seal(stripped())
    run.answer(0)
    await run.close(() => startUnpinnable(run))
    assert.deepEqual([run.faults(), run.asked], [['pin_intake'], []])
    assert.equal(run.eventsOf(TIER2_JUDGED_EVENT.skipped).length, 1)
  })

  test('nothing is pinned or read by a start after a stop', async t => {
    const stop = new AbortController()
    stop.abort(new Error('operator stop'))
    const aborted = await opened(t, stop.signal)
    aborted.stream.start()
    const handedOver = await opened(t)
    await handedOver.stream.handOverHistory()
    handedOver.stream.start()
    for (const run of [aborted, handedOver]) {
      run.s.seal(stripped())
      await quiet()
      assert.deepEqual([run.asked, run.faults(), run.decoded()], [[], [], 0])
    }
  })
})

describe('3. the reviewer', () => {
  test('one that cannot run is asked for once by the scan, and again by the close', async t => {
    const run = await opened(t)
    run.on.bind = () => run.bound.length > 1
    run.stream.start()
    run.s.seal(stripped())
    await until('it is asked for', () => run.bound.length === 1)
    run.s.seal(onPath(stripped(), REVOKE))
    await quiet()
    assert.deepEqual([run.bound, run.decoded()], [['shared_with_scan'], 1])
    for (const nth of [0, 1]) run.answer(nth)
    await run.close()
    assert.deepEqual(run.bound, ['shared_with_scan', 'fresh'])
    assert.deepEqual(run.asked.toSorted(), ['revoke', 'rotate'])
    assert.equal(run.torndown(), 1)
  })

  test('abandon before a drain cuts its reviews; after one began it does nothing', async t => {
    const dropped = await opened(t)
    const drained = await opened(t)
    for (const run of [dropped, drained]) {
      run.stream.start()
      run.s.seal(stripped())
      await until('it is argued', () => run.asked.length === 1)
    }
    dropped.stream.abandon()
    await until('it is torn down', () => dropped.torndown() === 1)
    assert.deepEqual([dropped.cut, dropped.pins()], [['rotate'], []])

    drained.answer(1) // a second review would be one too many, but must not hang
    const closed = drained.close()
    drained.stream.abandon()
    await quiet()
    drained.stream.abandon()
    assert.deepEqual([drained.cut, drained.torndown()], [[], 0])
    drained.answer(0)
    await closed
    assert.deepEqual([drained.bound, drained.torndown()], [['shared_with_scan'], 1])
    assert.equal(drained.s.abstained().length, 1)
  })

  test('a dispose in the middle of the close cuts the early review; the close argues it again and ends once', async t => {
    const run = await opened(t)
    run.stream.start()
    run.s.seal(stripped())
    await until('it is argued', () => run.asked.length === 1)
    run.answer(1)
    const closed = run.close()
    await quiet()
    const disposed = run.stream.dispose()
    assert.equal(run.stream.dispose(), disposed)
    await Promise.all([disposed, closed])
    assert.deepEqual([run.asked, run.cut[0], run.pins()], [['rotate', 'rotate'], 'rotate', []])
    assert.deepEqual([run.faults(), run.torndown()], [[], 1])
  })
})
