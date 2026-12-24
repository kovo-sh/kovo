/**
 * Warm standby depth of the shared fork run state (`lab-fork-run-state.ts`): a run keeps one standby fork, and a second
 * one once its latest fork boot measured slow (`LAB_FORK_STANDBY_BUDGET`). The REAL `LabForkRunState` drives a scripted
 * engine edge: each launch parks until the test boots it, and the engine's monotonic clock advances by that boot's cost.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type { LabForkOutcome } from '../src/server/runtime/lab/lab-fork-router.ts'
import {
  LabForkRunState,
  type LabForkLaunchOutcome,
  type LabForkStarted,
} from '../src/server/runtime/lab/lab-fork-run-state.ts'
import {
  LAB_FORK_STANDBY_BUDGET,
  resolveLabForkStandbyDepth,
} from '../src/server/run-safety-budgets.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'

const RUN = 'run-depth-a'
const FAST_MS = LAB_FORK_STANDBY_BUDGET.slowBootMs
const SLOW_MS = LAB_FORK_STANDBY_BUDGET.slowBootMs + 1
const SIGNAL = (): AbortSignal => AbortSignal.timeout(4_000)

/** Lets every settled launch / teardown continuation run. */
const settle = (): Promise<void> => new Promise(resolve => setImmediate(resolve))

function harness(t: TestContext) {
  let clock = 0
  let template = 'template-a'
  const launches: PromiseWithResolvers<void>[] = []
  /** Forks that booted and are not disposed yet. */
  const running = new Set<string>()
  const cancelled: string[] = []
  /** Forks still running when the engine dropped the run's start (must always be none). */
  const droppedWith: string[][] = []
  const state = new LabForkRunState<LabForkStarted, { readonly id: string }>({
    s0: new S0Ledger(),
    originOf: () => 'http://127.0.0.1:3000',
    primaryIdOf: () => undefined,
    label: 'lab fork',
    now: () => clock,
    start: async () => ({ kind: 'ready' }),
    exec: { run: argv => Promise.reject(new Error(`no engine to run ${argv.join(' ')}`)) },
    survey: async () => ({ kind: 'forkable' }),
    keyOf: () => ({ id: template }),
    launch: async (_runId, _started, _key, signal): Promise<LabForkLaunchOutcome> => {
      const boot = Promise.withResolvers<void>()
      const forkId = `f${launches.push(boot)}`
      const onAbort = (): void => boot.reject(signal.reason)
      signal.addEventListener('abort', onAbort, { once: true })
      try {
        await boot.promise
      } catch (error) {
        if (signal.aborted) cancelled.push(forkId)
        throw error
      } finally {
        signal.removeEventListener('abort', onAbort)
      }
      running.add(forkId)
      const dispose = async (): Promise<void> => {
        assert.ok(running.delete(forkId), `${forkId} disposed once`)
      }
      return {
        kind: 'forked',
        fork: {
          ...{ forkId, backend: 'cloned_server', connections: [] as never, dispose },
          ...{ origin: 'http://127.0.0.1:4100', containerName: forkId },
          fsSentinel: { kind: 'not_mounted' },
        },
        readmit: async () => ({ kind: 'admitted' }),
      }
    },
    dropStarted: async () => void droppedWith.push([...running]),
  })
  t.after(() => state.disposeAll())
  return {
    ...{ state, running, cancelled, droppedWith },
    launched: () => launches.length,
    /** Boot the `at`-th launch (1-based) after `ms` more on the engine clock. */
    async boot(at: number, ms: number): Promise<void> {
      clock += ms
      launches[at - 1]!.resolve()
      await settle()
    },
    async fail(at: number, message: string): Promise<void> {
      launches[at - 1]!.reject(new Error(message))
      await settle()
    },
    swap: (id: string) => void (template = id),
    /** Prewarm and boot the first standby in `ms`. */
    async prewarm(ms: number, signal: AbortSignal): Promise<void> {
      const ready = state.prewarm(RUN, signal)
      await settle()
      assert.equal(launches.length, 1, 'nothing measured yet: one standby launch')
      await this.boot(1, ms)
      assert.deepEqual(await ready, { kind: 'ready' }, 'ready on the first standby')
    },
  }
}

const forkIdOf = (outcome: LabForkOutcome): string => {
  assert.ok(outcome.kind === 'forked', JSON.stringify(outcome))
  return outcome.fork.forkId
}

test('depth policy: one standby until a boot measures past the slow-boot threshold', () => {
  assert.equal(resolveLabForkStandbyDepth(null), 1)
  assert.equal(resolveLabForkStandbyDepth(FAST_MS), 1)
  assert.equal(resolveLabForkStandbyDepth(SLOW_MS), 2)
  assert.equal(resolveLabForkStandbyDepth(Number.POSITIVE_INFINITY), 2)
})

test('fast boot: the run keeps exactly one standby through every checkout', async t => {
  const h = harness(t)
  await h.prewarm(FAST_MS, new AbortController().signal)
  assert.equal(h.launched(), 1, 'no second standby')
  for (let round = 1; round <= 3; round++) {
    assert.equal(forkIdOf(await h.state.fork(RUN, SIGNAL())), `f${round}`)
    assert.equal(h.launched(), round + 1, 'one refill per checkout')
    await h.boot(round + 1, FAST_MS)
    assert.equal(h.launched(), round + 1, 'the refill armed no second standby')
  }
})

test('slow boot: two standbys serve back-to-back checkouts while both refills overlap', async t => {
  const h = harness(t)
  await h.prewarm(SLOW_MS, new AbortController().signal)
  assert.equal(h.launched(), 2, 'the slow first boot armed a second standby')
  await h.boot(2, SLOW_MS)
  assert.equal(h.launched(), 2, 'never more than two standbys')
  // No launch boots between these two checkouts: both forks were already warm.
  assert.equal(forkIdOf(await h.state.fork(RUN, SIGNAL())), 'f1')
  assert.equal(forkIdOf(await h.state.fork(RUN, SIGNAL())), 'f2')
  assert.equal(h.launched(), 4, 'both refills are in flight together')
  // A third caller claims the oldest warming refill instead of launching cold.
  const third = h.state.fork(RUN, SIGNAL())
  await settle()
  assert.equal(h.launched(), 4)
  await h.boot(3, SLOW_MS)
  assert.equal(forkIdOf(await third), 'f3')
  assert.equal(h.launched(), 5, 'the claimed standby is refilled')
})

test('a run whose boots turn fast returns to one standby', async t => {
  const h = harness(t)
  await h.prewarm(SLOW_MS, new AbortController().signal)
  await h.boot(2, 5)
  assert.equal(forkIdOf(await h.state.fork(RUN, SIGNAL())), 'f1')
  assert.equal(h.launched(), 2, 'the remaining ready standby is the whole depth')
  assert.equal(forkIdOf(await h.state.fork(RUN, SIGNAL())), 'f2')
  assert.equal(h.launched(), 3)
})

test('a template swap discards both standbys', async t => {
  const h = harness(t)
  await h.prewarm(SLOW_MS, new AbortController().signal)
  h.swap('template-b')
  const swapped = h.state.fork(RUN, SIGNAL())
  await settle()
  assert.deepEqual([...h.running], [], 'the stale ready standby is disposed')
  assert.deepEqual(h.cancelled, ['f2'], 'the stale warming standby is cancelled')
  await h.boot(3, SLOW_MS)
  assert.equal(forkIdOf(await swapped), 'f3')
})

for (const second of ['ready', 'warming'] as const) {
  test(`close with a ready and a ${second} standby disposes both before the start is dropped`, async t => {
    const h = harness(t)
    await h.prewarm(SLOW_MS, new AbortController().signal)
    if (second === 'ready') await h.boot(2, SLOW_MS)
    await h.state.disposeRun(RUN)
    assert.deepEqual([...h.running], [])
    assert.deepEqual(h.cancelled, second === 'ready' ? [] : ['f2'])
    assert.deepEqual(h.droppedWith, [[]])
    assert.equal(h.launched(), 2, 'teardown refilled nothing')
  })

  test(`prewarm abort with a ready and a ${second} standby releases both, checked-out forks live on`, async t => {
    const h = harness(t)
    const standby = new AbortController()
    await h.prewarm(SLOW_MS, standby.signal)
    await h.boot(2, SLOW_MS)
    const held = forkIdOf(await h.state.fork(RUN, SIGNAL()))
    if (second === 'ready') await h.boot(3, SLOW_MS)
    standby.abort()
    await settle()
    assert.deepEqual([...h.running], [held])
    assert.deepEqual(h.cancelled, second === 'ready' ? [] : ['f3'])
    assert.equal(h.launched(), 3, 'a released standby is never refilled')
    await h.state.disposeRun(RUN)
    assert.deepEqual([...h.running], [])
  })
}

test('a failed second standby leaves the first in service, stops refill, and leaks nothing', async t => {
  const h = harness(t)
  await h.prewarm(SLOW_MS, new AbortController().signal)
  await h.fail(2, 'container start failed')
  assert.equal(h.launched(), 2, 'no refill spin after the failure')
  const rearmed = new AbortController().signal
  assert.deepEqual(await h.state.prewarm(RUN, rearmed), { kind: 'ready' }, 'f1 is still armed')
  assert.equal(forkIdOf(await h.state.fork(RUN, SIGNAL())), 'f1')
  assert.equal(h.launched(), 2)
  await assert.rejects(h.state.prewarm(RUN, rearmed), /standby launch for run run-depth-a failed/)
  // The next cold fork works, so both standbys come back.
  const cold = h.state.fork(RUN, SIGNAL())
  await settle()
  await h.boot(3, SLOW_MS)
  assert.equal(forkIdOf(await cold), 'f3')
  assert.equal(h.launched(), 5)
  await h.state.disposeRun(RUN)
  assert.deepEqual([...h.running], [])
  assert.deepEqual(h.cancelled, ['f4', 'f5'])
  assert.deepEqual(h.droppedWith, [[]])
})
