/**
 * Warm standby depth of the lab fork pool (`lab-fork-pool.ts`): a run keeps one standby fork per live
 * checkout (held or waiting), one more once its latest fork boot measured slow (`LAB_FORK_STANDBY_BUDGET`), and never
 * more idle fork memory than its share of the host's available memory (`LAB_FORK_STANDBY_HOST_MEMORY_SHARE`). The REAL `LabForkPool` drives a scripted
 * engine edge: each launch parks until the test boots it, and the engine's monotonic clock advances by that boot's cost.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type {
  LabForkOutcome,
  LaunchedForkUniverse,
} from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { LabForkPool } from '../src/server/runtime/lab/lab-fork-pool.ts'
import type {
  ForkTemplateKey,
  PoolLaunchOutcome,
  StartedUniverse,
} from '../src/server/runtime/lab/lab-fork-pool-types.ts'
import {
  LAB_FORK_STANDBY_BUDGET,
  LAB_FORK_STANDBY_HOST_MEMORY_SHARE,
  LAB_PRIMARY_DEFAULT_MEMORY_BYTES,
  resolveLabForkStandbyDepth,
} from '../src/server/run-safety-budgets.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { pooledLaunch, testStandbyDepth } from './helpers/fork-db-ports.ts'

const RUN = 'run-depth-a'
const FAST_MS = LAB_FORK_STANDBY_BUDGET.slowBootMs
const SLOW_MS = LAB_FORK_STANDBY_BUDGET.slowBootMs + 1
const SIGNAL = (): AbortSignal => AbortSignal.timeout(4_000)

/** Lets every settled launch / teardown continuation run. */
const settle = (): Promise<void> => new Promise(resolve => setImmediate(resolve))

const GIB = 1024 ** 3

/** Every booted fork takes `forkBytes` out of the host's `hostBytes`. */
function harness(t: TestContext, forkBytes = GIB, hostBytes = 64 * GIB) {
  let clock = 0
  let template = 'template-a'
  let poolDrained = false
  let refused = 0
  const launches: PromiseWithResolvers<void>[] = []
  /** Forks that booted and are not disposed yet. */
  const running = new Set<string>()
  const cancelled: string[] = []
  /** Forks still running when the engine dropped the run's start (must always be none). */
  const droppedWith: string[][] = []
  const state = new LabForkPool<StartedUniverse, ForkTemplateKey, LaunchedForkUniverse>({
    s0: new S0Ledger(),
    originOf: () => 'http://127.0.0.1:3000',
    primaryIdOf: () => undefined,
    label: 'lab fork',
    now: () => clock,
    start: async () => ({ kind: 'ready' }),
    exec: { run: argv => Promise.reject(new Error(`no engine to run ${argv.join(' ')}`)) },
    survey: async () => ({ kind: 'forkable' }),
    keyOf: () => ({ id: template }),
    standbyDepth: testStandbyDepth(forkBytes, () => hostBytes - running.size * forkBytes),
    launch: async (
      _runId,
      _started,
      _key,
      signal,
    ): Promise<PoolLaunchOutcome<LaunchedForkUniverse>> => {
      if (poolDrained) {
        refused++
        return { kind: 'unavailable', reason: 'pool_exhausted' }
      }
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
      return pooledLaunch(
        {
          ...{ forkId, backend: 'cloned_server', connections: [] as never },
          ...{ origin: 'http://127.0.0.1:4100', containerName: forkId },
          fsSentinel: { kind: 'not_mounted' },
        },
        dispose,
      )
    },
    dropStarted: async () => void droppedWith.push([...running]),
  })
  t.after(() => state.disposeAll())
  return {
    ...{ state, running, cancelled, droppedWith },
    launched: () => launches.length,
    refused: () => refused,
    drainPool: (drained: boolean) => void (poolDrained = drained),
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

const depthOf = (
  demand: number,
  observedBootMs: number | null,
  forkMemoryBytes = GIB,
  hostAvailableBytes = 64 * GIB,
): number => {
  const memory = { forkMemoryBytes, readyStandbys: 0, hostAvailableBytes }
  return resolveLabForkStandbyDepth({ demand, observedBootMs, ...memory }).depth
}

test('depth policy: one standby per live checkout, one more past the slow-boot threshold', () => {
  assert.equal(depthOf(0, null), 1)
  assert.equal(depthOf(0, FAST_MS), 1)
  assert.equal(depthOf(0, SLOW_MS), 2)
  assert.equal(depthOf(1, SLOW_MS), 2)
  assert.equal(depthOf(4, FAST_MS), 4)
  assert.equal(depthOf(4, SLOW_MS), 5)
  assert.equal(depthOf(4, Number.POSITIVE_INFINITY), 5)
})

test('depth policy: host memory is the only ceiling, and depth never falls as demand or boot time grows', () => {
  const hostBytes = 16 * GIB
  const poolBytes = hostBytes * LAB_FORK_STANDBY_HOST_MEMORY_SHARE
  for (const forkBytes of [GIB / 4, GIB, LAB_PRIMARY_DEFAULT_MEMORY_BYTES, 3 * GIB]) {
    const fitting = Math.floor(poolBytes / forkBytes)
    let previous = 0
    for (let demand = 0; demand <= 2 * fitting; demand++) {
      const fast = depthOf(demand, FAST_MS, forkBytes, hostBytes)
      const slow = depthOf(demand, SLOW_MS, forkBytes, hostBytes)
      assert.ok(fast >= previous && slow >= fast, `monotonic at demand ${demand}`)
      assert.ok(slow * forkBytes <= poolBytes, 'the idle sets fit the host share')
      previous = fast
    }
    assert.equal(previous, fitting, 'demand past the ceiling fills it exactly')
  }
  // A fork larger than the share (or an unusable estimate or host reading) still keeps the one default standby.
  for (const forkBytes of [poolBytes, 2 * poolBytes, 0, NaN])
    assert.equal(depthOf(9, SLOW_MS, forkBytes, hostBytes), 1)
  for (const unread of [0, NaN]) assert.equal(depthOf(9, SLOW_MS, GIB, unread), 1)
})

test('fast boot, one worker: exactly one standby through back-to-back rounds', async t => {
  const h = harness(t)
  await h.prewarm(FAST_MS, new AbortController().signal)
  assert.equal(h.launched(), 1, 'no second standby')
  for (let round = 1; round <= 3; round++) {
    const outcome = await h.state.fork(RUN, SIGNAL())
    assert.equal(forkIdOf(outcome), `f${round}`)
    assert.equal(h.launched(), round + 1, 'one refill per checkout')
    await h.boot(round + 1, FAST_MS)
    assert.equal(h.launched(), round + 1, 'the refill armed no second standby')
    if (outcome.kind === 'forked') await outcome.fork.dispose()
  }
})

test('slow boot: two standbys serve back-to-back checkouts, and held forks deepen the refill', async t => {
  const h = harness(t)
  await h.prewarm(SLOW_MS, new AbortController().signal)
  assert.equal(h.launched(), 2, 'the slow first boot armed a second standby')
  await h.boot(2, SLOW_MS)
  assert.equal(h.launched(), 2, 'no demand: never more than two standbys')
  // No launch boots between these two checkouts: both forks were already warm.
  assert.equal(forkIdOf(await h.state.fork(RUN, SIGNAL())), 'f1')
  assert.equal(h.launched(), 3, 'one held fork: two standbys')
  assert.equal(forkIdOf(await h.state.fork(RUN, SIGNAL())), 'f2')
  assert.equal(h.launched(), 5, 'two held forks: three refills in flight together')
  // A third caller claims the oldest warming refill instead of launching cold.
  const third = h.state.fork(RUN, SIGNAL())
  await settle()
  assert.equal(h.launched(), 5)
  await h.boot(3, SLOW_MS)
  assert.equal(forkIdOf(await third), 'f3')
  assert.equal(h.launched(), 7, 'the claimed standby is refilled, one deeper')
})

/** `workers` concurrent checkouts, asked while the first standby still boots. */
async function concurrentCheckouts(h: ReturnType<typeof harness>, workers: number) {
  const ready = h.state.prewarm(RUN, new AbortController().signal)
  const forks = Array.from({ length: workers }, () => h.state.fork(RUN, SIGNAL()))
  await settle()
  return { ready, forks }
}

test('checkouts waiting on a cold start scale the first refill past two: each claims a warming fork', async t => {
  const h = harness(t)
  const { ready, forks } = await concurrentCheckouts(h, 4)
  assert.equal(h.launched(), 4, 'one launch per waiting worker')
  for (let at = 1; at <= 4; at++) await h.boot(at, 1)
  assert.deepEqual(await ready, { kind: 'ready' })
  assert.equal(new Set((await Promise.all(forks)).map(forkIdOf)).size, 4)
  assert.equal(h.launched(), 8, 'four held forks: four standbys warm for the next rounds')
})

test('concurrent demand never keeps more idle forks than the host memory left fits', async t => {
  const h = harness(t, 3 * GIB, 24 * GIB)
  const { forks } = await concurrentCheckouts(h, 4)
  const cold = 4 // every worker is served: checked-out forks are never capped
  assert.equal(h.launched(), cold)
  for (let at = 1; at <= cold; at++) await h.boot(at, SLOW_MS)
  await Promise.all(forks)
  const leftBytes = (24 - cold * 3) * GIB
  const fitting = Math.floor((leftBytes * LAB_FORK_STANDBY_HOST_MEMORY_SHARE) / (3 * GIB))
  assert.equal(h.launched() - cold, fitting)
})

test('a drained DB pool pauses refill while another standby lives, and the next checkout resumes it', async t => {
  const h = harness(t)
  await h.prewarm(FAST_MS, new AbortController().signal)
  assert.equal(forkIdOf(await h.state.fork(RUN, SIGNAL())), 'f1')
  await h.boot(2, SLOW_MS) // slow: one more standby, f3
  assert.equal(h.launched(), 3)
  h.drainPool(true)
  assert.equal(forkIdOf(await h.state.fork(RUN, SIGNAL())), 'f2') // demand 2: two more refills, both refused
  await settle()
  assert.equal(h.refused(), 2, 'a refused refill is not retried on its own')
  h.drainPool(false)
  await h.boot(3, SLOW_MS)
  assert.equal(h.launched(), 5, 'the standby that armed resumed the refill')
  assert.equal(forkIdOf(await h.state.fork(RUN, SIGNAL())), 'f3')
})

test('a run whose boots turn fast drops the extra standby', async t => {
  const h = harness(t)
  await h.prewarm(SLOW_MS, new AbortController().signal)
  await h.boot(2, 5)
  const first = await h.state.fork(RUN, SIGNAL())
  assert.equal(forkIdOf(first), 'f1')
  assert.equal(h.launched(), 2, 'the remaining ready standby is the whole depth')
  if (first.kind === 'forked') await first.fork.dispose()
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
  // The next cold fork works, so the standbys come back: two held forks, slow boots.
  const cold = h.state.fork(RUN, SIGNAL())
  await settle()
  await h.boot(3, SLOW_MS)
  assert.equal(forkIdOf(await cold), 'f3')
  assert.equal(h.launched(), 6)
  await h.state.disposeRun(RUN)
  assert.deepEqual([...h.running], [])
  assert.deepEqual(h.cancelled, ['f4', 'f5', 'f6'])
  assert.deepEqual(h.droppedWith, [[]])
})
