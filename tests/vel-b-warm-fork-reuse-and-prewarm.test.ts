/**
 * The standby refill at checkout (`<5s`, `$0`, zero LLM): claiming a ready standby boots its replacement at once, beside
 * the round, within the memory ceiling; an aborted caller's fork is discarded, never handed on; and closing with a fork
 * checked out and a refill in flight leaves nothing behind. Real seam: `LabForkPool`; the launcher is scripted.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import type { ForkReadmission } from '../src/server/runtime/lab/lab-fork-pg-route.ts'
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
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { FRESH_STATE, pooledLaunch, testForkSizing } from './helpers/fork-db-ports.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const settle = (): Promise<void> => new Promise(resolve => setImmediate(resolve))
const RUN = 'run-vel-b'
const GIB = 1024 ** 3

/** The real run state over a scripted launcher: each launch and re-admission parks until the test lets it through. */
function pool(t: TestContext, forkBytes = GIB, hostBytes = 64 * GIB) {
  const boots: PromiseWithResolvers<void>[] = []
  const resources = new Set<string>()
  let clock = 0
  let admit: Promise<ForkReadmission> = Promise.resolve({ kind: 'admitted' })
  const state = new LabForkPool<StartedUniverse, ForkTemplateKey, LaunchedForkUniverse>({
    s0: new S0Ledger(),
    originOf: () => 'http://127.0.0.1:3000',
    label: 'lab fork',
    now: () => clock,
    start: async () => ({ kind: 'ready' }),
    exec: {
      listSqliteFiles: noSqliteSearch,
      run: argv => Promise.reject(new Error(`no engine to run ${argv.join(' ')}`)),
    },
    survey: async () => ({ kind: 'forkable', volatileSiblings: [] }),
    keyOf: () => ({ id: 'template' }),
    gradeOf: () => 'independent_boot',
    sizing: testForkSizing(forkBytes, () => {
      const booted = [...resources].filter(r => r.endsWith(':container')).length
      return hostBytes - booted * forkBytes
    }),
    launch: async (
      _run,
      _started,
      _key,
      _grade,
      signal,
    ): Promise<PoolLaunchOutcome<LaunchedForkUniverse>> => {
      const boot = Promise.withResolvers<void>()
      const forkId = `f${boots.push(boot)}`
      // The volume exists from the launch's first step, the container once it booted.
      resources.add(`${forkId}:volume`)
      const dispose = async (): Promise<void> => {
        resources.delete(`${forkId}:container`)
        resources.delete(`${forkId}:volume`)
      }
      const onAbort = (): void => boot.reject(signal.reason)
      signal.addEventListener('abort', onAbort, { once: true })
      try {
        await boot.promise
      } catch (error) {
        await dispose()
        throw error
      } finally {
        signal.removeEventListener('abort', onAbort)
      }
      resources.add(`${forkId}:container`)
      return pooledLaunch(
        {
          ...{ forkId: labForkIds.of(forkId), backend: 'cloned_server', sql: { kind: 'none' } },
          ...{ origin: 'http://127.0.0.1:4100', containerName: forkId },
          fsSentinel: { kind: 'not_armed' },
        },
        dispose,
        () => admit,
      )
    },
    dropStarted: async () => {},
  })
  t.after(() => state.disposeAll())
  return {
    ...{ state, resources },
    launched: () => boots.length,
    holdReadmission: (held: Promise<ForkReadmission>) => void (admit = held),
    async boot(at: number): Promise<void> {
      boots[at - 1]!.resolve()
      await settle()
    },
    /** Prewarm and boot the first standby in `ms`; the clock then stands still. */
    async prewarm(ms = 0): Promise<void> {
      const ready = state.prewarm(RUN, new AbortController().signal)
      await settle()
      clock += ms
      await this.boot(1)
      assert.deepEqual(await ready, { kind: 'ready' })
    },
  }
}

const forkOf = (outcome: LabForkOutcome) =>
  outcome.kind === 'forked' ? outcome.fork : assert.fail(JSON.stringify(outcome))

describe('claiming a ready standby boots its replacement at once', () => {
  it('the replacement boots while the taken fork is re-admitted', async t => {
    const p = pool(t)
    await p.prewarm()
    const admission = Promise.withResolvers<ForkReadmission>()
    p.holdReadmission(admission.promise)
    const checkout = p.state.fork(RUN, AbortSignal.timeout(4_000), FRESH_STATE)
    await settle()
    assert.equal(p.launched(), 2, 'one boot per claim')
    admission.resolve({ kind: 'admitted' })
    const held = forkOf(await checkout)
    assert.equal(held.forkId, 'f1')
    assert.equal(p.launched(), 2, 'its delivery boots nothing more')
    await p.boot(2)
    // `f1` was never released: the next round already has a warm fork.
    assert.equal(
      forkOf(await p.state.fork(RUN, AbortSignal.timeout(4_000), FRESH_STATE)).forkId,
      'f2',
    )
  })

  it('a burst of checkouts never keeps more idle forks than the host memory left beside them fits', async t => {
    const p = pool(t, 4 * GIB, 32 * GIB)
    await p.prewarm(1_000)
    for (let at = 1; at <= 4; at++) {
      assert.equal(
        forkOf(await p.state.fork(RUN, AbortSignal.timeout(4_000), FRESH_STATE)).forkId,
        `f${at}`,
      )
      const idle = p.launched() - at
      assert.ok((idle + at) * 4 <= 32, `${idle} idle after ${at} checkouts`)
      await p.boot(at + 1)
    }
    assert.equal(
      p.launched(),
      7,
      'four arrivals within one boot want five standbys: three leave a reserve',
    )
  })

  it('closing with a fork held and its refill mid-boot leaks no container or volume', async t => {
    const p = pool(t)
    await p.prewarm()
    forkOf(await p.state.fork(RUN, AbortSignal.timeout(4_000), FRESH_STATE))
    assert.deepEqual([...p.resources].sort(), ['f1:container', 'f1:volume', 'f2:volume'])
    await p.state.disposeRun(RUN)
    assert.deepEqual([...p.resources], [])
    assert.equal(p.launched(), 2, 'teardown refills nothing')
  })

  it('an aborted checkout mid re-admission discards the taken fork: the next one gets its replacement', async t => {
    const p = pool(t)
    await p.prewarm()
    const caller = new AbortController()
    p.holdReadmission(
      new Promise((_, reject) =>
        caller.signal.addEventListener('abort', () => reject(caller.signal.reason)),
      ),
    )
    const checkout = p.state.fork(RUN, caller.signal, FRESH_STATE)
    await settle()
    caller.abort(new Error('round over'))
    await assert.rejects(checkout, /round over/)
    await settle()
    assert.deepEqual([...p.resources], ['f2:volume'], 'nothing of the taken fork is left')
    p.holdReadmission(Promise.resolve({ kind: 'admitted' }))
    const next = p.state.fork(RUN, AbortSignal.timeout(4_000), FRESH_STATE)
    await p.boot(2)
    assert.equal(forkOf(await next).forkId, 'f2')
    await p.state.disposeRun(RUN)
    assert.deepEqual([...p.resources], [])
  })
})
