/**
 * The REAL `LabForkPool` over a scripted engine edge: each launch parks until the test boots it, the engine's monotonic
 * clock advances by that boot's cost, and every booted fork takes its memory out of the host's.
 */
import assert from 'node:assert/strict'
import type { TestContext } from 'node:test'
import { labForkIds } from '../../src/server/core/ids/lab-ids.ts'
import type {
  LabForkOutcome,
  LabForkUniverse,
  LaunchedForkUniverse,
} from '../../src/server/runtime/lab/lab-fork-coordinator.ts'
import { LabForkPool } from '../../src/server/runtime/lab/lab-fork-pool.ts'
import type {
  ForkTemplateKey,
  PoolLaunchOutcome,
  StartedUniverse,
} from '../../src/server/runtime/lab/lab-fork-pool-types.ts'
import { S0Ledger } from '../../src/server/runtime/lab/lab-s0-forkability.ts'
import { pooledLaunch, testForkSizing, FRESH_STATE } from './fork-db-ports.ts'
import { noSqliteSearch } from './hermetic-db-reads.ts'

export const GIB = 1024 ** 3
export const POOL_RUN = 'run-pool-a'

/** Lets every settled launch / teardown continuation run. */
export async function settle(): Promise<void> {
  for (let i = 0; i < 6; i++) await new Promise(resolve => setImmediate(resolve))
}

export const forkOf = (outcome: LabForkOutcome): LabForkUniverse => {
  assert.ok(outcome.kind === 'forked', JSON.stringify(outcome))
  return outcome.fork
}

export interface ScriptedHost {
  readonly forkBytes: number
  readonly hostBytes: number
  readonly hostCpus: number
}

export function scriptedForkPool(t: TestContext, host: Partial<ScriptedHost> = {}) {
  const { hostBytes, hostCpus }: ScriptedHost = {
    ...{ forkBytes: GIB, hostBytes: 64 * GIB, hostCpus: 64 },
    ...host,
  }
  const sim = {
    ...{ clock: 0, forkBytes: host.forkBytes ?? GIB },
    /** `null`: the run's target is away, so every checkout is refused as `template_retargeting`. */
    template: 'template-a' as string | null,
    ...{ peakBoots: 0, leastFreeBytes: hostBytes },
    /** Set: a teardown waits for it once the fork's memory is back. */
    reapGate: null as Promise<void> | null,
  }
  const boots: PromiseWithResolvers<void>[] = []
  const booting = new Set<number>()
  /** Forks that booted and are not disposed yet. */
  const running = new Set<string>()
  const cancelled: string[] = []
  /** Forks still running when the engine dropped the run's start (must always be none). */
  const droppedWith: string[][] = []
  const free = (): number => hostBytes - running.size * sim.forkBytes
  const observe = (): void => {
    sim.peakBoots = Math.max(sim.peakBoots, booting.size)
    sim.leastFreeBytes = Math.min(sim.leastFreeBytes, free() - booting.size * sim.forkBytes)
  }
  const launch = async (signal: AbortSignal): Promise<PoolLaunchOutcome<LaunchedForkUniverse>> => {
    const boot = Promise.withResolvers<void>()
    const at = boots.push(boot)
    const forkId = `f${at}`
    booting.add(at)
    observe()
    const onAbort = (): void => boot.reject(signal.reason)
    signal.addEventListener('abort', onAbort, { once: true })
    try {
      await boot.promise
    } catch (error) {
      if (signal.aborted) cancelled.push(forkId)
      throw error
    } finally {
      booting.delete(at)
      signal.removeEventListener('abort', onAbort)
    }
    running.add(forkId)
    return pooledLaunch(
      {
        ...{ forkId: labForkIds.of(forkId), backend: 'cloned_server', sql: { kind: 'none' } },
        ...{ origin: 'http://127.0.0.1:4100', containerName: forkId },
        fsSentinel: { kind: 'not_armed' },
      },
      async () => {
        assert.ok(running.delete(forkId), `${forkId} disposed once`)
        await sim.reapGate
      },
    )
  }
  const pool = new LabForkPool<StartedUniverse, ForkTemplateKey, LaunchedForkUniverse>({
    s0: new S0Ledger(),
    originOf: () => 'http://127.0.0.1:3000',
    label: 'lab fork',
    now: () => sim.clock,
    start: async () => ({ kind: 'ready' }),
    exec: {
      listSqliteFiles: noSqliteSearch,
      run: argv => Promise.reject(new Error(`no engine to run ${argv.join(' ')}`)),
    },
    survey: async () => ({ kind: 'forkable', volatileSiblings: [] }),
    keyOf: () => (sim.template === null ? undefined : { id: sim.template }),
    gradeOf: () => 'independent_boot',
    sizing: (...args) => testForkSizing(sim.forkBytes, free, hostCpus)(...args),
    launch: (_runId, _started, _key, _grade, signal) => launch(signal),
    dropStarted: async () => void droppedWith.push([...running]),
  })
  t.after(() => pool.disposeAll())
  return {
    ...{ sim, pool, booting, running, cancelled, droppedWith },
    launched: () => boots.length,
    fork: (signal: AbortSignal = AbortSignal.timeout(4_000)) =>
      pool.fork(POOL_RUN, signal, FRESH_STATE),
    /** Boot the `at`-th launch (1-based) after `ms` more on the engine clock. */
    async boot(at: number, ms: number): Promise<void> {
      sim.clock += ms
      boots[at - 1]!.resolve()
      await settle()
    },
    async fail(at: number, message: string): Promise<void> {
      boots[at - 1]!.reject(new Error(message))
      await settle()
    },
    /** Boot everything in flight, one after the other, until nothing boots any more. */
    async bootAll(ms = 1): Promise<void> {
      await settle()
      for (let [at] = booting; at !== undefined; [at] = booting) await this.boot(at, ms)
    },
    /** Prewarm and boot the first standby in `ms`. */
    async prewarm(ms: number, signal: AbortSignal = new AbortController().signal): Promise<void> {
      const ready = pool.prewarm(POOL_RUN, signal)
      await settle()
      assert.equal(boots.length, 1, 'no demand yet: one standby launch')
      await this.boot(1, ms)
      assert.deepEqual(await ready, { kind: 'ready' })
    },
  }
}
