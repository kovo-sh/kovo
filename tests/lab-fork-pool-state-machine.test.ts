/**
 * The lab fork pool (`lab-fork-pool.ts`) and fork lifetime (`lab-fork-lifetime.ts`) over a scripted container engine:
 * only the engine edge (launch, `docker inspect` / `stats` / `rm`) is simulated, and every fork carries the host work a
 * live one does (a DB call, an RSS sample, a sensor release), bound through the production seams.
 *
 * The simulated engine enforces the contract itself: it throws on a second universe start (`lab universe already
 * started`), and records a violation for a container removed while host work still reads it.
 */
import { labForkIds, textOf } from '../src/server/core/ids/lab-ids.ts'
import { testForkSizing, FRESH_STATE, OWN_BOOT } from './helpers/fork-db-ports.ts'
import assert from 'node:assert/strict'
import { channel } from 'node:diagnostics_channel'
import { setTimeout as delay } from 'node:timers/promises'
import { test } from 'node:test'
import {
  createContractScope,
  currentContractScope,
  withContractScope,
  type ContractScope,
} from '../src/server/core/contracts/index.ts'
import type { TestContext } from 'node:test'
import {
  forkBoundExecutor,
  openForkLifetime,
  readForkVitality,
} from '../src/server/runtime/lab/lab-fork-lifetime.ts'
import { ok } from '../src/server/core/fx/result.ts'
import { LabForkRssLedger, measureForkSetRss } from '../src/server/runtime/lab/lab-fork-memory.ts'
import { LabForkPool } from '../src/server/runtime/lab/lab-fork-pool.ts'
import type {
  ForkReapOutcome,
  PooledFork,
  PooledUniverse,
  PoolForkOutcome,
  PoolLaunchOutcome,
} from '../src/server/runtime/lab/lab-fork-pool-types.ts'
import { openRunSensorJournal } from '../src/server/runtime/lab/lab-runner-sensors.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import type { S0Finding } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { FORWARDER_CLOSE_GRACE_MS } from '../src/server/runtime/sandbox/container-supervisor-reaper.ts'
import { loopbackSensorDaemon } from './helpers/kovo-sensor-bpf-loopback.ts'
import { testRunSensorJournal } from './helpers/lab-run-sensor-journal.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { bareRefusal } from './helpers/bare-refusal.ts'

const RUN = 'run-pool-a'
const never = (): AbortSignal => new AbortController().signal
const tick = (): Promise<void> => new Promise(resolve => setImmediate(resolve))
async function settle(): Promise<void> {
  for (let i = 0; i < 12; i++) await tick()
}

/** A gate the test opens; opened anyway after it, before the world made later is disposed, so a failure never hangs. */
function gated(t: TestContext): PromiseWithResolvers<void> {
  const gate = Promise.withResolvers<void>()
  t.after(() => gate.resolve())
  return gate
}

type Universe = PooledUniverse
type Fork = PooledFork<Universe>

interface SimContainer {
  state: 'running' | 'exited'
  /** Host calls reading this container now. */
  readers: number
  /** Engine clock of its last vitality read, and of its death. */
  readAt: number
  diedAt: number
}

const abortable = (signal: AbortSignal, onEnd: () => void): Promise<string> =>
  new Promise((_, reject) => {
    const end = (): void => {
      // A killed engine client takes a moment to go.
      setImmediate(() => {
        onEnd()
        reject(signal.reason as Error)
      })
    }
    if (signal.aborted) end()
    else signal.addEventListener('abort', end, { once: true })
  })

/** `pause` runs inside every engine step, so a randomized run interleaves them. */
function world(t: TestContext, pause: () => Promise<void> = async () => {}) {
  const containers = new Map<string, SimContainer>()
  const violations: string[] = []
  const rss = new LabForkRssLedger(() => {})
  const sim = {
    ...{ clock: 0, launches: 0, starts: 0, drops: 0, universe: false },
    template: 'template-a',
    primary: 'primary-a',
    origin: 'http://127.0.0.1:3000' as string | undefined,
    survey: { kind: 'forkable', volatileSiblings: [] } as S0Finding,
    /** Forks whose isolation no longer holds. */
    refused: new Set<string>(),
    /** How many `docker rm` calls the engine refuses next. */
    rmRefusals: 0,
    /** How many universe drops fail next. */
    dropFailures: 0,
    /** Set: a launch waits for it. */
    gate: null as Promise<void> | null,
    failLaunches: 0,
    /** The contract scope each launch ran under. */
    scopes: [] as (ContractScope | null)[],
    /** Set: a hand-over's re-admission waits for it. */
    readmitGate: null as Promise<void> | null,
  }
  const reading = (name: string): (() => void) => {
    const container = containers.get(name)
    if (container === undefined) throw new Error(`Error: No such container: ${name}`)
    container.readers += 1
    return () => void (container.readers -= 1)
  }
  const docker = async (args: string[], signal: AbortSignal = never()): Promise<string> => {
    assertSandboxRuleArgv(args, 'lab')
    const names = args.filter(arg => arg.startsWith('kovo-lab-fork-'))
    if (args[0] === 'stats') {
      const done = names.map(reading)
      return abortable(signal, () => done.forEach(end => end()))
    }
    await pause()
    signal.throwIfAborted()
    return names
      .map(name => {
        const container = containers.get(name)
        if (container === undefined) throw new Error(`Error: No such container: ${name}`)
        container.readAt = ++sim.clock
        return `/${name}\t${container.state}\n`
      })
      .join('')
  }
  const remove = async (name: string): Promise<ForkReapOutcome> => {
    const container = containers.get(name)
    if (container === undefined) return { kind: 'gone', faults: [] }
    if (container.readers > 0) violations.push(`${name} removed under ${container.readers} readers`)
    await pause()
    if (sim.rmRefusals > 0) {
      sim.rmRefusals -= 1
      return { kind: 'retained', remaining: [name], errors: [new Error(`rm ${name} refused`)] }
    }
    containers.delete(name)
    return { kind: 'gone', faults: [] }
  }
  const pool = new LabForkPool<
    { readonly kind: 'ready' },
    { readonly id: string; readonly primary: string },
    Universe
  >({
    label: 'lab fork',
    now: () => 0,
    s0: new S0Ledger(),
    exec: {
      listSqliteFiles: noSqliteSearch,
      run: argv => Promise.reject(new Error(`no engine to run ${argv.join(' ')}`)),
    },
    originOf: () => sim.origin,
    keyOf: () =>
      sim.origin === undefined ? undefined : { id: sim.template, primary: sim.primary },
    gradeOf: () => 'independent_boot',
    sizing: testForkSizing(),
    survey: async () => (await pause(), sim.survey),
    start: async (_runId, signal) => {
      sim.starts += 1
      if (sim.universe) throw new Error('lab universe already started')
      sim.universe = true
      await pause()
      signal.throwIfAborted()
      return { kind: 'ready' }
    },
    dropStarted: async () => {
      await pause()
      if (sim.universe) sim.drops += 1
      sim.universe = false
      if (sim.dropFailures === 0) return
      sim.dropFailures -= 1
      throw new Error('S_0 drop refused')
    },
    launch: async (runId, _started, _key, _grade, signal): Promise<PoolLaunchOutcome<Universe>> => {
      const name = `kovo-lab-fork-${++sim.launches}`
      sim.scopes.push(currentContractScope())
      if (sim.gate !== null) await sim.gate
      await pause()
      signal.throwIfAborted()
      if (sim.failLaunches > 0) {
        sim.failLaunches -= 1
        throw new Error(`launch ${name} failed`)
      }
      if (!sim.universe) violations.push(`${name} launched without a universe`)
      containers.set(name, { state: 'running', readers: 0, readAt: 0, diedAt: 0 })
      const lifetime = openForkLifetime(labForkIds.of(name), () => remove(name))
      rss.sampleWithin(runId, 'independent_boot', lifetime, s =>
        measureForkSetRss(docker, [name], s),
      )
      return {
        kind: 'launched',
        lease: {
          universe: { forkId: labForkIds.of(name), entropy: OWN_BOOT },
          lifetime,
          vitality: s => readForkVitality(docker, [name], s),
          readmit: async s => {
            await sim.readmitGate
            await pause()
            s.throwIfAborted()
            return sim.refused.has(name)
              ? { kind: 'unavailable', reason: 'fork_peers_unattested' }
              : { kind: 'admitted' }
          },
        },
      }
    },
  })
  t.after(() => pool.disposeAll())
  return {
    ...{ sim, pool, containers, violations },
    kill(name: string): void {
      const container = containers.get(name)
      if (container?.state !== 'running') return
      container.state = 'exited'
      container.diedAt = ++sim.clock
    },
    /** Keep one DB call open on the fork, as a snapshot port does mid-round. */
    query(fork: Fork): Promise<string> {
      const exec = forkBoundExecutor(
        {
          run: (_argv, signal) => abortable(signal, reading(textOf(fork.forkId))),
          listSqliteFiles: noSqliteSearch,
          readSession: HERMETIC_READS,
        },
        fork.lifetime,
      )
      return exec.run(['exec', textOf(fork.forkId), 'psql'], never())
    },
  }
}

function forkOf(outcome: PoolForkOutcome<Universe>): Fork {
  assert.ok(outcome.kind === 'forked', JSON.stringify(outcome))
  return outcome.fork
}

test('a dead or refused standby is closed and never handed out, and its claim boots the replacement', async t => {
  const gate = gated(t)
  const w = world(t)
  assert.deepEqual(await w.pool.prewarm(RUN, never()), { kind: 'ready' })
  w.kill('kovo-lab-fork-1')
  const delivered: unknown[] = []
  const onAlive = (message: unknown): void => void delivered.push(message)
  channel('lab.fork.handover_alive').subscribe(onAlive)
  t.after(() => channel('lab.fork.handover_alive').unsubscribe(onAlive))

  w.sim.readmitGate = gate.promise
  const pending = w.pool.fork(RUN, never(), FRESH_STATE)
  await settle()
  assert.deepEqual(await w.pool.prewarm(RUN, never()), { kind: 'ready' })
  assert.equal(w.sim.launches, 2, 'the claim booted the replacement, before any hand-over')
  gate.resolve()
  const fork = forkOf(await pending)
  assert.equal(fork.forkId, 'kovo-lab-fork-2', 'the replacement went to the same checkout')
  assert.deepEqual(delivered, [{ runId: RUN, forkId: fork.forkId }])
  await settle()
  assert.equal(w.containers.has('kovo-lab-fork-1'), false, 'the dead standby was reaped')
  assert.equal(w.sim.launches, 3, 'one boot per claim')

  w.sim.refused.add('kovo-lab-fork-3')
  assert.equal(forkOf(await w.pool.fork(RUN, never(), FRESH_STATE)).forkId, 'kovo-lab-fork-4')
})

test("every boot reports into its run's contract scope, whoever wakes the queue", async t => {
  const [owner, stranger] = [0, 1].map(() =>
    createContractScope({ kind: 'enforce', expectDiagnostics: [] }),
  )
  assert.ok(owner !== undefined && stranger !== undefined)
  const w = world(t)
  await withContractScope(owner, () => w.pool.prewarm(RUN, never()))
  await withContractScope(stranger, () => w.pool.fork(RUN, never(), FRESH_STATE))
  await settle()
  assert.ok(w.sim.launches > 1, "the stranger's claim booted a replacement")
  assert.ok(w.sim.scopes.every(scope => scope === owner))
  await withContractScope(stranger, () => w.pool.disposeRun(RUN))
  owner.assertClean() // every fork of the ended run is accounted for
  stranger.assertClean()
})

test('vitality: a missing or stopped container is dead, an engine that gives no answer rejects', async () => {
  const set = ['kovo-lab-fork-a', 'kovo-lab-pg-a']
  const answers = (out: string) => async (args: string[]) => {
    assertSandboxRuleArgv(args, 'lab')
    return out
  }
  const running = `/${set[0]}\trunning\n/${set[1]}\trunning\n`
  assert.deepEqual(await readForkVitality(answers(running), set, never()), { kind: 'alive' })
  const listed = answers(running.replace('running\n/', 'exited\n/'))
  const exited = async (args: string[]) => {
    if (args[0] === 'logs') return ''
    if (args.includes('{{json .Config.Env}}')) return '[]'
    if (args.includes('{{json .State}}'))
      return JSON.stringify({ Status: 'exited', ExitCode: 137, OOMKilled: true })
    return listed(args)
  }
  const state = 'status=exited exitCode=137 oomKilled=true; logs: (empty)'
  assert.deepEqual(await readForkVitality(exited, set, never()), {
    ...{ kind: 'dead', container: set[0] },
    detail: `container is exited (lab container ${set[0]}: ${state})`,
  })
  const gone = await readForkVitality(
    () => Promise.reject(new Error(`Error: No such container: ${set[1]}`)),
    set,
    never(),
  )
  assert.ok(gone.kind === 'dead' && gone.container === set[1])
  const down = () => Promise.reject(new Error('Cannot connect to the Docker daemon'))
  await assert.rejects(readForkVitality(down, set, never()), /Cannot connect/)
  await assert.rejects(
    readForkVitality(answers(`/${set[0]}\trunning\n`), set, never()),
    /did not answer for kovo-lab-pg-a/,
  )
})

test('disposeRun ends and awaits the DB calls and samples of a held fork before it removes anything', async t => {
  const w = world(t)
  const fork = forkOf(await w.pool.fork(RUN, never(), FRESH_STATE))
  const query = assert.rejects(w.query(fork), /being torn down/)
  assert.equal(w.containers.get(textOf(fork.forkId))?.readers, 2, 'the query and the RSS sample')
  await w.pool.disposeRun(RUN)
  await query
  assert.deepEqual(w.violations, [])
  assert.equal(w.containers.size, 0)
  await assert.rejects(w.query(fork), /being torn down/, 'nothing new starts on a closed fork')
})

test('a lifetime runs each hook once, late ones at once, and reports a failed one beside the reap', async () => {
  const log: string[] = []
  let refusals = 1
  const scope = openForkLifetime(labForkIds.of('f'), async () => {
    log.push('reap')
    if (refusals-- > 0) throw new Error('daemon busy')
    return { kind: 'gone', faults: [] }
  })
  scope.onBeforeTeardown(async () => {
    await settle()
    log.push('drained')
    scope.onBeforeTeardown(() => void log.push('late'))
    throw new Error('hook failed')
  })
  const first = scope.close()
  assert.equal(scope.close(), first, 'single-flight')
  const retained = await first
  assert.ok(retained.kind === 'retained')
  assert.deepEqual(retained.remaining, ['f'])
  assert.deepEqual(log, ['drained', 'late', 'reap'])
  const gone = await scope.close()
  assert.ok(gone.kind === 'gone')
  assert.deepEqual(gone.faults.map(String), ['Error: hook failed'])
  assert.equal(await scope.close(), gone, 'gone is final')
  assert.deepEqual(log, ['drained', 'late', 'reap', 'reap'])
})

test('a DB client that outlives its kill holds the removal for the grace only, and is reported', async () => {
  const scope = openForkLifetime(labForkIds.of('f'), async () => ({ kind: 'gone', faults: [] }))
  const exec = forkBoundExecutor(
    {
      run: () => new Promise<string>(() => {}),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    scope,
  )
  void exec.run(['exec', 'kovo-lab-pg-a', 'psql'], never())
  const outcome = await scope.close()
  assert.ok(outcome.kind === 'gone')
  assert.match(
    String(outcome.faults[0]),
    new RegExp(`still running ${FORWARDER_CLOSE_GRACE_MS} ms`),
  )
})

test('a search for SQLite files ends with the fork, as every other call to its engine does', async () => {
  const scope = openForkLifetime(labForkIds.of('f'), async () => ({ kind: 'gone', faults: [] }))
  const search = { shows: 'folder', argv: ['cp', 'kovo-lab-fork-1:/data', '-'] } as const
  const ends: unknown[] = []
  const exec = forkBoundExecutor(
    {
      run: async () => assert.fail('a search is no plain command'),
      listSqliteFiles: async ({ argv }, signal) => {
        await delay(60_000, null, { signal }).catch(() => ends.push(argv))
        return signal.reason instanceof Error ? Promise.reject(signal.reason) : ok([])
      },
      readSession: HERMETIC_READS,
    },
    scope,
  )
  const listed = assert.rejects(exec.listSqliteFiles(search, never()), /being torn down/)
  assert.deepEqual(await scope.close(), { kind: 'gone', faults: [] })
  assert.deepEqual(ends, [search.argv], 'the removal waited for it')
  await listed
  await assert.rejects(exec.listSqliteFiles(search, never()), /being torn down/)
})

test('a refused removal is retained: dispose rejects, and disposeRun reaps it even after the run ended', async t => {
  const w = world(t)
  const fork = forkOf(await w.pool.fork(RUN, never(), FRESH_STATE))
  w.sim.rmRefusals = 2
  await assert.rejects(fork.dispose(), /rm kovo-lab-fork-1 refused/)
  await assert.rejects(w.pool.disposeRun(RUN), /rm kovo-lab-fork-1 refused/)
  assert.equal(w.sim.universe, false, 'the universe is dropped all the same')
  assert.equal(w.containers.size, 1)
  await w.pool.disposeRun(RUN)
  assert.equal(w.containers.size, 0)
  await fork.dispose()
})

test('a replaced primary retires its universe: S_0 is dropped and the next caller starts afresh', async t => {
  const w = world(t)
  w.sim.survey = { kind: 'unsettled', fault: 'fork_primary_drifted', detail: 'replaced' }
  const refusal = { kind: 'unavailable', reason: 'fork_primary_drifted' }
  assert.deepEqual(bareRefusal(await w.pool.fork(RUN, never(), FRESH_STATE)), refusal)
  assert.deepEqual([w.sim.starts, w.sim.drops], [1, 1])
  w.sim.survey = { kind: 'forkable', volatileSiblings: [] }
  await w.pool.prewarm(RUN, never())
  // Another target: its idle standby goes with the universe, before anyone starts the next one.
  w.sim.origin = 'http://127.0.0.1:3001'
  const moved = { kind: 'unavailable', reason: 'template_retargeting' }
  assert.deepEqual(bareRefusal(await w.pool.fork(RUN, never(), FRESH_STATE)), moved)
  assert.deepEqual([w.sim.starts, w.sim.drops, w.containers.size], [2, 2, 0])
  // A fork a caller still holds keeps its universe; the next call after its dispose retires it.
  const held = forkOf(await w.pool.fork(RUN, never(), FRESH_STATE))
  assert.equal(w.sim.starts, 3)
  w.sim.origin = 'http://127.0.0.1:3002'
  assert.deepEqual(bareRefusal(await w.pool.fork(RUN, never(), FRESH_STATE)), moved)
  assert.deepEqual([w.sim.drops, w.containers.size], [2, 1])
  await held.dispose()
  assert.deepEqual(bareRefusal(await w.pool.fork(RUN, never(), FRESH_STATE)), moved)
  assert.equal(w.sim.drops, 3)
})

test('a retirement that fails still answers its caller, and the next disposeRun reports the failure once', async t => {
  const w = world(t)
  const drifted = { kind: 'unavailable', reason: 'fork_primary_drifted' }
  w.sim.survey = { kind: 'unsettled', fault: 'fork_primary_drifted', detail: 'replaced' }
  w.sim.dropFailures = 1
  assert.deepEqual(bareRefusal(await w.pool.fork(RUN, never(), FRESH_STATE)), drifted)
  await assert.rejects(w.pool.disposeRun(RUN), /S_0 drop refused/)
  await w.pool.disposeRun(RUN)
  // One left by a retirement is reported beside whatever the run started since leaves.
  w.sim.dropFailures = 2
  assert.deepEqual(bareRefusal(await w.pool.fork(RUN, never(), FRESH_STATE)), drifted)
  w.sim.survey = { kind: 'forkable', volatileSiblings: [] }
  await w.pool.prewarm(RUN, never())
  await assert.rejects(w.pool.disposeRun(RUN), (error: AggregateError) => error.errors.length === 2)
  await w.pool.disposeAll()
})

test('an aborted caller leaves the boot it waited for to the run', async t => {
  const boot = gated(t)
  const w = world(t)
  w.sim.gate = boot.promise
  const ready = w.pool.prewarm(RUN, never())
  const caller = new AbortController()
  const claimed = assert.rejects(w.pool.fork(RUN, caller.signal, FRESH_STATE), /caller left/)
  await settle()
  caller.abort(new Error('caller left'))
  await claimed
  boot.resolve()
  assert.deepEqual(await ready, { kind: 'ready' })
  assert.equal(forkOf(await w.pool.fork(RUN, never(), FRESH_STATE)).forkId, 'kovo-lab-fork-1')
})

test('a fork whose caller left mid hand-over is torn down, never handed to anyone else', async t => {
  const readmit = gated(t)
  const w = world(t)
  assert.deepEqual(await w.pool.prewarm(RUN, never()), { kind: 'ready' })
  w.sim.readmitGate = readmit.promise
  const caller = new AbortController()
  const claimed = assert.rejects(w.pool.fork(RUN, caller.signal, FRESH_STATE), /caller left/)
  await settle()
  caller.abort(new Error('caller left'))
  readmit.resolve()
  await claimed
  await settle()
  assert.equal(w.containers.has('kovo-lab-fork-1'), false)
  assert.notEqual(forkOf(await w.pool.fork(RUN, never(), FRESH_STATE)).forkId, 'kovo-lab-fork-1')
})

test('a failed standby launch is retried once cold by the caller that waited for it', async t => {
  const boot = gated(t)
  const w = world(t)
  w.sim.gate = boot.promise
  w.sim.failLaunches = 1
  void w.pool.prewarm(RUN, never()).catch(() => undefined)
  const waiting = w.pool.fork(RUN, never(), FRESH_STATE)
  await settle()
  boot.resolve()
  assert.equal(forkOf(await waiting).forkId, 'kovo-lab-fork-2')
})

test('a sensor daemon that never answers watch_remove holds a release for the grace only', async t => {
  if (process.platform !== 'linux') return t.skip('cgroup v2 only')
  const daemon = await loopbackSensorDaemon(t, {
    before: (request, socket) => {
      if (request.op === 'watch_remove') socket.cork() // its answer never leaves the daemon
    },
  })
  const source = { ...testRunSensorJournal(undefined, daemon.socketPath), signal: t.signal }
  const sensors = await openRunSensorJournal(source, {
    containers: ['app-a'],
    docker: async () => `${process.pid}\n`,
    fsSentinelRoots: [],
    attachDbWireJournal: () => () => {},
  })
  const { release } = await sensors.watchFork(['kovo-lab-fork-1'], t.signal)
  await release()
  const { socket } = await daemon.client
  socket.uncork() // the late answer changes nothing: the release was already counted
  await settle()
  const { forkCgroups } = await sensors.close()
  assert.deepEqual([forkCgroups.watched, forkCgroups.unwatched, forkCgroups.refused], [1, 0, 1])
  assert.match(forkCgroups.lastRefusal ?? '', /watch_remove unanswered/)
})

/** Deterministic PRNG (mulberry32): a failing seed replays. */
function prng(seed: number): (below: number) => number {
  let a = seed
  return below => {
    a = (a + 0x6d2b79f5) | 0
    let x = Math.imul(a ^ (a >>> 15), 1 | a)
    x = (x + Math.imul(x ^ (x >>> 7), 61 | x)) ^ x
    return ((x ^ (x >>> 14)) >>> 0) % below
  }
}

test('randomized interleavings: no dead hand-over, no early removal, no second start, no leak', async t => {
  let delivered = 0
  let retained = 0
  for (let seed = 1; seed <= 150; seed++) {
    const at = `seed ${seed}`
    const rand = prng(seed)
    const w = world(t, async () => {
      for (let n = rand(4); n > 0; n--) await tick()
    })
    const { sim, pool } = w
    const held: Fork[] = []
    const pending: Promise<void>[] = []
    const checkout = async (signal: AbortSignal): Promise<void> => {
      const outcome = await pool.fork(RUN, signal, FRESH_STATE)
      if (outcome.kind !== 'forked') return
      const { fork } = outcome
      delivered += 1
      const container = w.containers.get(textOf(fork.forkId))
      // Gone already only when a disposal that raced the delivery reaped it.
      if (container === undefined) return assert.ok(fork.lifetime.signal.aborted, at)
      const died = container.state === 'exited' && container.diedAt < container.readAt
      assert.equal(died, false, `${at}: ${fork.forkId} handed out dead`)
      held.push(fork)
      if (!fork.lifetime.signal.aborted) w.query(fork).catch(() => undefined)
    }
    const expected = /caller left|disposed|refused|launch .* failed|died before|No such container/
    const tolerate = (work: Promise<unknown>): void =>
      void pending.push(
        work.then(
          () => undefined,
          (error: unknown) => {
            const errors = error instanceof AggregateError ? error.errors : [error]
            const causes = errors.map((e: Error) => `${e.message} ${String(e.cause ?? '')}`)
            for (const cause of causes) assert.match(cause, expected, at)
          },
        ),
      )
    for (let step = 0; step < 40; step++) {
      const alive = [...w.containers.keys()]
      switch (rand(12)) {
        case 0:
        case 1: {
          const standby = new AbortController()
          tolerate(pool.prewarm(RUN, standby.signal))
          if (rand(4) === 0) setImmediate(() => standby.abort(new Error('caller left')))
          break
        }
        case 2:
        case 3:
        case 4:
          tolerate(checkout(never()))
          break
        case 5: {
          const caller = new AbortController()
          tolerate(checkout(caller.signal))
          for (let n = rand(8); n > 0; n--) await tick()
          caller.abort(new Error('caller left'))
          break
        }
        case 6:
          if (alive.length > 0) w.kill(alive[rand(alive.length)]!)
          break
        case 7:
          if (alive.length > 0) sim.refused.add(alive[rand(alive.length)]!)
          break
        case 8:
          sim.template = `template-${step}`
          sim.origin = `http://127.0.0.1:${3000 + rand(2)}`
          break
        case 9:
          if (rand(2) === 0) sim.rmRefusals += 1
          else sim.failLaunches += 1
          break
        case 10: {
          const fork = held.splice(rand(held.length + 1), 1)[0]
          if (fork !== undefined)
            tolerate(fork.dispose().catch(e => ((retained += 1), Promise.reject(e))))
          break
        }
        default:
          if (rand(3) === 0) tolerate(pool.disposeRun(RUN))
      }
      for (let n = rand(6); n > 0; n--) await tick()
    }
    tolerate(pool.disposeRun(RUN))
    await Promise.all(pending)
    sim.rmRefusals = 0
    await pool.disposeRun(RUN).catch(() => undefined)
    await pool.disposeRun(RUN)
    assert.deepEqual(w.violations, [], at)
    assert.deepEqual([...w.containers.keys()], [], `${at}: leaked containers`)
    assert.equal(sim.universe, false, `${at}: leaked S_0`)
    assert.equal(sim.starts, sim.drops, `${at}: every start dropped once`)
  }
  assert.ok(
    delivered > 150 && retained > 0,
    `the walk reaches the states: ${delivered}, ${retained}`,
  )
})
