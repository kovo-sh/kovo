/**
 * Warm explore fork reset-reuse and the standby refill at checkout (`<5s`, `$0`, zero LLM).
 *   1. A round that only drifted its fork's DB (a session-touching `GET`) is put back through the fork's reset port, and
 *      the fork serves the next round once its DB reads back as exactly the pre-round digest.
 *   2. Anything else still discards the fork as `db_rows_changed`: no port, a refused or hung reset, a reset that left a
 *      row or a table behind.
 *   3. Delivering a ready standby boots its replacement at once, beside the round, within the memory ceiling; until the
 *      delivery the taken standby still holds its slot, and an aborted caller gives it back.
 *   4. Closing with a fork checked out and a refill (or a checkpoint save) in flight leaves nothing behind.
 * Real seams: `createCodingProveHost` over loopback universes with their own SQLite files, `openForkWarmReset`,
 * `resetWarmPod` and `LabForkPool`; the container engine and the fork launcher are the scripted edges.
 */
import assert from 'node:assert/strict'
import { copyFileSync, mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import type { RuntimeRoundCaller } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import type {
  ClonedServerLive,
  ClonedServerS0,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type { ForkReadmission } from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import { MARIADB_ADAPTER } from '../src/server/runtime/lab/lab-fork-mysql-server.ts'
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
import { resetWarmPod, takeDbBaselines } from '../src/server/runtime/lab/lab-fork-warm-pod.ts'
import type { WarmPodResetPort } from '../src/server/runtime/lab/lab-fork-warm-pod.ts'
import { openForkWarmReset } from '../src/server/runtime/lab/lab-fork-warm-reset.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type {
  ProveForkUniverse,
  ProveForkUniversePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import {
  FORK_ALIVE,
  FORK_IDLE,
  FRESH_FORK_POD,
  NO_WARM_RESET,
  pooledLaunch,
  testForkSizing,
} from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

const ORIGIN = 'http://127.0.0.1:4021'
const PERSONAS = attestedPersonas([
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
])
const dir = mkdtempSync(join(tmpdir(), 'kovo-vel-b-'))
after(() => rmSync(dir, { recursive: true, force: true }))
const settle = (): Promise<void> => new Promise(resolve => setImmediate(resolve))
let files = 0

function execSql(file: string, sql: string): void {
  const db = new DatabaseSync(file)
  try {
    db.exec(sql)
  } finally {
    db.close()
  }
}

const ROUTES: Readonly<Record<string, string>> = {
  '/me': "UPDATE sessions SET touched = touched + 1; INSERT INTO sessions VALUES ('new', 1)",
  '/migrate': 'CREATE TABLE made (n INTEGER); UPDATE sessions SET touched = 9',
}

/** One forked copy of the target: every authenticated `GET /me` touches its session table. */
async function serveUniverse(t: TestContext) {
  const file = join(dir, `universe-${++files}.sqlite`)
  execSql(
    file,
    "CREATE TABLE sessions (id TEXT PRIMARY KEY, touched INTEGER); INSERT INTO sessions VALUES ('s1', 0)",
  )
  const server = createServer((req, res) => {
    const sql = ROUTES[req.url ?? '']
    if (sql !== undefined) execSql(file, sql)
    res.setHeader('content-type', 'application/json')
    res.end('{"ok":true}')
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return { file, origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}` }
}

/** The clone's `general_log` read: one whole journaled statement. */
const JOURNAL = `2026-12-24 10:00:00.000001\t1\tQuery\t${Buffer.from('SELECT 1').toString('hex')}\n`

/** A bound reset port over one fork's DB, `reset` being what its server does when told to go back. */
const resetPort = (reset: (signal: AbortSignal) => Promise<void>): WarmPodResetPort => ({
  kind: 'bound',
  run: async () => JOURNAL,
  sidecars: [
    {
      kind: 'cloned_db',
      engine: 'mariadb',
      restore: { kind: 'frozen_s0', resetToTemplate: reset },
      journal: {
        kind: 'journal_attested',
        journal: { engine: 'mariadb', container: 'fork-db', client: ['mariadb'] },
      },
    },
  ],
})

type PortOf = (file: string) => WarmPodResetPort

/** Puts the tables the checkpoint holds back, as a dump replay does: a table a round made is not in it. */
const replaying: PortOf = file => {
  const saved = `${file}.saved`
  copyFileSync(file, saved)
  return resetPort(async () =>
    execSql(
      file,
      `ATTACH '${saved}' AS s; DELETE FROM sessions; INSERT INTO sessions SELECT * FROM s.sessions`,
    ),
  )
}

function lab(t: TestContext, portOf: PortOf, isAlive: ProveForkUniverse['isAlive'] = FORK_ALIVE) {
  const forks = { checkedOut: [] as string[], disposed: [] as string[], files: [] as string[] }
  const counters: string[] = []
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const forkId = `kovo_fork_${String(forks.checkedOut.length + 1).padStart(16, '0')}`
        forks.checkedOut.push(forkId)
        const { origin, file } = await serveUniverse(t)
        forks.files.push(file)
        const exec = {
          run: async (argv: readonly string[]) =>
            runFakeSqlite3Cli(argv, dir, (db, sql) => {
              return printedRows(db, sql)
            }),
          readSession: HERMETIC_READS,
        }
        const connections = async () => ({
          conns: [{ engine: 'sqlite' as const, container: 'fork-db', file }],
          gaps: [],
        })
        return {
          kind: 'forked',
          fork: {
            ...{ forkId, origin, fsSentinel: { kind: 'not_armed' } },
            dbSnapshots: bindLabDbSnapshotPort({ exec, connections }),
            ...{ ...FRESH_FORK_POD, warmReset: portOf(file) },
            ...FORK_IDLE,
            isAlive,
            dispose: async () => void forks.disposed.push(forkId),
          },
        }
      },
    },
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    forkUniverse,
    runId: 'vel-b',
    targetOrigin: ORIGIN,
    allowedOrigins: [ORIGIN],
    personas: PERSONAS,
    onCounter: name => void counters.push(name),
    send: async (_persona, req, signal) => {
      const url = new URL(req.url)
      const dial = `${req.forkDial?.loopbackOrigin ?? url.origin}${url.pathname}`
      const res = await fetch(dial, { method: req.method, signal })
      const headers = Object.fromEntries(res.headers)
      return { status: res.status, headers, body: await res.text() }
    },
  })
  const caller: RuntimeRoundCaller = {
    ...{ kind: 'swarm_worker', workerId: 'w1', refusedWrites: { refusedWrite: () => {} } },
    signal: new AbortController().signal,
    sessionEnd: new AbortController().signal,
  }
  const explore = async (path: string, method = 'GET') => {
    const script = `return (await kovo.http('alice', { method: '${method}', url: '${path}' })).status`
    const out = await host.runExploreScript({ script, timeoutMs: 4_000, caller }, caller.signal)
    assert.equal(out.ok, true, JSON.stringify(out.error))
  }
  const count = (name: string) => counters.filter(c => c === `coding_prove.fork.${name}`).length
  return { host, forks, counters, explore, count }
}

describe('a round that only drifted its fork DB is reset and reused', () => {
  it('three session-touching GET rounds run on ONE fork, each from the exact pre-round rows', async t => {
    const l = lab(t, replaying)
    for (let round = 0; round < 3; round++) {
      await l.explore('/me')
      const db = new DatabaseSync(l.forks.files[0]!)
      const rows = db.prepare('SELECT id, touched FROM sessions').all()
      db.close()
      assert.deepEqual(
        rows.map(r => ({ ...r })),
        [{ id: 's1', touched: 0 }],
      )
    }
    assert.equal(l.forks.checkedOut.length, 1, String(l.counters))
    assert.equal(l.count('explore_pod_reset'), 3)
    assert.equal(l.count('explore_reused'), 2)
    assert.equal(l.count('explore_db_attested_unchanged'), 0, 'a reset is not a clean round')
    assert.equal(l.count('explore_spent.db_rows_changed'), 0)
    await l.explore('/health')
    assert.equal(l.count('explore_db_attested_unchanged'), 1)
    assert.equal(l.count('explore_pod_reset'), 3, 'an unchanged DB is never reset')
    await l.host.closeExploreForks()
    assert.deepEqual(l.forks.disposed, l.forks.checkedOut)
  })
})

describe('a fork that idled between rounds is reused only when its containers still run', () => {
  const dead = { kind: 'dead', container: 'fork-db', detail: 'container is exited' } as const
  const cases: readonly (readonly [string, ProveForkUniverse['isAlive'], string])[] = [
    ['died', async () => dead, 'explore_idle_dead'],
    [
      'cannot be read',
      () => Promise.reject(new Error('Cannot connect to the Docker daemon')),
      'explore_idle_unread',
    ],
  ]
  for (const [name, isAlive, counter] of cases)
    it(`a fork that ${name} is disposed and the next round gets a fresh one`, async t => {
      const l = lab(t, () => NO_WARM_RESET, isAlive)
      await l.explore('/health')
      assert.deepEqual(l.forks.disposed, [], 'kept idle')
      await l.explore('/health')
      assert.equal(l.forks.checkedOut.length, 2)
      assert.deepEqual(l.forks.disposed, [l.forks.checkedOut[0]])
      assert.equal(l.count(counter), 1)
      assert.equal(l.count('explore_reused'), 0)
      await l.host.closeExploreForks()
      assert.deepEqual(l.forks.disposed, l.forks.checkedOut)
    })

  it('a run close during the read ends it and awaits the teardown of the fork', async t => {
    let asked = (): void => {}
    const reading = new Promise<void>(resolve => (asked = resolve))
    const l = lab(
      t,
      () => NO_WARM_RESET,
      signal =>
        new Promise((_, reject) => {
          signal.addEventListener('abort', () => reject(signal.reason), { once: true })
          asked()
        }),
    )
    await l.explore('/health')
    const round = l.explore('/health')
    await reading
    await l.host.closeExploreForks()
    assert.equal(l.forks.disposed[0], l.forks.checkedOut[0])
    await round
    assert.deepEqual(l.forks.disposed, l.forks.checkedOut)
  })
})

describe('a drift that is not provably undone discards the fork as db_rows_changed', () => {
  const cases: readonly (readonly [string, PortOf, string, string | null])[] = [
    ['no reset port', () => NO_WARM_RESET, '/me', null],
    [
      'a refused reset',
      () => resetPort(() => Promise.reject(new Error('Lock wait timeout exceeded'))),
      '/me',
      'explore_reset_refused',
    ],
    [
      'a reset that restored nothing',
      () => resetPort(async () => {}),
      '/me',
      'explore_reset_unverified',
    ],
    ['a table the round made', replaying, '/migrate', 'explore_reset_unverified'],
  ]
  for (const [name, portOf, path, why] of cases)
    it(name, async t => {
      const l = lab(t, portOf)
      await l.explore(path)
      assert.equal(l.count('explore_spent.db_rows_changed'), 1, String(l.counters))
      if (why !== null) assert.equal(l.count(why), 1, String(l.counters))
      assert.equal(l.count('explore_pod_reset'), 0)
      assert.deepEqual(l.forks.disposed, l.forks.checkedOut, 'gone when the round drained')
      await l.explore('/health')
      assert.equal(l.forks.checkedOut.length, 2, 'never leased to the next round')
      assert.equal(l.count('explore_reused'), 0)
    })

  it('a POST round is reset like a GET one: the method says nothing about the mounts', async t => {
    const l = lab(t, replaying)
    await l.explore('/me', 'POST')
    assert.equal(l.count('explore_pod_reset'), 1, String(l.counters))
    assert.equal(l.count('explore_pod_reset.mariadb'), 1)
    assert.deepEqual(l.forks.disposed, [])
  })

  it('run close ends a hung reset and awaits the discard of its fork', async t => {
    const entered = Promise.withResolvers<void>()
    const l = lab(t, () =>
      resetPort(signal => {
        entered.resolve()
        return new Promise((_, reject) =>
          signal.addEventListener('abort', () => reject(signal.reason as Error), { once: true }),
        )
      }),
    )
    const round = l.explore('/me')
    await entered.promise
    assert.deepEqual(l.forks.disposed, [])
    await l.host.closeExploreForks()
    assert.deepEqual(l.forks.disposed, l.forks.checkedOut)
    await round
  })
})

const RUN = 'run-vel-b'
const GIB = 1024 ** 3

/** The real run state over a scripted launcher: each launch and re-admission parks until the test lets it through. */
function pool(t: TestContext, forkBytes = GIB, hostBytes = 64 * GIB) {
  const boots: PromiseWithResolvers<void>[] = []
  const resources = new Set<string>()
  let admit: Promise<ForkReadmission> = Promise.resolve({ kind: 'admitted' })
  const state = new LabForkPool<StartedUniverse, ForkTemplateKey, LaunchedForkUniverse>({
    s0: new S0Ledger(),
    originOf: () => 'http://127.0.0.1:3000',
    primaryIdOf: () => undefined,
    label: 'lab fork',
    now: () => 0,
    start: async () => ({ kind: 'ready' }),
    exec: { run: argv => Promise.reject(new Error(`no engine to run ${argv.join(' ')}`)) },
    survey: async () => ({ kind: 'forkable' }),
    keyOf: () => ({ id: 'template' }),
    sizing: testForkSizing(forkBytes, () => {
      const booted = [...resources].filter(r => r.endsWith(':container')).length
      return hostBytes - booted * forkBytes
    }),
    launch: async (
      _run,
      _started,
      _key,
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
          ...{ forkId, backend: 'cloned_server', connections: [] as never },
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
    async prewarm(): Promise<void> {
      const ready = state.prewarm(RUN, new AbortController().signal)
      await settle()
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
    const checkout = p.state.fork(RUN, AbortSignal.timeout(4_000))
    await settle()
    assert.equal(p.launched(), 2, 'one boot per claim')
    admission.resolve({ kind: 'admitted' })
    const held = forkOf(await checkout)
    assert.equal(held.forkId, 'f1')
    assert.equal(p.launched(), 2, 'its delivery boots nothing more')
    await p.boot(2)
    // `f1` was never released: the next round already has a warm fork.
    assert.equal(forkOf(await p.state.fork(RUN, AbortSignal.timeout(4_000))).forkId, 'f2')
  })

  it('held demand never keeps more idle forks than the host memory left beside them fits', async t => {
    const p = pool(t, 4 * GIB, 32 * GIB)
    await p.prewarm()
    for (let at = 1; at <= 4; at++) {
      assert.equal(forkOf(await p.state.fork(RUN, AbortSignal.timeout(4_000))).forkId, `f${at}`)
      const idle = p.launched() - at
      assert.ok((idle + at) * 4 <= 32, `${idle} idle after ${at} checkouts`)
      await p.boot(at + 1)
    }
    assert.equal(p.launched(), 7, 'four held forks want four standbys: three leave a reserve')
  })

  it('closing with a fork held and its refill mid-boot leaks no container or volume', async t => {
    const p = pool(t)
    await p.prewarm()
    forkOf(await p.state.fork(RUN, AbortSignal.timeout(4_000)))
    assert.deepEqual([...p.resources].sort(), ['f1:container', 'f1:volume', 'f2:volume'])
    await p.state.disposeRun(RUN)
    assert.deepEqual([...p.resources], [])
    assert.equal(p.launched(), 2, 'teardown refills nothing')
  })

  it('an aborted checkout mid re-admission gives the taken fork back: the next one gets it', async t => {
    const p = pool(t)
    await p.prewarm()
    const caller = new AbortController()
    p.holdReadmission(
      new Promise((_, reject) =>
        caller.signal.addEventListener('abort', () => reject(caller.signal.reason)),
      ),
    )
    const checkout = p.state.fork(RUN, caller.signal)
    await settle()
    caller.abort(new Error('round over'))
    await assert.rejects(checkout, /round over/)
    await settle()
    assert.deepEqual([...p.resources].sort(), ['f1:container', 'f1:volume', 'f2:volume'])
    p.holdReadmission(Promise.resolve({ kind: 'admitted' }))
    assert.equal(forkOf(await p.state.fork(RUN, AbortSignal.timeout(4_000))).forkId, 'f1')
    assert.equal(p.launched(), 2, 'its replacement was already booting')
    await p.state.disposeRun(RUN)
    assert.deepEqual([...p.resources], [])
  })
})

/** A frozen MariaDB server as its adapter attests it (only what the replay reads). */
const MARIADB_S0 = {
  adapter: MARIADB_ADAPTER,
  volume: 's0',
  spec: {
    flavor: 'mariadb',
    login: {
      ...{ engine: 'mariadb', container: 'live-db', user: 'root', database: 'app' },
      auth: { kind: 'password_env', password: 'pw' },
    },
    ...{ dataDirectory: '/var/lib/mysql', clientBin: 'mariadb', dumpBin: 'mariadb-dump' },
  },
} as unknown as ClonedServerS0

describe('openForkWarmReset: the production port of a cloned server', () => {
  const own: ClonedServerLive = {
    engine: 'mariadb',
    container: 'clone-1',
    user: 'app',
    database: 'app',
    auth: { kind: 'container_local' },
  }
  const isolation = { clones: [{ live: own, container: 'clone-1' }] }

  /** The clone's engine; `script` answers what runs over its baseline file: the capture first, then each replay. */
  function clone(script: (signal: AbortSignal, at: 'capture' | 'replay') => Promise<string>) {
    const calls: string[][] = []
    const run = async (argv: readonly string[], signal: AbortSignal): Promise<string> => {
      calls.push([...argv])
      if (argv[0] === 'inspect') return '["/clone-1",[],"/",[],{},{},""]'
      if (argv.join(' ').includes('general_log')) return JOURNAL
      if (!argv.includes(BASELINE)) return '' // no sibling database
      return script(signal, argv.includes('mariadb-dump') ? 'capture' : 'replay')
    }
    return { calls, exec: { run, readSession: HERMETIC_READS } }
  }
  const BASELINE = '/var/lib/mysql/kovo-post-boot-reset.sql'
  const portOver = (exec: ReturnType<typeof clone>['exec']) => {
    const port = openForkWarmReset(exec, {
      ...{ kind: 'cloned_servers', servers: [MARIADB_S0], isolation },
    })
    return port.kind === 'bound' ? port : assert.fail(port.reason)
  }
  const soon = (): AbortSignal => AbortSignal.timeout(4_000)

  it('takes one dump of the clone, never of the live server, and every reset replays it', async () => {
    const c = clone(async () => '')
    const port = portOver(c.exec)
    assert.equal(c.calls.length, 0, 'a fork no later round can get runs nothing')
    await takeDbBaselines(port, soon())
    await assert.rejects(takeDbBaselines(port, soon()), /already taken/)
    const over = () => c.calls.filter(argv => argv.includes(BASELINE))
    for (let round = 0; round < 2; round++)
      assert.deepEqual(await resetWarmPod(port, soon()), { kind: 'reset' })
    assert.deepEqual(
      over().map(argv => argv.includes('mariadb-dump')),
      [true, false, false],
    )
    assert.ok(
      over()[1]?.includes('--init-command=SET SESSION sql_log_off=1, SESSION lock_wait_timeout=1'),
    )
    assert.ok(c.calls.every(argv => argv.includes('clone-1') && !argv.includes('live-db')))
  })

  it('no baseline, or one that failed, refuses every reset and is never taken again', async () => {
    const c = clone(() => Promise.reject(new Error('disk full')))
    const port = portOver(c.exec)
    const refused = async () => {
      const out = await resetWarmPod(port, soon())
      return out.kind === 'cold_fork' ? out.reason : out.kind
    }
    assert.match(await refused(), /no post-boot baseline was taken/)
    assert.deepEqual(c.calls, [])
    await assert.rejects(takeDbBaselines(port, soon()), /disk full/)
    const tried = c.calls.length
    assert.match(await refused(), /no post-boot baseline was taken/)
    await assert.rejects(takeDbBaselines(port, soon()), /already taken/)
    assert.equal(c.calls.length, tried, 'neither reaches the clone')
  })

  it('a failed or aborted replay refuses the reset with its cause', async () => {
    const reset = async (replay: (signal: AbortSignal) => Promise<string>, signal: AbortSignal) => {
      const c = clone(async (s, at) => (at === 'capture' ? '' : replay(s)))
      const port = portOver(c.exec)
      await takeDbBaselines(port, soon())
      return resetWarmPod(port, signal)
    }
    assert.deepEqual(await reset(() => Promise.reject(new Error('disk full')), soon()), {
      kind: 'cold_fork',
      reason: 'reset_failed: disk full',
    })
    const caller = new AbortController()
    const hung = reset(
      signal =>
        new Promise((_, reject) => {
          signal.addEventListener('abort', () => reject(signal.reason as Error))
          caller.abort(new Error('round over'))
        }),
      caller.signal,
    )
    assert.deepEqual(await hung, { kind: 'cold_fork', reason: 'reset_failed: round over' })
  })

  it('a clone without its frozen server always goes cold', () => {
    const { exec, calls } = clone(async () => '')
    const port = openForkWarmReset(exec, { kind: 'cloned_servers', servers: [], isolation })
    assert.ok(port.kind === 'bound' && port.sidecars[0]?.kind === 'unresettable')
    assert.deepEqual(calls, [])
  })
})
