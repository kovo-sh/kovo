/**
 * Warm explore fork reset-reuse and the standby refill at checkout (`<5s`, `$0`, zero LLM).
 *   1. A round that only drifted its fork's DB (a session-touching `GET`) is put back through the fork's reset port, and
 *      the fork serves the next round once its DB reads back as exactly the pre-round digest.
 *   2. Anything else still discards the fork as `db_rows_changed`: no port, a refused or hung reset, a reset that left a
 *      row or a table behind, a non-`GET` round.
 *   3. Taking a ready standby boots its replacement at once, beside the re-admission and the round, within the memory
 *      ceiling.
 *   4. Closing with a fork checked out and a refill (or a checkpoint save) in flight leaves nothing behind.
 * Real seams: `createCodingProveHost` over loopback universes with their own SQLite files, `openForkWarmReset`,
 * `resetWarmPod` and `LabForkRunState`; the container engine and the fork launcher are the scripted edges.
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
import { MAX_LAB_CONTAINER_MEMORY_BYTES } from '../src/server/run-safety-budgets.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import type {
  ClonedServerLive,
  ClonedServerS0,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type { ForkReadmission } from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import { PG_ADAPTER } from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import { MARIADB_ADAPTER } from '../src/server/runtime/lab/lab-fork-mysql-server.ts'
import type { LabForkOutcome } from '../src/server/runtime/lab/lab-fork-router.ts'
import {
  LabForkRunState,
  type LabForkLaunchOutcome,
  type LabForkStarted,
} from '../src/server/runtime/lab/lab-fork-run-state.ts'
import { resetWarmPod } from '../src/server/runtime/lab/lab-fork-warm-pod.ts'
import type { WarmPodResetPort } from '../src/server/runtime/lab/lab-fork-warm-pod.ts'
import { openForkWarmReset } from '../src/server/runtime/lab/lab-fork-warm-reset.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { NO_WARM_RESET } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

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
      resetToTemplate: reset,
      journal: { engine: 'mariadb', container: 'fork-db', client: ['mariadb'] },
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

function lab(t: TestContext, portOf: PortOf) {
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
              const row = db.prepare(sql).get() as Record<string, unknown> | undefined
              return row === undefined ? '' : String(Object.values(row)[0] ?? '')
            }),
        }
        const connections = async () => [{ engine: 'sqlite' as const, container: 'fork-db', file }]
        return {
          kind: 'forked',
          fork: {
            ...{ forkId, origin, fsSentinel: { kind: 'not_mounted' } },
            dbSnapshots: bindLabDbSnapshotPort({ exec, connections }),
            warmReset: portOf(file),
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

  it('a non-GET round is never reset: nothing attests the app mounts', async t => {
    let resets = 0
    const l = lab(t, () => resetPort(async () => void resets++))
    await l.explore('/me', 'POST')
    assert.equal(resets, 0)
    assert.equal(l.count('explore_spent.db_rows_changed'), 1)
    assert.deepEqual(l.forks.disposed, l.forks.checkedOut)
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
function pool(t: TestContext, forkMemoryBytes = GIB) {
  const boots: PromiseWithResolvers<void>[] = []
  const resources = new Set<string>()
  let admit: Promise<ForkReadmission> = Promise.resolve({ kind: 'admitted' })
  const state = new LabForkRunState<LabForkStarted, { readonly id: string }>({
    s0: new S0Ledger(),
    originOf: () => 'http://127.0.0.1:3000',
    primaryIdOf: () => undefined,
    label: 'lab fork',
    now: () => 0,
    start: async () => ({ kind: 'ready' }),
    exec: { run: argv => Promise.reject(new Error(`no engine to run ${argv.join(' ')}`)) },
    survey: async () => ({ kind: 'forkable' }),
    keyOf: () => ({ id: 'template' }),
    forkMemoryBytes: () => forkMemoryBytes,
    launch: async (_run, _started, _key, signal): Promise<LabForkLaunchOutcome> => {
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
      return {
        kind: 'forked',
        fork: {
          ...{ forkId, backend: 'cloned_server', connections: [] as never, dispose },
          ...{ origin: 'http://127.0.0.1:4100', containerName: forkId },
          fsSentinel: { kind: 'not_mounted' },
          warmReset: NO_WARM_RESET,
        },
        readmit: () => admit,
      }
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

describe('taking a ready standby boots its replacement at once', () => {
  it('the refill is under way before the taken fork is even re-admitted, and arms while it is held', async t => {
    const p = pool(t)
    await p.prewarm()
    const admission = Promise.withResolvers<ForkReadmission>()
    p.holdReadmission(admission.promise)
    const checkout = p.state.fork(RUN, AbortSignal.timeout(4_000))
    await settle()
    assert.equal(p.launched(), 2, 'the replacement boots beside the re-admission')
    admission.resolve({ kind: 'admitted' })
    const held = forkOf(await checkout)
    assert.equal(held.forkId, 'f1')
    assert.equal(p.launched(), 2, 'one refill per checkout')
    await p.boot(2)
    // `f1` was never released: the next round already has a warm fork.
    assert.equal(forkOf(await p.state.fork(RUN, AbortSignal.timeout(4_000))).forkId, 'f2')
  })

  it('held demand never keeps more idle forks than the memory ceiling fits', async t => {
    const p = pool(t, MAX_LAB_CONTAINER_MEMORY_BYTES / 2)
    await p.prewarm()
    for (let at = 1; at <= 4; at++) {
      assert.equal(forkOf(await p.state.fork(RUN, AbortSignal.timeout(4_000))).forkId, `f${at}`)
      assert.ok(p.launched() - at <= 2, `${p.launched() - at} idle after ${at} checkouts`)
      await p.boot(at + 1)
    }
    assert.equal(p.launched(), 6, 'four held forks want four standbys: the ceiling fits two')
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

  it('an aborted checkout mid re-admission disposes the taken fork and keeps its refill', async t => {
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
    assert.deepEqual([...p.resources], ['f2:volume'])
    await p.state.disposeRun(RUN)
    assert.deepEqual([...p.resources], [])
  })
})

/** A frozen MariaDB server as its adapter attests it (only what the checkpoint reads). */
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
  const connections = [own]
  const isolation = { clones: [{ live: own, container: 'clone-1' }] }

  /** The clone's engine: the sibling listing names `app`; `dump` and `replay` are the scripted steps. */
  function clone(dump: (signal: AbortSignal) => Promise<string>) {
    const calls: string[][] = []
    const run = async (argv: readonly string[], signal: AbortSignal): Promise<string> => {
      calls.push([...argv])
      if (argv.includes('mariadb-dump')) return dump(signal)
      if (argv[0] === 'inspect') return '["/clone-1",[],"/",[],{},{},"private"]'
      const line = argv.join(' ')
      if (line.includes('general_log')) return JOURNAL
      if (line.includes('< "$0"')) return ''
      return line.includes('information_schema') ? '[{"n":"app"}]\n' : ''
    }
    return { calls, exec: { run } }
  }

  it('dumps the clone (never the live server) into its own data dir and replays that file', async () => {
    const c = clone(async () => '')
    const warm = openForkWarmReset(c.exec, { servers: [MARIADB_S0], isolation, connections })
    assert.ok(warm.port.kind === 'bound')
    assert.deepEqual(await resetWarmPod(warm.port, AbortSignal.timeout(4_000)), { kind: 'reset' })
    const steps = c.calls.filter(argv => argv.includes('/var/lib/mysql/kovo-warm-checkpoint.sql'))
    assert.deepEqual(
      steps.map(argv => argv[argv.indexOf('-c') + 1]),
      ['exec "$@" > "$0"', 'exec "$@" < "$0"'],
    )
    assert.deepEqual(steps[0]?.slice(-2), ['--databases', 'app'])
    assert.ok(c.calls.every(argv => argv.includes('clone-1') && !argv.includes('live-db')))
    await warm.stop()
  })

  it('a failed save refuses the reset with its cause; stop() ends a hung one', async () => {
    const failed = openForkWarmReset(clone(() => Promise.reject(new Error('disk full'))).exec, {
      ...{ servers: [MARIADB_S0], isolation, connections },
    })
    assert.ok(failed.port.kind === 'bound')
    assert.deepEqual(await resetWarmPod(failed.port, AbortSignal.timeout(4_000)), {
      kind: 'cold_fork',
      reason: 'reset_failed: disk full',
    })
    const ended = Promise.withResolvers<void>()
    const hung = clone(
      signal =>
        new Promise((_, reject) =>
          signal.addEventListener('abort', () => {
            ended.resolve()
            reject(signal.reason as Error)
          }),
        ),
    )
    const warm = openForkWarmReset(hung.exec, { servers: [MARIADB_S0], isolation, connections })
    while (!hung.calls.some(argv => argv.includes('mariadb-dump'))) await settle()
    await warm.stop()
    await ended.promise
  })

  it('an engine without a replay, or a fork without a cloned server, always goes cold', async () => {
    const { exec, calls } = clone(async () => '')
    const pg = { ...MARIADB_S0, adapter: PG_ADAPTER } as unknown as ClonedServerS0
    const { port } = openForkWarmReset(exec, { servers: [pg], isolation, connections })
    assert.ok(port.kind === 'bound' && port.sidecars[0]?.kind === 'unresettable')
    const none = { servers: [], isolation: { clones: [] }, connections: [] }
    assert.equal(openForkWarmReset(exec, none).port.kind, 'unbound')
    assert.deepEqual(calls, [])
  })
})
