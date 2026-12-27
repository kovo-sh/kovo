/**
 * Post-boot DB reset points of warm explore forks: what an app wrote to its database while booting belongs to the state
 * every later round starts from, a round's own writes never do, and a baseline or reset that cannot be verified ends the
 * fork. Real seams: `createCodingProveHost`, `openForkWarmReset` and SQLite files on disk; only `docker exec` is a shim.
 */
import assert from 'node:assert/strict'
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import type { TestContext } from 'node:test'
import type { RuntimeRoundCaller } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createLabDbExecutor } from '../src/server/runtime/lab/db-plant-read-session.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import type { SqliteForkStore } from '../src/server/runtime/lab/lab-fork-sqlite-reset.ts'
import {
  CLEAN_S0_HEAP,
  resetWarmPod,
  takeDbBaselines,
} from '../src/server/runtime/lab/lab-fork-warm-pod.ts'
import type {
  WarmPodDbReset,
  WarmPodResetPort,
} from '../src/server/runtime/lab/lab-fork-warm-pod.ts'
import { openForkWarmReset } from '../src/server/runtime/lab/lab-fork-warm-reset.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { FORK_IDLE, OWN_BOOT } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-post-boot-'))
after(() => rmSync(dir, { recursive: true, force: true }))
const live = (): AbortSignal => AbortSignal.timeout(10_000)

const CLIENTS = ['python3', 'sqlite3'] as const
type Client = (typeof CLIENTS)[number]

/** The environment of a `docker` whose `exec` runs on the host, in a container shipping `client` alone. */
function envWith(client: Client): NodeJS.ProcessEnv {
  const bin = join(dir, `bin-${client}`)
  mkdirSync(bin, { recursive: true })
  writeFileSync(
    join(bin, 'docker'),
    '#!/bin/sh\nwhile [ $# -gt 0 ]; do case "$1" in sqlite3|python3) break;; esac; shift; done\n' +
      `[ "$1" = ${client} ] || { echo "no such client" >&2; exit 127; }\nexec "$@"\n`,
    { mode: 0o755 },
  )
  return {
    ...process.env,
    PATH: `${bin}${delimiter}${process.env.PATH ?? ''}`,
    DOCKER_HOST: 'unix:///nonexistent/engine.sock',
  }
}

function withDb<T>(file: string, use: (db: DatabaseSync) => T): T {
  const db = new DatabaseSync(file)
  try {
    return use(db)
  } finally {
    db.close()
  }
}
const execSql = (file: string, sql: string): void => withDb(file, db => db.exec(sql))
const bodies = (file: string): unknown[] =>
  withDb(file, db => db.prepare('SELECT body FROM notes ORDER BY id').all()).map(row => row.body)

const SEEDED = ['seed']
const BOOTED = ['seed', 'boot']
const NOTE = (body: string): string => `INSERT INTO notes (body) VALUES ('${body}')`

let files = 0
/** A fork's database after its app booted on it (one row the frozen `S_0` lacks), and that `S_0`. */
function bootedFile(mode: 'delete' | 'wal' = 'delete') {
  const file = join(dir, `fork-${++files}.sqlite`)
  const ddl = 'CREATE TABLE notes (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT)'
  execSql(file, `PRAGMA journal_mode = ${mode}; ${ddl}; ${NOTE('seed')}`)
  const s0File = `${file}.s0`
  copyFileSync(file, s0File)
  execSql(file, NOTE('boot'))
  return { file, s0File }
}

const conn = (file: string) => ({ engine: 'sqlite', container: 'fork-app', file }) as const

type StoreOf = (file: string, s0File: string) => SqliteForkStore
const hostStaged: StoreOf = (hostFile, s0File) => ({
  ...{ kind: 'host_staged', hostFile, s0File },
  journals: 'beside_file',
})
const inContainer: StoreOf = (file, s0File) => ({ kind: 'in_container', conn: conn(file), s0File })

type PostBoot = Extract<WarmPodDbReset, { kind: 'post_boot' }>
/** How a test bends the production reset of one fork's database. */
type Bend = (reset: PostBoot, file: string, s0File: string) => WarmPodDbReset
const asBound: Bend = reset => reset

function resetPortOf(
  exec: ReturnType<typeof createLabDbExecutor>,
  store: SqliteForkStore,
  bend: (reset: PostBoot) => WarmPodDbReset,
): Extract<WarmPodResetPort, { kind: 'bound' }> {
  const port = openForkWarmReset(exec, { kind: 'sqlite', store })
  assert.ok(port.kind === 'bound')
  const [sidecar] = port.sidecars
  assert.ok(sidecar?.kind === 'embedded_sqlite' && sidecar.restore.kind === 'post_boot')
  return { ...port, sidecars: [{ ...sidecar, restore: bend(sidecar.restore) }] }
}

/** The real prove host over forks whose app wrote its own database while booting. */
function lab(t: TestContext, bend: Bend = asBound, storeOf: StoreOf = hostStaged) {
  const forks: string[] = []
  const counters: string[] = []
  let disposed = 0
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const { file, s0File } = bootedFile()
        forks.push(file)
        const server = createServer((req, res) => {
          if (req.url === '/write') execSql(file, NOTE('probe'))
          res.setHeader('content-type', 'application/json')
          res.end(JSON.stringify(bodies(file)))
        })
        await new Promise<void>(up => server.listen(0, '127.0.0.1', up))
        const lifetime = new AbortController()
        t.after(() => {
          lifetime.abort(new Error('test over'))
          server.closeAllConnections()
          server.close()
        })
        const exec = createLabDbExecutor(envWith('python3'), lifetime.signal)
        const connections = async () => ({ conns: [conn(file)], gaps: [] })
        return {
          kind: 'forked',
          fork: {
            forkId: `kovo_fork_${String(forks.length).padStart(16, '0')}`,
            origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
            fsSentinel: { kind: 'not_armed' },
            dbSnapshots: bindLabDbSnapshotPort({ exec, connections }),
            warmReset: resetPortOf(exec, storeOf(file, s0File), r => bend(r, file, s0File)),
            writeSurface: { rootfs: 'read_only', writableMounts: [], clonedMounts: [] },
            ...{ heap: CLEAN_S0_HEAP, entropy: OWN_BOOT, ...FORK_IDLE },
            dispose: async () => void (disposed += 1),
          },
        }
      },
    },
  }
  const origin = 'http://127.0.0.1:4021'
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    ...{ forkUniverse, runId: 'post-boot', targetOrigin: origin, allowedOrigins: [origin] },
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    onCounter: name => void counters.push(name),
    send: async (_persona, req, signal) => {
      const url = new URL(req.url)
      const dial = `${req.forkDial?.loopbackOrigin ?? url.origin}${url.pathname}`
      const res = await fetch(dial, { method: req.method, signal })
      return { status: res.status, headers: {}, body: await res.text() }
    },
  })
  t.after(() => host.closeExploreForks())
  const caller: RuntimeRoundCaller = {
    ...{ kind: 'swarm_worker', workerId: 'w1', refusedWrites: { refusedWrite: () => {} } },
    ...{ signal: live(), sessionEnd: live() },
  }
  /** One explore round of one request: the rows its app saw. */
  const explore = async (url: '/write' | '/read'): Promise<unknown> => {
    const method = url === '/write' ? 'POST' : 'GET'
    const script = `return await (await kovo.http('alice', { method: '${method}', url: '${url}' })).text()`
    const out = await host.runExploreScript({ script, timeoutMs: 8_000, caller }, caller.signal)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    return JSON.parse(String(out.returnValue))
  }
  const count = (name: string) => counters.filter(c => c === `coding_prove.fork.${name}`).length
  /** One dirty round ends its fork: nothing kept, and the next round runs on another one. */
  const assertGoesCold = async (counter: string): Promise<void> => {
    assert.deepEqual(await explore('/write'), [...BOOTED, 'probe'])
    assert.equal(count(counter), 1, String(counters))
    assert.equal(count('explore_pod_reset'), 0)
    assert.equal(count('explore_spent.db_rows_changed'), 1)
    assert.deepEqual([forks.length, disposed], [1, 1])
    assert.deepEqual(await explore('/read'), BOOTED, 'no write of the spent round is seen again')
    assert.equal(forks.length, 2)
    assert.equal(count('explore_reused'), 0)
  }
  return { forks, counters, explore, count, disposed: () => disposed, assertGoesCold }
}

describe('a fork whose app wrote its DB while booting', () => {
  for (const [name, storeOf] of [
    ['host-staged', hostStaged],
    ['in-container', inContainer],
  ] as const)
    it(`${name}: every round starts from the post-boot rows, on one fork`, async t => {
      const l = lab(t, asBound, storeOf)
      for (let round = 0; round < 3; round++) {
        assert.deepEqual(await l.explore('/write'), [...BOOTED, 'probe'])
        assert.deepEqual(bodies(l.forks[0] ?? ''), BOOTED, 'boot rows kept, the probe rolled back')
      }
      assert.deepEqual(await l.explore('/read'), BOOTED)
      assert.equal(l.count('explore_pod_reset.sqlite'), 3, String(l.counters))
      assert.equal(l.count('explore_reset_unverified'), 0)
      assert.equal(l.count('explore_db_baseline_failed'), 0)
      assert.equal(l.count('explore_reused'), 3)
      assert.deepEqual([l.forks.length, l.disposed()], [1, 0])
    })

  it('control: a store that only goes back to the frozen S_0 reads back unequal and goes cold', async t => {
    const l = lab(t, (_reset, file, s0File) => ({
      kind: 'frozen_s0',
      resetToTemplate: async () => {
        copyFileSync(s0File, file)
        assert.deepEqual(bodies(file), SEEDED)
      },
    }))
    await l.assertGoesCold('explore_reset_unverified')
  })
})

describe('an unverified state fails closed to a cold fork', () => {
  it('the baseline was not taken', async t => {
    const l = lab(t, reset => ({
      ...reset,
      takeBaseline: () => Promise.reject(new Error('no space')),
    }))
    await l.assertGoesCold('explore_reset_refused')
    assert.equal(l.count('explore_db_baseline_failed'), 2, 'once per fork')
  })

  it('the baseline cannot be replayed', async t => {
    const l = lab(t, (reset, file) => ({
      ...reset,
      resetToBaseline: signal => {
        rmSync(`${file}.kovo-post-boot`)
        return reset.resetToBaseline(signal)
      },
    }))
    await l.assertGoesCold('explore_reset_refused')
  })

  it('a background writer moves the DB between the reset and its read-back', async t => {
    const l = lab(t, (reset, file) => ({
      ...reset,
      resetToBaseline: async signal => {
        await reset.resetToBaseline(signal)
        execSql(file, NOTE('job'))
      },
    }))
    await l.assertGoesCold('explore_reset_unverified')
  })

  it('a background writer moves the DB between the capture and the pre-round read', async t => {
    const l = lab(t, (reset, file) => ({
      ...reset,
      takeBaseline: async signal => {
        await reset.takeBaseline(signal)
        execSql(file, "UPDATE notes SET body = 'job' WHERE body = 'boot'")
      },
    }))
    assert.deepEqual(await l.explore('/write'), ['seed', 'job', 'probe'])
    assert.equal(l.count('explore_reset_unverified'), 1, String(l.counters))
    assert.equal(l.count('explore_pod_reset'), 0)
    assert.equal(l.disposed(), 1)
  })
})

describe('the production SQLite baseline', () => {
  for (const mode of ['delete', 'wal'] as const)
    for (const [name, storeOf, client] of [
      ['host-staged', hostStaged, 'python3'],
      ['in-container python3', inContainer, 'python3'],
      ['in-container sqlite3', inContainer, 'sqlite3'],
    ] as const)
      it(`${name}, ${mode}: taken and put back under the app's open handle; S_0 never moves`, async t => {
        const { file, s0File } = bootedFile(mode)
        const app = new DatabaseSync(file)
        t.after(() => app.close())
        app.exec(NOTE('late boot')) // in WAL mode this row is in the `-wal` alone
        const exec = createLabDbExecutor(envWith(client), live())
        const port = resetPortOf(exec, storeOf(file, s0File), reset => reset)
        const early = await resetWarmPod(port, live())
        assert.match(early.kind === 'cold_fork' ? early.reason : 'reset', /no post-boot baseline/)
        await takeDbBaselines(port, live())
        for (let round = 0; round < 2; round++) {
          app.exec(`${NOTE('probe')}; CREATE TABLE made (n)`)
          assert.deepEqual(await resetWarmPod(port, live()), { kind: 'reset' })
          const rows = app.prepare('SELECT body FROM notes ORDER BY id').all()
          assert.deepEqual(
            rows.map(row => row.body),
            [...BOOTED, 'late boot'],
          )
          assert.throws(() => app.prepare('SELECT * FROM made'), /no such table/)
        }
        assert.deepEqual(bodies(s0File), SEEDED)
        await assert.rejects(takeDbBaselines(port, live()), /already taken/)
      })

  it('a capture that fails refuses every later reset', async () => {
    const { file, s0File } = bootedFile()
    const exec = createLabDbExecutor(envWith('python3'), live())
    const port = resetPortOf(exec, hostStaged(file, s0File), reset => reset)
    const ended = AbortSignal.abort(new Error('round over'))
    await assert.rejects(takeDbBaselines(port, ended), /round over/)
    assert.equal(existsSync(`${file}.kovo-post-boot`), false)
    const out = await resetWarmPod(port, live())
    assert.match(out.kind === 'cold_fork' ? out.reason : 'reset', /no post-boot baseline/)
  })

  it('a cloned server with a post-boot reset point takes it once and goes back to it, not to S_0', async () => {
    const calls: string[] = []
    const port: WarmPodResetPort = {
      kind: 'bound',
      run: () => Promise.reject(new Error('no engine')),
      sidecars: [
        {
          ...{ kind: 'cloned_db', engine: 'postgres' },
          restore: {
            kind: 'post_boot',
            takeBaseline: async () => void calls.push('take'),
            resetToBaseline: async () => void calls.push('reset'),
          },
          journal: { kind: 'explore_digest_only' },
        },
      ],
    }
    await takeDbBaselines(port, live())
    assert.deepEqual(await resetWarmPod(port, live()), { kind: 'reset' })
    assert.deepEqual(calls, ['take', 'reset'])
  })
})
