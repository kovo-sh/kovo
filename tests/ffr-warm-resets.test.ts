/**
 * Fast fork recovery, M3 + M4 (`<5s`, `$0`, no Docker): what an explore fork may be reused on, and how its database goes
 * back to `S_0` in place.
 *   1. Any writable mount a reset may leave dirty ends reuse, whatever method the round sent; the fork's own clone of a
 *      primary mount goes back to its snapshot after every round, or ends reuse too; a proof takes a clean heap only.
 *   2. The digest sees a burnt sequence value and a DDL change, so neither passes for `S_0` after a reset.
 *   3. SQLite goes back through its online backup (host-side, and by the container's own clients) under open handles; a
 *      busy file refuses.
 *   4. A Postgres replay stages nothing into `S_0` but files, and its journal is never taken for an app's.
 *   5. A reset ends the snapshot client alone.
 * The container engine is the only fake: a `docker` shim on `PATH` running the argv's client on the host, and for the
 * mount snapshots a runner that runs the helper's own program over host directories. The live
 * servers are `ffr-warm-resets-pg-docker.test.ts` and `vel-b-warm-reset-mysql-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import {
  appendFileSync,
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { execFile } from 'node:child_process'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import { promisify } from 'node:util'
import { createContractScope, withContractScope } from '../src/server/core/contracts/index.ts'
import type { RuntimeRoundCaller } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { readCatalogState } from '../src/server/runtime/lab/db-catalog-state-read.ts'
import { createLabDbExecutor } from '../src/server/runtime/lab/db-plant-read-session.ts'
import { sqliteBackupArgv } from '../src/server/runtime/lab/db-plant-sqlite-client.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { openForkLifetime } from '../src/server/runtime/lab/lab-fork-lifetime.ts'
import {
  openForkMountSnapshot,
  withClonedMounts,
} from '../src/server/runtime/lab/lab-fork-mount-snapshot.ts'
import type { ClonedForkMount } from '../src/server/runtime/lab/lab-fork-mount-snapshot.ts'
import {
  clonePgServerArgs,
  pgStatementJournalArgs,
} from '../src/server/runtime/lab/lab-fork-pg-flags.ts'
import { PG_ADAPTER } from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import { replaySqliteS0 } from '../src/server/runtime/lab/lab-fork-sqlite-reset.ts'
import type { SqliteForkStore } from '../src/server/runtime/lab/lab-fork-sqlite-reset.ts'
import { parsePgCsvlog } from '../src/server/runtime/lab/lab-fork-statement-journal.ts'
import {
  CLEAN_S0_HEAP,
  resetOrReuseWarmPod,
  resetWarmPod,
  takeDbBaselines,
} from '../src/server/runtime/lab/lab-fork-warm-pod.ts'
import type {
  ForkWriteSurface,
  WarmPodRoundEffect,
} from '../src/server/runtime/lab/lab-fork-warm-pod.ts'
import { openForkWarmReset } from '../src/server/runtime/lab/lab-fork-warm-reset.ts'
import { parseWriteSurface } from '../src/server/runtime/lab/lab-fork-write-surface.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type {
  FreshForkUniverse,
  ProveForkUniverse,
  ProveForkUniversePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { FORK_IDLE, OWN_BOOT } from './helpers/fork-db-ports.ts'
import { flagValues } from './helpers/pg-fork-server-engine.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-ffr-'))
after(() => rmSync(dir, { recursive: true, force: true }))
const live = (): AbortSignal => AbortSignal.timeout(10_000)
const NO_MOUNTS: ForkWriteSurface = { rootfs: 'read_only', writableMounts: [], clonedMounts: [] }

/** A `docker` whose `exec` runs the container's client on the host. */
const bin = join(dir, 'bin')
mkdirSync(bin)
writeFileSync(
  join(bin, 'docker'),
  '#!/bin/sh\nwhile [ $# -gt 0 ]; do case "$1" in sqlite3|python3) break;; esac; shift; done\n' +
    '[ "$1" = python3 ] || { echo "no such client" >&2; exit 127; }\nexec "$@"\n',
  { mode: 0o755 },
)
const ENV = {
  ...process.env,
  PATH: `${bin}${delimiter}${process.env.PATH ?? ''}`,
  DOCKER_HOST: 'unix:///nonexistent/engine.sock',
}

function execSql(file: string, sql: string): void {
  const db = new DatabaseSync(file)
  try {
    db.exec(sql)
  } finally {
    db.close()
  }
}

let files = 0
const SCHEMA =
  'CREATE TABLE notes (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT); ' +
  "INSERT INTO notes (body) VALUES ('first')"

/** A fork's own database file and its `S_0` copy. */
function forkFile(mode: 'delete' | 'wal' = 'delete', ddl = SCHEMA) {
  const file = join(dir, `fork-${++files}.sqlite`)
  execSql(file, `PRAGMA journal_mode = ${mode}; ${ddl}`)
  const s0File = `${file}.s0`
  copyFileSync(file, s0File)
  return { file, s0File }
}

const conn = (file: string) => ({ engine: 'sqlite', container: 'fork-app', file }) as const

function portOver(t: TestContext, file: string) {
  const lifetime = new AbortController()
  t.after(() => lifetime.abort(new Error('test over')))
  const exec = createLabDbExecutor(ENV, lifetime.signal)
  const port = bindLabDbSnapshotPort({
    exec,
    connections: async () => ({ conns: [conn(file)], gaps: [] }),
  })
  return { exec, port: port.kind === 'bound' ? port : assert.fail('unbound') }
}

const hostStaged = (file: string, s0File: string): SqliteForkStore => ({
  ...{ kind: 'host_staged', hostFile: file, s0File },
  journals: 'beside_file',
})

/** The post-boot copy a reset puts back over `file`. */
const baselineOf = (file: string): string => `${file}.kovo-post-boot`

const execFileAsync = promisify(execFile)

/** The snapshot store of one fork's clone volumes, each a host directory: only the container around its helper is fake. */
function snapshotOver(
  t: TestContext,
  volumes: Readonly<Record<string, string>>,
  mounts: readonly ClonedForkMount[],
) {
  const dirs = new Map(Object.entries(volumes))
  const calls: string[][] = []
  const docker = async (argv: string[], signal?: AbortSignal): Promise<string> => {
    assertSandboxRuleArgv(argv, 'lab')
    calls.push(argv)
    if (argv[0] === 'volume') {
      dirs.set(argv.at(-1) ?? '', mkdtempSync(join(dir, 'snapshot-')))
      return ''
    }
    const at = flagValues(argv, '--mount').map(value => {
      const [, source = '', target = ''] =
        /^type=volume,source=([^,]+),target=([^,]+)/.exec(value) ?? []
      return { target, dir: dirs.get(source) ?? assert.fail(`no volume ${source}`) }
    })
    const onHost = (path: string): string => {
      const mount = at.find(m => path === m.target || path.startsWith(`${m.target}/`))
      return mount === undefined ? assert.fail(path) : mount.dir + path.slice(mount.target.length)
    }
    const [program = '', mode = '', text = ''] = argv.slice(-3)
    const spec = JSON.parse(text) as { store: string; mounts: { live: string; except: string[] }[] }
    const mapped = {
      store: onHost(spec.store),
      mounts: spec.mounts.map(m => ({ ...m, live: onHost(m.live) })),
    }
    const args = ['-e', program, mode, JSON.stringify(mapped)]
    return (await execFileAsync(process.execPath, args, { signal })).stdout
  }
  const supervisor = {
    claimArtifact: () => {},
    releaseArtifact: () => {},
    ownerExtraLabels: () => ({}),
  }
  const lifetime = openForkLifetime('fork-1', async () => ({ kind: 'gone', faults: [] }))
  t.after(() => lifetime.close())
  const store = openForkMountSnapshot(
    { docker, supervisor },
    { runId: 'ffr', imageName: 'relay:1', user: '1000:1000', mounts, clones: [], lifetime },
  )
  return { store, calls, lifetime }
}

/** A fork's clone volume of `/app/data` holding `seed`, and its snapshot store. */
function clonedData(t: TestContext) {
  const volume = mkdtempSync(join(dir, 'clone-'))
  const data = join(volume, 'kovo-clone')
  mkdirSync(join(data, 'sub'), { recursive: true })
  writeFileSync(join(data, 'seed'), 'seed')
  writeFileSync(join(data, 'sub', 'kept'), 'kept')
  symlinkSync('seed', join(data, 'link'))
  const mount = {
    target: '/app/data',
    volumeName: 'kovo-clone-1',
    content: { kind: 'subpath' },
  } as const
  return { data, ...snapshotOver(t, { 'kovo-clone-1': volume }, [mount]) }
}

// ------------------------------------------------------------------------------------------------ M3

/** What each path of the forked app does to its own database. */
const ROUTES: Readonly<Record<string, string>> = {
  '/touch': "INSERT INTO notes (body) VALUES ('new')",
  '/migrate': 'CREATE TRIGGER quiet AFTER INSERT ON notes BEGIN DELETE FROM notes; END',
}

/** The real prove host over forks with their own SQLite file, reset through the production port. */
function lab(
  t: TestContext,
  writeSurface: ForkWriteSurface,
  store = hostStaged,
  mountOf: ((t: TestContext) => ReturnType<typeof clonedData>) | null = null,
  /** Breaks the reset point of the fork's database `file`, once it was taken (at the round's first hop). */
  damage: (file: string) => void = () => {},
) {
  const mounted: ReturnType<typeof clonedData>[] = []
  const forks: { checkedOut: number; disposed: number } = { checkedOut: 0, disposed: 0 }
  const counters: string[] = []
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        forks.checkedOut += 1
        const { file, s0File } = forkFile()
        const clone = mountOf?.(t)
        if (clone !== undefined) mounted.push(clone)
        const server = createServer((req, res) => {
          const sql = ROUTES[req.url ?? '']
          if (sql !== undefined) {
            damage(file)
            execSql(file, sql)
          }
          if (clone !== undefined && req.url === '/upload') {
            appendFileSync(join(clone.data, 'seed'), '+round')
            writeFileSync(join(clone.data, 'upload'), 'round')
          }
          res.setHeader('content-type', 'application/json')
          res.end(JSON.stringify(clone === undefined ? {} : readdirSync(clone.data)))
        })
        await new Promise<void>(up => server.listen(0, '127.0.0.1', up))
        t.after(() => {
          server.closeAllConnections()
          server.close()
        })
        const { exec, port } = portOver(t, file)
        const dbReset = openForkWarmReset(exec, { kind: 'sqlite', store: store(file, s0File) })
        return {
          kind: 'forked',
          fork: {
            forkId: `kovo_fork_${String(forks.checkedOut).padStart(16, '0')}`,
            origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
            fsSentinel: { kind: 'not_armed' },
            dbSnapshots: port,
            warmReset: clone === undefined ? dbReset : withClonedMounts(dbReset, clone.store),
            ...{ writeSurface, heap: CLEAN_S0_HEAP, entropy: OWN_BOOT, ...FORK_IDLE },
            dispose: async () => void (forks.disposed += 1),
          },
        }
      },
    },
  }
  const origin = 'http://127.0.0.1:4021'
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    ...{ forkUniverse, runId: 'ffr', targetOrigin: origin, allowedOrigins: [origin] },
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
  const caller: RuntimeRoundCaller = {
    ...{ kind: 'swarm_worker', workerId: 'w1', refusedWrites: { refusedWrite: () => {} } },
    ...{ signal: live(), sessionEnd: live() },
  }
  const explore = async (url: string, method: string): Promise<unknown> => {
    const script = `return await (await kovo.http('alice', { method: '${method}', url: '${url}' })).text()`
    const out = await host.runExploreScript({ script, timeoutMs: 8_000, caller }, caller.signal)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    return out.returnValue
  }
  const count = (name: string) => counters.filter(c => c === `coding_prove.fork.${name}`).length
  return { host, forks, counters, explore, count, mounted }
}

/** A fork launched with a staged DB, a sentinel dir and its own clone of the primary's data volume. */
const LAUNCHED = {
  launchArgv: ['run', '--mount', 'type=volume,source=kovo-clone-1,target=/app/data', 'app:1'],
  owners: [
    { kind: 'host_staged_db', target: '/srv/db' },
    { kind: 'host_sentinel', target: '/kovo-sentinel/write' },
    { kind: 'app_volume_clone', target: '/app/data', volumeName: 'kovo-clone-1' },
  ],
} as const
const CLONE_MOUNT = { Type: 'volume', Name: 'kovo-clone-1', Destination: '/app/data', RW: true }
/** The host's two mounts, and the volume the engine minted for an image that declares a `VOLUME`. */
const FORK_MOUNTS = [
  { Type: 'bind', Source: '/kovo/staged', Destination: '/srv/db', RW: true },
  { Type: 'bind', Source: '/kovo/fork-1', Destination: '/kovo-sentinel/write', RW: true },
  { Type: 'volume', Name: 'c0'.repeat(32), Destination: '/var/cache/app', RW: true },
]

describe('M3: real mounts, never the HTTP method, decide whether a fork is kept', () => {
  it('a GET on a fork with a writable mount goes cold, though its DB reads back unchanged', async t => {
    const l = lab(t, { rootfs: 'read_only', writableMounts: ['/app/uploads'], clonedMounts: [] })
    await l.explore('/health', 'GET')
    assert.equal(l.count('explore_spent.writable_mounts'), 1, String(l.counters))
    assert.equal(l.count('explore_mounts_clean'), 0)
    assert.equal(l.count('explore_db_attested_unchanged'), 1)
    assert.deepEqual(l.forks, { checkedOut: 1, disposed: 1 })
    await l.explore('/touch', 'POST')
    assert.equal(l.forks.checkedOut, 2)
    assert.equal(l.count('explore_spent.db_rows_changed'), 1)
    assert.equal(l.count('explore_pod_reset'), 0, 'nothing is reset for a fork that goes cold')
    assert.equal(l.forks.disposed, 2)
  })

  it('POST and GET rounds that write are both reset on one fork without a writable mount', async t => {
    const l = lab(t, NO_MOUNTS)
    await l.explore('/touch', 'POST')
    await l.explore('/touch', 'GET')
    await l.explore('/health', 'DELETE')
    assert.equal(l.count('explore_pod_reset'), 2, String(l.counters))
    assert.equal(l.count('explore_pod_reset.sqlite'), 2)
    assert.equal(l.count('explore_db_attested_unchanged'), 1)
    assert.equal(l.count('explore_mounts_clean'), 3)
    assert.ok(l.count('explore_digest_cached_catalog') > 0, 'the catalog is introspected once')
    assert.deepEqual(l.forks, { checkedOut: 1, disposed: 0 })
    await l.host.closeExploreForks()
  })

  it('host-filled mounts and an engine-minted image VOLUME reset and reuse one fork across real writes', async t => {
    const l = lab(t, parseWriteSurface(JSON.stringify([false, FORK_MOUNTS]), LAUNCHED))
    await l.explore('/touch', 'POST')
    await l.explore('/touch', 'GET')
    await l.explore('/health', 'GET')
    assert.equal(l.count('explore_pod_reset'), 2, String(l.counters))
    assert.equal(l.count('explore_reused'), 2)
    assert.equal(l.count('explore_spent.writable_mounts'), 0)
    assert.equal(l.count('explore_spent.db_rows_changed'), 0)
    assert.deepEqual(l.forks, { checkedOut: 1, disposed: 0 })
    await l.host.closeExploreForks()
  })

  const CLONED = parseWriteSurface(JSON.stringify([false, [...FORK_MOUNTS, CLONE_MOUNT]]), LAUNCHED)

  it('a cloned mount beside them: every round starts on its snapshot, though a GET wrote files and no row', async t => {
    assert.deepEqual([CLONED.writableMounts, CLONED.clonedMounts], [[], ['/app/data']])
    const l = lab(t, CLONED, hostStaged, clonedData)
    const seeded = JSON.stringify(['link', 'seed', 'sub'])
    const sorted = (text: unknown) => JSON.stringify((JSON.parse(String(text)) as string[]).sort())
    assert.equal(sorted(await l.explore('/upload', 'GET')).includes('upload'), true)
    assert.equal(
      sorted(await l.explore('/health', 'GET')),
      seeded,
      'the upload never reached this round',
    )
    await l.explore('/touch', 'POST')
    assert.equal(l.count('explore_reused'), 2, String(l.counters))
    assert.equal(l.count('explore_pod_reset.cloned_mounts'), 3)
    assert.equal(
      l.count('explore_pod_reset.sqlite'),
      1,
      'only the round that moved the DB resets it',
    )
    assert.equal(l.count('explore_spent.writable_mounts'), 0)
    assert.deepEqual(l.forks, { checkedOut: 1, disposed: 0 })
    assert.equal(readFileSync(join(l.mounted[0]?.data ?? '', 'seed'), 'utf8'), 'seed')
    await l.host.closeExploreForks()
  })

  it('a cloned mount no reset covers, or one that cannot be put back, goes cold', async t => {
    const bare = lab(t, CLONED)
    await bare.explore('/health', 'GET')
    assert.equal(bare.count('explore_spent.writable_mounts'), 1, String(bare.counters))
    assert.deepEqual(bare.forks, { checkedOut: 1, disposed: 1 })

    const broken = (t2: TestContext) => {
      const clone = clonedData(t2)
      const takeSnapshot = () => Promise.reject(new Error('no space'))
      return { ...clone, store: { ...clone.store, takeSnapshot } }
    }
    const l = lab(t, CLONED, hostStaged, broken)
    await l.explore('/health', 'GET')
    assert.equal(l.count('explore_mount_snapshot_failed'), 1, String(l.counters))
    assert.equal(l.count('explore_reset_refused'), 1)
    assert.equal(l.count('explore_spent.cloned_mounts_changed'), 1)
    assert.deepEqual(l.forks, { checkedOut: 1, disposed: 1 })
  })

  it('only the very volume the launcher cloned is a clone; one the fork reads only carries nothing over', () => {
    const surfaceOf = (mount: object) =>
      parseWriteSurface(JSON.stringify([false, [...FORK_MOUNTS, mount]]), LAUNCHED)
    for (const other of [
      { ...CLONE_MOUNT, Name: 'live-data' },
      { ...CLONE_MOUNT, Type: 'bind' },
      { ...CLONE_MOUNT, Name: undefined },
    ]) {
      const { writableMounts, clonedMounts } = surfaceOf(other)
      assert.deepEqual([writableMounts, clonedMounts], [['/app/data'], []])
    }
    const { writableMounts, clonedMounts } = surfaceOf({ ...CLONE_MOUNT, RW: false })
    assert.deepEqual([writableMounts, clonedMounts], [[], []])
  })

  it('one unowned writable host bind beside them still sends every round cold', async t => {
    const mounts = [
      ...FORK_MOUNTS,
      { Type: 'bind', Source: '/srv/up', Destination: '/up', RW: true },
    ]
    const surface = parseWriteSurface(JSON.stringify([false, mounts]), LAUNCHED)
    assert.deepEqual(surface.writableMounts, ['/up'])
    const l = lab(t, surface)
    await l.explore('/touch', 'POST')
    await l.explore('/health', 'GET')
    assert.equal(l.count('explore_reused'), 0, String(l.counters))
    assert.equal(l.count('explore_pod_reset'), 0)
    assert.equal(l.count('explore_spent.writable_mounts'), 2)
    assert.deepEqual(l.forks, { checkedOut: 2, disposed: 2 })
  })

  it('a cold fork over an unowned mount records one diagnostic per event and never throws; own mounts record none', () => {
    const settle = (mounts: readonly object[], effects: readonly WarmPodRoundEffect[]) => {
      const scope = createContractScope({ kind: 'enforce', expectDiagnostics: [] })
      const writeSurface = parseWriteSurface(JSON.stringify([false, mounts]), LAUNCHED)
      const run = () => Promise.reject(new Error('no engine'))
      const reset = { kind: 'bound', run, sidecars: [] } as const
      const pod = { heap: CLEAN_S0_HEAP, reset, writeSurface }
      const settled = withContractScope(scope, () => effects.map(e => resetOrReuseWarmPod(pod, e)))
      return { scope, settled }
    }
    const effects = [{ kind: 'read_only' }, { kind: 'dirty', reason: 'db_rows_changed' }] as const
    const bind = { Type: 'bind', Source: '/srv/up', Destination: '/up', RW: true }
    const shared = settle([...FORK_MOUNTS, bind], effects)
    const cold = { kind: 'cold_fork', reason: 'writable_mounts:/up' }
    assert.deepEqual(shared.settled, [cold, cold])
    const [trip, ...others] = shared.scope.trips()
    assert.ok(trip !== undefined && others.length === 0)
    assert.equal(trip.count, 2, 'every event is recorded')
    assert.equal(trip.first.id, 'runtime.lab_fork.warm_pod_writable_mounts')
    assert.equal(trip.first.severity, 'diagnostic')
    assert.deepEqual(trip.first.facts, {
      mounts: 1,
      targets: { kind: 'masked', chars: 3 },
      rootfs: { kind: 'token', token: 'writable' },
      effect: { kind: 'token', token: 'read_only' },
      heap_epoch: 0,
    })
    assert.throws(() => shared.scope.assertClean(), /warm_pod_writable_mounts/)

    const own = settle(FORK_MOUNTS, effects)
    assert.deepEqual(
      own.settled.map(s => s.kind),
      ['reuse', 'reset'],
    )
    assert.deepEqual(own.scope.trips(), [])
  })

  it('a volume handed over by name or without one counts; host-filled mounts and a tmpfs do not', () => {
    const mounts = [
      { Type: 'volume', Name: 'shared-cache', Destination: '/var/cache/app', RW: true },
      { Type: 'volume', Destination: '/var/unnamed', RW: true },
      { Type: 'volume', Destination: '/data/', RW: true },
      { Type: 'bind', Destination: '/etc/app', RW: false },
      { Type: 'tmpfs', Destination: '/run', RW: true },
    ]
    const launchArgv = ['run', '-v', 'shared-cache:/var/cache/app', 'app:1']
    const launched = {
      launchArgv,
      owners: [{ kind: 'host_staged_db', target: '/data' }],
    } as const
    assert.deepEqual(parseWriteSurface(JSON.stringify([false, mounts]), launched), {
      rootfs: 'writable',
      writableMounts: ['/var/cache/app', '/var/unnamed'],
      clonedMounts: [],
    })
    assert.deepEqual(parseWriteSurface('[true,null]', launched), NO_MOUNTS)
    for (const answer of ['{}', '[true]', '[null,[]]', '[true,[{"Destination":"/x"}]]'])
      assert.throws(() => parseWriteSurface(answer, launched), /lab fork/, answer)
  })

  it('PROVE: a fork whose heap served a round is no FreshForkUniverse', () => {
    const { heapEpoch }: FreshForkUniverse['heap'] = CLEAN_S0_HEAP
    assert.equal(heapEpoch, 0)
    const widened = (warm: ProveForkUniverse): FreshForkUniverse =>
      // @ts-expect-error a `db_reset_dirty_heap` fork never types as the one a proof round installs
      warm
    assert.equal(typeof widened, 'function')
  })
})

// ------------------------------------------------------------------------------------------------ M4: digest

describe('M4: the digest covers key counters and the declared catalog', () => {
  const digestOf = async (port: ReturnType<typeof portOver>['port']) => {
    const read = await port.digestScope(live())
    return read.kind === 'attested' ? read : assert.fail(JSON.stringify(read))
  }

  it('a burnt AUTOINCREMENT value and a DDL change move it; a plain rowid schema digests without a counter', async t => {
    const { file } = forkFile()
    const { port } = portOver(t, file)
    const before = await digestOf(port)
    assert.equal(before.catalog, 'introspected')
    assert.deepEqual(await digestOf(port), { ...before, catalog: 'cached' })
    execSql(file, "INSERT INTO notes (body) VALUES ('x'); DELETE FROM notes WHERE body = 'x'")
    const burnt = await digestOf(port)
    assert.notEqual(burnt.digest, before.digest, 'the same rows, another next key')
    execSql(file, 'CREATE INDEX by_body ON notes (body)')
    const altered = await digestOf(port)
    assert.notEqual(altered.digest, burnt.digest)
    assert.equal(altered.catalog, 'introspected', 'a moved catalog is read afresh')
    execSql(file, "ALTER TABLE notes ADD COLUMN extra TEXT DEFAULT 'a'")
    const added = await digestOf(port)
    execSql(file, "UPDATE notes SET extra = 'b'")
    assert.notEqual((await digestOf(port)).digest, added.digest, 'the new column is hashed')

    const plain = forkFile(
      'delete',
      'CREATE TABLE t (id INTEGER PRIMARY KEY); INSERT INTO t VALUES (1)',
    )
    await digestOf(portOver(t, plain.file).port)
  })

  it("Postgres: a sequence's first nextval() moves is_called alone, and an unreadable one refuses", async () => {
    const state = (isCalled: boolean, denied: '0' | '1') =>
      readCatalogState(
        'postgres',
        async sql => {
          if (sql.includes('is_called')) return `["public.s","1","${isCalled}"]\n`
          return sql.includes('has_sequence_privilege') ? `["public.s","${denied}"]\n` : '["ddl"]\n'
        },
        live(),
      )
    const [untouched, called] = [await state(false, '0'), await state(true, '0')]
    assert.ok(untouched.kind === 'read' && called.kind === 'read')
    assert.notEqual(untouched.counters, called.counters)
    assert.deepEqual(await state(false, '1'), { kind: 'refused', unreadableCounter: 'public.s' })
  })

  it('a reset that leaves a burnt key, or a round that ran DDL, is a cold fork', async t => {
    // The row goes back, `sqlite_sequence` does not.
    const partial = (file: string) =>
      execSql(baselineOf(file), "UPDATE sqlite_sequence SET seq = 99 WHERE name = 'notes'")
    const burnt = lab(t, NO_MOUNTS, hostStaged, null, partial)
    await burnt.explore('/touch', 'POST')
    assert.equal(burnt.count('explore_reset_unverified'), 1, String(burnt.counters))
    assert.equal(burnt.forks.disposed, 1)

    // SQLite's backup undoes DDL as well, so only a store whose post-boot copy is gone shows it.
    const stuck = lab(t, NO_MOUNTS, hostStaged, null, file => rmSync(baselineOf(file)))
    await stuck.explore('/migrate', 'GET')
    assert.equal(stuck.count('explore_pod_reset'), 0, String(stuck.counters))
    assert.equal(stuck.count('explore_spent.db_rows_changed'), 1)
    assert.equal(stuck.forks.disposed, 1)
  })
})

// ------------------------------------------------------------------------------------------------ M4: SQLite

describe('M4: SQLite goes back in place, or the fork goes cold', { concurrency: true }, () => {
  const exec = {
    run: () => Promise.reject(new Error('no engine')),
    readSession: { kind: 'startup_one_shot' },
  } as const
  const rows = (db: DatabaseSync) => db.prepare('SELECT count(*) AS n FROM notes').get()?.n

  for (const mode of ['delete', 'wal'] as const)
    it(`host-staged, ${mode}: same inode, an open handle reads S_0, and a writer refuses the reset`, async t => {
      const { file, s0File } = forkFile(mode)
      const app = new DatabaseSync(file)
      t.after(() => app.close())
      app.exec("INSERT INTO notes (body) VALUES ('x'); CREATE TABLE made (n)")
      const { ino } = statSync(file)
      await replaySqliteS0(exec, hostStaged(file, s0File), live())
      assert.equal(statSync(file).ino, ino)
      assert.equal(rows(app), 1)
      assert.equal(app.prepare('PRAGMA integrity_check').get()?.integrity_check, 'ok')
      assert.throws(() => app.prepare('SELECT * FROM made'), /no such table/)

      const port = openForkWarmReset(exec, { kind: 'sqlite', store: hostStaged(file, s0File) })
      await takeDbBaselines(port, live())
      app.exec("BEGIN IMMEDIATE; INSERT INTO notes (body) VALUES ('held')")
      const refused = await resetWarmPod(port.kind === 'bound' ? port : assert.fail(), live())
      assert.match(refused.kind === 'cold_fork' ? refused.reason : 'reset', /SQLITE_BUSY/)
      app.exec('ROLLBACK')
    })

  it('a file mounted alone is refused in WAL mode: its WAL is in the container', async () => {
    const { file, s0File } = forkFile('wal')
    const store = { ...hostStaged(file, s0File), journals: 'container_rootfs' } as SqliteForkStore
    await assert.rejects(replaySqliteS0(exec, store, live()), /WAL/)
  })

  it('on a volume, the container python restores it and refuses a busy file', async t => {
    const { file, s0File } = forkFile()
    const app = new DatabaseSync(file)
    t.after(() => app.close())
    app.exec("INSERT INTO notes (body) VALUES ('x')")
    const own = portOver(t, file)
    const store = { kind: 'in_container', conn: conn(file), s0File } as const
    await replaySqliteS0(own.exec, store, live())
    assert.equal(rows(app), 1)
    app.exec('BEGIN IMMEDIATE')
    await assert.rejects(replaySqliteS0(own.exec, store, live()), /SQLITE_BUSY|locked/)
    app.exec('ROLLBACK')
  })

  it('sqlite3 takes the S_0 path as one quoted argument; the other rungs have no bounded backup', () => {
    const cli = sqliteBackupArgv(
      conn('/data/app.db'),
      { kind: 'sqlite3_cli' },
      '/data/a "b\\c.sqlite',
    )
    assert.ok(cli.kind === 'argv')
    assert.deepEqual(cli.argv.slice(-2), [
      '/data/app.db',
      '.restore main "/data/a \\"b\\\\c.sqlite"',
    ])
    for (const client of [
      { kind: 'node_sqlite' },
      { kind: 'helper_container', user: '1000:1000' },
    ] as const)
      assert.equal(sqliteBackupArgv(conn('/d'), client, '/s').kind, 'unsupported')
  })
})

// ------------------------------------------------------------------------------------------------ M4: mounts

describe('M4: a cloned mount goes back to its snapshot in place, or refuses', () => {
  it('puts back edits, deletions, additions, modes, links and mtimes; an open handle keeps its inode', async t => {
    const { data, store, calls } = clonedData(t)
    const at = (name: string) => join(data, name)
    await store.takeSnapshot(live())
    const was = { seed: statSync(at('seed')), root: statSync(data) }
    writeFileSync(at('seed'), 'SEED')
    chmodSync(at('seed'), 0o400)
    unlinkSync(at('sub/kept'))
    unlinkSync(at('link'))
    symlinkSync('/etc/passwd', at('link'))
    mkdirSync(at('new/deep'), { recursive: true })
    writeFileSync(at('new/deep/file'), 'x')
    await store.resetToSnapshot(live())
    assert.equal(readFileSync(at('seed'), 'utf8'), 'seed')
    const now = statSync(at('seed'))
    assert.deepEqual([now.ino, now.mode], [was.seed.ino, was.seed.mode])
    assert.equal(Math.floor(now.mtimeMs), Math.floor(was.seed.mtimeMs))
    assert.equal(Math.floor(statSync(data).mtimeMs), Math.floor(was.root.mtimeMs))
    assert.equal(readFileSync(at('sub/kept'), 'utf8'), 'kept')
    assert.equal(readlinkSync(at('link')), 'seed')
    assert.equal(existsSync(at('new')), false)
    // A directory where a file was, and a file where a directory was.
    renameSync(at('sub'), at('seed2'))
    writeFileSync(at('sub'), 'x')
    unlinkSync(at('seed'))
    mkdirSync(at('seed'))
    await store.resetToSnapshot(live())
    assert.deepEqual(readdirSync(data).sort(), ['link', 'seed', 'sub'])
    assert.equal(readFileSync(at('sub/kept'), 'utf8'), 'kept')

    const [create, snapshot = [], reset = []] = calls
    assert.equal(create?.[0], 'volume')
    const readonly = (argv: string[]) =>
      flagValues(argv, '--mount').map(m => m.endsWith(',readonly'))
    assert.deepEqual(
      [readonly(snapshot), readonly(reset)],
      [
        [false, true],
        [true, false],
      ],
    )
  })

  it('refuses without a snapshot, on a changed SQLite file, and once the fork is torn down', async t => {
    const { data, store, lifetime } = clonedData(t)
    execSql(join(data, 'queue.db'), SCHEMA)
    await assert.rejects(store.resetToSnapshot(live()), /no volume/)
    await store.takeSnapshot(live())
    await store.resetToSnapshot(live())
    writeFileSync(join(data, 'queue.db-wal'), 'x')
    await assert.rejects(store.resetToSnapshot(live()), /a SQLite file changed/)
    unlinkSync(join(data, 'queue.db-wal'))
    execSql(join(data, 'queue.db'), "INSERT INTO notes (body) VALUES ('x')")
    await assert.rejects(store.resetToSnapshot(live()), /a SQLite file changed/)
    await lifetime.close()
    await assert.rejects(store.resetToSnapshot(live()), /torn down/)
  })

  it("on a whole data volume the fork's own database is left to its own reset, and the files beside it go back", async t => {
    const volume = mkdtempSync(join(dir, 'data-'))
    const file = join(volume, 'app.db')
    execSql(file, SCHEMA)
    const content = { kind: 'sqlite_volume', liveFile: '/data/app.db' } as const
    const mount = { target: '/data', volumeName: 'kovo-data-1', content }
    const { store } = snapshotOver(t, { 'kovo-data-1': volume }, [mount])
    await store.takeSnapshot(live())
    execSql(file, "INSERT INTO notes (body) VALUES ('x')")
    const moved = readFileSync(file)
    writeFileSync(`${file}-journal`, 'j')
    writeFileSync(join(volume, 'session'), 'x')
    await store.resetToSnapshot(live())
    assert.deepEqual(readdirSync(volume).sort(), ['app.db', 'app.db-journal'])
    assert.deepEqual(readFileSync(file), moved)
  })
})

// ------------------------------------------------------------------------------------------------ M4: Postgres

describe("M4: a Postgres replay's superuser session never passes for the app's statements", () => {
  const row = (user: string, message: string, location: string): string => {
    const cols = Array.from({ length: 26 }, () => '')
    Object.assign(cols, { 0: 'now', 1: user, 5: 's1', 11: 'LOG', 13: message, 21: location })
    return `${cols.map(c => `"${c}"`).join(',')}\n`
  }
  const app = row('app', 'statement: SELECT 1', 'exec_simple_query, postgres.c:1')

  it('a superuser connection row alone leaves the journal unattested', () => {
    assert.equal(parsePgCsvlog(app, 0, ['postgres']).kind, 'complete')
    const injected = row(
      'postgres',
      'connection authorized: user=postgres',
      'PerformAuthentication, postinit.c:1',
    )
    assert.deepEqual(parsePgCsvlog(app + injected, 0, ['postgres']), {
      kind: 'unattested',
      reason: 'csvlog_superuser_session',
    })
    assert.ok(pgStatementJournalArgs('').includes('log_connections=on'))
    assert.deepEqual(clonePgServerArgs(['-c', 'log_connections=off', '-c', 'work_mem=8MB']), [
      '-c',
      'work_mem=8MB',
    ])
  })

  it('the reset is judged by the digest, and runs through the attested login of the clone', async () => {
    const calls: string[][] = []
    const spec = {
      ...{ dataDirectory: '/pgdata', port: 5433 },
      live: {
        ...{ engine: 'postgres', container: 'live-db', user: 'app', database: 'app' },
        auth: { kind: 'password_env', password: 'pw' },
      },
    } as unknown as Parameters<typeof PG_ADAPTER.warmReset.replayBaseline>[0]['spec']
    assert.deepEqual(PG_ADAPTER.warmReset.journalOf(spec, 'clone'), { kind: 'explore_digest_only' })
    const run = async (argv: readonly string[]): Promise<string> => {
      calls.push([...argv])
      return ''
    }
    const exec = { run, readSession: { kind: 'startup_one_shot' } } as const
    await PG_ADAPTER.warmReset.captureBaseline({ exec, spec, container: 'clone', signal: live() })
    await PG_ADAPTER.warmReset.replayBaseline({ exec, spec, container: 'clone', signal: live() })
    assert.equal(calls.length, 2)
    for (const argv of calls) {
      assert.ok(argv.includes('clone') && !argv.includes('live-db'))
      for (const arg of ['--username=app', '--port=5433', '/pgdata/kovo-post-boot-reset'])
        assert.ok(argv.includes(arg), arg)
    }
    assert.ok(calls[1]?.includes('--single-transaction'))
  })
})

// ------------------------------------------------------------------------------------------------ M4: drain

describe('M4: a reset ends the snapshot client and keeps the idle read client', () => {
  it('drains one child of two, and the kept one still answers', async t => {
    const drained: unknown[] = []
    const on = (message: unknown): void => void drained.push(message)
    subscribe('lab.db_read_session.drained_before_reset', on)
    t.after(() => void unsubscribe('lab.db_read_session.drained_before_reset', on))
    const { port } = portOver(t, forkFile().file)
    assert.equal((await port.digestScope(live())).kind, 'attested')
    await port.drainSessions('snapshots')
    assert.deepEqual(drained, [{ children: 1 }])
    assert.equal((await port.digestScope(live())).kind, 'attested')
    await port.drainSessions('all')
    assert.deepEqual(drained.at(-1), { children: 2 }, 'the read client outlived the first drain')
  })
})
