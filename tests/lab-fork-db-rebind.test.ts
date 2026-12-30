/**
 * The databases of a frozen stack (hermetic, no Docker). The stack is the one `closeStack` finds in scripted
 * `docker inspect` documents, and SQLite's check runs on real files, by the Node of this computer:
 *
 *   - servers and SQLite files mix, and a file two containers share is one database;
 *   - only a database in the primary's root file system has that committed;
 *   - a file no fork gets a true copy of refuses the plan, each for its own reason.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { containerLaunchSpec } from '../src/server/runtime/lab/lab-attach-fork-template.ts'
import {
  checkFrozenSqlite,
  planPhysicalObservers,
  rebindForkSql,
} from '../src/server/runtime/lab/lab-fork-db-rebind.ts'
import type { DbHolderLaunch } from '../src/server/runtime/lab/lab-fork-db-rebind.ts'
import { closeStack } from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import type { LiveContainerId } from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import { forkSqlStateOf } from '../src/server/runtime/lab/lab-s0-universe.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { ownSortOrder } from './helpers/own-sort-order.ts'
import { idOf as sha } from './helpers/pg-fork-server-engine.ts'

type Doc = Record<string, unknown>
interface Spec {
  readonly name: string
  readonly mounts?: readonly Doc[]
  readonly host?: Doc
  readonly env?: readonly string[]
  readonly cmd?: readonly string[]
  readonly user?: DbHolderLaunch['user']
}

const idOf = (name: string): LiveContainerId => sha(name) as LiveContainerId
const vol = (Name: string, Destination: string, RW = true): Doc => ({
  ...{ Type: 'volume', Name, Destination, RW, Source: `/volumes/${Name}/_data` },
})
const bind = (Source: string, Destination: string, RW: boolean): Doc => ({
  ...{ Type: 'bind', Source, Destination, RW },
})
const sqlite = (container: string, file: string): DbConnection => ({
  ...{ engine: 'sqlite', container: idOf(container), file },
})
const postgres = (container: string, database = 'app'): DbConnection => ({
  ...{ engine: 'postgres', container: idOf(container), user: 'app', database },
  auth: { kind: 'container_local' },
})

const docOf = ({ name, mounts = [], host = {}, env = [], cmd = [] }: Spec): Doc => ({
  ...{ Id: idOf(name), Name: `/${name}`, Image: `sha256:${idOf(name)}`, Mounts: mounts },
  State: { Running: true, Paused: false, Restarting: false, Pid: 4242, StartedAt: 't' },
  Config: { Hostname: name, Domainname: '', Labels: {}, Env: env, Cmd: cmd },
  HostConfig: { NetworkMode: 'app', ...host },
  NetworkSettings: { Networks: { app: { NetworkID: idOf('app'), Aliases: [name] } } },
})

/** The plan for `databases` of the stack around the first of `specs`; a container named `db` is a server. */
async function plan(specs: readonly Spec[], databases: readonly DbConnection[]) {
  const docs = new Map(specs.map(spec => [String(idOf(spec.name)), docOf(spec)]))
  const run = async (argv: readonly string[]): Promise<string> =>
    argv[0] === 'ps'
      ? [...docs.keys()].join('\n')
      : JSON.stringify(argv.slice(3).map(id => docs.get(id)))
  const name = specs[0]?.name ?? ''
  const closure = await closeStack(
    { run, listSqliteFiles: noSqliteSearch, readSession: HERMETIC_READS },
    {
      ...{ runId: 'run-rebind', primary: { name, id: idOf(name) } },
      ...{ serverIds: new Set([idOf('db')]), externalBridgePeerIds: new Set<string>() },
      ...{ hostOwnedMounts: [], signal: AbortSignal.timeout(5_000) },
      mountCache: { locality: async () => ({ kind: 'remote', detail: 'another host' }) },
    },
  )
  assert.ok(closure.kind === 'closed', JSON.stringify(closure))
  const holders = new Map(
    specs.map((spec): [LiveContainerId, DbHolderLaunch] => {
      const read = containerLaunchSpec(docOf(spec))
      assert.ok(read.kind === 'launch')
      const user = spec.user ?? { kind: 'non_root', user: '1000:1000' }
      return [idOf(spec.name), { launch: read.launch, user }]
    }),
  )
  return planPhysicalObservers({ stack: closure.stack, databases, holders })
}
async function planned(...args: Parameters<typeof plan>) {
  const made = await plan(...args)
  assert.ok(made.kind === 'planned', JSON.stringify(made))
  return made
}
/** Why there is no plan: the reason, and that `detail` says what is wrong. */
async function refusalOf(detail: RegExp, ...args: Parameters<typeof plan>) {
  const made = await plan(...args)
  assert.ok(made.kind !== 'planned', 'planned')
  assert.match(made.detail, detail)
  return made.kind === 'refused' ? made.refusal.reason : made.fault
}

const WEB: Spec = { name: 'web', mounts: [vol('shared', '/shared')] }
const WORKER: Spec = { name: 'worker', mounts: [vol('shared', '/work')] }
const REDIS: Spec = { name: 'redis' }
const DB: Spec = { name: 'db' }

test('app-mixed-db: a server, a rootfs file and a file two containers share are three databases, none left out', async () => {
  const { observers, primaryRootfs } = await planned(
    [WEB, WORKER, REDIS, DB],
    [
      sqlite('worker', '/work/jobs.db'),
      postgres('db'),
      sqlite('web', '/app/cache.db'),
      sqlite('web', '/shared/jobs.db'),
    ],
  )
  assert.deepEqual(observers, [
    { kind: 'server', live: postgres('db'), serverId: idOf('db') },
    {
      ...{ kind: 'sqlite', live: sqlite('web', '/app/cache.db'), ownerId: idOf('web') },
      physicalKey: `${idOf('web')}/app/cache.db`,
    },
    {
      ...{ kind: 'sqlite', live: sqlite('web', '/shared/jobs.db'), ownerId: idOf('web') },
      physicalKey: 'volume:shared/jobs.db',
    },
  ])
  assert.equal(primaryRootfs, 'commit')

  const clones = new Map([
    [idOf('web'), 'fork-web'],
    [idOf('db'), 'fork-db'],
  ])
  assert.deepEqual(rebindForkSql(observers, clones), {
    kind: 'sql',
    gaps: [],
    connections: [
      { ...postgres('db'), container: 'fork-db' },
      { engine: 'sqlite', container: 'fork-web', file: '/app/cache.db' },
      { engine: 'sqlite', container: 'fork-web', file: '/shared/jobs.db' },
    ],
  })
  clones.delete(idOf('db'))
  assert.throws(() => rebindForkSql(observers, clones), /no clone runs/)
})

test('only a database in the root file system of the primary has it committed', async () => {
  const stack = [WEB, WORKER, DB]
  const rootfsOf = async (...dbs: DbConnection[]) => (await planned(stack, dbs)).primaryRootfs
  assert.equal(await rootfsOf(), 'keep_image')
  assert.equal(await rootfsOf(postgres('db')), 'keep_image')
  assert.equal(await rootfsOf(sqlite('web', '/shared/jobs.db')), 'keep_image')
  // The freeze commits a sibling that changed by its own rule.
  assert.equal(await rootfsOf(sqlite('worker', '/app/own.db')), 'keep_image')
  assert.equal(await rootfsOf(sqlite('web', '/app/cache.db')), 'commit')
})

test('one file is one database through any subpath; files of other volumes or containers are others', async () => {
  const jobs: Spec = {
    ...{ name: 'worker', mounts: [vol('shared', '/jobs')] },
    host: { Mounts: [{ Type: 'volume', Target: '/jobs', VolumeOptions: { Subpath: 'a/jobs' } }] },
  }
  const keys = async (specs: readonly Spec[], ...dbs: DbConnection[]) =>
    (await planned(specs, dbs)).observers.map(o => (o.kind === 'sqlite' ? o.physicalKey : o.kind))
  assert.deepEqual(
    await keys(
      [WEB, jobs],
      sqlite('web', '/shared/a/jobs/q.db'),
      sqlite('worker', '/jobs/q.db'),
      sqlite('web', '/shared/q.db'),
    ),
    ['volume:shared/a/jobs/q.db', 'volume:shared/q.db'],
  )
  assert.deepEqual(
    await keys([{ name: 'web' }, WORKER], sqlite('web', '/a.db'), sqlite('worker', '/a.db')),
    [`${idOf('web')}/a.db`, `${idOf('worker')}/a.db`],
  )
  // A volume mounted inside another one holds what is below it.
  const nested = { name: 'web', mounts: [vol('outer', '/data'), vol('inner', '/data/in')] }
  assert.deepEqual(await keys([nested], sqlite('web', '/data/in/x.db')), ['volume:inner/x.db'])
  // By id and by name, a server is one server.
  const byName = { ...postgres('db'), container: 'db' }
  assert.deepEqual(await keys([WEB, DB], postgres('db'), byName, postgres('db', 'more')), [
    'server',
    'server',
  ])
})

test('a shared file is read through a container that may write it', async () => {
  const reads: Spec = { name: 'web', mounts: [vol('shared', '/shared', false)] }
  const { observers } = await planned(
    [reads, WORKER],
    [sqlite('web', '/shared/jobs.db'), sqlite('worker', '/work/jobs.db')],
  )
  assert.deepEqual(
    observers.map(o => o.live),
    [sqlite('worker', '/work/jobs.db')],
  )
})

test('a SQLite file in memory is refused as such, wherever the engine lists the tmpfs', async () => {
  const at = [sqlite('web', '/ram/x.db')]
  const reason = 'sqlite_tmpfs_unshareable'
  const flag = { name: 'web', host: { Tmpfs: { '/ram': '' } } }
  assert.equal(await refusalOf(/in memory/, [flag, DB], [postgres('db'), ...at]), reason)
  const mount = { name: 'web', mounts: [{ Type: 'tmpfs', Destination: '/ram', RW: true }] }
  assert.equal(await refusalOf(/in memory/, [mount], at), reason)
  assert.equal(await refusalOf(/in memory/, [WEB], [sqlite('web', '/dev/shm/x.db')]), reason)
  const over = { name: 'web', mounts: [vol('v', '/data')], host: { Tmpfs: { '/data/ram': '' } } }
  assert.equal(await refusalOf(/in memory/, [over], [sqlite('web', '/data/ram/x.db')]), reason)
  await planned([over], [sqlite('web', '/data/x.db')])
})

test('a SQLite file on a host path the stack may write is refused; one it only reads is not', async () => {
  const at = [sqlite('web', '/data/x.db')]
  const writable = { name: 'web', mounts: [bind('/srv/data', '/data', true)] }
  assert.equal(await refusalOf(/host path web may write/, [writable], at), 'fork_mounts_unattested')
  // Read through one mount, written through another.
  const both = {
    name: 'web',
    mounts: [bind('/srv/data', '/data', false), bind('/srv', '/s', true)],
  }
  assert.equal(await refusalOf(/host path web may write/, [both], at), 'fork_mounts_unattested')
  const { observers } = await planned(
    [{ name: 'web', mounts: [bind('/srv/data', '/data', false)] }],
    at,
  )
  assert.deepEqual(
    observers.map(o => o.kind === 'sqlite' && o.physicalKey),
    ['bind:/srv/data/x.db'],
  )
})

test('a file whose journals lie on another mount is refused', async () => {
  const alone = { name: 'web', mounts: [vol('v', '/data/x.db')] }
  const at = [sqlite('web', '/data/x.db')]
  assert.equal(await refusalOf(/-wal file on another/, [alone], at), 'fork_mounts_unattested')
  const inMemory = { ...alone, host: { Tmpfs: { '/data': '' } } }
  assert.equal(await refusalOf(/-wal file in memory/, [inMemory], at), 'sqlite_tmpfs_unshareable')
})

test('a file in the root file system of a root container is refused; one on its volume is not', async () => {
  const root: Spec = { ...WEB, user: { kind: 'root' } }
  const own = [sqlite('web', '/app/cache.db')]
  assert.equal(await refusalOf(/root container/, [root], own), 'sqlite_root_owned')
  await planned([root], [sqlite('web', '/shared/jobs.db')])
})

test('a writer that turns the journal off refuses the file, and no other one', async () => {
  const at = [sqlite('web', '/shared/jobs.db')]
  const env = { ...WORKER, env: ['DB_URL=file:/work/jobs.db?_journal_mode=OFF'] }
  const cmd = { ...WORKER, cmd: ['serve', '--pragma', 'journal_mode=memory'] }
  for (const worker of [env, cmd])
    assert.equal(await refusalOf(/worker turns/, [WEB, worker], at), 's0_freeze_refused')
  await planned([WEB, env], [sqlite('web', '/app/cache.db')])
  await planned([WEB, { ...WORKER, env: ['DB_URL=file:/work/jobs.db?_journal_mode=WAL'] }], at)
})

test('a database in a container no fork clones is refused', async () => {
  for (const db of [sqlite('stranger', '/x.db'), postgres('web'), sqlite('db', '/x.db')])
    assert.equal(await refusalOf(/no fork clones/, [WEB, DB], [db]), 'fork_peers_unattested')
})

test('a damaged copy refuses the freeze; one only its app can check is named', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'db-rebind-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const { observers } = await planned(
    [WEB],
    ['whole', 'own', 'broken'].map(name => sqlite('web', `/shared/${name}.db`)),
  )
  const copies = observers.flatMap(observer =>
    observer.kind === 'sqlite'
      ? [{ observer, reader: 'reader', file: join(dir, observer.live.file.slice(8)) }]
      : [],
  )
  const [whole, own, broken] = copies
  assert.ok(whole !== undefined && own !== undefined && broken !== undefined)
  for (const { file } of [whole, own]) {
    const db = new DatabaseSync(file)
    db.exec("CREATE TABLE t (c TEXT); INSERT INTO t VALUES ('x')")
    db.close()
  }
  execFileSync(process.execPath, ['-e', ownSortOrder(own.file)], { stdio: 'ignore' })
  writeFileSync(broken.file, `SQLite format 3\0${'x'.repeat(4080)}`)
  const here = {
    exec: async (_reader: string, { cmd }: { readonly cmd: readonly string[] }) => {
      const run = spawnSync(process.execPath, cmd.slice(1), { encoding: 'utf8' })
      return { exitCode: run.status ?? -1, stdout: run.stdout, stderr: run.stderr }
    },
  }
  const signal = AbortSignal.timeout(20_000)
  assert.deepEqual(await checkFrozenSqlite(here, [whole, own], signal), {
    ...{ kind: 'checked', notChecked: [own.observer] },
  })
  const damaged = await checkFrozenSqlite(here, [whole, broken], signal)
  assert.ok(damaged.kind === 'unsettled' && damaged.fault === 's0_freeze_refused')
})

test('a stack without a database is `none`, and never when one was left out', () => {
  assert.deepEqual(rebindForkSql([], new Map()), { kind: 'none' })
  const gap = { permanence: 'standing', reason: 'no_tables', detail: 'x' } as const
  assert.throws(() => forkSqlStateOf([], [gap]), /left out and none read/)
})
