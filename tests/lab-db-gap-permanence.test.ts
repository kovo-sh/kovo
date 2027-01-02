/**
 * What a run keeps of its lab DB discovery (hermetic, no Docker; the engine CLI is the only stubbed boundary):
 *   - a transient gap (a DB still starting, a neighbour that exited mid-inspect) answers the current read only: verified
 *     databases serve keyed reads, whole-lab reads refuse, and the next read retries what is not verified yet;
 *   - a verified database keeps its `plantIndex` and catalog across those retries, whatever order discovery lists;
 *   - clean twin: a settled discovery, a standing gap included, runs once for the whole run;
 *   - a container whose `inspect` answers no document is a transient `db_unreachable` gap, never an absent database.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test } from 'node:test'
import { labRunIds } from '../src/server/core/ids/lab-ids.ts'
import type { DbConnection, DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import {
  type ContainerMeta,
  dbUnreachable,
  type LabDbGap,
} from '../src/server/runtime/lab/lab-db-anchor.ts'
import { dsnAliasAnchors } from '../src/server/runtime/lab/lab-db-anchor-peers.ts'
import {
  candidateConnections,
  labDbConnections,
} from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { discoverKovoLabDbConnections } from '../src/server/runtime/lab/lab-db-scope-kovo.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { resolveLiveLabLogContext } from '../src/server/runtime/lab/target-log-discovery.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { sqliteFiles } from './helpers/sqlite-archives.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const root = mkdtempSync(join(tmpdir(), 'kovo-gap-permanence-'))
after(() => rmSync(root, { recursive: true, force: true }))
const signal = (): AbortSignal => AbortSignal.timeout(5_000)

function create(file: string, table: string): void {
  const db = new DatabaseSync(file)
  db.exec(
    `CREATE TABLE ${table} (id INTEGER PRIMARY KEY, body TEXT); INSERT INTO ${table} VALUES (1, 'x')`,
  )
  db.close()
}

/** A port over `files`, counting its discoveries and the engine calls each file's reads took. */
function portOf(files: readonly string[], gapsAt: (discovery: number) => readonly LabDbGap[]) {
  const seen = { discoveries: 0, argvs: [] as string[] }
  const port = bindLabDbSnapshotPort({
    exec: {
      run: async argv => {
        seen.argvs.push(argv.join(' '))
        return runFakeSqlite3Cli(argv, root, (db, sql) => {
          return printedRows(db, sql)
        })
      },
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    connections: async () => ({
      conns: files.map((file): DbConnection => ({ engine: 'sqlite', container: 'ctr-a', file })),
      gaps: gapsAt(++seen.discoveries),
    }),
  })
  return { port: port.kind === 'bound' ? port : assert.fail(port.reason), seen }
}
type Port = ReturnType<typeof portOf>['port']

const OWNERSHIP = { personas: [] }
const target = (table: string) => [
  { table, pk: '1', owner: { principal: 'bob', tenant: 'tenant_b' } },
]
const keyed = async (port: Port, table: string): Promise<string> =>
  (await port.capture(target(table), OWNERSHIP, signal())).capture.kind

describe('the run keeps a settled discovery only', () => {
  test('a DB still starting is retried by the next read; the verified one answers meanwhile and keeps its index', async () => {
    // The late database is listed first, so a rebuilt list would shift the other one's index.
    const [late, notes] = [join(root, 'late.db'), join(root, 'notes.db')]
    create(notes, 'notes')
    const { port, seen } = portOf([late, notes], () => [])
    assert.equal(await keyed(port, 'notes'), 'complete')
    assert.equal((await port.captureScope(signal())).kind, 'refused')
    assert.equal(await keyed(port, 'orders'), 'refused')
    const at0 = await port.capturePlant(0, target('notes'), OWNERSHIP, signal())
    assert.equal(at0.capture.kind, 'complete')

    create(late, 'orders')
    seen.argvs.length = 0
    assert.equal(await keyed(port, 'orders'), 'complete')
    assert.ok(!seen.argvs.some(a => a.includes(notes)), 'a verified catalog is never read again')
    const { discoveries } = seen
    const scope = await port.captureScope(signal())
    assert.ok(scope.kind === 'complete', JSON.stringify(scope))
    assert.deepEqual(
      [...scope.byPlant].map(([i, read]) => [i, read.tables]),
      [
        [0, ['notes']],
        [1, ['orders']],
      ],
    )
    assert.equal(seen.discoveries, discoveries, 'the settled discovery is kept')
  })

  test('a transient discovery gap is not kept; a standing one is', async () => {
    const file = join(root, 'gaps.db')
    create(file, 'notes')
    const transient = portOf([file], n => (n === 1 ? [dbUnreachable('db')] : []))
    assert.equal((await transient.port.captureScope(signal())).kind, 'refused')
    assert.equal((await transient.port.captureScope(signal())).kind, 'complete')

    const gap = { permanence: 'standing', reason: 'app_login_only', detail: 'db' } as const
    const standing = portOf([file], () => [gap])
    assert.equal(await keyed(standing.port, 'notes'), 'complete')
    assert.equal((await standing.port.captureScope(signal())).kind, 'refused')
    assert.equal(standing.seen.discoveries, 1)
  })

  test('a SQLite file that a setting names is looked for until the app makes it, and refuses nothing meanwhile', async t => {
    t.mock.method(console, 'warn', () => undefined)
    const [first, named] = [join(root, 'first.db'), join(root, 'named.db')]
    create(first, 'notes')
    const files = [first]
    const web: ContainerMeta = {
      ...{ id: 'ctr-a', name: 'web', env: new Map([['DATABASE_URL', `sqlite:///${named}`]]) },
      ...{ workdir: root, mounts: [], ram: { tmpfs: [], shm: 'absent' }, endpoints: [] },
    }
    const exec: DbPlantExecutor = {
      run: async argv => runFakeSqlite3Cli(argv, root, (db, sql) => printedRows(db, sql)),
      listSqliteFiles: sqliteFiles(files),
      readSession: HERMETIC_READS,
    }
    let discoveries = 0
    const port = bindLabDbSnapshotPort({
      exec,
      connections: async asked => (discoveries++, candidateConnections(web, exec, asked)),
    })
    assert.ok(port.kind === 'bound')
    const tables = async () => {
      const scope = await port.captureScope(signal())
      assert.ok(scope.kind === 'complete', JSON.stringify(scope))
      return [...scope.byPlant.values()].flatMap(read => read.tables)
    }
    assert.deepEqual(await tables(), ['notes'])
    create(named, 'orders')
    files.push(named)
    assert.deepEqual(await tables(), ['notes', 'orders'])
    assert.deepEqual(await tables(), ['notes', 'orders'])
    assert.equal(discoveries, 2, 'once it is there, the discovery is kept')
  })
})

describe('an unread container is a transient gap', () => {
  const NET = 'net-a'
  const DB = 'd'.repeat(64)
  const web: ContainerMeta = {
    id: 'a'.repeat(64),
    name: 'web',
    env: new Map([['DB_HOST', 'db']]),
    workdir: '/',
    mounts: [],
    ram: { tmpfs: [], shm: 'absent' },
    endpoints: [{ network: NET, names: ['web'] }],
  }
  /** `neighbours`: the batched endpoint listing; every full `inspect` answers no document. */
  const engine = (neighbours: () => string): DbPlantExecutor => ({
    run: async argv => {
      if (argv[0] === 'ps') return argv.includes('-q') ? `${DB}\n` : `${DB} db \n`
      return argv.some(a => a.startsWith('[{{json .ID}}')) ? neighbours() : 'null'
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  })
  const listed = (): string => JSON.stringify([DB, { n: { NetworkID: NET, Aliases: ['db'] } }])
  const kinds = (gaps: readonly LabDbGap[]) => gaps.map(g => [g.permanence, g.reason])
  const UNREAD = [['transient', 'db_unreachable']]

  test('a DSN-anchored one, and endpoints that cannot be listed', async () => {
    const anchored = await dsnAliasAnchors(engine(listed), [web], signal())
    assert.deepEqual([anchored.anchored, kinds(anchored.gaps)], [[], UNREAD])
    const gone = engine(() => {
      throw new Error('No such object')
    })
    const unread = await dsnAliasAnchors(gone, [web], signal())
    assert.deepEqual(kinds(unread.gaps), [['transient', 'neighbours_unread']])
  })

  test('a compose one still counts as a container, and a booted one is named', async () => {
    const scope = { kind: 'compose_project', project: 'app-a', runtime: 'docker' } as const
    const found = await labDbConnections(engine(listed), scope, signal())
    assert.ok(found.kind === 'connections')
    assert.deepEqual([found.containers, kinds(found.gaps)], [1, UNREAD])
    const booted = { kind: 'kovo_lab', labRunId: labRunIds.of('run-a') } as const
    const own = await discoverKovoLabDbConnections(engine(listed), booted, signal(), new Set())
    assert.deepEqual(kinds(own.gaps), UNREAD)
  })

  test('the log reader withholds every line rather than redact without its secrets', async () => {
    const lab = { kind: 'lab', containers: [DB], serverContainer: DB } as const
    const read = resolveLiveLabLogContext(engine(listed), lab, signal())
    await assert.rejects(read, /lab log facts: inspect@d+: no container document/)
  })
})
