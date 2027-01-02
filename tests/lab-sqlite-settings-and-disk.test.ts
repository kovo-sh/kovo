/**
 * What a setting of the app says and what is on its disk, when both name SQLite files (`lab-db-discovery.ts`): only a file that
 * is there is a database, and a setting never leaves one out. Hermetic: a scripted engine; on a real one:
 * `lab-db-discovery-sqlite-nonregular-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { candidateConnections } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { realPath, searchExited, sqliteFiles } from './helpers/sqlite-archives.ts'

interface App {
  readonly env?: Readonly<Record<string, string>>
  readonly files: readonly string[]
  readonly tmpfs?: readonly string[]
  /** Whether its image ships `find` and `head`. */
  readonly image?: 'with_find' | 'without_find'
  readonly workdir?: string
  /** The folders in memory that Kovo mounted itself. */
  readonly kovoTmpfs?: readonly string[]
}

/** What discovery says of an app in `/srv` with a volume at `/data`. */
async function discovered(t: TestContext, app: App) {
  const { env = {}, files, tmpfs = [], image, workdir = '/srv', kovoTmpfs } = app
  t.mock.method(console, 'warn', () => undefined)
  /** The program that `argv` is to run, when the image ships none. */
  const missing = (argv: readonly string[]): string | null => {
    assertSandboxRuleArgv(argv, 'lab')
    return argv[0] === 'exec' && image === 'without_find'
      ? `exec: "${argv[2]}": not found in $PATH`
      : null
  }
  const exec: DbPlantExecutor = {
    run: async argv => {
      const gone = missing(argv)
      if (gone !== null) throw new Error(gone)
      return realPath(argv) ?? assert.fail(argv.join(' '))
    },
    listSqliteFiles: async (query, on) => {
      const gone = missing(query.argv)
      return gone === null ? sqliteFiles(files)(query, on) : searchExited(127, gone)
    },
    readSession: HERMETIC_READS,
  }
  const { conns, gaps, notes } = await candidateConnections(
    {
      ...{ id: 'app', name: 'app', env: new Map(Object.entries(env)), workdir },
      ...{ mounts: [{ destination: '/data', writable: true }], endpoints: [] },
      ram: { tmpfs, shm: 'mounted' },
    },
    exec,
    t.signal,
    undefined,
    kovoTmpfs,
  )
  return {
    files: conns.map(conn => (conn.engine === 'sqlite' ? conn.file : conn.engine)),
    gaps: gaps.map(gap => `${gap.reason}: ${gap.detail}`),
    notes,
  }
}
const only = (file: string) => ({ files: [file], gaps: [], notes: [] })

test('sqlite:///app.db means the one file that exists, not a second one in the root folder', async t => {
  const env = { DATABASE_URL: 'sqlite:///app.db' }
  assert.deepEqual(await discovered(t, { env, files: ['/srv/app.db'] }), only('/srv/app.db'))
})

test('sqlite+aiosqlite:///app.db means the same', async t => {
  const env = { DATABASE_URL: 'sqlite+aiosqlite:///app.db' }
  assert.deepEqual(await discovered(t, { env, files: ['/srv/app.db'] }), only('/srv/app.db'))
  // Outside every folder that is searched, it is found because it is named.
  const named = { DATABASE_URL: 'sqlite+aiosqlite:////opt/state/app.db' }
  const files = ['/opt/state/app.db', '/opt/state/fixture.db']
  assert.deepEqual(await discovered(t, { env: named, files }), only('/opt/state/app.db'))
})

test('a placeholder inside a file name is the file on the disk', async t => {
  const env = { DATABASE_URL: 'sqlite:///%kernel.project_dir%/var/data_%kernel.environment%.db' }
  const file = '/srv/var/data_prod.db'
  assert.deepEqual(await discovered(t, { env, files: [file] }), only(file))
})

test('an image that ships no program at all is searched from outside: the log says so, and it is no gap', async t => {
  const { files, gaps, notes } = await discovered(t, {
    files: ['/data/app'],
    image: 'without_find',
  })
  assert.deepEqual([files, gaps], [['/data/app'], []])
  assert.deepEqual(notes, [
    'sqlite discovery@app: the image has no usable find: read from outside',
    'sqlite discovery@app: /dev/shm: in memory, not looked at',
  ])
})

test('two real SQLite files stay two, whatever the settings say', async t => {
  const settings = [
    'sqlite:////data/app.db', // names one of them; the other may be the main one, written into the code
    'sqlite:////srv/cache.db',
    'sqlite:///app.db',
    'postgres://user@db/app',
  ]
  for (const image of ['with_find', 'without_find'] as const)
    for (const DATABASE_URL of settings) {
      const files = ['/data/app.db', '/srv/cache.db']
      const found = await discovered(t, { env: { DATABASE_URL }, files, image })
      assert.deepEqual([found.files, found.gaps], [files, []], DATABASE_URL)
    }
  const packages = ['/data/app.db', '/srv/node_modules/pkg/fixture.db']
  assert.deepEqual(await discovered(t, { files: packages }), only('/data/app.db'))
})

test('a setting that fits no file is a note with its key, never its value, and is looked for again', async t => {
  const env = { DATABASE_URL: 'sqlite:////data/gone.db?key=s3cret' }
  const note = 'sqlite discovery@app: DATABASE_URL names no SQLite file that is there'
  assert.deepEqual(await discovered(t, { env, files: ['/srv/app.db'] }), {
    ...{ files: ['/srv/app.db'], gaps: [`file_awaited: ${note}`], notes: [note] },
  })
})

test('a database in memory is found by the container, and is a gap when its image cannot look', async t => {
  const env = { DATABASE_URL: 'sqlite:////ram/app.db' }
  const app = { env, tmpfs: ['/ram'], files: ['/ram/app.db'] }
  assert.deepEqual(await discovered(t, app), only('/ram/app.db'))
  const { files, gaps } = await discovered(t, { ...app, image: 'without_find' })
  assert.deepEqual(files, [])
  assert.deepEqual(gaps, [
    'db_unreachable: sqlite discovery@app: /ram: in memory, not looked at',
    'db_unreachable: sqlite discovery@app: DATABASE_URL: a file in memory, not looked at',
  ])
  // `/dev/shm` alone is no folder of the app's, so only the setting leads there.
  const shared = { DATABASE_URL: 'sqlite:////dev/shm/node_modules/app.db' }
  const file = '/dev/shm/node_modules/app.db'
  assert.deepEqual(await discovered(t, { env: shared, files: [file] }), only(file))
})

test('a declared folder in memory that nothing could look at is a gap, though no setting leads there', async t => {
  const app = { tmpfs: ['/ram'], files: ['/data/app.db', '/ram/in-code.db'] }
  assert.deepEqual((await discovered(t, app)).files, app.files)
  const { files, gaps } = await discovered(t, { ...app, image: 'without_find' })
  assert.deepEqual(files, ['/data/app.db'])
  assert.deepEqual(gaps, ['db_unreachable: sqlite discovery@app: /ram: in memory, not looked at'])
})

test('only a `/tmp` that Kovo mounted, and that the app does not work in, is no gap when nothing could look at it', async t => {
  const app = { tmpfs: ['/tmp'], files: [], image: 'without_find' } as const
  const gap = (folder: string) =>
    `db_unreachable: sqlite discovery@app: ${folder}: in memory, not looked at`
  // An attached app declares its `/tmp` itself.
  assert.deepEqual((await discovered(t, app)).gaps, [gap('/tmp')])
  const booted = { ...app, kovoTmpfs: ['/tmp'] }
  const { gaps, notes } = await discovered(t, booted)
  assert.deepEqual(gaps, [])
  assert.ok(notes.includes('sqlite discovery@app: /tmp: in memory, not looked at'))
  for (const workdir of ['/tmp', '/tmp/app'])
    assert.deepEqual((await discovered(t, { ...booted, workdir })).gaps, [gap(workdir)])
  const below = { ...booted, tmpfs: ['/tmp', '/tmp/state'] }
  assert.deepEqual((await discovered(t, below)).gaps, [gap('/tmp/state')])
  // What the container can look at is found there as before.
  const file = '/tmp/app.db'
  const looked = { ...booted, files: [file], image: 'with_find' } as const
  assert.deepEqual(await discovered(t, looked), only(file))
})

test('a placeholder that no file found fits is an unread database, never a file that is not made yet', async t => {
  const paths = [
    '/%kernel.project_dir%/var/state_%kernel.environment%.db',
    '/${STATE_DIR}/state.db',
    '//opt/$APP_ENV/state.db',
    '/{{ state_dir }}/state.db',
    '//opt/my%20state.db',
  ]
  for (const image of ['with_find', 'without_find'] as const)
    for (const path of paths) {
      const env = { DATABASE_URL: `sqlite://${path}` }
      const { files, gaps } = await discovered(t, { env, files: ['/data/other.db'], image })
      assert.deepEqual(files, ['/data/other.db'], path)
      const gap = 'DATABASE_URL names no SQLite file that is there: its placeholder is not resolved'
      assert.deepEqual(gaps, [`db_unreachable: sqlite discovery@app: ${gap}`], path)
    }
})
