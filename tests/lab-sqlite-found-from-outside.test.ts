/**
 * What a setting of the app says and what is on its disk, when both name SQLite files (`lab-db-discovery.ts`): only a file that
 * is there is a database, and a setting chooses among several. Hermetic: a scripted engine; on a real one:
 * `lab-db-discovery-sqlite-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { candidateConnections } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { packsMemory, sqliteListing } from './helpers/sqlite-archives.ts'

interface App {
  readonly env?: Readonly<Record<string, string>>
  readonly files: readonly string[]
  readonly tmpfs?: readonly string[]
  /** How a program in the container ends: by default its image ships none at all. */
  readonly inContainer?: (argv: readonly string[]) => string
}

/** What discovery says of an app in `/srv` with a volume at `/data`. */
async function discovered(t: TestContext, { env = {}, files, tmpfs = [], inContainer }: App) {
  t.mock.method(console, 'warn', () => undefined)
  const noProgram = (argv: readonly string[]): string => {
    throw new Error(`exec: "${argv[2]}": executable file not found in $PATH`)
  }
  const run = async (argv: readonly string[]): Promise<string> => {
    assertSandboxRuleArgv(argv, 'lab')
    if (argv[0] === 'exec') return (inContainer ?? noProgram)(argv)
    return sqliteListing(argv, files) ?? assert.fail(argv.join(' '))
  }
  const { conns, gaps, notes } = await candidateConnections(
    {
      ...{ id: 'app', name: 'app', env: new Map(Object.entries(env)), workdir: '/srv' },
      ...{ mounts: [{ destination: '/data', writable: true }], endpoints: [] },
      ram: { tmpfs, shm: 'mounted' },
    },
    { run, readSession: HERMETIC_READS },
    t.signal,
  )
  return {
    files: conns.map(conn => (conn.engine === 'sqlite' ? conn.file : conn.engine)),
    gaps: gaps.map(gap => gap.detail),
    notes: notes.filter(note => !note.includes('in memory, not looked at')),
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

test('an image that ships no program at all is searched from outside, and leaves no gap', async t => {
  assert.deepEqual(await discovered(t, { files: ['/data/app'] }), only('/data/app'))
})

test('two real SQLite files that no setting tells apart stay two', async t => {
  const files = ['/data/app.db', '/srv/app.db']
  const both = { files, gaps: [], notes: [] }
  assert.deepEqual(await discovered(t, { files }), both)
  const env = { DATABASE_URL: 'sqlite:///app.db', NODE_ENV: 'production' }
  assert.deepEqual(await discovered(t, { env: { NODE_ENV: 'production' }, files }), both)
  // `/app.db` is in neither folder, and both files end like it.
  assert.deepEqual(await discovered(t, { env, files }), both)
})

test('a setting chooses one of several files, and the log names the other', async t => {
  const env = { DATABASE_URL: 'sqlite:////data/app.db' }
  assert.deepEqual(await discovered(t, { env, files: ['/data/app.db', '/srv/cache.db'] }), {
    ...{ files: ['/data/app.db'], gaps: [] },
    notes: ['sqlite discovery@app: left out /srv/cache.db: the settings name /data/app.db'],
  })
})

test('a setting that fits no file is a note with its key, never its value', async t => {
  const env = { DATABASE_URL: 'sqlite:////data/gone.db?key=s3cret' }
  assert.deepEqual(await discovered(t, { env, files: ['/srv/app.db'] }), {
    ...{ files: ['/srv/app.db'], gaps: [] },
    notes: ['sqlite discovery@app: DATABASE_URL names no SQLite file that is there'],
  })
})

test('a database in memory is found by an archive the container packs, and is a gap when it packs none', async t => {
  const env = { DATABASE_URL: 'sqlite:////ram/app.db' }
  const memory = { env, tmpfs: ['/ram'], files: [] }
  const inContainer = (argv: readonly string[]): string =>
    packsMemory(argv) ? (sqliteListing(argv, ['/ram/app.db']) ?? '') : assert.fail()
  assert.deepEqual(await discovered(t, { ...memory, inContainer }), only('/ram/app.db'))
  const { files, gaps } = await discovered(t, memory)
  assert.deepEqual(files, [])
  assert.match(
    gaps.join(),
    /^sqlite discovery@app: DATABASE_URL names a file in memory: exec: "tar"/,
  )
})
