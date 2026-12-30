/**
 * Which SQLite files of a container are databases of its app (`lab/lab-sqlite-places.ts`): the lab copy gate names each one
 * once, by a path the container itself finds it at, and takes for one just what the live discovery does. The live side reads
 * a scratch tree with the real `find`; the gate on a real engine: `lab-copy-gate-sqlite-docker.test.ts`. Then which file a setting
 * means.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { databasesOf } from '../src/server/runtime/lab-copy-gate/sqlite-files.ts'
import type { AppMount } from '../src/server/runtime/lab-copy-gate/sqlite-files.ts'
import { findSqlite } from '../src/server/runtime/lab/lab-db-discovery.ts'
import { isMeantBy } from '../src/server/runtime/lab/lab-sqlite-places.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { treeFiles, treeProgram } from './helpers/sqlite-archives.ts'

const app = (env: Readonly<Record<string, string>> = {}, inMemory: readonly string[] = []) => ({
  ...{ env: new Map(Object.entries(env)), config: { WorkingDir: '/srv' }, inMemory },
})
const at = (tree: number, target: string, readOnly = false): AppMount => ({
  ...{ tree, target, readOnly },
})

test('a volume that is mounted twice holds each database once, by the path the settings of the app name', () => {
  const mounts = [at(0, '/data'), at(0, '/var/lib/shop')]
  const files = new Map([[0, ['data/app.db']]])
  const once = { tree: 0, path: '/app.db' }
  const databases = [{ name: '/data/app.db', ...once }]
  assert.deepEqual(databasesOf(app(), mounts, [], files), { databases, leftOut: [] })
  const named = app({ DATABASE_URL: 'sqlite:///var/lib/shop/app.db' })
  assert.deepEqual(databasesOf(named, mounts, [], files).databases, [
    { name: '/var/lib/shop/app.db', ...once },
  ])
})

test('a file counts only where the container itself finds it', () => {
  // The archive of `/data` also has what is mounted at `/data/tenants`, and the image has a file that the mount hides.
  const mounts = [at(0, '/data'), at(1, '/data/tenants')]
  const files = new Map([
    [0, ['data/app.db', 'data/tenants/one.db', 'data/cache/two.db']],
    [1, ['tenants/one.db']],
  ])
  const own = ['/data/seed.db', '/srv/own.db']
  const found = databasesOf(app({}, ['/data/cache']), mounts, own, files)
  assert.deepEqual(found.databases, [
    { name: '/srv/own.db', tree: null, path: '/srv/own.db' },
    { name: '/data/app.db', tree: 0, path: '/app.db' },
    { name: '/data/tenants/one.db', tree: 1, path: '/one.db' },
  ])
  assert.deepEqual(found.leftOut, [], 'nor is a file named that no process of the app can open')
  const file = databasesOf(app(), [at(0, '/srv/app.db')], [], new Map([[0, ['app.db']]]))
  assert.deepEqual(file.databases, [{ name: '/srv/app.db', tree: 0, path: '' }])
})

test('the gate takes the files for databases of the app that the live discovery finds, and names the others', async t => {
  const root = mkdtempSync(join(tmpdir(), 'sqlite-places-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [workdir, data, outside] = ['work', 'data', 'outside'].map(name => join(root, name))
  assert.ok(workdir !== undefined && data !== undefined && outside !== undefined)
  const kept = ['app.db', 'no-extension', 'deep/er/x.sqlite3', 'usr/a.db', 'bundle/b.db']
  const left = [
    ...['node_modules/pkg/f.db', 'v/site-packages/f.db', 'dist-packages/f.db', '.git/f.db'],
    ...['vendor/bundle/f.db', 'kovo-s0-0011223344556677.sqlite'],
  ]
  const write = (path: string): string => {
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, Buffer.concat([Buffer.from('SQLite format 3\0'), Buffer.alloc(84)]))
    return path
  }
  const inWorkdir = [...kept, ...left].map(path => write(join(workdir, path)))
  for (const path of [...kept, ...left]) write(join(data, path))
  const elsewhere = write(join(outside, 'z.db'))

  const live = await findSqlite(
    {
      ...{ id: 'app', env: new Map(), workdir, mounts: [{ destination: data, writable: true }] },
      ram: { tmpfs: [], shm: 'absent' },
    },
    {
      run: async argv => (await treeProgram(argv, path => path)) ?? assert.fail(argv.join(' ')),
      listSqliteFiles: treeFiles(path => path),
      readSession: HERMETIC_READS,
    },
    t.signal,
  )
  const wanted = [workdir, data].flatMap(dir => kept.map(path => join(dir, path))).sort()
  assert.deepEqual(live, { files: wanted, unread: [], awaited: [], notes: [] })

  const seen = databasesOf(
    { env: new Map(), config: { WorkingDir: workdir }, inMemory: [] },
    [at(0, data)],
    [...inWorkdir, elsewhere],
    new Map([[0, [...kept, ...left].map(path => `data/${path}`)]]),
  )
  assert.deepEqual(seen.databases.map(({ name }) => name).sort(), wanted)
  const others = [workdir, data].flatMap(dir => left.map(path => join(dir, path)))
  assert.deepEqual([...seen.leftOut].sort(), [...others, elsewhere].sort())
})

test('a read-only mount and a folder of packages hold no database of the app, unless its settings name one', () => {
  const mounts = [at(0, '/seed', true)]
  const files = new Map([[0, ['seed/a.db', 'seed/b.db']]])
  const own = ['/srv/node_modules/pkg/c.db']
  const names = (env: Readonly<Record<string, string>>) => {
    const { databases, leftOut } = databasesOf(app(env), mounts, own, files)
    return [databases.map(({ name }) => name), leftOut]
  }
  const [a, b, c] = ['/seed/a.db', '/seed/b.db', '/srv/node_modules/pkg/c.db']
  assert.deepEqual(names({}), [[], [c, a, b]])
  assert.deepEqual(names({ DB: 'file:/seed/b.db', CACHE: '/srv/node_modules/pkg/c.db' }), [
    [c, b],
    [a],
  ])
})

test('a setting means a file that ends like it, whatever placeholder it has', () => {
  const cases: readonly (readonly [string, string, boolean])[] = [
    ['/app.db', '/srv/app.db', true],
    ['/data/app.db', '/srv/app.db', false],
    ['/srv/my app.db', '/srv/my other app.db', false],
    ['/%kernel.project_dir%/var/data_%kernel.environment%.db', '/srv/var/data_dev.db', true],
    ['/%kernel.project_dir%/var/data_%kernel.environment%.db', '/srv/data_dev.db', false],
    ['/srv/${DATA_DIR}/data_${APP_ENV}.db', '/mnt/deep/er/data_dev.db', true],
    ['/srv/data_$APP_ENV.db', '/srv/data_dev.db', true],
    ['/srv/data_$A-$B.db', '/srv/data_dev-1.db', true],
    ['/srv/data_$APP_ENV.db', '/srv/data_dev.sqlite', false],
    ['/srv/${DB_FILE}', '/srv/app.db', false],
  ]
  for (const [setting, file, isMeant] of cases)
    assert.equal(isMeantBy(setting, file), isMeant, `${setting} ${file}`)
})
