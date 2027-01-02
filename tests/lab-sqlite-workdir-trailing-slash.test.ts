/**
 * An image may name its working directory with a slash at the end (`WORKDIR /app/`), and so may a lab file. It is the same folder:
 * the app's SQLite database in it is found, and nothing a search leaves out is (`lab/lab-sqlite-places.ts`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { databasesOf } from '../src/server/runtime/lab-copy-gate/sqlite-files.ts'
import { isSearched, sqliteRootsOf } from '../src/server/runtime/lab/lab-sqlite-places.ts'

const placesOf = (workdir: string, destination = '/data') => ({
  ...{ workdir, mounts: [{ destination, writable: true }] },
  ram: { tmpfs: ['/cache/'], shm: 'absent' as const },
})

test('a working directory and a mount are the same folder with a slash at the end', () => {
  assert.deepEqual(sqliteRootsOf(placesOf('/app/', '/data/')), ['/app', '/cache', '/data'])
  for (const workdir of ['/', '//', ''])
    assert.deepEqual(sqliteRootsOf(placesOf(workdir)), ['/cache', '/data'])
})

test('a file below such a working directory is searched, and one of a package in it is not', () => {
  const places = placesOf('/app/')
  assert.equal(isSearched('/app/app.db', places), true)
  assert.equal(isSearched('/app/var/app.db', places), true)
  assert.equal(isSearched('/app/node_modules/pkg/fixture.db', places), false)
  assert.equal(isSearched('/application/app.db', places), false)
})

test('the gate takes a database there for one of the app', () => {
  const app = { env: new Map<string, string>(), config: { WorkingDir: '/app/' }, inMemory: [] }
  const found = databasesOf(app, [], ['/app/app.db', '/opt/fixture.db'], new Map())
  assert.deepEqual(found, {
    databases: [{ name: '/app/app.db', tree: null, path: '/app/app.db' }],
    leftOut: ['/opt/fixture.db'],
  })
})
