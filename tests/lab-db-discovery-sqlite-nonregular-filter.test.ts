/**
 * An env path that is a directory, socket or FIFO is never a SQLite candidate, nor is one that leads nowhere. A container that
 * declares SQLite names many bare absolute paths in its env (config dirs, data dirs, a socket); each one kept as a database
 * would be one no fork can read. Hermetic: `find`, `head` and the archives are real ones of this host, over a temp tree mirroring
 * the container paths. The same on real containers: `lab-db-discovery-sqlite-nonregular-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test } from 'node:test'
import { labDbConnections } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { treeFiles, treeProgram } from './helpers/sqlite-archives.ts'

const root = mkdtempSync(join(tmpdir(), 'kovo-nonreg-'))
after(() => rmSync(root, { recursive: true, force: true }))

const DB = '/app/database/sqlite/database.sqlite'
const DIRS = ['/config', '/data', '/usr/local/etc/php']
const SOCKET = '/run/oob/oob.sock'

/** A container filesystem under a host temp dir, whose env declares SQLite and names the paths `named`. */
function container(...named: readonly string[]) {
  const fs = mkdtempSync(join(root, 'c-'))
  const host = (p: string): string => {
    mkdirSync(dirname(join(fs, p)), { recursive: true })
    return join(fs, p)
  }
  for (const dir of DIRS) mkdirSync(host(dir), { recursive: true })
  mkdirSync(host('/app/x'), { recursive: true })
  const env = ['DB_CONNECTION=sqlite', ...named.map((path, i) => `APP_PATH_${i}=${path}`)]
  const found = async () => {
    const scope = { kind: 'compose_project', project: 'lab', runtime: 'docker' } as const
    const run = async (argv: readonly string[]): Promise<string> => {
      assertSandboxRuleArgv(argv, 'lab')
      if (argv[0] === 'ps') return 'ctr-app\n'
      if (argv[0] === 'inspect')
        return JSON.stringify(['/app-a-web-1', env, '/app', [], null, null, 'none'])
      return (await treeProgram(argv, host)) ?? assert.fail(argv.join(' '))
    }
    const signal = AbortSignal.timeout(4_000)
    const all = await labDbConnections(
      { run, listSqliteFiles: treeFiles(host), readSession: HERMETIC_READS },
      scope,
      signal,
    )
    assert.ok(all.kind === 'connections', JSON.stringify(all))
    assert.deepEqual(all.unreachable, [], 'a setting that means nothing is no gap')
    const files = all.conns.map(conn => (conn.engine === 'sqlite' ? conn.file : conn.engine))
    const notes = all.notes.map(note => note.slice('sqlite discovery@ctr-app: '.length))
    return { files, notes }
  }
  return { host, found }
}

function writeSqlite(file: string): void {
  const db = new DatabaseSync(file)
  db.exec('CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)')
  db.close()
}
const isNone = (at: number): string => `APP_PATH_${at} is no SQLite file`
const isGone = (at: number): string => `APP_PATH_${at} names no SQLite file that is there`

describe('non-regular env paths are never SQLite candidates', () => {
  test('a real SQLite file beside directories and a socket is the one database a fork has', async t => {
    const c = container(DB, ...DIRS, SOCKET)
    writeSqlite(c.host(DB))
    const server = createServer()
    await new Promise<void>((ok, fail) =>
      server.once('error', fail).listen(c.host(SOCKET), () => ok()),
    )
    t.after(() => {
      server.closeAllConnections()
      server.close()
    })
    assert.deepEqual(await c.found(), { files: [DB], notes: [1, 2, 3, 4].map(isNone) })
  })

  test('a symlink to a SQLite file outside the searched folders is followed; one to a directory is not', async () => {
    const c = container('/data/link.sqlite', '/data/dirlink')
    writeSqlite(c.host('/data/real.sqlite'))
    symlinkSync('real.sqlite', c.host('/data/link.sqlite'))
    symlinkSync('../config', c.host('/data/dirlink'))
    assert.deepEqual(await c.found(), { files: ['/data/link.sqlite'], notes: [isNone(1)] })
  })

  test('a setting that leads through a linked folder means the file that was found, once', async () => {
    const c = container('/app/store/app.sqlite')
    writeSqlite(c.host('/app/data/app.sqlite'))
    symlinkSync('data', c.host('/app/store'))
    assert.deepEqual(await c.found(), { files: ['/app/data/app.sqlite'], notes: [] })
  })

  test('a FIFO with the name of a database blocks nothing and is none', async () => {
    const c = container('/app/app.db', '/run/app.db')
    for (const path of ['/app/app.db', '/run/app.db']) execFileSync('mkfifo', [c.host(path)])
    assert.deepEqual(await c.found(), { files: [], notes: [0, 1].map(isNone) })
  })

  test('a missing path, a dangling symlink and an empty file are notes, never databases', async () => {
    const c = container('/data/absent.sqlite', '/data/dangling.sqlite', '/data/empty.sqlite')
    symlinkSync('gone.sqlite', c.host('/data/dangling.sqlite'))
    writeFileSync(c.host('/data/empty.sqlite'), '')
    assert.deepEqual(await c.found(), { files: [], notes: [isNone(2), isGone(0), isGone(1)] })
  })

  test('two genuine SQLite files that settings name are two databases', async () => {
    const c = container(DB, '/data/second.sqlite', '/config')
    writeSqlite(c.host(DB))
    writeSqlite(c.host('/data/second.sqlite'))
    assert.deepEqual(await c.found(), { files: [DB, '/data/second.sqlite'], notes: [isNone(2)] })
  })
})
