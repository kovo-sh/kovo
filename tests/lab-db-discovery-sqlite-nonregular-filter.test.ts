/**
 * An env path that is a directory, socket or FIFO is never a SQLite candidate. A container that declares SQLite names
 * many bare absolute paths in its env (config dirs, data dirs, a socket); each one kept as a database made the fork
 * refuse with `db_connections_ambiguous`. Hermetic: `test` and `od` are the host's real POSIX binaries over a temp tree
 * mirroring the container paths. The same commands on real images: `lab-db-discovery-sqlite-nonregular-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test } from 'node:test'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { sqliteCandidateFiles } from '../src/server/runtime/lab/lab-db-discovery.ts'
import { labDbConnections } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { selectForkDbConnections } from '../src/server/runtime/lab/lab-fork-db-env.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

const root = mkdtempSync(join(tmpdir(), 'kovo-nonreg-'))
after(() => rmSync(root, { recursive: true, force: true }))
const signal = new AbortController().signal

const DB = '/app/database/sqlite/database.sqlite'
const DIRS = ['/config', '/data', '/usr/local/etc/php']
const SOCKET = '/run/oob/oob.sock'
const AMBIGUOUS = { kind: 'unavailable', reason: 'db_connections_ambiguous' }

/** A container filesystem under a host temp dir; `missing` names the binaries its image does not ship. */
function container(missing: readonly string[] = []) {
  const fs = mkdtempSync(join(root, 'c-'))
  const host = (p: string): string => {
    mkdirSync(dirname(join(fs, p)), { recursive: true })
    return join(fs, p)
  }
  for (const dir of DIRS) mkdirSync(host(dir), { recursive: true })
  const env = ['DB_CONNECTION=sqlite', `DB_DATABASE=${DB}`]
  const log: string[][] = []
  const exec: DbPlantExecutor = {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      log.push([...argv])
      if (argv[0] === 'ps') return 'ctr-app\n'
      if (argv[0] === 'inspect')
        return JSON.stringify(['/app-a-web-1', env, '/app', [], null, null, 'none'])
      const [bin, ...rest] = argv.slice(2) as [string, ...string[]]
      if (missing.includes(bin))
        throw new Error(`exec: "${bin}": executable file not found in $PATH`)
      if (bin === 'find') return ''
      if (bin === 'test' || bin === 'od')
        return execFileSync(bin, [...rest.slice(0, -1), join(fs, rest.at(-1)!)], {
          encoding: 'utf8',
          env: { ...process.env, LC_ALL: 'C' },
          stdio: ['ignore', 'pipe', 'pipe'],
        })
      throw new Error(`unexpected ${argv.join(' ')}`)
    },
    readSession: HERMETIC_READS,
  }
  const connections = async () => {
    const scope = { kind: 'compose_project', project: 'lab', runtime: 'docker' } as const
    const found = await labDbConnections(exec, scope, signal)
    assert.ok(found.kind === 'connections', JSON.stringify(found))
    return found.conns
  }
  return { env, exec, host, log, connections }
}

function writeSqlite(file: string): void {
  const db = new DatabaseSync(file)
  db.exec('CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)')
  db.close()
}

describe('non-regular env paths are never SQLite candidates', () => {
  for (const [name, write] of [
    ['a real SQLite file', writeSqlite],
    ['an empty regular file', (file: string) => writeFileSync(file, '')],
  ] as const)
    test(`${name} beside directories and a socket is the one connection a fork selects`, async t => {
      const c = container()
      write(c.host(DB))
      const server = createServer()
      await new Promise<void>((ok, fail) =>
        server.once('error', fail).listen(c.host(SOCKET), () => ok()),
      )
      t.after(() => {
        server.closeAllConnections()
        server.close()
      })
      c.env.push(...[...DIRS, SOCKET].map((path, i) => `APP_PATH_${i}=${path}`))
      const conns = await c.connections()
      const only = { engine: 'sqlite', container: 'ctr-app', file: DB } as const
      assert.deepEqual(conns, [only])
      assert.deepEqual(selectForkDbConnections({ conns, gaps: [] }), {
        kind: 'selected',
        sql: { kind: 'sql', connections: [only], gaps: [] },
      })
    })

  test('a symlink to a SQLite file is kept; one to a directory is dropped', async () => {
    const c = container()
    writeSqlite(c.host('/data/real.sqlite'))
    symlinkSync('real.sqlite', c.host('/data/link.sqlite'))
    symlinkSync('../config', c.host('/data/dirlink'))
    const files = ['/data/link.sqlite', '/data/dirlink']
    assert.deepEqual(await sqliteCandidateFiles('ctr-app', files, c.exec, signal), [
      '/data/link.sqlite',
    ])
  })

  test('a FIFO is dropped before `od` could block on it', async () => {
    const c = container()
    execFileSync('mkfifo', [c.host('/run/app.pipe')])
    assert.deepEqual(await sqliteCandidateFiles('ctr-app', ['/run/app.pipe'], c.exec, signal), [])
    assert.ok(!c.log.some(argv => argv[2] === 'od'))
  })

  test('a missing path and a dangling symlink stay candidates (not shown to be non-regular)', async () => {
    const c = container()
    symlinkSync('gone.sqlite', c.host('/data/dangling.sqlite'))
    const files = ['/data/absent.sqlite', '/data/dangling.sqlite']
    assert.deepEqual(await sqliteCandidateFiles('ctr-app', files, c.exec, signal), files)
  })

  test('without `test`, a SQLite file is kept and a directory `od` names is dropped', async () => {
    const c = container(['test'])
    writeSqlite(c.host(DB))
    assert.deepEqual(await sqliteCandidateFiles('ctr-app', [DB, ...DIRS], c.exec, signal), [DB])
  })

  test('without `test` and `od`, every candidate is kept, even one whose path holds the error text', async () => {
    const c = container(['test', 'od'])
    const files = [DB, '/data/Is a directory.sqlite']
    const named: DbPlantExecutor = {
      ...c.exec,
      run: (argv, s) =>
        c.exec.run(argv, s).catch((err: Error) => {
          throw new Error(`${err.message}: ${argv.at(-1)}`)
        }),
    }
    assert.deepEqual(await sqliteCandidateFiles('ctr-app', files, named, signal), files)
  })

  test('two genuine SQLite files still refuse the fork as ambiguous', async () => {
    const c = container()
    writeSqlite(c.host(DB))
    writeSqlite(c.host('/data/second.sqlite'))
    c.env.push('SECOND_PATH=/data/second.sqlite', 'CONFIG_PATH=/config')
    const conns = await c.connections()
    assert.equal(conns.length, 2)
    assert.deepEqual(selectForkDbConnections({ conns, gaps: [] }), AMBIGUOUS)
  })
})
