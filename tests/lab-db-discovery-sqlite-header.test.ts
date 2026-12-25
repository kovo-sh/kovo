/**
 * Lab SQLite candidate discovery keeps only files that can be SQLite databases. Rung 1, hermetic, `$0`, < 2s: the
 * container's `find` and `od` are the host's real POSIX binaries over a temp tree mirroring the container paths.
 *
 *   - a `.db` file without the 16-byte `SQLite format 3\0` header (another embedded store, a text data file) is never a
 *     candidate, so it never lands in `unreachable`;
 *   - a genuine SQLite file inside an installed dependency tree (`vendor/bundle`, `node_modules`) is never discovered;
 *   - a genuine runtime SQLite file whose introspection fails, and a file whose header is unreadable, stay candidates
 *     and still fail closed into `unreachable`.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { sqliteHeaderOf } from '../src/server/runtime/lab/lab-db-discovery.ts'
import {
  labDbConnections,
  runLabDbPlantStartup,
} from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

const root = mkdtempSync(join(tmpdir(), 'kovo-lab-db-header-'))
after(() => rmSync(root, { recursive: true, force: true }))
const signal = new AbortController().signal

const LIVE_DB = '/data/app.sqlite3'
const FOREIGN_DB = '/data/store.db'
const TEXT_DB = '/app/lib/types/content_type.db'
const VENDOR_DB = '/app/vendor/bundle/ruby/3.3.0/gems/lib-1.0/test/dummy/db/development.sqlite3'
const MODULE_DB = '/app/node_modules/pkg/fixtures/sample.db'

/** A container filesystem mirrored under a host temp dir; `exec <ctr> find|od` run the host binaries on it. */
function labContainer(opts: { readonly failSqlite: ReadonlySet<string> }) {
  const fs = mkdtempSync(join(root, 'ctr-'))
  const host = (p: string) => join(fs, p)
  const write = (p: string, data: Buffer | string) => {
    mkdirSync(dirname(host(p)), { recursive: true })
    writeFileSync(host(p), data)
  }
  for (const p of [LIVE_DB, VENDOR_DB, MODULE_DB]) {
    mkdirSync(dirname(host(p)), { recursive: true })
    const db = new DatabaseSync(host(p))
    db.exec('CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)')
    db.close()
  }
  // Another embedded store's page 0 (not SQLite), and a text data file carrying the `.db` extension.
  write(FOREIGN_DB, Buffer.concat([Buffer.from('** This is a LiteDB file **'), Buffer.alloc(64)]))
  write(TEXT_DB, 'application/json;json\ntext/plain;txt\n')
  const log: string[][] = []
  const exec: DbPlantExecutor = {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      log.push([...argv])
      if (argv[0] === 'ps') return 'ctr-app\n'
      if (argv[0] === 'inspect')
        return JSON.stringify([
          ...['/lab-app-1', [], '/app', [{ Destination: '/data', RW: true }]],
          ...[null, null, 'none'], // no networks, no tmpfs, no `/dev/shm`
        ])
      if (argv[2] === 'find') {
        const args = argv.slice(3).map(a => (a.startsWith('/') ? host(a) : a))
        const out = execFileSync('find', args, { encoding: 'utf8' })
        return out
          .split('\n')
          .filter(l => l.length > 0)
          .map(l => (l.startsWith(fs) ? l.slice(fs.length) : l))
          .join('\n')
      }
      if (argv[2] === 'od')
        return execFileSync('od', [...argv.slice(3, -1), host(argv.at(-1)!)], { encoding: 'utf8' })
      if (argv[2] === 'sqlite3') {
        const file = argv.at(-2)!
        if (opts.failSqlite.has(file)) throw new Error(`disk I/O error: ${file}`)
        return '' // an empty catalog: `no_tables`
      }
      throw new Error(`unexpected ${argv.join(' ')}`)
    },
    readSession: HERMETIC_READS,
  }
  return { exec, log }
}

describe('SQLite 16-byte header and dependency-tree pruning', () => {
  test('od output classification against the SQLite 3 header', () => {
    const od = (b: Buffer) => ` ${[...b].map(x => x.toString(16).padStart(2, '0')).join(' ')}\n`
    assert.equal(sqliteHeaderOf(od(Buffer.from('SQLite format 3\0', 'latin1'))), 'sqlite')
    assert.equal(sqliteHeaderOf(od(Buffer.from('** This is a Li', 'latin1'))), 'foreign')
    assert.equal(sqliteHeaderOf(od(Buffer.from('SQLite', 'latin1'))), 'foreign')
    assert.equal(sqliteHeaderOf(''), 'empty')
    assert.equal(sqliteHeaderOf('od: not found'), 'unreadable')
  })

  test('non-SQLite .db files and dependency-tree fixtures are never candidates', async () => {
    const { exec, log } = labContainer({ failSqlite: new Set() })
    const found = await labDbConnections(
      exec,
      { kind: 'compose_project', project: 'lab', runtime: 'docker' },
      signal,
    )
    assert.equal(found.kind, 'connections')
    if (found.kind !== 'connections') return
    assert.deepEqual(
      found.conns.map(c => (c.engine === 'sqlite' ? c.file : c.engine)),
      [LIVE_DB],
    )
    assert.deepEqual(found.unreachable, [])
    const headers = log.filter(a => a[2] === 'od').map(a => a.at(-1))
    assert.deepEqual(headers.sort(), [TEXT_DB, LIVE_DB, FOREIGN_DB].sort())
  })

  test('a genuine runtime SQLite file that fails introspection still lands in unreachable', async () => {
    const { exec } = labContainer({ failSqlite: new Set([LIVE_DB]) })
    const outcome = await runLabDbPlantStartup({
      exec,
      scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
      personas: [],
      signal,
    })
    assert.equal(outcome.kind, 'skipped')
    if (outcome.kind !== 'skipped') return
    assert.match(outcome.detail, /sqlite@ctr-app: .*disk I\/O error: \/data\/app\.sqlite3/)
    assert.doesNotMatch(
      outcome.detail,
      /store\.db|content_type\.db|development\.sqlite3|sample\.db/,
    )
  })

  test('a file whose header cannot be read stays a candidate (fail closed)', async () => {
    const { exec } = labContainer({ failSqlite: new Set([FOREIGN_DB, LIVE_DB, TEXT_DB]) })
    const noOd: DbPlantExecutor = {
      async run(argv, s) {
        if (argv[2] === 'od') throw new Error('exec: "od": executable file not found in $PATH')
        return exec.run(argv, s)
      },
      readSession: HERMETIC_READS,
    }
    const found = await labDbConnections(
      noOd,
      { kind: 'compose_project', project: 'lab', runtime: 'docker' },
      signal,
    )
    assert.equal(found.kind, 'connections')
    if (found.kind !== 'connections') return
    assert.deepEqual(
      found.conns.map(c => (c.engine === 'sqlite' ? c.file : c.engine)),
      [TEXT_DB, LIVE_DB, FOREIGN_DB].sort(),
    )
  })
})
