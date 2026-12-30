/**
 * Lab SQLite candidate discovery keeps only files that can be SQLite databases. Rung 1, hermetic, `$0`, < 2s: the
 * container's `find` and `head`, or the engine's archives, are the host's real programs, over a temp tree mirroring its paths.
 *
 *   - a `.db` file without the 16-byte `SQLite format 3\0` header (another embedded store, a text data file) is never a
 *     candidate, so it never lands in `unreachable`;
 *   - a genuine SQLite file inside an installed dependency tree (`vendor/bundle`, `node_modules`) is never discovered;
 *   - a genuine runtime SQLite file whose introspection fails, and a folder whose archive is refused, still fail closed
 *     into `unreachable`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { EngineArgvExitError } from '../src/server/runtime/lab/engine-argv-exit-error.ts'
import {
  labDbConnections,
  runLabDbPlantStartup,
} from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { treeFiles, treeProgram } from './helpers/sqlite-archives.ts'

const root = mkdtempSync(join(tmpdir(), 'kovo-lab-db-header-'))
after(() => rmSync(root, { recursive: true, force: true }))
const signal = new AbortController().signal

const LIVE_DB = '/data/app.sqlite3'
const FOREIGN_DB = '/data/store.db'
const TEXT_DB = '/app/lib/types/content_type.db'
const VENDOR_DB = '/app/vendor/bundle/ruby/3.3.0/gems/lib-1.0/test/dummy/db/development.sqlite3'
const MODULE_DB = '/app/node_modules/pkg/fixtures/sample.db'

/** A container filesystem mirrored under a host temp dir. */
function labContainer(opts: {
  readonly failSqlite: ReadonlySet<string>
  readonly archive?: 'refused'
}) {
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
  write('/data/short.db', 'SQLite')
  write('/data/empty.db', '')
  const notFound = () => new EngineArgvExitError('exec: "find": executable file not found', 127, '')
  const exec: DbPlantExecutor = {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      if (argv[0] === 'ps') return 'ctr-app\n'
      if (argv[0] === 'inspect')
        return JSON.stringify([
          ...['/lab-app-1', [], '/app', [{ Destination: '/data', RW: true }]],
          ...[null, null, 'none'], // no networks, no tmpfs, no `/dev/shm`
        ])
      if (opts.archive === 'refused') throw notFound()
      const listing = await treeProgram(argv, host)
      if (listing !== null) return listing
      if (argv[2] === 'sqlite3') {
        const file = argv.at(-2)!
        if (opts.failSqlite.has(file)) throw new Error(`disk I/O error: ${file}`)
        return '' // an empty catalog: `no_tables`
      }
      throw new Error(`unexpected ${argv.join(' ')}`)
    },
    listSqliteFiles: async (query, on) => {
      if (opts.archive !== 'refused') return treeFiles(host)(query, on)
      throw query.shows === 'heads' ? notFound() : new Error('the engine is busy')
    },
    readSession: HERMETIC_READS,
  }
  return { exec }
}

describe('SQLite 16-byte header and dependency-tree pruning', () => {
  test('non-SQLite .db files and dependency-tree fixtures are never candidates', async () => {
    const { exec } = labContainer({ failSqlite: new Set() })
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

  test('an archive the engine does not give is a gap of its container (fail closed)', async () => {
    const { exec } = labContainer({ failSqlite: new Set(), archive: 'refused' })
    const found = await labDbConnections(
      exec,
      { kind: 'compose_project', project: 'lab', runtime: 'docker' },
      signal,
    )
    assert.equal(found.kind, 'connections')
    if (found.kind !== 'connections') return
    assert.deepEqual(found.conns, [])
    assert.deepEqual(found.unreachable, [
      'sqlite discovery@ctr-app: /app: the engine is busy',
      'sqlite discovery@ctr-app: /data: the engine is busy',
    ])
  })
})
