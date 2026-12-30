/**
 * A SQLite `REFERENCES` clause may spell the parent table and column in another case than their declaration: the engine
 * resolves both, so the startup DB plant must too (`db-plant-schema-graph.ts`), never lose every canary of the database
 * to an unknown column. Rung 1, hermetic, `$0`, < 5s over real temp SQLite DBs.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test } from 'node:test'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { runLabDbPlantStartup } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { sqliteListing } from './helpers/sqlite-archives.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const root = mkdtempSync(join(tmpdir(), 'kovo-fk-parent-case-'))
after(() => rmSync(root, { recursive: true, force: true }))

const labExec = (file: string): DbPlantExecutor => ({
  async run(argv) {
    if (argv[0] === 'ps') return 'ctr-app'
    if (argv[0] === 'inspect')
      return JSON.stringify(['/lab-app-1', [`DATABASE_URL=sqlite://${file}`], '/'])
    assertSandboxRuleArgv(argv, 'lab')
    const listing = sqliteListing(argv, [file])
    if (listing !== null) return listing
    return runFakeSqlite3Cli(argv, root, (db, sql) => {
      if (sql.startsWith('SELECT')) return printedRows(db, sql)
      db.exec(sql)
      return ''
    })
  },
  readSession: HERMETIC_READS,
})

let files = 0
/** Plants for bob over `users` (keyed as `userColumns` declares) and `notes` whose owner column is `REFERENCES <ref>`. */
async function plantedNotes(userColumns: string, ref: string) {
  const file = join(root, `lab-${++files}.db`)
  const seed = new DatabaseSync(file)
  seed.exec(`
    CREATE TABLE users (${userColumns}, email TEXT);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, owner INTEGER REFERENCES ${ref}, body TEXT);
    INSERT INTO users (uid, email) VALUES (1, 'alice@lab.test'), (2, 'bob@lab.test');
    INSERT INTO notes VALUES (10, 1, 'a'), (20, 2, 'b');
  `)
  seed.close()
  const outcome = await runLabDbPlantStartup({
    exec: labExec(file),
    scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
    personas: [{ handle: 'bob', tenant: null, identities: ['bob@lab.test'] }],
    signal: new AbortController().signal,
  })
  const db = new DatabaseSync(file)
  const rows = db.prepare('SELECT owner, body FROM notes WHERE id NOT IN (10, 20)').all()
  db.close()
  return { outcome, rows }
}

describe('a SQLite foreign key spelling its parent column in another case', () => {
  for (const [shape, userColumns] of [
    ['primary key', 'uid INTEGER PRIMARY KEY'],
    ['unique non-key column', 'id INTEGER PRIMARY KEY, uid INTEGER UNIQUE'],
  ] as const)
    for (const ref of ['users(uid)', 'users(UID)', 'USERS(Uid)'])
      test(`${shape}: REFERENCES ${ref} plants bob's canary, under bob alone`, async () => {
        const { outcome, rows } = await plantedNotes(userColumns, ref)
        assert.ok(outcome.kind === 'planted', JSON.stringify(outcome))
        const canary = outcome.plantedRowsByPersona.get('bob')?.[0]?.plaintext
        assert.ok(canary, JSON.stringify(outcome.databases))
        assert.equal(rows.length, 1)
        assert.equal(rows[0]!['owner'], 2)
        assert.ok(String(rows[0]!['body']).includes(canary))
      })
})
