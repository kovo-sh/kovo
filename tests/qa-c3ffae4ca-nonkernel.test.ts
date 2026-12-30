/**
 * QA bug-hunt c3ffae4ca non-kernel regressions (Rung 1, hermetic, `$0`, < 5s). The n1 lease guardian is pinned in
 * tests/pino-failover.test.ts; the n3 pre-probe lineage in tests/live-wire-entity-rbac-premises.test.ts.
 *
 *   - n2: the lab-startup DB plant never writes a pre-existing row. An Auth.js-shaped schema keeps the persona's live
 *     `Session.sessionToken` and a recipe-minted canary cell byte-for-byte, while owned content still gets a marker in
 *     a fresh row the plant itself inserted (real temp SQLite through the SANDBOX-RULE-admitted engine argv).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { runLabDbPlantStartup } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { realPath, sqliteFiles } from './helpers/sqlite-archives.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const root = mkdtempSync(join(tmpdir(), 'kovo-qa-c3ffae4ca-'))
after(() => rmSync(root, { recursive: true, force: true }))

// ------------------------------------------------------------------------------------------------ n2: DB plant

const SESSION_TOKEN = 'sess-alice-0123456789abcdef0123456789abcdef'
const RECIPE_CANARY = 'kovo_tc_recipe00000000000000000000000000'

function seedAuthJs(file: string): void {
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE "User" (id TEXT PRIMARY KEY, name TEXT, email TEXT UNIQUE);
    CREATE TABLE "Session" (id TEXT PRIMARY KEY, "sessionToken" TEXT UNIQUE NOT NULL,
      "userId" TEXT NOT NULL REFERENCES "User"(id), expires DATETIME NOT NULL);
    CREATE TABLE "Post" (id TEXT PRIMARY KEY, "authorId" TEXT REFERENCES "User"(id), content TEXT);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, user_id TEXT REFERENCES "User"(id), body TEXT);
    INSERT INTO "User" VALUES ('u1', 'Alice', 'alice@lab.test'), ('u2', 'Bob', 'bob@lab.test');
    INSERT INTO "Session" VALUES ('s1', '${SESSION_TOKEN}', 'u1', '2099-01-01T00:00:00Z');
    INSERT INTO "Post" VALUES ('p1', 'u1', 'hello from alice');
    INSERT INTO notes VALUES (7, 'u1', '${RECIPE_CANARY}');
  `)
  db.close()
}

/** `ps` / `inspect` for one compose container, then `exec <ctr> sqlite3 ... <file> <sql>` over node:sqlite. */
function labExec(file: string, statements: string[]): DbPlantExecutor {
  return {
    async run(argv) {
      if (argv[0] === 'ps') return 'ctr-app'
      if (argv[0] === 'inspect')
        return JSON.stringify(['/lab-app-1', [`DATABASE_URL=sqlite://${file}`], '/'])
      assertSandboxRuleArgv(argv, 'lab')
      const real = realPath(argv)
      if (real !== null) return real
      const db = new DatabaseSync(argv.at(-2)!)
      try {
        const sql = argv.at(-1)!
        if (!sql.startsWith('SELECT')) {
          statements.push(sql)
          db.exec(sql)
          return ''
        }
        return printedRows(db, sql)
      } finally {
        db.close()
      }
    },
    listSqliteFiles: sqliteFiles([file]),
    readSession: HERMETIC_READS,
  }
}

describe('n2: the lab-startup DB plant writes only rows it inserted itself', () => {
  test('session token + recipe canary survive byte-for-byte; owned content gets a fresh marker row', async () => {
    const file = join(root, 'authjs.db')
    seedAuthJs(file)
    const statements: string[] = []
    const outcome = await runLabDbPlantStartup({
      exec: labExec(file, statements),
      scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
      personas: [{ handle: 'alice', tenant: null, identities: ['alice@lab.test'] }],
      signal,
    })
    assert.equal(outcome.kind, 'planted', JSON.stringify(outcome))
    if (outcome.kind !== 'planted') return
    const db = new DatabaseSync(file)
    try {
      const token = db.prepare('SELECT "sessionToken" AS t FROM "Session" WHERE id = ?').get('s1')
      assert.equal(token?.['t'], SESSION_TOKEN, 'the live session credential is never written')
      assert.equal(db.prepare('SELECT body FROM notes WHERE id = 7').get()?.['body'], RECIPE_CANARY)
      assert.equal(
        db.prepare('SELECT content FROM "Post" WHERE id = ?').get('p1')?.['content'],
        'hello from alice',
      )
      // The session table gets a FRESH row only (short text key, `expires` = the insertion instant); `s1` is untouched.
      const rows = outcome.databases.flatMap(d => d.rows)
      const session = rows.find(r => r.table === 'Session')
      assert.ok(session?.status === 'planted', JSON.stringify(session))
      const sessions = db
        .prepare('SELECT id FROM "Session" ORDER BY id')
        .all()
        .map(r => String(r['id']))
      assert.deepEqual(sessions, [session.pkValue, 's1'].sort())
      assert.match(session.pkValue, /^kovo_pk_[0-9a-f]{16}$/)
      const post = rows.find(r => r.table === 'Post')
      assert.ok(post?.status === 'planted', JSON.stringify(rows))
      const fresh = db
        .prepare('SELECT "authorId" AS a, content FROM "Post" WHERE id = ?')
        .get(post.pkValue)
      assert.equal(fresh?.['a'], 'u1', 'the fresh row references the persona identity row')
      assert.ok(
        outcome.plantedRowsByPersona
          .get('alice')!
          .map(r => r.plaintext)
          .includes(String(fresh?.['content'])),
      )
    } finally {
      db.close()
    }
    assert.ok(statements.length > 0)
    for (const sql of statements)
      assert.ok(sql.startsWith('INSERT INTO '), `no UPDATE / DELETE: ${sql}`)
  })
})
