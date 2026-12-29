/**
 * What the lab copy gate makes of SQLite's own check of a database: only a file that SQLite calls damaged is damaged. A healthy
 * one whose index uses a sort order that the app registers cannot be checked by anybody else, and is said to be just that. The
 * check runs as it does in a reader container, by the Node of this computer; in a real one: `lab-copy-gate-sqlite-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { sqliteCheckOf } from '../src/server/runtime/lab-copy-gate/databases.ts'
import { Engine } from '../src/server/runtime/lab-copy-gate/engine.ts'
import { ownSortOrder } from './helpers/own-sort-order.ts'

const never = new AbortController().signal

/** An engine that runs a command on this computer. */
class Here extends Engine {
  constructor() {
    super('/none')
  }

  override async exec(_container: string, { cmd }: { readonly cmd: readonly string[] }) {
    const [, ...args] = cmd
    const { status, stdout, stderr } = spawnSync(process.execPath, args, { encoding: 'utf8' })
    return { exitCode: status ?? -1, stdout, stderr }
  }
}

function scratch(t: TestContext): (name: string) => string {
  const dir = mkdtempSync(join(tmpdir(), 'collation-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return name => join(dir, name)
}
const sortOwn = (file: string): unknown =>
  execFileSync(process.execPath, ['-e', ownSortOrder(file)], {
    stdio: ['ignore', 'pipe', 'ignore'],
  })
const checked = (file: string) => sqliteCheckOf(new Here(), 'reader', file, never)

const TABLES = `CREATE TABLE "a ""b""" (c TEXT); CREATE INDEX plain ON "a ""b""" (c); INSERT INTO "a ""b""" VALUES ('x')`

/** Empties the index `name`: its table then has a row the index does not know. */
function spoil(file: string, name: string): void {
  const db = new DatabaseSync(file)
  const { at } = db
    .prepare(
      'SELECT (rootpage - 1) * (SELECT page_size FROM pragma_page_size) AS at FROM sqlite_schema WHERE name = ?',
    )
    .get(name) as { at: number }
  db.close()
  const bytes = readFileSync(file)
  // The number of entries of the page.
  bytes.writeUInt16BE(0, at + 3)
  writeFileSync(file, bytes)
}

test('a database whose index has a sort order of the app is not called damaged', async t => {
  const at = scratch(t)
  const db = new DatabaseSync(at('app.db'))
  db.exec(TABLES)
  db.close()
  assert.equal(await checked(at('app.db')), 'whole')
  sortOwn(at('app.db'))
  assert.throws(
    () => new DatabaseSync(at('app.db')).prepare('PRAGMA integrity_check').all(),
    /no such collation sequence/,
  )
  assert.equal(await checked(at('app.db')), 'not_checked')
})

test('what SQLite calls damaged is damaged, also beside something it cannot check', async t => {
  const at = scratch(t)
  for (const name of ['plain.db', 'own.db']) {
    const db = new DatabaseSync(at(name))
    db.exec(TABLES)
    db.close()
  }
  sortOwn(at('own.db'))
  for (const name of ['plain.db', 'own.db']) {
    spoil(at(name), 'plain')
    assert.equal(await checked(at(name)), 'damaged', name)
  }
  writeFileSync(at('none.db'), `SQLite format 3\0${'x'.repeat(4080)}`)
  assert.equal(await checked(at('none.db')), 'damaged')
})

test('a check that did not run at all says nothing about the file', async t => {
  await assert.rejects(checked(scratch(t)('gone/app.db')), /a database client ended with 1/)
})
