/**
 * R5C-03 (<5s, Rung 1): the lab-wide grant scan reads a table declaring no primary key by its whole cell tuple, so one
 * such table neither hides a grant nor leaves the scan uncovered. A real SQLite file through the production
 * `bindLabDbSnapshotPort` (`node:sqlite` stands in for `docker exec <db> sqlite3`) and the host's own grant closure.
 * The full proof (confirm / `actor_linked`) over such a table: `crp-track-d3-db-bracket-preseeded.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { grantClosureOf } from '../src/server/verify/coding-prove/prove-db-grant-closure.ts'

const INVOICE = '5e0b7c21-d9a4-4b6e-8c3f-1a2b3c4d5e6f'
const OWNER = '2e7a6d5c-3b58-4fa4-9d7a-9c8eaf1b2c3d'
const ACTOR = '0c9e4b7a-1f36-4d82-9b5e-7a6c8d9e0f1a'

const dir = mkdtempSync(join(tmpdir(), 'r5-keyless-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const executor: DbPlantExecutor = {
  async run(argv) {
    assertSandboxRuleArgv(argv, 'lab')
    const db = new DatabaseSync(argv.at(-2)!, { readOnly: true })
    try {
      const row = db.prepare(argv.at(-1)!).get() as Record<string, unknown> | undefined
      return row === undefined ? '' : String(Object.values(row)[0] ?? '')
    } finally {
      db.close()
    }
  },
}

let seq = 0
/** The bound port over one database per seed, each with the same schema. */
function labOf(...seeds: readonly string[]) {
  const files = seeds.map(seed => {
    const file = join(dir, `lab-${++seq}.sqlite`)
    const db = new DatabaseSync(file)
    db.exec(`
      CREATE TABLE users (id TEXT PRIMARY KEY, handle TEXT NOT NULL);
      CREATE TABLE invoices (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id));
      CREATE TABLE posts_tags (post_id TEXT, tag_id TEXT);
      CREATE TABLE invoice_shares (invoice_id TEXT, user_id TEXT);
      INSERT INTO posts_tags VALUES ('post-1', 'tag-1'), ('post-1', 'tag-1'), ('post-1', NULL);
      ${seed}
    `)
    db.close()
    return file
  })
  const port = bindLabDbSnapshotPort({
    exec: executor,
    connections: async () =>
      files.map(file => ({ engine: 'sqlite', container: 'lab-db', file }) as const),
  })
  if (port.kind !== 'bound') throw new Error(port.reason)
  return port
}

const signal = new AbortController().signal
const ROWS = `
  INSERT INTO users VALUES ('${OWNER}', 'bob'), ('${ACTOR}', 'alice');
  INSERT INTO invoices VALUES ('${INVOICE}', '${OWNER}');`
const SHARE = `INSERT INTO invoice_shares VALUES ('${INVOICE}', '${ACTOR}');`

/** The scan of the lab, and the rows its grant closure reaches from the invoice. */
async function closureOf(...seeds: readonly string[]) {
  const port = labOf(...seeds)
  const at = await port.locateAddressedRows([INVOICE], signal)
  assert.ok(at.kind === 'row', JSON.stringify(at))
  const scan = await port.scanGrantRows(at.plantIndex, signal)
  assert.ok(scan.kind === 'complete', JSON.stringify(scan))
  assert.deepEqual(scan.omittedTables, [])
  const closure = await grantClosureOf({ rows: [at.row], links: [] }, scan.rows, signal)
  assert.ok(closure.kind === 'complete')
  return { scan, reached: closure.rows }
}

describe('R5C-03: the grant scan over tables with no primary key', () => {
  it('TP: an unrelated keyless table is covered, its identical rows one observation', async () => {
    const { scan, reached } = await closureOf(ROWS)
    const tags = scan.rows.filter(r => r.table === 'posts_tags')
    assert.deepEqual(
      tags.map(r => r.pk).sort(),
      [
        '[["post_id","post-1"],["tag_id","tag-1"]]',
        '[["post_id","post-1"],["tag_id",null]]',
      ].sort(),
    )
    // The invoice reaches its owner's row alone: nothing names the actor.
    assert.deepEqual(
      reached.map(r => [r.table, r.pk]),
      [['users', OWNER]],
    )
  })

  it('clean twin: a keyless share (stored twice) reaches the closure with the actor in it', async () => {
    const { reached } = await closureOf(ROWS + SHARE + SHARE)
    const shares = reached.filter(r => r.table === 'invoice_shares')
    assert.equal(shares.length, 1)
    assert.ok(shares[0]!.cells.some(c => c.value.kind === 'text' && c.value.spelling === ACTOR))
    assert.ok(reached.some(r => r.table === 'users' && r.pk === ACTOR))
  })

  it('clean twin: a keyless share only a second database holds is reached under its own table name', async () => {
    const { reached } = await closureOf(ROWS, SHARE)
    const tables = reached.map(r => r.table)
    assert.ok(tables.includes(JSON.stringify(['lab_db', 1, 'invoice_shares'])), tables.join())
  })

  it('a declared key two rows spell alike still refuses the scan', async () => {
    // An untyped SQLite key holds the integer 1 and the text '1' as two rows of one spelling.
    const port = labOf(`CREATE TABLE loose (id PRIMARY KEY); INSERT INTO loose VALUES (1), ('1');`)
    const scan = await port.scanGrantRows(0, signal)
    assert.deepEqual(scan, { kind: 'refused', reason: 'key_not_unique' })
  })

  it('the insert bracket scope still leaves a keyless table out and names it', async () => {
    const { capture } = await labOf(ROWS + SHARE).captureScope(signal)
    assert.ok(capture.kind === 'complete', JSON.stringify(capture))
    assert.deepEqual(capture.omittedTables, [
      { table: 'invoice_shares', reason: 'no_primary_key' },
      { table: 'posts_tags', reason: 'no_primary_key' },
    ])
    assert.ok(capture.rows.every(r => r.table === 'users' || r.table === 'invoices'))
  })
})
