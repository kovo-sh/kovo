/**
 * R5C-03 (<5s, Rung 1): the lab-wide grant scan reads a table declaring no primary key by its whole cell tuple, so one
 * such table neither hides a grant nor leaves the scan uncovered. pmr-baf70646dfab: a keyless row is never a hop the walk
 * can take (no cell carries its tuple key), so a keyless table joining another row by a value that keys no keyed row is
 * named uncovered (`no_primary_key`) instead of claimed whole. A real SQLite file through the production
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
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { loneScopeOf } from './helpers/db-scope-read.ts'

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
      return printedRows(db, argv.at(-1)!)
    } finally {
      db.close()
    }
  },
  readSession: HERMETIC_READS,
}

let seq = 0
/** An unrelated keyless table's rows (first database only: a value two databases share is a join too). */
const TAGS = `INSERT INTO posts_tags VALUES ('post-1', 'tag-1'), ('post-1', 'tag-1'), ('post-2', NULL);`
/** The bound port over one database per seed, each with the same schema. */
function labOf(...seeds: readonly string[]) {
  const files = seeds.map((seed, i) => {
    const file = join(dir, `lab-${++seq}.sqlite`)
    const db = new DatabaseSync(file)
    db.exec(`
      CREATE TABLE users (id TEXT PRIMARY KEY, handle TEXT NOT NULL);
      CREATE TABLE invoices (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id));
      CREATE TABLE posts_tags (post_id TEXT, tag_id TEXT);
      CREATE TABLE invoice_shares (invoice_id TEXT, user_id TEXT);
      ${i === 0 ? TAGS : ''}
      ${seed}
    `)
    db.close()
    return file
  })
  const port = bindLabDbSnapshotPort({
    exec: executor,
    connections: async () => ({
      conns: files.map(file => ({ engine: 'sqlite', container: 'lab-db', file }) as const),
      gaps: [],
    }),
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
        '[["post_id","post-2"],["tag_id",null]]',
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
    const { capture } = loneScopeOf(await labOf(ROWS + SHARE).captureScope(signal))
    assert.ok(capture.kind === 'complete', JSON.stringify(capture))
    assert.deepEqual(capture.omittedTables, [
      { table: 'invoice_shares', reason: 'no_primary_key' },
      { table: 'posts_tags', reason: 'no_primary_key' },
    ])
    assert.ok(capture.rows.every(r => r.table === 'users' || r.table === 'invoices'))
  })

  /** A team grant: the share names the invoice and a team, the membership names the team and the actor. */
  const TEAM = (teams: string): string => `
    CREATE TABLE shares_by_team (invoice_id TEXT, team_id TEXT);
    ${teams};
    CREATE TABLE memberships (team_id TEXT, user_id TEXT);
    INSERT INTO shares_by_team VALUES ('${INVOICE}', 'team-1');
    INSERT INTO teams VALUES ('team-1', 'Ops');
    INSERT INTO memberships VALUES ('team-1', '${ACTOR}');`

  it('P0 pmr-baf70646dfab: a grant through a keyless team the walk cannot hop through refuses coverage', async () => {
    const port = labOf(ROWS + TEAM('CREATE TABLE teams (id TEXT, label TEXT)'))
    const scan = await port.scanGrantRows(0, signal)
    assert.ok(scan.kind === 'complete', JSON.stringify(scan))
    assert.deepEqual(
      scan.omittedTables.map(o => [o.table, o.reason]),
      [
        ['memberships', 'no_primary_key'],
        ['shares_by_team', 'no_primary_key'],
        ['teams', 'no_primary_key'],
      ],
    )
    assert.ok(scan.rows.every(r => !['memberships', 'shares_by_team', 'teams'].includes(r.table)))
  })

  it('P0 pmr-baf70646dfab: a keyless membership joined to a keyed row by a non-key value refuses coverage', async () => {
    const port = labOf(`${ROWS}
      CREATE TABLE invoice_teams (invoice_id TEXT PRIMARY KEY, team_id TEXT NOT NULL);
      CREATE TABLE crew (team_id TEXT, user_id TEXT);
      INSERT INTO invoice_teams VALUES ('${INVOICE}', 'Team_7');
      INSERT INTO crew VALUES ('team-7', '${ACTOR}');`)
    const scan = await port.scanGrantRows(0, signal)
    assert.ok(scan.kind === 'complete', JSON.stringify(scan))
    assert.deepEqual(scan.omittedTables, [{ table: 'crew', reason: 'no_primary_key' }])
  })

  it('TP twin: the same team grant through a keyed team is walked to the actor', async () => {
    const { reached } = await closureOf(
      ROWS + TEAM('CREATE TABLE teams (id TEXT PRIMARY KEY, label TEXT)'),
    )
    assert.ok(
      reached.some(r => r.table === 'memberships'),
      JSON.stringify(reached),
    )
    assert.ok(reached.some(r => r.table === 'users' && r.pk === ACTOR))
  })
})
