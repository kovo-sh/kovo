/**
 * DB row ownership: the catalog facts and the grant frontier one bracket read signs (Rung 1, `$0`, < 5s). Real SQLite
 * files through the production `createDbPlant` / `bindLabDbSnapshotPort` -> `signRoundDbFact` (`node:sqlite` stands in
 * for `docker exec <db> sqlite3`); the MySQL catalog is scripted through the real decoder.
 *   - `projectLinkCatalog`: inbound, composite and unread FKs, fractions, `tinyint(1)` and SQLite's own FK check;
 *   - `sealedCapture` / `signRoundDbFact`: an empty `fkEdges` stays signed, and the link catalog rides the signature;
 *   - `locateAddressedRowsAll`: the whole key fiber, composite-key rows included;
 *   - `links` under a judged row: every party's identity rows, the actor's inbound FKs and undeclared shares, and no row
 *     referencing a third party's data.
 * Synthetic names only.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import { compositeRowPk } from '../src/server/core/ids/custody-ids.ts'
import {
  verifyHostDbRowSnapshotFact,
  type DbLinkCatalogFact,
  type DbRowObservation,
} from '../src/server/host-db-snapshot-log.ts'
import { projectLinkCatalog } from '../src/server/runtime/lab/db-catalog-facts.ts'
import { createDbPlant, type DbPlant } from '../src/server/runtime/lab/db-plant.ts'
import { buildSchemaGraph } from '../src/server/runtime/lab/db-plant-schema-graph.ts'
import { locateAddressedRowsAll } from '../src/server/runtime/lab/db-row-locate.ts'
import {
  captureDbRowSnapshot,
  type DbReadContext,
  type DbRowTarget,
  type DbSnapshotReadOutcome,
} from '../src/server/runtime/lab/db-row-snapshot.ts'
import type { LabPlantPersona } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import type { BracketOpening } from '../src/server/runtime/lab/lab-db-row-frontier-batch.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import {
  sealedCapture,
  signRoundDbFact,
} from '../src/server/verify/coding-prove/prove-db-bracket-seal.ts'
import { snapshotLab } from './helpers/db-snapshot-client.ts'
import { catalogRows } from './helpers/db-row-stream.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const dir = mkdtempSync(join(tmpdir(), 'kovo-frontier-scoped-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const executor = {
  async run(argv: readonly string[]) {
    assertSandboxRuleArgv(argv, 'lab')
    return runFakeSqlite3Cli(argv, dir, printedRows)
  },
  listSqliteFiles: noSqliteSearch,
  readSession: HERMETIC_READS,
}

let seq = 0
function lab(ddl: string) {
  const file = join(dir, `lab-${++seq}.sqlite`)
  const exec = (sql: string): void => {
    const db = new DatabaseSync(file, { enableForeignKeyConstraints: false })
    db.exec(sql)
    db.close()
  }
  exec(ddl)
  const conn = { engine: 'sqlite', container: 'lab-db', file } as const
  return { conn, exec, plant: createDbPlant(conn, executor) }
}

// ------------------------------------------------------------------------------------------------ link catalog

const row = (table: string, pk: string, cells: Record<string, string> = {}): DbRowObservation => ({
  table,
  pk,
  presence: 'present',
  owner: { kind: 'no_owner_fk' },
  cells: Object.entries(cells).map(([column, spelling]) => ({
    column,
    valueClass: 'other',
    value: { kind: 'text', spelling },
  })),
})
const tableOf = (catalog: DbLinkCatalogFact, table: string) =>
  catalog.tables.find(t => t.table === table) ?? assert.fail(`${table} is not in the link catalog`)

describe('projectLinkCatalog', () => {
  it('lists inbound and composite FKs on the declaring table, with each key and its fill', async () => {
    const { plant } = lab(`
      CREATE TABLE users (id INTEGER PRIMARY KEY);
      CREATE TABLE notes (id TEXT PRIMARY KEY, user_id INTEGER REFERENCES users(id), rev INTEGER, UNIQUE (id, rev));
      CREATE TABLE shares (note_id TEXT, rev INTEGER, user_id INTEGER, PRIMARY KEY (note_id, user_id),
        FOREIGN KEY (note_id, rev) REFERENCES notes (id, rev));
      CREATE TABLE unrelated (id INTEGER PRIMARY KEY);`)
    const graph = await plant.introspect(signal)
    const catalog = projectLinkCatalog(graph, [row('notes', 'n')], { kind: 'unread' })
    assert.deepEqual(
      catalog.tables.map(t => t.table),
      ['notes', 'shares', 'users'],
    )
    assert.ok(!('sqliteFkCheckPassed' in catalog))
    const shares = tableOf(catalog, 'shares')
    assert.deepEqual(shares.foreignKeys, [
      { columns: ['note_id', 'rev'], refTable: 'notes', refColumns: ['id', 'rev'] },
    ])
    assert.deepEqual([shares.primaryKey, shares.pkEngineFilled], [['note_id', 'user_id'], false])
    assert.equal(tableOf(catalog, 'users').pkEngineFilled, true)
    assert.equal(tableOf(catalog, 'notes').pkEngineFilled, false)
  })

  const mysqlGraph = () => {
    const column = (c: string, over: Record<string, unknown> = {}) => ({
      ...{ t: 'items', c, ty: 'int', cls: 'signed_int', fill: 'nullable' },
      ...over,
    })
    const flag = { ty: 'tinyint(1)', cls: 'boolean', tiny1: 1 }
    return buildSchemaGraph(
      'mysql',
      catalogRows('mysql', {
        columns: [
          column('id', { fill: 'engine_filled' }),
          column('price', { ty: 'decimal(10,2)', cls: 'other', scale: 2 }),
          column('ref', { ty: 'decimal(10,0)', cls: 'other', scale: 0 }),
          column('ratio', { ty: 'double', cls: 'other', flt: 1 }),
          column('active', flag),
          column('level', flag),
          column('kind_id', flag),
          column('id', { t: 'kinds', ...flag, fill: 'required' }),
        ],
        primaryKeys: [
          { t: 'items', c: 'id', seq: 1 },
          { t: 'kinds', c: 'id', seq: 1 },
        ],
        foreignKeys: [{ t: 'items', k: 'fk', seq: 1, c: 'kind_id', rt: 'kinds', rc: 'id' }],
      }),
    )
  }

  it('a scale above 0 or a float is no identity; a scale of 0 may be', () => {
    const catalog = projectLinkCatalog(mysqlGraph(), [row('items', '1')], {
      kind: 'server_enforced',
    })
    assert.deepEqual(tableOf(catalog, 'items').fractionalOrFloatColumns, ['price', 'ratio'])
    assert.ok(!('sqliteFkCheckPassed' in catalog))
  })

  it('a tinyint(1) in a key, or holding anything but 0 / 1, is no attested flag', () => {
    const flagsOf = (level: string) =>
      projectLinkCatalog(mysqlGraph(), [row('items', '1', { active: '1', level })], {
        kind: 'server_enforced',
      })
    assert.deepEqual(tableOf(flagsOf('0'), 'items').nonBoolTinyint1Columns, ['kind_id'])
    assert.deepEqual(tableOf(flagsOf('7'), 'items').nonBoolTinyint1Columns, ['kind_id', 'level'])
    assert.deepEqual(tableOf(flagsOf('0'), 'kinds').nonBoolTinyint1Columns, ['id'])
  })
})

// ------------------------------------------------------------------------------------------------ sealing

const KEY = 'k'.repeat(64)
const PERSONAS: readonly LabPlantPersona[] = [
  { handle: 'alice', tenant: 'tenant_a', identities: ['alice'] },
  { handle: 'bob', tenant: 'tenant_b', identities: ['bob'] },
  { handle: 'carol', tenant: 'tenant_c', identities: ['carol'] },
]

function signed(read: DbSnapshotReadOutcome) {
  const counters: string[] = []
  const fact = signRoundDbFact(
    { onCounter: name => void counters.push(name) },
    { dbRowSnapshots: { epochId: 'epoch-1', signingKey: KEY } },
    { kind: 'phase', phase: 's0' },
    { startOrder: 1, endOrder: 2 },
    read,
  )
  return { fact, counters }
}

describe('the sealed fact', () => {
  const FK = `
    CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT);
    CREATE TABLE sessions (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id));
    CREATE TABLE widgets (id INTEGER PRIMARY KEY, label TEXT);
    INSERT INTO users VALUES (101, 'alice'); INSERT INTO widgets VALUES (9, 'w');`
  const read = async (ddl: string): Promise<DbSnapshotReadOutcome> => {
    const { conn } = lab(ddl)
    const connections = async () => ({ conns: [conn], gaps: [] })
    const port = bindLabDbSnapshotPort({ exec: executor, connections })
    if (port.kind !== 'bound') return assert.fail(port.reason)
    const out = await port.capture(
      [{ table: 'widgets', pk: '9', owner: null }],
      { personas: PERSONAS },
      signal,
    )
    assert.equal(out.capture.kind, 'complete', JSON.stringify(out.capture))
    return out
  }

  it('signs an empty fkEdges and the link catalog; dropping the catalog breaks the signature', async () => {
    const out = await read(FK)
    const sealed = sealedCapture(out.capture)
    assert.deepEqual(sealed.kind === 'complete' && sealed.fkEdges, [])
    const { fact, counters } = signed(out)
    assert.ok(counters.includes('coding_prove.db_snapshot.link_catalog_sealed'))
    assert.equal(fact.linkCatalog?.sqliteFkCheckPassed, true)
    assert.equal(verifyHostDbRowSnapshotFact(fact, KEY), true)
    const { linkCatalog: _, ...stripped } = fact
    assert.equal(verifyHostDbRowSnapshotFact(stripped, KEY), false)
  })

  it('a dangling reference, or an FK SQLite cannot check, never passes the FK check', async () => {
    const dangling = await read(`${FK} INSERT INTO sessions VALUES (1, 999);`)
    assert.equal(dangling.linkCatalog?.sqliteFkCheckPassed, false)
    const mismatched = await read(`${FK}
      CREATE TABLE tags (id INTEGER PRIMARY KEY, label TEXT REFERENCES widgets(label));
      INSERT INTO tags VALUES (1, 'w');`)
    assert.equal(mismatched.linkCatalog?.sqliteFkCheckPassed, false)
  })

  it('a read that is not whole seals no catalog', async () => {
    const { plant } = lab(FK)
    const graph = await plant.introspect(signal)
    const missing = [{ table: 'missing', pk: '1', owner: null }]
    const out = await captureDbRowSnapshot(plant, missing, { personas: [] }, signal, graph)
    const { fact, counters } = signed(out)
    assert.equal(fact.capture.kind, 'refused')
    assert.ok(!('linkCatalog' in fact))
    assert.deepEqual(counters, [])
  })
})

// ------------------------------------------------------------------------------------------------ key fiber

describe('locateAddressedRowsAll', () => {
  it('names every row a key addresses, whole or by a component, in every database', async () => {
    const plants = await Promise.all(
      [
        `CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);
         CREATE TABLE shares (note_id INTEGER, user_id INTEGER, PRIMARY KEY (note_id, user_id));
         CREATE TABLE logs (note_id INTEGER);
         INSERT INTO notes VALUES (71, 'mine'), (72, 'other');
         INSERT INTO shares VALUES (71, 5), (72, 71), (71, 71), (72, 5); INSERT INTO logs VALUES (71);`,
        `CREATE TABLE copies (id INTEGER PRIMARY KEY); INSERT INTO copies VALUES (72);`,
      ].map(async (ddl, plantIndex) => {
        const { plant } = lab(ddl)
        return { plantIndex, plant, graph: await plant.introspect(signal) }
      }),
    )
    const all = await locateAddressedRowsAll(plants, ['71'], signal)
    if (all.kind !== 'complete') return assert.fail(JSON.stringify(all))
    const share = (note: string, user: string) =>
      compositeRowPk([
        ['note_id', note],
        ['user_id', user],
      ])
    assert.deepEqual(
      all.rows.map(r => [r.plantIndex, r.match, r.row.table, r.row.pk]).sort(),
      [
        [0, 'primary_key', 'notes', '71'],
        [0, 'key_component', 'shares', share('71', '5')],
        [0, 'key_component', 'shares', share('71', '71')],
        [0, 'key_component', 'shares', share('72', '71')],
      ].sort(),
    )
    const whole = async (keys: readonly string[]) => {
      const read = await locateAddressedRowsAll(plants, keys, signal)
      if (read.kind !== 'complete') return assert.fail(JSON.stringify(read))
      const rows = read.rows.filter(r => r.match === 'primary_key')
      return rows.map(r => [r.plantIndex, r.row.table, r.row.pk])
    }
    assert.deepEqual(await whole(['71']), [[0, 'notes', '71']])
    assert.deepEqual(await whole(['71', '72']), [
      [0, 'notes', '71'],
      [0, 'notes', '72'],
      [1, 'copies', '72'],
    ])
    assert.deepEqual(await whole(['5']), [])
  })
})

// ------------------------------------------------------------------------------------------------ grant frontier

const VICTIM = 'b7e2c94d-51f0-4a3e-9c68-2d7f0a1b5e93'
const PEER_ROW = 'c1d8f3a6-7b24-4e95-8a0c-6f3e9d2b7c41'
const target = (pk: string, principal: string, tenant: string): DbRowTarget => ({
  table: 'notes',
  pk,
  owner: { principal, tenant },
})
/** alice (the actor) owns no bracket row: her identity row alone leads to what she was granted. */
const TARGETS = [target(VICTIM, 'bob', 'tenant_b'), target(PEER_ROW, 'carol', 'tenant_c')]

const SCHEMA = `
  CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);
  CREATE TABLE notes (id TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), title TEXT);
  CREATE TABLE comments (id INTEGER PRIMARY KEY, note_id TEXT REFERENCES notes(id), body TEXT);
  CREATE TABLE user_roles (user_id INTEGER REFERENCES users(id), role TEXT, PRIMARY KEY (user_id, role));
  CREATE TABLE shares (id INTEGER PRIMARY KEY, target_type TEXT, target_id TEXT, user_id INTEGER REFERENCES users(id));
  CREATE TABLE loose_shares (target_id TEXT, grantee TEXT, PRIMARY KEY (target_id, grantee));
  CREATE TABLE share_lists (id INTEGER PRIMARY KEY, spec JSON);
  CREATE TABLE request_log (id INTEGER PRIMARY KEY, path TEXT);
  INSERT INTO users VALUES (9101, 'alice'), (9102, 'bob'), (9103, 'carol');
  INSERT INTO notes VALUES ('${VICTIM}', 9102, 'victim'), ('${PEER_ROW}', 9103, 'peer');
  INSERT INTO comments VALUES (1, '${VICTIM}', 'on the victim'), (2, '${PEER_ROW}', 'on the peer row');`

async function linksOf(plant: DbPlant, context: DbReadContext) {
  const graph = await plant.introspect(signal)
  const out = await captureDbRowSnapshot(plant, TARGETS, context, signal, graph)
  const { capture } = out
  if (capture.kind !== 'complete') return assert.fail(JSON.stringify(capture))
  const opening: BracketOpening = { links: capture.links, upkeep: out.upkeep }
  return { out, opening, links: capture.links, keys: capture.links.map(l => `${l.table}:${l.pk}`) }
}
const judged = (opening: BracketOpening | null): DbReadContext => ({
  personas: PERSONAS,
  judged: { kind: 'judged_row', target: TARGETS[0]!, actor: 'alice', opening },
  lastPresent: [],
})
const composite = (...cells: [string, string][]): string =>
  compositeRowPk(cells as [[string, string], [string, string]])

describe('the frontier of one judged row', () => {
  it('stays whole on a persistent session whose client an uncheckable FK ends', async () => {
    const { conn } = lab(`${SCHEMA}
      CREATE TABLE tags (id INTEGER PRIMARY KEY, title TEXT REFERENCES notes(title));
      INSERT INTO tags VALUES (1, 'victim');`)
    const { plant, drain } = snapshotLab(dir, conn)
    for (const context of [judged(null), { personas: PERSONAS }]) {
      const { out, keys } = await linksOf(plant, context)
      assert.equal(out.linkCatalog?.sqliteFkCheckPassed, false)
      // The ancestors and the inbound rows are both read before the check ends the client.
      for (const key of ['users:9101', 'users:9102', 'comments:1'])
        assert.ok(keys.includes(key), key)
      const last = drain().at(-1)?.sql ?? 'no statement'
      assert.ok(last.includes('pragma_foreign_key_check'), last)
    }
  })

  it('keeps every party identity row and drops only the rows referencing a third party row', async () => {
    const { plant } = lab(SCHEMA)
    const { keys, links } = await linksOf(plant, judged(null))
    for (const id of ['9101', '9102', '9103']) assert.ok(keys.includes(`users:${id}`), id)
    const peer = links.find(l => l.table === 'users' && l.pk === '9103')
    assert.deepEqual(peer?.owner, { kind: 'owned', principal: 'carol', tenant: 'tenant_c' })
    assert.ok(keys.includes('comments:1'))
    assert.ok(!keys.includes('comments:2'))
    // A read naming no judged row walks every row alike.
    const lone = await linksOf(plant, { personas: PERSONAS })
    assert.ok(lone.keys.includes('comments:2'))
  })

  it("holds the rows referencing the actor's identity row, who owns no bracket row", async () => {
    const { plant, exec } = lab(SCHEMA)
    const before = await linksOf(plant, judged(null))
    const role = `user_roles:${composite(['user_id', '9101'], ['role', 'admin'])}`
    assert.ok(!before.keys.includes(role))
    exec(`INSERT INTO user_roles VALUES (9101, 'admin'), (9103, 'admin');
      INSERT INTO shares VALUES (1, 'note', '${VICTIM}', 9101);`)
    const later = await linksOf(plant, judged(before.opening))
    assert.ok(later.keys.includes(role))
    assert.ok(later.keys.includes('shares:1'), 'a polymorphic share born mid-bracket')
    assert.ok(!later.keys.some(k => k.startsWith('user_roles') && k.includes('9103')))
  })

  it('holds a standing share no FK joins to the row: composite-key, polymorphic and JSON', async () => {
    const { plant } = lab(`${SCHEMA}
      INSERT INTO loose_shares VALUES ('${VICTIM}', 'team-x'), ('${PEER_ROW}', 'team-x');
      INSERT INTO shares VALUES (4, 'note', '${VICTIM}', 9103), (5, 'note', '${PEER_ROW}', 9103);
      INSERT INTO share_lists VALUES (1, '{"notes":["${VICTIM}"]}'), (2, '{"notes":[]}');`)
    const { keys } = await linksOf(plant, judged(null))
    const loose = `loose_shares:${composite(['target_id', VICTIM], ['grantee', 'team-x'])}`
    for (const key of [loose, 'shares:4', 'share_lists:1']) assert.ok(keys.includes(key), key)
    assert.equal(keys.filter(k => /^(loose_shares|shares|share_lists):/.test(k)).length, 3)
  })

  it('an undeclared link born after the first read is counted, never a link; a standing one is re-read', async () => {
    const { plant, exec } = lab(`${SCHEMA}
      INSERT INTO loose_shares VALUES ('${VICTIM}', 'team-x');`)
    const first = await linksOf(plant, judged(null))
    assert.equal(first.out.softLinksBorn, 0)
    exec(`INSERT INTO request_log VALUES (1, '/notes/${VICTIM}');`)
    const second = await linksOf(plant, judged(first.opening))
    assert.deepEqual(second.links, first.links)
    assert.equal(second.out.softLinksBorn, 1)
    const born = 'coding_prove.db_snapshot.soft_link_born_in_bracket'
    assert.ok(signed(second.out).counters.includes(born))
    exec('DELETE FROM loose_shares;')
    const third = await linksOf(plant, judged(first.opening))
    assert.ok(!third.keys.some(k => k.startsWith('loose_shares')))
  })

  it('holds a share through a group whose member row references the identity table for another reason', async () => {
    const { plant } = lab(`${SCHEMA}
      CREATE TABLE members (team INTEGER, member TEXT, added_by INTEGER REFERENCES users(id));
      CREATE TABLE team_shares (id INTEGER PRIMARY KEY, target_id TEXT, team INTEGER);
      INSERT INTO members VALUES (40, '9101', NULL), (41, '9103', 9102);
      INSERT INTO team_shares VALUES (71, '${VICTIM}', 40), (72, '${VICTIM}', 41);`)
    const { keys, out } = await linksOf(plant, judged(null))
    assert.ok(keys.includes('team_shares:71'), "the actor's group")
    assert.ok(!keys.includes('team_shares:72'), 'a number naming no group of the actor')
    assert.deepEqual(
      out.upkeep.map(u => [u.row.pk, u.counts]),
      [['72', ['team']]],
    )
  })

  it('a row left out with a number of its own may only stand still or count up', async () => {
    const seed = `${SCHEMA}
      CREATE TABLE counters (id INTEGER PRIMARY KEY, target_id TEXT, revisions INTEGER, stale BOOLEAN);
      INSERT INTO counters VALUES (71, '${VICTIM}', 9, 0);`
    const after = async (sql: string) => {
      const { plant, exec } = lab(seed)
      const { opening, keys } = await linksOf(plant, judged(null))
      assert.ok(!keys.includes('counters:71'))
      exec(sql)
      const graph = await plant.introspect(signal)
      return (await captureDbRowSnapshot(plant, TARGETS, judged(opening), signal, graph)).capture
    }
    for (const upkeep of ['SELECT 1;', 'UPDATE counters SET revisions = 10, stale = 1;'])
      assert.equal((await after(upkeep)).kind, 'complete', upkeep)
    for (const consumed of [
      'DELETE FROM counters;',
      'UPDATE counters SET stale = 1;',
      'UPDATE counters SET revisions = 8;',
      'UPDATE counters SET revisions = NULL;',
    ])
      assert.deepEqual(
        await after(consumed),
        { kind: 'refused', reason: 'undeclared_grant_moved:counters' },
        consumed,
      )
  })

  it('a numeric copy of the judged row is no number of its own; its key standing twice is', async () => {
    const { plant } = lab(`
      CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);
      CREATE TABLE notes (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id));
      CREATE TABLE copies (note_id INTEGER, user_id INTEGER, PRIMARY KEY (note_id, user_id));
      CREATE TABLE note_teams (note_id INTEGER, team INTEGER, PRIMARY KEY (note_id, team));
      INSERT INTO users VALUES (9101, 'alice'), (9102, 'bob'), (9103, 'carol');
      INSERT INTO notes VALUES (501, 9102), (502, 9103);
      INSERT INTO copies VALUES (501, 9102);
      INSERT INTO note_teams VALUES (501, 501);`)
    const targets = [target('501', 'bob', 'tenant_b'), target('502', 'carol', 'tenant_c')]
    const context = {
      personas: PERSONAS,
      judged: { kind: 'judged_row', target: targets[0]!, actor: 'alice', opening: null },
      lastPresent: [],
    } as const
    const graph = await plant.introspect(signal)
    const { upkeep } = await captureDbRowSnapshot(plant, targets, context, signal, graph)
    assert.deepEqual(
      new Map(upkeep.map(u => [u.row.table, u.counts])),
      new Map([
        ['copies', []],
        ['note_teams', ['note_id', 'team']],
      ]),
    )
  })
})
