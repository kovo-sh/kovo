/**
 * Lab-startup DB plant: witnessed multi-hop tenant roots, FK-descendant waves, and the explicit 0-FK refusal. Rung 1,
 * hermetic, `$0`, < 5s (real SQLite via node:sqlite behind the SANDBOX-RULE admission). The schema is deliberately
 * non-English (`konten` -> `gruppen` -> `firmen`, identity-owned `notizen` -> `anhaenge` -> `vermerke`, root-owned
 * `firmendaten` -> `fassungen`), so every verdict rests on the declared FK graph and declared tenants alone:
 *   - a hop-2 root row is promoted only for personas with a same-tenant agreement witness (>= 2 personas of one
 *     declared tenant holding it); a tenant's lone persona stays at hop 1, a cross-tenant shared row disproves it;
 *   - every planted row seeds the next wave (its FK children, under the same anchor scope), counted as
 *     `wave2RowsPlanted`;
 *   - a catalog declaring no FK refuses every persona `no_declared_fk_graph` and plants nothing (no soft-FK guess).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import { createDbPlant, type DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { resolveIdentities } from '../src/server/runtime/lab/lab-db-plant-identity.ts'
import {
  type LabPlantPersona,
  runLabDbPlantStartup,
} from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { sqliteListing } from './helpers/sqlite-archives.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const DOCKER_LABEL = 'label=com.docker.compose.project=lab'
const root = mkdtempSync(join(tmpdir(), 'kovo-db-plant-multihop-'))
after(() => rmSync(root, { recursive: true, force: true }))

/** Users carry their team FK; teams carry their company FK (`[user id, team id]` per user; teams 1, 2 -> company 1). */
function multiHopDb(users: readonly (readonly [number, number])[], team3Firma: number): string {
  return `
    CREATE TABLE firmen (id INTEGER PRIMARY KEY, bezeichnung TEXT);
    CREATE TABLE gruppen (id INTEGER PRIMARY KEY, firma_id INTEGER NOT NULL REFERENCES firmen(id), name TEXT);
    CREATE TABLE konten (
      id INTEGER PRIMARY KEY, anmeldung TEXT NOT NULL, gruppe_id INTEGER NOT NULL REFERENCES gruppen(id)
    );
    CREATE TABLE firmendaten (
      id INTEGER PRIMARY KEY, firma_id INTEGER NOT NULL REFERENCES firmen(id), inhalt TEXT
    );
    CREATE TABLE fassungen (
      id INTEGER PRIMARY KEY, datum_id INTEGER NOT NULL REFERENCES firmendaten(id), inhalt TEXT
    );
    CREATE TABLE notizen (id INTEGER PRIMARY KEY, konto_id INTEGER NOT NULL REFERENCES konten(id), text TEXT);
    CREATE TABLE anhaenge (id INTEGER PRIMARY KEY, notiz_id INTEGER NOT NULL REFERENCES notizen(id), text TEXT);
    CREATE TABLE vermerke (id INTEGER PRIMARY KEY, anhang_id INTEGER NOT NULL REFERENCES anhaenge(id), text TEXT);
    INSERT INTO firmen VALUES (1, 'f-eins'), (2, 'f-zwei');
    INSERT INTO gruppen VALUES (1, 1, 'g-eins'), (2, 1, 'g-zwei'), (3, ${team3Firma}, 'g-drei');
    ${users.map(([u, g]) => `INSERT INTO konten VALUES (${u}, '${NAMES[u - 1]}@x.test', ${g});`).join('\n')}
  `
}
const NAMES = ['anna', 'anton', 'bernd'] as const

function sqliteEngine(dbFile: string): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      if (argv[0] === 'ps') return argv.at(-1) === DOCKER_LABEL ? 'ctr-app\n' : ''
      if (argv[0] === 'inspect')
        return JSON.stringify(['/lab-app-1', ['DATABASE_URL=sqlite:///srv/app/lab.db'], '/srv'])
      const listing = sqliteListing(argv, ['/srv/app/lab.db'])
      if (listing !== null) return listing
      assert.equal(argv[2], 'sqlite3')
      const db = new DatabaseSync(dbFile)
      try {
        const sql = argv.at(-1)!
        if (!sql.startsWith('SELECT')) {
          db.exec(sql)
          return ''
        }
        return printedRows(db, sql)
      } finally {
        db.close()
      }
    },
    readSession: HERMETIC_READS,
  }
}

function seeded(schema: string): string {
  const file = join(mkdtempSync(join(root, 'db-')), 'lab.sqlite')
  const db = new DatabaseSync(file)
  db.exec(`PRAGMA foreign_keys = ON;\n${schema}`)
  db.close()
  return file
}

const persona = (name: string, tenant: string | null): LabPlantPersona => ({
  handle: name,
  tenant,
  identities: [`${name}@x.test`],
})
const ANNA_A = persona('anna', 'tenant-a')
const ANTON_A = persona('anton', 'tenant-a')
const BERND_B = persona('bernd', 'tenant-b')

function rowsOf(file: string, sql: string): Record<string, unknown>[] {
  const db = new DatabaseSync(file)
  try {
    return db.prepare(sql).all() as Record<string, unknown>[]
  } finally {
    db.close()
  }
}

async function plant(schema: string, personas: readonly LabPlantPersona[]) {
  const file = seeded(schema)
  const outcome = await runLabDbPlantStartup({
    exec: sqliteEngine(file),
    scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
    personas,
    signal,
  })
  assert.equal(outcome.kind, 'planted')
  if (outcome.kind !== 'planted') throw new Error('unreachable')
  return { file, outcome, report: outcome.databases[0]! }
}

async function rootsOf(schema: string, personas: readonly LabPlantPersona[]) {
  const file = seeded(schema)
  const conn = { engine: 'sqlite', container: 'ctr-app', file: '/srv/app/lab.db' } as const
  const dbPlant = createDbPlant(conn, sqliteEngine(file))
  const graph = await dbPlant.introspect(signal)
  const resolved = await resolveIdentities(dbPlant, graph, personas, signal)
  return resolved.map(o => (o.kind === 'row' ? o.tenantRoots : o.reason))
}

/** anna + anton (tenant-a) in teams 1 / 2 of company 1; bernd (tenant-b) alone in team 3. */
const SPLIT_TEAMS = [
  [1, 1],
  [2, 2],
  [3, 3],
] as const

describe('witnessed multi-hop tenant roots', () => {
  test('two same-tenant personas agreeing on a hop-2 row promote it; the lone tenant stays at hop 1', async () => {
    // Teams split tenant-a (anna 1, anton 2): `gruppen` is disproved at hop 1, `firmen` agrees at hop 2.
    assert.deepEqual(await rootsOf(multiHopDb(SPLIT_TEAMS, 2), [ANNA_A, ANTON_A, BERND_B]), [
      [{ table: 'firmen', pk: '1' }],
      [{ table: 'firmen', pk: '1' }],
      [],
    ])
    const { file, outcome, report } = await plant(multiHopDb(SPLIT_TEAMS, 2), [
      ANNA_A,
      ANTON_A,
      BERND_B,
    ])
    assert.deepEqual(report.identityRefusals, [])
    const daten = rowsOf(file, 'SELECT firma_id, inhalt FROM firmendaten')
    assert.deepEqual(
      daten.map(r => r['firma_id']),
      [1],
    )
    const marker = String(daten[0]!['inhalt'])
    assert.ok(outcome.plantedRowsByPersona.get('anna')!.some(r => r.plaintext === marker))
    assert.ok(outcome.plantedRowsByPersona.get('anton')!.some(r => r.plaintext === marker))
    assert.ok(!outcome.plantedRowsByPersona.get('bernd')!.some(r => r.plaintext === marker))
  })

  test('one persona per tenant: no witness, hop-2 rows never anchor (1-hop ceiling kept)', async () => {
    const users = [
      [1, 1],
      [3, 3],
    ] as const
    // Hop-1 teams still anchor; the hop-2 companies (disjoint, but unwitnessed) never do.
    assert.deepEqual(await rootsOf(multiHopDb(users, 2), [ANNA_A, BERND_B]), [
      [{ table: 'gruppen', pk: '1' }],
      [{ table: 'gruppen', pk: '3' }],
    ])
    const { file } = await plant(multiHopDb(users, 2), [ANNA_A, BERND_B])
    assert.deepEqual(rowsOf(file, 'SELECT * FROM firmendaten'), [])
  })

  test('a hop-2 row a cross-tenant persona also reaches is never a root, even when witnessed', async () => {
    const schema = multiHopDb(SPLIT_TEAMS, 1)
    assert.deepEqual(await rootsOf(schema, [ANNA_A, ANTON_A, BERND_B]), [[], [], []])
    const { file } = await plant(schema, [ANNA_A, ANTON_A, BERND_B])
    assert.deepEqual(rowsOf(file, 'SELECT * FROM firmendaten'), [])
  })

  test('tenant-less personas never witness each other', async () => {
    const lone = [persona('anna', null), persona('anton', null), BERND_B]
    const roots = await rootsOf(multiHopDb(SPLIT_TEAMS, 2), lone)
    assert.deepEqual(
      roots.map(r => (typeof r === 'string' ? r : r.map(x => x.table))),
      [['gruppen'], ['gruppen'], ['gruppen']],
    )
  })
})

describe('FK-descendant waves', () => {
  test('each planted row seeds its FK children under the same anchor: waves 2 and 3 land', async () => {
    const { file, outcome, report } = await plant(multiHopDb(SPLIT_TEAMS, 2), [
      ANNA_A,
      ANTON_A,
      BERND_B,
    ])
    const notizen = rowsOf(file, 'SELECT id, konto_id FROM notizen ORDER BY konto_id')
    assert.deepEqual(
      notizen.map(r => r['konto_id']),
      [1, 2, 3],
    )
    // Every wave-2 row hangs off a wave-1 planted note; every wave-3 row off a wave-2 planted attachment.
    const anhaenge = rowsOf(file, 'SELECT id, notiz_id FROM anhaenge ORDER BY notiz_id')
    assert.deepEqual(
      anhaenge.map(r => r['notiz_id']),
      notizen.map(r => r['id']),
    )
    const vermerke = rowsOf(file, 'SELECT anhang_id FROM vermerke ORDER BY anhang_id')
    assert.deepEqual(
      vermerke.map(r => r['anhang_id']),
      anhaenge.map(r => r['id']),
    )
    // Under the witnessed company root: firmendaten (wave 1), then fassungen (wave 2).
    const fassungen = rowsOf(
      file,
      'SELECT d.firma_id FROM fassungen f JOIN firmendaten d ON d.id = f.datum_id',
    )
    assert.deepEqual(
      fassungen.map(r => r['firma_id']),
      [1],
    )
    // Waves 2+ per identity holder (anhaenge + vermerke) x 3, plus the root's fassungen row.
    assert.equal(report.wave2RowsPlanted, 7)
    assert.equal(outcome.telemetry.wave2RowsPlanted, 7)
    const anna = outcome.plantedRowsByPersona.get('anna')!
    for (const table of ['notizen', 'anhaenge', 'vermerke', 'firmendaten', 'fassungen'])
      assert.ok(
        anna.some(r => r.table === table),
        table,
      )
    assert.ok(!outcome.plantedRowsByPersona.get('bernd')!.some(r => r.table === 'fassungen'))
    // C106 M2: every planted row hands on lossless custody; a wave-2 row's FK edge names the wave-1 row it hangs off.
    assert.equal(outcome.telemetry.rowsWithCustody, outcome.telemetry.rowsPlanted)
    for (const r of anna)
      assert.ok('pkCol' in r && r.pkCol === 'id' && r.markerCol !== '', JSON.stringify(r))
    const annaNote = anna.find(r => r.table === 'notizen')!
    const annaAttachment = anna.find(r => r.table === 'anhaenge')!
    assert.ok('fkParents' in annaAttachment && 'fkParents' in annaNote)
    assert.deepEqual(annaAttachment.fkParents, [
      { fkCol: 'notiz_id', parentTable: 'notizen', parentPkCol: 'id', parentPk: annaNote.pk },
    ])
    // The tenant root never plants into, nor below, a table holding an FK to a holder's identity table.
    assert.ok(!report.rows.some(r => r.table === 'konten'))
  })
})

describe('explicit no_declared_fk_graph', () => {
  test('a 0-FK catalog refuses every persona typed, plants nothing, never guesses a soft FK', async () => {
    const schema = `
      CREATE TABLE konten (id TEXT PRIMARY KEY, anmeldung TEXT NOT NULL);
      CREATE TABLE notizen (id TEXT PRIMARY KEY, konto_id TEXT NOT NULL, text TEXT);
      INSERT INTO konten VALUES ('6f1c1f0e-0000-4000-8000-000000000001', 'anna@x.test'),
        ('6f1c1f0e-0000-4000-8000-000000000002', 'bernd@x.test');
    `
    assert.deepEqual(await rootsOf(schema, [ANNA_A, BERND_B]), [
      'no_declared_fk_graph',
      'no_declared_fk_graph',
    ])
    const { file, outcome, report } = await plant(schema, [ANNA_A, BERND_B])
    assert.deepEqual(report.identityRefusals, [
      { persona: 'anna', reason: 'no_declared_fk_graph' },
      { persona: 'bernd', reason: 'no_declared_fk_graph' },
    ])
    assert.deepEqual(report.rows, [])
    assert.equal(outcome.telemetry.rowsPlanted, 0)
    assert.deepEqual(rowsOf(file, 'SELECT * FROM notizen'), [])
  })
})
