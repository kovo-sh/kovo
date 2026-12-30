/**
 * Lab-startup DB plant: universal single-tenant FK root walk. Rung 1, hermetic, `$0`, < 5s (real SQLite via node:sqlite
 * behind the SANDBOX-RULE admission). The schema is deliberately non-English (`benutzer` -> `mandanten` through the
 * membership table `mitgliedschaften`, tenant-scoped `eintraege`, shared lookup `laender` -> `staedte`), so every verdict
 * rests on the declared FK graph and the personas' declared tenants alone:
 *   - disjoint single-tenant roots (membership hop or outbound FK) resolve and unlock NOT NULL tenant FK inserts;
 *   - an identity row holding two rows of a proven root table refuses the persona (`identity_shared`, 0 rows);
 *   - a parent row two cross-tenant personas share is never a tenant root (nothing is planted under it).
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
const root = mkdtempSync(join(tmpdir(), 'kovo-db-plant-tenant-root-'))
after(() => rmSync(root, { recursive: true, force: true }))

const BASE_SCHEMA = `
  CREATE TABLE laender (id INTEGER PRIMARY KEY, kuerzel TEXT);
  CREATE TABLE staedte (id INTEGER PRIMARY KEY, land_id INTEGER NOT NULL REFERENCES laender(id), name TEXT);
  CREATE TABLE mandanten (id INTEGER PRIMARY KEY, bezeichnung TEXT);
  CREATE TABLE eintraege (
    id INTEGER PRIMARY KEY, mandant_id INTEGER NOT NULL REFERENCES mandanten(id), inhalt TEXT
  );
  CREATE TABLE notizen (id INTEGER PRIMARY KEY, benutzer_id INTEGER NOT NULL REFERENCES benutzer(id), text TEXT);
  INSERT INTO laender VALUES (1, 'x');
  INSERT INTO mandanten VALUES (1, 'm-eins'), (2, 'm-zwei'), (3, 'm-drei');
`

/** Users reach `mandanten` through the membership table only (`[user id, mandant id]` pairs). */
function membershipDb(members: readonly (readonly [number, number])[]): string {
  return `
    CREATE TABLE benutzer (id INTEGER PRIMARY KEY, anmeldung TEXT NOT NULL, land_id INTEGER REFERENCES laender(id));
    ${BASE_SCHEMA}
    CREATE TABLE mitgliedschaften (
      id INTEGER PRIMARY KEY,
      benutzer_id INTEGER NOT NULL REFERENCES benutzer(id),
      mandant_id INTEGER NOT NULL REFERENCES mandanten(id)
    );
    INSERT INTO benutzer VALUES (1, 'anna@x.test', 1), (2, 'bernd@x.test', 1), (3, 'carla@x.test', 1);
    ${members.map(([u, m], i) => `INSERT INTO mitgliedschaften VALUES (${i + 1}, ${u}, ${m});`).join('\n')}
  `
}

/** Users carry the tenant FK themselves (`mandanten` ids of anna, bernd, carla). */
function outboundDb(anna: number, bernd: number, carla: number): string {
  return `
    CREATE TABLE benutzer (
      id INTEGER PRIMARY KEY, anmeldung TEXT NOT NULL,
      land_id INTEGER REFERENCES laender(id), mandant_id INTEGER REFERENCES mandanten(id)
    );
    ${BASE_SCHEMA}
    INSERT INTO benutzer VALUES (1, 'anna@x.test', 1, ${anna}), (2, 'bernd@x.test', 1, ${bernd}),
      (3, 'carla@x.test', 1, ${carla});
  `
}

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

const persona = (name: string, tenant: string): LabPlantPersona => ({
  handle: name,
  tenant,
  identities: [`${name}@x.test`],
})
const ANNA_A = persona('anna', 'tenant-a')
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
  const report = outcome.databases[0]!
  return { file, outcome, report }
}

describe('disjoint single-tenant roots unlock NOT NULL tenant FK inserts', () => {
  test('membership hop: one eintraege row per tenant root, same-tenant personas share its marker', async () => {
    const carla = persona('carla', 'tenant-a')
    const schema = membershipDb([
      [1, 1],
      [2, 2],
      [3, 1],
    ])
    const { file, outcome, report } = await plant(schema, [ANNA_A, BERND_B, carla])
    assert.deepEqual(report.identityRefusals, [])
    const entries = rowsOf(file, 'SELECT mandant_id, inhalt FROM eintraege ORDER BY mandant_id')
    assert.deepEqual(
      entries.map(r => r['mandant_id']),
      [1, 2],
    )
    const [m1, m2] = entries.map(r => String(r['inhalt']))
    assert.ok(outcome.plantedRowsByPersona.get('anna')!.some(r => r.plaintext === m1!))
    assert.ok(outcome.plantedRowsByPersona.get('carla')!.some(r => r.plaintext === m1!))
    assert.ok(outcome.plantedRowsByPersona.get('bernd')!.some(r => r.plaintext === m2!))
    assert.ok(!outcome.plantedRowsByPersona.get('bernd')!.some(r => r.plaintext === m1!))
    // The shared lookup row (every user's land 1) is never a root: nothing is even requested under it.
    assert.deepEqual(rowsOf(file, 'SELECT * FROM staedte'), [])
    assert.ok(!report.rows.some(r => r.table === 'staedte'))
    // Membership rows are identity-linked tables: never inserted under a tenant root.
    assert.equal(rowsOf(file, 'SELECT * FROM mitgliedschaften').length, 3)
  })

  test('outbound FK: the identity row itself names its root; the anchors are exposed per persona', async () => {
    const file = seeded(outboundDb(1, 2, 3))
    const conn = { engine: 'sqlite', container: 'ctr-app', file: '/srv/app/lab.db' } as const
    const dbPlant = createDbPlant(conn, sqliteEngine(file))
    const graph = await dbPlant.introspect(signal)
    const personas = [ANNA_A, BERND_B, persona('carla', 'tenant-c')]
    const resolved = await resolveIdentities(dbPlant, graph, personas, signal)
    assert.deepEqual(
      resolved.map(o => (o.kind === 'row' ? o.tenantRoots : o.reason)),
      [
        [{ table: 'mandanten', pk: '1' }],
        [{ table: 'mandanten', pk: '2' }],
        [{ table: 'mandanten', pk: '3' }],
      ],
    )
    const { file: planted, report } = await plant(outboundDb(1, 2, 3), personas)
    assert.deepEqual(
      rowsOf(planted, 'SELECT mandant_id FROM eintraege ORDER BY mandant_id').map(
        r => r['mandant_id'],
      ),
      [1, 2, 3],
    )
    assert.ok(!report.rows.some(r => r.table === 'benutzer' || r.table === 'staedte'))
  })
})

describe('fail closed', () => {
  test('an identity row in two tenant roots refuses the persona: identity_shared, 0 rows planted for it', async () => {
    const carla = persona('carla', 'tenant-c')
    const schema = membershipDb([
      [1, 1],
      [1, 2],
      [2, 2],
      [3, 3],
    ])
    const { file, outcome, report } = await plant(schema, [ANNA_A, BERND_B, carla])
    assert.deepEqual(report.identityRefusals, [
      {
        persona: 'anna',
        reason: 'identity_shared',
        shared: { kind: 'multi_tenant_root_shared', rootTable: 'mandanten' },
      },
    ])
    assert.equal(outcome.plantedRowsByPersona.has('anna'), false)
    assert.ok(!report.rows.some(r => r.ownerPersona === 'anna'))
    assert.deepEqual(
      rowsOf(file, 'SELECT benutzer_id FROM notizen ORDER BY benutzer_id').map(
        r => r['benutzer_id'],
      ),
      [2, 3],
    )
    assert.deepEqual(
      rowsOf(file, 'SELECT mandant_id FROM eintraege ORDER BY mandant_id').map(
        r => r['mandant_id'],
      ),
      [2, 3],
    )
  })

  test('cross-tenant personas sharing a parent row: never a tenant root, identity rows still planted', async () => {
    const { file, report } = await plant(outboundDb(1, 1, 1), [ANNA_A, BERND_B])
    assert.deepEqual(report.identityRefusals, [])
    assert.deepEqual(rowsOf(file, 'SELECT * FROM eintraege'), [])
    assert.deepEqual(rowsOf(file, 'SELECT * FROM staedte'), [])
    assert.ok(!report.rows.some(r => r.table === 'eintraege' || r.table === 'staedte'))
    assert.deepEqual(
      rowsOf(file, 'SELECT benutzer_id FROM notizen ORDER BY benutzer_id').map(
        r => r['benutzer_id'],
      ),
      [1, 2],
    )
  })

  test('a lone tenant proves nothing: one persona never anchors a root', async () => {
    const { file } = await plant(outboundDb(1, 2, 3), [ANNA_A])
    assert.deepEqual(rowsOf(file, 'SELECT * FROM eintraege'), [])
  })
})

/**
 * Child table `projekte` under the exclusive root `mandanten` (membership hop), with an audit FK to `benutzer`; the
 * grandchild `aufgaben` (audit FK too) makes `projekte` itself a reached candidate root (`[user, mandant]` memberships,
 * `[project, mandant, creator]` projects, `[user, project]` tasks).
 */
function childTableDb(
  members: readonly (readonly [number, number])[],
  projects: readonly (readonly [number, number, number])[],
  tasks: readonly (readonly [number, number])[],
): string {
  return `
    CREATE TABLE benutzer (id INTEGER PRIMARY KEY, anmeldung TEXT NOT NULL);
    CREATE TABLE mandanten (id INTEGER PRIMARY KEY, bezeichnung TEXT);
    CREATE TABLE mitgliedschaften (
      id INTEGER PRIMARY KEY,
      benutzer_id INTEGER NOT NULL REFERENCES benutzer(id),
      mandant_id INTEGER NOT NULL REFERENCES mandanten(id)
    );
    CREATE TABLE projekte (
      id INTEGER PRIMARY KEY,
      mandant_id INTEGER NOT NULL REFERENCES mandanten(id),
      erstellt_von INTEGER NOT NULL REFERENCES benutzer(id)
    );
    CREATE TABLE aufgaben (
      id INTEGER PRIMARY KEY,
      projekt_id INTEGER NOT NULL REFERENCES projekte(id),
      erstellt_von INTEGER NOT NULL REFERENCES benutzer(id)
    );
    INSERT INTO benutzer VALUES (1, 'anna@x.test'), (2, 'bernd@x.test'), (3, 'carla@x.test'), (4, 'dora@x.test'),
      (5, 'emil@x.test');
    INSERT INTO mandanten VALUES (1, 'm-eins'), (2, 'm-zwei'), (3, 'm-drei'), (4, 'm-vier');
    ${members.map(([u, m], i) => `INSERT INTO mitgliedschaften VALUES (${i + 1}, ${u}, ${m});`).join('\n')}
    ${projects.map(([p, m, u]) => `INSERT INTO projekte VALUES (${p}, ${m}, ${u});`).join('\n')}
    ${tasks.map(([u, p], i) => `INSERT INTO aufgaben VALUES (${i + 1}, ${p}, ${u});`).join('\n')}
  `
}
const CHILD_MEMBERS = [
  [1, 1],
  [2, 2],
  [3, 3],
  [4, 4],
] as const
// Main tenants hold two projects each (11, 12 -> m1; 21, 22 -> m2), probe tenants one each (31 -> m3, 41 -> m4).
const CHILD_PROJECTS = [
  [11, 1, 1],
  [12, 1, 1],
  [21, 2, 2],
  [22, 2, 2],
  [31, 3, 3],
  [41, 4, 4],
] as const
const CHILD_PERSONAS = [
  ANNA_A,
  BERND_B,
  persona('carla', 'tenant-c'),
  persona('dora', 'tenant-d'),
] as const

async function walked(schema: string, personas: readonly LabPlantPersona[]) {
  const file = seeded(schema)
  const conn = { engine: 'sqlite', container: 'ctr-app', file: '/srv/app/lab.db' } as const
  const dbPlant = createDbPlant(conn, sqliteEngine(file))
  const graph = await dbPlant.introspect(signal)
  const resolved = await resolveIdentities(dbPlant, graph, personas, signal)
  return resolved.map(o => (o.kind === 'row' ? o.tenantRoots : o.reason))
}

describe('child table under an exclusive tenant root: several child rows fail closed', () => {
  test('main tenants with 2 child rows refuse; probe tenants with 1 resolve their root', async () => {
    const tasks = [
      [1, 11],
      [1, 12],
      [2, 21],
      [2, 22],
      [3, 31],
      [4, 41],
    ] as const
    assert.deepEqual(
      await walked(childTableDb(CHILD_MEMBERS, CHILD_PROJECTS, tasks), CHILD_PERSONAS),
      [
        'identity_shared',
        'identity_shared',
        [
          { table: 'mandanten', pk: '3' },
          { table: 'projekte', pk: '31' },
        ],
        [
          { table: 'mandanten', pk: '4' },
          { table: 'projekte', pk: '41' },
        ],
      ],
    )
  })

  test('FP pin: a consultant holding two exclusive roots stays shared', async () => {
    const members = [...CHILD_MEMBERS, [5, 1], [5, 2]] as const
    const tasks = [
      [1, 11],
      [1, 12],
      [2, 21],
      [2, 22],
      [3, 31],
      [4, 41],
      [5, 11],
      [5, 21],
    ] as const
    const out = await walked(childTableDb(members, CHILD_PROJECTS, tasks), [
      ...CHILD_PERSONAS,
      persona('emil', 'tenant-e'),
    ])
    assert.equal(out[4], 'identity_shared')
  })

  test('FP pin: a child row another tenant also holds fails closed for both holders', async () => {
    // bernd (tenant b, root m2) also works on anna's project 11: anna's child rows collide cross-tenant.
    const tasks = [
      [1, 11],
      [1, 12],
      [2, 11],
      [2, 21],
      [3, 31],
      [4, 41],
    ] as const
    const out = await walked(childTableDb(CHILD_MEMBERS, CHILD_PROJECTS, tasks), CHILD_PERSONAS)
    assert.deepEqual(out.slice(0, 2), ['identity_shared', 'identity_shared'])
    assert.deepEqual(out[2], [
      { table: 'mandanten', pk: '3' },
      { table: 'projekte', pk: '31' },
    ])
  })

  test('FP pin: teams under one shared org stay the exclusive root; a two-team consultant is shared', async () => {
    const schema = `
      CREATE TABLE benutzer (id INTEGER PRIMARY KEY, anmeldung TEXT NOT NULL);
      CREATE TABLE firmen (id INTEGER PRIMARY KEY, bezeichnung TEXT);
      CREATE TABLE teams (id INTEGER PRIMARY KEY, firma_id INTEGER NOT NULL REFERENCES firmen(id));
      CREATE TABLE mitgliedschaften (
        id INTEGER PRIMARY KEY,
        benutzer_id INTEGER NOT NULL REFERENCES benutzer(id),
        team_id INTEGER NOT NULL REFERENCES teams(id)
      );
      INSERT INTO benutzer VALUES (1, 'anna@x.test'), (2, 'bernd@x.test'), (3, 'carla@x.test');
      INSERT INTO firmen VALUES (1, 'f-eins');
      INSERT INTO teams VALUES (1, 1), (2, 1), (3, 1), (4, 1);
      INSERT INTO mitgliedschaften VALUES (1, 1, 1), (2, 2, 2), (3, 3, 3), (4, 3, 4);
    `
    assert.deepEqual(await walked(schema, [ANNA_A, BERND_B, persona('carla', 'tenant-c')]), [
      [{ table: 'teams', pk: '1' }],
      [{ table: 'teams', pk: '2' }],
      'identity_shared',
    ])
  })
})
