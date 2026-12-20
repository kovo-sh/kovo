/**
 * Declared-FK-parent and catalog-key identity disambiguation (`lab-db-plant-identity.ts` `disambiguate`). Rung 1,
 * hermetic, `$0`, < 5s (real SQLite via node:sqlite behind the SANDBOX-RULE admission).
 *
 * A persona value naming one row in each of >= 2 tables settles to ONE row only from the catalog and the rows' cells:
 *   - TP 1: the declared FK parent every other named row reaches through its own NOT NULL UNIQUE (1:1) FK cell
 *     (`kunden` <- `adressen`), the other named rows settling as its 1:1 `facets`;
 *   - TP 2: the one named row matched on a single-column UNIQUE text column (`personen.mail` vs an `rechnungen` copy);
 * and fails closed (`identity_ambiguous`, 0 FP) on two rows of one table, two UNIQUE matches, two non-key matches, an
 * FK cell naming another parent row, a non-UNIQUE (shared, multi-row) FK, and any row another persona's value also names. Seed adoption over the settled
 * identity keeps `owner_fk_foreign` / `owner_fk_unproven` (unresolved outsider) intact and surfaces the identity
 * refusal reason beside `owner_identity_unresolved`. Table names are deliberately non-English: no name is ever read.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import { createDbPlant, type DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import {
  CredentialPrincipal,
  credentialCarrierOf,
} from '../src/server/runtime/lab/lab-db-plant-credential-principal.ts'
import { resolveIdentities } from '../src/server/runtime/lab/lab-db-plant-identity.ts'
import type { LabPlantPersona } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { runLabSeedAdoption } from '../src/server/runtime/lab/lab-db-seed-adoption-run.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const DOCKER_LABEL = 'label=com.docker.compose.project=lab'
const CONTAINER_DB_FILE = '/srv/app/lab.db'
const root = mkdtempSync(join(tmpdir(), 'kovo-db-identity-disambig-'))
after(() => rmSync(root, { recursive: true, force: true }))

function sqliteEngine(dbFile: string): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      if (argv[0] === 'ps') return argv.at(-1) === DOCKER_LABEL ? 'ctr-app\n' : ''
      if (argv[0] === 'inspect')
        return JSON.stringify([
          '/lab-app-1',
          [`DATABASE_URL=sqlite://${CONTAINER_DB_FILE}`],
          '/srv',
        ])
      if (argv[2] === 'find') return `${CONTAINER_DB_FILE}\n`
      assert.equal(argv[2], 'sqlite3')
      const db = new DatabaseSync(dbFile)
      try {
        const sql = argv.at(-1)!
        if (!sql.startsWith('SELECT')) {
          db.exec(sql)
          return ''
        }
        return String(Object.values(db.prepare(sql).get() ?? {})[0] ?? '')
      } finally {
        db.close()
      }
    },
  }
}

function seeded(schema: string): string {
  const file = join(mkdtempSync(join(root, 'db-')), 'lab.sqlite')
  const db = new DatabaseSync(file)
  db.exec(`PRAGMA foreign_keys = ON;\n${schema}`)
  db.close()
  return file
}

const persona = (name: string, ...extra: string[]): LabPlantPersona => ({
  handle: name,
  tenant: `tenant-${name}`,
  identities: [`${name}@x.test`, ...extra],
})
const ANNA = persona('anna')
const BERND = persona('bernd')

async function resolvedOf(schema: string, personas: readonly LabPlantPersona[]) {
  const file = seeded(schema)
  const conn = { engine: 'sqlite', container: 'ctr-app', file: CONTAINER_DB_FILE } as const
  const plant = createDbPlant(conn, sqliteEngine(file))
  const graph = await plant.introspect(signal)
  return resolveIdentities(plant, graph, personas, signal)
}

/** Each persona's identity row (`table:pk`) or refusal reason. */
async function identitiesOf(schema: string, personas: readonly LabPlantPersona[] = [ANNA, BERND]) {
  const resolved = await resolvedOf(schema, personas)
  return resolved.map(o => (o.kind === 'row' ? `${o.row.table}:${o.row.pk}` : o.reason))
}

/** Each persona's 1:1 facets (`table:pk`), or its refusal reason. */
async function facetsOf(schema: string, personas: readonly LabPlantPersona[] = [ANNA, BERND]) {
  const resolved = await resolvedOf(schema, personas)
  return resolved.map(o => (o.kind === 'row' ? o.facets.map(f => `${f.table}:${f.pk}`) : o.reason))
}

/**
 * `kunden` <- `adressen.kunde_id` (both FK-referenced, so both are principal tables), each `adressen` row carrying a
 * denormalized copy of its customer's mail; `extra` appends rows. `fkKey` qualifies both FK columns (`UNIQUE`: a 1:1
 * companion; `''`: a shared, multi-row FK).
 */
const fkSchema = (extra = '', fkKey = 'UNIQUE') => `
  CREATE TABLE kunden (id INTEGER PRIMARY KEY, mail TEXT NOT NULL, zweit TEXT);
  CREATE TABLE adressen (
    id INTEGER PRIMARY KEY, kunde_id INTEGER NOT NULL ${fkKey} REFERENCES kunden(id), mail TEXT NOT NULL, notiz TEXT
  );
  CREATE TABLE auftraege (
    id INTEGER PRIMARY KEY, adresse_id INTEGER NOT NULL ${fkKey} REFERENCES adressen(id), inhalt TEXT
  );
  INSERT INTO kunden VALUES (11, 'anna@x.test', NULL), (12, 'bernd@x.test', NULL);
  INSERT INTO adressen VALUES (21, 11, 'anna@x.test', NULL), (22, 12, 'bernd@x.test', NULL);
  ${extra}
`

/** `personen.mail` is UNIQUE; `rechnungen.empfang` is a plain copy; no FK between the two (each has an FK child). */
const uniqueSchema = (rechnungenMail: string, extra = '') => `
  CREATE TABLE personen (id INTEGER PRIMARY KEY, mail TEXT NOT NULL UNIQUE);
  CREATE TABLE rechnungen (id INTEGER PRIMARY KEY, empfang TEXT NOT NULL ${rechnungenMail});
  CREATE TABLE beitraege (id INTEGER PRIMARY KEY, person_id INTEGER NOT NULL REFERENCES personen(id), text TEXT);
  CREATE TABLE posten (id INTEGER PRIMARY KEY, rechnung_id INTEGER NOT NULL REFERENCES rechnungen(id), text TEXT);
  INSERT INTO personen VALUES (31, 'anna@x.test'), (32, 'bernd@x.test');
  INSERT INTO rechnungen VALUES (41, 'anna@x.test'), (42, 'bernd@x.test');
  ${extra}
`

describe('identity disambiguation: true positives', () => {
  test('TP 1: the declared FK parent dominates its 1:1 UNIQUE FK child holding the same mail', async () => {
    assert.deepEqual(await identitiesOf(fkSchema()), ['kunden:11', 'kunden:12'])
  })

  test('F5: the 1:1 UNIQUE FK child a single value settled is emitted as the identity facet', async () => {
    assert.deepEqual(await facetsOf(fkSchema()), [['adressen:21'], ['adressen:22']])
  })

  test('F5: a grandchild on a 1:1 chain is a facet too; a key-narrowed copy is never one', async () => {
    // `posten` references `auftraege`, so `auftraege` is a principal table the exact stage reads.
    const chain = fkSchema(`INSERT INTO auftraege VALUES (51, 21, 'anna@x.test');`).replace(
      'CREATE TABLE auftraege',
      'CREATE TABLE posten (id INTEGER PRIMARY KEY, auftrag_id INTEGER REFERENCES auftraege(id));\nCREATE TABLE auftraege',
    )
    assert.deepEqual(await facetsOf(chain), [['adressen:21', 'auftraege:51'], ['adressen:22']])
    assert.deepEqual(await facetsOf(uniqueSchema('')), [[], []])
  })

  test('TP 1 (2 hops): a grandchild reaching the parent through a named child settles to the parent', async () => {
    const schema = fkSchema(`INSERT INTO auftraege VALUES (51, 21, 'anna@x.test');`).replace(
      'CREATE TABLE auftraege',
      'CREATE TABLE posten (id INTEGER PRIMARY KEY, auftrag_id INTEGER REFERENCES auftraege(id));\nCREATE TABLE auftraege',
    )
    assert.deepEqual(await identitiesOf(schema), ['kunden:11', 'kunden:12'])
  })

  test('TP 2: the single-column UNIQUE match outranks a non-key copy (no FK between them)', async () => {
    assert.deepEqual(await identitiesOf(uniqueSchema('')), ['personen:31', 'personen:32'])
  })
})

/**
 * `konten` (FK-referenced principal) with genuine 1:1 companions no persona value names: `profile.konto_id` (NOT NULL
 * UNIQUE FK) and `erweiterung.konto_id` (the FK column is the sole primary key); `beitraege` (shared, non-UNIQUE FK) and
 * `optional` (nullable UNIQUE FK) are never facets.
 */
const companionSchema = `
  CREATE TABLE konten (id INTEGER PRIMARY KEY, mail TEXT NOT NULL UNIQUE, login TEXT NOT NULL UNIQUE);
  CREATE TABLE profile (id INTEGER PRIMARY KEY, konto_id INTEGER NOT NULL UNIQUE REFERENCES konten(id), bio TEXT);
  CREATE TABLE erweiterung (konto_id INTEGER PRIMARY KEY REFERENCES konten(id), x TEXT);
  CREATE TABLE beitraege (id INTEGER PRIMARY KEY, konto_id INTEGER NOT NULL REFERENCES konten(id), text TEXT);
  CREATE TABLE optional (id INTEGER PRIMARY KEY, konto_id INTEGER UNIQUE REFERENCES konten(id));
  INSERT INTO konten VALUES (11, 'anna@x.test', 'anna'), (12, 'bernd@x.test', 'bernd');
  INSERT INTO profile VALUES (71, 11, NULL), (72, 12, NULL);
  INSERT INTO erweiterung VALUES (11, 'e');
  INSERT INTO beitraege VALUES (81, 11, 'x'), (82, 11, 'y'), (83, 12, 'z');
  INSERT INTO optional VALUES (91, 11);
`

/** A wire-accepted RFC 7617 `Basic` principal (`user`), as the whoami readback admits it. */
function basicPrincipal(user: string): CredentialPrincipal {
  const carrier = credentialCarrierOf({
    authorization: `Basic ${Buffer.from(`${user}:pw`).toString('base64')}`,
  })
  const accepted = CredentialPrincipal.accept(carrier, 200, { kind: 'status', status: 401 })
  if (accepted.kind !== 'accepted') throw new Error(`principal not accepted: ${accepted.kind}`)
  return accepted.principal
}

const sortedFacets = async (schema: string, personas: readonly LabPlantPersona[]) =>
  (await facetsOf(schema, personas)).map(f => (Array.isArray(f) ? [...f].sort() : f))

describe('F5: genuine 1:1 UNIQUE FK companions become facets on every resolution path', () => {
  test('single value: the UNIQUE / sole-key FK children are facets; shared and nullable FKs never are', async () => {
    assert.deepEqual(await identitiesOf(companionSchema), ['konten:11', 'konten:12'])
    assert.deepEqual(await sortedFacets(companionSchema, [ANNA, BERND]), [
      ['erweiterung:11', 'profile:71'],
      ['profile:72'],
    ])
  })

  test('intersection: the ONE row every ambiguous value names gains its 1:1 companion', async () => {
    const schema = `
      CREATE TABLE admins (id INTEGER PRIMARY KEY, mail TEXT NOT NULL, kurz TEXT);
      CREATE TABLE kunden (id INTEGER PRIMARY KEY, mail TEXT NOT NULL, kurz TEXT);
      CREATE TABLE a_log (id INTEGER PRIMARY KEY, admin_id INTEGER REFERENCES admins(id));
      CREATE TABLE k_profil (id INTEGER PRIMARY KEY, kunde_id INTEGER NOT NULL UNIQUE REFERENCES kunden(id));
      CREATE TABLE k_notiz (id INTEGER PRIMARY KEY, kunde_id INTEGER NOT NULL REFERENCES kunden(id));
      INSERT INTO admins VALUES (1, 'anna@x.test', 'andere'), (3, 'zzz', 'a-2');
      INSERT INTO kunden VALUES (2, 'anna@x.test', 'a-2'), (4, 'bernd@x.test', NULL);
      INSERT INTO k_profil VALUES (5, 2), (6, 4);
      INSERT INTO k_notiz VALUES (7, 2);
    `
    const anna = persona('anna', 'a-2')
    assert.deepEqual(await identitiesOf(schema, [anna, BERND]), ['kunden:2', 'kunden:4'])
    assert.deepEqual(await facetsOf(schema, [anna, BERND]), [['k_profil:5'], ['k_profil:6']])
  })

  test('credential principal: the catalog-key row it names gains its 1:1 companions', async () => {
    const anna: LabPlantPersona = {
      handle: 'anna',
      tenant: 'tenant-anna',
      identities: [basicPrincipal('anna')],
    }
    assert.deepEqual(await identitiesOf(companionSchema, [anna, BERND]), ['konten:11', 'konten:12'])
    assert.deepEqual(await sortedFacets(companionSchema, [anna, BERND]), [
      ['erweiterung:11', 'profile:71'],
      ['profile:72'],
    ])
  })

  test('no 1:1 edge (only shared / nullable FK children): facets stay empty', async () => {
    const schema = companionSchema
      .replace(
        'konto_id INTEGER NOT NULL UNIQUE REFERENCES',
        'konto_id INTEGER NOT NULL REFERENCES',
      )
      .replace(
        'CREATE TABLE erweiterung (konto_id INTEGER PRIMARY KEY',
        'CREATE TABLE erweiterung (konto_id INTEGER',
      )
    assert.deepEqual(await facetsOf(schema), [[], []])
  })
})

describe('identity disambiguation: negative controls (identity_ambiguous)', () => {
  test('(a) two rows of ONE table naming the value never settle', async () => {
    const schema = fkSchema(`INSERT INTO kunden VALUES (13, 'anna@x.test', NULL);`)
    assert.deepEqual(await identitiesOf(schema), ['identity_ambiguous', 'kunden:12'])
  })

  test('(b) two tables both matching on a single-column UNIQUE column never settle', async () => {
    assert.deepEqual(await identitiesOf(uniqueSchema('UNIQUE')), [
      'identity_ambiguous',
      'identity_ambiguous',
    ])
  })

  test('(c) two unrelated tables matching on non-key columns never settle', async () => {
    const schema = uniqueSchema('').replace('mail TEXT NOT NULL UNIQUE', 'mail TEXT NOT NULL')
    assert.deepEqual(await identitiesOf(schema), ['identity_ambiguous', 'identity_ambiguous'])
  })

  test('(c2) an FK cell naming ANOTHER parent row is no dominance edge (values, not the schema alone)', async () => {
    const schema = fkSchema()
      .replace("(21, 11, 'anna@x.test'", "(21, 12, 'anna@x.test'")
      .replace("(22, 12, 'bernd@x.test'", "(22, 11, 'bernd@x.test'")
    assert.deepEqual(await identitiesOf(schema), ['identity_ambiguous', 'identity_ambiguous'])
  })

  test('(P1) a non-UNIQUE (shared, multi-row) FK is never a dominance edge', async () => {
    assert.deepEqual(await identitiesOf(fkSchema('', '')), [
      'identity_ambiguous',
      'identity_ambiguous',
    ])
    // A second child under anna's parent: the shared parent never silently becomes one persona's identity.
    const shared = fkSchema(`INSERT INTO adressen VALUES (23, 11, 'other@x.test', NULL);`, '')
    assert.deepEqual(await identitiesOf(shared), ['identity_ambiguous', 'identity_ambiguous'])
  })

  test('(P1) a nullable UNIQUE FK column is never a dominance edge', async () => {
    const nullable = fkSchema().replace(
      'kunde_id INTEGER NOT NULL UNIQUE',
      'kunde_id INTEGER UNIQUE',
    )
    assert.deepEqual(await identitiesOf(nullable), ['identity_ambiguous', 'identity_ambiguous'])
  })

  test('(d) an outsider value naming the dominant parent or its FK child vetoes the settlement', async () => {
    const onChild = fkSchema().replace(
      "(21, 11, 'anna@x.test', NULL)",
      "(21, 11, 'anna@x.test', 'b-2')",
    )
    const onParent = fkSchema().replace("(11, 'anna@x.test', NULL)", "(11, 'anna@x.test', 'b-2')")
    const outsider = persona('bernd', 'b-2')
    const [annaChild] = await identitiesOf(onChild, [ANNA, outsider])
    const [annaParent] = await identitiesOf(onParent, [ANNA, outsider])
    assert.equal(annaChild, 'identity_ambiguous')
    assert.equal(annaParent, 'identity_ambiguous')
  })
})

const MARK = {
  own: 'kovo_tc_0a1b2c3d4e5f60718293a4b5c6d7e8f9',
  foreign: 'kovo_tc_1b2c3d4e5f60718293a4b5c6d7e8f90a',
  staff: 'kovo_tc_2c3d4e5f60718293a4b5c6d7e8f90a1b',
} as const

/** `fkSchema` plus customer notes: anna's own, bernd's, and an unattributed staff customer's (row 19). */
const adoptSchema = fkSchema(`
  INSERT INTO kunden VALUES (19, 'staff@x.test', NULL);
  CREATE TABLE notizen (id INTEGER PRIMARY KEY, kunde_id INTEGER NOT NULL REFERENCES kunden(id), text TEXT);
  INSERT INTO notizen VALUES (61, 11, '${MARK.own}'), (62, 12, '${MARK.foreign}'), (63, 19, '${MARK.staff}');
`)

async function adopt(schema: string, personas: readonly LabPlantPersona[]) {
  const outcome = await runLabSeedAdoption({
    exec: sqliteEngine(seeded(schema)),
    scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
    personas,
    requests: Object.values(MARK).map(plaintext => ({ persona: 'anna', plaintext })),
    ownerReadback: { kind: 'undeclared' },
    signal,
  })
  assert.equal(outcome.kind, 'adopted')
  if (outcome.kind !== 'adopted') throw new Error('unreachable')
  assert.deepEqual(outcome.unreachable, [])
  return outcome.rows.map(r => (r.status === 'adopted' ? `adopted:${r.table}:${r.pk}` : r))
}

describe('seed adoption over an FK-dominance identity', () => {
  test('(e) own row adopts; a row under the other persona refuses owner_fk_foreign', async () => {
    const rows = await adopt(adoptSchema, [ANNA, BERND])
    assert.equal(rows[0], 'adopted:notizen:61')
    assert.deepEqual(rows[1], {
      persona: 'anna',
      status: 'refused',
      reason: 'owner_fk_foreign',
      table: 'notizen',
    })
  })

  test('(f) an unresolved outsider keeps the principal-parent row owner_fk_unproven', async () => {
    const rows = await adopt(adoptSchema, [ANNA, BERND, persona('carla')])
    assert.equal(rows[0], 'adopted:notizen:61')
    assert.deepEqual(rows[2], {
      persona: 'anna',
      status: 'refused',
      reason: 'owner_fk_unproven',
      unprovenReason: 'U2',
      blockedBy: { unresolvedOutsiders: ['carla'], tables: ['kunden'] },
      table: 'notizen',
    })
  })

  test('an ambiguous owner identity surfaces its reason beside owner_identity_unresolved', async () => {
    const schema = adoptSchema.replace(
      "(21, 11, 'anna@x.test', NULL)",
      "(21, 11, 'anna@x.test', 'b-2')",
    )
    const rows = await adopt(schema, [ANNA, persona('bernd', 'b-2')])
    assert.deepEqual(rows[0], {
      persona: 'anna',
      status: 'refused',
      reason: 'owner_identity_unresolved',
      identityReason: 'identity_ambiguous',
      table: 'notizen',
    })
  })
})
