/**
 * Typed `identity_shared` sub-reasons of the lab-startup DB plant and seed adoption. Rung 1, hermetic, `$0`, < 5s (real
 * SQLite via node:sqlite behind the SANDBOX-RULE admission). Every shared identity still fails closed (0 rows planted
 * for its holders, 0 adoptions); the refusal now names its cause:
 *   - `credential_row_shared`: a credential principal's row another tenant's persona also resolves to;
 *   - `multi_tenant_root_shared`: an identity row holding two rows of the proven tenant-root table (named);
 *   - `cross_tenant_holder_shared`: one identity row resolved by personas of two tenants.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import {
  CredentialPrincipal,
  credentialCarrierOf,
} from '../src/server/runtime/lab/lab-db-plant-credential-principal.ts'
import {
  type LabPlantPersona,
  runLabDbPlantStartup,
} from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { runLabSeedAdoption } from '../src/server/runtime/lab/lab-db-seed-adoption-run.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { sqliteListing } from './helpers/sqlite-archives.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const DOCKER_LABEL = 'label=com.docker.compose.project=lab'
const CONTAINER_DB_FILE = '/srv/app/lab.db'
const scope = { kind: 'compose_project', project: 'lab', runtime: 'docker' } as const
const root = mkdtempSync(join(tmpdir(), 'kovo-pulse7-shared-'))
after(() => rmSync(root, { recursive: true, force: true }))

const MARKER = 'kovo_tc_0a1b2c3d4e5f60718293a4b5c6d7e8f0'

function runSql(dbFile: string, sql: string): string {
  const db = new DatabaseSync(dbFile)
  try {
    if (!sql.startsWith('SELECT')) {
      db.exec(sql)
      return ''
    }
    return printedRows(db, sql)
  } finally {
    db.close()
  }
}

function lab(dbFile: string): DbPlantExecutor {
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
      const listing = sqliteListing(argv, [CONTAINER_DB_FILE])
      if (listing !== null) return listing
      assert.equal(argv[2], 'sqlite3')
      return runSql(dbFile, argv.at(-1)!)
    },
    readSession: HERMETIC_READS,
  }
}

function db(schema: string): string {
  const file = join(mkdtempSync(join(root, 'db-')), 'lab.sqlite')
  const handle = new DatabaseSync(file)
  handle.exec(`PRAGMA foreign_keys = ON;\n${schema}`)
  handle.close()
  return file
}

function basicPrincipal(user: string): CredentialPrincipal {
  const carrier = credentialCarrierOf({
    authorization: `Basic ${Buffer.from(`${user}:pw`).toString('base64')}`,
  })
  const accepted = CredentialPrincipal.accept(carrier, 200, { kind: 'status', status: 401 })
  if (accepted.kind !== 'accepted') throw new Error(`principal not accepted: ${accepted.kind}`)
  return accepted.principal
}

async function plant(file: string, personas: readonly LabPlantPersona[]) {
  const outcome = await runLabDbPlantStartup({ exec: lab(file), scope, personas, signal })
  if (outcome.kind !== 'planted') throw new Error(`plant skipped: ${outcome.kind}`)
  return { outcome, report: outcome.databases[0]! }
}

async function adopt(file: string, personas: readonly LabPlantPersona[], owner: string) {
  const outcome = await runLabSeedAdoption({
    exec: lab(file),
    scope,
    personas,
    requests: [{ persona: owner, plaintext: MARKER }],
    ownerReadback: { kind: 'undeclared' },
    signal,
  })
  if (outcome.kind !== 'adopted') throw new Error(`adoption skipped: ${outcome.detail}`)
  return outcome.rows
}

/** Accounts keyed by a UNIQUE text login; the owner's note row carries the marker. */
const ACCOUNTS = `
  CREATE TABLE konten (id INTEGER PRIMARY KEY, login TEXT NOT NULL UNIQUE);
  CREATE TABLE notizen (id INTEGER PRIMARY KEY, konto_id INTEGER NOT NULL REFERENCES konten(id), text TEXT);
  INSERT INTO konten VALUES (1, 'anna'), (2, 'bernd');
  INSERT INTO notizen VALUES (11, 1, '${MARKER}');
`

/** Users reach `mandanten` through a membership table; anna is a member of two tenant roots. */
const TWO_ROOTS = `
  CREATE TABLE benutzer (id INTEGER PRIMARY KEY, anmeldung TEXT NOT NULL);
  CREATE TABLE mandanten (id INTEGER PRIMARY KEY, bezeichnung TEXT);
  CREATE TABLE mitgliedschaften (
    id INTEGER PRIMARY KEY,
    benutzer_id INTEGER NOT NULL REFERENCES benutzer(id),
    mandant_id INTEGER NOT NULL REFERENCES mandanten(id)
  );
  CREATE TABLE notizen (id INTEGER PRIMARY KEY, benutzer_id INTEGER NOT NULL REFERENCES benutzer(id), text TEXT);
  INSERT INTO benutzer VALUES (1, 'anna@x.test'), (2, 'bernd@x.test'), (3, 'carla@x.test');
  INSERT INTO mandanten VALUES (1, 'm-eins'), (2, 'm-zwei'), (3, 'm-drei');
  INSERT INTO mitgliedschaften VALUES (1, 1, 1), (2, 1, 2), (3, 2, 2), (4, 3, 3);
  INSERT INTO notizen VALUES (11, 1, '${MARKER}');
`

const person = (handle: string, tenant: string, identities: LabPlantPersona['identities']) => ({
  handle,
  tenant,
  identities,
})

describe('identity_shared names its typed cause and still fails closed', () => {
  test('credential_row_shared: a credential row another tenant resolves refuses both holders', async () => {
    const file = db(ACCOUNTS)
    const personas = [
      person('anna', 'tenant-a', [basicPrincipal('anna')]),
      person('mallory', 'tenant-b', ['anna']),
    ]
    const { outcome, report } = await plant(file, personas)
    const shared = { kind: 'credential_row_shared', table: 'konten' }
    assert.deepEqual(report.identityRefusals, [
      { persona: 'anna', reason: 'identity_shared', shared },
      { persona: 'mallory', reason: 'identity_shared', shared },
    ])
    assert.equal(outcome.plantedRowsByPersona.size, 0)
    const [row, ...more] = await adopt(file, personas, 'anna')
    assert.equal(more.length, 0)
    if (row?.status !== 'refused' || row.reason !== 'owner_identity_unresolved')
      throw new Error(`expected owner_identity_unresolved, got ${JSON.stringify(row)}`)
    assert.equal(row.identityReason, 'identity_shared')
    if (row.identityReason !== 'identity_shared') return
    assert.deepEqual(row.identityShared, shared)
  })

  test('multi_tenant_root_shared: two rows of a proven root table name that table', async () => {
    const file = db(TWO_ROOTS)
    const personas = [
      person('anna', 'tenant-a', ['anna@x.test']),
      person('bernd', 'tenant-b', ['bernd@x.test']),
      person('carla', 'tenant-c', ['carla@x.test']),
    ]
    const { outcome, report } = await plant(file, personas)
    assert.deepEqual(report.identityRefusals, [
      {
        persona: 'anna',
        reason: 'identity_shared',
        shared: { kind: 'multi_tenant_root_shared', rootTable: 'mandanten' },
      },
    ])
    assert.equal(outcome.plantedRowsByPersona.has('anna'), false)
    assert.ok(!report.rows.some(r => r.ownerPersona === 'anna'))
    const [row, ...more] = await adopt(file, personas, 'anna')
    assert.equal(more.length, 0)
    if (row?.status !== 'refused' || row.reason !== 'owner_identity_unresolved')
      throw new Error(`expected owner_identity_unresolved, got ${JSON.stringify(row)}`)
    assert.equal(row.identityReason, 'identity_shared')
    if (row.identityReason !== 'identity_shared') return
    assert.deepEqual(row.identityShared, {
      kind: 'multi_tenant_root_shared',
      rootTable: 'mandanten',
    })
  })

  test('cross_tenant_holder_shared: one identity row held across tenants refuses every holder', async () => {
    const file = db(ACCOUNTS)
    const personas = [person('anna', 'tenant-a', ['anna']), person('mallory', 'tenant-b', ['anna'])]
    const { outcome, report } = await plant(file, personas)
    const shared = { kind: 'cross_tenant_holder_shared', table: 'konten' }
    assert.deepEqual(report.identityRefusals, [
      { persona: 'anna', reason: 'identity_shared', shared },
      { persona: 'mallory', reason: 'identity_shared', shared },
    ])
    assert.equal(outcome.plantedRowsByPersona.size, 0)
    assert.equal(report.rows.length, 0)
    const rows = await adopt(file, personas, 'anna')
    assert.deepEqual(
      rows.map(r => r.status),
      ['refused'],
    )
  })

  test('clean twin: distinct tenants on distinct rows plant and adopt with no identity refusal', async () => {
    const file = db(ACCOUNTS)
    const personas = [
      person('anna', 'tenant-a', [basicPrincipal('anna')]),
      person('bernd', 'tenant-b', ['bernd']),
    ]
    const { report } = await plant(file, personas)
    assert.deepEqual(report.identityRefusals, [])
    const rows = await adopt(file, personas, 'anna')
    assert.deepEqual(
      rows.map(r => (r.status === 'adopted' ? `${r.table}:${r.pk}` : r.reason)),
      ['notizen:11'],
    )
  })
})
