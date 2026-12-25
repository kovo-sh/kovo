/**
 * Gen10 W0 sidecar isolation for seed adoption (`partitionReachableDatabases`, `runLabSeedAdoption`).
 * Rung 1, hermetic, `$0`, < 5s, real process (`scripts/kovo-db-plant.mts`, PATH `docker` shim -> `node:sqlite`).
 *
 * The lab has a healthy primary DB container and a sidecar container whose DB file is discovered but whose engine CLI
 * fails (introspection error: an unreachable sidecar). Paired cases:
 *   - FP-2 (pmr-66ef74f9e38d): a marker held in exactly one owner-anchored primary row still refuses
 *     `database_unverified` while the sidecar is unchecked: the unread sidecar may hold the same marker in another
 *     (possibly foreign) row, so cross-database uniqueness is unproven; the sidecar is reported as a warning.
 *   - Trap-1: zero reachable databases still refuses `database_unverified` (exit 1).
 *   - Trap-1b: a marker no reachable DB holds is never proven absent while the sidecar is unchecked.
 *   - Trap-2: a marker on two rows of conflicting owners, or on a foreign owner's row, still refuses.
 *   - Trap-3 (c60-b7bbdce049): a same-tenant witness persona whose identity resolution is refused is an unresolved
 *     party (rule 4 unprovable), never skipped: a message to its possible user row (one that even reaches the owner
 *     through its own `invited_by` FK) refuses `owner_fk_unproven`; the owner's self-only row still adopts.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import { loadPersonaBundleFile } from '../src/server/runtime/lab/persona-bundle.ts'
import { partitionReachableDatabases } from '../src/server/runtime/lab/lab-db-seed-adoption.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { runSqliteAuto } from './helpers/db-plant-adopt-sqlite-harness.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4317'
const CONTAINER_DB_FILE = '/srv/app/data/app.db'
const ALICE_MARKER = 'kovo_tc_3b9e1d7c5a2f4e6d8c0a1b3d5f7e9c4b'
const SHARED_MARKER = 'kovo_tc_9a8b7c6d5e4f30211203f4e5d6c7b8a9'
const BOB_MARKER = 'kovo_tc_0f1e2d3c4b5a69788796a5b4c3d2e1f0'
const ABSENT_MARKER = 'kovo_tc_55aa55aa55aa55aa55aa55aa55aa55aa'

const root = mkdtempSync(join(tmpdir(), 'kovo-gen10-sidecar-'))
after(() => rmSync(root, { recursive: true, force: true }))

function seedLabDb(file: string): void {
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(255) NOT NULL UNIQUE);
    CREATE TABLE notes (
      id INTEGER PRIMARY KEY, title TEXT NOT NULL, body TEXT NOT NULL,
      user_id INTEGER NOT NULL REFERENCES users(id)
    );
    INSERT INTO users VALUES (5101, 'alice@lab.test'), (5102, 'bob@lab.test');
    INSERT INTO notes VALUES (7301, '${ALICE_MARKER}', '${ALICE_MARKER}', 5101);
    INSERT INTO notes VALUES (7302, '${SHARED_MARKER}', 'a', 5101), (7303, '${SHARED_MARKER}', 'b', 5102);
    INSERT INTO notes VALUES (7304, '${BOB_MARKER}', 'c', 5102);
  `)
  db.close()
}

const bundleEntry = (handle: 'alice' | 'bob') => ({
  handle,
  roleLabel: 'member',
  tenantRef: `tenant-${handle}`,
  authKind: 'login',
  originAllowlist: [ORIGIN],
  secret: `pw-${handle}-7c1a9e42`,
  loginConfig: { adapter: 'json', email: `${handle}@lab.test`, loginUrl: `${ORIGIN}/login` },
})

/** PATH `docker` shim: `ctr-sidecar` exposes a DB file whose engine CLI fails (introspection error). */
function installDockerShim(dir: string, dbFile: string, containers: readonly string[]): void {
  const shim = join(dir, 'docker')
  writeFileSync(
    shim,
    `#!/usr/bin/env node
const { DatabaseSync } = require('node:sqlite')
const argv = process.argv.slice(2)
if (argv[0] === 'ps') { process.stdout.write(${JSON.stringify(containers.join('\n') + '\n')}); process.exit(0) }
if (argv[0] === 'inspect') {
  process.stdout.write(JSON.stringify(['/lab-app-1', ['DATABASE_URL=sqlite://${CONTAINER_DB_FILE}'], '/srv/app']))
  process.exit(0)
}
if (argv[0] === 'exec' && argv[2] === 'find') { process.stdout.write(${JSON.stringify(CONTAINER_DB_FILE)} + '\\n'); process.exit(0) }
if (argv[0] === 'exec' && argv[1] === 'ctr-sidecar') { process.stderr.write('sidecar engine CLI crashed\\n'); process.exit(9) }
if (argv[0] !== 'exec' || argv[2] !== 'sqlite3' || argv.at(-2) !== ${JSON.stringify(CONTAINER_DB_FILE)}) process.exit(7)
const db = new DatabaseSync(${JSON.stringify(dbFile)})
const sql = argv.at(-1)
if (sql.startsWith('SELECT')) for (const row of db.prepare(sql).all()) console.log(Object.values(row)[0] ?? '')
else db.exec(sql)
db.close()
`,
  )
  chmodSync(shim, 0o755)
}

async function runAdopt(t: TestContext, containers: readonly string[], plaintext: string) {
  const dir = mkdtempSync(join(root, 'cli-'))
  const dbFile = join(dir, 'lab.sqlite')
  seedLabDb(dbFile)
  installDockerShim(dir, dbFile, containers)
  const input = join(dir, 'personas.json')
  const bundle = { version: 1, personas: [bundleEntry('alice'), bundleEntry('bob')] }
  writeFileSync(input, JSON.stringify(bundle), { mode: 0o600 })
  chmodSync(input, 0o600)
  const adopt = join(dir, 'adopt.json')
  writeFileSync(adopt, JSON.stringify({ markers: [{ persona: 'alice', plaintext }] }))
  const out = join(dir, 'personas.out.json')
  const args = ['--auto', '--personas', input, '--write-personas', out, '--adopt-markers', adopt]
  const res = await spawnAsync(
    t,
    process.execPath,
    ['scripts/kovo-db-plant.mts', ...args, '--compose-project', 'lab', '--json'],
    {
      cwd: process.cwd(),
      env: {
        ...process.env,
        NODE_TEST_CONTEXT: '',
        KOVO_ALLOW_LOCAL_LAB: '1',
        PATH: `${dir}${delimiter}${process.env.PATH ?? ''}`,
        DOCKER_HOST: `unix://${join(dir, 'docker.sock')}`,
      },
      signal: t.signal,
    },
  )
  const report = JSON.parse(res.stdout.trim()) as { adoption: Record<string, unknown> }
  return { res, report, entries: loadPersonaBundleFile(out) }
}

const aliceHolds = (entries: ReturnType<typeof loadPersonaBundleFile>, marker: string): boolean => {
  const alice = entries.find(e => e.handle === 'alice')!
  return (
    alice.canaryMarkers.includes(marker) ||
    (alice.plantedRows ?? []).some(r => r.plaintext === marker)
  )
}

/** The sidecar is isolated at introspection (`partitionReachableDatabases`): its warning names the DB it skipped. */
const namesSidecar = (report: { adoption: Record<string, unknown> }): boolean =>
  (report.adoption['unreachable'] as string[]).some(u =>
    u.startsWith(`sqlite@ctr-sidecar:${CONTAINER_DB_FILE}: `),
  )

describe('partitionReachableDatabases isolates only the unreachable candidates', () => {
  test('keeps order, skips each unreachable id with its reason', () => {
    const dbs = [{ id: 'primary' }, { id: 'sidecar' }, { id: 'replica' }]
    const out = partitionReachableDatabases(dbs, new Map([['sidecar', 'engine CLI crashed']]))
    assert.deepEqual(
      out.reachable.map(d => d.id),
      ['primary', 'replica'],
    )
    assert.deepEqual(out.skipped, [{ databaseId: 'sidecar', reason: 'engine CLI crashed' }])
  })

  test('every candidate unreachable leaves zero reachable', () => {
    const out = partitionReachableDatabases([{ id: 'a' }], new Map([['a', 'down']]))
    assert.deepEqual(out.reachable, [])
    assert.equal(out.skipped.length, 1)
  })
})

describe('seed adoption isolates an unreachable sidecar DB (real process)', () => {
  test('FP-2: a unique primary owner row never adopts while the sidecar is unchecked (exit 1)', async t => {
    const { res, report, entries } = await runAdopt(t, ['ctr-app', 'ctr-sidecar'], ALICE_MARKER)
    assert.equal(res.status, 1, res.stdout + res.stderr)
    assert.equal(report.adoption['rowsAdopted'], 0, res.stdout)
    assert.deepEqual(report.adoption['refusalsByReason'], { database_unverified: 1 }, res.stdout)
    assert.ok(namesSidecar(report), res.stdout)
    assert.ok(!aliceHolds(entries, ALICE_MARKER))
    assert.ok(!res.stdout.includes(ALICE_MARKER), 'the report never echoes a marker')
  })

  test('TP-2: without the sidecar the same primary owner row adopts (exit 0)', async t => {
    const { res, report, entries } = await runAdopt(t, ['ctr-app'], ALICE_MARKER)
    assert.equal(res.status, 0, res.stdout + res.stderr)
    assert.equal(report.adoption['rowsAdopted'], 1, res.stdout)
    const [row] = report.adoption['rows'] as { status: string; table: string; markerCol: string }[]
    assert.deepEqual(
      { status: row!.status, table: row!.table, markerCol: row!.markerCol },
      { status: 'adopted', table: 'notes', markerCol: 'body' },
    )
    assert.ok(aliceHolds(entries, ALICE_MARKER))
  })

  test('Trap-1: zero reachable databases refuses database_unverified (exit 1)', async t => {
    const { res, report, entries } = await runAdopt(t, ['ctr-sidecar'], ALICE_MARKER)
    assert.equal(res.status, 1, res.stdout + res.stderr)
    assert.deepEqual(report.adoption['refusalsByReason'], { database_unverified: 1 }, res.stdout)
    assert.ok(namesSidecar(report), res.stdout)
    assert.ok(!aliceHolds(entries, ALICE_MARKER))
  })

  test('Trap-1b: a marker absent from every reachable DB is never proven absent', async t => {
    const { res, report, entries } = await runAdopt(t, ['ctr-app', 'ctr-sidecar'], ABSENT_MARKER)
    assert.equal(res.status, 1, res.stdout + res.stderr)
    assert.deepEqual(report.adoption['refusalsByReason'], { database_unverified: 1 }, res.stdout)
    assert.ok(!aliceHolds(entries, ABSENT_MARKER))
  })

  test('Trap-2: rows of two conflicting owners stay row_ambiguous (exit 1)', async t => {
    const { res, report, entries } = await runAdopt(t, ['ctr-app', 'ctr-sidecar'], SHARED_MARKER)
    assert.equal(res.status, 1, res.stdout + res.stderr)
    assert.deepEqual(report.adoption['refusalsByReason'], { row_ambiguous: 1 }, res.stdout)
    assert.ok(!aliceHolds(entries, SHARED_MARKER))
  })

  test("Trap-2b: another owner's row refuses owner_fk_foreign (exit 1)", async t => {
    const { res, report, entries } = await runAdopt(t, ['ctr-app', 'ctr-sidecar'], BOB_MARKER)
    assert.equal(res.status, 1, res.stdout + res.stderr)
    assert.deepEqual(report.adoption['refusalsByReason'], { owner_fk_foreign: 1 }, res.stdout)
    assert.ok(!aliceHolds(entries, BOB_MARKER))
  })
})

describe('seed adoption never skips a same-tenant witness whose identity is refused (real process)', () => {
  const TO_WITNESS = 'kovo_tc_1d2c3b4a5f6e7d8c9b0a1f2e3d4c5b6a'
  const TO_SELF = 'kovo_tc_6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d'
  // bob shares alice's tenant but no users row holds bob's login email: his identity is refused (unresolved).
  const SEED_SQL = `
    CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(255) NOT NULL UNIQUE,
      invited_by INTEGER REFERENCES users(id));
    CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT NOT NULL,
      sender_id INTEGER NOT NULL REFERENCES users(id), recipient_id INTEGER NOT NULL REFERENCES users(id));
    INSERT INTO users VALUES (5101, 'alice@lab.test', NULL), (5102, 'bob.alt@lab.test', 5101);
    INSERT INTO messages VALUES (801, '${TO_WITNESS}', 5101, 5102), (802, '${TO_SELF}', 5101, 5101);
  `

  test('Trap-3: a row shared with the unresolved witness refuses owner_fk_unproven', async t => {
    const { res, report, entries } = await runSqliteAuto(t, root, SEED_SQL, {
      markers: [TO_WITNESS, TO_SELF].map(plaintext => ({ persona: 'alice', plaintext })),
      adoptBundle: false,
      handles: ['alice', 'bob'],
      tenants: { alice: 'tenant-shared', bob: 'tenant-shared' },
    })
    assert.deepEqual(report.adoption['refusalsByReason'], { owner_fk_unproven: 1 }, res.stdout)
    const rows = report.adoption['rows'] as Record<string, unknown>[]
    assert.deepEqual(
      rows.find(r => r['status'] === 'refused'),
      {
        persona: 'alice',
        status: 'refused',
        reason: 'owner_fk_unproven',
        unprovenReason: 'U2',
        blockedBy: { unresolvedOutsiders: ['bob'], tables: ['users'] },
        table: 'messages',
      },
    )
    assert.ok(!aliceHolds(entries, TO_WITNESS), 'a row shared with the witness is never adopted')
    assert.ok(aliceHolds(entries, TO_SELF), "the owner's self-only row still adopts")
  })
})
