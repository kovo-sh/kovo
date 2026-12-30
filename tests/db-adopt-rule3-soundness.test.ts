/**
 * Seed adoption rule 3 (direct owner FK) is sound only when every OTHER direct principal parent is owner-anchored.
 * Rung 1, hermetic, `$0`, < 5s (real SQLite via node:sqlite behind the SANDBOX-RULE admission, in-process
 * `runLabSeedAdoption`).
 *
 * Clean twins: each `loans` / `tasks` marker row below differs from its adopted twin ONLY in one non-owner `users`
 * parent (a principal table: it holds alice's and bob's identity rows). Before this pin, a direct owner FK
 * (`owner_id -> alice`) adopted the row as alice's exclusive object even when the row also sat under a user of bob's
 * tenant (bob may legitimately read it: a false positive) or under a user no owner anchor reaches:
 *   - `sharedForeignTenant`: creator is a user of bob's org (bob's proven tenant root) -> `owner_fk_foreign`;
 *   - `sharedUnanchored`: creator is a user of an org no persona owns -> `owner_fk_unproven` `U7`;
 *   - `walkSharedUnanchored`: no direct owner FK (rule 5: the project walks to alice's org), but the assignee is that
 *     unanchored user -> `U7` all the same (the walk branch reaching alice never outvotes the shared parent);
 *   - `ownTenantStaff` / `walkOwnTenantStaff`: the twin parent is a user of alice's own org -> adopted;
 *   - `ownerOnly`: every principal parent is alice's own identity row -> adopted with both owner FK edges.
 * Identities resolve only from exact attested values: a persona whose only value is its handle (the deleted
 * handle-text fallback once matched `alice` to `alice@lab.test`) refuses `owner_identity_unresolved`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import type { LabPlantPersona } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import type { LabSeedAdoptionRow } from '../src/server/runtime/lab/lab-db-seed-adoption.ts'
import { runLabSeedAdoption } from '../src/server/runtime/lab/lab-db-seed-adoption-run.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { sqliteListing } from './helpers/sqlite-archives.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const DOCKER_LABEL = 'label=com.docker.compose.project=lab'
const CONTAINER_DB_FILE = '/srv/app/lab.db'
const root = mkdtempSync(join(tmpdir(), 'kovo-db-adopt-rule3-'))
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
      const listing = sqliteListing(argv, [CONTAINER_DB_FILE])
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

const persona = (name: string): LabPlantPersona => ({
  handle: name,
  tenant: `tenant-${name}`,
  identities: [`${name}@lab.test`],
})
const [ALICE, BOB] = [persona('alice'), persona('bob')]

const M = {
  sharedForeignTenant: 'kovo_tc_a1b2c3d4e5f60718293a4b5c6d7e8f90',
  sharedUnanchored: 'kovo_tc_b2c3d4e5f60718293a4b5c6d7e8f90a1',
  walkSharedUnanchored: 'kovo_tc_c3d4e5f60718293a4b5c6d7e8f90a1b2',
  ownTenantStaff: 'kovo_tc_d4e5f60718293a4b5c6d7e8f90a1b2c3',
  walkOwnTenantStaff: 'kovo_tc_e5f60718293a4b5c6d7e8f90a1b2c3d4',
  ownerOnly: 'kovo_tc_f60718293a4b5c6d7e8f90a1b2c3d4e5',
} as const

/**
 * `orgs` is the proven exclusive tenant-root table (alice -> org 1, bob -> org 2). Users 5103 / 5104 / 5105 resolve to
 * no persona: alice's org colleague, bob's org colleague, and a user of org 3 (no persona's tenant).
 */
const SCHEMA = `
  CREATE TABLE orgs (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
  CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(255) NOT NULL UNIQUE,
    org_id INTEGER NOT NULL REFERENCES orgs(id));
  CREATE TABLE projects (id INTEGER PRIMARY KEY, title TEXT, org_id INTEGER NOT NULL REFERENCES orgs(id));
  CREATE TABLE loans (id INTEGER PRIMARY KEY, body TEXT NOT NULL,
    owner_id INTEGER NOT NULL REFERENCES users(id), creator_id INTEGER NOT NULL REFERENCES users(id));
  CREATE TABLE tasks (id INTEGER PRIMARY KEY, body TEXT NOT NULL,
    project_id INTEGER NOT NULL REFERENCES projects(id), assignee_id INTEGER REFERENCES users(id));
  INSERT INTO orgs VALUES (1, 'org one'), (2, 'org two'), (3, 'org three');
  INSERT INTO users VALUES (5101, 'alice@lab.test', 1), (5102, 'bob@lab.test', 2),
    (5103, 'staff-a@lab.test', 1), (5104, 'staff-b@lab.test', 2), (5105, 'drifter@lab.test', 3);
  INSERT INTO projects VALUES (601, 'p-a', 1);
  INSERT INTO loans VALUES (701, '${M.sharedForeignTenant}', 5101, 5104),
    (702, '${M.sharedUnanchored}', 5101, 5105), (703, '${M.ownTenantStaff}', 5101, 5103),
    (704, '${M.ownerOnly}', 5101, 5101);
  INSERT INTO tasks VALUES (801, '${M.walkSharedUnanchored}', 601, 5105),
    (802, '${M.walkOwnTenantStaff}', 601, 5103);
`

/** Every requested marker's settled row (adopted rows as `adopted:<table>:<pk>`) plus the owner's custody rows. */
async function adopt(personas: readonly LabPlantPersona[], marks: readonly (keyof typeof M)[]) {
  const file = join(mkdtempSync(join(root, 'db-')), 'lab.sqlite')
  const db = new DatabaseSync(file)
  db.exec(`PRAGMA foreign_keys = ON;\n${SCHEMA}`)
  db.close()
  const outcome = await runLabSeedAdoption({
    exec: sqliteEngine(file),
    scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
    personas,
    requests: marks.map(k => ({ persona: 'alice', plaintext: M[k] })),
    ownerReadback: { kind: 'undeclared' },
    signal,
  })
  if (outcome.kind !== 'adopted') throw new Error(`adoption skipped: ${outcome.detail}`)
  assert.deepEqual(outcome.unreachable, [])
  const rows = new Map(
    marks.map((k, i) => {
      const r = outcome.rows[i]!
      return [k, r.status === 'adopted' ? `adopted:${r.table}:${r.pk}` : r] as const
    }),
  )
  return { rows, custody: outcome.adoptedRowsByPersona.get('alice') ?? [] }
}

const refusedRow = (table: string, refusal: Record<string, unknown>): LabSeedAdoptionRow =>
  ({ persona: 'alice', status: 'refused', table, ...refusal }) as LabSeedAdoptionRow

const ownerEdge = (fkCol: string) => ({
  fkCol,
  parentTable: 'users',
  parentPkCol: 'id',
  parentPk: '5101',
})

describe('seed adoption rule 3: every non-owner principal parent must be owner-anchored', () => {
  test('clean twins: a row shared under a foreign or unanchored user never adopts as owner-exclusive', async () => {
    const { rows, custody } = await adopt([ALICE, BOB], Object.keys(M) as (keyof typeof M)[])
    const unanchored = (table: string) =>
      refusedRow(table, {
        reason: 'owner_fk_unproven',
        unprovenReason: 'U7',
        blockedBy: { unresolvedOutsiders: [], tables: ['orgs', 'users'] },
      })
    assert.deepEqual(Object.fromEntries(rows), {
      sharedForeignTenant: refusedRow('loans', { reason: 'owner_fk_foreign' }),
      sharedUnanchored: unanchored('loans'),
      walkSharedUnanchored: unanchored('tasks'),
      ownTenantStaff: 'adopted:loans:703',
      walkOwnTenantStaff: 'adopted:tasks:802',
      ownerOnly: 'adopted:loans:704',
    })
    const refusedMarkers = [M.sharedForeignTenant, M.sharedUnanchored, M.walkSharedUnanchored]
    assert.ok(
      custody.every(r => !refusedMarkers.some(m => m === r.plaintext)),
      'a refused shared row never reaches the owner custody',
    )
    const custodyOf = (plaintext: string) => custody.find(r => r.plaintext === plaintext)
    // The adopted row's custody keeps only its direct owner FK edges (the owner-anchored colleague is no owner edge).
    assert.deepEqual(custodyOf(M.ownTenantStaff), {
      plaintext: M.ownTenantStaff,
      table: 'loans',
      pkCol: 'id',
      markerCol: 'body',
      pk: '703',
      fkParents: [ownerEdge('owner_id')],
      ownerFkWalk: 'owned',
    })
    assert.deepEqual(custodyOf(M.ownerOnly), {
      plaintext: M.ownerOnly,
      table: 'loans',
      pkCol: 'id',
      markerCol: 'body',
      pk: '704',
      fkParents: [ownerEdge('creator_id'), ownerEdge('owner_id')],
      ownerFkWalk: 'owned',
    })
    assert.deepEqual(custodyOf(M.walkOwnTenantStaff), {
      plaintext: M.walkOwnTenantStaff,
      table: 'tasks',
      pkCol: 'id',
      markerCol: 'body',
      pk: '802',
      fkParents: [],
      ownerFkWalk: 'owned',
    })
  })

  test('a handle-only persona never resolves through handle text: owner_identity_unresolved', async () => {
    const handleOnly: LabPlantPersona = {
      handle: 'alice',
      tenant: 'tenant-alice',
      identities: ['alice'],
    }
    const { rows } = await adopt([handleOnly, BOB], ['ownerOnly'])
    assert.deepEqual(
      rows.get('ownerOnly'),
      refusedRow('loans', {
        reason: 'owner_identity_unresolved',
        identityReason: 'identity_unresolved',
      }),
    )
  })
})
