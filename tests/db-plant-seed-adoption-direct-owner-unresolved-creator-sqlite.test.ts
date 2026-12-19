/**
 * `scripts/kovo-db-plant.mts --auto --adopt-markers`: a DIRECT owner FK (rule 3) never outranks the unresolved
 * outsider's principal-parent refusal (rule 6; post-merge P0 pmr-fa00d8d99af1). Rung 1, hermetic, `$0`, < 5s, real
 * process (PATH `docker` shim -> `node:sqlite`). `carol` is an unresolved outsider (own tenant, no DB identity row);
 * `orgs` is a proven exclusive tenant-root table (alice -> org 1, bob -> org 2); `users` rows 5103 (org 1) and 5104
 * (org 3) are resolved by no persona, so either may be carol's (resolved, a carol-created loan is `owner_fk_foreign`).
 *   - adopted: a `loans` row carrying alice's tenant root directly (`org_id = 1`) and no creator (positive control);
 *   - refused `owner_fk_unproven` (0 FP): the same owner-FK loan created by 5103 or by 5104, never `owned` merely
 *     because the outsider is unresolved; a task with no direct owner FK whose ownership hinges on 5103;
 *   - refused `owner_fk_foreign`: a loan in bob's org, and a task whose walk reaches bob's project.
 */
import assert from 'node:assert/strict'
import { ADOPTION_PARTIAL_EXIT_CODE } from '../scripts/lib/db-plant-adopt.mts'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { runSqliteAdopt } from './helpers/db-plant-adopt-sqlite-harness.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const M = {
  directOwner: 'kovo_tc_1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b',
  orgCreator: 'kovo_tc_7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f',
  outsiderCreator: 'kovo_tc_3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d',
  unresolvedWalk: 'kovo_tc_2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c',
  foreignOrg: 'kovo_tc_4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e',
  foreignWalk: 'kovo_tc_5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f',
} as const

const root = mkdtempSync(join(tmpdir(), 'kovo-db-adopt-direct-owner-'))
after(() => rmSync(root, { recursive: true, force: true }))

const SEED_SQL = `
    CREATE TABLE orgs (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(255) NOT NULL UNIQUE,
      org_id INTEGER NOT NULL REFERENCES orgs(id));
    CREATE TABLE projects (id INTEGER PRIMARY KEY, title TEXT, org_id INTEGER NOT NULL REFERENCES orgs(id));
    CREATE TABLE loans (id INTEGER PRIMARY KEY, note TEXT NOT NULL,
      org_id INTEGER NOT NULL REFERENCES orgs(id), created_by INTEGER REFERENCES users(id));
    CREATE TABLE tasks (id INTEGER PRIMARY KEY, body TEXT NOT NULL,
      project_id INTEGER NOT NULL REFERENCES projects(id), assignee_id INTEGER REFERENCES users(id));
    INSERT INTO orgs VALUES (1, 'org one'), (2, 'org two'), (3, 'org three');
    INSERT INTO users VALUES (5101, 'alice@lab.test', 1), (5102, 'bob@lab.test', 2), (5103, 'staff@lab.test', 1),
      (5104, 'anon@lab.test', 3);
    INSERT INTO projects VALUES (601, 'p-a', 1), (602, 'p-b', 2);
    INSERT INTO loans VALUES (700, '${M.directOwner}', 1, NULL), (701, '${M.orgCreator}', 1, 5103),
      (702, '${M.outsiderCreator}', 1, 5104), (703, '${M.foreignOrg}', 2, 5103);
    INSERT INTO tasks VALUES (801, '${M.unresolvedWalk}', 601, 5103), (802, '${M.foreignWalk}', 602, NULL);
  `

async function adopt(t: TestContext) {
  const run = await runSqliteAdopt(
    t,
    root,
    SEED_SQL,
    Object.values(M).map(plaintext => ({ persona: 'alice', plaintext })),
    ['alice', 'bob', 'carol'],
  )
  const alice = run.entries.find(e => e.handle === 'alice')!
  const adopted = (alice.plantedRows ?? []).filter(r =>
    (Object.values(M) as string[]).includes(r.plaintext),
  )
  return { ...run, alice, adopted }
}

const ownerOnlyLoan = {
  plaintext: M.directOwner,
  table: 'loans',
  pkCol: 'id',
  markerCol: 'note',
  pk: '700',
  fkParents: [{ fkCol: 'org_id', parentTable: 'orgs', parentPkCol: 'id', parentPk: '1' }],
  ownerFkWalk: 'owned',
}

describe('kovo-db-plant --adopt-markers: direct owner FK beside an unresolved principal FK (real process)', () => {
  test('carol unresolved: an owner-FK row with a non-owner creator refuses owner_fk_unproven', async t => {
    const { res, report, alice, adopted } = await adopt(t)
    assert.equal(res.status, ADOPTION_PARTIAL_EXIT_CODE, res.stdout)
    assert.equal(report.adoption['rowsAdopted'], 1, res.stdout)
    assert.deepEqual(report.adoption['refusalsByTableReason'], {
      owner_fk_foreign: { loans: 1, tasks: 1 },
      owner_fk_unproven: { loans: 2, tasks: 1 },
    })
    assert.deepEqual(adopted, [ownerOnlyLoan])
    for (const refused of [M.orgCreator, M.outsiderCreator, M.unresolvedWalk, M.foreignOrg])
      assert.ok(!alice.canaryMarkers.includes(refused), 'a refused marker is never emitted')
  })
})
