/**
 * `scripts/kovo-db-plant.mts --auto --adopt-markers` with an UNRESOLVED outsider persona (`carol`: own tenant, no DB
 * identity row). Rung 1, hermetic, `$0`, < 5s, real process (PATH `docker` shim -> `node:sqlite`).
 *
 * Before, any unresolved outsider refused every row lacking a direct owner FK before the multi-hop FK walk ran. Now the
 * walk runs under the stricter `unresolved` guard (`lab-db-seed-adoption-fk-walk.ts`): `orgs` is a proven exclusive
 * tenant-root table (alice -> org 1, bob -> org 2), and
 *   - adopted: alice's 2-hop `tasks -> projects -> orgs` row, whose ancestry reaches only her tenant root;
 *   - refused `owner_fk_unproven` (0 FP): a task whose assignee is a user row no persona resolved (it may be carol's),
 *     a subtask whose parent task has that assignee (2 hops: the walk reaches the unresolved user row),
 *     a task under org 3 (it may be carol's tenant root), and that unresolved user row itself (in alice's org, but it
 *     may be carol's own identity row);
 *   - refused `owner_fk_foreign`: bob's 2-hop task.
 * The report keeps the per-(reason, table) refusal telemetry (`refusalsByTableReason`).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { ADOPTION_PARTIAL_EXIT_CODE, adoptionReport } from '../scripts/lib/db-plant-adopt.mts'
import { runSqliteAdopt } from './helpers/db-plant-adopt-sqlite-harness.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const M = {
  twoHop: 'kovo_tc_9a1b2c3d4e5f60718293a4b5c6d7e8f0',
  unknownAssignee: 'kovo_tc_8b2c3d4e5f60718293a4b5c6d7e8f9a1',
  thirdOrg: 'kovo_tc_7c3d4e5f60718293a4b5c6d7e8f9a0b2',
  unknownUser: 'kovo_tc_6d4e5f60718293a4b5c6d7e8f9a0b1c3',
  bobTask: 'kovo_tc_5e5f60718293a4b5c6d7e8f9a0b1c2d4',
  deepAssignee: 'kovo_tc_4f60718293a4b5c6d7e8f9a0b1c2d3e5',
} as const

const root = mkdtempSync(join(tmpdir(), 'kovo-db-adopt-outsider-'))
after(() => rmSync(root, { recursive: true, force: true }))

const SEED_SQL = `
    CREATE TABLE orgs (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(255) NOT NULL UNIQUE, bio TEXT,
      org_id INTEGER NOT NULL REFERENCES orgs(id));
    CREATE TABLE projects (id INTEGER PRIMARY KEY, title TEXT, org_id INTEGER NOT NULL REFERENCES orgs(id));
    CREATE TABLE tasks (id INTEGER PRIMARY KEY, body TEXT NOT NULL,
      project_id INTEGER NOT NULL REFERENCES projects(id), assignee_id INTEGER REFERENCES users(id));
    CREATE TABLE subtasks (id INTEGER PRIMARY KEY, body TEXT NOT NULL, task_id INTEGER NOT NULL REFERENCES tasks(id));
    INSERT INTO orgs VALUES (1, 'org one'), (2, 'org two'), (3, 'org three');
    INSERT INTO users VALUES (5101, 'alice@lab.test', NULL, 1), (5102, 'bob@lab.test', NULL, 2),
      (5103, 'staff@lab.test', '${M.unknownUser}', 1);
    INSERT INTO projects VALUES (601, 'p-a', 1), (602, 'p-b', 2), (603, 'p-c', 3);
    INSERT INTO tasks VALUES (801, '${M.twoHop}', 601, NULL), (802, '${M.unknownAssignee}', 601, 5103),
      (803, '${M.thirdOrg}', 603, NULL), (804, '${M.bobTask}', 602, NULL), (805, 'plain', 601, 5103);
    INSERT INTO subtasks VALUES (901, '${M.deepAssignee}', 805);
  `

describe('kovo-db-plant --adopt-markers with an unresolved outsider persona (real process)', () => {
  test('a tenant-root-only multi-hop row adopts; unresolved / foreign ancestry fails closed', async t => {
    const { res, report, entries } = await runSqliteAdopt(
      t,
      root,
      SEED_SQL,
      Object.values(M).map(plaintext => ({ persona: 'alice', plaintext })),
      ['alice', 'bob', 'carol'],
    )
    assert.equal(res.status, ADOPTION_PARTIAL_EXIT_CODE, res.stdout)
    assert.equal(report.adoption['rowsAdopted'], 1, res.stdout)
    assert.deepEqual(report.adoption['refusalsByReason'], {
      owner_fk_foreign: 1,
      owner_fk_unproven: 4,
    })
    assert.deepEqual(report.adoption['refusalsByTableReason'], {
      owner_fk_foreign: { tasks: 1 },
      owner_fk_unproven: { subtasks: 1, tasks: 2, users: 1 },
    })
    const alice = entries.find(e => e.handle === 'alice')!
    const adopted = (alice.plantedRows ?? []).filter(r =>
      (Object.values(M) as string[]).includes(r.plaintext),
    )
    assert.deepEqual(adopted, [
      {
        plaintext: M.twoHop,
        table: 'tasks',
        pkCol: 'id',
        markerCol: 'body',
        pk: '801',
        fkParents: [],
        ownerFkWalk: 'owned',
      },
    ])
    for (const refusedMarker of [
      M.unknownAssignee,
      M.thirdOrg,
      M.unknownUser,
      M.bobTask,
      M.deepAssignee,
    ])
      assert.ok(!alice.canaryMarkers.includes(refusedMarker), 'a refused marker is never emitted')
  })

  test('the report buckets refusals never located in one table as (unlocated)', () => {
    const report = adoptionReport(
      {
        kind: 'adopted',
        rows: [
          { persona: 'alice', status: 'refused', reason: 'row_absent', table: null },
          {
            persona: 'alice',
            status: 'refused',
            reason: 'owner_fk_unproven',
            unprovenReason: 'U2',
            blockedBy: { unresolvedOutsiders: ['carol'], tables: ['users'] },
            table: 'tasks',
          },
          {
            persona: 'alice',
            status: 'refused',
            reason: 'owner_fk_unproven',
            unprovenReason: 'U4',
            blockedBy: { unresolvedOutsiders: ['carol'], tables: ['users'] },
            table: 'tasks',
          },
        ],
        adoptedRowsByPersona: new Map(),
        unreachable: [],
      },
      3,
    )
    assert.deepEqual(report['refusalsByTableReason'], {
      owner_fk_unproven: { tasks: 2 },
      row_absent: { '(unlocated)': 1 },
    })
  })
})
