/**
 * `scripts/kovo-db-plant.mts --auto --adopt-markers` settles a seed row with NO direct owner FK through the live DB's
 * declared multi-hop FK graph (`lab-db-seed-adoption-fk-walk.ts`). Rung 1, hermetic, `$0`, < 5s, real process (PATH
 * `docker` shim -> `node:sqlite`).
 *
 * `orgs` is a proven exclusive tenant-root table (alice -> org 1, bob -> org 2). A row adopts only when its FK-ancestor
 * walk reaches alice's anchors and none of bob's (empty `fkParents`: no direct owner edge):
 *   - adopted: a 2-hop `tasks -> projects -> orgs`, a 3-hop `subtasks -> tasks -> projects -> orgs`, and a membership
 *     `boards <- board_members -> users` row only alice belongs to;
 *   - refused `owner_fk_foreign` (0 FP): bob's 2-hop task, a task whose project is alice's but whose sprint is bob's
 *     org (both tenants reach it), a board both alice and bob belong to;
 *   - refused `owner_fk_unproven`: a task under a third org no persona holds, an FK-less row.
 */
import assert from 'node:assert/strict'
import { ADOPTION_PARTIAL_EXIT_CODE } from '../scripts/lib/db-plant-adopt.mts'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { runSqliteAdopt } from './helpers/db-plant-adopt-sqlite-harness.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const M = {
  twoHop: 'kovo_tc_a1b2c3d4e5f60718293a4b5c6d7e8f90',
  threeHop: 'kovo_tc_b2c3d4e5f60718293a4b5c6d7e8f90a1',
  member: 'kovo_tc_c3d4e5f60718293a4b5c6d7e8f90a1b2',
  bobTask: 'kovo_tc_d4e5f60718293a4b5c6d7e8f90a1b2c3',
  mixed: 'kovo_tc_e5f60718293a4b5c6d7e8f90a1b2c3d4',
  sharedBoard: 'kovo_tc_f60718293a4b5c6d7e8f90a1b2c3d4e5',
  thirdOrg: 'kovo_tc_0718293a4b5c6d7e8f90a1b2c3d4e5f6',
  unlinked: 'kovo_tc_18293a4b5c6d7e8f90a1b2c3d4e5f607',
} as const

const root = mkdtempSync(join(tmpdir(), 'kovo-db-adopt-multihop-'))
after(() => rmSync(root, { recursive: true, force: true }))

const SEED_SQL = `
    CREATE TABLE orgs (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(255) NOT NULL UNIQUE,
      org_id INTEGER NOT NULL REFERENCES orgs(id));
    CREATE TABLE projects (id INTEGER PRIMARY KEY, title TEXT, org_id INTEGER NOT NULL REFERENCES orgs(id));
    CREATE TABLE sprints (id INTEGER PRIMARY KEY, label TEXT, org_id INTEGER NOT NULL REFERENCES orgs(id));
    CREATE TABLE tasks (id INTEGER PRIMARY KEY, body TEXT NOT NULL,
      project_id INTEGER NOT NULL REFERENCES projects(id), sprint_id INTEGER REFERENCES sprints(id));
    CREATE TABLE subtasks (id INTEGER PRIMARY KEY, body TEXT NOT NULL, task_id INTEGER NOT NULL REFERENCES tasks(id));
    CREATE TABLE boards (id INTEGER PRIMARY KEY, body TEXT NOT NULL);
    CREATE TABLE board_members (id INTEGER PRIMARY KEY, board_id INTEGER NOT NULL REFERENCES boards(id),
      user_id INTEGER NOT NULL REFERENCES users(id));
    CREATE TABLE notices (id INTEGER PRIMARY KEY, body TEXT NOT NULL);
    INSERT INTO orgs VALUES (1, 'org one'), (2, 'org two'), (3, 'org three');
    INSERT INTO users VALUES (5101, 'alice@lab.test', 1), (5102, 'bob@lab.test', 2);
    INSERT INTO projects VALUES (601, 'p-a', 1), (602, 'p-b', 2), (603, 'p-c', 3);
    INSERT INTO sprints VALUES (701, 's-a', 1), (702, 's-b', 2);
    INSERT INTO tasks VALUES (801, '${M.twoHop}', 601, 701), (802, 'plain', 601, NULL),
      (803, '${M.bobTask}', 602, 702), (804, '${M.mixed}', 601, 702), (805, '${M.thirdOrg}', 603, NULL);
    INSERT INTO subtasks VALUES (901, '${M.threeHop}', 802);
    INSERT INTO boards VALUES (1001, '${M.member}'), (1002, '${M.sharedBoard}');
    INSERT INTO board_members VALUES (1, 1001, 5101), (2, 1002, 5101), (3, 1002, 5102);
    INSERT INTO notices VALUES (1101, '${M.unlinked}');
  `

const row = (table: string, pk: string, plaintext: string) => ({
  plaintext,
  table,
  pkCol: 'id',
  markerCol: 'body',
  pk,
  fkParents: [],
  ownerFkWalk: 'owned',
})

describe('kovo-db-plant --adopt-markers multi-hop FK ownership walk (real process)', () => {
  test('owner-exclusive multi-hop rows adopt; shared / foreign / unlinked rows fail closed', async t => {
    const { res, report, entries } = await runSqliteAdopt(
      t,
      root,
      SEED_SQL,
      Object.values(M).map(plaintext => ({ persona: 'alice', plaintext })),
    )
    assert.equal(res.status, ADOPTION_PARTIAL_EXIT_CODE, res.stdout)
    assert.equal(report.adoption['rowsAdopted'], 3, res.stdout)
    assert.deepEqual(report.adoption['refusalsByReason'], {
      owner_fk_foreign: 3,
      owner_fk_unproven: 2,
    })
    const alice = entries.find(e => e.handle === 'alice')!
    const adopted = (alice.plantedRows ?? []).filter(r =>
      (Object.values(M) as string[]).includes(r.plaintext),
    )
    assert.deepEqual(
      [...adopted].sort((a, b) => a.pk.localeCompare(b.pk)),
      [
        row('boards', '1001', M.member),
        row('tasks', '801', M.twoHop),
        row('subtasks', '901', M.threeHop),
      ],
    )
    for (const refusedMarker of [M.bobTask, M.mixed, M.sharedBoard, M.thirdOrg, M.unlinked])
      assert.ok(!alice.canaryMarkers.includes(refusedMarker), 'a refused marker is never emitted')
  })
})
