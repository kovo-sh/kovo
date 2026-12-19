/**
 * `scripts/kovo-db-plant.mts --auto --adopt-markers`: a foreign persona's row pointing STRAIGHT at the marker row (an
 * inbound FK, `lab-db-seed-adoption-fk-walk.ts`) makes the row shared, never the owner's exclusive victim object.
 * Rung 1, hermetic, `$0`, < 5s, real process (PATH `docker` shim -> `node:sqlite`).
 *
 * `users.pinned_board_id -> boards` is `users`' only outbound FK, so the membership walk once followed no parent of a
 * pinning `users` row and skipped the edge: a board only alice belongs to but bob's identity row pins was adopted as
 * alice's. Now each single-primary-key referencing row is walked itself:
 *   - refused `owner_fk_foreign` (0 FP): a board alice belongs to and bob's identity row pins; a board alice belongs to
 *     and bob watches through a composite-key join row;
 *   - adopted (clean twins): a board only alice belongs to that nobody pins, and one alice belongs to and pins herself.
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
  foreignPin: 'kovo_tc_1a2b3c4d5e6f708192a3b4c5d6e7f809',
  foreignWatch: 'kovo_tc_2b3c4d5e6f708192a3b4c5d6e7f8091a',
  exclusive: 'kovo_tc_3c4d5e6f708192a3b4c5d6e7f8091a2b',
  ownPin: 'kovo_tc_4d5e6f708192a3b4c5d6e7f8091a2b3c',
} as const

const root = mkdtempSync(join(tmpdir(), 'kovo-db-adopt-inbound-'))
after(() => rmSync(root, { recursive: true, force: true }))

const SEED_SQL = `
    CREATE TABLE boards (id INTEGER PRIMARY KEY, body TEXT NOT NULL);
    CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(255) NOT NULL UNIQUE,
      pinned_board_id INTEGER REFERENCES boards(id));
    CREATE TABLE board_members (id INTEGER PRIMARY KEY, board_id INTEGER NOT NULL REFERENCES boards(id),
      user_id INTEGER NOT NULL REFERENCES users(id));
    CREATE TABLE board_watchers (board_id INTEGER NOT NULL REFERENCES boards(id),
      user_id INTEGER NOT NULL REFERENCES users(id), PRIMARY KEY (board_id, user_id));
    INSERT INTO boards VALUES (1001, '${M.foreignPin}'), (1002, '${M.foreignWatch}'), (1003, '${M.exclusive}'),
      (1004, '${M.ownPin}');
    INSERT INTO users VALUES (5101, 'alice@lab.test', 1004), (5102, 'bob@lab.test', 1001);
    INSERT INTO board_members VALUES (1, 1001, 5101), (2, 1002, 5101), (3, 1003, 5101), (4, 1004, 5101);
    INSERT INTO board_watchers VALUES (1002, 5102), (1003, 5101);
  `

const row = (pk: string, plaintext: string) => ({
  plaintext,
  table: 'boards',
  pkCol: 'id',
  markerCol: 'body',
  pk,
  fkParents: [],
  ownerFkWalk: 'owned',
})

describe('kovo-db-plant --adopt-markers inbound foreign persona row (real process)', () => {
  test('a row a foreign persona row points straight at is shared; exclusive rows still adopt', async t => {
    const { res, report, entries } = await runSqliteAdopt(
      t,
      root,
      SEED_SQL,
      Object.values(M).map(plaintext => ({ persona: 'alice', plaintext })),
    )
    assert.equal(res.status, ADOPTION_PARTIAL_EXIT_CODE, res.stdout)
    assert.equal(report.adoption['rowsAdopted'], 2, res.stdout)
    assert.deepEqual(report.adoption['refusalsByReason'], { owner_fk_foreign: 2 })
    const alice = entries.find(e => e.handle === 'alice')!
    const adopted = (alice.plantedRows ?? []).filter(r =>
      (Object.values(M) as string[]).includes(r.plaintext),
    )
    assert.deepEqual(
      [...adopted].sort((a, b) => a.pk.localeCompare(b.pk)),
      [row('1003', M.exclusive), row('1004', M.ownPin)],
    )
    for (const refusedMarker of [M.foreignPin, M.foreignWatch])
      assert.ok(!alice.canaryMarkers.includes(refusedMarker), 'a refused marker is never emitted')
  })
})
