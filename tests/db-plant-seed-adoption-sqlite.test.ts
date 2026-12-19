/**
 * `scripts/kovo-db-plant.mts --auto --adopt-markers` attests PRE-EXISTING SQLite seed rows as host DB custody. Rung 1,
 * hermetic, `$0`, < 5s, real process (PATH `docker` shim -> `node:sqlite`).
 *
 * A seeded row holding an operator-named high-entropy marker is adopted into its owner's `plantedRows` (lossless
 * `{ table, pkCol, markerCol, pk, fkParents }`) only after the live DB proved the row, its one marker column and its
 * owner FK edge to the persona's identity row. Every doubt refuses with a typed reason and exits 1, and a refused marker
 * never reaches any persona's `canaryMarkers` / `plantedRows`:
 *   - another persona's row (`owner_fk_foreign`), a marker no row holds (`row_absent`), a marker two rows hold
 *     (`row_ambiguous`), a low-entropy value (`marker_not_host_grammar`), an unknown persona (`persona_unknown`).
 */
import assert from 'node:assert/strict'
import { ADOPTION_PARTIAL_EXIT_CODE } from '../scripts/lib/db-plant-adopt.mts'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { runSqliteAdopt } from './helpers/db-plant-adopt-sqlite-harness.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ALICE_MARKER = 'kovo_tc_5f0c2a9e7b1d4c3a8e6f9b2d1c0a7e4f'
const BOB_MARKER = 'kovo_tc_9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d'
const TWICE_MARKER = 'kovo_tc_1234abcd5678ef901234abcd5678ef90'
const ABSENT_MARKER = 'kovo_tc_0000ffff1111eeee2222dddd3333cccc'
const LOW_ENTROPY = 'seed-note-1'

const root = mkdtempSync(join(tmpdir(), 'kovo-db-plant-adopt-'))
after(() => rmSync(root, { recursive: true, force: true }))

const SEED_SQL = `
    CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(255) NOT NULL UNIQUE);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL, user_id INTEGER NOT NULL REFERENCES users(id));
    INSERT INTO users VALUES (5101, 'alice@lab.test'), (5102, 'bob@lab.test');
    INSERT INTO notes VALUES (7301, '${ALICE_MARKER}', 5101), (7302, '${BOB_MARKER}', 5102),
      (7303, '${TWICE_MARKER}', 5101), (7304, '${TWICE_MARKER}', 5101), (7305, '${LOW_ENTROPY}', 5101);
  `

const runAdopt = (t: TestContext, markers: readonly { persona: string; plaintext: string }[]) =>
  runSqliteAdopt(t, root, SEED_SQL, markers)

const ALICE_ROW = {
  plaintext: ALICE_MARKER,
  table: 'notes',
  pkCol: 'id',
  markerCol: 'body',
  pk: '7301',
  fkParents: [{ fkCol: 'user_id', parentTable: 'users', parentPkCol: 'id', parentPk: '5101' }],
  ownerFkWalk: 'owned',
}

describe('kovo-db-plant --adopt-markers attests pre-existing seed rows from the live DB (real process)', () => {
  test("the owner's seeded row is adopted as lossless planted-row custody (exit 0)", async t => {
    const { res, report, entries } = await runAdopt(t, [
      { persona: 'alice', plaintext: ALICE_MARKER },
    ])
    assert.equal(res.status, 0, res.stderr)
    assert.equal(report.adoption['rowsAdopted'], 1, res.stdout)
    assert.ok(!res.stdout.includes(ALICE_MARKER), 'the report never echoes a marker')
    const alice = entries.find(e => e.handle === 'alice')!
    assert.ok(alice.canaryMarkers.includes(ALICE_MARKER))
    assert.deepEqual(
      alice.plantedRows?.filter(r => r.plaintext === ALICE_MARKER),
      [ALICE_ROW],
    )
  })

  test('every unproven marker refuses with its typed reason, a partial adoption exits 3, and none is emitted', async t => {
    const { res, report, entries } = await runAdopt(t, [
      { persona: 'alice', plaintext: ALICE_MARKER },
      { persona: 'alice', plaintext: BOB_MARKER },
      { persona: 'alice', plaintext: ABSENT_MARKER },
      { persona: 'alice', plaintext: TWICE_MARKER },
      { persona: 'alice', plaintext: LOW_ENTROPY },
      { persona: 'mallory', plaintext: ALICE_MARKER },
    ])
    assert.equal(res.status, ADOPTION_PARTIAL_EXIT_CODE, res.stdout)
    assert.deepEqual(report.adoption['refusalsByReason'], {
      marker_not_host_grammar: 1,
      owner_fk_foreign: 1,
      persona_unknown: 1,
      row_absent: 1,
      row_ambiguous: 1,
    })
    const alice = entries.find(e => e.handle === 'alice')!
    const bob = entries.find(e => e.handle === 'bob')!
    for (const refusedMarker of [BOB_MARKER, ABSENT_MARKER, TWICE_MARKER, LOW_ENTROPY])
      assert.ok(
        !alice.canaryMarkers.includes(refusedMarker) &&
          !(alice.plantedRows ?? []).some(r => r.plaintext === refusedMarker),
        'a refused marker never reaches the claimant persona',
      )
    assert.ok(!bob.canaryMarkers.includes(BOB_MARKER), 'adoption never re-attributes the owner')
    assert.deepEqual(
      alice.plantedRows?.filter(r => r.plaintext === ALICE_MARKER),
      [ALICE_ROW],
    )
  })
})
