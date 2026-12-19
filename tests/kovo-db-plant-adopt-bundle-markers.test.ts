/**
 * `scripts/kovo-db-plant.mts --auto --adopt-bundle-markers` attests the persona bundle's own unadopted `canaryMarkers`
 * through the untouched `runLabSeedAdoption`. Rung 1, hermetic, `$0`, < 5s, real process (PATH `docker` shim ->
 * `node:sqlite`). The wire half (the adopted bundle driving the auto-matrix sweep) lives in
 * `tests/prove-auto-matrix-unattested-read-seed.test.ts`.
 *   1. vulnerable seed: alice's row 7301 carries a marker declared ONLY in her `canaryMarkers` (no `plantedRows`): it is
 *      sealed as `PlantedRowCustody` (`ownerFkWalk: 'owned'`) into her `plantedRows`, exit 0;
 *   2. clean twin: bob's row (`owner_fk_foreign`) and an unresolved user's row (`owner_fk_unproven`) refuse, the run still
 *      exits 0 keeping the valid adopted row, and no refused marker ever gains a `plantedRows` handle;
 *   4. explicit `--adopt-markers` regression: a refused explicit marker still exits 3 (partial) / 1 (failed), its
 *      `ownerReadback` request wins over the bundle-derived one, and bundle-derived refusals never flip its exit.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import {
  ADOPTION_PARTIAL_EXIT_CODE,
  adoptionExitOf,
  bundleAdoptMarkers,
} from '../scripts/lib/db-plant-adopt.mts'
import { runSqliteAuto } from './helpers/db-plant-adopt-sqlite-harness.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ALICE_MARKER = 'kovo_tc_b1a2c3d4e5f60718293a4b5c6d7e8f90'
const BOB_MARKER = 'kovo_tc_c2b3d4e5f60718293a4b5c6d7e8f90a1'
const STAFF_MARKER = 'kovo_tc_d3c4e5f60718293a4b5c6d7e8f90a1b2'

const root = mkdtempSync(join(tmpdir(), 'kovo-db-plant-bundle-'))
after(() => rmSync(root, { recursive: true, force: true }))

/** `users` + `notes`: alice owns 7301, bob owns 7302, 7303 belongs to a user row no persona resolves (maybe carol's). */
const SEED_SQL = `
    CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(255) NOT NULL UNIQUE);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL, user_id INTEGER NOT NULL REFERENCES users(id));
    INSERT INTO users VALUES (5101, 'alice@lab.test'), (5102, 'bob@lab.test'), (5103, 'staff@lab.test');
    INSERT INTO notes VALUES (7301, '${ALICE_MARKER}', 5101), (7302, '${BOB_MARKER}', 5102),
      (7303, '${STAFF_MARKER}', 5103);
  `

const ALICE_ROW = {
  plaintext: ALICE_MARKER,
  table: 'notes',
  pkCol: 'id',
  markerCol: 'body',
  pk: '7301',
  fkParents: [{ fkCol: 'user_id', parentTable: 'users', parentPkCol: 'id', parentPk: '5101' }],
  ownerFkWalk: 'owned',
}

const HANDLES = ['alice', 'bob', 'carol']

describe('kovo-db-plant --adopt-bundle-markers (real process)', () => {
  test('1) a marker declared only in canaryMarkers is sealed into plantedRows (exit 0)', async t => {
    const { res, report, entries } = await runSqliteAuto(t, root, SEED_SQL, {
      markers: null,
      bundleMarkers: { alice: [ALICE_MARKER] },
      adoptBundle: true,
      handles: HANDLES,
    })
    assert.equal(res.status, 0, res.stderr)
    assert.equal(report.adoption['rowsAdopted'], 1, res.stdout)
    assert.ok(!res.stdout.includes(ALICE_MARKER), 'the report never echoes a marker')
    const alice = entries.find(e => e.handle === 'alice')!
    assert.deepEqual(alice.plantedRows, [ALICE_ROW])
  })

  test('without the flag a bundle marker is never adopted (the flag is the one opt-in)', async t => {
    const { res, report, entries } = await runSqliteAuto(t, root, SEED_SQL, {
      markers: null,
      bundleMarkers: { alice: [ALICE_MARKER] },
      adoptBundle: false,
      handles: HANDLES,
    })
    assert.equal(res.status, 0, res.stderr)
    assert.equal(report.adoption, undefined)
    assert.deepEqual(entries.find(e => e.handle === 'alice')!.plantedRows, [])
  })

  test('2) foreign / unproven bundle markers refuse, the run exits 0 and keeps the valid row', async t => {
    const { res, report, entries } = await runSqliteAuto(t, root, SEED_SQL, {
      markers: null,
      bundleMarkers: { alice: [ALICE_MARKER, BOB_MARKER, STAFF_MARKER, 'seed-note-1'] },
      adoptBundle: true,
      handles: HANDLES,
    })
    assert.equal(res.status, 0, res.stderr)
    assert.equal(report.adoption['rowsAdopted'], 1, res.stdout)
    assert.deepEqual(report.adoption['refusalsByReason'], {
      owner_fk_foreign: 1,
      owner_fk_unproven: 1,
    })
    assert.deepEqual(report.adoption['refusalsByTableReason'], {
      owner_fk_foreign: { notes: 1 },
      owner_fk_unproven: { notes: 1 },
    })
    const alice = entries.find(e => e.handle === 'alice')!
    assert.deepEqual(alice.plantedRows, [ALICE_ROW], 'refused markers gain no custody handle')
    assert.ok(alice.canaryMarkers.includes(STAFF_MARKER), 'a refused marker stays a bare read seed')
    assert.equal(entries.find(e => e.handle === 'bob')!.plantedRows.length, 0)
  })

  test('4) an explicit refused marker beside an adopted one still exits 3 (partial)', async t => {
    const partial = await runSqliteAuto(t, root, SEED_SQL, {
      markers: [
        { persona: 'alice', plaintext: ALICE_MARKER },
        { persona: 'alice', plaintext: BOB_MARKER },
      ],
      bundleMarkers: { alice: [STAFF_MARKER] },
      adoptBundle: true,
      handles: HANDLES,
    })
    assert.equal(partial.res.status, ADOPTION_PARTIAL_EXIT_CODE, partial.res.stdout)
    assert.match(
      partial.res.stderr,
      /--adopt-markers: not every marker .* \(partial: 1 adopted, 1 not\)/u,
    )
  })

  test('4) an explicit marker refused alone exits 1 (failed), the bundle-derived row is still written', async t => {
    const failed = await runSqliteAuto(t, root, SEED_SQL, {
      markers: [{ persona: 'alice', plaintext: BOB_MARKER }],
      bundleMarkers: { alice: [ALICE_MARKER] },
      adoptBundle: true,
      handles: HANDLES,
    })
    assert.equal(failed.res.status, 1, failed.res.stdout)
    // The bundle-derived row is still DB-proven and written; only the explicit verdict sets the exit.
    assert.deepEqual(failed.entries.find(e => e.handle === 'alice')!.plantedRows, [ALICE_ROW])
  })

  test('4) a complete explicit adoption exits 0 even when a bundle-derived marker refuses', async t => {
    const complete = await runSqliteAuto(t, root, SEED_SQL, {
      markers: [{ persona: 'alice', plaintext: ALICE_MARKER }],
      bundleMarkers: { alice: [BOB_MARKER] },
      adoptBundle: true,
      handles: HANDLES,
    })
    assert.equal(complete.res.status, 0, complete.res.stderr)
    assert.deepEqual(complete.report.adoption['refusalsByReason'], { owner_fk_foreign: 1 })
  })
})

describe('bundleAdoptMarkers / adoptionExitOf (pure)', () => {
  const entry = (handle: string, canaryMarkers: string[], plantedRows = [] as never[]) => ({
    handle,
    canaryMarkers,
    plantedRows,
  })

  test('derives only uncovered host-grammar markers; an explicit request (and its ownerReadback) wins', () => {
    const explicit = [{ persona: 'alice', plaintext: BOB_MARKER, ownerReadback: '/notes/{pk}' }]
    const derived = bundleAdoptMarkers(
      [
        {
          ...entry('alice', [ALICE_MARKER, ALICE_MARKER, BOB_MARKER, 'seed-note-1', STAFF_MARKER]),
        },
        {
          handle: 'bob',
          canaryMarkers: [STAFF_MARKER],
          plantedRows: [{ ...ALICE_ROW, plaintext: STAFF_MARKER }],
        },
      ] as never,
      explicit,
    )
    assert.deepEqual(derived, [
      { persona: 'alice', plaintext: ALICE_MARKER, ownerReadback: null },
      { persona: 'alice', plaintext: STAFF_MARKER, ownerReadback: null },
    ])
  })

  test('bundle-only: an engine failure exits 1, any other skip continues', () => {
    assert.deepEqual(
      adoptionExitOf({ kind: 'skipped', reason: 'engine_unavailable', detail: 'x' }, 0),
      {
        kind: 'exit',
        code: 1,
        diagnostic: 'kovo-db-plant: --adopt-bundle-markers: engine_unavailable\n',
      },
    )
    assert.deepEqual(
      adoptionExitOf(
        { kind: 'skipped', reason: 'outside_lab_provenance', detail: 'x' } as never,
        0,
      ),
      { kind: 'continue' },
    )
    assert.equal(
      adoptionExitOf({ kind: 'skipped', reason: 'engine_unavailable', detail: 'x' }, 1).kind,
      'exit',
    )
  })
})
