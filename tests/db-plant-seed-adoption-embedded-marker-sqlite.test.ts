/**
 * `kovo-db-plant --auto --adopt-markers` embedded-marker fallback (real process, PATH `docker` shim -> `node:sqlite`,
 * hermetic, < 5s). A seed row whose text cell stores the host marker inside a longer value (a file path, a titled
 * string) is adopted only when NO row holds the marker whole, exactly ONE row contains it at all, in exactly one column
 * it stands as a whole host-marker token, and the live DB proves the row is the claimant's own (FK to its identity).
 *
 * Fail closed (exit 1, nothing emitted): a marker two rows embed (`row_ambiguous`), another persona's row
 * (`owner_fk_foreign`), a shared row with no owner FK (`owner_fk_unproven`), a marker that is only the prefix of a longer
 * token (`row_absent`), a short value (`marker_not_host_grammar`). A whole-cell hold still wins over an embedded copy.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { runSqliteAdopt } from './helpers/db-plant-adopt-sqlite-harness.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PATH_MARKER = 'kovo_tc_7c1e9a4b2d6f8e0a3c5b7d9f1e2a4c6b'
const TITLE_MARKER = 'kovo_tc_3b5d7f9a1c2e4a6c8e0b2d4f6a8c0e1d'
const BOB_EMBEDDED = 'kovo_tc_e4f6a8c0b2d4e6f8a0c2e4b6d8f0a2c4'
const TWICE_EMBEDDED = 'kovo_tc_a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6'
const SHARED_EMBEDDED = 'kovo_tc_f0e1d2c3b4a5f6e7d8c9b0a1f2e3d4c5'
const PREFIX_ONLY = 'kovo_tc_0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d'
const WHOLE_AND_EMBEDDED = 'kovo_tc_5e4d3c2b1a0f9e8d7c6b5a4f3e2d1c0b'
const SHORT = 'abc123def456'

const root = mkdtempSync(join(tmpdir(), 'kovo-db-plant-adopt-embedded-'))
after(() => rmSync(root, { recursive: true, force: true }))

const SEED_SQL = `
  CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(255) NOT NULL UNIQUE);
  CREATE TABLE submissions (id INTEGER PRIMARY KEY, title TEXT NOT NULL, file_path TEXT,
    user_id INTEGER NOT NULL REFERENCES users(id));
  CREATE TABLE announcements (id INTEGER PRIMARY KEY, body TEXT NOT NULL);
  INSERT INTO users VALUES (5101, 'alice@lab.test'), (5102, 'bob@lab.test');
  INSERT INTO submissions VALUES
    (8101, 'Quarterly draft', 'media/submissions/${PATH_MARKER}.pdf', 5101),
    (8102, 'Title: ${TITLE_MARKER}', NULL, 5101),
    (8103, 'Bob draft', 'media/submissions/${BOB_EMBEDDED}.pdf', 5102),
    (8104, 'One', 'media/${TWICE_EMBEDDED}/a.pdf', 5101),
    (8105, 'Two', 'media/${TWICE_EMBEDDED}/b.pdf', 5101),
    (8106, 'Prefix', 'media/${PREFIX_ONLY}x9.pdf', 5101),
    (8107, '${WHOLE_AND_EMBEDDED}', NULL, 5101),
    (8108, 'Copy', 'media/${WHOLE_AND_EMBEDDED}.pdf', 5102),
    (8109, 'Short', 'media/${SHORT}.pdf', 5101);
  INSERT INTO announcements VALUES (9101, 'See /files/${SHARED_EMBEDDED}.txt');
`

const runAdopt = (t: TestContext, markers: readonly { persona: string; plaintext: string }[]) =>
  runSqliteAdopt(t, root, SEED_SQL, markers)

const aliceFk = [{ fkCol: 'user_id', parentTable: 'users', parentPkCol: 'id', parentPk: '5101' }]

describe('kovo-db-plant --adopt-markers adopts DB-verified embedded markers (real process)', () => {
  test("a marker inside the owner's file path / titled cell is adopted as custody (exit 0)", async t => {
    const { res, report, entries } = await runAdopt(t, [
      { persona: 'alice', plaintext: PATH_MARKER },
      { persona: 'alice', plaintext: TITLE_MARKER },
      { persona: 'alice', plaintext: WHOLE_AND_EMBEDDED },
    ])
    assert.equal(res.status, 0, res.stderr)
    assert.equal(report.adoption['rowsAdopted'], 3, res.stdout)
    for (const m of [PATH_MARKER, TITLE_MARKER, WHOLE_AND_EMBEDDED])
      assert.ok(!res.stdout.includes(m), 'the report never echoes a marker')
    const rows = report.adoption['rows'] as { pk: string; markerCol: string; markerMatch: string }[]
    assert.deepEqual(
      rows.map(r => [r.pk, r.markerCol, r.markerMatch]),
      [
        ['8101', 'file_path', 'embedded_token'],
        ['8102', 'title', 'embedded_token'],
        ['8107', 'title', 'whole_cell'],
      ],
    )
    const alice = entries.find(e => e.handle === 'alice')!
    assert.deepEqual(
      alice.plantedRows?.filter(r => r.plaintext === PATH_MARKER),
      [
        {
          plaintext: PATH_MARKER,
          table: 'submissions',
          pkCol: 'id',
          markerCol: 'file_path',
          pk: '8101',
          fkParents: aliceFk,
          ownerFkWalk: 'owned',
        },
      ],
    )
    assert.ok(
      alice.canaryMarkers.includes(PATH_MARKER) && alice.canaryMarkers.includes(TITLE_MARKER),
    )
    const bob = entries.find(e => e.handle === 'bob')!
    assert.ok(!bob.canaryMarkers.includes(WHOLE_AND_EMBEDDED), 'the embedded copy is never adopted')
  })

  test('ambiguous, foreign, shared, prefix-only and short embedded markers refuse (exit 1, 0 adopted)', async t => {
    const refusedMarkers = [BOB_EMBEDDED, TWICE_EMBEDDED, SHARED_EMBEDDED, PREFIX_ONLY, SHORT]
    const { res, report, entries } = await runAdopt(
      t,
      refusedMarkers.map(plaintext => ({ persona: 'alice', plaintext })),
    )
    assert.equal(res.status, 1, res.stdout)
    assert.equal(report.adoption['rowsAdopted'], 0, res.stdout)
    assert.deepEqual(report.adoption['refusalsByReason'], {
      marker_not_host_grammar: 1,
      owner_fk_foreign: 1,
      owner_fk_unproven: 1,
      row_absent: 1,
      row_ambiguous: 1,
    })
    for (const e of entries)
      for (const m of refusedMarkers)
        assert.ok(
          !e.canaryMarkers.includes(m) && !(e.plantedRows ?? []).some(r => r.plaintext === m),
          `${e.handle} never receives a refused marker`,
        )
  })
})
