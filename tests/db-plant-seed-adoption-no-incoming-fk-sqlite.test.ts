/**
 * `scripts/kovo-db-plant.mts --auto --adopt-markers` over an ORM-associated schema: the catalog declares FKs, but none
 * references the persona identity table (`people`), so no principal table holds a persona. Rung 1, hermetic, `$0`,
 * < 5s, real process (PATH `docker` shim -> `node:sqlite`).
 *
 * An identity table no declared FK references is never searched, so no persona resolves and every marker refuses
 * `owner_identity_unresolved` (never a soft-FK guess), whether its row holds a persona's own attested email, another
 * persona's, nobody's, or a duplicated one; a marker in two rows refuses `row_ambiguous`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { runSqliteAdopt } from './helpers/db-plant-adopt-sqlite-harness.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const M = {
  bobBio: 'kovo_tc_1a2b3c4d5e6f708192a3b4c5d6e7f801',
  bobTitle: 'kovo_tc_2b3c4d5e6f708192a3b4c5d6e7f8019a',
  staffBio: 'kovo_tc_3c4d5e6f708192a3b4c5d6e7f8019a2b',
  aliceNote: 'kovo_tc_4d5e6f708192a3b4c5d6e7f8019a2b3c',
  aliceDup: 'kovo_tc_5e6f708192a3b4c5d6e7f8019a2b3c4d',
  sharedRow: 'kovo_tc_6f708192a3b4c5d6e7f8019a2b3c4d5e',
  twice: 'kovo_tc_708192a3b4c5d6e7f8019a2b3c4d5e6f',
} as const

const root = mkdtempSync(join(tmpdir(), 'kovo-db-adopt-no-incoming-fk-'))
after(() => rmSync(root, { recursive: true, force: true }))

// Declared FKs exist (`roles -> groups`), none to `people`; `notes.person_id` is an ORM association only.
const SCHEMA = `
    CREATE TABLE groups (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE roles (id INTEGER PRIMARY KEY, label TEXT NOT NULL, group_id INTEGER NOT NULL REFERENCES groups(id));
    CREATE TABLE people (id INTEGER PRIMARY KEY, email VARCHAR(255) NOT NULL, alt_email TEXT, bio TEXT, title TEXT);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL, person_id INTEGER NOT NULL);
    INSERT INTO groups VALUES (1, 'g');
    INSERT INTO roles VALUES (1, 'r', 1);
  `

describe('kovo-db-plant --adopt-markers with no SQL FK into the identity table (real process)', () => {
  test('an attested email in an unreferenced table resolves no persona; every marker refuses', async t => {
    const seed = `${SCHEMA}
      INSERT INTO people VALUES (7001, 'alice@lab.test', NULL, NULL, NULL),
        (7002, 'bob@lab.test', NULL, '${M.bobBio}', '${M.bobTitle}'),
        (7003, 'staff@lab.test', NULL, '${M.staffBio}', NULL);
      INSERT INTO notes VALUES (8001, '${M.aliceNote}', 7001);`
    const { res, report, entries } = await runSqliteAdopt(t, root, seed, [
      { persona: 'bob', plaintext: M.bobBio },
      { persona: 'alice', plaintext: M.bobTitle },
      { persona: 'alice', plaintext: M.staffBio },
      { persona: 'alice', plaintext: M.aliceNote },
    ])
    assert.equal(res.status, 1, res.stdout)
    assert.equal(report.adoption['rowsAdopted'], 0, res.stdout)
    assert.deepEqual(report.adoption['refusalsByTableReason'], {
      owner_identity_unresolved: { notes: 1, people: 3 },
    })
    for (const e of entries)
      assert.ok(
        !(e.plantedRows ?? []).some(r => (Object.values(M) as string[]).includes(r.plaintext)),
        `no refused marker reaches ${e.handle}`,
      )
  })

  test('duplicate emails, a row two personas name, and a twice-held marker fail closed', async t => {
    const seed = `${SCHEMA}
      INSERT INTO people VALUES (7001, 'alice@lab.test', NULL, '${M.aliceDup}', NULL),
        (7004, 'alice@lab.test', NULL, NULL, NULL),
        (7002, 'bob@lab.test', 'carol@lab.test', '${M.sharedRow}', NULL),
        (7005, 'x@lab.test', NULL, '${M.twice}', NULL), (7006, 'y@lab.test', NULL, '${M.twice}', NULL);`
    const { res, report, entries } = await runSqliteAdopt(
      t,
      root,
      seed,
      [
        { persona: 'alice', plaintext: M.aliceDup },
        { persona: 'bob', plaintext: M.sharedRow },
        { persona: 'carol', plaintext: M.sharedRow },
        { persona: 'alice', plaintext: M.twice },
      ],
      ['alice', 'bob', 'carol'],
    )
    assert.equal(res.status, 1, res.stdout)
    assert.equal(report.adoption['rowsAdopted'], 0, res.stdout)
    assert.deepEqual(report.adoption['refusalsByTableReason'], {
      owner_identity_unresolved: { people: 3 },
      row_ambiguous: { people: 1 },
    })
    for (const e of entries)
      assert.ok(
        !(e.plantedRows ?? []).some(r => (Object.values(M) as string[]).includes(r.plaintext)),
        `no refused marker reaches ${e.handle}`,
      )
  })
})
