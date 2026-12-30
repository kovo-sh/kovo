/**
 * Gen10 W0 R2: seed adoption over multi-column-key rows (`lab-db-seed-adoption-keyed.ts`) plus sidecar isolation
 * through the cross-database entry (`lab-db-seed-adoption-run.ts` -> `partitionReachableDatabases`).
 * Rung 1, hermetic, `$0`, < 5s (real SQLite via node:sqlite behind the SANDBOX-RULE admission). Paired cases:
 *   - TP-1: a marker row of a composite-primary-key join table adopts by its single-column UNIQUE key (`pkCol` names
 *     that key); a keyless table's row adopts the same way;
 *   - Trap-1: a composite-key row with no single-column UNIQUE key (or a NULL one) refuses `row_unkeyed`, never the
 *     false `row_absent`;
 *   - Trap-2: the marker in an owner's single-key row AND in a multi-column-key row refuses `row_ambiguous` (two rows),
 *     never adopts the single-key row;
 *   - Trap-3: a multi-column-key row referencing another persona (or both) refuses `owner_fk_foreign`;
 *   - Trap-4: an unreachable sidecar DB is isolated (warning, never read): the primary's keyable multi-column-key row
 *     and an absent marker both refuse `database_unverified` (the sidecar may hold the marker too), while a refusal the
 *     primary already decided (`row_unkeyed`) stands.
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
const PRIMARY_FILE = '/srv/app/lab.db'
const SIDECAR_FILE = '/srv/app/telemetry.db'
const root = mkdtempSync(join(tmpdir(), 'kovo-gen10-multicol-'))
after(() => rmSync(root, { recursive: true, force: true }))

/** One app container whose SQLite discovery finds the primary DB and, when `sidecar`, a second DB whose CLI fails. */
function lab(dbFile: string, sidecar: boolean): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      if (argv[0] === 'ps') return argv.at(-1) === DOCKER_LABEL ? 'ctr-app\n' : ''
      if (argv[0] === 'inspect')
        return JSON.stringify([
          '/lab-app-1',
          [`DATABASE_URL=sqlite://${PRIMARY_FILE}`, `TELEMETRY_DB=${SIDECAR_FILE}`],
          '/srv',
        ])
      const listing = sqliteListing(argv, [PRIMARY_FILE, ...(sidecar ? [SIDECAR_FILE] : [])])
      if (listing !== null) return listing
      assert.equal(argv[2], 'sqlite3')
      if (argv.includes(SIDECAR_FILE)) throw new Error('sqlite3: unable to open database file')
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
const PEOPLE = [persona('alice'), persona('bob')]

const M = {
  keyedJoin: 'kovo_tc_6f1d2c3b4a5968778695a4b3c2d1e0f1',
  keyless: 'kovo_tc_0a1b2c3d4e5f60718293a4b5c6d7e8f9',
  unkeyedJoin: 'kovo_tc_9f8e7d6c5b4a39281706f5e4d3c2b1a0',
  nullKey: 'kovo_tc_1234abcd5678ef901234abcd5678ef90',
  twoRows: 'kovo_tc_aa11bb22cc33dd44ee55ff6600778899',
  twoKeyed: 'kovo_tc_5a5b5c5d5e5f60616263646566676869',
  foreignJoin: 'kovo_tc_77665544332211000011223344556677',
  sharedJoin: 'kovo_tc_c0ffeec0ffeec0ffeec0ffeec0ffee00',
  absent: 'kovo_tc_deadbeefdeadbeefdeadbeefdeadbeef',
} as const

const SCHEMA = `
  CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE);
  CREATE TABLE docs (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), title TEXT);
  -- A composite-key join row carrying its own single-column UNIQUE handle.
  CREATE TABLE doc_notes (doc_id INTEGER NOT NULL REFERENCES docs(id),
    user_id INTEGER NOT NULL REFERENCES users(id), handle TEXT UNIQUE, body TEXT, PRIMARY KEY (doc_id, user_id));
  -- A composite-key join row with no single-column key at all.
  CREATE TABLE doc_tags (doc_id INTEGER NOT NULL REFERENCES docs(id),
    user_id INTEGER NOT NULL REFERENCES users(id), label TEXT, PRIMARY KEY (doc_id, user_id));
  -- No declared primary key, one UNIQUE column.
  CREATE TABLE drafts (uid TEXT NOT NULL UNIQUE, user_id INTEGER NOT NULL REFERENCES users(id), body TEXT);
  -- A composite-key row referencing two personas.
  CREATE TABLE pairs (a_id INTEGER NOT NULL REFERENCES users(id), b_id INTEGER NOT NULL REFERENCES users(id),
    code TEXT UNIQUE, note TEXT, PRIMARY KEY (a_id, b_id));
  INSERT INTO users VALUES (1, 'alice@lab.test'), (2, 'bob@lab.test');
  INSERT INTO docs VALUES (10, 1, 'alice doc'), (20, 2, 'bob doc'), (11, 1, '${M.twoRows}');
  INSERT INTO doc_notes VALUES (10, 1, 'note-a1', '${M.keyedJoin}'), (20, 2, 'note-b1', '${M.foreignJoin}'),
    (11, 1, NULL, '${M.nullKey}'), (20, 1, 'note-a2', '${M.twoKeyed}');
  INSERT INTO doc_tags VALUES (10, 1, '${M.unkeyedJoin}'), (11, 1, '${M.twoRows}');
  INSERT INTO drafts VALUES ('draft-7', 1, '${M.keyless}');
  INSERT INTO pairs VALUES (1, 2, 'pair-1', '${M.sharedJoin}');
  INSERT INTO docs VALUES (12, 1, '${M.twoKeyed}');
`

function seeded(): string {
  const file = join(mkdtempSync(join(root, 'db-')), 'lab.sqlite')
  const db = new DatabaseSync(file)
  db.exec(`PRAGMA foreign_keys = ON;\n${SCHEMA}`)
  db.close()
  return file
}

async function adopt(marks: readonly (keyof typeof M)[], sidecar = false) {
  const outcome = await runLabSeedAdoption({
    exec: lab(seeded(), sidecar),
    scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
    personas: PEOPLE,
    requests: marks.map(k => ({ persona: 'alice', plaintext: M[k] })),
    ownerReadback: { kind: 'undeclared' },
    signal,
  })
  if (outcome.kind !== 'adopted') throw new Error(`adoption skipped: ${outcome.detail}`)
  return outcome
}

const brief = (r: LabSeedAdoptionRow): string =>
  r.status === 'adopted'
    ? `adopted:${r.table}:${r.pkCol}=${r.pk}:${r.markerCol}`
    : `refused:${r.reason}:${r.table ?? '-'}`

describe('multi-column-key row adoption', () => {
  test('TP-1: a composite-key join row and a keyless row adopt by their single-column UNIQUE key', async () => {
    const outcome = await adopt(['keyedJoin', 'keyless'])
    assert.deepEqual(outcome.rows.map(brief), [
      'adopted:doc_notes:handle=note-a1:body',
      'adopted:drafts:uid=draft-7:body',
    ])
    assert.deepEqual(outcome.unreachable, [])
    const custody = outcome.adoptedRowsByPersona.get('alice') ?? []
    assert.deepEqual(
      custody.map(r =>
        'pkCol' in r ? [r.table, r.pkCol, r.pk, r.fkParents.map(e => e.fkCol)] : r,
      ),
      [
        ['doc_notes', 'handle', 'note-a1', ['user_id']],
        ['drafts', 'uid', 'draft-7', ['user_id']],
      ],
    )
  })

  test('Trap-1: a row with no (or a NULL) single-column key refuses row_unkeyed, never row_absent', async () => {
    const outcome = await adopt(['unkeyedJoin', 'nullKey', 'absent'])
    assert.deepEqual(outcome.rows.map(brief), [
      'refused:row_unkeyed:doc_tags',
      'refused:row_unkeyed:doc_notes',
      'refused:row_absent:-',
    ])
    assert.equal(outcome.adoptedRowsByPersona.size, 0)
  })

  test('Trap-2: a second, multi-column-key row holding the marker keeps it row_ambiguous', async () => {
    const outcome = await adopt(['twoRows', 'twoKeyed'])
    // `docs` 11 is alice's own single-key row: the unkeyed `doc_tags` row (and, for `twoKeyed`, alice's own keyed
    // `doc_notes` row under bob's doc) is a second row, so neither adopts.
    assert.deepEqual(outcome.rows.map(brief), [
      'refused:row_ambiguous:-',
      'refused:row_ambiguous:-',
    ])
    assert.equal(outcome.adoptedRowsByPersona.size, 0)
  })

  test('Trap-3: a multi-column-key row referencing another persona refuses owner_fk_foreign', async () => {
    const outcome = await adopt(['foreignJoin', 'sharedJoin'])
    assert.deepEqual(outcome.rows.map(brief), [
      'refused:owner_fk_foreign:doc_notes',
      'refused:owner_fk_foreign:pairs',
    ])
    assert.equal(outcome.adoptedRowsByPersona.size, 0)
  })
})

describe('sidecar isolation through the cross-database entry', () => {
  test('Trap-4: an unchecked sidecar vetoes adoption and absence; a decided refusal stands', async () => {
    const outcome = await adopt(['keyedJoin', 'absent', 'unkeyedJoin'], true)
    assert.deepEqual(outcome.rows.map(brief), [
      'refused:database_unverified:doc_notes',
      'refused:database_unverified:-',
      'refused:row_unkeyed:doc_tags',
    ])
    assert.equal(outcome.unreachable.length, 1)
    assert.ok(outcome.unreachable[0]!.startsWith(`sqlite@ctr-app:${SIDECAR_FILE}: `))
    assert.equal(outcome.adoptedRowsByPersona.size, 0)
  })
})
