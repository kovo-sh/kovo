/**
 * Seed adoption P3a: the multi-hop ownership walk traverses pure FK link tables past hop 1
 * (`lab-db-seed-adoption-fk-walk.ts` `isPureLink`), tenant-root-only. Rung 1, hermetic, `$0`, < 5s (real SQLite via
 * node:sqlite behind the SANDBOX-RULE admission, in-process `runLabSeedAdoption`).
 *
 * `orgs` is the proven exclusive tenant-root table (alice -> org 1, bob -> org 2; org 3 no persona holds). Every marker
 * row's own FKs reach no owner row (hop 1), so only the walk decides:
 *   - TP1 `event_questions -> events <- events_orgs -> orgs`: a key-less join of FK columns only, to org 1 alone: adopts;
 *   - TP2 `doc_pages -> docs <- docs_orgs -> orgs`: composite primary key of both FKs, to org 1 alone: adopts;
 *   - FP1 `item_notes -> items <- item_favorites -> users`: a pure link to alice's identity row (a bookmark), never a
 *     tenant root: refuses;
 *   - FP2 an event linked to org 1 AND bob's org 2 (shared across tenants): refuses `owner_fk_foreign`;
 *   - FP3 `folder_files -> folders <- folder_shares -> orgs` with a `role` column: no pure link, refuses;
 *   - FP4 with carol unresolved, an event linked to org 1 AND org 3 (possibly carol's tenant root) refuses `U4`; the
 *     same event refuses `U6` once every outsider resolves (org 3 breaks the link's owner-root exclusivity).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import type { LabPlantPersona } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import {
  type LabSeedAdoptionRow,
  type OwnerFkUnprovenReason,
} from '../src/server/runtime/lab/lab-db-seed-adoption.ts'
import { runLabSeedAdoption } from '../src/server/runtime/lab/lab-db-seed-adoption-run.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { sqliteListing } from './helpers/sqlite-archives.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const DOCKER_LABEL = 'label=com.docker.compose.project=lab'
const CONTAINER_DB_FILE = '/srv/app/lab.db'
const root = mkdtempSync(join(tmpdir(), 'kovo-db-adopt-p3a-'))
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
const [ALICE, BOB, CAROL] = [persona('alice'), persona('bob'), persona('carol')]

const M = {
  keylessLink: 'kovo_tc_e8dcd045043fe17c911f32bff4a2a742',
  compositeLink: 'kovo_tc_2bb7b738fb02e0b85cb19c0556708f07',
  bookmark: 'kovo_tc_267caced9f037d5129dbea941e390796',
  crossTenant: 'kovo_tc_18e6363f8731a89e7e976499a4c2eb9e',
  impureLink: 'kovo_tc_680b39f4c3cbdb9110824838e089b425',
  thirdOrgLink: 'kovo_tc_dc87e2bb9f5c5df3e3e450bc8219ad99',
  unlinked: 'kovo_tc_17475d4055b1030bf1efad9ffb782ecf',
  bobOnlyLink: 'kovo_tc_03e4e9fc2e110f8c0ee932a4f92b8d89',
} as const

const SCHEMA = `
  CREATE TABLE orgs (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
  CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(255) NOT NULL UNIQUE,
    org_id INTEGER NOT NULL REFERENCES orgs(id));
  CREATE TABLE events (id INTEGER PRIMARY KEY, title TEXT);
  CREATE TABLE event_questions (id INTEGER PRIMARY KEY, body TEXT NOT NULL,
    event_id INTEGER NOT NULL REFERENCES events(id));
  CREATE TABLE events_orgs (event_id INTEGER NOT NULL REFERENCES events(id),
    org_id INTEGER NOT NULL REFERENCES orgs(id));
  CREATE TABLE docs (id INTEGER PRIMARY KEY, title TEXT);
  CREATE TABLE doc_pages (id INTEGER PRIMARY KEY, body TEXT NOT NULL, doc_id INTEGER NOT NULL REFERENCES docs(id));
  CREATE TABLE docs_orgs (doc_id INTEGER NOT NULL REFERENCES docs(id), org_id INTEGER NOT NULL REFERENCES orgs(id),
    PRIMARY KEY (doc_id, org_id));
  CREATE TABLE items (id INTEGER PRIMARY KEY, title TEXT);
  CREATE TABLE item_notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL, item_id INTEGER NOT NULL REFERENCES items(id));
  CREATE TABLE item_favorites (item_id INTEGER NOT NULL REFERENCES items(id),
    user_id INTEGER NOT NULL REFERENCES users(id), PRIMARY KEY (item_id, user_id));
  CREATE TABLE folders (id INTEGER PRIMARY KEY, title TEXT);
  CREATE TABLE folder_files (id INTEGER PRIMARY KEY, body TEXT NOT NULL,
    folder_id INTEGER NOT NULL REFERENCES folders(id));
  CREATE TABLE folder_shares (folder_id INTEGER NOT NULL REFERENCES folders(id),
    org_id INTEGER NOT NULL REFERENCES orgs(id), role TEXT NOT NULL, PRIMARY KEY (folder_id, org_id));
  INSERT INTO orgs VALUES (1, 'org one'), (2, 'org two'), (3, 'org three');
  INSERT INTO users VALUES (5101, 'alice@lab.test', 1), (5102, 'bob@lab.test', 2);
  INSERT INTO events VALUES (11, 'e-a'), (12, 'e-shared'), (13, 'e-third'), (14, 'e-none'), (15, 'e-b');
  INSERT INTO events_orgs VALUES (11, 1), (12, 1), (12, 2), (13, 1), (13, 3), (15, 2);
  INSERT INTO event_questions VALUES (111, '${M.keylessLink}', 11), (112, '${M.crossTenant}', 12),
    (113, '${M.thirdOrgLink}', 13), (114, '${M.unlinked}', 14), (115, '${M.bobOnlyLink}', 15);
  INSERT INTO docs VALUES (21, 'd-a');
  INSERT INTO docs_orgs VALUES (21, 1);
  INSERT INTO doc_pages VALUES (211, '${M.compositeLink}', 21);
  INSERT INTO items VALUES (31, 'i-a');
  INSERT INTO item_favorites VALUES (31, 5101);
  INSERT INTO item_notes VALUES (311, '${M.bookmark}', 31);
  INSERT INTO folders VALUES (41, 'f-a');
  INSERT INTO folder_shares VALUES (41, 1, 'owner');
  INSERT INTO folder_files VALUES (411, '${M.impureLink}', 41);
`

/** Each alice marker's settled row by marker key (adopted rows as `adopted:<table>:<pk>`). */
async function adopt(personas: readonly LabPlantPersona[]) {
  const file = join(mkdtempSync(join(root, 'db-')), 'lab.sqlite')
  const db = new DatabaseSync(file)
  db.exec(`PRAGMA foreign_keys = ON;\n${SCHEMA}`)
  db.close()
  const marks = Object.keys(M) as (keyof typeof M)[]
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
  return Object.fromEntries(
    marks.map((k, i) => {
      const r = outcome.rows[i]!
      return [k, r.status === 'adopted' ? `adopted:${r.table}:${r.pk}` : r] as const
    }),
  )
}

const refusedIn = (table: string) => ({ persona: 'alice', status: 'refused', table }) as const
/** An `owner_fk_unproven` row: its sub-reason and `blockedBy` (unresolved outsiders, the tables that stopped it). */
const unproven = (
  table: string,
  unprovenReason: OwnerFkUnprovenReason,
  tables: readonly string[],
  unresolvedOutsiders: readonly string[] = [],
): LabSeedAdoptionRow => ({
  ...refusedIn(table),
  reason: 'owner_fk_unproven',
  unprovenReason,
  blockedBy: { unresolvedOutsiders, tables },
})
const foreign = (table: string): LabSeedAdoptionRow => ({
  ...refusedIn(table),
  reason: 'owner_fk_foreign',
})

describe('seed adoption P3a pure link-table traversal (tenant-root-only)', () => {
  test('every outsider resolved: only an exclusive owner-tenant-root pure link adopts', async () => {
    assert.deepEqual(await adopt([ALICE, BOB]), {
      keylessLink: 'adopted:event_questions:111',
      compositeLink: 'adopted:doc_pages:211',
      bookmark: unproven('item_notes', 'U6', ['items', 'users']),
      crossTenant: foreign('event_questions'),
      impureLink: unproven('folder_files', 'U6', ['folders']),
      thirdOrgLink: unproven('event_questions', 'U6', ['events', 'orgs']),
      unlinked: unproven('event_questions', 'U6', ['events']),
      bobOnlyLink: foreign('event_questions'),
    })
  })

  test('carol unresolved: a link to a non-owner principal row refuses U4; a bookmark never proves a root', async () => {
    assert.deepEqual(await adopt([ALICE, BOB, CAROL]), {
      keylessLink: 'adopted:event_questions:111',
      compositeLink: 'adopted:doc_pages:211',
      bookmark: unproven('item_notes', 'U5', ['items', 'users'], ['carol']),
      crossTenant: foreign('event_questions'),
      impureLink: unproven('folder_files', 'U5', ['folders'], ['carol']),
      thirdOrgLink: unproven('event_questions', 'U4', ['orgs'], ['carol']),
      unlinked: unproven('event_questions', 'U5', ['events'], ['carol']),
      bobOnlyLink: foreign('event_questions'),
    })
  })
})
