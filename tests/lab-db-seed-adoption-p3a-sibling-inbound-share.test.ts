/**
 * Seed adoption P3a: a pure link table proves ownership of a row past hop 1 only when no sibling inbound referrer of
 * that row reaches another tenant (`lab-db-seed-adoption-fk-walk.ts` `continuations` + `inbound`). Rung 1, hermetic,
 * `$0`, < 5s (real SQLite via node:sqlite behind the SANDBOX-RULE admission, in-process `runLabSeedAdoption`).
 *
 * `orgs` is the proven exclusive tenant-root table (alice -> org 1, bob -> org 2; org 3 no persona holds). Every marker
 * row's own FKs reach no owner row (hop 1); each parent row is linked to org 1 alone through a pure link table:
 *   - FP1 `project_tasks -> projects <- project_members(id, user_id)`: a single-primary-key referrer naming bob refuses
 *     `owner_fk_foreign` (clean twin: the member is alice, adopts);
 *   - FP2 `board_cards -> boards <- board_shares(role) -> orgs`: an impure share to bob's org 2 refuses
 *     `owner_fk_foreign` (clean twin: the share is to org 1, adopts);
 *   - FP3 with carol unresolved, the impure share to org 3 refuses `U4`; once every outsider resolves, org 3 is no
 *     persona's (the hop-1 membership rule: a referrer reaching no anchor blocks nothing) and the row adopts.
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
const root = mkdtempSync(join(tmpdir(), 'kovo-db-adopt-p3a-sib-'))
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
  memberForeign: 'kovo_tc_5d1f0a2b6c7e4f8091a2b3c4d5e6f701',
  memberOwn: 'kovo_tc_5d1f0a2b6c7e4f8091a2b3c4d5e6f702',
  shareForeign: 'kovo_tc_5d1f0a2b6c7e4f8091a2b3c4d5e6f703',
  shareOwn: 'kovo_tc_5d1f0a2b6c7e4f8091a2b3c4d5e6f704',
  shareThird: 'kovo_tc_5d1f0a2b6c7e4f8091a2b3c4d5e6f705',
} as const

const SCHEMA = `
  CREATE TABLE orgs (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
  CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(255) NOT NULL UNIQUE,
    org_id INTEGER NOT NULL REFERENCES orgs(id));
  CREATE TABLE projects (id INTEGER PRIMARY KEY, title TEXT);
  CREATE TABLE project_tasks (id INTEGER PRIMARY KEY, body TEXT NOT NULL,
    project_id INTEGER NOT NULL REFERENCES projects(id));
  CREATE TABLE projects_orgs (project_id INTEGER NOT NULL REFERENCES projects(id),
    org_id INTEGER NOT NULL REFERENCES orgs(id), PRIMARY KEY (project_id, org_id));
  CREATE TABLE project_members (id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL REFERENCES projects(id),
    user_id INTEGER NOT NULL REFERENCES users(id));
  CREATE TABLE boards (id INTEGER PRIMARY KEY, title TEXT);
  CREATE TABLE board_cards (id INTEGER PRIMARY KEY, body TEXT NOT NULL,
    board_id INTEGER NOT NULL REFERENCES boards(id));
  CREATE TABLE boards_orgs (board_id INTEGER NOT NULL REFERENCES boards(id),
    org_id INTEGER NOT NULL REFERENCES orgs(id), PRIMARY KEY (board_id, org_id));
  CREATE TABLE board_shares (board_id INTEGER NOT NULL REFERENCES boards(id),
    org_id INTEGER NOT NULL REFERENCES orgs(id), role TEXT NOT NULL, PRIMARY KEY (board_id, org_id));
  INSERT INTO orgs VALUES (1, 'org one'), (2, 'org two'), (3, 'org three');
  INSERT INTO users VALUES (5101, 'alice@lab.test', 1), (5102, 'bob@lab.test', 2);
  INSERT INTO projects VALUES (11, 'p-shared'), (12, 'p-own');
  INSERT INTO projects_orgs VALUES (11, 1), (12, 1);
  INSERT INTO project_members VALUES (1101, 11, 5102), (1201, 12, 5101);
  INSERT INTO project_tasks VALUES (111, '${M.memberForeign}', 11), (121, '${M.memberOwn}', 12);
  INSERT INTO boards VALUES (21, 'b-shared'), (22, 'b-own'), (23, 'b-third');
  INSERT INTO boards_orgs VALUES (21, 1), (22, 1), (23, 1);
  INSERT INTO board_shares VALUES (21, 2, 'viewer'), (22, 1, 'viewer'), (23, 3, 'viewer');
  INSERT INTO board_cards VALUES (211, '${M.shareForeign}', 21), (221, '${M.shareOwn}', 22),
    (231, '${M.shareThird}', 23);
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

describe('seed adoption P3a link proof reads sibling inbound shares', () => {
  test('every outsider resolved: a sibling referrer reaching bob refuses, an owner-only twin adopts', async () => {
    assert.deepEqual(await adopt([ALICE, BOB]), {
      memberForeign: foreign('project_tasks'),
      memberOwn: 'adopted:project_tasks:121',
      shareForeign: foreign('board_cards'),
      shareOwn: 'adopted:board_cards:221',
      shareThird: 'adopted:board_cards:231',
    })
  })

  test('carol unresolved: an impure share to a non-owner principal row refuses U4', async () => {
    assert.deepEqual(await adopt([ALICE, BOB, CAROL]), {
      memberForeign: foreign('project_tasks'),
      memberOwn: 'adopted:project_tasks:121',
      shareForeign: foreign('board_cards'),
      shareOwn: 'adopted:board_cards:221',
      shareThird: unproven('board_cards', 'U4', ['orgs'], ['carol']),
    })
  })
})
