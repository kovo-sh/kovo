/**
 * Seed adoption `owner_fk_unproven` sub-reason telemetry (`OwnerFkUnprovenReason` `U1`-`U7`; `U7` is pinned by
 * `tests/db-adopt-rule3-soundness.test.ts`). Rung 1, hermetic, `$0`,
 * < 5s (real SQLite via node:sqlite behind the SANDBOX-RULE admission, in-process `runLabSeedAdoption`).
 *
 * Every refusal keeps its top-level reason `owner_fk_unproven` (zero verdict flips): the sub-reason only names which
 * rule-5/6 condition refused, so each row below pins both the unchanged verdict and its code:
 *   - `U1`: the marker row is a non-owner user row while `carol` (outsider) is unresolved;
 *   - `U2`: a direct FK parent is that non-owner user row, even beside a direct owner FK (the creator guard);
 *   - `U3`: no tenant root is provable (no tenant-root table), so the walk has nothing the owner could reach;
 *   - `U4`: the walk reaches the non-owner user row / an unattributed org (2 hops);
 *   - `U5`: the walk reaches only alice's identity row, never her tenant root (the same row adopts once all resolve);
 *   - `U6`: every outsider resolved, but the walk reaches no anchor (an unattributed org, an FK-less row).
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
import { assertNever } from '../src/shared/run-status.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { sqliteListing } from './helpers/sqlite-archives.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const DOCKER_LABEL = 'label=com.docker.compose.project=lab'
const CONTAINER_DB_FILE = '/srv/app/lab.db'
const root = mkdtempSync(join(tmpdir(), 'kovo-db-adopt-p0-'))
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
  twoHop: 'kovo_tc_9a1b2c3d4e5f60718293a4b5c6d7e8f0',
  unknownUser: 'kovo_tc_6d4e5f60718293a4b5c6d7e8f9a0b1c3',
  unknownAssignee: 'kovo_tc_8b2c3d4e5f60718293a4b5c6d7e8f9a1',
  ownerAndCreator: 'kovo_tc_3a70718293a4b5c6d7e8f9a0b1c2d3e4',
  deepAssignee: 'kovo_tc_4f60718293a4b5c6d7e8f9a0b1c2d3e5',
  thirdOrg: 'kovo_tc_7c3d4e5f60718293a4b5c6d7e8f9a0b2',
  viaIdentity: 'kovo_tc_2b818293a4b5c6d7e8f9a0b1c2d3e4f5',
  fkLess: 'kovo_tc_1c928293a4b5c6d7e8f9a0b1c2d3e4f6',
} as const

/** `orgs` is the proven exclusive tenant-root table (alice -> org 1, bob -> org 2); user 5103 no persona resolves. */
const ROOTED = `
  CREATE TABLE orgs (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
  CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(255) NOT NULL UNIQUE, bio TEXT,
    org_id INTEGER NOT NULL REFERENCES orgs(id));
  CREATE TABLE projects (id INTEGER PRIMARY KEY, title TEXT, org_id INTEGER NOT NULL REFERENCES orgs(id));
  CREATE TABLE tasks (id INTEGER PRIMARY KEY, body TEXT NOT NULL,
    project_id INTEGER NOT NULL REFERENCES projects(id), assignee_id INTEGER REFERENCES users(id));
  CREATE TABLE subtasks (id INTEGER PRIMARY KEY, body TEXT NOT NULL, task_id INTEGER NOT NULL REFERENCES tasks(id));
  CREATE TABLE loans (id INTEGER PRIMARY KEY, body TEXT NOT NULL,
    owner_id INTEGER NOT NULL REFERENCES users(id), creator_id INTEGER NOT NULL REFERENCES users(id));
  CREATE TABLE folders (id INTEGER PRIMARY KEY, holder_id INTEGER NOT NULL REFERENCES users(id));
  CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL, folder_id INTEGER NOT NULL REFERENCES folders(id));
  CREATE TABLE memos (id INTEGER PRIMARY KEY, body TEXT NOT NULL);
  INSERT INTO orgs VALUES (1, 'org one'), (2, 'org two'), (3, 'org three');
  INSERT INTO users VALUES (5101, 'alice@lab.test', NULL, 1), (5102, 'bob@lab.test', NULL, 2),
    (5103, 'staff@lab.test', '${M.unknownUser}', 1);
  INSERT INTO projects VALUES (601, 'p-a', 1), (602, 'p-b', 2), (603, 'p-c', 3);
  INSERT INTO tasks VALUES (801, '${M.twoHop}', 601, NULL), (802, '${M.unknownAssignee}', 601, 5103),
    (803, '${M.thirdOrg}', 603, NULL), (805, 'plain', 601, 5103);
  INSERT INTO subtasks VALUES (901, '${M.deepAssignee}', 805);
  INSERT INTO loans VALUES (701, '${M.ownerAndCreator}', 5101, 5103);
  INSERT INTO folders VALUES (401, 5101);
  INSERT INTO notes VALUES (301, '${M.viaIdentity}', 401);
  INSERT INTO memos VALUES (201, '${M.fkLess}');
`

/** No tenant-root table at all: alice's identity row is provable, no tenant root ever is. */
const ROOTLESS = `
  CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(255) NOT NULL UNIQUE);
  CREATE TABLE folders (id INTEGER PRIMARY KEY, holder_id INTEGER NOT NULL REFERENCES users(id));
  CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL, folder_id INTEGER NOT NULL REFERENCES folders(id));
  INSERT INTO users VALUES (5101, 'alice@lab.test'), (5102, 'bob@lab.test');
  INSERT INTO folders VALUES (401, 5101);
  INSERT INTO notes VALUES (301, '${M.viaIdentity}', 401);
`

/** Each alice marker's settled row by marker key (adopted rows as `adopted:<table>:<pk>`). */
async function adopt(
  schema: string,
  personas: readonly LabPlantPersona[],
  marks: readonly (keyof typeof M)[],
) {
  const file = join(mkdtempSync(join(root, 'db-')), 'lab.sqlite')
  const db = new DatabaseSync(file)
  db.exec(`PRAGMA foreign_keys = ON;\n${schema}`)
  db.close()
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
  return new Map(
    marks.map((k, i) => {
      const r = outcome.rows[i]!
      return [k, r.status === 'adopted' ? `adopted:${r.table}:${r.pk}` : r] as const
    }),
  )
}

/**
 * The unchanged `owner_fk_unproven` verdict row plus its sub-reason and `blockedBy` telemetry (the tables that stopped
 * the proof; the unresolved outsider handles).
 */
const unproven = (
  table: string,
  unprovenReason: OwnerFkUnprovenReason,
  tables: readonly string[],
  unresolvedOutsiders: readonly string[] = ['carol'],
): LabSeedAdoptionRow => ({
  persona: 'alice',
  status: 'refused',
  reason: 'owner_fk_unproven',
  unprovenReason,
  blockedBy: { unresolvedOutsiders, tables },
  table,
})

/** Exhaustive over the taxonomy: a new code fails the build here until this table names its pinning row. */
function pinnedBy(code: OwnerFkUnprovenReason): string {
  switch (code) {
    case 'U1':
      return 'unknownUser'
    case 'U2':
      return 'unknownAssignee'
    case 'U3':
      return 'viaIdentity (rootless)'
    case 'U4':
      return 'deepAssignee'
    case 'U5':
      return 'viaIdentity'
    case 'U6':
      return 'thirdOrg (all resolved)'
    case 'U7':
      return 'sharedUnanchored (tests/db-adopt-rule3-soundness.test.ts)'
    default:
      return assertNever(code, 'OwnerFkUnprovenReason')
  }
}

describe('seed adoption owner_fk_unproven sub-reasons (U1-U6)', () => {
  test('carol unresolved: hop-1 U1 / U2 and walk U4 / U5 refuse; the tenant-root-only row still adopts', async () => {
    const rows = await adopt(
      ROOTED,
      [ALICE, BOB, CAROL],
      [
        'twoHop',
        'unknownUser',
        'unknownAssignee',
        'ownerAndCreator',
        'deepAssignee',
        'thirdOrg',
        'viaIdentity',
      ],
    )
    assert.deepEqual(Object.fromEntries(rows), {
      twoHop: 'adopted:tasks:801',
      unknownUser: unproven('users', 'U1', ['users']),
      unknownAssignee: unproven('tasks', 'U2', ['users']),
      // A direct owner FK never outranks a non-owner principal parent (the unresolved-outsider creator guard).
      ownerAndCreator: unproven('loans', 'U2', ['users']),
      deepAssignee: unproven('subtasks', 'U4', ['users']),
      thirdOrg: unproven('tasks', 'U4', ['orgs']),
      viaIdentity: unproven('notes', 'U5', ['folders', 'users']),
    })
  })

  test('carol unresolved, no tenant root provable: a row without a direct owner FK refuses U3', async () => {
    const rows = await adopt(ROOTLESS, [ALICE, BOB, CAROL], ['viaIdentity'])
    assert.deepEqual(rows.get('viaIdentity'), unproven('notes', 'U3', ['folders']))
  })

  test('every outsider resolved: an anchorless walk refuses U6; the identity-row walk adopts', async () => {
    const rows = await adopt(ROOTED, [ALICE, BOB], ['thirdOrg', 'fkLess', 'viaIdentity'])
    assert.deepEqual(Object.fromEntries(rows), {
      thirdOrg: unproven('tasks', 'U6', ['orgs', 'projects'], []),
      fkLess: unproven('memos', 'U6', [], []),
      viaIdentity: 'adopted:notes:301',
    })
    const rootless = await adopt(ROOTLESS, [ALICE, BOB], ['viaIdentity'])
    assert.equal(rootless.get('viaIdentity'), 'adopted:notes:301')
  })

  test('the taxonomy is closed: every code names a pinning row above', () => {
    const codes: readonly OwnerFkUnprovenReason[] = ['U1', 'U2', 'U3', 'U4', 'U5', 'U6', 'U7']
    assert.equal(new Set(codes.map(pinnedBy)).size, 7)
  })
})
