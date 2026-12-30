/**
 * P1 proof (db-row-snapshot `mergedLink`, fail-open): a same-table frontier sibling that two capture targets' walks
 * attest as `owned` by DIFFERENT owners must stay `owner_fk_unproven` (U6) in the capture's signed `links`, whatever
 * the target walk order. Two same-tenant personas (alice, dave) share the tenant root `orgs:1`, so the sibling note
 * `notes:4` (FK only to that root) is live-`owned` under either claimed owner. Over a real SQLite file through the
 * production `createDbPlant` -> `captureDbRowSnapshot` (`node:sqlite` stands in for `docker exec <db> sqlite3`).
 * H2-5 / H2-8: a deleted target keeps its surviving FK ancestors and siblings in the next read's `links`, each read live,
 * and the mutation delta covers `links`. Synthetic names only.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import { createDbPlant, type DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import {
  captureDbRowSnapshot,
  type DbReadContext,
  type DbRowTarget,
} from '../src/server/runtime/lab/db-row-snapshot.ts'
import {
  signHostDbRowSnapshotFact,
  type DbRowObservation,
  type HostDbRowSnapshotFact,
} from '../src/server/host-db-snapshot-log.ts'
import { frameStable } from '../src/server/kernel/causal/frame-stable.ts'
import { indexSnapshot } from '../src/server/kernel/causal/db-row-ownership.ts'
import {
  captureDbMutationDelta,
  changedTablesOf,
} from '../src/server/runtime/lab/lab-db-mutation-delta.ts'
import { sealedCapture } from '../src/server/verify/coding-prove/prove-db-bracket-seal.ts'
import type { LabPlantPersona } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const PERSONAS: readonly LabPlantPersona[] = [
  { handle: 'alice', tenant: 'tenant_a', identities: ['alice'] },
  { handle: 'dave', tenant: 'tenant_a', identities: ['dave'] },
  { handle: 'bob', tenant: 'tenant_b', identities: ['bob'] },
]
const ALICE = { principal: 'alice', tenant: 'tenant_a' }
const DAVE = { principal: 'dave', tenant: 'tenant_a' }

const dir = mkdtempSync(join(tmpdir(), 'db-snap-owner-conflict-'))
after(() => rmSync(dir, { recursive: true, force: true }))

let seq = 0
function seedDb(): string {
  const file = join(dir, `lab-${++seq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE orgs (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL,
      org_id INTEGER NOT NULL REFERENCES orgs(id));
    CREATE TABLE sessions (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id));
    CREATE TABLE notes (id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL REFERENCES orgs(id), title TEXT NOT NULL);
    INSERT INTO orgs (id, name) VALUES (1, 'org-a'), (2, 'org-b');
    INSERT INTO users (id, username, org_id) VALUES (101, 'alice', 1), (102, 'dave', 1), (103, 'bob', 2);
    INSERT INTO notes (id, org_id, title) VALUES (1, 1, 'n1'), (2, 1, 'n2'), (3, 1, 'n3'), (4, 1, 'shared-sibling');
  `)
  db.close()
  return file
}

function sqliteExecutor(): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      const db = new DatabaseSync(argv.at(-2)!, { readOnly: argv.includes('-readonly') })
      try {
        return printedRows(db, argv.at(-1)!)
      } finally {
        db.close()
      }
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
}

async function siblingOwner(targets: readonly DbRowTarget[]) {
  const plant = createDbPlant(
    { engine: 'sqlite', container: 'lab-db', file: seedDb() },
    sqliteExecutor(),
  )
  const signal = new AbortController().signal
  const graph = await plant.introspect(signal)
  const out = await captureDbRowSnapshot(plant, targets, { personas: PERSONAS }, signal, graph)
  assert.equal(out.capture.kind, 'complete', JSON.stringify(out.capture))
  if (out.capture.kind !== 'complete') throw new Error('unreachable')
  const link = out.capture.links.find(l => l.table === 'notes' && l.pk === '4')
  assert.ok(link, 'the shared sibling rides the grant frontier')
  return link.owner
}

const t = (pk: string, owner: typeof ALICE): DbRowTarget => ({ table: 'notes', pk, owner })
const U6 = { kind: 'owner_fk_unproven', reason: 'U6' }

describe('captureDbRowSnapshot: a frontier sibling attested owned by two different owners', () => {
  it('positive control: one owner across every walk keeps the sibling owned', async () => {
    assert.deepEqual(await siblingOwner([t('1', ALICE), t('3', ALICE)]), {
      kind: 'owned',
      ...ALICE,
    })
  })

  it('walk order alice, alice, dave leaves the conflicting sibling unproven (U6)', async () => {
    assert.deepEqual(await siblingOwner([t('1', ALICE), t('2', ALICE), t('3', DAVE)]), U6)
  })

  it('walk order alice, dave, alice also leaves it unproven: a later owned copy never erases the conflict', async () => {
    assert.deepEqual(await siblingOwner([t('1', ALICE), t('2', DAVE), t('3', ALICE)]), U6)
  })

  it('every walk-order permutation settles the same custody (conflict U6, single owner owned)', async () => {
    const perms = <T>(xs: readonly T[]): T[][] =>
      xs.length <= 1
        ? [[...xs]]
        : xs.flatMap((x, i) => perms(xs.filter((_, j) => j !== i)).map(p => [x, ...p]))
    for (const order of perms([t('1', ALICE), t('2', ALICE), t('3', DAVE)]))
      assert.deepEqual(await siblingOwner(order), U6, JSON.stringify(order))
    for (const order of perms([t('1', DAVE), t('2', DAVE), t('3', DAVE)]))
      assert.deepEqual(await siblingOwner(order), { kind: 'owned', ...DAVE }, JSON.stringify(order))
  })
})

const KEY = 'k'.repeat(64)
const TASK: DbRowTarget = { table: 'tasks', pk: '1', owner: ALICE }

/** One task under a project no bracket row names, read before and after `sql` ran. */
async function aroundWrite(sql: string, setup = '') {
  const file = join(dir, `lab-${++seq}.sqlite`)
  const exec = (text: string): void => {
    const db = new DatabaseSync(file)
    db.exec(text)
    db.close()
  }
  exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);
    CREATE TABLE projects (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), title TEXT,
      touched_at DATETIME);
    CREATE TABLE tasks (id INTEGER PRIMARY KEY, project_id INTEGER REFERENCES projects(id), title TEXT);
    CREATE TABLE comments (id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL REFERENCES projects(id),
      task_id INTEGER REFERENCES tasks(id) ON DELETE CASCADE, body TEXT);
    INSERT INTO users VALUES (101, 'alice'), (102, 'dave'), (103, 'bob');
    INSERT INTO projects VALUES (7, 101, 'p7', '2026-12-01T00:00:00Z'), (8, 101, 'p8', NULL);
    INSERT INTO tasks VALUES (1, 7, 't1'), (2, 7, 't2');
    INSERT INTO comments VALUES (50, 7, 2, 'kept'); ${setup}`)
  const plant = createDbPlant({ engine: 'sqlite', container: 'lab-db', file }, sqliteExecutor())
  const signal = new AbortController().signal
  const graph = await plant.introspect(signal)
  const read = async (
    phase: 's1' | 's2',
    context: DbReadContext,
  ): Promise<HostDbRowSnapshotFact> => {
    const out = await captureDbRowSnapshot(plant, [TASK], context, signal, graph)
    const at = phase === 's1' ? 1 : 3
    return signHostDbRowSnapshotFact(
      {
        snapshotId: `epoch:${phase}`,
        epochId: 'epoch',
        phase,
        ownershipDigest: out.ownershipDigest,
        span: { startOrder: at, endOrder: at + 1 },
        catalogDigest: out.catalogDigest,
        tables: out.tables,
        capture: sealedCapture(out.capture),
      },
      KEY,
    )
  }
  const pre = await read('s1', { personas: PERSONAS })
  exec(`PRAGMA foreign_keys = ${sql.includes('projects WHERE') ? 'OFF' : 'ON'}; ${sql}`)
  const post = await read('s2', { personas: PERSONAS, lastPresent: rowsOf(pre, 'rows') })
  return { pre, post, unhinted: await read('s2', { personas: PERSONAS }) }
}

function rowsOf(fact: HostDbRowSnapshotFact, part: 'rows' | 'links'): readonly DbRowObservation[] {
  assert.equal(fact.capture.kind, 'complete', JSON.stringify(fact.capture))
  return fact.capture.kind === 'complete' ? (fact.capture[part] ?? []) : []
}
const linkKeys = (fact: HostDbRowSnapshotFact): string[] =>
  rowsOf(fact, 'links').map(r => `${r.table}:${r.pk}`)

function frameOf(...facts: readonly HostDbRowSnapshotFact[]) {
  return frameStable(
    facts.map(f => {
      const read = indexSnapshot(f, KEY)
      if (typeof read === 'string') return assert.fail(read)
      return read
    }),
  )
}

function deltaOf(pre: HostDbRowSnapshotFact, post: HostDbRowSnapshotFact) {
  const input = {
    probeExchangeId: 'ex-probe',
    universe: { kind: 'canonical' },
    stateIsolation: 'db_reset_dirty_heap',
    attribution: 'quiesced_canonical',
    ambientTables: [],
  } as const
  const { capture } = captureDbMutationDelta({ ...input, pre, post }, KEY)
  if (capture.kind !== 'complete') return capture
  return capture.rows.map(r => `${r.mutation} ${r.table}:${r.pk}`)
}

const MOVED = { kind: 'moved' }

describe('a deleted target keeps its surviving frontier (H2-5), and the delta covers it (H2-8)', () => {
  it('delete alone: the parent and the sibling survive, the frame is stable, one row is deleted', async () => {
    const { pre, post, unhinted } = await aroundWrite('DELETE FROM tasks WHERE id = 1;')
    assert.equal(rowsOf(post, 'rows')[0]!.presence, 'absent')
    assert.deepEqual(rowsOf(post, 'rows')[0]!.owner, { kind: 'no_owner_fk' })
    for (const key of ['projects:7', 'tasks:2', 'comments:50'])
      assert.ok(linkKeys(post).includes(key), key)
    assert.deepEqual(rowsOf(post, 'links'), rowsOf(pre, 'links'))
    assert.deepEqual(frameOf(pre, post), { kind: 'stable' })
    assert.deepEqual(deltaOf(pre, post), ['deleted tasks:1'])
    // The same read without the earlier observation walks nothing around the gone row.
    assert.deepEqual(frameOf(pre, unhinted), MOVED)
  })

  it('delete plus an inserted child comment: both rows are in the delta, and the comment moves the frame', async () => {
    const { pre, post } = await aroundWrite(
      "DELETE FROM tasks WHERE id = 1; INSERT INTO comments VALUES (51, 7, NULL, 'bye');",
    )
    assert.ok(linkKeys(post).includes('projects:7'))
    assert.ok(linkKeys(post).includes('comments:51'))
    assert.deepEqual(deltaOf(pre, post), ['inserted comments:51', 'deleted tasks:1'])
    assert.deepEqual(changedTablesOf(pre, post), ['comments', 'tasks'])
    assert.deepEqual(frameOf(pre, post), MOVED)
  })

  it('clean twin: a parent changed with the delete moves the frame', async () => {
    const { pre, post } = await aroundWrite(
      "DELETE FROM tasks WHERE id = 1; UPDATE projects SET title = 'x' WHERE id = 7;",
    )
    assert.deepEqual(frameOf(pre, post), MOVED)
    assert.deepEqual(deltaOf(pre, post), ['updated projects:7', 'deleted tasks:1'])
  })

  it('clean twin: a parent deleted with the target is never carried over from the earlier read', async () => {
    const { pre, post } = await aroundWrite(
      'DELETE FROM tasks WHERE id = 1; DELETE FROM projects WHERE id = 7;',
    )
    assert.ok(!linkKeys(post).includes('projects:7'))
    assert.deepEqual(frameOf(pre, post), MOVED)
    // Its other children may still stand unread, so none is reported deleted.
    assert.deepEqual(deltaOf(pre, post), { kind: 'refused', reason: 'frontier_moved' })
  })

  it('clean twin: a cascaded child moves the frame', async () => {
    const { pre, post } = await aroundWrite(
      'DELETE FROM tasks WHERE id = 1;',
      "INSERT INTO comments VALUES (49, 7, 1, 'on the task');",
    )
    assert.deepEqual(frameOf(pre, post), MOVED)
    assert.deepEqual(deltaOf(pre, post), ['deleted comments:49', 'deleted tasks:1'])
  })

  it('a temporal cell of a frontier row never enters the delta', async () => {
    const { pre, post } = await aroundWrite(
      "UPDATE projects SET touched_at = '2026-12-02T00:00:00Z' WHERE id = 7;",
    )
    assert.deepEqual(deltaOf(pre, post), [])
    assert.deepEqual(changedTablesOf(pre, post), [])
  })

  it('a re-parented target refuses the delta: the old parent was not deleted, nor the new one inserted', async () => {
    const { pre, post } = await aroundWrite('UPDATE tasks SET project_id = NULL WHERE id = 1;')
    assert.deepEqual(deltaOf(pre, post), { kind: 'refused', reason: 'frontier_moved' })
    assert.ok(changedTablesOf(pre, post)!.includes('projects'))
  })
})
