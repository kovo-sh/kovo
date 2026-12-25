/**
 * P1 proof (db-row-snapshot `mergedLink`, fail-open): a same-table frontier sibling that two capture targets' walks
 * attest as `owned` by DIFFERENT owners must stay `owner_fk_unproven` (U6) in the capture's signed `links`, whatever
 * the target walk order. Two same-tenant personas (alice, dave) share the tenant root `orgs:1`, so the sibling note
 * `notes:4` (FK only to that root) is live-`owned` under either claimed owner. Over a real SQLite file through the
 * production `createDbPlant` -> `captureDbRowSnapshot` (`node:sqlite` stands in for `docker exec <db> sqlite3`).
 * Synthetic names only.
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
  type DbRowTarget,
} from '../src/server/runtime/lab/db-row-snapshot.ts'
import type { LabPlantPersona } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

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
