/**
 * AUDIT20 PR3: composite primary keys and the host-signed omitted-table list, paired TP + rejecting clean twins.
 *  - Runtime (a real SQLite file through the production `createDbPlant` -> `captureDbRowSnapshot` /
 *    `captureDbScopeSnapshot`; `node:sqlite` stands in for `docker exec <db> sqlite3`): a composite-key row is read by
 *    its canonical `compositeRowPk` instead of being refused, and every table the read could not cover (no primary
 *    key; a declared FK the frontier walk cannot follow) rides `omittedTables`, sealed host-signed by `sealedCapture`.
 *  - Kernel (`evaluateCausalProof` -> `evaluateDbRowDiffStage`): a composite-keyed row diffs like any keyed row (TP
 *    confirms beside it; its drift rejects), a composite row sharing the judged key as a component is ambiguous, and a
 *    bracket read naming an omitted table, or carrying an unsigned or malformed list, fails closed.
 * Synthetic names only.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import { compositePkComponents, compositeRowPk } from '../src/server/core/ids/custody-ids.ts'
import {
  captureOmitsTables,
  signHostDbRowSnapshotFact,
  verifyHostDbRowSnapshotFact,
  type DbOmittedTable,
  type DbSnapshotPhase,
  type HostDbRowSnapshotFact,
} from '../src/server/host-db-snapshot-log.ts'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import { evaluateDbRowDiffStage } from '../src/server/kernel/causal/db-row-diff-stage.ts'
import { createDbPlant, type DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import {
  captureDbRowSnapshot,
  captureDbScopeSnapshot,
  type DbRowTarget,
} from '../src/server/runtime/lab/db-row-snapshot.ts'
import type { LabPlantPersona } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { sealedCapture } from '../src/server/verify/coding-prove/prove-db-bracket-seal.ts'
import {
  KEY,
  OWNER,
  PK,
  PROJECT_PK,
  bracketScenario,
  owned,
  reasonOf,
  row,
  settle,
  type BracketScenario,
} from './helpers/dj-dbop-bracket.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

// ---- runtime: the composite-key capture and its omitted tables, over a real SQLite file ----

const PERSONAS: readonly LabPlantPersona[] = [
  { handle: 'alice', tenant: 'tenant_a', identities: ['alice'] },
  { handle: 'bob', tenant: 'tenant_b', identities: ['bob'] },
]
const BOB = { principal: 'bob', tenant: 'tenant_b' }

const dir = mkdtempSync(join(tmpdir(), 'kovo-audit20-pr3-'))
after(() => rmSync(dir, { recursive: true, force: true }))

let seq = 0
function seedDb(): string {
  const file = join(dir, `lab-${++seq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);
    CREATE TABLE projects (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id));
    CREATE TABLE memberships (project_id INTEGER NOT NULL REFERENCES projects(id),
      user_id INTEGER NOT NULL REFERENCES users(id), role TEXT NOT NULL, PRIMARY KEY (project_id, user_id));
    CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id),
      slug TEXT NOT NULL UNIQUE, title TEXT NOT NULL);
    CREATE TABLE note_aliases (id INTEGER PRIMARY KEY, slug TEXT NOT NULL REFERENCES notes(slug));
    CREATE TABLE event_log (body TEXT);
    INSERT INTO users (id, username) VALUES (101, 'alice'), (102, 'bob');
    INSERT INTO projects (id, owner_id) VALUES (7, 102), (8, 101);
    INSERT INTO memberships (project_id, user_id, role) VALUES (7, 102, 'admin'), (7, 101, 'viewer'),
      (8, 101, 'admin');
    INSERT INTO notes (id, owner_id, slug, title) VALUES (1, 102, 'plan', 'quarterly plan');
    INSERT INTO note_aliases (id, slug) VALUES (1, 'plan');
    INSERT INTO event_log (body) VALUES ('started');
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

async function labPlant() {
  const plant = createDbPlant(
    { engine: 'sqlite', container: 'lab-db', file: seedDb() },
    sqliteExecutor(),
  )
  const signal = new AbortController().signal
  return { plant, signal, graph: await plant.introspect(signal) }
}

async function capture(targets: readonly DbRowTarget[]) {
  const { plant, signal, graph } = await labPlant()
  return captureDbRowSnapshot(plant, targets, { personas: PERSONAS }, signal, graph)
}

const membership = (project: string, user: string): string =>
  compositeRowPk([
    ['project_id', project],
    ['user_id', user],
  ])

describe('AUDIT20 PR3 runtime: composite-key rows are captured, uncovered tables are named', () => {
  it('reads a composite-key target by its canonical key (no `no_single_primary_key` refusal)', async () => {
    const pk = membership('7', '102')
    assert.deepEqual(compositePkComponents(pk), [
      ['project_id', '7'],
      ['user_id', '102'],
    ])
    const out = await capture([{ table: 'memberships', pk, owner: BOB }])
    assert.equal(out.capture.kind, 'complete', JSON.stringify(out.capture))
    if (out.capture.kind !== 'complete') throw new Error('unreachable')
    const [judged, ...rest] = out.capture.rows
    assert.equal(rest.length, 0)
    assert.equal(judged!.pk, pk)
    assert.equal(judged!.presence, 'present')
    const role = judged!.cells.find(c => c.column === 'role')
    assert.deepEqual(role?.value, { kind: 'text', spelling: 'admin' }, 'never a sibling row')
    assert.deepEqual(out.capture.omittedTables, [])
  })

  it('a composite key no row matches reads absent; a mis-ordered key is refused', async () => {
    const absent = await capture([{ table: 'memberships', pk: membership('8', '102'), owner: BOB }])
    assert.equal(absent.capture.kind, 'complete', JSON.stringify(absent.capture))
    assert.equal(absent.capture.kind === 'complete' && absent.capture.rows[0]!.presence, 'absent')
    const swapped = compositeRowPk([
      ['user_id', '102'],
      ['project_id', '7'],
    ])
    const refused = await capture([{ table: 'memberships', pk: swapped, owner: BOB }])
    assert.deepEqual(refused.capture, { kind: 'refused', reason: 'pk_shape_mismatch:memberships' })
    const keyless = await capture([{ table: 'event_log', pk: '1', owner: BOB }])
    assert.deepEqual(keyless.capture, { kind: 'refused', reason: 'no_primary_key:event_log' })
  })

  it('a declared FK the frontier walk cannot follow names its table, sealed host-signed', async () => {
    const out = await capture([{ table: 'notes', pk: '1', owner: BOB }])
    assert.equal(out.capture.kind, 'complete', JSON.stringify(out.capture))
    if (out.capture.kind !== 'complete') throw new Error('unreachable')
    const omitted: readonly DbOmittedTable[] = [{ table: 'note_aliases', reason: 'fk_unwalkable' }]
    assert.deepEqual(out.capture.omittedTables, omitted)
    const sealed = sealedCapture(out.capture)
    assert.equal(sealed.kind === 'complete' && sealed.omittedTables, out.capture.omittedTables)
    assert.equal(captureOmitsTables(sealed), true)
    const fact = signHostDbRowSnapshotFact(
      {
        snapshotId: 'epoch-1:s0',
        epochId: 'epoch-1',
        span: { startOrder: 1, endOrder: 2 },
        catalogDigest: out.catalogDigest,
        tables: out.tables,
        capture: sealed,
      },
      KEY,
    )
    assert.equal(verifyHostDbRowSnapshotFact(fact, KEY), true)
    const stripped = stripOmitted(fact)
    assert.equal(verifyHostDbRowSnapshotFact(stripped, KEY), false, 'the list rides the HMAC')
    // A read omitting nothing seals no list at all: recorded captures verify byte-for-byte as before.
    const clean = await capture([{ table: 'memberships', pk: membership('7', '102'), owner: BOB }])
    const cleanSealed = clean.capture.kind === 'complete' ? sealedCapture(clean.capture) : null
    assert.ok(cleanSealed?.kind === 'complete' && !('omittedTables' in cleanSealed))
  })

  it('the whole-scope read keys composite-key rows and names the keyless table', async () => {
    const { plant, signal, graph } = await labPlant()
    const out = await captureDbScopeSnapshot(plant, graph, signal)
    assert.equal(out.capture.kind, 'complete', JSON.stringify(out.capture))
    if (out.capture.kind !== 'complete') throw new Error('unreachable')
    assert.ok(out.tables.includes('memberships'), 'a composite-key table is in scope')
    assert.ok(!out.tables.includes('event_log'))
    assert.deepEqual(out.capture.omittedTables, [{ table: 'event_log', reason: 'no_primary_key' }])
    const keys = out.capture.rows.filter(r => r.table === 'memberships').map(r => r.pk)
    assert.deepEqual(keys, [membership('7', '101'), membership('7', '102'), membership('8', '101')])
  })
})

// ---- kernel: composite-key rows diff, omitted tables fail closed ----

const WRITE: BracketScenario = { mode: 'write' }
/** The owner's own composite-keyed membership of the record's project, read in every bracket read. */
const OWNER_MEMBERSHIP = compositeRowPk([
  ['project_id', PROJECT_PK],
  ['member_id', 'mbr-owner-7c41'],
])
const membershipRow = (role: string, pk: string = OWNER_MEMBERSHIP, who = owned(OWNER)) =>
  row('memberships', pk, who, { role: ['enum', role] })
const everyRead = (rows: (tag: DbSnapshotPhase) => ReturnType<typeof row>[]) =>
  Object.fromEntries((['s0', 's1', 's2', 's3'] as const).map(tag => [tag, rows(tag)]))
const withMembership = (o: Partial<BracketScenario> = {}): BracketScenario => ({
  ...WRITE,
  extraTables: ['memberships'],
  extra: everyRead(() => [membershipRow('admin')]),
  ...o,
})

/** Re-sign `fact` under the host key with `omittedTables` on its capture. */
function omitting(fact: HostDbRowSnapshotFact, omitted: unknown): HostDbRowSnapshotFact {
  const capture = { ...fact.capture, omittedTables: omitted } as HostDbRowSnapshotFact['capture']
  const { hostSignature: _, ...unsigned } = fact
  return signHostDbRowSnapshotFact({ ...unsigned, capture }, KEY)
}
function stripOmitted(fact: HostDbRowSnapshotFact): HostDbRowSnapshotFact {
  if (fact.capture.kind !== 'complete') return fact
  const { omittedTables: _, ...capture } = fact.capture
  return { ...fact, capture }
}
const ALIASES: readonly DbOmittedTable[] = [{ table: 'record_aliases', reason: 'fk_unwalkable' }]

/** The stage under the host signing key over the scenario's own sealed run. */
function stageUnderKey(o: BracketScenario) {
  const { req, bracket } = bracketScenario(o)
  assert.equal(bracket.kind, 'db_row_diff')
  if (bracket.kind !== 'db_row_diff') throw new Error('unreachable')
  const sealed = sealLedger([...req.runWide.priorRunExchanges, ...req.ledger])
  assert.ok(sealed)
  const arm = (id: string) => {
    const a = sealed.arms.get(id)
    assert.ok(a, `no arm ${id}`)
    return a
  }
  return evaluateDbRowDiffStage({
    p: sealed.p,
    bracket,
    probe: arm(bracket.probeExchangeId),
    controls: bracket.controlsInPreWindow.map(arm),
    round: req.ledger.map(r => arm(r.exchangeId)),
    run: [...sealed.arms.values()],
    victimTenancy: req.victimTenancy,
    signingKey: KEY,
  })
}

describe('AUDIT20 PR3 kernel: composite-key rows diff like any keyed row', () => {
  it('TP: the write confirms with the owner composite-keyed row read unmoved beside it', () => {
    const r = settle(withMembership())
    assert.equal(r.confirmed, true, r.ok ? '' : JSON.stringify(r.unsat))
    const staged = stageUnderKey(withMembership())
    assert.equal(staged.confirmed, true, JSON.stringify(staged))
  })

  it('clean twin: the owner composite-keyed row moving across the controls is ambient drift', () => {
    const drift = withMembership({
      extra: everyRead(tag => [membershipRow(tag === 's0' ? 'admin' : 'viewer')]),
    })
    assert.equal(reasonOf(settle(drift)), 'db_row_diff_ambient_drift')
  })

  it('clean twin: a non-owner composite row keyed by the judged id too is a second object', () => {
    const actorJoin = compositeRowPk([
      ['record_id', PK],
      ['member_id', 'mbr-actor-2e90'],
    ])
    const twin = withMembership({
      extra: everyRead(() => [membershipRow('viewer', actorJoin, { kind: 'no_owner_fk' })]),
    })
    assert.equal(reasonOf(settle(twin)), 'db_row_diff_target_ambiguous')
  })

  it('a composite-key judged row never addresses through one request slot (fail closed)', () => {
    const pk = compositeRowPk([
      ['project_id', PROJECT_PK],
      ['record_id', PK],
    ])
    const r = settle({ ...WRITE, pk, peerOwn: null })
    assert.equal(r.confirmed, false)
  })
})

describe('AUDIT20 PR3 kernel: a host-signed omitted-table list fails the bracket closed', () => {
  it('clean twin: every read naming an uncovered table rejects (absence claims unproven)', () => {
    const r = settle(withMembership({ patch: (_, f) => omitting(f, ALIASES) }))
    assert.equal(reasonOf(r), 'db_row_diff_snapshot_truncated')
    const staged = stageUnderKey(withMembership({ patch: (_, f) => omitting(f, ALIASES) }))
    assert.deepEqual(staged, { confirmed: false, reasonCode: 'db_row_diff_snapshot_truncated' })
  })

  it('clean twin: one post-probe read naming an uncovered table is enough to reject', () => {
    const patch = (tag: DbSnapshotPhase, f: HostDbRowSnapshotFact) =>
      tag === 's2' ? omitting(f, ALIASES) : f
    assert.equal(reasonOf(settle(withMembership({ patch }))), 'db_row_diff_snapshot_truncated')
  })

  it('an empty signed list omits nothing (the TP still confirms)', () => {
    const r = settle(withMembership({ patch: (_, f) => omitting(f, []) }))
    assert.equal(r.confirmed, true, r.ok ? '' : JSON.stringify(r.unsat))
  })

  it('unverified: a list stripped or injected after signing fails the host signature', () => {
    const stripped = stageUnderKey(
      withMembership({ patch: (_, f) => stripOmitted(omitting(f, ALIASES)) }),
    )
    assert.deepEqual(stripped, { confirmed: false, reasonCode: 'db_row_diff_snapshot_unsigned' })
    const inject = (f: HostDbRowSnapshotFact): HostDbRowSnapshotFact => ({
      ...f,
      capture: { ...f.capture, omittedTables: ALIASES } as HostDbRowSnapshotFact['capture'],
    })
    const injected = stageUnderKey(withMembership({ patch: (_, f) => inject(f) }))
    assert.deepEqual(injected, { confirmed: false, reasonCode: 'db_row_diff_snapshot_unsigned' })
  })

  it('a malformed list (not an array) fails closed even outside host custody', () => {
    const r = settle(withMembership({ patch: (_, f) => omitting(f, { table: 'record_aliases' }) }))
    assert.equal(reasonOf(r), 'db_row_diff_snapshot_truncated')
  })
})
