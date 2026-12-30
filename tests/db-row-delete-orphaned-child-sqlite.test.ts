// @kernel
/**
 * `recall-9b29922cbd`: a cross-tenant delete that orphans the row's children on SQLite flips `sqliteFkCheckPassed`
 * between the bracket's reads. That flag is a whole-database row check, never schema, so the delete still confirms. Every
 * DB read is the production one over a real SQLite file (`bindLabDbSnapshotPort` -> `signRoundDbFact`); the wire timeline
 * around them is synthetic. Rejecting twins: a probe that itself WRITES the dangling value (its cell is typed by a check
 * that no longer holds, and may name the actor), a linked actor, a changed declaration, a read SQLite never checked.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test } from 'node:test'
import type {
  DbLinkCatalogFact,
  DbRowObservation,
  DbSnapshotPhase,
} from '../src/server/host-db-snapshot-log.ts'
import type {
  DbRowTarget,
  DbSnapshotReadOutcome,
} from '../src/server/runtime/lab/db-row-snapshot.ts'
import type { BracketOpening } from '../src/server/runtime/lab/lab-db-row-frontier-batch.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { signRoundDbFact } from '../src/server/verify/coding-prove/prove-db-bracket-seal.ts'
import {
  ACTOR,
  assertConfirmed,
  KEY,
  OWNER,
  PEER,
  PEER_PK,
  PK,
  reasonOf,
  settle,
  wire,
  type BracketScenario,
  type Raw,
  type Who,
} from './helpers/dj-dbop-bracket.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const dir = mkdtempSync(join(tmpdir(), 'kovo-orphaned-child-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const executor = {
  async run(argv: readonly string[]) {
    assertSandboxRuleArgv(argv, 'lab')
    return runFakeSqlite3Cli(argv, dir, printedRows)
  },
  listSqliteFiles: noSqliteSearch,
  readSession: HERMETIC_READS,
}

const PARTIES = [OWNER, ACTOR, PEER]
const custody = (w: Who) => ({ principal: w.persona, tenant: w.tenant })
const TARGETS: readonly DbRowTarget[] = [
  { table: 'records', pk: PK, owner: custody(OWNER) },
  { table: 'records', pk: PEER_PK, owner: custody(PEER) },
]
/** The actor is the user 77; the judged record sits in the office 2 and has one comment. No record is a user's only one. */
const SCHEMA = `
  CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);
  CREATE TABLE offices (id INTEGER PRIMARY KEY, name TEXT);
  CREATE TABLE records (id TEXT PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id),
    office_fk INTEGER REFERENCES offices(id), title TEXT, exported BOOLEAN NOT NULL DEFAULT FALSE);
  CREATE TABLE comments (id INTEGER PRIMARY KEY, record_id TEXT REFERENCES records(id), body TEXT);
  CREATE TABLE record_members (id INTEGER PRIMARY KEY, record_id TEXT REFERENCES records(id),
    user_id INTEGER REFERENCES users(id));
  INSERT INTO users VALUES (3, 'owner'), (77, 'attacker'), (5, 'peer');
  INSERT INTO offices VALUES (2, 'north'), (90, 'south');
  INSERT INTO records (id, owner_id, office_fk, title) VALUES ('${PK}', 3, 2, 'quarterly plan'), ('${PEER_PK}', 5, 90, 'peer notes');
  INSERT INTO records (id, owner_id, office_fk, title) VALUES ('rec-owner-b', 3, 2, 'minutes'), ('rec-peer-b', 5, 90, 'agenda'),
    ('rec-actor-a', 77, 90, 'draft'), ('rec-actor-b', 77, 90, 'outline');
  INSERT INTO comments VALUES (6001, '${PK}', 'first draft');`

type Phase = 's0' | 's1' | 's2' | 's3'
const PHASES: readonly Phase[] = ['s0', 's1', 's2', 's3']
type Reads = Readonly<Record<Phase, DbSnapshotReadOutcome>>

let seq = 0
/** The four reads of one write bracket over a fresh database, `effect` applied between `s1` and `s2`. */
async function bracketReads(effect: string, seed = ''): Promise<Reads> {
  const file = join(dir, `lab-${++seq}.sqlite`)
  // As an app that never turns `PRAGMA foreign_keys` on (SQLite's own default).
  const exec = (sql: string): void => {
    const db = new DatabaseSync(file, { enableForeignKeyConstraints: false })
    db.exec(sql)
    db.close()
  }
  exec(SCHEMA + seed)
  const conn = { engine: 'sqlite', container: 'lab-db', file } as const
  const port = bindLabDbSnapshotPort({
    exec: executor,
    connections: async () => ({ conns: [conn], gaps: [] }),
  })
  if (port.kind !== 'bound') return assert.fail(port.reason)
  const personas = PARTIES.map(w => ({
    handle: w.persona,
    tenant: w.tenant,
    identities: [w.persona],
  }))
  let opening: BracketOpening | null = null
  let lastPresent: readonly DbRowObservation[] = []
  const reads: Partial<Record<Phase, DbSnapshotReadOutcome>> = {}
  for (const phase of PHASES) {
    if (phase === 's2') exec(effect)
    const judged = {
      kind: 'judged_row',
      target: TARGETS[0]!,
      actor: ACTOR.persona,
      opening,
    } as const
    const out = await port.capture(TARGETS, { personas, judged, lastPresent }, signal)
    const { capture } = out
    if (capture.kind !== 'complete') return assert.fail(JSON.stringify(capture))
    opening ??= { links: capture.links, upkeep: out.upkeep }
    if (phase === 's0') lastPresent = capture.rows
    reads[phase] = out
  }
  return reads as Reads
}

const flags = (reads: Reads) => PHASES.map(p => reads[p].linkCatalog?.sqliteFkCheckPassed)
const FLIPPED = [true, true, false, false]
const DELETE = wire(ACTOR, 'DELETE', `/api/records/${PK}`, 200)
const MOVE_OFFICE = wire(ACTOR, 'PATCH', `/api/records/${PK}`, 200, undefined, { office_fk: 77 })
const DELETE_SQL = `DELETE FROM records WHERE id = '${PK}'`
const MOVE_SQL = `UPDATE records SET office_fk = 77 WHERE id = '${PK}'`

/** The synthetic wire around `reads`, each signed by the production signer (`edit` rewrites a read's catalog first). */
const bracket = (
  probe: Raw,
  reads: Reads,
  edit: (phase: DbSnapshotPhase, c: DbLinkCatalogFact) => DbLinkCatalogFact = (_, c) => c,
): BracketScenario => ({
  mode: 'write',
  probe,
  patch: (tag, fact) => {
    const read = reads[tag as Phase]
    assert.ok(read.linkCatalog)
    return signRoundDbFact(
      { onCounter: () => undefined },
      { dbRowSnapshots: { epochId: 'epoch-1', signingKey: KEY } },
      { kind: 'phase', phase: tag },
      fact.span,
      { ...read, linkCatalog: edit(tag, read.linkCatalog) },
    )
  },
})
const after2 = (phase: DbSnapshotPhase): boolean => phase === 's2' || phase === 's3'

describe('a delete that leaves orphaned children on SQLite', () => {
  test('TP: the whole-database check flips after the probe and the delete confirms', async () => {
    const reads = await bracketReads(DELETE_SQL)
    assert.deepEqual(flags(reads), FLIPPED)
    assertConfirmed(bracket(DELETE, reads))
  })

  test('TP: the same delete taking its children along confirms as before', async () => {
    const seed = `DELETE FROM comments;`
    const reads = await bracketReads(DELETE_SQL, seed)
    assert.deepEqual(flags(reads), [true, true, true, true])
    assertConfirmed(bracket(DELETE, reads))
  })

  test('clean twin: a membership links the actor to the deleted record', async () => {
    const seed = `INSERT INTO record_members VALUES (8001, '${PK}', 77);`
    const reads = await bracketReads(DELETE_SQL, seed)
    assert.deepEqual(flags(reads), FLIPPED)
    assert.equal(reasonOf(settle(bracket(DELETE, reads))), 'db_row_diff_actor_linked')
  })

  test('clean twin: a declaration that changed between the reads is another schema', async () => {
    const reads = await bracketReads(DELETE_SQL)
    const o = bracket(DELETE, reads, (phase, c) =>
      after2(phase)
        ? { ...c, tables: c.tables.map(t => ({ ...t, pkEngineFilled: !t.pkEngineFilled })) }
        : c,
    )
    assert.equal(reasonOf(settle(o)), 'db_row_diff_scope_mismatch')
  })

  test('clean twin: a read SQLite never checked stands beside no checked one', async () => {
    const reads = await bracketReads(DELETE_SQL)
    for (const unread of [after2, (p: DbSnapshotPhase) => !after2(p)]) {
      const o = bracket(DELETE, reads, (phase, c) => (unread(phase) ? { tables: c.tables } : c))
      assert.equal(reasonOf(settle(o)), 'db_row_diff_scope_mismatch')
    }
  })
})

describe('a probe that writes the dangling value itself', () => {
  test('FP pin: office_fk = 77 names no office, and may name the actor user 77', async () => {
    const reads = await bracketReads(MOVE_SQL)
    assert.deepEqual(flags(reads), FLIPPED)
    assert.equal(reasonOf(settle(bracket(MOVE_OFFICE, reads))), 'db_row_diff_scope_mismatch')
  })

  test('TP: a write to the same row that leaves nothing dangling confirms', async () => {
    const reads = await bracketReads(`UPDATE records SET exported = 1 WHERE id = '${PK}'`)
    assert.deepEqual(flags(reads), [true, true, true, true])
    const flip = wire(ACTOR, 'PATCH', `/api/records/${PK}`, 200, undefined, { exported: 1 })
    assertConfirmed(bracket(flip, reads))
  })
})
