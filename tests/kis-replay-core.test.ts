/**
 * `scripts/lib/kis-replay-core.mts` over real recorded capsules, a real SQLite file and real gzip bytes: one streaming
 * reader for both stores, a host gap that never counts against a replay, and a lost capsule, an unreadable input or an empty
 * corpus that always does.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync, StatementSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { gzipSync } from 'node:zlib'
import {
  type KisReplayEvent,
  type KisReplaySource,
  kisDriftOf,
  replayKisCorpus,
  streamKisCorpus,
} from '../scripts/lib/kis-replay-core.mts'
import {
  type KernelInputSnapshotV1,
  sanitizeKernelInputSnapshot,
  saveKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  captureHostGapSnapshot,
  captureKernelCapsuleLostSnapshot,
  captureKernelDirectSnapshot,
  type HostGapRound,
} from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import { cassette, MEMBER_FP, OWNER_FP, roleCapsule } from './helpers/proof-gt-rbac-cassette.ts'

const OP = 'GET /api/reports/{id}'
const CONFIRMS = sanitizeKernelInputSnapshot(roleCapsule(OWNER_FP, OP))
const REJECTS = sanitizeKernelInputSnapshot(roleCapsule(MEMBER_FP, OP))

/** `s` as if an older kernel had judged it otherwise. */
function recordedAs(s: KernelInputSnapshotV1, code: string | null): KernelInputSnapshotV1 {
  assert.ok(s.custody === undefined)
  const confirmed = code === null
  return {
    ...s,
    outcome: confirmed ? 'confirmed' : 'rejected',
    reasonCode: code,
    verdict: { confirmed, reasonCode: code, rejectedBy: code, reason: code ?? 'ok' },
  }
}

const GAP_ROUND: HostGapRound = {
  ...{ oracle: 'tenancy_canary', reasonCode: 'causal_write_unarmed', reason: 'unarmed' },
  missingFact: null,
  facts: REJECTS.facts,
  claims: REJECTS.claims,
  canaries: [],
}
const HOST_GAP = captureHostGapSnapshot(GAP_ROUND)
const KERNEL_DIRECT = captureKernelDirectSnapshot(GAP_ROUND)
const CAPSULE_LOST = captureKernelCapsuleLostSnapshot(GAP_ROUND)

function scratch(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), 'kis-replay-core-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return root
}

const SCHEMA = `PRAGMA synchronous = OFF; CREATE TABLE kernel_input_snapshots (id TEXT PRIMARY KEY, run_id TEXT NOT NULL,
  attempt_index INTEGER NOT NULL, oracle TEXT NOT NULL, outcome TEXT NOT NULL, snapshot_json TEXT NOT NULL);
  CREATE TABLE kis_exchanges (run_id TEXT, sha256 TEXT, body TEXT);
  CREATE TABLE events (id INTEGER PRIMARY KEY, run_id TEXT, kind TEXT, detail TEXT)`

/** One run DB holding `snapshots` as rows `k0`, `k1`, ... of run `run`, then whatever `edit` changes. */
function runDb(
  root: string,
  label: string,
  snapshots: readonly KernelInputSnapshotV1[],
  edit: (db: DatabaseSync) => void = () => {},
): KisReplaySource {
  const path = join(root, label, 'data', 'kovo.sqlite')
  mkdirSync(dirname(path), { recursive: true })
  using db = new DatabaseSync(path)
  db.exec(SCHEMA)
  const insert = db.prepare('INSERT INTO kernel_input_snapshots VALUES (?, ?, ?, ?, ?, ?)')
  for (const [i, s] of snapshots.entries())
    insert.run(`k${i}`, 'run', i, s.oracle, s.outcome, JSON.stringify(s))
  edit(db)
  return { kind: 'sqlite', path, root }
}

function settle(db: DatabaseSync, confirmed: boolean, linkage: unknown): void {
  const insert = db.prepare('INSERT INTO events (run_id, kind, detail) VALUES (?, ?, ?)')
  const detail = { verified: confirmed, outcome: confirmed ? 'confirmed' : 'rejected' }
  insert.run('run', 'v9.option7.verify_result', JSON.stringify(detail))
  insert.run('run', 'v9.option7.verify_result_linkage', JSON.stringify({ ...detail, linkage }))
}

async function replay(...sources: readonly KisReplaySource[]) {
  const events: KisReplayEvent[] = []
  const outcome = await replayKisCorpus(sources, e => events.push(e))
  const { totals, gaps, cohorts } = outcome.report
  return { kind: outcome.kind, totals, gaps, cohorts, events }
}

const rowsOf = (events: readonly KisReplayEvent[]) =>
  events.flatMap(e => (e.kind === 'capsule' ? [e.evaluation] : []))

test('a host gap beside valid rows is complete, and the replayed verdicts are counted per pair side', async t => {
  const root = scratch(t)
  const r = await replay(
    runDb(root, 'app-a', [CONFIRMS, HOST_GAP, KERNEL_DIRECT], db => {
      settle(db, true, { kind: 'linked', kisId: 'k0' })
      // The live seam links a round the host refused to its own host-gap row.
      settle(db, false, { kind: 'linked', kisId: 'k1' })
    }),
    runDb(root, 'app-a-clean-twin', [REJECTS, recordedAs(REJECTS, 'older_veto')]),
  )
  assert.equal(r.kind, 'complete', r.gaps.join())
  assert.deepEqual(
    rowsOf(r.events).map(e => [e.rowId.id, e.kind]),
    [
      ['k0', 'evaluated'],
      ['k1', 'non_kernel_custody'],
      ['k2', 'non_kernel_custody'],
      ['k0', 'evaluated'],
      ['k1', 'evaluated'],
    ],
  )
  const { totals } = r
  assert.deepEqual([totals.hostGap, totals.kernelDirect, totals.capsuleLost], [1, 1, 0])
  assert.deepEqual([totals.linkedSettlements, totals.nonKernelSettlements], [1, 1])
  assert.deepEqual([totals.beforeConfirmed, totals.afterConfirmed, totals.vetoShifts], [1, 1, 1])
  assert.deepEqual(r.cohorts, [
    { cohort: 'app-a', cleanTwinSnapshotsEvaluated: 2, cleanTwinFPs: 0 },
  ])
})

test('one lost capsule fails the whole replay closed, whatever else replayed', async t => {
  const root = scratch(t)
  const r = await replay(
    runDb(root, 'app-a', [CONFIRMS]),
    runDb(root, 'app-a-clean-twin', [REJECTS, CAPSULE_LOST]),
  )
  assert.equal(r.kind, 'capsule_lost')
  assert.deepEqual([r.totals.replayed, r.totals.capsuleLost, r.totals.hostGap], [2, 1, 0])
  const only = await replay(runDb(root, 'app-b', [CAPSULE_LOST]))
  assert.equal(only.kind, 'capsule_lost', 'never read as merely empty')
})

test('no replayed row is empty: no source, no table, no row, no record, or host gaps alone', async t => {
  const root = scratch(t)
  const jsonl = join(root, 'empty.jsonl')
  writeFileSync(jsonl, '\n')
  const cases: readonly (readonly KisReplaySource[])[] = [
    [],
    [runDb(root, 'no-table', [], db => db.exec('DROP TABLE kernel_input_snapshots'))],
    [runDb(root, 'no-row', [])],
    [{ kind: 'jsonl', path: jsonl }],
    [runDb(root, 'gaps-only', [HOST_GAP])],
  ]
  const results = await Promise.all(cases.map(sources => replay(...sources)))
  assert.deepEqual(
    results.map(r => [r.kind, r.totals.replayed, r.totals.inputsWithoutSnapshots]),
    [
      ['empty', 0, 0],
      ['empty', 0, 1],
      ['empty', 0, 1],
      ['empty', 0, 1],
      ['empty', 0, 0],
    ],
  )
})

test('SQLite rows stream in attempt order without loading the table', async t => {
  const root = scratch(t)
  const source = runDb(root, 'app-a', [CONFIRMS, REJECTS, REJECTS], db =>
    db.exec("UPDATE kernel_input_snapshots SET attempt_index = 9 WHERE id = 'k0'"),
  )
  t.mock.method(StatementSync.prototype, 'all', () => assert.fail('loaded a whole result set'))
  const ids: string[] = []
  for await (const e of streamKisCorpus([source])) {
    if (e.kind === 'capsule') ids.push(e.evaluation.rowId.id)
    if (ids.length === 2) break
  }
  assert.deepEqual(ids, ['k1', 'k2'])
})

test('content-addressed rows resolve their stored bodies; a missing or altered body is refused by name', async t => {
  const root = scratch(t)
  const big = {
    ...CONFIRMS,
    facts: CONFIRMS.facts.map(f => ({ ...f, requestHeaders: { 'x-pad': 'p'.repeat(5000) } })),
  } as KernelInputSnapshotV1
  const withBodies = (edit: (db: DatabaseSync) => void) => (db: DatabaseSync) => {
    const saved = saveKernelInputSnapshot(
      {
        insertKernelInputSnapshot(row) {
          db.prepare('INSERT INTO kernel_input_snapshots VALUES (?, ?, ?, ?, ?, ?)').run(
            ...(['cas', row.runId, 0, row.oracle, row.outcome, row.snapshotJson] as const),
          )
          for (const e of row.exchanges ?? [])
            db.prepare('INSERT INTO kis_exchanges VALUES (?, ?, ?)').run(
              row.runId,
              e.sha256,
              e.body,
            )
          return { ...row, id: 'cas', attemptIndex: 0, createdAt: 'now' }
        },
      },
      big,
      { runId: 'run' },
    )
    assert.ok(saved.saved)
    assert.ok(Number(db.prepare('SELECT COUNT(*) AS n FROM kis_exchanges').get()?.n) > 0)
    edit(db)
  }
  const { events } = await replay(
    runDb(
      root,
      'stored',
      [],
      withBodies(() => {}),
    ),
    runDb(
      root,
      'missing',
      [],
      withBodies(db => db.exec('DELETE FROM kis_exchanges')),
    ),
    runDb(
      root,
      'altered',
      [],
      withBodies(db => db.exec("UPDATE kis_exchanges SET body = body || 'x'")),
    ),
  )
  assert.deepEqual(
    rowsOf(events).map(e => (e.kind === 'integrity_rejected' ? e.reason : e.kind)),
    ['evaluated', 'missing_exchange', 'digest_mismatch'],
  )
})

test('a row that contradicts its capsule, or is no JSON, is refused and leaves the replay incomplete', async t => {
  const root = scratch(t)
  const r = await replay(
    runDb(root, 'app-a-clean-twin', [REJECTS, REJECTS, REJECTS, REJECTS], db => {
      db.exec("UPDATE kernel_input_snapshots SET outcome = 'confirmed' WHERE id = 'k1'")
      db.exec("UPDATE kernel_input_snapshots SET snapshot_json = '{' WHERE id = 'k2'")
      const torn = JSON.stringify({ ...REJECTS, outcome: 'confirmed' })
      db.prepare(
        "UPDATE kernel_input_snapshots SET outcome = 'confirmed', snapshot_json = ? WHERE id = 'k3'",
      ).run(torn)
    }),
  )
  assert.equal(r.kind, 'incomplete')
  assert.deepEqual(r.gaps, ['integrity_rejected'])
  assert.deepEqual(
    rowsOf(r.events).map(e => (e.kind === 'integrity_rejected' ? e.reason : e.kind)),
    ['evaluated', 'row_columns_mismatch', 'malformed_json', 'row_columns_mismatch'],
  )
})

test('settlements: a confirmation no kernel judged is a firewall violation; an unbacked one is a gap', async t => {
  const root = scratch(t)
  const twin = runDb(root, 'app-a-clean-twin', [REJECTS])
  const settled = (label: string, edit: (db: DatabaseSync) => void) =>
    replay(twin, runDb(root, `${label}/app-a`, [REJECTS, HOST_GAP], edit))
  const forged = await settled('forged', db =>
    settle(db, true, { kind: 'pre_kernel_reject', stage: 'oracle_unroutable' }),
  )
  assert.equal(forged.kind, 'firewall_violation')
  const uncaptured = { kind: 'uncaptured', reason: 'no_snapshot_for_probe' }
  const unbacked: readonly ((db: DatabaseSync) => void)[] = [
    db => settle(db, true, { kind: 'linked', kisId: 'k0' }),
    db => settle(db, false, { kind: 'linked', kisId: 'gone' }),
    db => settle(db, false, uncaptured),
    db => settle(db, true, { kind: 'linked', kisId: 'k1' }),
    db => settle(db, false, { kind: 'unheard_of' }),
  ]
  for (const [i, edit] of unbacked.entries()) {
    const r = await settled(`unbacked-${i}`, edit)
    assert.deepEqual([r.kind, r.gaps], ['incomplete', ['unreplayable_settlements']], `case ${i}`)
  }
  const old = await settled('old', db => {
    settle(db, false, { kind: 'linked', kisId: 'k0' })
    db.exec("DELETE FROM events WHERE kind = 'v9.option7.verify_result_linkage'")
  })
  assert.deepEqual([old.kind, old.gaps], ['incomplete', ['pre_linkage_settlements']])
})

test('JSONL and gzip carry both row schemas; twins come from the cassette, and a repeat never counts twice', async t => {
  const root = scratch(t)
  const row = (id: string, snapshot: KernelInputSnapshotV1, app = 'app-alpha') => ({
    ...{ schema: 'kovo.kis-replay-row/v1', app, runId: 'run', id },
    ...{ oracle: snapshot.oracle, outcome: snapshot.outcome, snapshot },
  })
  const records = [
    cassette('vuln', false, OWNER_FP),
    cassette('twin', true, MEMBER_FP),
    row('r0', recordedAs(CONFIRMS, 'older_veto')),
    row('r1', HOST_GAP),
  ].map(r => JSON.stringify(r))
  const plain = join(root, 'plain.jsonl')
  const zipped = join(root, 'zipped.jsonl.gz')
  writeFileSync(plain, records.join('\n'))
  writeFileSync(zipped, gzipSync(records.join('\n')))
  for (const path of [plain, zipped]) {
    const r = await replay({ kind: 'jsonl', path })
    assert.equal(r.kind, 'complete', r.gaps.join())
    assert.deepEqual([r.totals.replayed, r.totals.flips, r.totals.hostGap], [3, 1, 1])
    assert.deepEqual([r.totals.cleanTwinSnapshotsEvaluated, r.totals.cleanTwinFPs], [1, 0])
  }

  writeFileSync(plain, [...records, records[1], '{', '{"schema":"other"}'].join('\n'))
  const bad = await replay({ kind: 'jsonl', path: plain })
  assert.equal(bad.kind, 'incomplete')
  assert.equal(bad.totals.cleanTwinSnapshotsEvaluated, 1)
  assert.deepEqual(
    rowsOf(bad.events).flatMap(e => (e.kind === 'integrity_rejected' ? [e.reason] : [])),
    ['duplicate_row', 'malformed_json', 'malformed_row'],
  )

  // A confirming clean twin is counted; the corpus itself is still complete.
  writeFileSync(plain, JSON.stringify(cassette('twin', true, OWNER_FP)))
  const fp = await replay({ kind: 'jsonl', path: plain })
  assert.deepEqual([fp.kind, fp.totals.cleanTwinFPs], ['complete', 1])
})

test('an unreadable input is reported and never hides the sources around it', async t => {
  const root = scratch(t)
  const torn = join(root, 'torn.jsonl.gz')
  const lines = Array.from({ length: 40 }, (_, i) =>
    JSON.stringify(cassette(`twin-${i}`, true, MEMBER_FP)),
  )
  const bytes = gzipSync(lines.join('\n'))
  writeFileSync(torn, bytes.subarray(0, bytes.length - 12))
  const notDb = join(root, 'broken', 'kovo.sqlite')
  mkdirSync(dirname(notDb))
  writeFileSync(notDb, 'not a database, only text that is long enough to be read as a header')
  const scored = runDb(root, 'app-b-clean-twin', [REJECTS])
  writeFileSync(join(root, 'app-b-clean-twin', 'scorecard.json'), '{')
  const r = await replay(
    { kind: 'sqlite', path: notDb, root },
    { kind: 'sqlite', path: join(root, 'absent', 'kovo.sqlite'), root },
    { kind: 'jsonl', path: join(root, 'absent.jsonl') },
    { kind: 'jsonl', path: torn },
    scored,
  )
  assert.equal(r.kind, 'incomplete')
  assert.equal(r.totals.unreadableInputs, 5)
  assert.ok(r.gaps.includes('unreadable_inputs'))
  assert.ok(r.gaps.includes('ambiguous_pair_roles'), 'an unreadable scorecard never picks a side')
  const replayed = new Set(rowsOf(r.events).map(e => e.rowId.source))
  assert.ok(replayed.has(torn), 'the complete prefix of a torn gzip replays')
  assert.ok(replayed.has(scored.path))
})

test('drift compares confirmations first, then reject codes', () => {
  const confirmed = { kind: 'confirmed' } as const
  const rejected = (rejectCode: string, reason = '') =>
    ({ kind: 'rejected', rejectCode, reason }) as const
  assert.equal(kisDriftOf(confirmed, confirmed), 'none')
  assert.equal(kisDriftOf(confirmed, rejected('a')), 'regression')
  assert.equal(kisDriftOf(rejected('a'), confirmed), 'flip')
  assert.equal(kisDriftOf(rejected('a'), rejected('a', 'reworded')), 'none')
  assert.equal(kisDriftOf(rejected('a'), rejected('b')), 'veto_shift')
})
