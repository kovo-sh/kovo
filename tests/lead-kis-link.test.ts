/**
 * Lead <-> KIS link fast guards (< 5s, $0, no network):
 *   - `kernel_input_snapshots.attempt_index` is allocated atomically in SQL at insert time (restart / foreign-writer
 *     safe, no process-memory counter) and startup DDL carries the `(run_id, op_id)` index;
 *   - the pre-close wire selector settles from the durable KIS rows of a real Store: persisted leads carry
 *     `kisSnapshotId` + `missingFact`, a repeat close is idempotent, and an undecodable row fails the selection closed;
 *   - counterfactual diffing sorts deterministically (total comparators, sorted op-id samples) and honours a bounded
 *     `maxSnapshots` with `skippedOverBudget` telemetry, wired through the real `kovo-why` CLI.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import { parseArgs as parseKovoWhyArgs } from '../scripts/kovo-why.ts'
import { newRun } from '../src/domain.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { settleRunSessionLeads } from '../src/server/orchestration/run-session-leads.ts'
import { Store } from '../src/server/store.ts'
import {
  analyzeCounterfactuals,
  rejectTuplesFromSnapshots,
  type CounterfactualStats,
} from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { createConfirmedOperationLedger } from '../src/server/verify/leads/lead-admission.ts'
import {
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { PREMISE, strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'

const REPO_ROOT = join(import.meta.dirname, '..')

function storeHarness() {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lead-kis-'))
  const data = join(dir, 'data')
  const store = new Store(data)
  const project = store.createProject({
    requestId: randomUUID(),
    name: 'lead-kis',
    seeds: ['https://app.lead-kis-fixture.example'],
    environment: 'public',
  })
  const runOf = () =>
    store.createRun(
      newRun.parse({
        requestId: randomUUID(),
        projectId: project.id,
        goal: 'lead-kis',
        capabilityTier: 2,
      }),
    ).id
  return { dir, data, store, runA: runOf(), runB: runOf() }
}

const strippedSnapshot = (): KernelInputSnapshotV1 => {
  const snap = parseKernelInputSnapshot(strippedSnapshotRow('without_peer_refusal').snapshotJson)
  assert.ok(snap)
  return snap
}

test('KIS attempt_index: SQL-allocated per run, survives store restart and foreign writers; (run_id, op_id) index', () => {
  const { dir, data, store, runA, runB } = storeHarness()
  let reopened: Store | undefined
  try {
    const snap = strippedSnapshot()
    const save = (s: Store, runId: string) => {
      const r = saveKernelInputSnapshot(s, snap, { runId })
      assert.ok(r.saved)
      return r.row.attemptIndex
    }
    assert.deepEqual([save(store, runA), save(store, runA), save(store, runB)], [0, 1, 0])
    // A concurrent writer on another connection lands index 7 for run A.
    const foreign = new DatabaseSync(join(data, 'kovo.sqlite'))
    foreign
      .prepare(
        'INSERT INTO kernel_input_snapshots (id, run_id, attempt_index, oracle, op_id, outcome, reason_code, ' +
          'snapshot_json, created_at) VALUES (?, ?, 7, ?, NULL, ?, NULL, ?, ?)',
      )
      .run('kis-foreign', runA, snap.oracle, 'rejected', '{}', new Date().toISOString())
    foreign.close()
    assert.equal(
      save(store, runA),
      8,
      'allocation reads the table, never a stale in-process counter',
    )
    store.close()
    // Restart: a fresh process-memory state must continue the run's sequence, not reset to 0.
    reopened = new Store(data)
    assert.equal(save(reopened, runA), 9)
    assert.equal(save(reopened, runB), 1)
    const idxA = reopened.listKernelInputSnapshots(runA).map(r => r.attemptIndex)
    assert.deepEqual(idxA, [0, 1, 7, 8, 9])
    const raw = new DatabaseSync(join(data, 'kovo.sqlite'), { readOnly: true })
    const cols = raw.prepare('PRAGMA index_info(kernel_input_snapshots_run_op)').all() as Array<{
      name: string
    }>
    raw.close()
    assert.deepEqual(
      cols.map(c => c.name),
      ['run_id', 'op_id'],
    )
  } finally {
    reopened?.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('wire selector settlement (real Store): leads persist the KIS row id + missingFact; an unreadable row fails closed', () => {
  const { dir, store, runA, runB } = storeHarness()
  try {
    const snap = strippedSnapshot()
    const saved = saveKernelInputSnapshot(store, snap, { runId: runA })
    assert.ok(saved.saved)
    const graph = { storage: store, trace: createSeamTrace() }
    const res = settleRunSessionLeads(graph, { id: runA }, createConfirmedOperationLedger(), 4)
    assert.deepEqual(
      [res.evaluated, res.admitted, res.persisted, res.unreadableSnapshots],
      [1, 1, 1, 0],
    )
    const [lead] = store.listVerificationLeadsForRun(runA, { disposition: 'open' })
    assert.equal(lead!.kisSnapshotId, saved.row.id)
    assert.equal(lead!.missingFact, snap.verdict.missingFact ?? null)
    assert.equal(lead!.witnessKind, 'wire_probe_2xx')
    assert.equal(
      lead!.exchangeIds[0],
      snap.claims.probe,
      'the probe exchange id leads the truth table',
    )
    // Repeat close: idempotent upsert, still one row.
    settleRunSessionLeads(graph, { id: runA }, createConfirmedOperationLedger(), 4)
    assert.equal(store.listVerificationLeadsForRun(runA, { disposition: 'open' }).length, 1)
    // An undecodable capsule could hide a refutation: the whole selection fails closed (G4).
    assert.ok(saveKernelInputSnapshot(store, snap, { runId: runB }).saved)
    const raw = new DatabaseSync(join(store.directory, 'kovo.sqlite'))
    raw
      .prepare(
        'INSERT INTO kernel_input_snapshots (id, run_id, attempt_index, oracle, op_id, outcome, reason_code, ' +
          'snapshot_json, created_at) VALUES (?, ?, 9, ?, NULL, ?, NULL, ?, ?)',
      )
      .run('kis-garbled', runB, snap.oracle, 'rejected', '{not json', new Date().toISOString())
    raw.close()
    const closed = settleRunSessionLeads(graph, { id: runB }, createConfirmedOperationLedger(), 4)
    assert.deepEqual([closed.unreadableSnapshots, closed.admitted], [1, 0])
    assert.equal(store.listVerificationLeadsForRun(runB, { disposition: 'open' }).length, 0)
  } finally {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('counterfactual diff: deterministic sorted opId samples, total tuple comparator, bounded maxSnapshots', () => {
  // Recorded-but-unverified role premise: `bindHostRolePremise` alone unlocks it.
  const base = {
    ...strippedSnapshot(),
    policyPremise: { ...PREMISE, hostVerified: false },
  } as KernelInputSnapshotV1
  const ops = ['POST /z', 'POST /a', 'POST /m', 'POST /c', 'POST /y', 'POST /b', 'POST /k']
  const snaps = ops.map(opId => ({ ...base, opId }))
  const forward = analyzeCounterfactuals(snaps)
  const reversed = analyzeCounterfactuals([...snaps].reverse())
  assert.ok(forward.length > 0, 'fixture must unlock under at least one edit')
  assert.deepEqual(
    forward.map(u => u.sampleOpIds),
    reversed.map(u => u.sampleOpIds),
  )
  assert.deepEqual(forward[0]!.sampleOpIds, ['POST /a', 'POST /b', 'POST /c', 'POST /k', 'POST /m'])

  let stats: CounterfactualStats | undefined
  analyzeCounterfactuals(snaps, s => (stats = s), { maxSnapshots: 2 })
  assert.equal(stats!.totalRejected, 7)
  assert.equal(stats!.skippedOverBudget, 5)
  analyzeCounterfactuals(snaps, s => (stats = s))
  assert.equal(stats!.skippedOverBudget, 0)

  // Equal count + reasonCode: tie broken across oracle / opId, independent of input order.
  const tie = [
    { ...base, oracle: 'flow_canary', opId: 'POST /b' },
    { ...base, oracle: 'access_control', opId: 'POST /b' },
    { ...base, oracle: 'access_control', opId: 'POST /a' },
  ] as KernelInputSnapshotV1[]
  const key = (s: KernelInputSnapshotV1[]) =>
    rejectTuplesFromSnapshots(s).map(t => `${t.oracle}|${t.opId}`)
  assert.deepEqual(key(tie), [
    'access_control|POST /a',
    'access_control|POST /b',
    'flow_canary|POST /b',
  ])
  assert.deepEqual(key([...tie].reverse()), key(tie))
})

test('kovo-why CLI (real process): --max-snapshots bounds the analysis and reports skippedOverBudget', () => {
  const { dir, data, store, runA } = storeHarness()
  try {
    const base = {
      ...strippedSnapshot(),
      policyPremise: { ...PREMISE, hostVerified: false },
    } as KernelInputSnapshotV1
    for (const opId of ['POST /a', 'POST /b', 'POST /c'])
      assert.ok(saveKernelInputSnapshot(store, { ...base, opId }, { runId: runA }).saved)
    store.close()
    const cli = spawnSync(
      process.execPath,
      ['scripts/kovo-why.ts', '--db', join(data, 'kovo.sqlite'), '--json', '--max-snapshots', '1'],
      { cwd: REPO_ROOT, encoding: 'utf8', timeout: 20_000 },
    )
    assert.equal(cli.status, 0, cli.stderr)
    const report = JSON.parse(cli.stdout) as {
      mode: string
      kis: { analysis: CounterfactualStats }
    }
    assert.equal(report.mode, 'kis')
    assert.equal(report.kis.analysis.totalRejected, 3)
    assert.equal(report.kis.analysis.skippedOverBudget, 2)
    assert.throws(
      () => parseKovoWhyArgs(['--db', 'x', '--max-snapshots', '0']),
      /--max-snapshots must be a positive integer/,
    )
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
