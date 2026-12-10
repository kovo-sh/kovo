/**
 * Lead <-> KIS link fast guards (< 5s, $0, no network):
 *   - `kernel_input_snapshots.attempt_index` is allocated atomically in SQL at insert time (restart / foreign-writer
 *     safe, no process-memory counter) and startup DDL carries the `(run_id, op_id)` index;
 *   - the rejection tap tracks seen KIS rows by row id (a resumed / concurrent row with a LOWER attempt index is still
 *     bound), counts unbound hits, and persisted leads carry `kisSnapshotId` + `missingFact`;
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
import {
  createRunSessionLeadEscrow,
  settleRunSessionLeads,
} from '../src/server/orchestration/run-session-leads.ts'
import type {
  StoredVerificationLead,
  VerificationLeadInput,
} from '../src/server/storage/repos/verification-leads.ts'
import { Store } from '../src/server/store.ts'
import {
  analyzeCounterfactuals,
  rejectTuplesFromSnapshots,
  type CounterfactualStats,
} from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { createLeadRejectionTap } from '../src/server/verify/leads/rejection-tap.ts'
import {
  parseKernelInputSnapshot,
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  PERSONAS,
  PREMISE,
  RECORDED,
  strippedSnapshotRow,
} from './helpers/review-lead-premise-fixture.ts'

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
  const snap = parseKernelInputSnapshot(strippedSnapshotRow().snapshotJson)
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

function fakeLeadStorage() {
  const rows: VerificationLeadInput[] = []
  return {
    rows,
    upsertVerificationLead(input: VerificationLeadInput) {
      rows.push(input)
      return input as unknown as StoredVerificationLead
    },
    event() {},
  }
}

test('rejection tap: binds a late row with a LOWER attempt index by row id; leads persist kisSnapshotId + missingFact', () => {
  const premise = strippedSnapshotRow()
  const premiseSnap = JSON.parse(premise.snapshotJson) as Record<string, unknown> & {
    verdict: Record<string, unknown>
    claims: Record<string, unknown>
  }
  premiseSnap.verdict.missingFact = 'role_restriction_premise'
  const other = JSON.parse(premise.snapshotJson) as typeof premiseSnap
  other.claims.probe = 'unrelated-probe'
  const otherRow = {
    id: 'kis-other',
    attemptIndex: 5,
    outcome: 'rejected',
    snapshotJson: JSON.stringify(other),
  }
  // Resumed / concurrent writer: the probe's row lands AFTER a row with a higher attempt index was indexed.
  const lateRow = {
    id: 'kis-late',
    attemptIndex: 0,
    outcome: 'rejected',
    snapshotJson: JSON.stringify(premiseSnap),
  }
  let rows = [otherRow]
  const graph = { storage: fakeLeadStorage(), trace: createSeamTrace() }
  const escrow = createRunSessionLeadEscrow(graph as never, { id: 'run-1' }, 4)
  let unbound = 0
  const tap = createLeadRejectionTap({
    escrow,
    runId: 'run-1',
    kisStore: { listKernelInputSnapshots: () => rows },
    recordedExchanges: () => RECORDED,
    personas: PERSONAS,
    hostRolePremises: [PREMISE],
    onKisUnbound: () => (unbound += 1),
  })
  const observe = () =>
    tap.observe({
      family: 'privilege_escalation',
      oracle: 'intra_tenant_rbac_bfla',
      reasonCode: 'missing_role_restriction_premise',
      exchangeIds: ['prb', 'denied'],
    })
  observe()
  assert.equal(unbound, 1, 'no KIS row for the probe yet: counted as unbound')
  rows = [otherRow, lateRow]
  observe()
  assert.equal(
    unbound,
    1,
    'the late lower-index row is bound (an attemptIndex cursor would have skipped it)',
  )
  const res = settleRunSessionLeads(graph as never, { id: 'run-1' }, escrow)
  assert.equal(res.persisted, 1)
  const [lead] = graph.storage.rows
  assert.equal(lead!.kisSnapshotId, 'kis-late')
  assert.equal(lead!.missingFact, 'role_restriction_premise')
})

test('rejection tap: a hard-drop or unbound rejection persists null KIS linkage, never a stale row', () => {
  const graph = { storage: fakeLeadStorage(), trace: createSeamTrace() }
  const escrow = createRunSessionLeadEscrow(graph as never, { id: 'run-2' }, 4)
  let unbound = 0
  const tap = createLeadRejectionTap({
    escrow,
    runId: 'run-2',
    kisStore: { listKernelInputSnapshots: () => [] },
    recordedExchanges: () => RECORDED,
    personas: PERSONAS,
    hostRolePremises: [PREMISE],
    onKisUnbound: () => (unbound += 1),
  })
  tap.observe({
    family: 'privilege_escalation',
    oracle: 'intra_tenant_rbac_bfla',
    reasonCode: 'missing_role_restriction_premise',
    exchangeIds: ['prb', 'denied'],
  })
  assert.equal(unbound, 1)
  settleRunSessionLeads(graph as never, { id: 'run-2' }, escrow)
  for (const lead of graph.storage.rows) {
    assert.equal(lead.kisSnapshotId, null)
    assert.equal(lead.missingFact, null)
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
