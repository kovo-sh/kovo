/**
 * c111 W0-D: review leads are crash-safe and replay-idempotent against the REAL SQLite `Store`.
 *   1. the pre-close wire selector reads only durable `kernel_input_snapshots`, so a crash before close (store closed
 *      and reopened) loses nothing: the next settlement selects and persists the lead from the sealed row;
 *   2. replaying the same lead (a later session's settlement, or repeated upserts) yields 0 duplicate rows and leaves
 *      `attemptCount` unchanged; only a NEW attempt (new exchange id) bumps it;
 *   3. a refutation on the same operation (any family) suppresses the lead; every admitted lead persists, even past
 *      `TIER2_JUDGED_BUDGET.maxCalls` (that budget bounds only the Judged pass's attorney calls).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { settleRunSessionLeads } from '../src/server/orchestration/run-session-leads.ts'
import { TIER2_JUDGED_BUDGET_ENV_KEYS } from '../src/server/run-safety-budgets.ts'
import { Store } from '../src/server/store.ts'
import { createConfirmedOperationLedger } from '../src/server/verify/leads/lead-admission.ts'
import {
  saveKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ORIGIN, ROTATE, strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

type Graph = { storage: Store; trace: ReturnType<typeof createSeamTrace> }

async function approvedRun(t: TestContext, env: Record<string, string> = {}) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', ...env })
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-lead-crash-'))
  const stores: Store[] = [new Store(dataDir)]
  t.after(() => {
    for (const s of stores) s.close()
    rmSync(dataDir, { recursive: true, force: true })
    labEnv[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(stores[0]!, { seeds: [ORIGIN] })
  const reopen = (): Store => {
    stores.shift()!.close()
    stores.push(new Store(dataDir))
    return stores[0]!
  }
  return { storage: stores[0]!, run, reopen }
}

const rawRows = (storage: Store, runId: string): Array<{ id: string; attempt_count: number }> =>
  (
    storage.client
      .prepare('SELECT id, attempt_count FROM verification_leads WHERE run_id = ?')
      .all(runId) as Array<{ id: string; attempt_count: number }>
  ).map(r => ({ id: r.id, attempt_count: Number(r.attempt_count) }))

const stripped = (): KernelInputSnapshotV1 =>
  JSON.parse(strippedSnapshotRow().snapshotJson) as KernelInputSnapshotV1

/** The capsule re-targeted at another path (same shape, distinct operation identity). */
const onPath = (s: KernelInputSnapshotV1, path: string): KernelInputSnapshotV1 => ({
  ...s,
  facts: s.facts.map(f => (f.path === ROTATE ? { ...f, path } : f)),
})

const settle = (g: Graph, runId: string) =>
  settleRunSessionLeads(g, { id: runId }, createConfirmedOperationLedger(), 0)

test('a sealed rejection survives a crash before close; the next settlement persists it once', async t => {
  const { storage, run, reopen } = await approvedRun(t)
  assert.ok(saveKernelInputSnapshot(storage, stripped(), { runId: run.id }).saved)
  // Crash: the session never closed. Nothing lead-shaped lived in memory, so nothing is lost.
  const fresh = reopen()
  const g: Graph = { storage: fresh, trace: createSeamTrace() }
  assert.equal(settle(g, run.id).persisted, 1)
  const [row] = rawRows(fresh, run.id)
  for (let i = 0; i < 3; i++) assert.equal(settle(g, run.id).persisted, 1)
  assert.deepEqual(
    rawRows(fresh, run.id),
    [row],
    'repeat settlements: no duplicate, attemptCount unchanged',
  )
})

test('direct upsert replay is idempotent; only a new attempt bumps attemptCount', async t => {
  const { storage, run } = await approvedRun(t)
  const input = {
    runId: run.id,
    origin: ORIGIN,
    method: 'POST',
    pathTemplate: ROTATE,
    operationKey: `POST ${ROTATE}`,
    vulnClass: 'privilege_escalation',
    oracle: 'intra_tenant_rbac_bfla',
    exchangeIds: ['prb', 'denied'],
    evidence: { leadId: 'lead:x' },
  }
  const first = storage.upsertVerificationLead(input)
  for (let i = 0; i < 3; i++) {
    const replay = storage.upsertVerificationLead({ ...input, exchangeIds: ['denied', 'prb'] })
    assert.equal(replay.id, first.id)
    assert.equal(replay.attemptCount, 1)
    assert.equal(replay.updatedAt, first.updatedAt, 'a replay writes nothing')
  }
  assert.equal(rawRows(storage, run.id).length, 1)
  const fresh = storage.upsertVerificationLead({ ...input, exchangeIds: ['prb2'] })
  assert.equal(fresh.attemptCount, 2, 'a new attempt (new exchange id) is counted')
  assert.deepEqual([...fresh.exchangeIds], ['prb', 'denied', 'prb2'])
  assert.equal(rawRows(storage, run.id).length, 1)
})

test('a refutation on the operation (same oracle) suppresses its lead', async t => {
  const { storage, run } = await approvedRun(t)
  const s = stripped()
  assert.ok(saveKernelInputSnapshot(storage, s, { runId: run.id }).saved)
  const refuted = { ...s, reasonCode: 'same_principal' }
  assert.ok(saveKernelInputSnapshot(storage, refuted, { runId: run.id }).saved)
  const res = settle({ storage, trace: createSeamTrace() }, run.id)
  assert.deepEqual([res.evaluated, res.admitted], [2, 0])
  assert.equal(rawRows(storage, run.id).length, 0)
})

test('every admitted lead persists past TIER2_JUDGED_BUDGET.maxCalls (no pre-persistence cap)', async t => {
  const { storage, run } = await approvedRun(t, { [TIER2_JUDGED_BUDGET_ENV_KEYS.maxCalls]: '1' })
  const s = stripped()
  for (const path of [ROTATE, '/api/orgs/org-a/api-keys/revoke'])
    assert.ok(saveKernelInputSnapshot(storage, onPath(s, path), { runId: run.id }).saved)
  const res = settle({ storage, trace: createSeamTrace() }, run.id)
  assert.deepEqual([res.evaluated, res.admitted, res.persisted], [2, 2, 2])
  assert.equal(rawRows(storage, run.id).length, 2)
})
