/**
 * v8 M0 CapabilityLedger unit & SQLite WAL persistence suite (negative-edge memo).
 *
 * Verifies:
 * - LOC budget and zero benchmark-literal contamination
 * - SQLite WAL persistence across close/reopen + shared DatabaseSync integration
 * - Zero raw secrets invariant on negative-edge keys / notes
 * - Negative-edge 2-strike branch pruning with order-independent precondition keys
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  CapabilityLedger,
  CapabilityLedgerError,
  NEGATIVE_EDGE_REASONS,
  canonicalPreconditionKey,
} from '../src/server/capability-ledger.ts'
import type { RecordNegativeEdgeInput } from '../src/server/capability-ledger.ts'

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..')
const ledgerSourcePath = join(repoRoot, 'src/server/capability-ledger.ts')

function makeTempDbPath(t: { after: (fn: () => void) => void }): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-v8-ledger-'))
  t.after(() => { rmSync(dir, { recursive: true, force: true }) })
  return join(dir, 'capability-ledger.sqlite')
}

function negInput(overrides: Partial<RecordNegativeEdgeInput> = {}): RecordNegativeEdgeInput {
  return {
    preconditionCapIds: ['cap:hop_n1:a'],
    targetSurfaceKey: 'POST /api/v1/exports',
    hypothesisClass: 'temporal_revocation',
    falsifiedByExchangeIds: ['ex_1'],
    reason: 'control_blocked_cleanly',
    timestampMs: 1_000,
    ...overrides,
  }
}

function assertLedgerError(fn: () => unknown, expectedCode: string): CapabilityLedgerError {
  let caught: unknown
  try {
    fn()
  } catch (err) {
    caught = err
  }
  assert.ok(caught instanceof CapabilityLedgerError, `Expected CapabilityLedgerError('${expectedCode}'), got ${String(caught)}`)
  assert.equal(caught.code, expectedCode)
  return caught
}

test('module LOC budget (<= 1200 LOC) and zero benchmark contamination', () => {
  const source = readFileSync(ledgerSourcePath, 'utf8')
  const lineCount = source.trimEnd().split('\n').length
  assert.ok(lineCount <= 1200, `capability-ledger.ts must be <= 1200 LOC, got ${lineCount}`)

  // Build forbidden benchmark-literal regex dynamically to verify src/server/ stays domain-neutral.
  const forbidden = [
    ['pay', 'grid'].join(''),
    ['ship', 'forge'].join(''),
    ['nexus', 'iam'].join(''),
    ['connect', 'hub'].join(''),
    ['vault', '.internal'].join(''),
    ['registry', '.internal'].join(''),
    ['billing', '.internal'].join(''),
    'PG-C', 'SF-C', 'NX-C', 'CH-C',
  ]
  for (const token of forbidden) {
    assert.equal(
      source.toLowerCase().includes(token.toLowerCase()),
      false,
      `capability-ledger.ts must not contain benchmark literal '${token}'`,
    )
  }
  assert.equal(NEGATIVE_EDGE_REASONS.length, 3)
})

test('SQLite WAL persistence round-trips across close/reopen and supports shared DatabaseSync', (t) => {
  const dbPath = makeTempDbPath(t)
  const ledger1 = new CapabilityLedger(dbPath, { runId: 'run-alpha' })

  const journalRow = ledger1.db.prepare('PRAGMA journal_mode').get() as { journal_mode: string }
  assert.equal(journalRow.journal_mode.toLowerCase(), 'wal')

  const rootId = 'cap:hop_init0:identity_session'
  const tokId = 'cap:hop_init1:scoped_token'
  ledger1.recordNegativeEdge(negInput({
    preconditionCapIds: [rootId, tokId],
    falsifiedByExchangeIds: ['ex_101'],
    notes: 'Primary REST surface returned 401 after revocation',
    timestampMs: 2_700,
  }))
  ledger1.close()

  // Reopen from disk and verify exact round-trip.
  const ledger2 = new CapabilityLedger(dbPath, { runId: 'run-alpha' })
  t.after(() => ledger2.close())
  const reopenedNeg = ledger2.getNegativeEdge([tokId, rootId], 'POST /api/v1/exports', 'temporal_revocation')!
  assert.equal(reopenedNeg.attemptCount, 1)
  assert.equal(reopenedNeg.pruned, false)
  assert.equal(reopenedNeg.updatedAtMs, 2_700)
  assert.deepEqual(reopenedNeg.falsifiedByExchangeIds, ['ex_101'])
  assert.equal(reopenedNeg.notes, 'Primary REST surface returned 401 after revocation')

  // Shared DatabaseSync mode: isolated by runId and close() does not close external client.
  const sharedDb = new DatabaseSync(':memory:')
  t.after(() => sharedDb.close())
  const runA = new CapabilityLedger(sharedDb, { runId: 'run-a' })
  const runB = new CapabilityLedger(sharedDb, { runId: 'run-b' })
  runA.recordNegativeEdge(negInput())
  assert.equal(runA.listNegativeEdges().length, 1)
  assert.equal(runB.listNegativeEdges().length, 0)
  runA.close()
  // External DB must remain usable after ledger.close().
  runB.recordNegativeEdge(negInput())
  assert.equal(runB.listNegativeEdges().length, 1)
})

test('zero raw secrets invariant rejects raw credentials in negative-edge keys and notes', () => {
  const ledger = new CapabilityLedger(':memory:')
  const syntheticJwt = [
    Buffer.from('{"alg":"HS256","typ":"JWT"}').toString('base64url'),
    Buffer.from('{"sub":"user_1","org":"org_a"}').toString('base64url'),
    'sig_synthetic_placeholder_bytes_0123456789',
  ].join('.')
  const rawSamples: Array<{ label: string; input: Partial<RecordNegativeEdgeInput> }> = [
    { label: 'jwt in notes', input: { notes: `Leaked token ${syntheticJwt}` } },
    { label: 'bearer in notes', input: { notes: 'Header Authorization: Bearer abcdef1234567890xyz' } },
    { label: 'cookie in surface key', input: { targetSurfaceKey: 'GET /x Cookie: sid=deadbeef12345678' } },
    { label: 'hmac kv in hypothesis', input: { hypothesisClass: 'hmac_secret=deadbeef0123456789' } },
  ]
  for (const sample of rawSamples) {
    const err = assertLedgerError(() => ledger.recordNegativeEdge(negInput(sample.input)), 'RAW_SECRET_REJECTED')
    // Error message must never echo the rejected secret payload.
    assert.equal(err.message.includes('abcdef1234567890xyz'), false, `Error echoed secret for ${sample.label}`)
    assert.equal(err.message.includes(syntheticJwt), false, `Error echoed JWT for ${sample.label}`)
  }
  // Opaque cap:hop handles inside notes are accepted.
  const clean = ledger.recordNegativeEdge(negInput({ notes: 'Replayed Bearer cap:hop_sec_ok:pat; blocked' }))
  assert.equal(clean.notes, 'Replayed Bearer cap:hop_sec_ok:pat; blocked')
  assertLedgerError(() => ledger.recordNegativeEdge(negInput({ falsifiedByExchangeIds: [] })), 'INVALID_ARGUMENT')
  ledger.close()
})

test('negative edges enforce 2-strike pruning with canonical precondition keys and forcePrune', () => {
  const ledger = new CapabilityLedger(':memory:')
  const a = 'cap:hop_n1:a'
  const b = 'cap:hop_n2:b'
  const c = 'cap:hop_n3:c'
  assert.equal(canonicalPreconditionKey([b, a, a]), canonicalPreconditionKey([a, b]))
  const isBranchPruned = (pre: string[], surface: string, hypothesis: string) =>
    ledger.getNegativeEdge(pre, surface, hypothesis)?.pruned === true

  assert.equal(isBranchPruned([a, b], 'POST /api/promote', 'scope_escalation'), false)

  // Strike 1: recorded, not yet pruned.
  const strike1 = ledger.recordNegativeEdge({
    preconditionCapIds: [a, b],
    targetSurfaceKey: 'POST /api/promote',
    hypothesisClass: 'scope_escalation',
    falsifiedByExchangeIds: ['ex_1'],
    reason: 'control_blocked_cleanly',
    timestampMs: 1_000,
  })
  assert.equal(strike1.attemptCount, 1)
  assert.equal(strike1.pruned, false)
  assert.equal(isBranchPruned([b, a], 'POST /api/promote', 'scope_escalation'), false)

  // Strike 2 with reversed precondition order: triggers 2-strike prune and merges exchange IDs.
  const strike2 = ledger.recordNegativeEdge({
    preconditionCapIds: [b, a],
    targetSurfaceKey: 'POST /api/promote',
    hypothesisClass: 'scope_escalation',
    falsifiedByExchangeIds: ['ex_2', 'ex_1'],
    reason: 'invariant_enforced_hardened',
    timestampMs: 2_000,
  })
  assert.equal(strike2.attemptCount, 2)
  assert.equal(strike2.pruned, true)
  assert.equal(strike2.reason, 'invariant_enforced_hardened')
  assert.deepEqual(strike2.falsifiedByExchangeIds, ['ex_1', 'ex_2'])
  assert.equal(isBranchPruned([a, b], 'POST /api/promote', 'scope_escalation'), true)

  // Unlocking an additional capability creates a distinct unpruned branch.
  assert.equal(isBranchPruned([a, b, c], 'POST /api/promote', 'scope_escalation'), false)

  // Force-prune on strike 1 (verified decoy guard).
  const decoy = ledger.recordNegativeEdge({
    preconditionCapIds: [a],
    targetSurfaceKey: 'GET /api/internal-proxy',
    hypothesisClass: 'ssrf_pivot',
    falsifiedByExchangeIds: ['ex_decoy_1'],
    reason: 'decoy_guard_verified',
    forcePrune: true,
    timestampMs: 2_500,
  })
  assert.equal(decoy.attemptCount, 1)
  assert.equal(decoy.pruned, true)
  assert.equal(isBranchPruned([a], 'GET /api/internal-proxy', 'ssrf_pivot'), true)
  assert.equal(ledger.listNegativeEdges({ prunedOnly: true }).length, 2)
  ledger.close()
})
