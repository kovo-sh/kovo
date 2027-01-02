/**
 * The signed receipt export shows text as `observed` only when Kovo observed it: a stored copy of the claim, or the
 * reason of a finding without a receipt, is exported as `null`. The claim itself stays in `receipt.claimedDelta`.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { scrubText } from '../src/server/app/export/receipt-export-common.ts'
import { buildReceiptExportVerification } from '../src/server/app/export/receipt-export-records.ts'
import { exportRunReceiptBundle } from '../src/server/receipt-export.ts'
import {
  findings as findingsTable,
  replaySpecs,
  type ReplayProofReceiptRow,
} from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import { kernelCustodyReceiptRow } from '../src/server/verify/confirmed-finding-copy.ts'
import { verifyProofReceiptBundle } from './helpers/receipt-bundle-verify.ts'

const ORIGIN = 'https://claim-export.example.test'
const SIGNING_SECRET = 'claim-export-signing-secret'
const CLAIM = 'The agent thinks a member can read the invoice of another tenant.'
const REASON = 'Finding reason, not an observation.'

/** A stored receipt row with the given claim and `observed` text; most receipt rules set both to the same text. */
function receiptRow(observed: string, claimedDelta = CLAIM): ReplayProofReceiptRow {
  return {
    receipt: {
      vulnClass: 'auth_bypass',
      target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/invoices/7' },
      exchangeIds: [],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta,
    },
    verification: {
      confirmed: true,
      vulnClass: 'auth_bypass',
      rule: 'auth_bypass',
      reason: 'The probe crossed the boundary.',
      observed,
      expected: 'The control is denied.',
    },
  }
}

interface StoredFinding {
  readonly proofReceipt: ReplayProofReceiptRow | null
  readonly checkObserved?: string
}

/** Stores one confirmed finding in a real store and returns its record from the signed export. */
function exportStored(t: TestContext, stored: StoredFinding) {
  const dir = mkdtempSync(join(tmpdir(), 'receipt-claim-'))
  const storage = new Store(join(dir, 'data'))
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'claim export',
    seeds: [ORIGIN],
  })
  const { id: runId } = storage.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'claim export',
    capabilityTier: 2,
    budgetUsd: 1,
    budgetRequests: 10,
    maxRpsPerOrigin: 1,
    workerConcurrency: 1,
    workerMaxTurns: 1,
  })
  storage.command({ requestId: randomUUID(), runId, action: 'discover', consent: true })
  const asset = storage.run(runId).candidates.find(c => c.origin === ORIGIN)!
  storage.command({
    requestId: randomUUID(),
    runId,
    action: 'scope',
    expectedScopeRevision: 0,
    assetIds: [asset.id],
    consent: true,
    capabilityTier: 2,
  })
  const worker = storage.makeWorker(storage.run(runId), 'investigation', asset, 'Probe', 'claim')
  const findingId = randomUUID()
  const specId = randomUUID()
  storage.db
    .insert(replaySpecs)
    .values({
      id: specId,
      runId,
      findingId,
      assignmentId: worker.id,
      scopeRevision: 1,
      goalRevision: 0,
      spec: { kind: 'idor', origin: ORIGIN, pathAndQuery: '/api/invoices/7' } as never,
      specSha256: createHash('sha256').update(specId).digest('hex'),
      sourceOrigins: [ORIGIN],
      lastVerificationDiff: { verdict: 'confirmed' } as never,
      proofReceipt: stored.proofReceipt,
      createdAt: 1_765_000_000_000,
    })
    .run()
  storage.db
    .insert(findingsTable)
    .values({
      id: findingId,
      runId,
      assetId: asset.id,
      goalRevision: 0,
      checkId: 'claim',
      caseId: `case-${findingId}`,
      findingKind: 'multi_step_chain',
      replaySpecId: specId,
      sourceOrigins: [ORIGIN],
      status: 'confirmed',
      origin: ORIGIN,
      fingerprintHash: createHash('sha256').update(findingId).digest('hex'),
      finding: {
        id: findingId,
        title: 'Invoice of another tenant',
        severity: 'high',
        category: 'broken-access-control',
        origin: ORIGIN,
        status: 'confirmed',
        reason: REASON,
        ...(stored.checkObserved === undefined
          ? {}
          : { check: { id: 'claim', expected: 'denied', observed: stored.checkObserved } }),
        exchangeIds: [],
        evidenceIds: [],
      } as never,
    })
    .run()
  const bundle = exportRunReceiptBundle(storage, runId, {
    signing: { algorithm: 'hmac-sha256', secret: SIGNING_SECRET },
  })
  assert.deepEqual(verifyProofReceiptBundle(bundle, { secret: SIGNING_SECRET }), {
    valid: true,
    verifiedRecords: 1,
  })
  return bundle.payload.records[0]!
}

test('a stored claim is exported as the claim, never as an observation', t => {
  const record = exportStored(t, { proofReceipt: receiptRow(CLAIM) })
  assert.equal(record.verification.observed, null)
  assert.equal(record.receipt?.claimedDelta, CLAIM)
  assert.equal(record.verification.confirmed, true)
})

test('the observation a scan stores today is exported unchanged', t => {
  const proofReceipt = kernelCustodyReceiptRow({
    vulnClass: 'auth_bypass',
    target: { origin: ORIGIN, method: 'GET', pathAndQuery: '/api/invoices/7' },
    exchangeIds: [],
    oobEventIds: [],
    actor: { kind: 'unattested' },
    tenancy: { kind: 'not_crossed' },
    confirmed: true,
    rule: 'coding_prove:auth_bypass',
    reason: 'Confirmed by the kernel: foreign_record_read',
    observed: 'foreign_record_read',
  })
  const record = exportStored(t, { proofReceipt })
  assert.equal(record.verification.observed, 'foreign_record_read')
})

test('without a receipt only a recorded check counts as observed, never the reason', t => {
  const bare = exportStored(t, { proofReceipt: null })
  assert.equal(bare.verification.rule, 'legacy_unreceipted')
  assert.equal(bare.verification.observed, null)
  assert.equal(bare.verification.reason, REASON)

  const checked = exportStored(t, { proofReceipt: null, checkObserved: 'header absent' })
  assert.equal(checked.verification.observed, 'header absent')
})

test('claim and observation are compared before secrets are hidden', () => {
  const secrets = ['first-secret-value-0001', 'second-secret-value-0002'].map(value => ({
    value,
    placeholder: '[redacted:persona]',
  }))
  const [claim, observed] = secrets.map(s => `read ${s.value}`) as [string, string]
  assert.equal(scrubText(claim, secrets, false), scrubText(observed, secrets, false))
  const finding = { category: 'auth_bypass', reason: REASON } as Parameters<
    typeof buildReceiptExportVerification
  >[1]
  const shown = (row: ReplayProofReceiptRow) =>
    buildReceiptExportVerification(row, finding, secrets, false).observed
  assert.equal(shown(receiptRow(observed, claim)), 'read [redacted:persona]')
  assert.equal(shown(receiptRow(claim, claim)), null)
})
