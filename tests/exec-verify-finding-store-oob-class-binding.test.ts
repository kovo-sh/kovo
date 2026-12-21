/**
 * Late OOB ProofReceipt promotion binds by (replay spec, class): a callback of one class carried by an exchange that a
 * confirmed finding of another class cites never overwrites that finding's proof receipt, and a replay spec is never
 * bound to a second finding. Clean twin: a same-class pending finding with a matching spec still confirms through it.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { describe, test, type TestContext } from 'node:test'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { mintKernelConfirmedVerdict } from '../src/server/kernel/index.ts'
import { buildOobReceipt } from '../src/server/proof-receipt.ts'
import { events, evidence, findings } from '../src/server/storage/schema.ts'
import type { ReplaySpecRow } from '../src/server/store.ts'
import {
  findOobMatchingReplaySpec,
  persistOobReceiptFinding,
} from '../src/server/verify/inline/exec-verify-finding-store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4531'
const SCRIPT = 'export default async () => {}'

function chainSpec(cwe: string, carrierId: string): DeclarativeReplaySpec {
  return {
    version: 1,
    kind: 'http_chain',
    spaCatchallControl: false,
    origin: ORIGIN,
    title: `Async callback proof ${cwe}`,
    category: 'injection-input',
    cwe,
    severity: 'high',
    severityRationale: 'Outbound callback reached the host relay',
    impact: 'Server-side request reached the host relay',
    remediation: 'Disable external entity resolution and outbound fetches',
    recheckInstructions: 'Replay the carrier request',
    steps: [
      {
        id: 'control',
        role: 'control',
        description: 'Control request',
        request: {
          origin: ORIGIN,
          method: 'POST',
          pathAndQuery: '/import',
          followRedirects: false,
        },
      },
      {
        id: 'probe',
        role: 'probe',
        description: 'Probe request',
        request: {
          origin: ORIGIN,
          method: 'POST',
          pathAndQuery: '/import',
          followRedirects: false,
        },
      },
    ],
    agentScript: {
      kind: 'agent_script',
      runtime: 'ts',
      script: SCRIPT,
      scriptSha256: createHash('sha256').update(SCRIPT).digest('hex'),
      verdict: 'confirmed',
      exchangeIds: [carrierId],
      transcriptDigests: [],
      confirmedAt: Date.now(),
    },
  } as DeclarativeReplaySpec
}

async function fixture(t: TestContext) {
  const { storage } = makeStore(t, 'kovo-oob-class-binding-')
  const { runId } = await setupApprovedRun(storage, {
    seeds: [ORIGIN],
    environment: 'local-lab',
    tier: 3,
  })
  const run = storage.run(runId)
  const asset = run.candidates[0]!
  const assignment = storage.makeWorker(
    run,
    'verification',
    asset,
    'Verifier',
    'Async callback promotion',
  )
  return { storage, run, asset, assignment }
}

function oobInput(vulnClass: 'ssrf' | 'xxe', carrierId: string, assignmentId: string) {
  const subscriptionId = `sub-${randomUUID()}`
  const receipt = buildOobReceipt({
    vulnClass,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/import',
    exchangeIds: [carrierId],
    oobEventId: `oob-${randomUUID()}`,
    claimedDelta: 'relay received the callback',
  })
  // H2: the persist input is the kernel facade's minted witness, never a hand-built verification record.
  const verification = mintKernelConfirmedVerdict({
    confirmed: true,
    vulnClass,
    rule: 'oob' as const,
    reason: 'host relay recorded the signed callback',
    observed: 'callback',
    expected: 'callback',
  })
  return {
    vulnClass,
    origin: ORIGIN,
    param: null,
    carrier: { id: carrierId, assignmentId },
    receipt,
    verification,
    subscriptionId,
  }
}

const findingRows = (storage: Awaited<ReturnType<typeof fixture>>['storage']) =>
  storage.db.select().from(findings).all()

describe('late OOB receipt promotion binds by (spec, class)', () => {
  test('a different-class callback never overwrites a confirmed finding receipt nor rebinds its spec', async t => {
    const { storage, run, asset, assignment } = await fixture(t)
    const carrierId = `ex-${randomUUID()}`
    const f1 = randomUUID()
    const spec: ReplaySpecRow = storage.createReplaySpec(
      run,
      assignment,
      f1,
      chainSpec('CWE-611', carrierId),
      [ORIGIN],
      {
        verifiedInline: true,
        lastVerificationDiff: {
          verdict: 'confirmed',
          verificationTier: 'runtime_confirmed',
          controlPassed: true,
          assertionSummary: { observed: 'callback', expected: 'callback' },
          stepStatuses: [],
          retriesRemaining: 1,
        },
      },
    )
    const f1Receipt = {
      receipt: {
        vulnClass: 'xxe',
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/import' },
        exchangeIds: [carrierId],
        oobEventIds: ['oob-f1'],
        browserTraceIds: [],
        claimedDelta: 'external entity fetched',
      },
      verification: {
        confirmed: true,
        vulnClass: 'xxe',
        rule: 'oob',
        reason: 'entity callback',
        observed: 'callback',
        expected: 'callback',
      },
      compiledPredicate: { kind: 'oob_callback_absent', version: 1 },
    }
    storage.setReplaySpecProof(run.id, spec.id, {
      replaySpecId: spec.id,
      findingId: f1,
      verdict: 'confirmed',
      runtime: 'ts',
      scriptSha256: spec.specSha256,
      receipt: f1Receipt as never,
      createdAt: Date.now(),
    })
    storage.upsertChainFinding(
      run,
      asset.id,
      {
        id: f1,
        origin: ORIGIN,
        title: 'Confirmed XXE',
        status: 'confirmed',
        severity: 'high',
        reason: 'Entity callback reached the relay.',
        remediation: 'Disable external entities.',
        evidenceIds: [],
        exchangeIds: [carrierId],
        scopeRevision: run.scopeRevision,
        category: 'injection-input',
        cwe: 'CWE-611',
        confidence: 'high',
        verification: 'ProofReceipt',
        verificationTier: 'runtime_confirmed',
        findingKind: 'multi_step_chain',
        replaySpecId: spec.id,
      },
      spec.id,
      [ORIGIN],
    )

    // A late outbound-request (CWE-918) callback carried by the same exchange.
    assert.equal(
      persistOobReceiptFinding(storage, run, oobInput('ssrf', carrierId, assignment.id)),
      true,
    )

    const proof = storage.replaySpecProof(run.id, spec.id)
    assert.equal(proof?.findingId, f1)
    assert.equal(proof?.receipt?.receipt.vulnClass, 'xxe')
    // Historical rows may still carry the retired `compiledPredicate` JSON key; it round-trips as opaque data.
    assert.deepEqual(
      (proof?.receipt as unknown as Record<string, unknown> | undefined)?.compiledPredicate,
      f1Receipt.compiledPredicate,
    )
    const rows = findingRows(storage)
    const boundToSpec = rows.filter(row => row.replaySpecId === spec.id).map(row => row.id)
    assert.deepEqual(boundToSpec, [f1])
    const f1Row = rows.find(row => row.id === f1)
    assert.equal(f1Row?.finding.cwe, 'CWE-611')
    // The callback still confirms its own class, as a separate spec-free finding.
    const ssrf = rows.filter(row => row.finding.cwe === 'CWE-918')
    assert.equal(ssrf.length, 1)
    assert.equal(ssrf[0]!.finding.status, 'confirmed')
    assert.notEqual(ssrf[0]!.id, f1)
    assert.equal(ssrf[0]!.replaySpecId ?? null, null)
  })

  test('a different-class callback never re-classes a pending finding bound to the matched spec', async t => {
    const { storage, run, asset, assignment } = await fixture(t)
    const carrierId = `ex-${randomUUID()}`
    const f1 = randomUUID()
    const spec = storage.createReplaySpec(run, assignment, f1, chainSpec('CWE-611', carrierId), [
      ORIGIN,
    ])
    storage.upsertChainFinding(
      run,
      asset.id,
      {
        id: f1,
        origin: ORIGIN,
        title: 'Pending XXE',
        status: 'needs_review',
        severity: 'high',
        reason: 'Awaiting the entity callback.',
        remediation: 'Disable external entities.',
        evidenceIds: [],
        exchangeIds: [carrierId],
        scopeRevision: run.scopeRevision,
        category: 'injection-input',
        cwe: 'CWE-611',
        findingKind: 'multi_step_chain',
        replaySpecId: spec.id,
      },
      spec.id,
      [ORIGIN],
    )

    assert.equal(
      persistOobReceiptFinding(storage, run, oobInput('ssrf', carrierId, assignment.id)),
      true,
    )

    const rows = findingRows(storage)
    const f1Row = rows.find(row => row.id === f1)
    assert.equal(f1Row?.finding.cwe, 'CWE-611')
    assert.notEqual(f1Row?.finding.status, 'confirmed')
    assert.equal(storage.replaySpecProof(run.id, spec.id)?.verdict ?? null, null)
    assert.deepEqual(
      rows.filter(row => row.replaySpecId === spec.id).map(row => row.id),
      [f1],
    )
  })

  test('clean twin: a same-class callback confirms the pending finding through its own spec', async t => {
    const { storage, run, asset, assignment } = await fixture(t)
    const carrierId = `ex-${randomUUID()}`
    const f1 = randomUUID()
    const spec = storage.createReplaySpec(run, assignment, f1, chainSpec('CWE-611', carrierId), [
      ORIGIN,
    ])
    storage.upsertChainFinding(
      run,
      asset.id,
      {
        id: f1,
        origin: ORIGIN,
        title: 'Pending XXE',
        status: 'needs_review',
        severity: 'high',
        reason: 'Awaiting the entity callback.',
        remediation: 'Disable external entities.',
        evidenceIds: [],
        exchangeIds: [carrierId],
        scopeRevision: run.scopeRevision,
        category: 'injection-input',
        cwe: 'CWE-611',
        findingKind: 'multi_step_chain',
        replaySpecId: spec.id,
      },
      spec.id,
      [ORIGIN],
    )

    assert.equal(
      persistOobReceiptFinding(storage, run, oobInput('xxe', carrierId, assignment.id)),
      true,
    )

    const rows = findingRows(storage)
    const f1Row = rows.find(row => row.id === f1)
    assert.equal(f1Row?.finding.status, 'confirmed')
    assert.equal(f1Row?.finding.cwe, 'CWE-611')
    assert.equal(f1Row?.replaySpecId, spec.id)
    const proof = storage.replaySpecProof(run.id, spec.id)
    assert.equal(proof?.verdict, 'confirmed')
    assert.equal(proof?.findingId, f1)
    assert.equal(proof?.receipt?.receipt.vulnClass, 'xxe')
    assert.equal(rows.length, 1)
  })

  test('a spec-free callback never confirms a same-class pending finding bound to another spec', async t => {
    const { storage, run, asset, assignment } = await fixture(t)
    const f2 = randomUUID()
    const otherSpec = storage.createReplaySpec(
      run,
      assignment,
      f2,
      chainSpec('CWE-611', `ex-${randomUUID()}`),
      [ORIGIN],
    )
    storage.upsertChainFinding(
      run,
      asset.id,
      {
        id: f2,
        origin: ORIGIN,
        title: 'Pending XXE',
        status: 'needs_review',
        severity: 'high',
        reason: 'Awaiting the entity callback of its own carrier.',
        remediation: 'Disable external entities.',
        evidenceIds: [],
        exchangeIds: [],
        scopeRevision: run.scopeRevision,
        category: 'injection-input',
        cwe: 'CWE-611',
        findingKind: 'multi_step_chain',
        replaySpecId: otherSpec.id,
      },
      otherSpec.id,
      [ORIGIN],
    )

    // Same class, unrelated carrier and subscription: no spec matches, so the callback is spec-free.
    assert.equal(
      persistOobReceiptFinding(storage, run, oobInput('xxe', `ex-${randomUUID()}`, assignment.id)),
      true,
    )

    const rows = findingRows(storage)
    const f2Row = rows.find(row => row.id === f2)
    assert.notEqual(f2Row?.finding.status, 'confirmed')
    assert.equal(f2Row?.replaySpecId, otherSpec.id)
    assert.equal(storage.replaySpecProof(run.id, otherSpec.id)?.verdict ?? null, null)
    const confirmed = rows.filter(row => row.finding.status === 'confirmed')
    assert.equal(confirmed.length, 1)
    assert.notEqual(confirmed[0]!.id, f2)
    assert.equal(confirmed[0]!.replaySpecId ?? null, null)
    assert.equal(confirmed[0]!.finding.cwe, 'CWE-611')
  })

  test('a replay-spec read failure throws before any write instead of confirming spec-free', async t => {
    const { storage, run, asset, assignment } = await fixture(t)
    const carrierId = `ex-${randomUUID()}`
    const f1 = randomUUID()
    const spec = storage.createReplaySpec(run, assignment, f1, chainSpec('CWE-611', carrierId), [
      ORIGIN,
    ])
    storage.upsertChainFinding(
      run,
      asset.id,
      {
        id: f1,
        origin: ORIGIN,
        title: 'Pending XXE',
        status: 'needs_review',
        severity: 'high',
        reason: 'Awaiting the entity callback.',
        remediation: 'Disable external entities.',
        evidenceIds: [],
        exchangeIds: [carrierId],
        scopeRevision: run.scopeRevision,
        category: 'injection-input',
        cwe: 'CWE-611',
        findingKind: 'multi_step_chain',
        replaySpecId: spec.id,
      },
      spec.id,
      [ORIGIN],
    )
    const artifactsBefore = storage.db.select().from(evidence).all().length
    t.mock.method(storage, 'listReplaySpecs', () => {
      throw new Error('replay_specs read failed')
    })

    assert.throws(
      () => persistOobReceiptFinding(storage, run, oobInput('xxe', carrierId, assignment.id)),
      /replay_specs read failed/,
    )

    const rows = findingRows(storage)
    assert.deepEqual(
      rows.map(row => [row.id, row.finding.status]),
      [[f1, 'needs_review']],
    )
    assert.equal(storage.replaySpecProof(run.id, spec.id)?.verdict ?? null, null)
    assert.equal(storage.db.select().from(evidence).all().length, artifactsBefore)
  })

  test('a confirm write failure rolls back the whole confirm so the outbox retry lands exactly once', async t => {
    const { storage, run, asset, assignment } = await fixture(t)
    const carrierId = `ex-${randomUUID()}`
    const f1 = randomUUID()
    const spec = storage.createReplaySpec(run, assignment, f1, chainSpec('CWE-611', carrierId), [
      ORIGIN,
    ])
    storage.upsertChainFinding(
      run,
      asset.id,
      {
        id: f1,
        origin: ORIGIN,
        title: 'Pending XXE',
        status: 'needs_review',
        severity: 'high',
        reason: 'Awaiting the entity callback.',
        remediation: 'Disable external entities.',
        evidenceIds: [],
        exchangeIds: [carrierId],
        scopeRevision: run.scopeRevision,
        category: 'injection-input',
        cwe: 'CWE-611',
        findingKind: 'multi_step_chain',
        replaySpecId: spec.id,
      },
      spec.id,
      [ORIGIN],
    )
    const artifactsBefore = storage.db.select().from(evidence).all().length
    const confirmEvents = () =>
      storage.db
        .select()
        .from(events)
        .all()
        .filter(row => row.kind === 'oob.receipt_confirmed').length
    const input = oobInput('xxe', carrierId, assignment.id)
    // The last write of the confirm (the finding row) fails after the artifact, event and spec proof were written.
    const upsert = t.mock.method(storage, 'upsertChainFinding', () => {
      throw new Error('findings write failed')
    })

    assert.throws(() => persistOobReceiptFinding(storage, run, input), /findings write failed/)

    assert.deepEqual(
      findingRows(storage).map(row => [row.id, row.finding.status]),
      [[f1, 'needs_review']],
    )
    assert.equal(storage.replaySpecProof(run.id, spec.id)?.verdict ?? null, null)
    assert.equal(storage.db.select().from(evidence).all().length, artifactsBefore)
    assert.equal(confirmEvents(), 0)

    // The outbox retry (same promotion) confirms the finding through its spec, with one artifact and one event.
    upsert.mock.restore()
    assert.equal(persistOobReceiptFinding(storage, run, input), true)
    const f1Row = findingRows(storage).find(row => row.id === f1)
    assert.equal(f1Row?.finding.status, 'confirmed')
    assert.equal(f1Row?.replaySpecId, spec.id)
    const proof = storage.replaySpecProof(run.id, spec.id)
    assert.equal(proof?.verdict, 'confirmed')
    assert.equal(proof?.findingId, f1)
    assert.equal(storage.db.select().from(evidence).all().length, artifactsBefore + 1)
    assert.equal(confirmEvents(), 1)
  })

  test('the matcher skips a different-class spec citing the carrier and selects the same-class one', async t => {
    const { storage, run, assignment } = await fixture(t)
    const carrierId = `ex-${randomUUID()}`
    const other = storage.createReplaySpec(
      run,
      assignment,
      randomUUID(),
      chainSpec('CWE-611', carrierId),
      [ORIGIN],
    )
    const own = storage.createReplaySpec(
      run,
      assignment,
      randomUUID(),
      chainSpec('CWE-918', carrierId),
      [ORIGIN],
    )
    const match = (cwe: string, specs: readonly ReplaySpecRow[]) =>
      findOobMatchingReplaySpec(specs, {
        subscriptionId: 'sub-none',
        carrierExchangeId: carrierId,
        origin: ORIGIN,
        cwe,
      })
    assert.equal(match('CWE-918', [other, own])?.id, own.id)
    assert.equal(match('CWE-611', [other, own])?.id, other.id)
    assert.equal(match('CWE-918', [other]), undefined)
  })
})
