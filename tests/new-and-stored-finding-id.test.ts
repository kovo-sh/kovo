/**
 * A proof is filed under the finding the store kept, never under the id the sink made for a finding that was merged
 * away. Real `createFindingSink` over a real store; the stored row is either a normal one or one that the former fixed
 * test engine confirmed (`provenance: 'floor'`), which a later confirm may not change.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'

import type { Finding, InlineVerifyFeedback } from '../src/domain.ts'
import type { DeclarativeReplaySpec } from '../src/replay-spec.ts'
import { Store } from '../src/server/store.ts'
import { confirmedFindingFingerprint } from '../src/server/verify/confirmed-finding-identity.ts'
import type { ConfirmedOutcome } from '../src/server/verify/finding-sink.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4421'
const PATH = '/items'
const IDENTITY = { category: 'broken-access-control', cwe: 'CWE-639' } as const
const FINGERPRINT = confirmedFindingFingerprint({
  origin: ORIGIN,
  ...IDENTITY,
  endpoint: PATH,
  method: 'GET',
  opId: '',
  dispatch: '',
  mutation: { kind: 'whole_operation' },
})
const REPLAY = {
  version: 1,
  kind: 'http_chain',
  origin: ORIGIN,
  title: 'replay',
  steps: [
    { id: 'p', role: 'probe', request: { origin: ORIGIN, method: 'GET', pathAndQuery: PATH } },
  ],
} as unknown as DeclarativeReplaySpec
const CONFIRMED: InlineVerifyFeedback = {
  verdict: 'confirmed',
  verificationTier: 'runtime_confirmed',
  controlPassed: true,
  assertionSummary: { observed: '200', expected: '404' },
  stepStatuses: [{ id: 'p', role: 'probe', status: 200, bodyLen: 32 }],
  retriesRemaining: 0,
}

/** One confirmed read of `PATH`; `findingId` is the id its caller made before the store was asked. */
function outcomeOf(findingId: string): ConfirmedOutcome {
  return {
    kind: 'kernel',
    findingId,
    origin: ORIGIN,
    method: 'GET',
    path: PATH,
    mutation: { kind: 'whole_operation' },
    dispatch: '',
    vulnClass: 'bola',
    sourceOrigins: [ORIGIN],
    receipt: {
      receipt: {
        vulnClass: 'bola',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: PATH },
        exchangeIds: ['ex_1'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: '200',
      },
      verification: {
        confirmed: true,
        vulnClass: 'bola',
        rule: 'tenancy_canary',
        reason: 'confirmed',
        observed: '200',
        expected: '404',
      },
    } as unknown as ConfirmedOutcome['receipt'],
    artifact: { title: `kernel · GET ${PATH}`, payload: { path: PATH } },
    replaySpec: REPLAY,
    finding: {
      ...IDENTITY,
      title: `Cross-tenant read on GET ${PATH}`,
      status: 'confirmed',
      severity: 'medium',
      reason: 'r',
      remediation: 'r',
      impact: 'r',
      recheck: 'r',
      confidence: 'high',
      verification: 'v',
      verificationTier: 'runtime_confirmed',
      exchangeIds: ['ex_1'],
    },
  }
}

async function harness(t: TestContext) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-new-and-stored-id-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
    labEnv[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(store, { seeds: [ORIGIN] })
  const asset = run.candidates[0]!
  const assignment = store.makeWorker(run, 'investigation', asset, 'ids', 'test')
  const recorder = createRecordingFindingSink({ storage: store, run, assignment })

  const findingOf = (id: string, over: Partial<Finding>): Finding => ({
    ...IDENTITY,
    id,
    origin: ORIGIN,
    title: 'Earlier finding',
    status: 'confirmed',
    severity: 'high',
    reason: 'r',
    remediation: 'r',
    evidenceIds: [],
    scopeRevision: run.scopeRevision,
    verificationTier: 'runtime_confirmed',
    fingerprintHash: FINGERPRINT,
    ...over,
  })
  const replayFor = (id: string) =>
    store.createReplaySpec(run, assignment, id, REPLAY, [ORIGIN], {
      verifiedInline: true,
      lastVerificationDiff: CONFIRMED,
    })
  const storeFloorFinding = (): string => {
    const id = randomUUID()
    store.upsertChainFinding(run, asset.id, findingOf(id, {}), replayFor(id).id, [ORIGIN], {
      provenance: 'floor',
      verificationClass: 'runtime_confirmed',
    })
    return id
  }
  /** Confirm through the sink, with a proof file already saved under the id made for it. */
  const confirm = () => {
    const madeId = randomUUID()
    store.findingsRepo.recordProveArtifact(run.id, madeId, {
      version: 1,
      artifactJson: JSON.stringify({ proofOf: madeId }),
      createdAt: Date.now(),
    })
    const earlier = new Set(store.listReplaySpecs(run.id).map(spec => spec.id))
    const ref = recorder.sink.confirm(outcomeOf(madeId))
    const newReplays = store.listReplaySpecs(run.id).filter(spec => !earlier.has(spec.id))
    assert.equal(newReplays.length, 1)
    return { madeId, ref, replayId: newReplays[0]!.id }
  }
  const rowOf = (id: string) =>
    store.client.prepare('SELECT * FROM findings WHERE run_id = ? AND id = ?').get(run.id, id)
  const floorEvents = (): unknown[] =>
    store.client
      .prepare("SELECT detail FROM events WHERE run_id = ? AND kind = 'finding.floor_preserved'")
      .all(run.id)
      .map(row => JSON.parse(String(row['detail'])) as unknown)
  const replaysOf = (id: string) => store.listReplaySpecsForFinding(run.id, id)
  const assertEveryReplayNamesAStoredFinding = () => {
    for (const spec of store.listReplaySpecs(run.id))
      assert.ok(rowOf(spec.findingId), `replay ${spec.id} names a finding that is not stored`)
  }
  /** The replay and the proof file of one confirm are found under the id it answered, and nowhere else. */
  const assertProofFiledUnder = (storedId: string, madeId: string, replayId: string) => {
    const filed = replaysOf(storedId).map(spec => spec.id)
    assert.ok(filed.includes(replayId), 'the new replay is filed under the stored finding')
    assert.equal(replaysOf(madeId).length, 0)
    const proofFile = store.findingsRepo.proveArtifact(run.id, storedId)
    assert.deepEqual(JSON.parse(proofFile?.artifactJson ?? 'null'), { proofOf: madeId })
    assert.equal(store.findingsRepo.proveArtifact(run.id, madeId), null)
    assertEveryReplayNamesAStoredFinding()
  }
  return {
    store,
    run,
    asset,
    recorder,
    findingOf,
    replayFor,
    storeFloorFinding,
    confirm,
    rowOf,
    floorEvents,
    replaysOf,
    assertEveryReplayNamesAStoredFinding,
    assertProofFiledUnder,
  }
}

test('a confirm merged into a floor finding files its proof there and leaves the row as it was', async t => {
  const h = await harness(t)
  const floorId = h.storeFloorFinding()
  const before = h.rowOf(floorId)

  const { madeId, ref, replayId } = h.confirm()

  assert.deepEqual(ref, { findingId: floorId, created: false })
  assert.equal(h.recorder.sink.confirmedPersisted, 0)
  assert.equal(h.recorder.coverage[0]?.linkedFindingId, floorId)
  assert.deepEqual(h.floorEvents(), [
    { findingId: floorId, suppressedFindingId: madeId, provenance: 'floor' },
  ])
  assert.deepEqual(h.rowOf(floorId), before, 'the floor row keeps every field')
  h.assertProofFiledUnder(floorId, madeId, replayId)
  assert.equal(h.replaysOf(floorId).length, 2)
})

test('a confirm merged into a normal finding files its proof there too', async t => {
  const h = await harness(t)
  const first = h.confirm()
  assert.deepEqual(first.ref, { findingId: first.madeId, created: true })

  const second = h.confirm()

  assert.deepEqual(second.ref, { findingId: first.madeId, created: false })
  assert.equal(h.recorder.sink.confirmedPersisted, 1)
  assert.deepEqual(h.floorEvents(), [])
  h.assertProofFiledUnder(first.madeId, second.madeId, second.replayId)
  assert.equal(h.replaysOf(first.madeId).length, 2)
})

test('a finding with a row of its own keeps its replay when a floor finding wins over it', async t => {
  const h = await harness(t)
  // Stored first as another finding, then seen again with the floor finding's identity: its own row stays.
  const ownId = randomUUID()
  const own = h.replayFor(ownId)
  const pending = h.findingOf(ownId, { status: 'pending', cwe: 'CWE-862', fingerprintHash: 'own' })
  delete pending.verificationTier
  h.store.upsertChainFinding(h.run, h.asset.id, pending, own.id, [ORIGIN])
  const floorId = h.storeFloorFinding()
  const before = h.rowOf(ownId)

  const again = h.findingOf(ownId, {})
  const kept = h.store.upsertChainFinding(h.run, h.asset.id, again, own.id, [ORIGIN])

  assert.equal(kept.id, floorId)
  assert.deepEqual(h.rowOf(ownId), before)
  assert.deepEqual(
    h.replaysOf(ownId).map(spec => spec.id),
    [own.id],
  )
  h.assertEveryReplayNamesAStoredFinding()
})
