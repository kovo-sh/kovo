/**
 * C47-MWPI W2-S1 (Rung-1, < 5s, hermetic): Plane-1 verification custody rides the run's `OriginQuiesceBarrier`.
 *   - an anomaly's verify window holds its origin `EXCLUSIVE_PROVE`; every stage send inside it (choreographed
 *     controls included) carries the held lease token and re-enters the hold (never self-deadlocks);
 *   - a foreign worker's mutation on the origin waits until the window releases, and the lease is released cleanly
 *     (the origin is immediately re-acquirable; telemetry counted);
 *   - a window the torn-down run can no longer attest (release refused) fails a confirmed verdict closed: no persist;
 *   - the primitive releases every held lease when the window body throws.
 * The broker hop is emulated with the REAL run quiesce seam (`BrokerOriginQuiesce.enterHop`), exactly as
 * `RequestBroker` admits a hop carrying `leaseToken`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { AutorizeAnomaly } from '../src/server/engine/autorize-diff.ts'
import type { AutorizeReplayTransport } from '../src/server/engine/autorize-replay.ts'
import {
  Plane1ExchangeCapture,
  verifyPlane1Anomalies,
  type VerifyPlane1AnomaliesDeps,
} from '../src/server/orchestration/run-session-plane1-verify.ts'
import type { TranscriptAdjudicationOutcome } from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import { withVerifyQuiesceCustody } from '../src/server/verify/adjudicator/verify-quiesce-custody.ts'
import {
  testVerifyQuiesceCustody,
  type TestVerifyQuiesce,
} from './helpers/verify-quiesce-custody.ts'

const ORIGIN = 'https://plane1-quiesce.example.test'
const tick = (): Promise<void> => new Promise(resolve => setImmediate(resolve))

const anomaly = {
  kind: 'ANOMALY_CROSS_TENANT_READ',
  captureId: 'c1',
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/items/c1',
  pathTemplate: '/api/items/:id',
  transport: 'rest',
  operationKey: 'GET /api/items/:id',
  isMutation: false,
  ownerPersona: 'owner-a',
  victimTenant: 'org-a',
  attackerPersona: 'member-b',
  attackerTenant: 'org-b',
  attackerRole: 'member',
  hostExchangeIds: { owner: 'ex-o', variant: 'ex-v', anon: 'ex-n' },
} as unknown as AutorizeAnomaly

const confirmedOut = {
  confirmed: true,
  adjudicatorPath: 'tenancy_canary',
  oracleId: 'tenancy_canary',
  vulnClass: 'cross_tenant_data_access',
  transport: 'rest',
  operationKey: 'GET /api/items/:id',
  reason: 'kernel receipt',
  rejectedBy: null,
  missingFact: null,
  exchangeIds: ['ex-v', 'ex-n'],
  oobEventIds: [],
  browserTraceIds: [],
  evidence: {},
  receiptRow: {} as never,
} as TranscriptAdjudicationOutcome

interface SentHop {
  readonly method: string
  readonly leaseToken: string | null
  readonly leaseMode: 'exclusive' | 'shared'
}

/** Stage transport emulating the broker hop: enters the run quiesce seam as the stage worker, then answers. */
async function stage(q: TestVerifyQuiesce) {
  const sent: SentHop[] = []
  let n = 0
  const base: AutorizeReplayTransport = async req => {
    const grant = await q.quiesce.enterHop({
      runKey: q.runId,
      origin: req.origin,
      workerId: q.workerId,
      leaseToken: req.leaseToken ?? null,
      mutating: req.method.toUpperCase() !== 'GET',
      signal: new AbortController().signal,
    })
    sent.push({
      method: req.method,
      leaseToken: req.leaseToken ?? null,
      leaseMode: grant.stamp.leaseMode,
    })
    grant.release()
    n += 1
    return {
      status: 200,
      responseHeaders: {},
      responseBody: '{}',
      hostExchangeId: ['ex-o', 'ex-v', 'ex-n'][n - 1] ?? `ex-${n}`,
    }
  }
  const capture = new Plane1ExchangeCapture()
  const transport = capture.wrap(base)
  for (let i = 0; i < 3; i += 1)
    await transport({ origin: ORIGIN, method: 'GET', pathAndQuery: '/api/items/c1', headers: {} })
  sent.length = 0
  return { capture, transport, sent }
}

function deps(
  q: TestVerifyQuiesce,
  arms: Awaited<ReturnType<typeof stage>>,
  adjudicate: NonNullable<VerifyPlane1AnomaliesDeps['adjudicate']>,
) {
  const persisted: string[] = []
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const d: VerifyPlane1AnomaliesDeps = {
    anomalies: [anomaly],
    capture: arms.capture,
    transport: arms.transport,
    personas: new Map(),
    quiesce: q.custody,
    signal: new AbortController().signal,
    shouldStop: () => null,
    adjudicate,
    persist: async out => {
      persisted.push(out.oracleId)
      return {
        findingId: 'f-1',
        origin: ORIGIN,
        method: 'GET',
        path: '/api/items/c1',
        vulnClass: out.vulnClass,
      }
    },
    onEvent: (kind, _message, detail) => void events.push({ kind, detail }),
  }
  return { d, persisted, events }
}

describe('Plane-1 verify custody on the origin quiesce barrier (C47-MWPI W2-S1)', () => {
  it('holds the origin exclusively, re-enters its own hops, quiesces foreign mutations, releases cleanly', async () => {
    const q = testVerifyQuiesceCustody()
    const arms = await stage(q)
    let foreignSettled = false
    let foreign: Promise<unknown> | null = null
    const { d, persisted, events } = deps(q, arms, async input => {
      // A choreographed control mutation inside the window re-enters the hold (no self-deadlock).
      await input.sendAsPersona!('owner-a', {
        role: 'victim_setup',
        origin: ORIGIN,
        method: 'POST',
        path: '/api/items',
        body: '{}',
      })
      // A foreign worker's mutation on the held origin waits for the window.
      foreign = q.quiesce
        .enterHop({
          runKey: q.runId,
          origin: ORIGIN,
          workerId: 'hunter-1',
          leaseToken: null,
          mutating: true,
          signal: new AbortController().signal,
        })
        .then(g => ((foreignSettled = true), g.release()))
      for (let i = 0; i < 5; i += 1) await tick()
      assert.equal(foreignSettled, false, 'a foreign mutation never lands inside the verify window')
      return confirmedOut
    })
    const res = await verifyPlane1Anomalies(d)
    assert.deepEqual(res.findingIds, ['f-1'])
    assert.deepEqual(persisted, ['tenancy_canary'])
    assert.equal(arms.sent.length, 1)
    assert.equal(arms.sent[0]?.method, 'POST')
    assert.ok(arms.sent[0]?.leaseToken, 'the window hop carries its held lease token')
    assert.equal(arms.sent[0]?.leaseMode, 'exclusive', 'the hop re-entered the exclusive hold')
    await foreign
    assert.equal(foreignSettled, true, 'the foreign mutation is admitted once the window released')
    const window = events.find(e => e.kind === 'autorize.confirm.quiesce_window')
    assert.equal(window?.detail.origins, 1)
    assert.equal(window?.detail.uncertain, false)
    assert.equal(window?.detail.releaseFailures, 0)
    const telemetry = q.quiesce.forRun(q.runId).telemetry()
    assert.equal(telemetry.workers[q.workerId]?.exclusive_grants, 1)
    // Released: the origin is immediately re-acquirable by another worker.
    const again = await q.quiesce.acquireLease({
      runKey: q.runId,
      origin: ORIGIN,
      workerId: 'hunter-2',
      signal: null,
    })
    assert.equal(q.quiesce.releaseLease(q.runId, again).state, 'released')
  })

  it('a window the torn-down run cannot attest fails a confirmed verdict closed (never persisted)', async () => {
    const q = testVerifyQuiesceCustody()
    const arms = await stage(q)
    const { d, persisted } = deps(q, arms, async () => {
      q.quiesce.disposeRun(q.runId) // run teardown mid-window: the lease release is refused
      return confirmedOut
    })
    const res = await verifyPlane1Anomalies(d)
    assert.deepEqual(persisted, [], 'no row behind an unattested window')
    assert.equal(res.confirmed.length, 0)
    assert.deepEqual(res.rejectedReasons, ['tenancy_canary:quiesce_window_uncertain'])
  })

  it('withVerifyQuiesceCustody releases every held origin when the window body throws', async () => {
    const q = testVerifyQuiesceCustody()
    const other = 'https://plane1-quiesce-b.example.test'
    await assert.rejects(
      withVerifyQuiesceCustody(
        q.custody,
        [other, ORIGIN, `${ORIGIN}/x`],
        async window => {
          assert.ok(window.leaseTokenFor(`${ORIGIN}/api`), 'origins are held by lane (URL origin)')
          assert.equal(window.leaseTokenFor('https://unheld.example.test'), null)
          throw new Error('window body failed')
        },
        null,
      ),
      /window body failed/,
    )
    for (const origin of [ORIGIN, other]) {
      const token = await q.quiesce.acquireLease({
        runKey: q.runId,
        origin,
        workerId: 'hunter-3',
        signal: null,
      })
      q.quiesce.releaseLease(q.runId, token)
    }
  })
})
