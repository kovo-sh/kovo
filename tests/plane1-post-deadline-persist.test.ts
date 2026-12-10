/**
 * BH27 P1 class guard (< 1s, hermetic): the Plane-1 stage deadline can never split-brain persistence.
 *   - an attempt the stage abandoned at the deadline that confirms afterwards never calls `deps.persist`;
 *   - a persist already in flight when the deadline fires is awaited and reported confirmed (row <=> confirmed).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { AutorizeAnomaly } from '../src/server/engine/autorize-diff.ts'
import type { AutorizeReplayTransport } from '../src/server/engine/autorize-replay.ts'
import {
  Plane1ExchangeCapture,
  verifyPlane1Anomalies,
  type Plane1PersistedFinding,
  type VerifyPlane1AnomaliesDeps,
} from '../src/server/orchestration/run-session-plane1-verify.ts'
import type { TranscriptAdjudicationOutcome } from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import { testVerifyQuiesceCustody } from './helpers/verify-quiesce-custody.ts'

const ORIGIN = 'https://plane1-persist-fence.example.test'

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

const confirmedOut: TranscriptAdjudicationOutcome = {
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

async function armedCapture() {
  const capture = new Plane1ExchangeCapture()
  const ids = ['ex-o', 'ex-v', 'ex-n']
  let next = 0
  const base: AutorizeReplayTransport = async () => ({
    status: 200,
    responseHeaders: {},
    responseBody: '{}',
    hostExchangeId: ids[next++] ?? `ex-extra-${next}`,
  })
  const transport = capture.wrap(base)
  for (const _ of ids)
    await transport({ origin: ORIGIN, method: 'GET', pathAndQuery: '/api/items/c1', headers: {} })
  return { capture, transport }
}

const finding: Plane1PersistedFinding = {
  findingId: 'f-1',
  origin: ORIGIN,
  method: 'GET',
  path: '/api/items/c1',
  vulnClass: 'cross_tenant_data_access',
}

function deps(
  arms: Awaited<ReturnType<typeof armedCapture>>,
  signal: AbortSignal,
  adjudicate: VerifyPlane1AnomaliesDeps['adjudicate'],
  persist: VerifyPlane1AnomaliesDeps['persist'],
): VerifyPlane1AnomaliesDeps {
  return {
    anomalies: [anomaly],
    capture: arms.capture,
    transport: arms.transport,
    personas: new Map(),
    quiesce: testVerifyQuiesceCustody().custody,
    signal,
    shouldStop: () => null,
    adjudicate,
    persist,
  }
}

describe('Plane-1 post-deadline persistence fence (BH27 P1)', () => {
  it('an abandoned attempt that confirms after the deadline never persists', async () => {
    const arms = await armedCapture()
    const ctl = new AbortController()
    let release!: () => void
    const gate = new Promise<void>(resolve => (release = resolve))
    let adjudicated = false
    let persistCalls = 0
    const res = await verifyPlane1Anomalies(
      deps(
        arms,
        ctl.signal,
        async () => {
          setImmediate(() => ctl.abort())
          await gate
          adjudicated = true
          return confirmedOut
        },
        async () => {
          persistCalls += 1
          return finding
        },
      ),
    )
    assert.equal(
      res.attempted,
      0,
      'the deadline-cut anomaly is left unreached (caller dossiers it as a lead)',
    )
    assert.equal(res.confirmed.length, 0)
    // The abandoned attempt finishes adjudication AFTER the stage settled: it must not persist.
    release()
    for (let i = 0; i < 5; i += 1) await new Promise(resolve => setImmediate(resolve))
    assert.ok(adjudicated, 'the abandoned adjudication did run to completion')
    assert.equal(persistCalls, 0, 'no finding row is persisted after the deadline abort')
  })

  it('a persist in flight when the deadline fires is awaited and reported confirmed', async () => {
    const arms = await armedCapture()
    const ctl = new AbortController()
    let persistCalls = 0
    const res = await verifyPlane1Anomalies(
      deps(
        arms,
        ctl.signal,
        async () => confirmedOut,
        async (_out, steps) => {
          persistCalls += 1
          assert.equal(steps.length, 2, 'transcript steps are captured before the stage disposes')
          ctl.abort()
          await new Promise(resolve => setImmediate(resolve))
          return finding
        },
      ),
    )
    assert.equal(persistCalls, 1)
    assert.deepEqual(
      res.findingIds,
      ['f-1'],
      'a persisted row is never reported as an unconfirmed lead',
    )
    assert.equal(res.confirmed.length, 1)
    assert.equal(res.attempted, 1)
  })
})
