/**
 * Proof (P1 systemic-fe08743269, budget-outcome-dropped): a composite patch-retest OOB hop reads CanaryBroker for its
 * fresh canary's callback. When the hop's signal aborts before the registered custody window closes, zero hits prove
 * nothing (the callback may still be in flight), so the hop must fail closed as `inconclusive`, never `succeeded`
 * with an empty OOB plane that the fixed gate reads as "impact not reproduced".
 * Clean twins: a drain that ran its full window quietly settles `succeeded` with no OOB event, and a drain that saw the
 * callback settles `succeeded` with one host-signed OOB event.
 */
import assert from 'node:assert/strict'
import test, { type TestContext } from 'node:test'
import type { Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type {
  CompositeProofReceipt,
  HopReceipt,
  HostSignedTranscript,
} from '../src/server/composite-receipt.ts'
import '../src/server/remediation/patch-workflow.ts'
import { replayBrokerCompositeHop } from '../src/server/remediation/patch-workflow-generate.ts'
import { createBrokerReplayRunnerState } from '../src/server/remediation/patch-workflow-replay-state.ts'
import {
  OOB_CUSTODY_GRACE_DEFAULT_MS,
  PROVE_SETTLE_POLL_INTERVAL_MS,
} from '../src/server/run-safety-budgets.ts'

const origin = 'http://127.0.0.1:4594'
const recordedToken = 'kovo-canary-recorded-1'
const freshToken = 'kovo-canary-fresh-1'

const grant = {
  origin,
  tier: 2,
  allowLocalLab: true,
  canRead: (o: string) => o === origin,
  audit: () => {},
  personas: new Map(),
} as unknown as Grant

const oobHop = {
  hopId: 'hop-oob',
  surface: 'http',
  target: { origin, method: 'GET', pathAndQuery: `/fetch?url=http://cb.test/${recordedToken}` },
  exchangeIds: [],
  oobEventIds: ['oob-orig'],
  browserTraceIds: [],
  consumedCapabilities: [],
  emittedCapabilities: [],
  canaryToken: recordedToken,
} as unknown as HopReceipt

const receipt = {
  chainId: 'chain-oob-drain-proof',
  hops: [oobHop],
  causalEdges: [],
  terminalImpact: { terminalHopId: 'hop-oob', preChainControlExchangeIds: [] },
} as unknown as CompositeProofReceipt

type CanaryProbe = (read: number) => boolean

function harness(probe: CanaryProbe, signal: AbortSignal) {
  const reads = { count: 0, sentPath: '' }
  const broker = {
    executeHttp: async (req: { method: string; pathAndQuery: string }) => {
      reads.sentPath = req.pathAndQuery
      return {
        method: req.method,
        pathAndQuery: req.pathAndQuery,
        status: 200,
        body: '{"queued":true}',
        bodyBytes: 15,
        reqHeaders: {},
        respHeaders: {},
        durationMs: 1,
      }
    },
  } as unknown as RequestBroker
  const canaryBroker = {
    mintCanary: () => ({ id: 'canary-fresh', token: freshToken }),
    checkCanary: (token: string) => {
      assert.equal(token, freshToken)
      const hit = probe(reads.count++)
      return { found: true, hit, triggered: hit, hits: [], detail: null }
    },
  } as unknown as CanaryBroker
  const s = createBrokerReplayRunnerState(
    { broker, grant, canaryBroker, runId: 'run-oob-drain' },
    'proof-signing-key',
    () => 1_800_000_000_000,
  )
  const result = replayBrokerCompositeHop(s, {
    receipt,
    hop: oobHop,
    hopIndex: 0,
    topoOrder: ['hop-oob'],
    incomingEdges: [],
    outgoingEdges: [],
    availableCapabilities: [],
    priorHopResults: {},
    transcriptSoFar: { entries: [] } as unknown as HostSignedTranscript,
    signal,
  })
  return { reads, result }
}

/** Drive the drain's poll timers on mocked `setTimeout` until the hop replay settles. */
async function settle<T>(t: TestContext, pending: Promise<T>): Promise<T> {
  let done = false
  const out = pending.finally(() => {
    done = true
  })
  while (!done) {
    await new Promise<void>(resolve => setImmediate(resolve))
    if (!done) t.mock.timers.tick(PROVE_SETTLE_POLL_INTERVAL_MS)
  }
  return out
}

test('patch retest: an OOB drain cut off before its custody window closes settles inconclusive, never succeeded', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const ac = new AbortController()
  const { reads, result } = harness(read => {
    if (read === 2) ac.abort(new Error('retest budget exhausted'))
    return false
  }, ac.signal)
  const res = await settle(t, result)
  assert.notEqual(
    res.outcome,
    'succeeded',
    `partial-window silence was settled as a fix: ${JSON.stringify(res)}`,
  )
  assert.equal(res.outcome, 'inconclusive')
  assert.equal(res.errorCode, 'OOB_DRAIN_SHORTFALL')
  assert.equal(res.oobEvents, undefined)
  assert.equal(reads.count, 3)
  assert.ok(
    reads.sentPath.includes(freshToken),
    'the fresh canary must replace the recorded one on the wire',
  )
})

test('patch retest: an already-aborted hop signal still reads once, and a recorded callback is kept', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const ac = new AbortController()
  const { result } = harness(read => {
    ac.abort(new Error('retest budget exhausted'))
    return read === 0
  }, ac.signal)
  const res = await settle(t, result)
  assert.equal(res.outcome, 'succeeded')
  assert.equal(res.oobEvents?.length, 1)
})

test('patch retest clean twin: a full quiet OOB drain settles succeeded with no OOB event', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const { reads, result } = harness(() => false, new AbortController().signal)
  const res = await settle(t, result)
  assert.equal(res.outcome, 'succeeded')
  assert.equal(res.oobEvents, undefined)
  assert.equal(
    reads.count,
    Math.floor(OOB_CUSTODY_GRACE_DEFAULT_MS / PROVE_SETTLE_POLL_INTERVAL_MS) + 1,
  )
})

test('patch retest clean twin: a drain that sees the callback settles succeeded with a host-signed OOB event', async t => {
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const { reads, result } = harness(read => read === 4, new AbortController().signal)
  const res = await settle(t, result)
  assert.equal(res.outcome, 'succeeded')
  assert.equal(res.oobEvents?.length, 1)
  assert.equal(res.oobEvents?.[0]?.token, freshToken)
  assert.deepEqual(res.replayedOobEventIds, [res.oobEvents?.[0]?.id])
  assert.equal(reads.count, 5)
})
