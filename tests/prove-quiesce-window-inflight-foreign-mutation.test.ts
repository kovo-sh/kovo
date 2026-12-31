/**
 * Origin-quiesce proof window vs a sibling worker's foreign mutation that is dispatched INSIDE the proof window
 * (anchor .. readback) but completes after the readback, or never completes before the proof is minted.
 *
 * `HostFactLog` assigns `seq` when the response lands, so such a mutation's fact sits past the readback (or is absent).
 * The window must count it from its dispatch-order mark (taken when the request leaves the host), fail closed:
 *  - live: the production `createV9BrokerTransport` egress over a real `RequestBroker` and one loopback fixture that
 *    holds the sibling's POST; the minted proof rejects (`foreign_mutations_in_window`) while the POST is in flight
 *    AND after it completes past the readback;
 *  - unit: abandoned (transport-failed) foreign mutations inside the window count too; a foreign read in flight, and a
 *    foreign mutation dispatched after the readback, never do;
 *  - clean twin: a window with no foreign traffic still proves quiesced and the kernel accepts it.
 *
 * Defensive QA verification only: benign loopback requests against a host-owned fixture.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, describe, it, type TestContext } from 'node:test'

import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import type { EngineHttpResponse } from '../src/server/engine/engine-contracts.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { originQuiesceReject } from '../src/server/kernel/support/tenancy-window-soundness.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import {
  judgedQuiesceSpan,
  proveOriginQuiesceWindow,
  type ProveQuiesceWindow,
  NO_SIGN_IN_CREDIT,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { primedEventStore } from './helpers/primed-event-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const brokerStore = primedEventStore('prove-quiesce-window-inflight-foreign-mutation', after)

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

function member(id: string, origin: string, method: string, path: string): RecordedProveExchange {
  return {
    exchangeId: id,
    seq: 0,
    origin,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${origin}${path}`,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '{}',
    responseJson: {},
    actorPersona: 'org_a_owner',
    actorTenant: null,
    actorRole: null,
    credentialFingerprint: null,
    usedHandles: [],
  }
}

const recorded = (factLog: HostFactLog) =>
  ({ kind: 'recorded', factLog, recordedIds: new Set<string>() }) as const

const proofOf = (w: ProveQuiesceWindow) => {
  assert.equal(w.kind, 'run_window')
  return w.kind === 'run_window' ? w.proof : null
}

const QUIESCED_ONE_OWN = {
  kind: 'broker_origin_quiesced',
  epochStart: 0,
  epochEnd: 1,
  ownMutatingExchanges: 1,
  foreignMutationsInWindow: 0,
  uncertainEpoch: false,
} as const

/** One loopback target whose `/api/reset` POST is held until `release()` (a sibling's slow mutation). */
async function heldResetTarget(t: TestContext) {
  let release: () => void = () => {}
  const held = new Promise<void>(resolve => (release = resolve))
  let resetsArrived = 0
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    req.resume()
    req.on('end', () => {
      const reply = () => res.writeHead(200, { 'content-type': 'application/json' }).end('{}')
      if (req.method === 'POST' && req.url === '/api/reset') {
        resetsArrived += 1
        void held.then(reply)
      } else reply()
    })
  })
  return { origin: listener.origin, release, resetsArrived: () => resetsArrived }
}

/** The production live egress (`createV9BrokerTransport`) recording into `factLog`. */
function liveTransport(origin: string, factLog: HostFactLog) {
  const grant: Grant = {
    origin,
    tier: 3,
    maxRpsPerOrigin: 300,
    allowLocalLab: true,
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
  }
  let n = 0
  const egress = {
    host: {
      runtime: liveHostRuntime,
      signal: new AbortController().signal,
      broker: new SealedRunBroker({
        rejectUnauthorized: false,
        storage: brokerStore,
      }),
      storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
      exchangeRecorder: { record: () => ({ id: `bx-${++n}` }) },
      trace: { count: () => {} },
    },
    run: { id: 'run-quiesce-inflight', scopeRevision: 1 },
    assignmentId: 'asg-quiesce-inflight',
    grant,
    secrets: [],
    metrics: { terminationReason: 'completed', probesSent: 0 },
    recordedExchanges: [],
    exchangeMeta: new Map(),
    disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
    principalTiers: new Map(),
    deadlineMs: Date.now() + 60_000,
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    factLog,
  } as unknown as V9EgressCtx
  const transport = createV9BrokerTransport(egress)
  return (method: string, path: string): Promise<EngineHttpResponse> =>
    transport({
      round: { kind: 'no_round', reason: 'test' },
      hopCustody: 'isolated_prove',
      origin,
      method,
      path,
      headers: { 'content-type': 'application/json' },
      body: '{}',
    })
}

/** Wait until the fixture has received `count` held resets (the sibling's request is on the wire). */
async function untilArrived(target: { resetsArrived: () => number }, count: number): Promise<void> {
  while (target.resetsArrived() < count) await new Promise(resolve => setImmediate(resolve))
}

const HOP_LEASE = () => ({ kind: 'hop_lease' }) as const

describe('origin-quiesce window: in-flight foreign mutation (live egress)', () => {
  it('a sibling POST dispatched inside the window rejects the proof, in flight and after it lands', async t => {
    const target = await heldResetTarget(t)
    const factLog = new HostFactLog()
    const send = liveTransport(target.origin, factLog)

    const anchor = await send('POST', '/api/items')
    const sibling = send('POST', '/api/reset') // a sibling worker's mutation, held by the target
    await untilArrived(target, 1)
    const readback = await send('GET', '/api/items/it-1')
    const round = [
      member(anchor.exchangeId!, target.origin, 'POST', '/api/items'),
      member(readback.exchangeId!, target.origin, 'GET', '/api/items/it-1'),
    ]

    const inFlight = proofOf(
      proveOriginQuiesceWindow(recorded(factLog), round, judgedQuiesceSpan(round), {
        inScopeOrigins: new Set(),
        signInCredit: NO_SIGN_IN_CREDIT,
        leaseWindowOf: HOP_LEASE,
      }),
    )
    assert.equal(
      inFlight?.kind === 'broker_origin_quiesced' && inFlight.foreignMutationsInWindow,
      1,
    )
    assert.equal(originQuiesceReject(inFlight!, 'write'), 'foreign_mutations_in_window')

    target.release()
    const landed = await sibling
    const fact = factLog.getExchange(landed.exchangeId!)!
    const end = factLog.getExchange(readback.exchangeId!)!
    assert.ok(fact.seq > end.seq, 'completion-ordered seq puts the sibling after the readback')
    const afterLanding = proofOf(
      proveOriginQuiesceWindow(recorded(factLog), round, judgedQuiesceSpan(round), {
        inScopeOrigins: new Set(),
        signInCredit: NO_SIGN_IN_CREDIT,
        leaseWindowOf: HOP_LEASE,
      }),
    )
    assert.equal(
      afterLanding?.kind === 'broker_origin_quiesced' && afterLanding.foreignMutationsInWindow,
      1,
    )
    assert.equal(originQuiesceReject(afterLanding!, 'write'), 'foreign_mutations_in_window')
  })

  it('clean twin: no foreign traffic, or a sibling POST dispatched after the readback, stays quiesced', async t => {
    const target = await heldResetTarget(t)
    const factLog = new HostFactLog()
    const send = liveTransport(target.origin, factLog)

    const anchor = await send('POST', '/api/items')
    const readback = await send('GET', '/api/items/it-1')
    const round = [
      member(anchor.exchangeId!, target.origin, 'POST', '/api/items'),
      member(readback.exchangeId!, target.origin, 'GET', '/api/items/it-1'),
    ]
    const clean = proofOf(
      proveOriginQuiesceWindow(recorded(factLog), round, judgedQuiesceSpan(round), {
        inScopeOrigins: new Set(),
        signInCredit: NO_SIGN_IN_CREDIT,
        leaseWindowOf: HOP_LEASE,
      }),
    )
    assert.deepEqual(clean, QUIESCED_ONE_OWN)
    assert.equal(originQuiesceReject(clean!, 'write'), null)

    const sibling = send('POST', '/api/reset') // dispatched after the readback landed: outside the window
    await untilArrived(target, 1)
    assert.deepEqual(
      proofOf(
        proveOriginQuiesceWindow(recorded(factLog), round, judgedQuiesceSpan(round), {
          inScopeOrigins: new Set(),
          signInCredit: NO_SIGN_IN_CREDIT,
          leaseWindowOf: HOP_LEASE,
        }),
      ),
      QUIESCED_ONE_OWN,
    )
    target.release()
    await sibling
    assert.deepEqual(
      proofOf(
        proveOriginQuiesceWindow(recorded(factLog), round, judgedQuiesceSpan(round), {
          inScopeOrigins: new Set(),
          signInCredit: NO_SIGN_IN_CREDIT,
          leaseWindowOf: HOP_LEASE,
        }),
      ),
      QUIESCED_ONE_OWN,
    )
  })
})

describe('origin-quiesce window: unrecorded dispatches (unit)', () => {
  const ORIGIN = 'http://127.0.0.1:4100'
  const round = [
    member('a1', ORIGIN, 'POST', '/api/items'),
    member('a2', ORIGIN, 'GET', '/api/items/it-1'),
  ]

  /** Record one hop through the run's dispatch ledger (as the live egress does). */
  function hop(log: HostFactLog, exchangeId: string, method: string, path: string): void {
    const dispatch = originDispatchLedgerOf(log).dispatch(ORIGIN, method, { kind: 'canonical' })
    dispatch.recorded(
      log.recordExchange({ exchangeId, method, origin: ORIGIN, pathAndQuery: path, status: 200 }),
    )
    dispatch.settle()
  }

  it('a foreign mutation abandoned (transport failure) inside the window counts, fail closed', () => {
    const log = new HostFactLog()
    hop(log, 'a1', 'POST', '/api/items')
    const sibling = originDispatchLedgerOf(log).dispatch(`${ORIGIN}/`, 'DELETE', {
      kind: 'canonical',
    })
    sibling.admitted() // the quiesce barrier admitted the hop: bytes may have reached the target
    sibling.settle() // the broker threw: no fact, the mutation may still have committed
    hop(log, 'a2', 'GET', '/api/items/it-1')
    const proof = proofOf(
      proveOriginQuiesceWindow(recorded(log), round, judgedQuiesceSpan(round), {
        inScopeOrigins: new Set(),
        signInCredit: NO_SIGN_IN_CREDIT,
        leaseWindowOf: () => ({ kind: 'hop_lease' }),
      }),
    )
    assert.equal(originQuiesceReject(proof!, 'write'), 'foreign_mutations_in_window')
  })

  it('a foreign read in flight, a foreign mutation on another origin, or one abandoned before the anchor, never count', () => {
    const log = new HostFactLog()
    const early = originDispatchLedgerOf(log).dispatch(ORIGIN, 'POST', { kind: 'canonical' })
    early.settle()
    hop(log, 'a1', 'POST', '/api/items')
    originDispatchLedgerOf(log).dispatch(ORIGIN, 'GET', { kind: 'canonical' })
    originDispatchLedgerOf(log).dispatch('http://127.0.0.1:4200', 'POST', { kind: 'canonical' })
    hop(log, 'a2', 'GET', '/api/items/it-1')
    const proof = proofOf(
      proveOriginQuiesceWindow(recorded(log), round, judgedQuiesceSpan(round), {
        inScopeOrigins: new Set(),
        signInCredit: NO_SIGN_IN_CREDIT,
        leaseWindowOf: () => ({ kind: 'hop_lease' }),
      }),
    )
    assert.deepEqual(proof, QUIESCED_ONE_OWN)
  })
})
