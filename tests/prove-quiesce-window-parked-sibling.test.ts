/**
 * Origin-quiesce proof window vs sibling workers PARKED at the broker's origin quiesce barrier.
 *
 * The live egress opens a dispatch-ledger entry when a request leaves the host, but the barrier admits the hop later.
 * While worker `w0` holds an exclusive quiesce lease, sibling mutations wait in the barrier's FIFO with zero bytes on
 * the wire: they must not count as in-flight foreign mutations of `w0`'s window, and one refused at the barrier
 * (aborted / timed out) must leave no abandoned trace. The ledger is two-phase (`queued` -> `wire` on admission):
 *  - live: 12 parked siblings behind `w0`'s lease leave its window quiesced, before and after they land;
 *  - falsifiers (fail closed): a sibling sent with no hold, a transport that never fires the admission hook, and an
 *    admitted sibling whose socket resets mid-flight all still reject the window (`foreign_mutations_in_window`);
 *  - a sibling refused at the barrier (caller abort, barrier `wait_timeout`) never poisons a later window.
 *
 * Defensive QA verification only: benign loopback requests against a host-owned fixture.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { setTimeout as delay } from 'node:timers/promises'
import { after, describe, it, type TestContext } from 'node:test'

import type { RequestBroker, Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import {
  OriginQuiesceBarrierRegistry,
  OriginQuiesceError,
} from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import type { EngineHttpResponse } from '../src/server/engine/engine-contracts.ts'
import { LIVE_EGRESS_STAMP_EVENT } from '../src/server/engine/live-egress-witness-fields.ts'
import {
  createV9BrokerTransport,
  type V9EgressCtx,
  type V9QuiesceHold,
} from '../src/server/engine/live-egress.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { originQuiesceReject } from '../src/server/kernel/support/tenancy-window-soundness.ts'
import {
  DISPATCH_RECORDED_UNADMITTED_EVENT,
  originDispatchLedgerOf,
} from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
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

const brokerStore = primedEventStore('prove-quiesce-window-parked-sibling', after)

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const RUN_ID = 'run-quiesce-parked'
const SIBLINGS = 12

function member(id: string, origin: string, method: string, path: string): RecordedProveExchange {
  return {
    exchangeId: id,
    seq: 0,
    origin,
    method,
    path: path.split('?', 1)[0]!,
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

/** The minted window's foreign-mutation count and the kernel's window-soundness verdict for a read-mode proof. */
function mint(factLog: HostFactLog, round: readonly RecordedProveExchange[]) {
  const w: ProveQuiesceWindow = proveOriginQuiesceWindow(
    recorded(factLog),
    round,
    judgedQuiesceSpan(round),
    { inScopeOrigins: new Set(), signInCredit: NO_SIGN_IN_CREDIT, leaseWindowOf: HOP_LEASE },
  )
  assert.equal(w.kind, 'run_window')
  if (w.kind !== 'run_window' || w.proof.kind !== 'broker_origin_quiesced')
    throw new Error('expected a broker_origin_quiesced run window')
  return { foreign: w.proof.foreignMutationsInWindow, reject: originQuiesceReject(w.proof, 'read') }
}

/**
 * One loopback target. Sibling mutations hit `POST /api/reset` (counted; held until `release()` when `hold`) and
 * `POST /api/boom` (the socket is reset mid-flight, no response). Every other request answers `{}` at once.
 */
async function target(t: TestContext, hold: boolean) {
  let release: () => void = () => {}
  const held = new Promise<void>(resolve => (release = resolve))
  let resets = 0
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    if (req.method === 'POST' && req.url === '/api/boom') {
      req.socket.destroy()
      return
    }
    req.resume()
    req.on('end', () => {
      const reply = () => res.writeHead(200, { 'content-type': 'application/json' }).end('{}')
      if (req.method === 'POST' && req.url === '/api/reset') {
        resets += 1
        if (hold) return void held.then(reply)
      }
      reply()
    })
  })
  return { origin: listener.origin, release, resets: () => resets }
}

interface Worker {
  send(method: string, path: string, quiesce?: V9QuiesceHold): Promise<EngineHttpResponse>
  readonly events: string[]
}

/** One worker's production live egress (`createV9BrokerTransport`) over the shared broker, recording into `factLog`. */
function worker(
  broker: Pick<RequestBroker, 'executeHttp'>,
  origin: string,
  factLog: HostFactLog,
  assignmentId: string,
  signal: AbortSignal = new AbortController().signal,
): Worker {
  const grant: Grant = {
    origin,
    tier: 3,
    maxRpsPerOrigin: 300,
    allowLocalLab: true,
    canRead: o => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
  }
  const events: string[] = []
  let n = 0
  const egress = {
    host: {
      runtime: liveHostRuntime,
      signal,
      broker,
      storage: {
        checkBudgetExceeded: () => false,
        noteEndpointProbe: () => {},
        // Quiesce telemetry only: every fact-logged hop's EP-W1 egress stamp is pinned in its own suite.
        event: (_runId: string, kind: string) => {
          if (kind !== LIVE_EGRESS_STAMP_EVENT) events.push(kind)
        },
      },
      exchangeRecorder: { record: () => ({ id: `${assignmentId}-bx-${++n}` }) },
      trace: { count: () => {} },
    },
    run: { id: RUN_ID, scopeRevision: 1 },
    assignmentId,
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
  return {
    events,
    send: (method, path, quiesce) =>
      transport({
        round: { kind: 'no_round', reason: 'test' },
        hopCustody: 'isolated_prove',
        origin,
        method,
        path,
        headers: { 'content-type': 'application/json' },
        body: '{}',
        ...(quiesce ? { quiesce } : {}),
      }),
  }
}

function newBroker(): RequestBroker {
  return new SealedRunBroker({ rejectUnauthorized: false, storage: brokerStore })
}

/** Counts sibling mutations entering the broker (each one has already opened its dispatch-ledger entry). */
function countingBroker(broker: RequestBroker): { broker: RequestBroker; entered: () => number } {
  let entered = 0
  const real = broker.executeHttp.bind(broker)
  broker.executeHttp = (req, grant, signal) => {
    if (req.method === 'POST' && req.pathAndQuery === '/api/reset') entered += 1
    return real(req, grant, signal)
  }
  return { broker, entered: () => entered }
}

/** Wait until `count` siblings entered the broker, then let them reach the barrier's FIFO. */
async function untilParked(entered: () => number, count: number): Promise<void> {
  while (entered() < count) await new Promise(resolve => setImmediate(resolve))
  await delay(50)
}

async function untilArrived(resets: () => number, count: number): Promise<void> {
  while (resets() < count) await new Promise(resolve => setImmediate(resolve))
}

/** `w0`'s four-hop round: setup POST (the anchor), beforeRead, probe, afterRead. */
async function w0Round(
  w0: Worker,
  origin: string,
  hold: V9QuiesceHold | undefined,
  midRound: () => Promise<void>,
): Promise<RecordedProveExchange[]> {
  const setup = await w0.send('POST', '/api/items', hold)
  await midRound()
  const before = await w0.send('GET', '/api/items/it-1', hold)
  const probe = await w0.send('GET', '/api/items/it-1?as=peer', hold)
  const after = await w0.send('GET', '/api/items/it-1', hold)
  return [
    member(setup.exchangeId!, origin, 'POST', '/api/items'),
    member(before.exchangeId!, origin, 'GET', '/api/items/it-1'),
    member(probe.exchangeId!, origin, 'GET', '/api/items/it-1?as=peer'),
    member(after.exchangeId!, origin, 'GET', '/api/items/it-1'),
  ]
}

const HOP_LEASE = () => ({ kind: 'hop_lease' }) as const

describe('origin-quiesce window: siblings parked behind an exclusive hold (live egress)', () => {
  it('12 parked sibling POSTs never poison the holder window, before or after they land', async t => {
    const fixture = await target(t, false)
    const factLog = new HostFactLog()
    const { broker, entered } = countingBroker(newBroker())
    const w0 = worker(broker, fixture.origin, factLog, 'w0')
    const siblings = Array.from({ length: SIBLINGS }, (_, i) =>
      worker(broker, fixture.origin, factLog, `w${i + 1}`),
    )
    const leaseToken = await broker.acquireQuiesceLease(
      { runId: RUN_ID, assignmentId: 'w0', origin: fixture.origin },
      null,
    )
    const hold = { workerId: 'w0', leaseToken }
    const inFlight: Promise<EngineHttpResponse>[] = []
    const round = await w0Round(w0, fixture.origin, hold, async () => {
      for (const s of siblings) inFlight.push(s.send('POST', '/api/reset'))
      await untilParked(entered, SIBLINGS)
    })

    assert.equal(fixture.resets(), 0, 'no parked sibling byte reached the target during the hold')
    assert.deepEqual(mint(factLog, round), { foreign: 0, reject: null })

    broker.releaseQuiesceLease(RUN_ID, leaseToken)
    await Promise.all(inFlight)
    assert.equal(fixture.resets(), SIBLINGS, 'every sibling is admitted once the hold is released')
    assert.deepEqual(mint(factLog, round), { foreign: 0, reject: null })
    assert.deepEqual(w0.events, [], 'admitted hops never report a barrier bypass')
  })
})

describe('origin-quiesce window: fail-closed falsifiers', () => {
  it('(i) a sibling POST sent with no hold inside the window and landing past the readback counts', async t => {
    const fixture = await target(t, true)
    const factLog = new HostFactLog()
    const broker = newBroker()
    const w0 = worker(broker, fixture.origin, factLog, 'w0')
    const w1 = worker(broker, fixture.origin, factLog, 'w1')
    let sibling: Promise<EngineHttpResponse> | null = null
    const round = await w0Round(w0, fixture.origin, undefined, async () => {
      sibling = w1.send('POST', '/api/reset')
      await untilArrived(fixture.resets, 1)
    })
    assert.equal(mint(factLog, round).foreign, 1, 'in flight on the wire')
    fixture.release()
    await sibling
    assert.deepEqual(mint(factLog, round), { foreign: 1, reject: 'foreign_mutations_in_window' })
  })

  it('(ii) a transport that never fires the admission hook keeps the send-time mark and reports it', async t => {
    const fixture = await target(t, true)
    const factLog = new HostFactLog()
    const broker = newBroker()
    const bypass: Pick<RequestBroker, 'executeHttp'> = {
      executeHttp: (req, grant, signal) => {
        const { onQuiesceAdmitted: _dropped, ...rest } = req
        return broker.executeHttp(rest, grant, signal)
      },
    }
    const w0 = worker(broker, fixture.origin, factLog, 'w0')
    const w1 = worker(bypass, fixture.origin, factLog, 'w1')
    let sibling: Promise<EngineHttpResponse> | null = null
    const round = await w0Round(w0, fixture.origin, undefined, async () => {
      sibling = w1.send('POST', '/api/reset')
      await untilArrived(fixture.resets, 1)
    })
    fixture.release()
    await sibling
    assert.deepEqual(mint(factLog, round), { foreign: 1, reject: 'foreign_mutations_in_window' })
    assert.deepEqual(w1.events, [DISPATCH_RECORDED_UNADMITTED_EVENT])
    assert.deepEqual(w0.events, [])
  })

  it('(iii) an admitted sibling POST whose socket resets mid-flight stays abandoned and counts', async t => {
    const fixture = await target(t, false)
    const factLog = new HostFactLog()
    const broker = newBroker()
    const w0 = worker(broker, fixture.origin, factLog, 'w0')
    const w1 = worker(broker, fixture.origin, factLog, 'w1')
    const round = await w0Round(w0, fixture.origin, undefined, async () => {
      await assert.rejects(w1.send('POST', '/api/boom'))
    })
    assert.deepEqual(mint(factLog, round), { foreign: 1, reject: 'foreign_mutations_in_window' })
  })
})

describe('origin-quiesce window: siblings refused at the barrier leave no trace', () => {
  it('a parked sibling aborted before admission never reaches the wire nor poisons a window', async t => {
    const fixture = await target(t, false)
    const factLog = new HostFactLog()
    const { broker, entered } = countingBroker(newBroker())
    const w0 = worker(broker, fixture.origin, factLog, 'w0')
    const abort = new AbortController()
    const w1 = worker(broker, fixture.origin, factLog, 'w1', abort.signal)
    const leaseToken = await broker.acquireQuiesceLease(
      { runId: RUN_ID, assignmentId: 'w0', origin: fixture.origin },
      null,
    )
    const round = await w0Round(w0, fixture.origin, { workerId: 'w0', leaseToken }, async () => {
      const parked = w1.send('POST', '/api/reset')
      await untilParked(entered, 1)
      abort.abort()
      await assert.rejects(parked)
    })
    assert.equal(fixture.resets(), 0)
    assert.deepEqual(mint(factLog, round), { foreign: 0, reject: null })
    broker.releaseQuiesceLease(RUN_ID, leaseToken)

    const next = await w0Round(w0, fixture.origin, undefined, async () => {})
    assert.deepEqual(mint(factLog, next), { foreign: 0, reject: null })
    assert.equal(fixture.resets(), 0)
  })

  it('a sibling hop timing out at the barrier (waitMaxMs) is dropped, not abandoned', async () => {
    const ORIGIN = 'http://127.0.0.1:4100'
    const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime, { waitMaxMs: 50 }).forRun(
      RUN_ID,
    )
    const log = new HostFactLog()
    const ledger = originDispatchLedgerOf(log)
    const fact = (exchangeId: string, method: string) => {
      const d = ledger.dispatch(ORIGIN, method, { kind: 'canonical' })
      d.admitted()
      assert.equal(
        d.recorded(
          log.recordExchange({
            exchangeId,
            method,
            origin: ORIGIN,
            pathAndQuery: '/',
            status: 200,
          }),
        ),
        'recorded',
      )
      d.settle()
    }
    const round = [member('a1', ORIGIN, 'POST', '/'), member('a2', ORIGIN, 'GET', '/')]

    const lease = await barrier.acquireExclusiveLease({
      origin: ORIGIN,
      workerId: 'w0',
      signal: null,
    })
    fact('a1', 'POST')
    // The broker's hop stage: open the dispatch at send, admit it only once the barrier grants the hop.
    const sibling = ledger.dispatch(ORIGIN, 'POST', { kind: 'canonical' })
    const siblingLease = barrier.openLease({ origin: ORIGIN, workerId: 'w1' })
    const refused = await barrier
      .enterHop({
        origin: ORIGIN,
        leaseToken: siblingLease,
        workerId: 'w1',
        signal: null,
        mode: 'EXPLORE_MUTATION',
      })
      .then(
        hop => (sibling.admitted(), hop.release(), null),
        (err: unknown) => err,
      )
      .finally(() => sibling.settle())
    assert.ok(refused instanceof OriginQuiesceError && refused.code === 'wait_timeout')
    fact('a2', 'GET')
    assert.deepEqual(ledger.unrecorded(), [])
    assert.deepEqual(mint(log, round), { foreign: 0, reject: null })
    barrier.releaseLease(lease)

    fact('b1', 'POST')
    fact('b2', 'GET')
    const next = [member('b1', ORIGIN, 'POST', '/'), member('b2', ORIGIN, 'GET', '/')]
    assert.deepEqual(mint(log, next), { foreign: 0, reject: null })
  })
})
