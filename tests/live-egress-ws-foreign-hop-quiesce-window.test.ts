/**
 * A sibling worker's live-egress `kovo.ws` conversation is a mutating `WS` hop of the run's origin dispatch ledger,
 * exactly as the broker barrier gates it: one admitted inside another worker's anchor-to-readback window counts as a
 * foreign mutation whether it settled (its fact is `WS`, never a replay-safe `GET`), is still in flight when the proof
 * is minted, or was abandoned on a transport failure. Clean twins: a conversation parked before the barrier and
 * refused there (zero bytes on the wire), one settled before the anchor, and a window with no sibling traffic all stay
 * quiesced. The sibling's fact records its full upgrade request headers (persona secrets stripped).
 *
 * Defensive QA verification only: an in-process broker double, host-minted fixture facts, no network.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type {
  BrokerWebsocketRequest,
  BrokerWebsocketResult,
} from '../src/server/boundary/transport/broker-ws.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import {
  createV9BrokerWebSocketTransport,
  type V9EgressCtx,
} from '../src/server/engine/live-egress.ts'
import { HostFactLog, type HostExchangeFact } from '../src/server/host-fact-log.ts'
import { originQuiesceReject } from '../src/server/kernel/oracles/tenancy-window-soundness.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import {
  proveOriginQuiesceWindow,
  type ProveQuiesceWindow,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const ORIGIN = 'http://127.0.0.1:4823'
const SECRET = 'tok-sibling-secret-3e8a1f'

type BrokerStep = (
  req: BrokerWebsocketRequest & { onQuiesceAdmitted?: () => void },
) => Promise<BrokerWebsocketResult>

function result(req: BrokerWebsocketRequest): BrokerWebsocketResult {
  const data = '{"type":"set","value":"x"}'
  return {
    origin: req.origin,
    pathAndQuery: req.pathAndQuery,
    personaHandle: null,
    originHeader: req.originHeader ?? null,
    connected: true,
    upgradeStatus: 101,
    upgradeHeaders: {},
    subprotocol: null,
    sentFrames: 1,
    receivedFrames: 0,
    totalBytes: data.length,
    frames: [{ direction: 'sent', opcode: 'text', data, bytes: data.length, timestamp: 0 }],
    graphqlWs: null,
    closeCode: null,
    closeReason: null,
    error: null,
    durationMs: 1,
  }
}

function siblingTransport(factLog: HostFactLog, step: BrokerStep) {
  const egress = {
    host: {
      broker: { executeWebSocket: step },
      signal: new AbortController().signal,
      storage: { checkBudgetExceeded: () => false, event: () => {} },
    },
    run: { id: 'run-ws-sibling', scopeRevision: 1 },
    assignmentId: 'asg-sibling',
    grant: { origin: ORIGIN, tier: 2, personas: new Map(), canRead: () => true, audit: () => {} },
    secrets: [{ value: SECRET, placeholder: '[redacted]' }],
    metrics: { terminationReason: 'completed', probesSent: 0 },
    recordedExchanges: [],
    exchangeMeta: new Map(),
    principalTiers: new Map(),
    deadlineMs: Date.now() + 60_000,
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    factLog,
  } as unknown as V9EgressCtx
  const transport = createV9BrokerWebSocketTransport(egress)
  assert.ok(transport)
  return (id: string) =>
    transport(
      null,
      {
        origin: ORIGIN,
        pathAndQuery: '/ws/objects',
        originHeader: ORIGIN,
        headers: { 'x-ref': `r-${SECRET}` },
      },
      { kind: 'hop_lease' },
      id,
    )
}

function member(f: Readonly<HostExchangeFact>): RecordedProveExchange {
  return {
    exchangeId: f.exchangeId,
    seq: f.seq,
    origin: f.origin,
    method: f.method,
    path: f.pathAndQuery,
    pathAndQuery: f.pathAndQuery,
    query: {},
    rawRequestUrl: f.pathAndQuery,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: f.status ?? 0,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorPersona: f.actor ?? 'anonymous',
    actorTenant: null,
    actorRole: null,
    credentialFingerprint: null,
    usedHandles: [],
  }
}

/** One worker-B live-egress HTTP hop through the run's dispatch ledger (as `sendEgressDispatch` records it). */
function hop(log: HostFactLog, id: string, method: string): Readonly<HostExchangeFact> {
  const dispatch = originDispatchLedgerOf(log).dispatch(ORIGIN, method)
  dispatch.admitted()
  const fact = log.recordExchange({
    exchangeId: id,
    method,
    origin: ORIGIN,
    pathAndQuery: '/api/notes/n1',
    status: 200,
  })
  dispatch.recorded(fact)
  dispatch.settle()
  return fact
}

function windowOf(
  log: HostFactLog,
  members: readonly Readonly<HostExchangeFact>[],
): ProveQuiesceWindow {
  const round = members.map(member)
  return proveOriginQuiesceWindow(
    { kind: 'recorded', factLog: log, recordedIds: new Set() },
    round,
    round,
  )
}

function foreign(w: ProveQuiesceWindow): number {
  assert.equal(w.kind === 'run_window' && w.proof.kind, 'broker_origin_quiesced')
  return w.kind === 'run_window' && w.proof.kind === 'broker_origin_quiesced'
    ? w.proof.foreignMutationsInWindow
    : -1
}

describe('live-egress kovo.ws hops bound by dispatch order', () => {
  test('a settled sibling WS conversation inside the window is a foreign WS mutation with its headers', async () => {
    const log = new HostFactLog()
    const send = siblingTransport(log, async req => (req.onQuiesceAdmitted?.(), result(req)))
    const anchor = hop(log, 'b-anchor', 'POST')
    await send('run-ws-sibling:ws:1')
    const readback = hop(log, 'b-readback', 'GET')
    const fact = log.getExchange('run-ws-sibling:ws:1')
    assert.equal(fact?.method, 'WS')
    assert.equal(fact?.requestHeaders?.['origin'], ORIGIN)
    assert.equal(
      fact?.requestHeaders?.['x-ref'],
      'r-[redacted]',
      'full upgrade headers, persona secret stripped',
    )
    assert.ok(!JSON.stringify(fact).includes(SECRET))
    const w = windowOf(log, [anchor, readback])
    assert.equal(foreign(w), 1)
    assert.equal(
      w.kind === 'run_window' && originQuiesceReject(w.proof, 'write'),
      'foreign_mutations_in_window',
    )
  })

  test('an admitted sibling WS conversation still in flight at mint time counts', async () => {
    const log = new HostFactLog()
    let release!: () => void
    const held = new Promise<void>(r => (release = r))
    let admitted!: () => void
    const onWire = new Promise<void>(r => (admitted = r))
    const send = siblingTransport(log, async req => {
      req.onQuiesceAdmitted?.()
      admitted()
      await held
      return result(req)
    })
    const anchor = hop(log, 'b-anchor', 'POST')
    const inFlight = send('run-ws-sibling:ws:2')
    await onWire
    const readback = hop(log, 'b-readback', 'GET')
    assert.equal(foreign(windowOf(log, [anchor, readback])), 1)
    release()
    await inFlight
  })

  test('an admitted sibling WS conversation abandoned on a transport failure counts', async () => {
    const log = new HostFactLog()
    const send = siblingTransport(log, async req => {
      req.onQuiesceAdmitted?.()
      throw new Error('socket hang up after upgrade')
    })
    const anchor = hop(log, 'b-anchor', 'POST')
    await assert.rejects(send('run-ws-sibling:ws:3'))
    const readback = hop(log, 'b-readback', 'GET')
    assert.equal(log.getExchange('run-ws-sibling:ws:3'), undefined)
    assert.equal(foreign(windowOf(log, [anchor, readback])), 1)
  })

  test('clean twin: refused before the barrier, settled before the anchor, or no sibling traffic stays quiesced', async () => {
    const log = new HostFactLog()
    const refused = siblingTransport(log, async () => {
      throw new Error('quiesce hold wait timed out')
    })
    const early = siblingTransport(log, async req => (req.onQuiesceAdmitted?.(), result(req)))
    await early('run-ws-sibling:ws:4')
    const anchor = hop(log, 'b-anchor', 'POST')
    await assert.rejects(refused('run-ws-sibling:ws:5'))
    const readback = hop(log, 'b-readback', 'GET')
    const w = windowOf(log, [anchor, readback])
    assert.equal(foreign(w), 0)
    const proof =
      w.kind === 'run_window' && w.proof.kind === 'broker_origin_quiesced' ? w.proof : null
    assert.equal(proof?.epochStart, 1, 'the earlier WS conversation is a mutating hop')
    assert.equal(w.kind === 'run_window' && originQuiesceReject(w.proof, 'write'), null)
  })
})
