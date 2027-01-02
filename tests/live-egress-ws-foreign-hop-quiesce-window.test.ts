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
import { agentAssignment } from '../src/server/core/ids/broker-assignment.ts'
import { type HostRuntime, liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import assert from 'node:assert/strict'
import {
  RUN_SESSION_CALLER,
  type RuntimeRoundCaller,
} from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type {
  BrokerWebsocketRequest,
  BrokerWebsocketResult,
  BrokerWebsocketSend,
} from '../src/server/boundary/transport/broker-ws.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import {
  createV9BrokerWebSocketTransport,
  type V9EgressCtx,
  type V9WsQuiesce,
} from '../src/server/engine/live-egress.ts'
import {
  RefusedWriteFrontier,
  refusedWriteLeadSink,
} from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { HostFactLog, type HostExchangeFact } from '../src/server/host-fact-log.ts'
import { originQuiesceReject } from '../src/server/kernel/support/tenancy-window-soundness.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import {
  judgedQuiesceSpan,
  proveOriginQuiesceWindow,
  type ProveQuiesceWindow,
  NO_SIGN_IN_CREDIT,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'
import { recordedWsHeaders } from './helpers/recorded-ws-headers.ts'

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
    requestHeaders: recordedWsHeaders({
      ...req.headers,
      ...(req.originHeader ? { origin: req.originHeader } : {}),
    }),
    connected: true,
    upgradeStatus: 101,
    upgradeHeaders: recordedWsHeaders(),
    subprotocol: null,
    sentFrames: 1,
    receivedFrames: 0,
    totalBytes: data.length,
    frames: [{ direction: 'sent', opcode: 'text', data, bytes: data.length, timestamp: 0 }],
    graphqlWs: null,
    truncatedFrames: 0,
    truncatedBytes: 0,
    captureTruncated: false,
    originAttestation: null,
    closeFrameReceived: false,
    closeCode: null,
    closeReason: null,
    error: null,
    durationMs: 1,
  }
}

interface SiblingPlan {
  readonly persona: string | null
  readonly headers: Readonly<Record<string, string>>
}

const ANON_PLAN: SiblingPlan = { persona: null, headers: { 'x-ref': `r-${SECRET}` } }

type GrantPersonas = NonNullable<Grant['personas']>
const ALICE: ResolvedPersona = {
  ...{ id: 'p-alice', handle: 'alice', roleLabel: 'Member', tenantRef: 't1', privilege: 'member' },
  ...{ originAllowlist: [ORIGIN], authKind: 'cookie', headerName: null },
  ...{ secret: `sid=${SECRET}`, canaryMarkers: [] },
}
const PERSONAS: GrantPersonas = new Map([['alice', ALICE]])

function siblingTransport(
  factLog: HostFactLog,
  step: BrokerStep,
  plan: SiblingPlan = ANON_PLAN,
  runtime: HostRuntime = liveHostRuntime,
  personas: GrantPersonas = PERSONAS,
  caller: RuntimeRoundCaller = RUN_SESSION_CALLER,
  quiesce: V9WsQuiesce = { kind: 'hop_lease' },
) {
  const egress = {
    host: {
      runtime,
      broker: { probeWebsocket: step },
      signal: new AbortController().signal,
      storage: { checkBudgetExceeded: () => false, event: () => {} },
    },
    run: { id: 'run-ws-sibling', scopeRevision: 1 },
    assignmentId: 'asg-sibling',
    grant: {
      origin: ORIGIN,
      tier: 2,
      personas,
      canRead: () => true,
      audit: () => {},
    },
    secrets: [{ value: SECRET, placeholder: '[redacted]' }],
    metrics: { terminationReason: 'completed', probesSent: 0 },
    recordedExchanges: [],
    disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
    deadlineMs: Date.now() + 60_000,
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    factLog,
  } as unknown as V9EgressCtx
  const transport = createV9BrokerWebSocketTransport(egress)
  assert.ok(transport)
  return (id: string) =>
    transport(
      plan.persona,
      {
        origin: ORIGIN,
        pathAndQuery: '/ws/objects',
        originHeader: ORIGIN,
        headers: { ...plan.headers },
      },
      quiesce,
      id,
      'explore:1',
      null,
      caller,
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
  const dispatch = originDispatchLedgerOf(log).dispatch(ORIGIN, method, { kind: 'canonical' })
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
    judgedQuiesceSpan(round),
    {
      inScopeOrigins: new Set(),
      signInCredit: NO_SIGN_IN_CREDIT,
      leaseWindowOf: () => ({ kind: 'hop_lease' }),
    },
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

  test('the fact records the upgrade headers the broker put on the wire, never the planned request', async () => {
    const log = new HostFactLog()
    const received: BrokerWebsocketRequest[] = []
    // The broker double injects the persona's host-owned credential (redacted in its result), as the real broker does.
    const send = siblingTransport(
      log,
      async req => {
        received.push(req)
        req.onQuiesceAdmitted?.()
        const res = result(req)
        return req.persona
          ? {
              ...res,
              requestHeaders: recordedWsHeaders({
                ...res.requestHeaders,
                cookie: 'sid=broker-owned',
              }),
            }
          : res
      },
      { persona: 'alice', headers: { cookie: 'sid=planned-by-script', 'x-ref': 'r-wire' } },
    )
    await send('run-ws-sibling:ws:6')
    assert.equal(
      received[0]?.headers?.['cookie'],
      undefined,
      'the egress drops persona-owned headers',
    )
    const fact = log.getExchange('run-ws-sibling:ws:6')
    assert.equal(
      fact?.requestHeaders?.['cookie'],
      '[redacted]',
      'the wire credential, not the planned one',
    )
    assert.equal(fact?.requestHeaders?.['x-ref'], 'r-wire')
    assert.equal(fact?.actorTenant, 't1')
    assert.ok(!JSON.stringify(fact).includes('planned-by-script'))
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

  test('the conversation deadline is released on success, on rejection and on a throw before the send', async () => {
    const runtime = virtualHostRuntime()
    const plan: SiblingPlan = { persona: 'alice', headers: {} }
    const armed: number[] = []
    const served: BrokerStep = async req => (armed.push(runtime.pendingTimers()), result(req))
    await siblingTransport(new HostFactLog(), served, plan, runtime)('run-ws-sibling:ws:7')
    assert.ok(armed[0]! >= 1, 'the deadline is armed while the conversation runs')
    assert.equal(runtime.pendingTimers(), 0)
    const failed: BrokerStep = async () => Promise.reject(new Error('socket hang up'))
    await assert.rejects(
      siblingTransport(new HostFactLog(), failed, plan, runtime)('run-ws-sibling:ws:8'),
    )
    assert.equal(runtime.pendingTimers(), 0)
    /** Admits the persona, then throws where the custody is composed: no conversation promise exists yet. */
    class ThrowingPersonas extends Map<string, ResolvedPersona> {
      override get(): never {
        throw new Error('custody lookup failed')
      }
    }
    const throwing = new ThrowingPersonas([['alice', ALICE]])
    await assert.rejects(
      siblingTransport(new HostFactLog(), served, plan, runtime, throwing)('run-ws-sibling:ws:9'),
      /custody lookup failed/,
    )
    assert.equal(armed.length, 1, 'nothing was sent')
    assert.equal(runtime.pendingTimers(), 0)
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

test("a conversation presents its worker's assignment, the jar key of that worker's HTTP hops", async () => {
  const assignmentOf = async (caller: RuntimeRoundCaller, quiesce: V9WsQuiesce) => {
    let custody: BrokerWebsocketSend['custody'] | null = null
    const step: BrokerStep = async req => {
      custody = (req as BrokerWebsocketSend).custody
      return result(req)
    }
    const log = new HostFactLog()
    await siblingTransport(log, step, ANON_PLAN, liveHostRuntime, PERSONAS, caller, quiesce)('x1')
    return (custody as Extract<BrokerWebsocketSend['custody'], { kind: 'run' }> | null)
      ?.assignmentId
  }
  const { signal } = new AbortController()
  const worker: RuntimeRoundCaller = {
    ...{ kind: 'swarm_worker', workerId: 'w7', signal, sessionEnd: signal },
    refusedWrites: refusedWriteLeadSink(
      ...([new SwarmBoard(), new RefusedWriteFrontier(), 'w7', () => {}] as const),
    ),
  }
  assert.equal(await assignmentOf(RUN_SESSION_CALLER, { kind: 'hop_lease' }), 'asg-sibling')
  assert.equal(await assignmentOf(worker, { kind: 'hop_lease' }), 'asg-sibling::w:w7')
  const hold = { assignmentId: agentAssignment('asg-sibling', 'w9'), leaseToken: 'lease-1' }
  assert.equal(await assignmentOf(worker, { kind: 'round_lease', hold }), hold.assignmentId)
})
