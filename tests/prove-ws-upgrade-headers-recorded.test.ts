/**
 * A `kovo.ws` round exchange records the upgrade headers the broker actually put on the wire (handles resolved), so the tenancy
 * kernel's anti-reflection / handle-redemption checks see every request part the probe carried. Before the fix the
 * round view stored `requestHeaders: {}` while the planner put the script's headers on the wire, so a value the
 * attacker echoed through an upgrade header was invisible to `hasReflectionInRequest`.
 * Clean twin: a value the probe never sent is still not a reflection.
 *
 * Defensive QA verification only: host-minted fixture values, no network.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type {
  BrokerWebsocketRequest,
  BrokerWebsocketResult,
} from '../src/server/boundary/transport/broker-ws.ts'
import { hasReflectionInRequest } from '../src/server/kernel/fact-graph/predicates.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { runProveWebsocket } from '../src/server/verify/coding-prove/prove-ws-dispatch.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { toTenancyExchange } from '../src/server/verify/coding-prove/prove-exchange-views.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { hopCustody } from './helpers/prior-grant-custody.ts'
import { recordedWsHeaders } from './helpers/recorded-ws-headers.ts'

const ORIGIN = 'http://127.0.0.1:4317'
const SENT_REF = 'ref-canary-5d2b9e71'

function echoResult(req: BrokerWebsocketRequest): BrokerWebsocketResult {
  const echoed = JSON.stringify({ ref: req.headers?.['x-client-ref'] ?? null })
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
    sentFrames: 0,
    receivedFrames: 1,
    totalBytes: echoed.length,
    frames: [
      { direction: 'received', opcode: 'text', data: echoed, bytes: echoed.length, timestamp: 0 },
    ],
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

/** The tenancy kernel's fact view of one recorded round exchange (the anti-reflection checks read it). */
function kernelFact(ex: RecordedProveExchange) {
  const [fact] = buildOracleFactGraph([
    toTenancyExchange(ex, hopCustody(ex)),
  ]).exchangesById.values()
  assert.ok(fact)
  return fact
}

function proofRound(broker: (req: BrokerWebsocketRequest) => BrokerWebsocketResult = echoResult) {
  const sent: BrokerWebsocketRequest[] = []
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    runId: 'run-ws-headers',
    targetOrigin: ORIGIN,
    send: async () => ({ status: 200, headers: {}, body: '{}' }),
    personas: attestedPersonas([
      { id: 'bob', tenant: 't2', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    sendWebsocket: {
      kind: 'bound',
      send: async (_persona, req) => (sent.push(req), broker(req)),
    },
  })
  const { state } = openRoundSandbox(
    core,
    1,
    1,
    { args: {} },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  return { core, state, sent }
}

describe('kovo.ws round exchanges keep the sent upgrade headers', () => {
  test('the recorded probe carries the header the host sent; the kernel sees the reflection', async () => {
    const { core, state, sent } = proofRound()
    await runProveWebsocket(
      core,
      [
        {
          url: '/ws/objects',
          persona: 'bob',
          headers: { 'x-client-ref': SENT_REF },
        },
      ],
      state,
    )
    assert.equal(sent[0]?.headers?.['x-client-ref'], SENT_REF, 'the header reached the wire')
    const probe = state.exchanges[0]!
    assert.equal(probe.requestHeaders['x-client-ref'], SENT_REF)
    assert.equal(probe.rawRequestHeaders['x-client-ref'], SENT_REF)
    assert.equal(probe.requestHeaders['origin'], ORIGIN, 'the pinned same-origin Origin header')
    assert.equal(
      toTenancyExchange(probe, hopCustody(probe)).requestHeaders?.['x-client-ref'],
      SENT_REF,
    )
    assert.equal(hasReflectionInRequest(kernelFact(probe), SENT_REF), true)
  })

  test('the recorded request is the broker wire view: a planned header the broker dropped is not recorded', async () => {
    const { core, state } = proofRound(req => {
      const res = echoResult(req)
      const { 'x-client-ref': _dropped, ...wire } = res.requestHeaders
      return { ...res, requestHeaders: recordedWsHeaders({ ...wire, cookie: 'sid=broker-owned' }) }
    })
    await runProveWebsocket(
      core,
      [
        {
          url: '/ws/objects',
          persona: 'bob',
          headers: { 'x-client-ref': SENT_REF },
        },
      ],
      state,
    )
    const probe = state.exchanges[0]!
    assert.equal(probe.requestHeaders['x-client-ref'], undefined, 'never the planned request')
    assert.equal(
      probe.requestHeaders['cookie'],
      '[redacted]',
      'the broker-injected persona credential',
    )
    assert.equal(probe.rawRequestHeaders['x-client-ref'], SENT_REF, 'the script view keeps it')
  })

  test('clean twin: a value the probe never sent is not a reflection', async () => {
    const { core, state } = proofRound()
    await runProveWebsocket(core, [{ url: '/ws/objects', persona: 'bob' }], state)
    const probe = state.exchanges[0]!
    assert.equal(probe.requestHeaders['x-client-ref'], undefined)
    assert.equal(hasReflectionInRequest(kernelFact(probe), SENT_REF), false)
  })
})
