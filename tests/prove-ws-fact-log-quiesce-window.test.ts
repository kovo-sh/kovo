/**
 * `kovo.ws` conversations are run fact-log facts, so a proof window holding a WebSocket exchange (a GraphQL-over-WS
 * subscription readback, a WS probe) is bounded by fact-log `seq` instead of failing closed as `origin_unquiesced`
 * (`intervening_mutations_not_excluded`). Real `RequestBroker.probeWebsocket` against a loopback `graphql-transport-ws`
 * server: the subscription delivers one `next`, the broker closes the socket (the server observes it), and the window
 * over the WS members is quiesced. 0-FP twin: a sibling mutation recorded inside the same window still rejects
 * (`foreign_mutations_in_window`), and an exchange the run log never recorded still fails closed.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo, Socket } from 'node:net'
import { describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { originQuiesceReject } from '../src/server/kernel/support/tenancy-window-soundness.ts'
import { runProveWebsocket } from '../src/server/verify/coding-prove/prove-ws-dispatch.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  judgedQuiesceSpan,
  proveOriginQuiesceWindow,
  NO_SIGN_IN_CREDIT,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import { withEnv } from './helpers/with-env.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { recordingWsSend } from './helpers/recording-ws-send.ts'
import { NO_FOREIGN_WRITERS } from '../src/server/verify/coding-prove/prove-window-race.ts'

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const BEARER = 'tok-bearer-wsfact-7c1e'

const serverFrame = (text: string): Buffer => {
  const payload = Buffer.from(text, 'utf8')
  return Buffer.concat([Buffer.from([0x81, payload.length]), payload])
}

/** Client frames (masked, < 126 bytes) parsed off `state.buf`. */
function takeClientFrames(state: { buf: Buffer }): { opcode: number; text: string }[] {
  const out: { opcode: number; text: string }[] = []
  while (state.buf.length >= 6) {
    const len = state.buf[1]! & 0x7f
    if (state.buf.length < 6 + len) break
    const mask = state.buf.subarray(2, 6)
    const data = Buffer.alloc(len)
    for (let i = 0; i < len; i += 1) data[i] = state.buf[6 + i]! ^ mask[i % 4]!
    out.push({ opcode: state.buf[0]! & 0x0f, text: data.toString('utf8') })
    state.buf = state.buf.subarray(6 + len)
  }
  return out
}

/** Loopback `graphql-transport-ws` server: acks, delivers ONE `next` per subscribe and keeps the socket open. */
async function startSubscriptionServer() {
  const closed: Promise<void>[] = []
  const server = createServer((_req, res) => void res.writeHead(426).end())
  server.on('upgrade', (req, socket: Socket) => {
    closed.push(once(socket, 'close').then(() => undefined))
    const accept = createHash('sha1')
      .update(String(req.headers['sec-websocket-key']) + GUID)
      .digest('base64')
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\nSec-WebSocket-Protocol: graphql-transport-ws\r\n\r\n`,
    )
    const state = { buf: Buffer.alloc(0) }
    socket.on('data', (chunk: Buffer) => {
      state.buf = Buffer.concat([state.buf, chunk])
      for (const frame of takeClientFrames(state)) {
        if (frame.opcode === 0x8) return void socket.end()
        const msg = JSON.parse(frame.text) as { type?: string; id?: string }
        if (msg.type === 'connection_init') socket.write(serverFrame('{"type":"connection_ack"}'))
        if (msg.type === 'subscribe')
          socket.write(serverFrame(`{"id":"${msg.id}","type":"next","payload":{"data":{"n":1}}}`))
      }
    })
    socket.on('error', () => socket.destroy())
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return {
    origin,
    closed,
    async close() {
      server.closeAllConnections()
      server.close()
      await once(server, 'close')
    },
  }
}

function labGrant(origin: string): Grant {
  const alice: ResolvedPersona = {
    id: 'p-alice',
    handle: 'alice',
    roleLabel: 'Alice',
    authKind: 'bearer',
    headerName: 'Authorization',
    originAllowlist: [origin],
    secret: BEARER,
    canaryMarkers: [],
  }
  return {
    origin,
    tier: 2,
    maxRpsPerOrigin: 30,
    allowLocalLab: true,
    personas: new Map([['alice', alice]]),
    canRead: o => o === origin,
    audit: () => {},
  }
}

function round(origin: string, factLog: HostFactLog | null) {
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const core = buildProveHostCore({
    ...proveHostTestPorts(
      factLog
        ? { kind: 'recorded', factLog, recordedIds: new Set() }
        : { kind: 'unbound', reason: 'test_no_fact_log' },
    ),
    runId: 'run-wsfact',
    targetOrigin: origin,
    send: async () => ({ status: 200, headers: {}, body: '{}' }),
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    sendWebsocket: {
      kind: 'bound',
      send: factLog
        ? recordingWsSend(factLog, (_persona, req) =>
            broker.probeWebsocket(
              { ...req, custody: { kind: 'grant' } },
              labGrant(origin),
              AbortSignal.timeout(4_000),
            ),
          )
        : (_persona, req) =>
            broker.probeWebsocket(
              { ...req, custody: { kind: 'grant' } },
              labGrant(origin),
              AbortSignal.timeout(4_000),
            ),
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
  return { core, state }
}

const subscribe = {
  url: '/graphql',
  protocol: 'graphql-transport-ws',
  initMessage: { type: 'connection_init' },
  subscribeMessage: { id: '1', type: 'subscribe', payload: { query: 'subscription { n }' } },
  untilFirstNext: true,
  timeoutMs: 1_500,
}

describe('kovo.ws conversations bound the proof window through the run fact log', () => {
  test('a subscription that delivered a frame closes its socket and its window is quiesced', async () => {
    using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    const lb = await startSubscriptionServer()
    try {
      const log = new HostFactLog()
      const { core, state } = round(lb.origin, log)
      const out = await runProveWebsocket(core, ['alice', subscribe], state)
      assert.equal(out.connected, true)
      assert.ok(out.frames.some(f => f.direction === 'received' && f.data.includes('"next"')))
      // The broker closed the proof-owned socket: the server observes it (no socket outlives the conversation).
      await Promise.race([
        Promise.all(lb.closed),
        new Promise((_, reject) => setTimeout(() => reject(new Error('socket left open')), 2_000)),
      ])
      await runProveWebsocket(core, ['alice', { ...subscribe }], state)
      const [first, second] = state.exchanges
      assert.ok(first && second)
      const fact = log.getExchange(first.exchangeId)
      assert.equal(fact?.method, 'WS')
      assert.equal(fact?.status, 101)
      assert.equal(fact?.actor, 'alice')
      assert.ok(!JSON.stringify(fact).includes(BEARER), 'no persona credential in the run log')
      const w = proveOriginQuiesceWindow(
        core.evidence,
        state.exchanges,
        judgedQuiesceSpan([first, second]),
        {
          inScopeOrigins: new Set(),
          signInCredit: NO_SIGN_IN_CREDIT,
          leaseWindowOf: () => ({
            kind: 'hop_lease',
          }),
        },
      )
      assert.equal(w.kind, 'run_window')
      if (w.kind !== 'run_window') return
      assert.deepEqual(w.proof, {
        kind: 'broker_origin_quiesced',
        epochStart: 0,
        epochEnd: 2,
        ownMutatingExchanges: 2,
        foreignMutationsInWindow: 0,
        uncertainEpoch: false,
      })
      assert.equal(originQuiesceReject(w.proof, 'read'), null)
    } finally {
      await lb.close()
    }
  })

  test('0-FP twin: a sibling mutation inside the WS window still rejects; an unrecorded member fails closed', async () => {
    using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    const lb = await startSubscriptionServer()
    try {
      const log = new HostFactLog()
      const { core, state } = round(lb.origin, log)
      await runProveWebsocket(core, ['alice', subscribe], state)
      log.recordExchange({
        exchangeId: 'sibling-reset',
        method: 'POST',
        origin: lb.origin,
        pathAndQuery: '/api/reset',
        status: 200,
      })
      await runProveWebsocket(core, ['alice', subscribe], state)
      const w = proveOriginQuiesceWindow(
        core.evidence,
        state.exchanges,
        judgedQuiesceSpan(state.exchanges),
        {
          inScopeOrigins: new Set(),
          signInCredit: NO_SIGN_IN_CREDIT,
          leaseWindowOf: () => ({
            kind: 'hop_lease',
          }),
        },
      )
      assert.equal(w.kind, 'run_window')
      if (w.kind !== 'run_window') return
      assert.equal(originQuiesceReject(w.proof, 'read'), 'foreign_mutations_in_window')

      const forged = { ...state.exchanges[0]!, exchangeId: 'run-wsfact:r1:ws99' }
      const unrecorded = proveOriginQuiesceWindow(
        core.evidence,
        state.exchanges,
        judgedQuiesceSpan([forged]),
        {
          inScopeOrigins: new Set(),
          signInCredit: NO_SIGN_IN_CREDIT,
          leaseWindowOf: () => ({
            kind: 'hop_lease',
          }),
        },
      )
      assert.deepEqual(unrecorded, {
        kind: 'run_window',
        writers: NO_FOREIGN_WRITERS,
        proof: { kind: 'unquiesced', reason: 'intervening_mutations_not_excluded' },
      })

      // No bound run log: nothing is recorded and the window stays the legacy single-worker transcript.
      const unbound = round(lb.origin, null)
      await runProveWebsocket(unbound.core, ['alice', subscribe], unbound.state)
      assert.equal(
        proveOriginQuiesceWindow(
          unbound.core.evidence,
          unbound.state.exchanges,
          judgedQuiesceSpan(unbound.state.exchanges),
          {
            inScopeOrigins: new Set(),
            signInCredit: NO_SIGN_IN_CREDIT,
            leaseWindowOf: () => ({ kind: 'hop_lease' }),
          },
        ).kind,
        'single_worker_transcript',
      )
    } finally {
      await lb.close()
    }
  })
})
