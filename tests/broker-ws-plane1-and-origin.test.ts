/**
 * Broker WebSocket Plane-1 custody and honest capture accounting:
 *
 * - `captureTruncated` is never silent: planned frames past the frame budget (never sent) and a message the session
 *   byte budget released undelivered are counted in `truncatedFrames` / `truncatedBytes` (clean twin: a whole capture
 *   reads `captureTruncated: false`).
 * - The host-only `onRawWs` hook delivers the ordered pre-redaction frames and the unfolded upgrade header lines,
 *   while the worker-facing projection stays redacted; the run fact is recorded from Plane-1 and a cut capture carries
 *   the reserved `x-kovo-truncated` mark.
 * - `kovo.ws({ origin })` admits only a round-minted `corsCanaryOrigin`; the broker refuses a wire `Origin` that
 *   disagrees with its attestation and echoes the attestation on the result.
 *
 * Defensive QA verification only: loopback servers and host-minted fixture values.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer } from 'node:http'
import type { Socket } from 'node:net'
import { test, type TestContext } from 'node:test'

import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import {
  type BrokerWebsocketResult,
  type BrokerWsRawCapture,
  defaultWsTransport,
  type WebsocketTransport,
} from '../src/server/boundary/transport/broker-ws.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import { websocketResultToExchange } from '../src/server/boundary/transport/wire-helpers.ts'
import type { WsWireFrame } from '../src/server/boundary/transport/transport-websocket.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import {
  planProveWebsocket,
  projectProveWebsocket,
  wsPlanScope,
} from '../src/server/verify/coding-prove/prove-ws-external.ts'
import { sendRecordedWsConversation } from '../src/server/verify/coding-prove/prove-ws-fact.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { recordingWsLiveHooks } from './helpers/ws-live-hooks.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { recordedWsHeaders } from './helpers/recorded-ws-headers.ts'
import { wsResolver } from './helpers/ws-handle-resolver.ts'
import { failureOf, valueOf } from './helpers/result-arms.ts'

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const LOOPBACK = { address: '127.0.0.1', family: 4 } as const
const TEST_OPTS = { timeout: 5_000 }
const ORIGIN = 'https://app.plane1.example'
const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
const CANARY_ORIGIN = 'https://kovo-cors-0123456789abcdef.invalid'
const SECRET = 'plane1-fixture-secret-value'

function serverText(payload: Buffer): Buffer {
  if (payload.length < 126) return Buffer.concat([Buffer.from([0x81, payload.length]), payload])
  const header = Buffer.from([0x81, 126, 0, 0])
  header.writeUInt16BE(payload.length, 2)
  return Buffer.concat([header, payload])
}

/** Loopback WS server: accepts the upgrade (duplicate `X-Trace` lines), then hands the raw socket to `script`. */
async function startServer(t: TestContext, script: (socket: Socket) => void): Promise<URL> {
  const server = createServer((_req, res) => res.end())
  server.on('upgrade', (req, socket: Socket) => {
    socket.on('error', () => {})
    const accept = createHash('sha1')
      .update(String(req.headers['sec-websocket-key']) + WS_GUID)
      .digest('base64')
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `X-Trace: one\r\nx-trace: two\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
    )
    script(socket)
  })
  t.after(() => server.closeAllConnections())
  const handle = await listenDisposable(t, server)
  return new URL(`${handle.origin}/socket`)
}

function wireOptions(sendMessages: string[], maxFrames: number, maxBytes = 64 * 1024) {
  return {
    headers: {},
    subprotocols: undefined,
    sendMessages,
    maxFrames,
    maxBytes,
    timeoutMs: 2_000,
    rejectUnauthorized: true,
    egress: { proxy: null, mtls: null },
    live: recordingWsLiveHooks().live,
  }
}

function grant(): Grant {
  return {
    origin: ORIGIN,
    tier: 2,
    allowLocalLab: false,
    maxRpsPerOrigin: 50,
    canRead: candidate => candidate === ORIGIN,
    audit: () => {},
  }
}

function wireFrame(seq: number, direction: 'sent' | 'received', text: string): WsWireFrame {
  return { seq, direction, opcode: 'text', rawBytes: Buffer.from(text), timestampMs: seq }
}

/** A broker over a scripted wire transport (records the upgrade headers it was handed). */
function brokerWith(
  frames: WsWireFrame[],
  accounting = { truncatedFrames: 0, truncatedBytes: 0, captureTruncated: false },
) {
  const seenHeaders: Record<string, string>[] = []
  const wsTransport: WebsocketTransport = async (_url, _address, _signal, options) => {
    seenHeaders.push(options.headers)
    return {
      connected: true,
      upgradeStatus: 101,
      upgradeHeaders: { 'x-trace': 'one, two' },
      upgradeHeaderLines: ['X-Trace: one', 'x-trace: two'],
      subprotocol: null,
      frames,
      ...accounting,
      closeFrameReceived: true,
      closeCode: 1000,
      closeReason: null,
      error: null,
    }
  }
  const broker = new SealedRunBroker({
    resolve: async () => [PUBLIC_ADDR],
    killSwitch: new GlobalKillSwitch(),
    wsTransport,
  })
  return { broker, seenHeaders }
}

test(
  'captureTruncated counts planned frames past the frame budget (clean twin whole)',
  TEST_OPTS,
  async t => {
    const url = await startServer(t, socket => {
      socket.on('data', () => socket.write(serverText(Buffer.from('ack'))))
    })
    const cut = await defaultWsTransport(url, LOOPBACK, AbortSignal.timeout(3_000), {
      logicalHost: null,
      ...wireOptions(['first', 'second', 'third'], 1),
    })
    assert.equal(cut.connected, true)
    assert.deepEqual(
      cut.frames.map(f => `${f.seq}:${f.direction}:${f.rawBytes.toString('utf8')}`),
      ['0:sent:first', '1:received:ack'],
    )
    assert.equal(cut.truncatedFrames, 2)
    assert.equal(cut.truncatedBytes, 'second'.length + 'third'.length)
    assert.equal(cut.captureTruncated, true)
    assert.deepEqual(cut.upgradeHeaderLines.slice(-3, -1), ['X-Trace: one', 'x-trace: two'])
    assert.equal(cut.upgradeHeaders['x-trace'], 'one, two')

    const whole = await defaultWsTransport(url, LOOPBACK, AbortSignal.timeout(3_000), {
      logicalHost: null,
      ...wireOptions(['only'], 1),
    })
    assert.equal(whole.captureTruncated, false)
    assert.equal(whole.truncatedFrames, 0)
    assert.equal(whole.truncatedBytes, 0)
  },
)

test(
  'an oversized frame released by the session byte budget is counted, never silent',
  TEST_OPTS,
  async t => {
    const url = await startServer(t, socket => {
      socket.write(serverText(Buffer.alloc(2048, 0x61)))
    })
    const out = await defaultWsTransport(url, LOOPBACK, AbortSignal.timeout(3_000), {
      logicalHost: null,
      ...wireOptions([], 2, 1024),
    })
    assert.match(out.error ?? '', /byte budget exhausted/)
    assert.equal(out.frames.length, 0)
    assert.equal(out.captureTruncated, true)
    assert.equal(out.truncatedFrames, 1)
    assert.equal(out.truncatedBytes, 2048)
  },
)

test(
  'onRawWs delivers seq-ordered pre-redaction frames; the projection stays redacted',
  TEST_OPTS,
  async () => {
    const frames = [wireFrame(0, 'sent', 'hello'), wireFrame(1, 'received', `token=${SECRET}`)]
    const { broker } = brokerWith(frames, {
      truncatedFrames: 1,
      truncatedBytes: 7,
      captureTruncated: true,
    })
    const captures: BrokerWsRawCapture[] = []
    try {
      const res = await broker.probeWebsocket(
        {
          custody: { kind: 'grant' },
          origin: ORIGIN,
          pathAndQuery: '/socket',
          sendMessages: ['hello'],
          secrets: [{ value: SECRET, placeholder: '[fixture]' }],
          onRawWs: raw => captures.push(raw),
        },
        grant(),
        AbortSignal.timeout(3_000),
      )
      assert.equal(captures.length, 1)
      const [raw] = captures
      assert.deepEqual(
        raw!.frames.map(f => `${f.seq}:${f.direction}:${f.rawBytes.toString('utf8')}`),
        ['0:sent:hello', `1:received:token=${SECRET}`],
      )
      assert.deepEqual(raw!.upgradeHeaderLines, ['X-Trace: one', 'x-trace: two'])
      assert.ok(raw!.redactionSecrets.some(s => s.value === SECRET))
      assert.equal(JSON.stringify(res).includes(SECRET), false, 'the projection is redacted')
      assert.equal(
        JSON.stringify(res).includes('rawBytes'),
        false,
        'Plane-1 bytes never ride the result',
      )
      assert.equal(res.frames[1]?.bytes, `token=${SECRET}`.length)
      assert.deepEqual(
        [res.truncatedFrames, res.truncatedBytes, res.captureTruncated],
        [1, 7, true],
      )
      const outcome = projectProveWebsocket(res, s => s, 'ws-x1')
      assert.equal(outcome.captureTruncated, true)
      assert.equal(outcome.exchangeId, 'ws-x1')
      assert.equal(outcome.originAttestation, null)
    } finally {
      broker.closeTransport()
    }
  },
)

test('the run fact is recorded from Plane-1 and a cut capture carries the truncation mark', async () => {
  const log = new HostFactLog()
  const custody = {
    factLog: log,
    exchangeId: 'run-1:r1:ws1',
    actor: null,
    actorTenant: null,
    actorPrivilege: null,
    clean: (text: string) => text,
    credentialSecrets: [],
    onAnonCredentialBlanked: () => undefined,
    universe: { kind: 'canonical' } as const,
    onRecordedUnadmitted: () => assert.fail('the barrier admitted the conversation'),
  }
  const secrets = [{ value: SECRET, placeholder: '[fixture]' }]
  const result = (captureTruncated: boolean): BrokerWebsocketResult => ({
    origin: ORIGIN,
    pathAndQuery: '/socket',
    personaHandle: null,
    originHeader: ORIGIN,
    requestHeaders: recordedWsHeaders({ origin: ORIGIN }),
    connected: true,
    upgradeStatus: 101,
    upgradeHeaders: recordedWsHeaders({ 'x-trace': 'projection-view' }),
    subprotocol: null,
    sentFrames: 1,
    receivedFrames: 1,
    totalBytes: 0,
    frames: [],
    truncatedFrames: captureTruncated ? 1 : 0,
    truncatedBytes: captureTruncated ? 9 : 0,
    captureTruncated,
    originAttestation: { kind: 'same_origin' },
    closeFrameReceived: true,
    closeCode: 1000,
    closeReason: null,
    error: null,
    durationMs: 3,
    graphqlWs: null,
  })
  const record = (exchangeId: string, captureTruncated: boolean) =>
    sendRecordedWsConversation(
      { ...custody, exchangeId },
      { origin: ORIGIN, pathAndQuery: '/socket', originHeader: ORIGIN },
      async sent => {
        sent.onQuiesceAdmitted?.()
        // Delivered out of order: the fact records seq order.
        sent.onRawWs?.({
          frames: [
            wireFrame(2, 'received', `second ${SECRET}`),
            wireFrame(1, 'received', 'first'),
            wireFrame(0, 'sent', 'hi'),
          ],
          upgradeHeaderLines: ['X-Trace: one', 'x-trace: two'],
          redactionSecrets: secrets,
        })
        return result(captureTruncated)
      },
    )
  await record('run-1:r1:ws1', true)
  await record('run-1:r1:ws2', false)
  const cut = log.getExchange('run-1:r1:ws1')!
  assert.equal(cut.responseHeaders['x-kovo-truncated'], '1')
  assert.equal(cut.responseHeaders['x-trace'], 'one, two', 'headers come from the Plane-1 lines')
  assert.equal(cut.rawRequestBody?.includes('hi'), true)
  const body = cut.rawResponseBody ?? ''
  assert.ok(
    body.indexOf('first') >= 0 && body.indexOf('first') < body.indexOf('second'),
    'seq order',
  )
  assert.equal(body.includes(SECRET), false, 'Plane-1 text is re-redacted with the broker secrets')
  const whole = log.getExchange('run-1:r1:ws2')!
  assert.equal(whole.responseHeaders['x-kovo-truncated'], undefined)
})

test('kovo.ws origin: only a round-minted canary origin is admitted (fail closed otherwise)', () => {
  const uncoveredOrigins = new Set<string>()
  const core = { targetOrigin: ORIGIN, allowedOrigins: new Set([ORIGIN]), uncoveredOrigins }
  const scope = wsPlanScope(core, [
    { kind: 'corsCanaryOrigin', plaintext: CANARY_ORIGIN },
    { kind: 'redirectCanary', plaintext: 'https://kovo-redirect-00.invalid' },
  ])
  const same = valueOf(planProveWebsocket({ url: '/socket' }, scope, wsResolver()))
  assert.equal(same.originHeader, ORIGIN)
  assert.deepEqual(same.originAttestation, { kind: 'same_origin' })

  const minted = valueOf(
    planProveWebsocket({ url: '/socket', origin: CANARY_ORIGIN }, scope, wsResolver()),
  )
  assert.equal(minted.originHeader, CANARY_ORIGIN)
  assert.deepEqual(minted.originAttestation, {
    kind: 'host_minted_cross_site',
    canaryOrigin: CANARY_ORIGIN,
  })

  for (const origin of ['https://third-party.invalid', 'https://kovo-redirect-00.invalid']) {
    const refused = planProveWebsocket({ url: '/socket', origin }, scope, wsResolver())
    assert.equal(failureOf(refused).kind, 'unminted_origin')
  }
})

test('the broker verifies the attested Origin and echoes the attestation', TEST_OPTS, async () => {
  const { broker, seenHeaders } = brokerWith([])
  try {
    const attested = { kind: 'host_minted_cross_site' as const, canaryOrigin: CANARY_ORIGIN }
    const res = await broker.probeWebsocket(
      {
        custody: { kind: 'grant' },
        origin: ORIGIN,
        pathAndQuery: '/socket',
        originHeader: CANARY_ORIGIN,
        originAttestation: attested,
      },
      grant(),
      AbortSignal.timeout(3_000),
    )
    assert.equal(seenHeaders[0]?.origin, CANARY_ORIGIN)
    assert.deepEqual(res.originAttestation, attested)

    for (const [originHeader, originAttestation] of [
      ['https://third-party.invalid', { kind: 'same_origin' }],
      ['https://third-party.invalid', attested],
      [ORIGIN, { kind: 'host_minted_cross_site', canaryOrigin: ORIGIN }],
    ] as const) {
      await assert.rejects(
        broker.probeWebsocket(
          {
            custody: { kind: 'grant' },
            origin: ORIGIN,
            pathAndQuery: '/socket',
            originHeader,
            originAttestation,
          },
          grant(),
          AbortSignal.timeout(3_000),
        ),
        BrokerDenied,
      )
    }
    assert.equal(seenHeaders.length, 1, 'a refused Origin never reaches the wire')
  } finally {
    broker.closeTransport()
  }
})

test(
  'C91 M3: a c2s frame carrying a custody secret downgrades the broker WS custody (clean twin stays anonymous)',
  TEST_OPTS,
  async () => {
    const events: string[] = []
    const storage = {
      insertSecondOrderCanary: () => {
        throw new Error('ws custody never mints second-order canaries')
      },
      event: (_runId: string | null, kind: string) => {
        events.push(kind)
        return undefined
      },
    }
    const probe = async (frames: WsWireFrame[]) => {
      const { broker } = brokerWith(frames)
      try {
        return await broker.probeWebsocket(
          {
            custody: { kind: 'grant' },
            origin: ORIGIN,
            pathAndQuery: '/socket',
            sendMessages: [frames[0]!.rawBytes.toString('utf8')],
            secrets: [{ value: SECRET, placeholder: '[fixture]' }],
          },
          { ...grant(), storage },
          AbortSignal.timeout(3_000),
        )
      } finally {
        broker.closeTransport()
      }
    }
    const changed = await probe([
      wireFrame(0, 'sent', `auth ${SECRET}`),
      wireFrame(1, 'received', 'ok'),
    ])
    assert.deepEqual(changed.credentialCustody?.attestation, {
      kind: 'unattested',
      reason: 'mid_stream_credential_change',
      frameSeq: 0,
    })
    const changedEx = websocketResultToExchange(changed)
    assert.equal(
      changedEx.principalCredentialFingerprint,
      undefined,
      'no principal is attributable',
    )
    assert.equal(changedEx.wireCredentialProvenance, undefined)
    assert.ok(events.includes('broker.ws.mid_stream_credential_change'))
    assert.ok(events.includes('broker.ws.wire_events_recorded'))

    const twin = await probe([wireFrame(0, 'sent', 'hello'), wireFrame(1, 'received', 'ok')])
    assert.deepEqual(twin.credentialCustody?.attestation, { kind: 'anonymous' })
    const twinEx = websocketResultToExchange(twin)
    assert.equal(twinEx.principalCredentialFingerprint, 'anon')
    assert.equal(twinEx.wireCredentialProvenance?.authenticated, false)
  },
)

test(
  'run-registered secrets (jar / re-minted tokens) are redacted from WS frames, headers and close reason',
  TEST_OPTS,
  async () => {
    const RUN = 'run-ws-redaction'
    const JAR = 'jar-slot-fixture-cookie-value'
    const MINTED = 'reminted-fixture-token-value'
    const OTHER = 'other-run-fixture-secret-value'
    type Registrar = { registerSecret(runId: string, label: string, value: string): void }
    let register: (label: string, value: string) => void = () => {}
    const wsTransport: WebsocketTransport = async () => {
      register('reminted', MINTED) // registered while the socket is open
      return {
        connected: true,
        upgradeStatus: 101,
        upgradeHeaders: { 'set-cookie': `sid=${JAR}`, 'x-token': MINTED },
        upgradeHeaderLines: [`Set-Cookie: sid=${JAR}`, `X-Token: ${MINTED}`],
        subprotocol: null,
        frames: [
          wireFrame(0, 'received', `seen ${JAR} and ${MINTED}`),
          wireFrame(1, 'received', `peer ${OTHER}`),
        ],
        truncatedFrames: 0,
        truncatedBytes: 0,
        captureTruncated: false,
        closeFrameReceived: true,
        closeCode: 1008,
        closeReason: `bad ${JAR}`,
        error: null,
      }
    }
    const broker = new SealedRunBroker({
      resolve: async () => [PUBLIC_ADDR],
      killSwitch: new GlobalKillSwitch(),
      wsTransport,
    })
    const registrar = broker as unknown as Registrar
    registrar.registerSecret(RUN, 'jar_cookie', JAR)
    registrar.registerSecret('run-ws-other', 'other', OTHER)
    register = (label, value) => registrar.registerSecret(RUN, label, value)
    const captures: BrokerWsRawCapture[] = []
    try {
      const res = await broker.probeWebsocket(
        {
          custody: { kind: 'grant' },
          origin: ORIGIN,
          pathAndQuery: `/socket?sid=${JAR}`,
          headers: { 'x-client': JAR },
          onRawWs: raw => captures.push(raw),
        },
        {
          ...grant(),
          scopePolicy: { mode: 'staging_isolated', targetOrigins: [ORIGIN], runId: RUN },
        },
        AbortSignal.timeout(3_000),
      )
      const json = JSON.stringify(res)
      assert.equal(json.includes(JAR), false, 'jar slot value is redacted everywhere')
      assert.equal(json.includes(MINTED), false, 'a secret registered mid-socket is redacted')
      assert.equal(res.frames[0]?.data, 'seen [redacted:jar_cookie] and [redacted:reminted]')
      assert.equal(res.closeReason, 'bad [redacted:jar_cookie]')
      // Clean twin: another run's registered secret never leaks into this run's redaction set.
      assert.equal(res.frames[1]?.data, `peer ${OTHER}`)
      assert.ok(captures[0]!.redactionSecrets.some(s => s.value === JAR))
      assert.equal(
        captures[0]!.redactionSecrets.some(s => s.value === OTHER),
        false,
      )
    } finally {
      broker.closeTransport()
    }
  },
)
