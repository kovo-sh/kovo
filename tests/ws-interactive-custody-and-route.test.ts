/**
 * Stage 1 WebSocket custody (Rung 1, loopback, < 5s):
 *
 * 1. `kovo.ws(user, req, onMessage)` answers a server challenge after the `101`, through the real sandbox realm, prove
 *    host and broker: minted handles resolve on the way out, minted secrets are stripped on the way in, and every check a
 *    planned message passes holds for an answer too. A conversation that ended before its handler did never settles.
 * 2. A live page's clean text frame is recorded as an exchange; a binary, oversized or unattributable one is a breach.
 * 3. An accepted WebSocket upgrade shows a route, by its status alone.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { createServer } from 'node:http'
import type { Socket } from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { BrokerWebsocketRequest } from '../src/server/boundary/transport/broker-ws.ts'
import { bindDocumentNavigation } from '../src/server/boundary/browser/browser-session-hydration.ts'
import type {
  LiveExposedSocketFrame,
  LiveRoundHop,
} from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import { REQUEST_BODY_MAX_BYTES } from '../src/server/core/budgets/request-body-budget.ts'
import type { SurfaceAnswer } from '../src/server/core/coverage/surface-ledger-types.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { showsRoute } from '../src/server/engine/coding-swarm/catch-all-projection.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { hostHopOf } from '../src/server/verify/coding-prove/prove-host-hop.ts'
import { roundMintApi } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { openPlaywrightRoundRecorder } from '../src/server/verify/coding-prove/prove-playwright-round-recorder.ts'
import {
  runProveWebsocket,
  sendWsAnonReplay,
} from '../src/server/verify/coding-prove/prove-ws-dispatch.ts'
import { WsMessageHandler } from '../src/server/verify/coding-prove/prove-ws-interactive.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  attestedPersonas,
  proveHostTestPorts,
  testCredentialFingerprint,
} from './helpers/prove-host-test-ports.ts'
import { recordingWsSend } from './helpers/recording-ws-send.ts'
import { rootCaller } from './helpers/route-hops.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const ANON_SECRET = 'attested-credential-of-alice'

/** The masked client text frames in `data`, in order (`close`: a close frame). */
function* clientFrames(data: Buffer): Generator<string | { readonly close: true }> {
  for (let at = 0; at + 6 <= data.length;) {
    const opcode = data[at]! & 0x0f
    const short = data[at + 1]! & 0x7f
    const head = short === 126 ? 4 : 2
    const length = short === 126 ? data.readUInt16BE(at + 2) : short
    const mask = data.subarray(at + head, at + head + 4)
    const payload = data.subarray(at + head + 4, at + head + 4 + length)
    at += head + 4 + length
    if (opcode === 8) yield { close: true }
    else yield Buffer.from(payload.map((byte, i) => byte ^ mask[i % 4]!)).toString()
  }
}

/** A chat app that answers `hello` with a fresh token and lets in only a `join` that returns it. */
async function startChallengeApp(t: TestContext) {
  const seen: string[] = []
  const server = createServer((_req, res) => void res.writeHead(404).end())
  server.on('upgrade', (req, socket: Socket) => {
    socket.on('error', () => socket.destroy())
    const accept = createHash('sha1')
      .update(`${String(req.headers['sec-websocket-key'])}${WS_GUID}`)
      .digest('base64')
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    )
    const token = randomUUID()
    const say = (value: unknown) => {
      const payload = Buffer.from(JSON.stringify(value))
      assert.ok(payload.length < 126)
      socket.write(Buffer.concat([Buffer.from([0x81, payload.length]), payload]))
    }
    socket.on('data', (data: Buffer) => {
      for (const frame of clientFrames(data)) {
        if (typeof frame !== 'string') return void socket.end(Buffer.from([0x88, 0x02, 0x03, 0xe8]))
        seen.push(frame)
        const message = JSON.parse(frame) as { type: string; token?: string; note?: string }
        if (message.type === 'hello') say({ type: 'challenge', token })
        else if (message.token === token) say({ type: 'joined', note: message.note })
        else say({ type: 'refused' })
      }
    })
  })
  t.after(() => server.closeAllConnections())
  const { origin } = await listenDisposable(t, server)
  return { origin, seen }
}

const PERSONAS = attestedPersonas([
  { id: 'alice', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
])

/** Prove host ports whose `kovo.ws` is the real broker, recorded as the production egress records it. */
function realSocketPorts(t: TestContext, origin: string, tier: 1 | 2 = 2) {
  const broker = new SealedRunBroker({})
  t.after(() => broker.closeTransport())
  const grant: Grant = {
    ...{ origin, allowLocalLab: true, maxRpsPerOrigin: 50, tier },
    canRead: o => o === origin,
    audit: () => {},
  }
  const counters = new Map<string, number>()
  const send = (_persona: string | null, { persona: _p, ...req }: BrokerWebsocketRequest) =>
    broker.probeWebsocket({ ...req, custody: { kind: 'grant' } }, grant, AbortSignal.timeout(4_000))
  const secrets = [{ name: 'alice', value: ANON_SECRET, placeholder: '[alice]' }]
  const opts = {
    ...proveHostTestPorts(),
    ...{ runId: 'run-s1-ws', targetOrigin: origin, personas: PERSONAS },
    send: async () => ({ status: 404, headers: {}, body: '' }),
    onCounter: (name: string, delta = 1) =>
      void counters.set(name, (counters.get(name) ?? 0) + delta),
    sendWebsocket: {
      kind: 'bound' as const,
      send: recordingWsSend(new HostFactLog(), send, {}, secrets),
    },
  }
  return { opts, counters }
}

function openRound(opts: Parameters<typeof buildProveHostCore>[0]) {
  const core = buildProveHostCore(opts)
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
  return { core, state, mint: roundMintApi(core, state, new Set(), undefined) }
}

const hello = { url: '/chat', messages: [{ type: 'hello' }], timeoutMs: 3_000 }
type Received = { readonly data: string }
const tokenOf = ({ data }: Received) => (JSON.parse(data) as { token?: string }).token

describe('an interactive kovo.ws conversation', () => {
  test('a script returns the token the server sent after the 101', async t => {
    const app = await startChallengeApp(t)
    const { opts } = realSocketPorts(t, app.origin)
    const out = await createCodingProveHost(opts).runExploreScript({
      script: `
        const out = await kovo.ws('anon', ${JSON.stringify(hello)}, async ({ data }) => {
          const m = JSON.parse(data)
          return m.type === 'challenge' ? { type: 'join', token: m.token } : undefined
        })
        return out.frames.map(f => f.direction + ':' + JSON.parse(f.data).type)`,
    })
    assert.equal(app.seen.length, 2, JSON.stringify(out))
    assert.match(JSON.stringify(out), /sent:hello.+received:challenge.+sent:join.+received:joined/)
  })

  test('handles resolve on the way out, minted secrets are stripped on the way in, and both land in one exchange', async t => {
    const app = await startChallengeApp(t)
    const { opts, counters } = realSocketPorts(t, app.origin)
    const { core, state, mint } = openRound(opts)
    const handle = String(mint('victimCanary'))
    const { plaintext } = state.mints.get(handle)!
    const read: string[] = []
    const onMessage = async (m: Received) => {
      read.push(m.data)
      const token = tokenOf(m)
      return token === undefined ? undefined : { type: 'join', token, note: handle }
    }
    await runProveWebsocket(core, ['alice', hello, new WsMessageHandler(onMessage)], state)
    assert.ok(app.seen[1]?.includes(plaintext), 'the app got the plaintext')
    assert.equal(read.length, 2)
    assert.ok(!read.join().includes(plaintext))
    assert.equal((JSON.parse(read[1]!) as { note: string }).note, handle)
    const [recorded, ...more] = state.exchanges
    assert.equal(more.length, 0)
    assert.deepEqual(recorded?.usedHandles, [handle])
    assert.ok(recorded?.requestBody?.includes(plaintext))
    assert.equal(hostHopOf(recorded!)?.acceptance?.kind, 'ws_conversation')
    assert.equal(state.canaries[0]?.mintedInExchangeId, recorded?.exchangeId)
    assert.equal(counters.get('coding_prove.ws.interactive_recorded'), 1)
    // Its token is spent, so a replay would be refused for that alone: the host sends none.
    const plan = { placement: 'after_probe', keepSecrets: [] } as const
    assert.deepEqual(await sendWsAnonReplay(core, state, recorded!, plan), { kind: 'unplanned' })
  })

  test('a handler that throws raises its own error, and the conversation stays recorded as unsettled', async t => {
    const app = await startChallengeApp(t)
    const { core, state } = openRound(realSocketPorts(t, app.origin).opts)
    const broken = new Error('no such field')
    await assert.rejects(
      runProveWebsocket(
        core,
        ['alice', hello, new WsMessageHandler(() => Promise.reject(broken))],
        state,
      ),
      (err: unknown) => err === broken,
    )
    assert.equal(hostHopOf(state.exchanges[0]!)?.acceptance?.kind, 'ws_unsettled')
  })

  test('a conversation whose time ran out while its handler still worked is unsettled', async t => {
    const app = await startChallengeApp(t)
    const { core, state } = openRound(realSocketPorts(t, app.origin).opts)
    const never = () => new Promise<never>(() => {})
    await runProveWebsocket(
      core,
      ['alice', { ...hello, timeoutMs: 500 }, new WsMessageHandler(never)],
      state,
    )
    assert.equal(app.seen.length, 1)
    assert.equal(hostHopOf(state.exchanges[0]!)?.acceptance?.kind, 'ws_unsettled')
  })

  test('an answer passes the checks of a planned message: denylist, tier and anonymous credential bytes', async t => {
    const app = await startChallengeApp(t)
    const live = openRound(realSocketPorts(t, app.origin).opts)
    const destructive = async () => ({ type: 'join', q: 'DROP TABLE users' })
    const refused = await runProveWebsocket(
      live.core,
      ['alice', hello, new WsMessageHandler(destructive)],
      live.state,
    )
    assert.match(refused.error ?? '', /denylist/)
    assert.equal(app.seen.length, 1, 'the refused answer never left')

    const leaks = async (m: Received) =>
      tokenOf(m) === undefined ? undefined : { type: 'join', auth: ANON_SECRET }
    await runProveWebsocket(live.core, ['anon', hello, new WsMessageHandler(leaks)], live.state)
    assert.deepEqual(JSON.parse(app.seen.at(-1)!), { type: 'join', auth: '' })

    const before = app.seen.length
    const readOnly = openRound(realSocketPorts(t, app.origin, 1).opts)
    await assert.rejects(
      runProveWebsocket(
        readOnly.core,
        ['anon', { url: '/chat' }, new WsMessageHandler(leaks)],
        readOnly.state,
      ),
      /Tier 2/,
    )
    assert.equal(app.seen.length, before)
  })

  test('anything but a function is a misuse, and nothing is sent', async t => {
    const app = await startChallengeApp(t)
    const { core, state } = openRound(realSocketPorts(t, app.origin).opts)
    await assert.rejects(runProveWebsocket(core, ['alice', hello, 'join'], state), /onMessage/)
    assert.deepEqual([app.seen.length, state.exchanges.length], [0, 0])
  })
})

// No recording double here: the handler reaches the real broker only if both egress hops forward it (`wsHostHooksOf`).
describe('an interactive kovo.ws conversation through the production live egress', () => {
  async function openCell(t: TestContext) {
    const app = await startChallengeApp(t)
    const rt = await createSeamScanRuntime({ targetHosting: 'host_process', target: app.origin })
    t.after(() => rt.dispose())
    const sentTypes = () => app.seen.map(frame => (JSON.parse(frame) as { type: string }).type)
    return { app, rt, sentTypes }
  }

  test('a script on the run kernel answers the challenge', async t => {
    const { rt, sentTypes } = await openCell(t)
    const out = await rt.kernel.runExploreScript({
      script: `
        const out = await kovo.ws('anon', ${JSON.stringify(hello)}, async ({ data }) => {
          const m = JSON.parse(data)
          return m.type === 'challenge' ? { type: 'join', token: m.token } : undefined
        })
        return out.frames.map(f => f.direction + ':' + JSON.parse(f.data).type)`,
      ...{ roundId: 'w1:e1', caller: rootCaller() },
    })
    assert.deepEqual(sentTypes(), ['hello', 'join'], JSON.stringify(out))
    assert.match(JSON.stringify(out), /sent:hello.+received:challenge.+sent:join.+received:joined/)
  })

  test('the conversation is recorded as settled', async t => {
    const { app, rt, sentTypes } = await openCell(t)
    const transport = rt.cell.seam.v9WebSocketTransport
    assert.ok(transport)
    const { core, state } = openRound({
      ...realSocketPorts(t, app.origin).opts,
      runId: rt.cell.run.id,
      sendWebsocket: {
        kind: 'bound',
        send: (persona, req, _quiesce, ...rest) =>
          transport(persona, req, { kind: 'hop_lease' }, ...rest),
      },
    })
    const join = async (m: Received) => {
      const token = tokenOf(m)
      return token === undefined ? undefined : { type: 'join', token }
    }
    await runProveWebsocket(core, ['anon', hello, new WsMessageHandler(join)], state)
    assert.deepEqual(
      state.exchanges.map(e => hostHopOf(e)?.acceptance?.kind),
      ['ws_conversation'],
    )
    assert.deepEqual(sentTypes(), ['hello', 'join'])
  })
})

describe('the custody of a live page socket frame', () => {
  const ORIGIN = 'http://127.0.0.1:9'
  const none = { headers: asRawCallerHeaders({}), body: { kind: 'none' } } as const

  /** A page that may already have been answered a document, and the round it reports to. */
  function pageRound(attributed: boolean) {
    const counters: string[] = []
    const { core, state, mint } = openRound({
      ...proveHostTestPorts(),
      ...{ runId: 'run-s1-page', targetOrigin: ORIGIN, personas: PERSONAS },
      send: async () => ({ status: 404, headers: {}, body: '' }),
      onCounter: name => void counters.push(name),
    })
    mint('browserExecNonce')
    const { nonce } = state.browserExecNonces[0]!
    const tap = openPlaywrightRoundRecorder(core, state, CANONICAL_DIAL)
    const url = new URL('/editor', ORIGIN)
    if (attributed) {
      const exchange = {
        ...{ personaHandle: 'alice', status: 200, body: '<p></p>', respHeaders: {} },
        credentialFingerprint: testCredentialFingerprint('alice'),
      } as unknown as LiveRoundHop['exchange']
      bindDocumentNavigation(exchange, { kind: 'top_level_document', method: 'GET' }, url, null)
      tap.commit({
        ...{ url, request: { method: 'GET', resourceType: 'document', ...none }, exchange },
        ...{ wireView: null, exchangeRef: 'doc', redirectedFrom: null },
        ...{ sentOrder: tap.tick(), doneOrder: tap.tick() },
      })
    }
    const socketUrl = new URL('/live', ORIGIN)
    return {
      nonce,
      send: (body: LiveExposedSocketFrame['body'], at: URL | null = socketUrl) =>
        tap.onExposedSocketFrame({ nonces: [nonce], sentWhileTyped: new Map(), url: at, body }),
      custody: () =>
        counters.flatMap(c => c.split('coding_prove.live_round.page_ws_frame.')[1] ?? []),
      breaches: () => state.nonceEgress.breaches.map(b => b.reason),
      frames: () => state.exchanges.filter(e => e.method === 'WS'),
    }
  }
  const text = (t: string, byteLength = Buffer.byteLength(t)) =>
    ({ kind: 'text', text: t, wireText: t, byteLength }) as const

  test('a clean text frame is a recorded exchange of its sender, and no breach', () => {
    const page = pageRound(true)
    page.send(text('{"event":"heartbeat"}'))
    assert.deepEqual(page.custody(), ['recorded_exchange'])
    assert.deepEqual(page.breaches(), [])
    const [frame] = page.frames()
    assert.deepEqual(
      [frame?.actorPersona, frame?.path, frame?.requestBody, frame?.status],
      ['alice', '/live', '{"event":"heartbeat"}', 101],
    )
    assert.equal(hostHopOf(frame!)?.acceptance?.kind, 'ws_unsettled', 'no verdict may cite it')
  })

  for (const [name, reason, attributed, send] of [
    ['a binary or compressed frame', 'binary_or_compressed', true, p => p.send({ kind: 'binary' })],
    [
      'a frame past the recordable size',
      'truncated',
      true,
      p => p.send(text('x', REQUEST_BODY_MAX_BYTES + 1)),
    ],
    ['a frame of a page no hop names', 'unattributed', false, p => p.send(text('ping'))],
    ['a frame of an unknown socket', 'unattributed', true, p => p.send(text('ping'), null)],
  ] as const satisfies readonly (readonly [
    string,
    string,
    boolean,
    (page: ReturnType<typeof pageRound>) => void,
  ])[])
    test(`${name} is an unrecorded breach`, () => {
      const page = pageRound(attributed)
      send(page)
      assert.deepEqual(page.custody(), [`unrecorded_breach.${reason}`])
      assert.deepEqual(page.breaches(), ['unrecorded_nonce_release'])
      assert.deepEqual(page.frames(), [])
    })

  test('a repeated heartbeat says no more than one; different frames add up until they could hold the nonce', () => {
    const page = pageRound(true)
    for (let i = 0; i < 40; i += 1) page.send(text('{"event":"heartbeat"}'))
    assert.deepEqual(page.breaches(), [])
    page.send(text('ok'))
    assert.deepEqual(page.breaches(), ['recorded_frame_carried_nonce'])
    const short = pageRound(true)
    for (const t of ['12345678', 'abcdefgh', '1234567']) short.send(text(t))
    assert.deepEqual(short.breaches(), [], '23 bytes cannot hold 24 random ones')
    short.send(text('8'))
    assert.deepEqual(short.breaches(), ['recorded_frame_carried_nonce'])
  })

  test('a recorded frame that carries the nonce is still a breach', () => {
    const page = pageRound(true)
    page.send(text(JSON.stringify({ event: 'change', value: page.nonce })))
    assert.deepEqual(page.custody(), ['recorded_exchange'])
    assert.deepEqual(page.breaches(), ['recorded_frame_carried_nonce'])
  })
})

describe('an accepted WebSocket upgrade', () => {
  const answer = (status: number, phase: SurfaceAnswer['phase'] = 'live') =>
    ({ status, phase }) as SurfaceAnswer

  test('shows its route by the status alone; an earlier run and a failed dial do not', () => {
    assert.equal(showsRoute(answer(101)), true)
    assert.equal(showsRoute(answer(101, 'prior_run')), false)
    for (const status of [0, 100, 404, 500]) assert.equal(showsRoute(answer(status)), false)
  })
})
