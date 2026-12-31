/**
 * Hermetic tests for the `CodingProveHost` WebSocket adapter:
 *   1. sandbox `kovo.ws` carries a script-composed `graphql-transport-ws` conversation through the real
 *      `RequestBroker.probeWebsocket` (vault persona auth, same-origin Origin, script-offered subprotocol),
 *      substitutes mint handles on egress and scrubs minted secrets + persona credentials on ingress;
 *   2. the production `createSeamScanRuntime` wiring serves `kovo.ws` end to end (persona auth from the
 *      runtime jar, pinned egress, credential scrubbing); off-scope / malformed requests and a missing
 *      port fail closed before any dial. The host never synthesizes GraphQL frames: a dialect name is just a
 *      raw subprotocol offer.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { IncomingHttpHeaders } from 'node:http'
import type { AddressInfo, Socket } from 'node:net'
import { test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import type {
  RuntimeHttpRequest,
  RuntimeHttpResponse,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/index.ts'
import {
  planProveWebsocket,
  ProveWsRequestError,
} from '../src/server/verify/coding-prove/prove-ws-external.ts'
import { withEnv } from './helpers/with-env.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { wsResolver } from './helpers/ws-handle-resolver.ts'

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const BEARER = 'tok-bearer-c38-9d1e7a4f2b'

function serverFrame(text: string): Buffer {
  const payload = Buffer.from(text, 'utf8')
  const header =
    payload.length < 126
      ? Buffer.from([0x81, payload.length])
      : Buffer.from([0x81, 126, payload.length >> 8, payload.length & 0xff])
  return Buffer.concat([header, payload])
}

function takeClientFrames(state: { buf: Buffer }): Array<{ opcode: number; text: string }> {
  const out: Array<{ opcode: number; text: string }> = []
  for (;;) {
    const { buf } = state
    if (buf.length < 2) return out
    let len = buf[1]! & 0x7f
    let off = 2
    if (len === 126) {
      if (buf.length < 4) return out
      len = buf.readUInt16BE(2)
      off = 4
    }
    if (buf.length < off + 4 + len) return out
    const mask = buf.subarray(off, off + 4)
    const data = Buffer.alloc(len)
    for (let i = 0; i < len; i += 1) data[i] = buf[off + 4 + i]! ^ mask[i % 4]!
    out.push({ opcode: buf[0]! & 0x0f, text: data.toString('utf8') })
    state.buf = buf.subarray(off + 4 + len)
  }
}

/** Loopback `graphql-transport-ws` server that echoes subscribe variables + the auth header back, then closes. */
async function startGraphqlWsLoopback(): Promise<{
  origin: string
  upgrades: IncomingHttpHeaders[]
  received: Record<string, unknown>[]
  reports: unknown[]
  close(): Promise<void>
}> {
  const upgrades: IncomingHttpHeaders[] = []
  const received: Record<string, unknown>[] = []
  const reports: unknown[] = []
  const sockets = new Set<Socket>()
  const server = createServer((req, res) => {
    if (req.method !== 'POST' || req.url !== '/report') return void res.writeHead(426).end()
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      reports.push(JSON.parse(Buffer.concat(chunks).toString('utf8')))
      res.writeHead(204).end()
    })
  })
  server.on('upgrade', (req, socket: Socket) => {
    upgrades.push(req.headers)
    sockets.add(socket)
    socket.once('close', () => sockets.delete(socket))
    const accept = createHash('sha1')
      .update(String(req.headers['sec-websocket-key']) + GUID)
      .digest('base64')
    socket.write(
      [
        'HTTP/1.1 101 Switching Protocols',
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Accept: ${accept}`,
        'Sec-WebSocket-Protocol: graphql-transport-ws',
        '',
        '',
      ].join('\r\n'),
    )
    const state = { buf: Buffer.alloc(0) }
    const send = (frame: unknown): void => {
      if (!socket.destroyed) socket.write(serverFrame(JSON.stringify(frame)))
    }
    socket.on('data', (chunk: Buffer) => {
      state.buf = Buffer.concat([state.buf, chunk])
      for (const frame of takeClientFrames(state)) {
        if (frame.opcode === 0x8) {
          socket.end()
          continue
        }
        const msg = JSON.parse(frame.text) as Record<string, unknown>
        received.push(msg)
        if (msg.type === 'connection_init') send({ type: 'connection_ack' })
        if (msg.type === 'subscribe') {
          const payload = msg.payload as { variables?: unknown }
          const echo = { vars: payload.variables ?? null, auth: req.headers.authorization ?? null }
          send({ id: msg.id, type: 'next', payload: { data: { onEvent: echo } } })
          send({ id: msg.id, type: 'complete' })
          if (!socket.destroyed) socket.write(Buffer.from([0x88, 0x02, 0x03, 0xe8]))
        }
      }
    })
    socket.on('error', () => socket.destroy())
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const port = (server.address() as AddressInfo).port
  return {
    origin: `http://127.0.0.1:${port}`,
    upgrades,
    received,
    reports,
    async close() {
      for (const s of sockets) s.destroy()
      server.close()
      await once(server, 'close')
    },
  }
}

function labGrant(origin: string): Grant {
  const personas = new Map<string, ResolvedPersona>([
    [
      'alice',
      {
        id: 'p-alice',
        handle: 'alice',
        roleLabel: 'Alice',
        authKind: 'bearer',
        headerName: 'Authorization',
        originAllowlist: [origin],
        secret: BEARER,
        canaryMarkers: [],
      },
    ],
  ])
  return {
    origin,
    tier: 2,
    maxRpsPerOrigin: 30,
    allowLocalLab: true,
    personas,
    canRead: o => o === origin,
    audit: () => {},
  }
}

type SendFn = (persona: string, req: RuntimeHttpRequest) => Promise<RuntimeHttpResponse>

function hostFor(
  origin: string,
  send: SendFn,
  extra: Partial<Omit<CodingProveHostOptions, 'evidence' | 'kernel' | 'endSession'>> = {},
): ReturnType<typeof createCodingProveHost> {
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'run-c38',
    targetOrigin: origin,
    send,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'user', authenticated: true, routingHeaders: {} },
    ]),
    ...extra,
  })
}

function reportingSend(reports: unknown[]): SendFn {
  return async (_persona, req) => {
    const url = new URL(req.url)
    if (url.pathname === '/report') {
      reports.push(JSON.parse(req.body ?? 'null'))
      return { status: 204, headers: {}, body: '' }
    }
    return { status: 200, headers: {}, body: '{}' }
  }
}

test('kovo.ws carries a script-composed graphql-transport-ws conversation with persona auth, same-origin Origin, mint substitution and secret scrubbing', async () => {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const lb = await startGraphqlWsLoopback()
  const broker = new RequestBroker({ rejectUnauthorized: false })
  try {
    const reports: unknown[] = []
    const host = hostFor(lb.origin, reportingSend(reports), {
      sendWebsocket: {
        kind: 'bound',
        send: (_persona, req) =>
          broker.probeWebsocket(
            { ...req, custody: { kind: 'grant' } },
            labGrant(lb.origin),
            AbortSignal.timeout(10_000),
          ),
      },
    })
    const outcome = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        const tag = kovo.mint('victimCanary')
        const r = await kovo.ws({
          url: kovo.args.wsUrl,
          persona: 'alice',
          protocol: 'graphql-transport-ws',
          initMessage: { type: 'connection_init' },
          subscribeMessage: {
            id: '1',
            type: 'subscribe',
            payload: { query: 'subscription OnEvent { onEvent { n } }', variables: { tag } },
          },
        })
        const text = JSON.stringify(r.frames)
        const types = r.frames.filter(f => f.direction === 'received').map(f => JSON.parse(f.data).type)
        await kovo.user('alice').fetch('/report', { method: 'POST', json: {
          types,
          graphqlWs: r.graphqlWs,
          handleEchoed: text.includes(tag),
          bearerLeaked: text.includes(kovo.args.bearer),
        } })
      `,
      args: { wsUrl: lb.origin.replace('http:', 'ws:') + '/graphql', bearer: BEARER },
    })
    assert.equal(outcome.confirmed, false)
    assert.equal(
      reports.length,
      1,
      'round 1 ran the conversation; the unconfirmed round 2 is skipped',
    )
    for (const report of reports) {
      assert.deepEqual(report, {
        types: ['connection_ack', 'next', 'complete'],
        graphqlWs: null,
        handleEchoed: true,
        bearerLeaked: false,
      })
    }
    // Persona auth + same-origin Origin are host/broker-owned; the script owns the subprotocol + frames; the
    // wire carried plaintext, never the handle.
    assert.equal(lb.upgrades[0]?.authorization, `Bearer ${BEARER}`)
    assert.equal(lb.upgrades[0]?.origin, lb.origin)
    assert.equal(lb.upgrades[0]?.['sec-websocket-protocol'], 'graphql-transport-ws')
    const sub = lb.received.find(m => m.type === 'subscribe') as {
      payload: { variables: { tag: string } }
    }
    assert.match(sub.payload.variables.tag, /^kovo_tc/)
    assert.doesNotMatch(sub.payload.variables.tag, /__KOVO_MINT_/)
  } finally {
    await lb.close()
  }
})

test('the in-process seam wires kovo.ws end to end; off-scope, malformed and portless requests fail closed', async () => {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const lb = await startGraphqlWsLoopback()
  const rt = await createSeamScanRuntime({
    target: lb.origin,
    personas: {
      alice: { headers: { Authorization: `Bearer ${BEARER}` }, tenant: 't1', role: 'user' },
    },
  })
  try {
    const outcome = await rt.kernel.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        // The broker attests alice's wire credential on an HTTP hop; the WS upgrade carries none of its own.
        await kovo.user('alice').fetch('/attest')
        const r = await kovo.ws({
          url: '/graphql',
          persona: 'alice',
          protocol: 'graphql-transport-ws',
          initMessage: { type: 'connection_init' },
          subscribeMessage: { id: '1', type: 'subscribe', payload: { query: 'subscription OnEvent { onEvent { n } }' } },
        })
        let offScope = 'none'
        try { await kovo.ws({ url: 'ws://127.0.0.2:9/graphql', persona: 'alice' }) } catch (e) { offScope = e.code }
        let badSubprotocol = 'dialed'
        try { await kovo.ws({ url: '/graphql', persona: 'alice', protocol: 'a b' }) } catch { badSubprotocol = 'refused' }
        await kovo.user('alice').fetch('/report', { method: 'POST', json: {
          types: r.frames.filter(f => f.direction === 'received').map(f => JSON.parse(f.data).type),
          connected: r.connected,
          bearerLeaked: JSON.stringify(r.frames).includes(kovo.args.bearer),
          offScope,
          badSubprotocol,
        } })
      `,
      args: { bearer: BEARER },
    })
    assert.equal(outcome.confirmed, false)
    assert.deepEqual(lb.reports[0], {
      types: ['connection_ack', 'next', 'complete'],
      connected: true,
      bearerLeaked: false,
      offScope: 'off_scope',
      badSubprotocol: 'refused',
    })
    // Persona auth comes from the seam's vault persona; Origin is host-pinned same-origin.
    assert.equal(lb.upgrades[0]?.authorization, `Bearer ${BEARER}`)
    assert.equal(lb.upgrades[0]?.origin, lb.origin)
    assert.equal(lb.upgrades.length, 1, 'the off-scope / invalid-subprotocol requests never dialed')
    const counters = rt.counters()
    assert.equal(counters['coding_prove.ws.calls'], 3)
    assert.equal(counters['coding_prove.ws.off_scope'], 1)
  } finally {
    await rt.dispose()
    await lb.close()
  }

  const scope = {
    targetOrigin: lb.origin,
    allowedOrigins: new Set([lb.origin]),
    canaryOrigins: new Set<string>(),
    uncoveredOrigins: new Set<string>(),
  }
  assert.throws(
    () => planProveWebsocket({ url: 'ftp://127.0.0.1/graphql' }, scope, wsResolver()),
    (err: unknown) => err instanceof ProveWsRequestError && err.code === 'invalid_request',
  )
  // The gateway of a lab whose scan does not cover it: refused like any other address, and named as the project's own.
  const uncovered = { ...scope, uncoveredOrigins: new Set(['http://gateway.test:8000']) }
  assert.throws(
    () => planProveWebsocket({ url: 'ws://gateway.test:8000/realtime' }, uncovered, wsResolver()),
    (err: unknown) =>
      err instanceof ProveWsRequestError &&
      err.code === 'off_scope' &&
      err.message.includes('is an address of this project, but this run does not cover it'),
  )
  // A GraphQL dialect name is a plain subprotocol offer: the script's frames go out verbatim, no host plan.
  assert.deepEqual(
    planProveWebsocket(
      { url: '/graphql', protocol: 'graphql-ws', initMessage: { type: 'connection_init' } },
      scope,
      wsResolver(),
    ),
    {
      origin: lb.origin,
      pathAndQuery: '/graphql',
      originHeader: lb.origin,
      originAttestation: { kind: 'same_origin' },
      subprotocols: ['graphql-ws'],
      sendMessages: ['{"type":"connection_init"}'],
    },
  )
  // untilFirstNext rides only the broker GraphQL-over-WS conversation: without a subscribe frame it fails closed.
  assert.throws(
    () => planProveWebsocket({ url: '/graphql', untilFirstNext: true }, scope, wsResolver()),
    (err: unknown) => err instanceof ProveWsRequestError && err.code === 'invalid_request',
  )

  const counted: string[] = []
  const portless = hostFor(lb.origin, reportingSend([]), { onCounter: n => counted.push(n) })
  const scripted = await portless.runProofScript({
    oracle: 'tenancy_canary',
    script: `await kovo.ws({ url: '/graphql', protocol: 'graphql-ws', subscribeMessage: 'subscription { a }' })`,
  })
  assert.equal(scripted.confirmed, false)
  assert.equal(scripted.reasonCode, 'script_error')
  assert.ok(counted.includes('coding_prove.ws.unavailable'))
})
