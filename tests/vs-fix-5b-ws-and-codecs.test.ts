/**
 * VS-FIX-5B Rung-1 (<5s, loopback only): WebSocket wire fixes + wire-codec fixes.
 *
 * WS: RFC 6455 continuation reassembly (`FIN` / opcode `0x0`), out-of-sequence continuations fail closed,
 * `connection_init` -> `connection_ack` send gating, caller `timeoutMs` honoured past the old 1200ms clamp,
 * no IP-literal TLS SNI, `connection_init` payload forwarding under `untilFirstNext`, server close code/reason
 * capture, per-frame JSON on the recorded `kovo.ws` exchange, and a host-minted exchange id (SL4-04).
 * Codecs: Flight `T` text chunks are data rows, GraphQL operation / fragment-definition directives parse (the
 * arg view still fails closed), multipart `operations` envelopes decode, and batch answers fail closed on
 * under-arity / JSON-RPC id mismatch (SL4-05), each paired with its clean twin.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createServer, type AddressInfo, type Socket } from 'node:net'
import { test } from 'node:test'
import { defaultWsTransport } from '../src/server/boundary/transport/broker-ws.ts'
import { runGraphqlWsExchange } from '../src/server/boundary/transport/ws-broker.ts'
import { classifyNextActionResponse } from '../src/server/core/http/next-flight.ts'
import { parseGraphqlDocument } from '../src/server/protocol/codecs/graphql.ts'
import { isReadOnlyGraphqlPost } from '../src/server/protocol/graphql-document-ops.ts'
import {
  decodeProtocolRequest,
  decodeProtocolResponse,
  decodeRequestArgsMeta,
  graphqlCollectionSelectionMatches,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'
import { planProveWebsocket } from '../src/server/verify/coding-prove/prove-ws-external.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { CodingProveRejection } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { recordingWsLiveHooks } from './helpers/ws-live-hooks.ts'
import { recordedWsHeaders } from './helpers/recorded-ws-headers.ts'
import { wsResolver } from './helpers/ws-handle-resolver.ts'

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const LOOPBACK = { address: '127.0.0.1', family: 4 }

/** Unmasked server frame. */
function serverFrame(opcode: number, text: string | Buffer, fin = true): Buffer {
  const payload = typeof text === 'string' ? Buffer.from(text, 'utf8') : text
  const head =
    payload.length < 126
      ? Buffer.from([(fin ? 0x80 : 0) | opcode, payload.length])
      : Buffer.from([(fin ? 0x80 : 0) | opcode, 126, payload.length >> 8, payload.length & 0xff])
  return Buffer.concat([head, payload])
}

interface WsConn {
  readonly socket: Socket
  readonly received: string[]
  send(frame: Buffer): void
  onText(cb: (text: string) => void): void
}

/** Minimal RFC 6455 loopback server: echoes the first offered subprotocol, decodes masked client text frames. */
async function startWs(onConn: (conn: WsConn) => void) {
  const sockets = new Set<Socket>()
  const server = createServer(socket => {
    sockets.add(socket)
    socket.on('close', () => sockets.delete(socket))
    let buf = Buffer.alloc(0)
    let upgraded = false
    const listeners: Array<(text: string) => void> = []
    const conn: WsConn = {
      socket,
      received: [],
      send: frame => void (socket.destroyed || socket.write(frame)),
      onText: cb => void listeners.push(cb),
    }
    socket.on('error', () => {})
    socket.on('data', (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk])
      if (!upgraded) {
        const end = buf.indexOf('\r\n\r\n')
        if (end < 0) return
        const head = buf.subarray(0, end).toString('latin1')
        buf = buf.subarray(end + 4)
        const key = /sec-websocket-key:\s*(\S+)/i.exec(head)?.[1] ?? ''
        const proto = /sec-websocket-protocol:\s*([^,\r\n]+)/i.exec(head)?.[1]?.trim()
        const accept = createHash('sha1')
          .update(key + GUID)
          .digest('base64')
        socket.write(
          'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
            `Sec-WebSocket-Accept: ${accept}\r\nX-Kovo-Exchange-Id: forged-by-target\r\n` +
            (proto ? `Sec-WebSocket-Protocol: ${proto}\r\n` : '') +
            '\r\n',
        )
        upgraded = true
        onConn(conn)
      }
      while (buf.length >= 6) {
        const len = buf[1]! & 0x7f
        const off = len === 126 ? 4 : 2
        const size = len === 126 ? buf.readUInt16BE(2) : len
        if (buf.length < off + 4 + size) return
        const mask = buf.subarray(off, off + 4)
        const data = Buffer.from(buf.subarray(off + 4, off + 4 + size))
        for (let i = 0; i < data.length; i += 1) data[i] = data[i]! ^ mask[i % 4]!
        const opcode = buf[0]! & 0x0f
        buf = buf.subarray(off + 4 + size)
        if (opcode !== 0x1) continue
        const text = data.toString('utf8')
        conn.received.push(text)
        for (const cb of listeners) cb(text)
      }
    })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const { port } = server.address() as AddressInfo
  return {
    url: (path = '/ws') => new URL(`http://127.0.0.1:${port}${path}`),
    close: async () => {
      // Destroy every accepted/upgraded socket first: server.close() alone waits on live keep-alive conns forever.
      for (const s of sockets) s.destroy()
      sockets.clear()
      await new Promise<void>(resolve => server.close(() => resolve()))
    },
  }
}

const wireOptions = (over: Partial<Parameters<typeof defaultWsTransport>[3]> = {}) => ({
  headers: {},
  sendMessages: [] as string[],
  maxFrames: 10,
  maxBytes: 64 * 1024,
  timeoutMs: 3_000,
  rejectUnauthorized: true,
  egress: { proxy: null, mtls: null },
  live: recordingWsLiveHooks().live,
  logicalHost: null,
  ...over,
})

test('ws transport: FIN/continuation reassembly, ack-gated sends, and caller timeoutMs past 1200ms', async () => {
  const lb = await startWs(conn => {
    conn.onText(text => {
      const msg = JSON.parse(text) as { type: string; id?: string }
      if (msg.type === 'connection_init') {
        // The ack lands late: the subscribe must still wait for it (never blasted before the ack).
        setTimeout(() => conn.send(serverFrame(0x1, '{"type":"connection_ack"}')), 50)
      }
      if (msg.type === 'subscribe') {
        setTimeout(() => {
          // One `next` message split across three frames: text opener (FIN=0), continuation, final continuation.
          conn.send(serverFrame(0x1, '{"type":"next","id":"1",', false))
          conn.send(serverFrame(0x0, '"payload":{"data":{"n":', false))
          conn.send(serverFrame(0x0, '7}}}', true))
          conn.send(serverFrame(0x1, '{"type":"complete","id":"1"}'))
        }, 1_300) // later than the removed 1200ms post-send clamp
      }
    })
  })
  try {
    const out = await defaultWsTransport(
      lb.url(),
      LOOPBACK,
      new AbortController().signal,
      wireOptions({
        subprotocols: ['graphql-transport-ws'],
        sendMessages: [
          '{"type":"connection_init"}',
          '{"id":"1","type":"subscribe","payload":{"query":"subscription { n }"}}',
        ],
      }),
    )
    assert.equal(out.connected, true)
    assert.equal(out.error, null)
    const seq = out.frames.map(
      f => `${f.direction}:${(JSON.parse(f.rawBytes.toString('utf8')) as { type: string }).type}`,
    )
    assert.deepEqual(seq, [
      'sent:connection_init',
      'received:connection_ack',
      'sent:subscribe',
      'received:next',
      'received:complete',
    ])
    const next = out.frames[3]!
    assert.deepEqual(JSON.parse(next.rawBytes.toString('utf8')), {
      type: 'next',
      id: '1',
      payload: { data: { n: 7 } },
    })
  } finally {
    await lb.close()
  }
})

test('ws transport: an out-of-sequence continuation fails closed; a plain probe settles and never sets IP SNI', async () => {
  const lb = await startWs(conn => {
    conn.onText(() => conn.send(serverFrame(0x0, 'orphan continuation')))
  })
  const warnings: string[] = []
  const onWarning = (w: Error & { code?: string }) => void warnings.push(w.code ?? w.name)
  process.on('warning', onWarning)
  try {
    const bad = await defaultWsTransport(
      lb.url(),
      LOOPBACK,
      new AbortController().signal,
      wireOptions({ sendMessages: ['hello'] }),
    )
    assert.match(bad.error ?? '', /continuation frame out of sequence/)
    assert.equal(
      bad.frames.some(f => f.direction === 'received'),
      false,
    )
    // `https:` against a plain TCP listener: the TLS dial fails, but never with an IP-literal servername.
    const tls = await defaultWsTransport(
      new URL(lb.url().href.replace('http:', 'https:')),
      LOOPBACK,
      new AbortController().signal,
      wireOptions({ timeoutMs: 500 }),
    )
    assert.equal(tls.connected, false)
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(warnings.includes('DEP0123'), false, 'no RFC 6066 IP-literal SNI deprecation')
  } finally {
    process.off('warning', onWarning)
    await lb.close()
  }
})

test('graphql-ws conversation: forwards the init payload and captures the server close code/reason', async () => {
  const inits: unknown[] = []
  const lb = await startWs(conn => {
    conn.onText(text => {
      const msg = JSON.parse(text) as { type: string; payload?: unknown }
      if (msg.type !== 'connection_init') return
      inits.push(msg.payload)
      const reason = Buffer.from('Forbidden', 'utf8')
      const close = Buffer.alloc(2 + reason.length)
      close.writeUInt16BE(4403, 0)
      reason.copy(close, 2)
      conn.send(serverFrame(0x8, close))
    })
  })
  try {
    const out = await runGraphqlWsExchange(
      lb.url('/graphql'),
      LOOPBACK,
      wireOptions(),
      {
        dialect: 'graphql-ws',
        query: 'subscription { n }',
        untilFirstNext: true,
        initPayload: { token: 'init-param' },
      },
      AbortSignal.timeout(3_000),
    )
    assert.deepEqual(inits, [{ token: 'init-param' }])
    assert.equal(out.closeCode, 4403)
    assert.equal(out.closeReason, 'Forbidden')
    assert.equal(out.graphqlWs?.acked, false)
  } finally {
    await lb.close()
  }
})

test('graphql-ws conversation: a frame-protocol violation settles as an errored end with the events already read', async () => {
  const lb = await startWs(conn => {
    conn.onText(text => {
      const { type } = JSON.parse(text) as { type: string }
      if (type === 'connection_init') conn.send(serverFrame(0x1, '{"type":"connection_ack"}'))
      if (type !== 'subscribe') return
      conn.send(serverFrame(0x1, '{"id":"1","type":"next","payload":{"data":{"n":1}}}'))
      conn.send(serverFrame(0x0, 'orphan continuation'))
    })
  })
  try {
    const out = await runGraphqlWsExchange(
      lb.url('/graphql'),
      LOOPBACK,
      wireOptions(),
      { dialect: 'graphql-ws', query: 'subscription { n }' },
      AbortSignal.timeout(3_000),
    )
    assert.equal(out.connected, true)
    assert.match(out.error ?? '', /continuation frame out of sequence/)
    assert.deepEqual(out.graphqlWs?.end, { kind: 'server_error' })
    assert.deepEqual([out.graphqlWs?.acked, out.graphqlWs?.nextCount], [true, 1])
    assert.equal(out.frames.length, 4)
  } finally {
    await lb.close()
  }
})

test('kovo.ws untilFirstNext: a script connection_init rides as the init payload (mint handles resolved)', () => {
  const scope = {
    targetOrigin: 'http://app.test',
    allowedOrigins: new Set(['http://app.test']),
    canaryOrigins: new Set<string>(),
  }
  const plan = planProveWebsocket(
    {
      url: '/graphql',
      protocol: 'graphql-transport-ws',
      untilFirstNext: true,
      initMessage: JSON.stringify({ type: 'connection_init', payload: { token: '{{h}}' } }),
      subscribeMessage: { id: '1', type: 'subscribe', payload: { query: 'subscription { n }' } },
    },
    scope,
    wsResolver(t => t.replace('{{h}}', 'minted')),
  )
  assert.deepEqual(plan.graphqlSubscription?.initPayload, { token: 'minted' })
  assert.throws(() =>
    planProveWebsocket(
      {
        url: '/graphql',
        protocol: 'graphql-transport-ws',
        untilFirstNext: true,
        initMessage: { type: 'connection_init', payload: 'not-an-object' },
        subscribeMessage: { id: '1', type: 'subscribe', payload: { query: 'subscription { n }' } },
      },
      scope,
      wsResolver(),
    ),
  )
})

test('kovo.ws record: host-minted exchange id (target header ignored) and per-frame JSON', async () => {
  const rejections: CodingProveRejection[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'vs5b',
    targetOrigin: 'http://app.test',
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'user', authenticated: true, routingHeaders: {} },
    ]),
    send: async () => ({
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: '{}',
    }),
    onRejected: r => void rejections.push(r),
    sendWebsocket: {
      kind: 'bound',
      send: async (persona, req) => ({
        origin: req.origin,
        pathAndQuery: req.pathAndQuery,
        personaHandle: persona,
        originHeader: null,
        requestHeaders: recordedWsHeaders({ ...req.headers }),
        connected: true,
        upgradeStatus: 101,
        upgradeHeaders: recordedWsHeaders({ 'x-kovo-exchange-id': 'forged-by-target' }),
        subprotocol: null,
        sentFrames: 1,
        receivedFrames: 2,
        totalBytes: 0,
        frames: ['{"op":"sub"}', '{"seq":1,"owner":"a"}', '{"seq":2,"owner":"b"}'].map(
          (data, i) => ({
            direction: i === 0 ? ('sent' as const) : ('received' as const),
            opcode: 'text' as const,
            data,
            bytes: data.length,
            timestamp: 0,
          }),
        ),
        closeCode: null,
        closeReason: null,
        error: null,
        durationMs: 1,
        graphqlWs: null,
        truncatedFrames: 0,
        truncatedBytes: 0,
        captureTruncated: false,
        originAttestation: null,
      }),
    },
  })
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    script: `kovo.bind({ probe: await kovo.ws('alice', { url: '/ws', subscribeMessage: { op: 'sub' } }) })`,
  })
  assert.equal(out.confirmed, false)
  assert.equal(rejections[0]?.exchangeIds?.length, 1)
  assert.match(rejections[0]!.exchangeIds![0]!, /^vs5b:r1:1@[0-9a-f]{12}:ws1$/)
  // Each received frame parses on its own (no newline-joined document): a multi-frame conversation projects to
  // `{ frames: [...] }`, so both frames' leaves are visible under `frames.N`.
  const trace = out.trace?.[0] ?? ''
  assert.match(trace, /sent:\[op\]/)
  assert.match(
    trace,
    /seen:\[frames\] body:\{frames\.0\.seq=1, frames\.0\.owner="a", frames\.1\.seq=2, frames\.1\.owner="b"\}/,
  )
  assert.doesNotMatch(trace, /forged-by-target/)
})

const FLIGHT_HEADERS = { 'content-type': 'text/x-component' }

test('flight: a T text-chunk result row is a data row; the empty envelope stays rsc_error', () => {
  const text = 'x'.repeat(40)
  const body = `0:{"a":"$@1","f":"","b":"build"}\n1:T${text.length.toString(16)},${text}`
  assert.equal(
    classifyNextActionResponse({ status: 200, headers: FLIGHT_HEADERS, body }),
    'success',
  )
  // Clean twin: no data row at all (envelope only) never reads as success.
  assert.equal(
    classifyNextActionResponse({
      status: 200,
      headers: FLIGHT_HEADERS,
      body: '0:{"a":"$@1","f":"","b":"build"}\n',
    }),
    'rsc_error',
  )
})

const ORIGIN = 'http://app.test'

test('graphql: operation / fragment-definition directives parse; the arg view still fails closed', () => {
  const live = 'query L @live { projects { id name } }'
  const cached = 'query Q { ...F } fragment F on Query @cached(ttl: 5) { projects { id } }'
  assert.ok(parseGraphqlDocument(live))
  assert.ok(parseGraphqlDocument(cached))
  const post = (query: string) =>
    isReadOnlyGraphqlPost({ path: '/graphql', body: JSON.stringify({ query }) })
  assert.equal(post(live), true)
  assert.equal(post('mutation M @live { del { id } }'), false)
  const req = (query: string): ProtocolRequestInput => ({
    origin: ORIGIN,
    method: 'POST',
    path: '/graphql',
    body: { query },
  })
  // Same directive on both sides -> one selection; the directive-free twin is a different selection (0 FP).
  assert.equal(graphqlCollectionSelectionMatches(req(live), req(live)), true)
  assert.equal(
    graphqlCollectionSelectionMatches(req(live), req('query L { projects { id name } }')),
    false,
  )
  // R6-BYPASS-3: opaque definition directives may filter invisibly -> args are never vouched for.
  for (const q of [live, cached]) {
    assert.equal(
      decodeRequestArgsMeta(req(q), decodeProtocolRequest(req(q))).decodeSucceeded,
      false,
    )
  }
})

test('graphql multipart: the `operations` field decodes as the envelope for arg extraction', () => {
  const boundary = 'vs5bBoundary'
  const parts = [
    [
      'operations',
      '{"query":"mutation U($f: Upload, $id: ID) { upload(f: $f, id: $id) { id } }","variables":{"f":null,"id":"r1"}}',
    ],
    ['map', '{"0":["variables.f"]}'],
  ]
  const body =
    parts
      .map(
        ([n, v]) => `--${boundary}\r\nContent-Disposition: form-data; name="${n}"\r\n\r\n${v}\r\n`,
      )
      .join('') + `--${boundary}--\r\n`
  const req: ProtocolRequestInput = {
    origin: ORIGIN,
    method: 'POST',
    path: '/graphql',
    headers: { 'content-type': `multipart/form-data; boundary=${boundary}` },
    body,
  }
  const decoded = decodeProtocolRequest(req)
  assert.equal(decoded.transport, 'graphql')
  const meta = decodeRequestArgsMeta(req, decoded)
  assert.equal(meta.decodeSucceeded, true)
  assert.equal(meta.args['upload.id'], 'r1')
})

test('batch answers: under-arity and JSON-RPC id mismatch fail closed; complete twins decode ok', () => {
  const ok = (data: unknown) => ({ data })
  const gqlReq: ProtocolRequestInput = {
    origin: ORIGIN,
    method: 'POST',
    path: '/graphql',
    body: [{ query: 'query A { a { id } }' }, { query: 'query B { b { id } }' }],
  }
  const gql = (json: unknown) =>
    decodeProtocolResponse(gqlReq, { status: 200, body: JSON.stringify(json) }).outcome
  assert.equal(gql([ok({ a: { id: '1' } }), ok({ b: { id: '2' } })]), 'ok')
  assert.equal(gql([ok({ a: { id: '1' } })]), 'error')
  assert.equal(gql(ok({ a: { id: '1' } })), 'error')

  const trpcReq: ProtocolRequestInput = {
    origin: ORIGIN,
    method: 'GET',
    path: '/api/trpc/a.get,b.get?batch=1',
  }
  const item = { result: { data: { id: '1' } } }
  const trpc = (json: unknown) =>
    decodeProtocolResponse(trpcReq, { status: 200, body: JSON.stringify(json) }).outcome
  assert.equal(trpc([item, item]), 'ok')
  assert.equal(trpc([item]), 'error')
  assert.equal(trpc({ 0: item }), 'error')

  const rpcReq: ProtocolRequestInput = {
    origin: ORIGIN,
    method: 'POST',
    path: '/rpc',
    body: [
      { jsonrpc: '2.0', id: 1, method: 'getUser', params: { id: 'u1' } },
      { jsonrpc: '2.0', id: 2, method: 'getUser', params: { id: 'u2' } },
      { jsonrpc: '2.0', method: 'notifyRead', params: {} },
    ],
  }
  const res = (id: unknown) => ({ jsonrpc: '2.0', id, result: { id: 'u' } })
  const rpc = (json: unknown, status = 200) =>
    decodeProtocolResponse(rpcReq, { status, body: JSON.stringify(json) }).outcome
  assert.equal(rpc([res(2), res(1)]), 'ok')
  assert.equal(rpc([res(1)]), 'error')
  assert.equal(rpc([res(1), res(3)]), 'error')
  assert.equal(rpc([res(1), res(1)]), 'error')
  // A transport-level refusal without a JSON-RPC id keeps its decode.
  assert.equal(rpc({ error: 'unauthorized' }, 401), 'denied')

  // tRPC array-encoded batch inputs stay fail-closed in the arg view (R6-BYPASS pin; servers reject them).
  const arr = `/api/trpc/a.get,b.get?batch=1&input=${encodeURIComponent('[{"id":"1"},{"id":"2"}]')}`
  const arrReq: ProtocolRequestInput = { origin: ORIGIN, method: 'GET', path: arr }
  assert.equal(decodeRequestArgsMeta(arrReq, decodeProtocolRequest(arrReq)).decodeSucceeded, false)
})
