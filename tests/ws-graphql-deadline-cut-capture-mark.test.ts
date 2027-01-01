/**
 * A GraphQL-over-WS conversation the server did not finish is a cut capture: the wire deadline ended it on a
 * still-open socket, the connection dropped without a close frame, or a broken frame failed the session. Absence of
 * later frames is then not completeness, so the broker marks `captureTruncated` and prove-ws-fact's upgrade view
 * carries the reserved truncation mark. Clean twins: a subscription the server completed, refused with an `error`,
 * or ended with a close frame stays unmarked.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import type { Socket } from 'node:net'
import { test, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { wsUpgradeResponseHeaders } from '../src/server/verify/coding-prove/prove-ws-fact.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { withEnv } from './helpers/with-env.ts'

const GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

function serverFrame(text: string): Buffer {
  const payload = Buffer.from(text, 'utf8')
  return Buffer.concat([Buffer.from([0x81, payload.length]), payload])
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

/** graphql-transport-ws loopback: acks, then answers `subscribe` per `onSubscribe` (silent = never answers). */
async function withLoopback<T>(
  t: TestContext,
  onSubscribe: (id: unknown, send: (frame: unknown) => void, socket: Socket) => void,
  fn: (origin: string) => Promise<T>,
): Promise<T> {
  const { server, origin } = await listenDisposable(t, (_req, res) => res.writeHead(426).end())
  server.on('upgrade', (req, socket: Socket) => {
    t.after(() => socket.destroy())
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
        if (msg.type === 'connection_init') send({ type: 'connection_ack' })
        if (msg.type === 'subscribe') onSubscribe(msg.id, send, socket)
      }
    })
    socket.on('error', () => socket.destroy())
  })
  return await fn(origin)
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
        secret: 'tok-bearer-deadline-cut',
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

async function probe(origin: string, timeoutMs: number) {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  return await new RequestBroker({ rejectUnauthorized: false }).probeWebsocket(
    {
      custody: { kind: 'grant' },
      origin,
      pathAndQuery: '/graphql',
      timeoutMs,
      graphqlSubscription: { dialect: 'graphql-ws', query: 'subscription { onEvent { n } }' },
    },
    labGrant(origin),
    AbortSignal.timeout(10_000),
  )
}

test('graphql-ws subscription ended by the wire deadline on an open socket is marked as a cut capture', async t => {
  await withLoopback(
    t,
    (id, send) => send({ id, type: 'next', payload: { data: { onEvent: { n: 1 } } } }),
    async origin => {
      const res = await probe(origin, 600)
      assert.deepEqual(
        res.graphqlWs?.end,
        { kind: 'cut', by: 'duration_window' },
        'precondition: deadline ended the conversation',
      )
      assert.equal(res.graphqlWs?.acked, true)
      assert.equal(res.graphqlWs?.nextCount, 1)
      assert.equal(
        res.graphqlWs?.truncatedFrames,
        0,
        'precondition: no frame was refused by the log',
      )
      assert.equal(res.error, null)
      assert.equal(
        res.captureTruncated,
        true,
        'deadline cut on an open stream must mark captureTruncated',
      )
      const view = wsUpgradeResponseHeaders(res)
      assert.notDeepEqual(
        view,
        wsUpgradeResponseHeaders({ ...res, captureTruncated: false }),
        'upgrade view must carry the reserved truncation mark',
      )
    },
  )
})

test('clean twin: a server-completed graphql-ws subscription stays an uncut capture', async t => {
  await withLoopback(
    t,
    (id, send) => {
      send({ id, type: 'next', payload: { data: { onEvent: { n: 1 } } } })
      send({ id, type: 'complete' })
    },
    async origin => {
      const res = await probe(origin, 5_000)
      assert.deepEqual(res.graphqlWs?.end, { kind: 'server_complete' })
      assert.equal(res.captureTruncated, false)
    },
  )
})

/** One event, then `last` as the server's final bytes before its side of the TCP connection ends. */
async function endedBy(t: TestContext, last: Buffer) {
  return await withLoopback(
    t,
    (id, send, socket) => {
      send({ id, type: 'next', payload: { data: { onEvent: { n: 1 } } } })
      socket.end(last)
    },
    async origin => await probe(origin, 5_000),
  )
}

test('a graphql-ws subscription whose connection drops without a close frame is marked as a cut capture', async t => {
  const res = await endedBy(t, Buffer.alloc(0))
  assert.deepEqual(res.graphqlWs?.end, { kind: 'socket_closed' })
  assert.deepEqual([res.graphqlWs?.nextCount, res.closeFrameReceived], [1, false])
  assert.equal(res.captureTruncated, true)
})

test('a graphql-ws subscription failed by a broken frame is marked as a cut capture', async t => {
  // A continuation frame with no message to continue (RFC 6455 section 5.4).
  const res = await endedBy(t, Buffer.from([0x80, 0x01, 0x78]))
  assert.deepEqual(res.graphqlWs?.end, { kind: 'server_error' })
  assert.notEqual(res.error, null, 'precondition: the frame violation failed the session')
  assert.equal(res.captureTruncated, true)
})

test('a graphql-ws subscription the client gives up on at a frame the dialect does not allow is a cut capture', async t => {
  await withLoopback(
    t,
    (id, send) => send({ id, type: 'bogus' }),
    async origin => {
      const res = await probe(origin, 5_000)
      assert.deepEqual(res.graphqlWs?.end, { kind: 'server_error' })
      assert.match(res.error ?? '', /frame graphql-ws does not allow here/)
      assert.equal(res.captureTruncated, true)
    },
  )
})

test('clean twin: a graphql-ws subscription the server ends with a close frame stays an uncut capture', async t => {
  // With status 1000, and with no status code at all.
  for (const close of [Buffer.from([0x88, 0x02, 0x03, 0xe8]), Buffer.from([0x88, 0x00])]) {
    const res = await endedBy(t, close)
    assert.deepEqual(res.graphqlWs?.end, { kind: 'socket_closed' })
    assert.deepEqual([res.graphqlWs?.nextCount, res.closeFrameReceived], [1, true])
    assert.equal(res.captureTruncated, false)
  }
})

test('clean twin: a graphql-ws subscription the server refuses with an error stays an uncut capture', async t => {
  await withLoopback(
    t,
    (id, send) => send({ id, type: 'error', payload: [{ message: 'forbidden' }] }),
    async origin => {
      const res = await probe(origin, 5_000)
      assert.deepEqual(res.graphqlWs?.end, { kind: 'server_error' })
      assert.equal(res.error, null)
      assert.equal(res.captureTruncated, false)
    },
  )
})
