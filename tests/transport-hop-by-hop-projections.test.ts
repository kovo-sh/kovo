/**
 * Council c75 M2: one RFC 9110 / RFC 9113 connection-header table (`CONNECTION_SPECIFIC` + `connectionNominated`) with
 * named purpose projections (`H2_FORBIDDEN`, `REPLAY_REWRITTEN`, `WS_HANDSHAKE_OWNED`, `PROFILE_FORBIDDEN`). Pins the
 * `h2Headers` fix (proxy credential + `Connection`-nominated fields never reach an HTTP/2 frame) and the unchanged
 * WebSocket handshake, anonymous-replay and header-profile behavior now routed through the projections.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import type { IncomingMessage } from 'node:http'
import type { Duplex } from 'node:stream'
import { describe, test } from 'node:test'

import { attestedAnonReplayHeaders } from '../src/server/boundary/transport/broker-request-send.ts'
import {
  normalizeHeaderProfile,
  TransportConfigError,
} from '../src/server/boundary/transport/transport-config.ts'
import { h2Headers } from '../src/server/boundary/transport/transport-h2.ts'
import { WebSocketSession } from '../src/server/boundary/transport/transport.ts'
import {
  CONNECTION_SPECIFIC,
  connectionNominated,
  H2_FORBIDDEN,
  h2RequestFieldAllowed,
  HOP_BY_HOP_HEADERS,
  PROFILE_FORBIDDEN,
  REPLAY_REWRITTEN,
  WS_HANDSHAKE_OWNED,
} from '../src/server/core/http/hop-by-hop.ts'
import { listenDisposable } from './helpers/disposable.ts'

const PROJECTIONS = { H2_FORBIDDEN, REPLAY_REWRITTEN, WS_HANDSHAKE_OWNED, PROFILE_FORBIDDEN }
const NEVER_MATCHES = /(?!)/

describe('connection-header table + projections', () => {
  test('HOP_BY_HOP_HEADERS membership is unchanged', () => {
    assert.deepEqual([...HOP_BY_HOP_HEADERS].sort(), [
      'accept-encoding',
      'connection',
      'content-length',
      'host',
      'keep-alive',
      'te',
      'transfer-encoding',
      'upgrade',
    ])
  })

  test('every strip projection carries proxy-authorization', () => {
    for (const [name, set] of Object.entries(PROJECTIONS)) {
      assert.equal(set.has('proxy-authorization'), true, name)
    }
  })

  test('projections are distinct purposes, never one union table', () => {
    const union = new Set(Object.values(PROJECTIONS).flatMap(set => [...set]))
    const entries = Object.entries(PROJECTIONS)
    for (const [name, set] of entries) {
      assert.notEqual(set.size, union.size, `${name} must not be the union of every projection`)
      for (const [other, otherSet] of entries) {
        if (other === name) continue
        const same = set.size === otherSet.size && [...set].every(h => otherSet.has(h))
        assert.equal(same, false, `${name} and ${other} must be distinct projections`)
      }
    }
    // Handshake-owned names belong to the WebSocket purpose only.
    const wsOnly = [...WS_HANDSHAKE_OWNED].filter(h => h.startsWith('sec-websocket-'))
    assert.deepEqual(wsOnly.sort(), [
      'sec-websocket-extensions',
      'sec-websocket-key',
      'sec-websocket-protocol',
      'sec-websocket-version',
    ])
    for (const h of wsOnly) {
      for (const set of [H2_FORBIDDEN, REPLAY_REWRITTEN, PROFILE_FORBIDDEN, CONNECTION_SPECIFIC]) {
        assert.equal(set.has(h), false, h)
      }
    }
    // A browser-shaped profile may declare `TE: trailers`; HTTP/2 admits only that value (RFC 9113 §8.2.2).
    assert.equal(PROFILE_FORBIDDEN.has('te'), false)
    assert.equal(H2_FORBIDDEN.has('te'), true)
    assert.equal(h2RequestFieldAllowed('te', 'trailers'), true)
    assert.equal(h2RequestFieldAllowed('te', 'gzip'), false)
    // Negotiation metadata is end-to-end: no strip projection drops it.
    for (const set of Object.values(PROJECTIONS)) assert.equal(set.has('accept-encoding'), false)
  })

  test('H2_FORBIDDEN covers every connection-specific field plus host', () => {
    for (const h of CONNECTION_SPECIFIC) assert.equal(H2_FORBIDDEN.has(h), true, h)
    assert.equal(H2_FORBIDDEN.has('host'), true)
  })

  test('connectionNominated reads every Connection field case-insensitively', () => {
    assert.deepEqual(
      [...connectionNominated({ Connection: ' X-Foo , keep-alive,,', 'x-foo': '1' })].sort(),
      ['keep-alive', 'x-foo'],
    )
    assert.deepEqual([...connectionNominated({ connection: ['a', 'B, c'] })].sort(), [
      'a',
      'b',
      'c',
    ])
    assert.equal(connectionNominated({ accept: '*/*' }).size, 0)
  })
})

describe('h2Headers strips connection-specific and nominated fields', () => {
  test('proxy-authorization + Connection: x-foo + x-foo: 1 never reach the HTTP/2 frame', () => {
    const wire = h2Headers(new URL('https://t.test/a?b=1'), 'POST', {
      'Proxy-Authorization': 'Basic cGFyaXR5OmZpeHR1cmU=',
      'Proxy-Authenticate': 'Basic realm="hop"',
      Connection: 'x-foo',
      'x-foo': '1',
      'keep-alive': 'timeout=5',
      host: 't.test',
      te: 'trailers',
      accept: 'application/json',
      'accept-encoding': 'gzip',
    })
    assert.deepEqual(wire, {
      ':method': 'POST',
      ':scheme': 'https',
      ':authority': 't.test',
      ':path': '/a?b=1',
      // `te: trailers` is the one connection-specific field HTTP/2 admits (RFC 9113 §8.2.2).
      te: 'trailers',
      accept: 'application/json',
      'accept-encoding': 'gzip',
    })
  })
})

describe('anonymous replay strips REPLAY_REWRITTEN', () => {
  test('framing + proxy credential stripped, end-to-end framing kept byte-identical', () => {
    const out = attestedAnonReplayHeaders(
      {
        Host: 't.test',
        'Content-Length': '2',
        'Transfer-Encoding': 'chunked',
        Connection: 'keep-alive',
        'Proxy-Authorization': 'Basic cGFyaXR5OmZpeHR1cmU=',
        'X-Requested-With': 'XMLHttpRequest',
        'Keep-Alive': 'timeout=5',
        Accept: 'application/json',
      },
      undefined,
      NEVER_MATCHES,
      {},
    )
    assert.equal(out.attested, false)
    assert.deepEqual(out.headers, {
      'X-Requested-With': 'XMLHttpRequest',
      'Keep-Alive': 'timeout=5',
      Accept: 'application/json',
    })
  })
})

describe('header profile rejects PROFILE_FORBIDDEN', () => {
  test('transport-managed names are rejected case-insensitively; TE stays allowed', () => {
    for (const name of PROFILE_FORBIDDEN) {
      const display = name.replace(
        /(^|-)([a-z])/g,
        (_m, sep: string, c: string) => sep + c.toUpperCase(),
      )
      assert.throws(
        () => normalizeHeaderProfile({ headers: { [display]: 'x' } }, 'profile'),
        (err: unknown) =>
          err instanceof TransportConfigError && /transport-managed header/.test(err.message),
        display,
      )
    }
    const profile = normalizeHeaderProfile(
      { userAgent: 'ua', headers: { TE: 'trailers', 'Accept-Language': 'en' } },
      'profile',
    )
    assert.equal(profile.userAgent, 'ua')
    assert.equal(Object.keys(profile.headers).length, 2)
  })
})

describe('WebSocket handshake keeps WS_HANDSHAKE_OWNED', () => {
  test(
    'caller cannot override handshake-owned names or forward the proxy credential',
    { timeout: 5_000 },
    async t => {
      const received: string[] = []
      const lb = await listenDisposable(t, (_req, res) => res.writeHead(404).end())
      lb.server.on('upgrade', (req: IncomingMessage, socket: Duplex) => {
        received.push(...req.rawHeaders)
        const key = req.headers['sec-websocket-key'] ?? ''
        const accept = createHash('sha1')
          .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
          .digest('base64')
        socket.write(
          `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
        )
      })
      const session = await WebSocketSession.connect(
        new URL(`http://127.0.0.1:${lb.port}/socket`),
        { address: '127.0.0.1', family: 4 },
        {
          egress: { proxy: null, mtls: null },
          maxBufferedBytes: 64 * 1024,
          timeoutMs: 2_000,
          headers: {
            Host: 'evil.test',
            Connection: 'close',
            Upgrade: 'h2c',
            'Sec-WebSocket-Key': 'AAAAAAAAAAAAAAAAAAAAAA==',
            'Sec-WebSocket-Version': '8',
            'Sec-WebSocket-Protocol': 'caller',
            'Sec-WebSocket-Extensions': 'permessage-deflate',
            'Proxy-Authorization': 'Basic cGFyaXR5OmZpeHR1cmU=',
            Origin: 'http://127.0.0.1',
            'X-Trace': 'kept',
          },
        },
      )
      t.after(() => session.close())
      assert.equal(session.handshake.accepted, true)
      const values = (name: string): string[] =>
        received.flatMap((v, i) =>
          i % 2 === 0 && v.toLowerCase() === name ? [received[i + 1]!] : [],
        )
      assert.deepEqual(values('host'), [`127.0.0.1:${lb.port}`])
      assert.deepEqual(values('connection'), ['Upgrade'])
      assert.deepEqual(values('upgrade'), ['websocket'])
      assert.deepEqual(values('sec-websocket-version'), ['13'])
      assert.equal(values('sec-websocket-key').length, 1)
      assert.notEqual(values('sec-websocket-key')[0], 'AAAAAAAAAAAAAAAAAAAAAA==')
      assert.deepEqual(values('sec-websocket-protocol'), [])
      assert.deepEqual(values('sec-websocket-extensions'), [])
      assert.deepEqual(values('proxy-authorization'), [])
      assert.deepEqual(values('origin'), ['http://127.0.0.1'])
      assert.deepEqual(values('x-trace'), ['kept'])
    },
  )

  test('a 101 that names an extension, or a subprotocol nobody offered, opens no session', async t => {
    let answer: readonly string[] = []
    const lb = await listenDisposable(t, (_req, res) => res.writeHead(404).end())
    lb.server.on('upgrade', (req: IncomingMessage, socket: Duplex) => {
      const accept = createHash('sha1')
        .update(`${req.headers['sec-websocket-key']}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
        .digest('base64')
      const lines = ['Upgrade: websocket', 'Connection: Upgrade', `Sec-WebSocket-Accept: ${accept}`]
      socket.on('error', () => undefined)
      socket.write(
        ['HTTP/1.1 101 Switching Protocols', ...lines, ...answer, '\r\n'].join('\r\n'),
      )
    })
    const connect = async (...lines: string[]) => {
      answer = lines
      const session = await WebSocketSession.connect(
        new URL(`http://127.0.0.1:${lb.port}/socket`),
        { address: '127.0.0.1', family: 4 },
        {
          ...{ egress: { proxy: null, mtls: null }, maxBufferedBytes: 64 * 1024 },
          ...{ timeoutMs: 2_000, subprotocols: ['app.v1', 'app.v2'] },
        },
      )
      t.after(() => session.close())
      const { accepted, subprotocol, refusal } = session.handshake
      assert.equal(session.isOpen, accepted, lines.join())
      return { accepted, subprotocol, refusal }
    }
    const open = { accepted: true, refusal: null }
    assert.deepEqual(await connect(), { ...open, subprotocol: null })
    assert.deepEqual(await connect('Sec-WebSocket-Protocol: app.v2'), {
      ...{ ...open, subprotocol: 'app.v2' },
    })
    for (const [reason, ...lines] of [
      [/extension nobody offered/, 'Sec-WebSocket-Extensions: permessage-deflate'],
      [/subprotocol nobody offered \(8 characters\)/, 'Sec-WebSocket-Protocol: app.v666'],
      [/subprotocol nobody offered/, 'Sec-WebSocket-Protocol: app.v1, app.v2'],
      [
        /subprotocol nobody offered/,
        ...['Sec-WebSocket-Protocol: app.v1', 'Sec-WebSocket-Protocol: app.v2'],
      ],
    ] as const) {
      const { accepted, subprotocol, refusal } = await connect(...lines)
      assert.deepEqual({ accepted, subprotocol }, { accepted: false, subprotocol: null })
      assert.match(refusal ?? '', reason)
      assert.doesNotMatch(refusal ?? '', /app\.v/, 'the answer itself is not logged')
    }
  })
})
