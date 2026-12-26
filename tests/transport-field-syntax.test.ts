/**
 * Core RFC 9110 / RFC 9112 lexical leaf (`core/http/field-syntax.ts`): the strict status-line grammar on both wire
 * clients that read one (HTTP CONNECT tunnel + WebSocket upgrade), and exhaustive ASCII parity of the token / CTL
 * predicates every transport header check now reads.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { IncomingMessage, Server } from 'node:http'
import { connect as netConnect } from 'node:net'
import type { AddressInfo, Socket } from 'node:net'
import type { Duplex } from 'node:stream'
import { describe, test } from 'node:test'

import {
  hasFieldValueCtl,
  isHttpToken,
  parseStatusLine,
} from '../src/server/core/http/field-syntax.ts'
import {
  isValidHttpToken,
  isValidWebsocketSubprotocol,
  validateCallerHeaders,
} from '../src/server/boundary/transport/request-admission.ts'
import { crlf } from '../src/server/boundary/transport/transport-config.ts'
import { httpProxyTunnel } from '../src/server/boundary/egress/wire-stream.ts'
import { WebSocketSession } from '../src/server/boundary/transport/transport.ts'

const TEST_OPTS = { timeout: 5_000 }
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
const LOOPBACK = { address: '127.0.0.1', family: 4 } as const

/** RFC 9110 §5.6.2 tchar, spelled independently of the leaf. */
const TCHAR_SYMBOLS = new Set("!#$%&'*+-.^_`|~")
function isRfcTchar(code: number): boolean {
  const ch = String.fromCharCode(code)
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    TCHAR_SYMBOLS.has(ch)
  )
}

type RawLoopback = { server: Server; port: number; peers: Set<Duplex> }

/**
 * Loopback HTTP server whose CONNECT and Upgrade handlers write a raw response head, so the status line the client
 * parses is exactly the one under test.
 */
async function serveRaw(
  respond: (req: IncomingMessage, socket: Duplex) => void,
): Promise<RawLoopback> {
  const peers = new Set<Duplex>()
  const onRaw = (req: IncomingMessage, socket: Duplex): void => {
    peers.add(socket)
    socket.on('error', () => {})
    respond(req, socket)
  }
  const server = createServer((_req, res) => res.writeHead(400).end())
  server.on('connect', onRaw)
  server.on('upgrade', onRaw)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return { server, port: (server.address() as AddressInfo).port, peers }
}

function stop({ server, peers }: RawLoopback): Promise<void> {
  for (const peer of peers) peer.destroy()
  server.closeAllConnections()
  return new Promise(resolve => server.close(() => resolve()))
}

async function connectThroughProxy(statusLine: string): Promise<Socket> {
  const lb = await serveRaw((_req, socket) => socket.write(`${statusLine}\r\n\r\n`))
  try {
    const socket = netConnect({ host: '127.0.0.1', port: lb.port })
    await once(socket, 'connect')
    try {
      return await httpProxyTunnel(
        socket,
        { address: '127.0.0.1', port: 443 },
        { protocol: 'http:', host: '127.0.0.1', port: lb.port },
        AbortSignal.timeout(2_000),
      )
    } catch (err) {
      socket.destroy()
      throw err
    }
  } finally {
    await stop(lb)
  }
}

/** WebSocket upgrade answered with `statusLine` and a VALID Sec-WebSocket-Accept, so only the status line decides. */
async function upgradeWith(statusLine: string): Promise<WebSocketSession['handshake']> {
  const lb = await serveRaw((req, socket) => {
    const key = String(req.headers['sec-websocket-key'] ?? '')
    const accept = createHash('sha1')
      .update(key + WS_GUID)
      .digest('base64')
    socket.write(
      `${statusLine}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
    )
  })
  try {
    const session = await WebSocketSession.connect(
      new URL(`http://127.0.0.1:${lb.port}/socket`),
      LOOPBACK,
      { egress: { proxy: null, mtls: null }, maxBufferedBytes: 64 * 1024, timeoutMs: 2_000 },
    )
    session.close()
    return session.handshake
  } finally {
    await stop(lb)
  }
}

describe('parseStatusLine (RFC 9112 §4)', () => {
  test('accepts HTTP/1.0 and HTTP/1.1 with or without a reason phrase', () => {
    assert.equal(parseStatusLine('HTTP/1.1 200 OK'), 200)
    assert.equal(parseStatusLine('HTTP/1.1 200'), 200)
    assert.equal(parseStatusLine('HTTP/1.1 200 '), 200)
    assert.equal(parseStatusLine('HTTP/1.0 101'), 101)
    assert.equal(parseStatusLine('HTTP/1.0 101 Switching Protocols'), 101)
  })

  test('rejects a status code that is not exactly 3DIGIT followed by SP or end of line', () => {
    for (const line of [
      'HTTP/1.1 2000',
      'HTTP/1.1 2000 OK',
      'HTTP/1.1 1010 Switching Protocols',
      'HTTP/1.1 20',
      'HTTP/1.1 200OK',
      'HTTP/1.1  200 OK',
      'HTTP/1.1\t200 OK',
      'HTTP/2 200',
      'HTTP/1.2 200',
      ' HTTP/1.1 200',
      '',
    ]) {
      assert.equal(parseStatusLine(line), null, JSON.stringify(line))
    }
  })
})

describe('HTTP CONNECT tunnel status line', () => {
  test('HTTP/1.1 2000 is a malformed CONNECT response, not a 200', TEST_OPTS, async () => {
    await assert.rejects(connectThroughProxy('HTTP/1.1 2000 OK'), /malformed CONNECT response/)
    await assert.rejects(connectThroughProxy('HTTP/1.1 2000'), /malformed CONNECT response/)
  })

  test(
    'HTTP/1.1 200 OK, HTTP/1.1 200 and HTTP/1.0 200 establish the tunnel',
    TEST_OPTS,
    async () => {
      for (const line of ['HTTP/1.1 200 OK', 'HTTP/1.1 200', 'HTTP/1.0 200']) {
        const socket = await connectThroughProxy(line)
        socket.destroy()
      }
    },
  )
})

describe('WebSocket upgrade status line', () => {
  test(
    'HTTP/1.1 1010 and HTTP/1.1 2000 are malformed (status 0), never a 101',
    TEST_OPTS,
    async () => {
      for (const line of ['HTTP/1.1 1010 Switching Protocols', 'HTTP/1.1 2000']) {
        const handshake = await upgradeWith(line)
        assert.equal(handshake.status, 0, line)
        assert.equal(handshake.verdict.kind, 'http_refused', line)
      }
    },
  )

  test('HTTP/1.1 101 Switching Protocols and HTTP/1.0 101 are accepted', TEST_OPTS, async () => {
    for (const line of ['HTTP/1.1 101 Switching Protocols', 'HTTP/1.0 101']) {
      const handshake = await upgradeWith(line)
      assert.equal(handshake.status, 101, line)
      assert.equal(handshake.verdict.kind, 'accepted', line)
    }
  })
})

describe('token / CTL exhaustive ASCII parity', () => {
  test('isHttpToken matches RFC 9110 tchar for every single octet 0x00-0xff', () => {
    for (let code = 0; code <= 0xff; code++) {
      const ch = String.fromCharCode(code)
      assert.equal(isHttpToken(ch), isRfcTchar(code), `0x${code.toString(16)}`)
      assert.equal(isHttpToken(`a${ch}b`), isRfcTchar(code), `embedded 0x${code.toString(16)}`)
    }
    assert.equal(isHttpToken(''), false)
  })

  test('admission token / subprotocol predicates are the leaf grammar', () => {
    assert.equal(isValidHttpToken, isHttpToken)
    for (let code = 0; code <= 0xff; code++) {
      const ch = `x${String.fromCharCode(code)}`
      assert.equal(isValidWebsocketSubprotocol(ch), isHttpToken(ch), `0x${code.toString(16)}`)
    }
    assert.equal(isValidWebsocketSubprotocol(''), false)
  })

  test('hasFieldValueCtl flags exactly CR, LF and NUL; legacy crlf agrees', () => {
    const ctl = new Set([0x00, 0x0a, 0x0d])
    for (let code = 0; code <= 0xff; code++) {
      const value = `v${String.fromCharCode(code)}v`
      assert.equal(hasFieldValueCtl(value), ctl.has(code), `0x${code.toString(16)}`)
      assert.equal(crlf.test(value), ctl.has(code), `crlf 0x${code.toString(16)}`)
    }
  })

  test('caller header validation reads the same token / CTL grammar', () => {
    for (let code = 0; code <= 0x7f; code++) {
      const ch = String.fromCharCode(code)
      const nameResult = validateCallerHeaders({ [`x-a${ch}`]: 'ok' })
      assert.equal(nameResult.ok, isRfcTchar(code), `name 0x${code.toString(16)}`)
      const valueResult = validateCallerHeaders({ 'x-a': `o${ch}k` })
      assert.equal(valueResult.ok, !hasFieldValueCtl(ch), `value 0x${code.toString(16)}`)
    }
  })
})
