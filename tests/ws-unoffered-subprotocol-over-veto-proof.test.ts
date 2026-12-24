/**
 * A server that hard-codes its subprotocol answers `101` with a `Sec-WebSocket-Protocol` the script never offered.
 * RFC 6455 §4.1 makes the client fail that upgrade (a browser does too), so the conversation opens no session; the
 * refusal must name the `protocol` knob so the script reopens it, and offering the app's subprotocol keeps every
 * reply frame.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import type { IncomingMessage } from 'node:http'
import type { Duplex } from 'node:stream'
import { test } from 'node:test'

import { WebSocketSession } from '../src/server/boundary/transport/transport.ts'
import { listenDisposable } from './helpers/disposable.ts'

const HARD_CODED = 'acme.chat.v3'

/** One unmasked server text frame (payload < 126 bytes). */
const serverText = (text: string): Buffer => {
  const payload = Buffer.from(text, 'utf8')
  return Buffer.concat([Buffer.from([0x81, payload.length]), payload])
}

test('a hard-coded subprotocol refuses a bare script actionably; offering it keeps the reply frames', async t => {
  const lb = await listenDisposable(t, (_req, res) => res.writeHead(404).end())
  lb.server.on('upgrade', (req: IncomingMessage, socket: Duplex) => {
    const accept = createHash('sha1')
      .update(`${req.headers['sec-websocket-key']}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64')
    socket.on('error', () => undefined)
    const head = [
      'HTTP/1.1 101 Switching Protocols',
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Accept: ${accept}`,
      `Sec-WebSocket-Protocol: ${HARD_CODED}`,
      '\r\n',
    ].join('\r\n')
    socket.write(Buffer.concat([Buffer.from(head, 'latin1'), serverText('{"tenant":"other"}')]))
  })
  const connect = async (subprotocols: string[]) => {
    const session = await WebSocketSession.connect(
      new URL(`http://127.0.0.1:${lb.port}/socket`),
      { address: '127.0.0.1', family: 4 },
      {
        ...{ egress: { proxy: null, mtls: null }, maxBufferedBytes: 64 * 1024 },
        ...{ timeoutMs: 2_000, subprotocols },
      },
    )
    t.after(() => session.close())
    return session
  }

  const bare = await connect([])
  assert.equal(bare.handshake.accepted, false)
  assert.equal(bare.handshake.subprotocol, null)
  const refusal = bare.handshake.refusal ?? ''
  assert.match(refusal, /subprotocol nobody offered \(12 characters\)/)
  assert.match(refusal, /RFC 6455 §4\.1/)
  assert.match(refusal, /retry with kovo\.ws `protocol` set/)
  assert.ok(!refusal.includes(HARD_CODED), 'the answered subprotocol itself is not logged')
  assert.equal(bare.isOpen, false, 'a failed upgrade opens no conversation')

  const offered = await connect([HARD_CODED])
  assert.deepEqual(
    { accepted: offered.handshake.accepted, subprotocol: offered.handshake.subprotocol },
    { accepted: true, subprotocol: HARD_CODED },
  )
  assert.equal(offered.handshake.refusal, null)
  const frame = await offered.nextMessage(2_000)
  assert.equal(frame?.text, '{"tenant":"other"}')
})
