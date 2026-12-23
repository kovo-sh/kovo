/**
 * `ws-handshake-wire-observer.ts`: the proxy's passive read of a plaintext WebSocket upgrade's cookies. Lossless only for
 * one complete, well-formed upgrade block per key; every ambiguity seals `truncated` or records nothing (never `[]`).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import http from 'node:http'
import { connect, type AddressInfo, type Socket } from 'node:net'
import { describe, test } from 'node:test'
import { createCrossSiteWsRecorder } from '../src/server/boundary/browser/cross-site-ws-recorder.ts'
import { createCrossSiteLoopbackProxy } from '../src/server/boundary/egress/exact-origin-proxy.ts'
import { createWsHandshakeWireObserver } from '../src/server/boundary/egress/ws-handshake-wire-observer.ts'

const hmac = (v: string) => `hmac(${v.length}:${[...v].reverse().join('')})`
const mintKey = () => randomBytes(16).toString('base64')
const upgrade = (key: string, ...lines: string[]) =>
  [
    'GET /live HTTP/1.1',
    'Host: 127.0.0.1:4000',
    'Connection: keep-alive, Upgrade',
    'Upgrade: websocket',
    `Sec-WebSocket-Key: ${key}`,
    ...lines,
    '\r\n',
  ].join('\r\n')
/** A fresh observer that saw each block on its own tunnel, looked up by `key`. */
const observed = (key: string, ...blocks: string[]) => {
  const observer = createWsHandshakeWireObserver(hmac)
  for (const block of blocks) observer.openTunnel()(Buffer.from(block, 'latin1'))
  return observer.lookupByKey(key)
}
const TRUNCATED = { kind: 'truncated' }

describe('WebSocket handshake wire observer', () => {
  test("seals every cookie pair HMAC'd (a value keeps its own `=`)", () => {
    const key = mintKey()
    assert.deepEqual(observed(key, upgrade(key, 'Cookie: sid=abc; t=x=y')), {
      kind: 'lossless',
      cookies: [
        { name: 'sid', valueHmac: hmac('abc') },
        { name: 't', valueHmac: hmac('x=y') },
      ],
    })
  })

  test('a complete upgrade without a Cookie line is a lossless empty list', () => {
    const key = mintKey()
    assert.deepEqual(observed(key, upgrade(key)), { kind: 'lossless', cookies: [] })
  })

  test('interleaved byte-by-byte tunnels never mix, and an incomplete block records nothing', () => {
    const observer = createWsHandshakeWireObserver(hmac)
    const [a, b] = [mintKey(), mintKey()]
    const [blockA, blockB] = [
      Buffer.from(upgrade(a, 'Cookie: sid=a')),
      Buffer.from(upgrade(b, 'X-Pad: 123456')),
    ]
    assert.equal(blockA.byteLength, blockB.byteLength)
    const [tapA, tapB] = [observer.openTunnel(), observer.openTunnel()]
    for (let i = 0; i < blockA.byteLength; i += 1) {
      assert.equal(observer.lookupByKey(a), null)
      tapA(blockA.subarray(i, i + 1))
      tapB(blockB.subarray(i, i + 1))
    }
    assert.deepEqual(observer.lookupByKey(a), {
      kind: 'lossless',
      cookies: [{ name: 'sid', valueHmac: hmac('a') }],
    })
    assert.deepEqual(observer.lookupByKey(b), { kind: 'lossless', cookies: [] })
  })

  test('a key seen twice is truncated for good', () => {
    const key = mintKey()
    const block = upgrade(key, 'Cookie: sid=a')
    assert.deepEqual(observed(key, block, upgrade(key)), TRUNCATED)
    assert.deepEqual(observed(key, block, block, block), TRUNCATED)
  })

  test('a header block over 64 KiB is truncated, complete or not', () => {
    const key = mintKey()
    const pad = `X-Pad: ${'p'.repeat(64 * 1024)}`
    assert.deepEqual(observed(key, upgrade(key, pad)), TRUNCATED)
    assert.deepEqual(observed(key, upgrade(key, pad).trimEnd()), TRUNCATED)
  })

  test('a malformed cookie pair, a non-ASCII value, a folded line or two key lines are truncated', () => {
    const key = mintKey()
    for (const line of [
      'Cookie: sid=a; bare',
      'Cookie: =a',
      'Cookie: sid=\xe9',
      'Cookie: sid=a\r\n folded',
      `Sec-WebSocket-Key: ${mintKey()}`,
      'Sec-WebSocket-Key: junk',
    ])
      assert.deepEqual(observed(key, upgrade(key, line)), TRUNCATED, line)
  })

  test('only an HTTP/1.1 upgrade with a 16-byte key is recorded, and only as the first request of its tunnel', () => {
    const key = mintKey()
    const block = upgrade(key, 'Cookie: sid=a')
    for (const other of [
      block.replace('Upgrade: websocket\r\n', ''),
      block.replace('keep-alive, Upgrade', 'keep-alive'),
      block.replace('GET ', 'POST '),
      block.replace('HTTP/1.1', 'HTTP/1.0'),
      `\x16\x03\x01${block}`,
      `GET / HTTP/1.1\r\nHost: x\r\n\r\n${block}`,
    ])
      assert.equal(observed(key, other), null, JSON.stringify(other.slice(0, 40)))
    assert.equal(observed('c2hvcnQ=', upgrade('c2hvcnQ=')), null)
  })
})

describe('recorder join (fail closed)', () => {
  /** Chromium's CDP view of one socket whose `Sec-WebSocket-Accept` does or does not match its key. */
  const attachedWith = (accept: string, lookup: () => { kind: 'lossless'; cookies: [] } | null) => {
    const recorder = createCrossSiteWsRecorder({
      browserContextId: 'ctx',
      hmac,
      headerLines: () => [],
      hostNow: () => 1,
      initiatorOrigin: () => 'https://kovo-xs-1.invalid',
      lookupWsHandshakeCookies: lookup,
    })
    const headers = { 'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==' }
    recorder.ingest('Network.webSocketCreated', { requestId: 'w', url: 'ws://127.0.0.1:4000/live' })
    recorder.ingest('Network.webSocketWillSendHandshakeRequest', {
      requestId: 'w',
      request: { headers },
    })
    recorder.ingest('Network.webSocketHandshakeResponseReceived', {
      requestId: 'w',
      response: { status: 101, headers: { 'Sec-WebSocket-Accept': accept } },
    })
    const [only] = recorder.webSockets()
    assert.equal(only?.kind, 'settled')
    return only?.kind === 'settled' ? only.capture.attachedCookies : null
  }
  const RFC_ACCEPT = 's3pPLMBiTxaQ9kYGzzhZRbK+xOo='

  test('joins a verified upgrade; an unverified accept or an unobserved key stays truncated', () => {
    const hit = () => ({ kind: 'lossless' as const, cookies: [] as [] })
    assert.deepEqual(attachedWith(RFC_ACCEPT, hit), { kind: 'lossless', cookies: [] })
    assert.deepEqual(attachedWith('bm90LXRoZS1hY2NlcHQ=', hit), TRUNCATED)
    assert.deepEqual(
      attachedWith(RFC_ACCEPT, () => null),
      TRUNCATED,
    )
  })
})

describe('cross-site loopback proxy tap (real sockets)', () => {
  test('observes the target upgrade while the target receives the identical bytes', async () => {
    let received = ''
    const target = http.createServer()
    target.on('upgrade', (req, socket: Socket) => {
      received = req.rawHeaders.join('|')
      socket.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n')
    })
    await new Promise<void>(resolve => target.listen(0, '127.0.0.1', resolve))
    const authority = `127.0.0.1:${(target.address() as AddressInfo).port}`
    const proxy = await createCrossSiteLoopbackProxy(new URL(`http://${authority}`), new Map(), {
      kind: 'sealed',
      hmac,
    })
    try {
      const key = mintKey()
      const answer = await new Promise<string>((resolve, reject) => {
        const socket = connect(proxy.port, '127.0.0.1')
        let seen = ''
        socket.on('error', reject)
        socket.on('close', () => resolve(seen))
        socket.on('data', chunk => {
          if (seen === '') socket.write(upgrade(key, 'Cookie: sid=abc'))
          seen += chunk.toString('latin1')
        })
        socket.write(
          `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n` +
            `Proxy-Authorization: ${proxy.authorizationHeader}\r\n\r\n`,
        )
      })
      assert.match(answer, /^HTTP\/1\.1 200 .*HTTP\/1\.1 403 Forbidden/s)
      assert.ok(received.includes(`Sec-WebSocket-Key|${key}|Cookie|sid=abc`), received)
      assert.deepEqual(proxy.lookupWsHandshakeCookies(key), {
        kind: 'lossless',
        cookies: [{ name: 'sid', valueHmac: hmac('abc') }],
      })
      assert.equal(proxy.lookupWsHandshakeCookies(mintKey()), null)
    } finally {
      await proxy.close()
      target.closeAllConnections()
      await new Promise<void>(resolve => target.close(() => resolve()))
    }
  })
})
