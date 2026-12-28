/**
 * `ws-handshake-wire-observer.ts`: the proxy's passive read of a plaintext WebSocket upgrade's cookies and of the
 * server's answer status. Lossless only for one complete, well-formed upgrade block per key; every ambiguity seals
 * `truncated` / `unanswered` or records nothing (never `[]`, never a guessed status).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import http from 'node:http'
import { connect, type AddressInfo, type Socket } from 'node:net'
import { describe, test } from 'node:test'
import { createCrossSiteWsRecorder } from '../src/server/boundary/browser/cross-site-ws-recorder.ts'
import { CANONICAL_TARGET_DIAL } from '../src/server/core/ports/universe-dial.ts'
import { createCrossSiteLoopbackProxy } from '../src/server/boundary/browser/cross-site-proxy.ts'
import {
  createWsHandshakeWireObserver,
  type ObservedWsHandshake,
} from '../src/server/boundary/egress/ws-handshake-wire-observer.ts'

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
/** The cookies of a fresh observer that saw each block on its own tunnel, looked up by `key`. */
const observed = (key: string, ...blocks: string[]) => {
  const observer = createWsHandshakeWireObserver(hmac)
  for (const block of blocks) observer.openTunnel().fromClient(Buffer.from(block, 'latin1'))
  return observer.lookupByKey(key)?.cookies ?? null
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
      tapA.fromClient(blockA.subarray(i, i + 1))
      tapB.fromClient(blockB.subarray(i, i + 1))
    }
    assert.deepEqual(observer.lookupByKey(a)?.cookies, {
      kind: 'lossless',
      cookies: [{ name: 'sid', valueHmac: hmac('a') }],
    })
    assert.deepEqual(observer.lookupByKey(b)?.cookies, { kind: 'lossless', cookies: [] })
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

describe('WebSocket handshake wire observer: server answer', () => {
  const UNANSWERED = { kind: 'unanswered' }
  /** The answer joined to one upgrade whose target sent `chunks`. */
  const answered = (...chunks: string[]) => {
    const observer = createWsHandshakeWireObserver(hmac)
    const key = mintKey()
    const tap = observer.openTunnel()
    tap.fromClient(Buffer.from(upgrade(key)))
    for (const chunk of chunks) tap.fromTarget(Buffer.from(chunk, 'latin1'))
    return observer.lookupByKey(key)?.response
  }

  test('reads the final status line of a refusal or an upgrade, however it is chunked', () => {
    for (const [status, head] of [
      [403, 'HTTP/1.1 403 Forbidden\r\n'],
      [401, 'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic\r\n\r\n'],
      [400, 'HTTP/1.0 400\r\n'],
      [101, 'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n\x81\x02ok'],
      [403, 'HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 403 Forbidden\r\n\r\n'],
    ] as const) {
      assert.deepEqual(answered(head), { kind: 'answered', status }, head)
      assert.deepEqual(answered(...head), { kind: 'answered', status }, head)
    }
  })

  test('no complete, well-formed final status line within 64 KiB is unanswered', () => {
    for (const bytes of [
      '',
      'HTTP/1.1 403 Forb',
      'HTTP/2 403\r\n\r\n',
      'HTTP/1.1 4030\r\n\r\n',
      'junk\r\nHTTP/1.1 403 Forbidden\r\n\r\n',
      'HTTP/1.1 103 Early Hints\r\n\r\n',
      `HTTP/1.1 103 Early Hints\r\nX: ${'p'.repeat(64 * 1024)}\r\n\r\nHTTP/1.1 403 F\r\n\r\n`,
    ])
      assert.deepEqual(answered(bytes), UNANSWERED, JSON.stringify(bytes.slice(0, 40)))
  })

  test('concurrent tunnels each keep their own answer; bytes before the upgrade answer nothing', () => {
    const observer = createWsHandshakeWireObserver(hmac)
    const keys = [mintKey(), mintKey(), mintKey()] as const
    const taps = keys.map(() => observer.openTunnel())
    taps[2]!.fromTarget(Buffer.from('HTTP/1.1 400 Bad Request\r\n\r\n'))
    keys.forEach((key, i) => taps[i]!.fromClient(Buffer.from(upgrade(key))))
    taps[1]!.fromTarget(Buffer.from('HTTP/1.1 101 Switching Protocols\r\n\r\n'))
    taps[0]!.fromTarget(Buffer.from('HTTP/1.1 403 Forbidden\r\n\r\n'))
    taps[2]!.fromTarget(Buffer.from('HTTP/1.1 403 Forbidden\r\n\r\n'))
    assert.deepEqual(
      keys.map(key => observer.lookupByKey(key)?.response),
      [{ kind: 'answered', status: 403 }, { kind: 'answered', status: 101 }, UNANSWERED],
    )
  })

  test('a key seen twice keeps no answer, whether it came before or after the reuse', () => {
    for (const early of [true, false]) {
      const observer = createWsHandshakeWireObserver(hmac)
      const key = mintKey()
      const [first, second] = [observer.openTunnel(), observer.openTunnel()]
      const refusal = Buffer.from('HTTP/1.1 403 Forbidden\r\n\r\n')
      first.fromClient(Buffer.from(upgrade(key)))
      if (early) first.fromTarget(refusal)
      second.fromClient(Buffer.from(upgrade(key)))
      if (!early) first.fromTarget(refusal)
      second.fromTarget(refusal)
      assert.deepEqual(observer.lookupByKey(key), { cookies: TRUNCATED, response: UNANSWERED })
    }
  })
})

describe('recorder join (fail closed)', () => {
  const mainDocument = { origin: 'https://kovo-xs-1.invalid' }
  /** A recorder that saw Chromium create one socket and send its handshake (`lookup`: the proxy's wire record). */
  const sentHandshake = (lookup: () => ObservedWsHandshake | null) => {
    const recorder = createCrossSiteWsRecorder({
      browserContextId: 'ctx',
      hmac,
      decodeHeaders: () => ({ kind: 'lossless', lines: [] }),
      hostNow: () => 1,
      lookupWsHandshake: lookup,
    })
    const headers = { 'Sec-WebSocket-Key': 'dGhlIHNhbXBsZSBub25jZQ==' }
    recorder.ingest(
      'Network.webSocketCreated',
      { requestId: 'w', url: 'ws://127.0.0.1:4000/live' },
      mainDocument,
    )
    recorder.ingest(
      'Network.webSocketWillSendHandshakeRequest',
      {
        requestId: 'w',
        request: { headers },
      },
      mainDocument,
    )
    return recorder
  }
  /** The cookies sealed for one `101` whose `Sec-WebSocket-Accept` does or does not match its key. */
  const attachedWith = (accept: string, lookup: () => ObservedWsHandshake | null) => {
    const recorder = sentHandshake(lookup)
    recorder.ingest(
      'Network.webSocketHandshakeResponseReceived',
      {
        requestId: 'w',
        response: { status: 101, headers: { 'Sec-WebSocket-Accept': accept } },
      },
      mainDocument,
    )
    const [only] = recorder.webSockets()
    assert.equal(only?.kind, 'settled')
    return only?.kind === 'settled' ? only.capture.attachedCookies : null
  }
  const RFC_ACCEPT = 's3pPLMBiTxaQ9kYGzzhZRbK+xOo='
  const wireOf = (response: ObservedWsHandshake['response']): ObservedWsHandshake => ({
    cookies: { kind: 'lossless', cookies: [] },
    response,
  })

  test('joins a verified upgrade; an unverified accept or an unobserved key stays truncated', () => {
    const hit = () => wireOf({ kind: 'answered', status: 101 })
    assert.deepEqual(attachedWith(RFC_ACCEPT, hit), { kind: 'lossless', cookies: [] })
    assert.deepEqual(attachedWith('bm90LXRoZS1hY2NlcHQ=', hit), TRUNCATED)
    assert.deepEqual(
      attachedWith(RFC_ACCEPT, () => null),
      TRUNCATED,
    )
  })

  test('a socket closed with no CDP status seals at once: refused by the wire status, else blocked', () => {
    for (const [wire, handshake] of [
      [wireOf({ kind: 'answered', status: 403 }), { kind: 'refused', status: 403 }],
      [wireOf({ kind: 'answered', status: 401 }), { kind: 'refused', status: 401 }],
      // Chromium failed the handshake of a server that did upgrade: never a refusal, never an upgrade.
      [wireOf({ kind: 'answered', status: 101 }), { kind: 'blocked_by_browser' }],
      [wireOf({ kind: 'unanswered' }), { kind: 'blocked_by_browser' }],
      [null, { kind: 'blocked_by_browser' }],
    ] as const) {
      const recorder = sentHandshake(() => wire)
      recorder.ingest(
        'Network.webSocketFrameError',
        {
          requestId: 'w',
          errorMessage: 'WebSocket is closed before the connection is established.',
        },
        mainDocument,
      )
      assert.equal(recorder.pendingCount(), 1, 'an open socket still awaits its outcome')
      assert.equal(recorder.webSockets()[0]?.kind, 'unsettled')
      recorder.ingest('Network.webSocketClosed', { requestId: 'w' }, mainDocument)
      assert.equal(recorder.pendingCount(), 0)
      const [only] = recorder.webSockets()
      assert.equal(only?.kind, 'settled')
      if (only?.kind !== 'settled') return
      assert.deepEqual(only.capture.handshake, handshake)
      assert.deepEqual(only.capture.attachedCookies, wire?.cookies ?? TRUNCATED)
    }
  })

  test('an open 101 socket seals as upgraded without waiting for its close', () => {
    const recorder = sentHandshake(() => wireOf({ kind: 'answered', status: 101 }))
    recorder.ingest(
      'Network.webSocketHandshakeResponseReceived',
      {
        requestId: 'w',
        response: { status: 101, headers: { 'Sec-WebSocket-Accept': RFC_ACCEPT } },
      },
      mainDocument,
    )
    assert.equal(recorder.pendingCount(), 0)
    const [only] = recorder.webSockets()
    assert.deepEqual(only?.kind === 'settled' && only.capture.handshake, {
      kind: 'upgraded',
      status: 101,
      acceptVerified: true,
    })
  })
})

describe('cross-site loopback proxy tap (real sockets)', () => {
  test('observes the target upgrade and its refusal while both ends receive the bytes the other sent', async () => {
    let received = ''
    const target = http.createServer()
    target.on('upgrade', (req, socket: Socket) => {
      received = req.rawHeaders.join('|')
      socket.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n')
    })
    await new Promise<void>(resolve => target.listen(0, '127.0.0.1', resolve))
    const authority = `127.0.0.1:${(target.address() as AddressInfo).port}`
    const proxy = await createCrossSiteLoopbackProxy(
      new URL(`http://${authority}`),
      { targetDial: CANONICAL_TARGET_DIAL, virtualUpstreams: new Map() },
      {
        kind: 'sealed',
        hmac,
      },
      { kind: 'read_only' },
      () => false,
    )
    try {
      const key = mintKey()
      const upgradeOfTunnel = upgrade(key, 'Cookie: sid=abc', 'Sec-WebSocket-Version: 13').replace(
        'Host: 127.0.0.1:4000',
        `Host: ${authority}`,
      )
      const answer = await new Promise<string>((resolve, reject) => {
        const socket = connect(proxy.port, '127.0.0.1')
        let seen = ''
        socket.on('error', reject)
        socket.on('close', () => resolve(seen))
        socket.on('data', chunk => {
          if (seen === '') socket.write(upgradeOfTunnel)
          seen += chunk.toString('latin1')
        })
        socket.write(
          `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n` +
            `Proxy-Authorization: ${proxy.authorizationHeader}\r\n\r\n`,
        )
      })
      assert.match(answer, /^HTTP\/1\.1 200 .*HTTP\/1\.1 403 Forbidden/s)
      assert.ok(received.includes(`Sec-WebSocket-Key|${key}|Cookie|sid=abc`), received)
      assert.deepEqual(proxy.lookupWsHandshake(key), {
        cookies: { kind: 'lossless', cookies: [{ name: 'sid', valueHmac: hmac('abc') }] },
        response: { kind: 'answered', status: 403 },
      })
      assert.equal(proxy.lookupWsHandshake(mintKey()), null)
    } finally {
      await proxy.close()
      target.closeAllConnections()
      await new Promise<void>(resolve => target.close(() => resolve()))
    }
  })
})
