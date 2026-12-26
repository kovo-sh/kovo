/**
 * Broker binary response custody (council c54 M1/M3, Gate 1): non-UTF-8 bodies round-trip byte-exact through
 * `rawResponseBodyBase64` (HTTP/1 + HTTP/2), UTF-8 bodies carry no base64, an effective secret in a non-UTF-8 body is
 * masked in place at equal length, duplicate `Location` lines report `locationCount`,
 * and an over-ceiling header surfaces `headerTruncated`. Real 127.0.0.1 HTTP/1.1 and h2c servers (no stubbed transport).
 */
import assert from 'node:assert/strict'
import { isUtf8 } from 'node:buffer'
import { createHash } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import {
  createServer as createH2Server,
  type Http2Server,
  type ServerHttp2Session,
  type ServerHttp2Stream,
} from 'node:http2'
import type { AddressInfo } from 'node:net'
import test, { after, before, describe } from 'node:test'
import { deflateSync } from 'node:zlib'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import {
  projectResponseBodyCustody,
  responseBodyCaptureProjection,
  responseBodyCeilingCut,
} from '../src/server/boundary/transport/broker-response-custody.ts'
import { clipWireHeaders } from '../src/server/boundary/egress/wire-header-value.ts'
import { withEnv } from './helpers/with-env.ts'
import { zipOf } from './fixtures/archive-fixtures.ts'

const SECRET = 'caller-named-secret-value-9d41c7'
const sha256 = (data: string | Buffer): string => createHash('sha256').update(data).digest('hex')

/** A real ZIP: a raw-deflated CSV member plus a stored member of every high-bit byte 0x80..0xFF. */
const highBits = Buffer.from(Array.from({ length: 128 }, (_, i) => 0x80 + i))
const ZIP_BODY = zipOf([
  { name: 'report.csv', data: Buffer.from('report,quarter\nalpha,1\n'.repeat(8)), deflate: true },
  { name: 'high.bin', data: highBits, deflate: false },
])
const SECRET_BODY = Buffer.concat([highBits.subarray(0, 40), Buffer.from(SECRET), highBits])
const JSON_BODY = '{"ok":true,"name":"café"}'
const NO_SHIELD = { canaries: [], clipped: false } as const
const LONG_HEADER = 'v'.repeat(3000)

let h1Origin = ''
let h2Origin = ''

function respond(path: string): {
  status: number
  headers: Record<string, string | string[]>
  body: Buffer
} {
  if (path === '/zip-deflated')
    return {
      status: 200,
      headers: { 'content-type': 'application/zip', 'content-encoding': 'deflate' },
      body: deflateSync(ZIP_BODY),
    }
  if (path === '/secret-bin')
    return {
      status: 200,
      headers: { 'content-type': 'application/octet-stream' },
      body: SECRET_BODY,
    }
  if (path === '/dup-location')
    return { status: 201, headers: { location: ['/a', '/b'] }, body: Buffer.from('{}') }
  if (path === '/one-location')
    return { status: 201, headers: { location: '/a' }, body: Buffer.from('{}') }
  if (path === '/long-header')
    return { status: 200, headers: { 'x-long': LONG_HEADER }, body: Buffer.from('{}') }
  return {
    status: 200,
    headers: { 'content-type': 'application/json' },
    body: Buffer.from(JSON_BODY),
  }
}

const h1Server = createServer((req: IncomingMessage, res: ServerResponse) => {
  req.resume()
  req.on('end', () => {
    const out = respond(req.url ?? '/')
    res.writeHead(out.status, out.headers).end(out.body)
  })
})
// Http2Server has no closeAllConnections(); its real teardown is destroying the tracked sessions below.
const h2Server: Http2Server & { closeAllConnections?: () => void } = createH2Server()
const h2Sessions = new Set<ServerHttp2Session>()
h2Server.on('session', s => {
  h2Sessions.add(s)
  s.once('close', () => h2Sessions.delete(s))
})
h2Server.on('stream', (stream: ServerHttp2Stream, headers) => {
  stream.resume()
  stream.on('end', () => {
    const out = respond(String(headers[':path'] ?? '/'))
    stream.respond({ ':status': out.status, ...out.headers })
    stream.end(out.body)
  })
})

before(async () => {
  await new Promise<void>(resolve => h1Server.listen(0, '127.0.0.1', resolve))
  await new Promise<void>(resolve => h2Server.listen(0, '127.0.0.1', resolve))
  h1Origin = `http://127.0.0.1:${(h1Server.address() as AddressInfo).port}`
  h2Origin = `http://127.0.0.1:${(h2Server.address() as AddressInfo).port}`
})
after(async () => {
  for (const s of h2Sessions) s.destroy()
  h1Server.closeAllConnections()
  h2Server.closeAllConnections?.()
  await new Promise<void>(resolve => h1Server.close(() => resolve()))
  await new Promise<void>(resolve => h2Server.close(() => resolve()))
})

type CustodyEvent = { kind: string; detail: Record<string, unknown> | undefined }

function grantFor(origin: string, events: CustodyEvent[]): Grant {
  return {
    origin,
    tier: 1,
    allowLocalLab: true,
    maxRpsPerOrigin: 100,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    canRead: o => o === origin,
    audit: () => {},
    storage: {
      insertSecondOrderCanary: () => {
        throw new Error('no second-order canaries in this suite')
      },
      event: (_runId, kind, _message, detail) => events.push({ kind, detail }),
    },
  }
}

async function exchange(
  http2: boolean,
  origin: string,
  path: string,
  extra: Partial<BrokerHttpRequest> = {},
) {
  return withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
    const broker = new RequestBroker({
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
      transportConfig: { http2 },
    })
    const events: CustodyEvent[] = []
    try {
      const res = await broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null } as const,
          origin,
          method: 'GET',
          pathAndQuery: path,
          ...extra,
        },
        grantFor(origin, events),
        AbortSignal.timeout(5_000),
      )
      // Binary response custody telemetry only (the broker also emits per-exchange counters, e.g. arm identity).
      return { res, events: events.filter(e => e.kind.startsWith('broker.response.binary')) }
    } finally {
      await broker.closeTransport()
    }
  })
}

describe('broker binary response custody', () => {
  for (const http2 of [false, true]) {
    const label = http2 ? 'HTTP/2' : 'HTTP/1.1'
    test(`${label}: deflated binary ZIP body round-trips byte-exact via rawResponseBodyBase64`, async () => {
      assert.equal(isUtf8(ZIP_BODY), false)
      const { res, events } = await exchange(http2, http2 ? h2Origin : h1Origin, '/zip-deflated')
      assert.equal(res.status, 200)
      assert.ok(res.rawResponseBodyBase64 !== undefined, 'clean binary must carry base64')
      assert.deepEqual(Buffer.from(res.rawResponseBodyBase64, 'base64'), ZIP_BODY)
      assert.equal(
        res.bodySha256,
        sha256(ZIP_BODY),
        'digest covers the exact (already clean) bytes',
      )
      assert.equal(res.bodyBytes, ZIP_BODY.length)
      assert.deepEqual(
        events.map(e => [e.kind, e.detail?.outcome]),
        [
          ['broker.response.binary_secret_scrub_checked', 'preserved'],
          ['broker.response.binary_preserved', 'preserved'],
        ],
      )
    })
  }

  test('valid UTF-8 JSON leaves rawResponseBodyBase64 undefined and emits no binary telemetry', async () => {
    const { res, events } = await exchange(false, h1Origin, '/json')
    assert.equal(res.body, JSON_BODY)
    assert.equal(res.rawResponseBodyBase64, undefined)
    assert.equal(res.bodySha256, sha256(JSON_BODY))
    assert.equal(res.headerTruncated, false)
    assert.deepEqual(events, [])
  })

  test('non-UTF-8 body holding an effective secret keeps every other byte: the secret is masked in place', async () => {
    assert.equal(isUtf8(SECRET_BODY), false)
    const { res, events } = await exchange(false, h1Origin, '/secret-bin', {
      secrets: [{ value: SECRET, placeholder: '[caller-secret]' }],
    })
    const masked = Buffer.from(res.rawResponseBodyBase64 ?? '', 'base64')
    const at = SECRET_BODY.indexOf(SECRET)
    const expected = Buffer.from(SECRET_BODY).fill('*', at, at + SECRET.length)
    assert.deepEqual(masked, expected)
    assert.equal(res.body.includes(SECRET), false)
    assert.notEqual(res.bodySha256, sha256(SECRET_BODY))
    assert.notEqual(res.bodySha256, sha256(SECRET_BODY.toString('utf8')))
    assert.equal(res.bodySha256, sha256(masked), 'digest covers the masked bytes only')
    assert.equal(res.bodyTruncated, false, 'every byte was captured')
    assert.equal(res.secretScrubbedBody, undefined)
    assert.deepEqual(
      events.map(e => [e.kind, e.detail?.outcome]),
      [
        ['broker.response.binary_secret_scrub_checked', 'masked'],
        ['broker.response.binary_masked', 'masked'],
      ],
    )
  })

  test('HTTP/1.1: duplicate Location lines report locationCount > 1', async () => {
    const { res } = await exchange(false, h1Origin, '/dup-location')
    assert.equal(res.status, 201)
    assert.equal(res.locationCount, 2)
  })

  // node:http2 servers refuse a multi-value `location`; the H2 reader's raw-pair count is pinned on one line.
  test('HTTP/2: the raw Location count rides the H2 reader too', async () => {
    const { res } = await exchange(true, h2Origin, '/one-location')
    assert.equal(res.status, 201)
    assert.equal(res.locationCount, 1)
  })

  test('a header value over the 2048-char broker ceiling sets headerTruncated', async () => {
    const { res } = await exchange(false, h1Origin, '/long-header')
    assert.equal(res.headerTruncated, true)
    assert.equal(res.respHeaders['x-long']?.length, 2048)
  })
})

describe('projectResponseBodyCustody', () => {
  const rawBytes = Buffer.concat([highBits, Buffer.from('tail')])
  const rawBody = rawBytes.toString('utf8')

  test('absent reader bytes stay on the text path', () => {
    const c = projectResponseBodyCustody(undefined, {
      rawBody,
      safeBody: rawBody,
      effectiveSecrets: [],
      ...NO_SHIELD,
    })
    assert.deepEqual(c, { outcome: 'utf8', bodySha256: sha256(rawBody) })
  })

  test('an exact-byte secret hit is masked even when the text redaction missed it', () => {
    const bytes = Buffer.concat([highBits, Buffer.from(SECRET)])
    const text = bytes.toString('utf8')
    const c = projectResponseBodyCustody(bytes, {
      rawBody: text,
      safeBody: text,
      effectiveSecrets: [{ value: SECRET, placeholder: '[s]' }],
      ...NO_SHIELD,
    })
    assert.ok(c.outcome === 'masked')
    assert.equal(c.maskedSpanCount, 1)
    const out = Buffer.from(c.rawResponseBodyBase64, 'base64')
    assert.deepEqual(out, Buffer.concat([highBits, Buffer.alloc(SECRET.length, '*')]))
  })

  test('a span the text redaction scrubbed but the byte mask cannot find fails closed', () => {
    const safeBody = rawBody.replace('tail', '[redacted]')
    const c = projectResponseBodyCustody(rawBytes, {
      rawBody,
      safeBody,
      effectiveSecrets: [],
      canaries: [],
      clipped: false,
    })
    assert.deepEqual(c, {
      outcome: 'secret_scrubbed',
      bodySha256: sha256(safeBody),
      captureTruncated: true,
    })
  })

  test('a rawBody that is not the bytes decoding fails closed', () => {
    const c = projectResponseBodyCustody(rawBytes, {
      rawBody: 'other',
      safeBody: 'other',
      effectiveSecrets: [],
      ...NO_SHIELD,
    })
    assert.equal(c.outcome, 'secret_scrubbed')
  })

  test('secrets below the redaction floor never veto custody', () => {
    const c = projectResponseBodyCustody(rawBytes, {
      rawBody,
      safeBody: rawBody,
      effectiveSecrets: [{ value: 'ail', placeholder: '[x]' }],
      ...NO_SHIELD,
    })
    assert.equal(c.outcome, 'preserved')
  })

  test('clipWireHeaders reads joined multi-value headers', () => {
    const cut = clipWireHeaders({ 'set-cookie': ['a'.repeat(1500), 'b'.repeat(1500)] })
    assert.deepEqual([...cut.clippedNames], ['set-cookie'])
    assert.equal(clipWireHeaders({ 'x-short': 'ok' }).clippedNames.size, 0)
  })
})

describe('responseBodyCaptureProjection keeps scrubbed and ceiling-cut distinct', () => {
  const scrubbed = { outcome: 'secret_scrubbed', bodySha256: 'x', captureTruncated: true } as const
  test('secret_scrubbed: capture incomplete, ceiling bit carried separately', () => {
    for (const ceilingCut of [false, true]) {
      const p = responseBodyCaptureProjection(scrubbed, ceilingCut)
      assert.equal(p.bodyTruncated, true)
      assert.deepEqual(p.secretScrubbedBody, { ceilingCut })
      assert.equal(responseBodyCeilingCut(p), ceilingCut)
    }
  })
  test('utf8 / preserved: bodyTruncated IS the ceiling cut, no scrub split', () => {
    for (const ceilingCut of [false, true]) {
      const p = responseBodyCaptureProjection({ outcome: 'utf8', bodySha256: 'x' }, ceilingCut)
      assert.deepEqual(p, { bodyTruncated: ceilingCut })
      assert.equal(responseBodyCeilingCut(p), ceilingCut)
    }
  })
})
