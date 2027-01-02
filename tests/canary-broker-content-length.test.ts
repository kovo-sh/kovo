import assert from 'node:assert/strict'
import { request, type IncomingHttpHeaders } from 'node:http'
import test from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import '../src/server/storage/oob-relay.ts'

async function response(
  url: string,
  method: 'GET' | 'HEAD' | 'POST',
): Promise<{ status: number | undefined; headers: IncomingHttpHeaders; body: string }> {
  return await new Promise((resolve, reject) => {
    const req = request(url, { method, signal: AbortSignal.timeout(2_000) }, res => {
      const chunks: Buffer[] = []
      res.on('data', (chunk: Buffer) => chunks.push(chunk))
      res.on('end', () =>
        resolve({
          status: res.statusCode,
          headers: res.headers,
          body: Buffer.concat(chunks).toString('utf8'),
        }),
      )
      res.on('error', reject)
    })
    req.on('error', reject)
    req.end()
  })
}

test('local callback static text and JSON responses carry explicit byte lengths', async t => {
  const broker = new CanaryBroker()
  t.after(async () => {
    await broker.stopListener()
    broker.closeOob()
  })
  const info = await broker.startListener({ host: '127.0.0.1', port: 0 })
  assert.ok(info.localBaseUrl)
  const canary = broker.issueReadbackToken(
    'run-content-length',
    'ssrf-readback',
    'https://target.example',
  )
  const cases = [
    {
      url: canary.httpUrl,
      body:
        '<!doctype html><html><head><meta charset="utf-8">' +
        `<title>${canary.responseSecret}</title>` +
        `<meta property="og:title" content="${canary.responseSecret}">` +
        `<meta property="og:description" content="${canary.responseSecret}">` +
        `<meta name="description" content="${canary.responseSecret}">` +
        `</head><body>${canary.responseSecret}</body></html>`,
      type: 'text/html; charset=utf-8',
    },
    {
      url: `${canary.httpUrl}.json`,
      body: JSON.stringify({ kovo_readback: canary.responseSecret }),
      type: 'application/json; charset=utf-8',
    },
    {
      url: `${info.localBaseUrl}/anything`,
      body: 'kovo-canary-ok',
      type: 'text/plain; charset=utf-8',
    },
  ]
  for (const { url, body, type } of cases) {
    const expectedLength = String(Buffer.byteLength(body, 'utf8'))
    for (const method of ['GET', 'HEAD'] as const) {
      const res = await response(url, method)
      assert.equal(res.status, 200, `${method} ${url}`)
      assert.equal(res.headers['content-type'], type)
      assert.equal(res.headers['content-length'], expectedLength)
      assert.equal(res.headers['transfer-encoding'], undefined)
      assert.equal(res.body, method === 'HEAD' ? '' : body)
    }
  }

  const posted = await response(`${info.localBaseUrl}/anything`, 'POST')
  assert.equal(posted.status, 200)
  assert.equal(
    posted.headers['content-length'],
    String(Buffer.byteLength('kovo-canary-ok', 'utf8')),
  )
  assert.equal(posted.headers['transfer-encoding'], undefined)
  assert.equal(posted.body, 'kovo-canary-ok')
})

test('a declared readback reply is served byte-exact with its own length; the broker refuses unservable swaps', async t => {
  const broker = new CanaryBroker()
  t.after(async () => {
    await broker.stopListener()
    broker.closeOob()
  })
  await broker.startListener({ host: '127.0.0.1', port: 0 })
  const run = 'run-declared-reply'
  const canary = broker.issueReadbackToken(run, 'xxe-dtd', 'https://target.example')
  // Multi-byte UTF-8: Content-Length counts bytes, not UTF-16 code units.
  const bodyBytes = new TextEncoder().encode('<!ENTITY % é SYSTEM "http://x/">%é;')
  const reply = { kind: 'declared_plain', bodyBytes, contentType: 'application/xml-dtd' } as const
  assert.equal(broker.declareReadbackReply(canary.token, 'other-run', reply), false)
  const tooBig = { ...reply, bodyBytes: new Uint8Array(4097) }
  assert.equal(broker.declareReadbackReply(canary.token, run, tooBig), false)
  const crlf = { ...reply, contentType: 'text/xml\r\nx-injected: 1' }
  assert.equal(broker.declareReadbackReply(canary.token, run, crlf), false)
  assert.equal(broker.declareReadbackReply(canary.token, run, reply), true)
  // Once per token: a sealed reply is never swapped again.
  assert.equal(
    broker.declareReadbackReply(canary.token, run, { ...reply, contentType: 'text/plain' }),
    false,
  )
  for (const url of [canary.httpUrl, `${canary.httpUrl}.json`]) {
    for (const method of ['GET', 'HEAD'] as const) {
      const res = await response(url, method)
      assert.equal(res.status, 200, `${method} ${url}`)
      assert.equal(res.headers['content-type'], 'application/xml-dtd')
      assert.equal(res.headers['content-length'], String(bodyBytes.byteLength))
      assert.equal(res.headers['transfer-encoding'], undefined)
      assert.equal(res.body, method === 'HEAD' ? '' : new TextDecoder().decode(bodyBytes))
      assert.doesNotMatch(res.body, new RegExp(canary.responseSecret))
    }
  }
  const hits = broker.checkCanary(canary.token, { runId: run }).hits
  assert.ok(hits.length >= 4)
  for (const h of hits) {
    assert.equal(h.receiptKind, 'readback_served')
    assert.equal(h.responseBodyMode, 'declared_reply')
    assert.equal(h.responseSecretSha256, undefined)
  }
})
