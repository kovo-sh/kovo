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
