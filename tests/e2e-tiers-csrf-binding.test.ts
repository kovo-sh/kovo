/**
 * `csrfBind` of the real `RequestBroker` on loopback: a token the target handed out (cookie, meta tag, hidden field) goes
 * back on the next write of the same session, in the place that target reads it from.
 */
import assert from 'node:assert/strict'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { test, type TestContext } from 'node:test'
import type { BrokerHttpRequest } from '../src/server/boundary/transport/broker.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { makeLabGrant, startHttpFixture, withEnv } from './v4-tier-helpers.ts'

const JSON_WRITE = { headers: { 'Content-Type': 'application/json' }, body: '{"q":"hello"}' }
const FORM_WRITE = {
  headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  body: 'user=alice',
}

/** A target whose GETs answer as `onGet` says and whose POSTs answer 200 only when `accepts` finds the token. */
async function target(
  t: TestContext,
  onGet: (res: ServerResponse) => string,
  accepts: (req: IncomingMessage, body: string) => boolean,
) {
  const fixture = await startHttpFixture(t, (req, body, res) => {
    if (req.method === 'GET') return res.end(onGet(res))
    res.statusCode = accepts(req, body) ? 200 : 403
    return res.end('answered')
  })
  const { origin } = fixture
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  const send = (ask: Partial<BrokerHttpRequest>) =>
    withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () =>
      broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          ...{ origin, method: 'GET', pathAndQuery: '/page', session: 'csrf-jar' },
          ...ask,
        },
        makeLabGrant(origin),
        AbortSignal.timeout(5000),
      ),
    )
  return {
    requests: fixture.requests,
    read: (pathAndQuery = '/page') => send({ pathAndQuery }),
    write: (ask: Partial<BrokerHttpRequest>) =>
      send({ method: 'POST', pathAndQuery: '/submit', csrfBind: true, ...ask }),
  }
}

const cookie = (name: string, value: string) => (res: ServerResponse) => {
  res.setHeader('Set-Cookie', `${name}=${value}; Path=/`)
  return 'ok'
}
const html = (text: string) => (res: ServerResponse) => {
  res.setHeader('Content-Type', 'text/html')
  return text
}
const headerToken = (req: IncomingMessage) =>
  req.headers['x-xsrf-token'] ?? req.headers['x-csrf-token']

test('an XSRF-TOKEN cookie is sent back as cookie and as header', async t => {
  const token = 'xsrf-cookie-token-918273'
  const app = await target(
    t,
    cookie('XSRF-TOKEN', token),
    req => headerToken(req) === token && String(req.headers.cookie).includes(`XSRF-TOKEN=${token}`),
  )
  await app.read()
  assert.equal((await app.write(JSON_WRITE)).status, 200)
  assert.equal((await app.write({ ...JSON_WRITE, csrfBind: false })).status, 403, 'only when asked')
})

test('the token of a csrf-token meta tag is sent as header', async t => {
  const token = 'meta-csrf-val-abc123'
  const page = html(`<html><head><meta name="csrf-token" content="${token}"></head></html>`)
  const app = await target(t, page, req => headerToken(req) === token)
  await app.read()
  assert.equal((await app.write(JSON_WRITE)).status, 200)
})

for (const field of ['csrfmiddlewaretoken', '_csrf'])
  test(`the token of a hidden ${field} field is sent as that field of the form`, async t => {
    const token = 'hidden-form-csrf-654321'
    const page = html(
      `<form method="POST"><input type="hidden" name="${field}" value="${token}"></form>`,
    )
    const app = await target(t, page, (_req, body) => body.includes(`${field}=${token}`))
    await app.read()
    assert.equal((await app.write(FORM_WRITE)).status, 200)
    assert.match(app.requests.at(-1)!.body, /^user=alice/, 'the fields of the caller stay')
  })

test('names the caller gives decide which cookie is read and which header is set', async t => {
  const token = 'custom-csrf-xyz-555'
  const app = await target(
    t,
    cookie('MY_ANTI_CSRF', token),
    req => req.headers['x-custom-csrf'] === token,
  )
  await app.read()
  const csrfBind = {
    headerName: 'X-Custom-Csrf',
    cookieName: 'MY_ANTI_CSRF',
    fieldName: 'custom_csrf',
  }
  assert.equal((await app.write({ ...JSON_WRITE, csrfBind })).status, 200)
})

test('a session that never saw a token sends the write without one', async t => {
  const app = await target(
    t,
    () => 'ok',
    () => true,
  )
  assert.equal((await app.write(JSON_WRITE)).status, 200)
  assert.equal(app.requests[0]?.headers['x-csrf-token'], undefined)
  assert.equal(app.requests[0]?.headers['x-xsrf-token'], undefined)
})

test('after reads of two pages the newer of two rotated tokens is sent', async t => {
  let reads = 0
  const app = await target(
    t,
    res => cookie('XSRF-TOKEN', `rot_${(reads += 1)}`)(res),
    req => headerToken(req) === 'rot_2',
  )
  await app.read('/t1')
  await app.read('/t2')
  assert.equal((await app.write(JSON_WRITE)).status, 200)
})
