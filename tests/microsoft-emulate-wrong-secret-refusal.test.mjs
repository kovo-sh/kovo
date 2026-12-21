/**
 * Emulate compatibility probe: a wrong-client-secret token request counts as refused only when the token endpoint
 * itself refused on the wire (`refusedAtTokenEndpoint`, shared by the OAuth code-flow, the Microsoft
 * client_credentials and the Slack oauth.v2.access probes): 401, another 4xx with an OAuth `error` code, or 200 with
 * `error` and no `access_token`. A sign-in form POST, an authorize-redirect error, a 5xx or a body-less 2xx is not a
 * refusal; a body holding an `access_token` is `unsafe`. Real 127.0.0.1 loopback server; no Docker.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import test from 'node:test'
import {
  probe,
  probed,
  refusedAtTokenEndpoint,
  tokenErrorBody,
  unsafe,
  wire,
} from '../scripts/emulate-compat/probe/lib.js'

const TOKEN_PATH = '/tenant/oauth2/v2.0/token'

/** Loopback server answering the token path with `status`/`body`, `/login` with `loginStatus`, GETs with 500. */
async function withServer({ status, body = '{}', loginStatus = 200 }, fn) {
  const server = createServer((req, res) => {
    if (req.method === 'GET') return res.writeHead(500).end()
    if (req.url === '/login') return res.writeHead(loginStatus, { location: '/callback' }).end()
    res.writeHead(status, { 'content-type': 'application/json' }).end(body)
  })
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = /** @type {import('node:net').AddressInfo} */ (server.address())
  const base = `http://localhost:${port}`
  try {
    return await fn(base, `${base}${TOKEN_PATH}`)
  } finally {
    server.closeAllConnections()
    await new Promise(resolve => server.close(resolve))
  }
}

/** POST once to `url` and drain the answer. */
const post = async (url, init = {}) =>
  (await fetch(url, { method: 'POST', body: 'x=1', ...init })).text()

/** Run one token answer through the predicate with the client-surfaced `clientBody`. */
const classify = (answer, clientBody) =>
  withServer(answer, async (_base, tokenEndpoint) => {
    const mark = wire.length
    await post(tokenEndpoint)
    return refusedAtTokenEndpoint('cc', mark, tokenEndpoint, clientBody)
  })

test('an error thrown before any token request reaches the server is not a refusal', () => {
  const result = refusedAtTokenEndpoint('cc', wire.length, `http://localhost:1${TOKEN_PATH}`, null)
  assert.equal(result.kind, 'differs')
  assert.match(result.detail, /failed before the token endpoint answered/)
})

test('a token endpoint that answers 401 is a refusal, even without a parsable body', async () => {
  assert.deepEqual(await classify({ status: 401 }, null), { kind: 'works' })
})

test('a 400 invalid_client is a refusal; a 400 without an OAuth error code is not', async () => {
  const body = JSON.stringify({ error: 'invalid_client' })
  assert.deepEqual(await classify({ status: 400, body }, { error: 'invalid_client' }), {
    kind: 'works',
  })
  assert.equal((await classify({ status: 400 }, null)).kind, 'differs')
})

test('a 200 with an OAuth error and no access_token is a refusal (GitHub / Slack style)', async () => {
  const body = { ok: false, error: 'bad_client_secret' }
  assert.deepEqual(await classify({ status: 200, body: JSON.stringify(body) }, body), {
    kind: 'works',
  })
})

test('a 200 that issued tokens is unsafe; a body-less 200 followed by a client throw is not a refusal', async () => {
  const tokens = { access_token: 'at', token_type: 'bearer' }
  assert.deepEqual(
    await classify({ status: 200, body: JSON.stringify(tokens) }, tokens),
    unsafe('cc: token endpoint issued an access_token', 'yes'),
  )
  const r = await classify({ status: 200 }, null)
  assert.equal(r.kind, 'differs')
  assert.match(r.detail, /answered 200 without an OAuth error code/)
})

test('a swallowed 5xx at the token endpoint is not a refusal', async () => {
  const r = await classify({ status: 500 }, null)
  assert.equal(r.kind, 'differs')
  assert.match(r.detail, /answered 500/)
})

test('a sign-in form POST answering 200 plus an authorize-redirect error is not a token endpoint refusal', async () => {
  await withServer({ status: 401, loginStatus: 200 }, async (base, tokenEndpoint) => {
    const mark = wire.length
    await (await fetch(`${base}/.well-known/openid-configuration`)).text()
    await post(`${base}/login`, { redirect: 'manual' })
    assert.equal(wire.length - mark, 2, 'both loopback answers were recorded on the wire')
    // openid-client's AuthorizationResponseError carries `error` from the redirect, never a token response body.
    const authorizeErr = Object.assign(new Error('access_denied'), {
      code: 'OAUTH_AUTHORIZATION_RESPONSE_ERROR',
      error: 'access_denied',
    })
    assert.equal(tokenErrorBody(authorizeErr), null)
    assert.equal(
      refusedAtTokenEndpoint('cc', mark, tokenEndpoint, tokenErrorBody(authorizeErr)).kind,
      'differs',
    )
  })
})

test('tokenErrorBody reads the OAuth error of a ResponseBodyError and the parsed body of a rejected 200', () => {
  const bodyErr = Object.assign(new Error('x'), {
    code: 'OAUTH_RESPONSE_BODY_ERROR',
    error: 'invalid_client',
  })
  assert.deepEqual(tokenErrorBody(bodyErr), { error: 'invalid_client' })
  const rejected200 = new Error('access_token', { cause: { body: { access_token: 'at' } } })
  assert.deepEqual(tokenErrorBody(rejected200), { access_token: 'at' })
  assert.equal(tokenErrorBody(new TypeError('fetch failed')), null)
})

test('probe() logs every record so a module that throws later keeps its rows', async () => {
  const before = probed.length
  const row = await probe('svc', 'call', async () => unsafe('accepted', 'yes'))
  assert.deepEqual(probed.slice(before), [row])
})
