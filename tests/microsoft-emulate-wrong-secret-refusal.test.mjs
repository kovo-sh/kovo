/**
 * Emulate compatibility probe: a wrong-client-secret token request counts as `refused` only when the token endpoint
 * actually answered on the wire (`refusedAtTokenEndpoint`, shared by the OAuth code-flow and the Microsoft
 * client_credentials probes). Failures before the endpoint answers (discovery, network, client-side checks) must not
 * be published as a refusal. Real 127.0.0.1 loopback server; no Docker.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import test from 'node:test'
import { refusedAtTokenEndpoint, wire } from '../scripts/emulate-compat/probe/lib.js'

/** @param {(req: import('node:http').IncomingMessage, res: import('node:http').ServerResponse) => void} handler */
async function withServer(handler, fn) {
  const server = createServer(handler)
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = /** @type {import('node:net').AddressInfo} */ (server.address())
  try {
    return await fn(`http://localhost:${port}`)
  } finally {
    server.closeAllConnections()
    await new Promise(resolve => server.close(resolve))
  }
}

test('an error thrown before any token request reaches the server is not a refusal', () => {
  const mark = wire.length
  const result = refusedAtTokenEndpoint('client_credentials', new TypeError('fetch failed'), mark)
  assert.equal(result.kind, 'differs')
  assert.match(result.detail, /failed before the token endpoint answered: TypeError: fetch failed/)
})

test('a token endpoint that answers 401 on the wire is a refusal', async () => {
  await withServer(
    (_req, res) => res.writeHead(401, { 'content-type': 'application/json' }).end('{}'),
    async base => {
      const mark = wire.length
      const r = await fetch(`${base}/tenant/oauth2/v2.0/token`, { method: 'POST', body: 'x=1' })
      await r.text()
      assert.deepEqual(refusedAtTokenEndpoint('cc', new Error('unparsable'), mark), {
        kind: 'works',
      })
    },
  )
})

test('a discovery GET or a sign-in redirect POST alone is not a token endpoint answer', async () => {
  await withServer(
    (req, res) =>
      req.method === 'GET'
        ? res.writeHead(500).end()
        : res.writeHead(302, { location: '/callback' }).end(),
    async base => {
      const mark = wire.length
      await (await fetch(`${base}/.well-known/openid-configuration`)).text()
      await (await fetch(`${base}/login`, { method: 'POST', redirect: 'manual' })).text()
      assert.equal(wire.length - mark, 2, 'both loopback answers were recorded on the wire')
      assert.equal(
        refusedAtTokenEndpoint('cc', new Error('discovery failed'), mark).kind,
        'differs',
      )
    },
  )
})

test('an OAuth error code from the token endpoint is a refusal', () => {
  const err = Object.assign(new Error('invalid_client'), { error: 'invalid_client' })
  assert.deepEqual(refusedAtTokenEndpoint('cc', err, wire.length), { kind: 'works' })
})
