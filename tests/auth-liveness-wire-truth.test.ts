/**
 * Wire-truth session liveness and refresh custody over real 127.0.0.1 servers.
 *
 * 1. An app answer that only talks about tokens (a `403 {"error":"invalid_token"}` invite denial, a vendor auth-status
 *    header, `407`, `423`) never signs the persona in again; its wire-attested twin (`401`, an RFC 6750 `invalid_token`
 *    challenge, a redirect to the login URL) does, exactly once.
 * 2. The unattended refresher sends a mutation to an approved IdP origin only on the exact captured minter tuple.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, request as httpRequest, type RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test, type TestContext } from 'node:test'
import type { ObservedCustodyManifest } from '../src/server/boundary/auth/observed-custody-manifest.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { refreshProxy } from './helpers/auth-origin-policy-helpers.ts'
import { withEnv } from './helpers/with-env.ts'

async function serve(t: TestContext, handler: RequestListener): Promise<string> {
  const server = createServer(handler)
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

class ObservedBroker extends RequestBroker {
  authFailures(): number {
    return this.personaSessionKeeper().stats().authFailures
  }
}

interface Answer {
  readonly status: number
  readonly headers?: Record<string, string>
  readonly body?: string
}

/** Send one persona `GET /invites/accept` to an app that gives a stale session `stale` and a fresh one `200`. */
async function acceptInvite(t: TestContext, stale: Answer) {
  const origin = await serve(t, (req, res) => {
    const answer =
      req.headers.authorization === 'Bearer fresh_token_abcdef123456' ? { status: 200 } : stale
    res.writeHead(answer.status, { 'content-type': 'application/json', ...answer.headers })
    res.end(answer.body ?? '{}')
  })
  const persona: ResolvedPersona = {
    ...{ id: 'p-member', handle: 'member', roleLabel: 'member', originAllowlist: [origin] },
    ...{ authKind: 'login', headerName: null, secret: 'pw', canaryMarkers: [] },
    loginConfig: { adapter: 'json', loginUrl: `${origin}/login` },
    session: { headerType: 'bearer', value: 'stale_token_abcdef123456', adapterUsed: 'json' },
  }
  let relogins = 0
  const broker = new ObservedBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    reauth: async () => {
      relogins += 1
      const value = 'fresh_token_abcdef123456'
      persona.session = { headerType: 'bearer', value, adapterUsed: 'json', updatedAt: Date.now() }
      return { kind: 'refreshed' }
    },
  })
  t.after(() => broker.closeTransport())
  const grant: Grant = {
    ...{ origin, tier: 2, allowLocalLab: true, maxRpsPerOrigin: 50 },
    ...{
      canRead: o => o === origin,
      audit: () => {},
      personas: new Map([[persona.handle, persona]]),
    },
  }
  const res = await broker.executeHttp(
    {
      ...{ origin, method: 'GET', pathAndQuery: '/invites/accept', persona: persona.handle },
      ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
      followRedirects: false,
    },
    grant,
    AbortSignal.timeout(5_000),
  )
  return { status: res.status, relogins, authFailures: broker.authFailures() }
}

test('app answers about tokens never re-login a live persona', async t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const codes = [
    'invalid_token',
    'session_expired',
    'token_expired',
    'jwt_expired',
    'token_revoked',
    'session_revoked',
  ]
  const decoys: Answer[] = [
    ...codes.map(error => ({ status: 403, body: JSON.stringify({ error }) })),
    { status: 200, headers: { 'x-clerk-auth-status': 'signed-out' } },
    { status: 407 },
    { status: 423 },
  ]
  for (const decoy of decoys)
    assert.deepEqual(
      await acceptInvite(t, decoy),
      { status: decoy.status, relogins: 0, authFailures: 0 },
      JSON.stringify(decoy),
    )
})

test('wire-attested expiry re-logs in once and retries', async t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const expiries: Answer[] = [
    { status: 401 },
    { status: 403, headers: { 'www-authenticate': 'Bearer error="invalid_token"' } },
    { status: 302, headers: { location: '/login' } },
  ]
  for (const expiry of expiries)
    assert.deepEqual(
      await acceptInvite(t, expiry),
      { status: 200, relogins: 1, authFailures: 1 },
      JSON.stringify(expiry),
    )
})

test('the custody manifest governs IdP mutations of the unattended refresher', async t => {
  const reached: string[] = []
  const record: RequestListener = (req, res) => {
    reached.push(`${req.method} ${req.url}`)
    res.end('ok')
  }
  const app = await serve(t, record)
  const idp = await serve(t, record)
  const captured: ObservedCustodyManifest = {
    ...{ v: 1, capturedAt: 1_000, loginEntryRoutes: [], sessionEndRoutes: [], truncated: false },
    refreshTuples: [{ origin: idp, method: 'POST', path: '/oauth/token' }],
  }
  const send = async (
    manifest: ObservedCustodyManifest | undefined,
    method: string,
    path: string,
  ) => {
    const proxy = await refreshProxy({
      ...{ targetUrl: new URL(app), allowLocalLab: true, allowedOrigins: [app], idpOrigins: [idp] },
      ...(manifest ? { custodyManifest: manifest } : {}),
    })
    try {
      const { host, port, authorizationHeader } = proxy
      const headers = { host: new URL(idp).host, 'proxy-authorization': authorizationHeader }
      const req = httpRequest({ host, port, method, path: `${idp}${path}`, headers })
      req.end()
      const [res] = await once(req, 'response')
      res.resume()
      return res.statusCode as number
    } finally {
      await proxy.close()
    }
  }
  assert.equal(await send(captured, 'POST', '/oauth/token'), 200, 'the captured minter')
  assert.equal(await send(captured, 'GET', '/authorize'), 200, 'IdP reads stay open')
  assert.equal(
    await send(captured, 'POST', '/oauth/revoke'),
    403,
    'an approved origin is no write grant',
  )
  assert.equal(await send(captured, 'POST', '/logout'), 403)
  assert.equal(
    await send(undefined, 'POST', '/oauth/token'),
    403,
    'nothing captured, nothing written',
  )
  assert.deepEqual(
    reached,
    ['POST /oauth/token', 'GET /authorize'],
    'a refused mutation never reaches the IdP',
  )
})
