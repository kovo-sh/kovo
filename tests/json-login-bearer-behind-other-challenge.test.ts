/**
 * An API that takes `Authorization: Bearer` behind a `401` whose challenge names another scheme only (a gateway's
 * `Negotiate`, a browser-popup-avoiding `xBasic`). The named scheme is tried first and `Bearer` after it.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { assembleJsonLoginSession } from '../src/server/boundary/auth/persona-auth-json-bundle.ts'
import type { JsonLoginSessionInputs } from '../src/server/boundary/auth/persona-auth-json-bundle.ts'
import { fetchProbe } from './helpers/cookie-login-probe.ts'

const TOKEN = 'q7Hk2mZp9XwL4vRt8NcY3bFs'

interface App {
  readonly challenge: string
  /** Answer status to one `Authorization` value (`undefined` = none sent). */
  readonly answer: (authorization: string | undefined) => number
  readonly setCookie?: string
  readonly tokenCarrier?: JsonLoginSessionInputs['tokenCarrier']
}

async function login(t: TestContext, app: App) {
  const sent: string[] = []
  const server = createServer((req, res) => {
    const { authorization } = req.headers
    if (authorization) sent.push(authorization)
    const status = app.answer(authorization)
    res.writeHead(status, {
      'content-type': 'application/json',
      connection: 'close',
      ...(status === 401 ? { 'www-authenticate': app.challenge } : {}),
    })
    res.end(JSON.stringify(status === 200 ? { me: 'member' } : { error: status }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const headers = new Headers(app.setCookie ? { 'set-cookie': app.setCookie } : {})
  const result = assembleJsonLoginSession(
    new Response(null, { status: 200, headers }),
    { access_token: TOKEN },
    {
      loginUrl: new URL('/login', origin),
      csrfCookies: [],
      tokenJsonPath: undefined,
      tokenCarrier: app.tokenCarrier,
      refreshToken: null,
      submittedSecrets: [],
      probe: fetchProbe(new URL('/me', origin)),
    },
  )
  return { result, sent }
}

const takes =
  (accepted: string) =>
  (authorization: string | undefined): number =>
    authorization === accepted ? 200 : 401

for (const challenge of ['xBasic realm="api"', 'Negotiate', 'Cookie realm="app"'])
  test(`TP: a bearer behind a lone "${challenge}" challenge is still found`, async t => {
    const { result } = await login(t, { challenge, answer: takes(`Bearer ${TOKEN}`) })
    const { session, carrier } = await result
    assert.equal(session.headerType, 'bearer')
    assert.equal(session.value, TOKEN)
    assert.deepEqual(carrier, { kind: 'authorization', scheme: 'Bearer' })
  })

test('TP: a gateway that fails on a made-up token of its own scheme does not hide the bearer', async t => {
  const { result } = await login(t, {
    challenge: 'Negotiate',
    answer: sent => (sent?.startsWith('Negotiate ') ? 500 : takes(`Bearer ${TOKEN}`)(sent)),
  })
  assert.equal((await result).session.value, TOKEN)
})

test('TP: a login cookie beside the bearer does not turn the login into a cookie session', async t => {
  const { result } = await login(t, {
    challenge: 'Negotiate',
    answer: takes(`Bearer ${TOKEN}`),
    setCookie: 'locale=en; Path=/',
  })
  const { session, tokenSource } = await result
  assert.equal(session.headerType, 'bearer')
  assert.deepEqual(tokenSource, { kind: 'json_path', path: 'access_token' })
})

test('control: a token the named scheme confirms is never sent as a bearer', async t => {
  const { result, sent } = await login(t, { challenge: 'Token', answer: takes(`Token ${TOKEN}`) })
  assert.deepEqual((await result).carrier, { kind: 'authorization', scheme: 'Token' })
  assert.ok(sent.length > 0 && sent.every(value => value.startsWith('Token ')))
})

test('control: a declared scheme is the only one tried', async t => {
  const { result, sent } = await login(t, {
    challenge: 'Negotiate',
    answer: takes(`Bearer ${TOKEN}`),
    tokenCarrier: { kind: 'authorization', scheme: 'Token' },
  })
  await assert.rejects(result, /none could be confirmed/)
  assert.ok(sent.length > 0 && sent.every(value => value.startsWith('Token ')))
})

test('clean twin: an API that takes any bearer confirms none', async t => {
  const { result } = await login(t, {
    challenge: 'xBasic',
    answer: sent => (sent?.startsWith('Bearer ') ? 200 : 401),
  })
  await assert.rejects(result, /none could be confirmed/)
})

test('clean twin: a trace id that signs in under neither scheme is refused', async t => {
  const { result, sent } = await login(t, { challenge: 'xBasic', answer: () => 401 })
  await assert.rejects(result, /none could be confirmed/)
  assert.ok(sent.includes(`xBasic ${TOKEN}`) && sent.includes(`Bearer ${TOKEN}`))
})
