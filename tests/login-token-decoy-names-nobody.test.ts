/**
 * An app that decodes its JWT without checking the signature, and looks the id up. The host's made-up token must name
 * nobody there: one that names another account is answered 200, and then the login's own working token is given up.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { assembleJsonLoginSession } from '../src/server/boundary/auth/persona-auth-json-bundle.ts'

const base64Url = (value: unknown): string =>
  Buffer.from(JSON.stringify(value)).toString('base64url')

const jwt = (claims: Record<string, unknown>): string =>
  [
    base64Url({ alg: 'HS256', typ: 'JWT' }),
    base64Url({ ...claims, exp: Math.floor(Date.now() / 1000) + 3_600 }),
    randomBytes(32).toString('base64url'),
  ].join('.')

type Claims = Record<string, unknown>

/** Signs in with `token` at an app that trusts any decodable JWT for which `known` holds. */
async function login(t: TestContext, token: string, known: (claims: Claims) => boolean) {
  const server = createServer((req, res) => {
    const payload = req.headers.authorization?.replace('Bearer ', '').split('.')[1]
    const claims = payload
      ? (JSON.parse(Buffer.from(payload, 'base64url').toString()) as Claims)
      : null
    const ok = claims !== null && known(claims)
    res.writeHead(ok ? 200 : 401, { 'content-type': 'application/json' })
    res.end(JSON.stringify(ok ? { user: claims.sub ?? claims.id } : { error: 'unauthorized' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  /** The accounts that were answered as signed in, other than the persona's own. */
  const others: string[] = []
  const outcome = await assembleJsonLoginSession(
    new Response(null, { status: 200 }),
    { access_token: token },
    {
      loginUrl: new URL('/login', origin),
      csrfCookies: [],
      tokenJsonPath: undefined,
      tokenCarrier: undefined,
      refreshToken: null,
      submittedSecrets: [],
      probe: async credential => {
        const headers: Record<string, string> = credential
          ? { authorization: credential.value }
          : {}
        const res = await fetch(`${origin}/me`, { headers: { ...headers, connection: 'close' } })
        const body = await res.text()
        if (res.status === 200 && credential?.value !== `Bearer ${token}`) others.push(body)
        return { status: res.status, body, wwwAuthenticate: null, redirectTo: null }
      },
    },
  ).then(
    ({ session }) => ({ bearer: session.value, error: null }),
    (error: unknown) => ({ bearer: null, error: String(error) }),
  )
  return { outcome, others }
}

/** 100 accounts with the ids 0 to 99, as a seeded lab has them. */
const seeded = (id: unknown): boolean => Number(id) >= 0 && Number(id) < 100

const PEOPLE: readonly (readonly [string, Claims, (claims: Claims) => boolean])[] = [
  ['a numeric id of one digit', { id: 3, role: 'user' }, ({ id }) => seeded(id)],
  ['a numeric id of two digits', { id: 42 }, ({ id }) => seeded(id)],
  ['a text id of two digits', { sub: '42' }, ({ sub }) => seeded(sub)],
  [
    'a nested id',
    { data: { id: 7, email: 'ana@shop.test' } },
    ({ data }) => seeded((data as Claims).id),
  ],
]

for (const [name, claims, known] of PEOPLE)
  test(`TP: ${name}, signature not checked: the login's token is its bearer`, async t => {
    const token = jwt(claims)
    const { outcome, others } = await login(t, token, known)
    assert.equal(outcome.error, null, `made-up tokens were answered as ${JSON.stringify(others)}`)
    assert.ok(outcome.bearer === token)
    assert.deepEqual(others, [], 'no made-up token names an account')
  })

test('control: a UUID id, signature not checked: the login’s token is its bearer', async t => {
  const sub = '8c5f7a52-41f0-4c0e-9d3a-6f1b2c3d4e5f'
  const token = jwt({ sub })
  const { outcome } = await login(t, token, claims => claims.sub === sub)
  assert.ok(outcome.bearer === token, String(outcome.error))
})

test('clean twin: an app that takes every decodable JWT confirms no bearer', async t => {
  const { outcome } = await login(t, jwt({ id: 3 }), () => true)
  assert.equal(outcome.bearer, null)
  assert.match(outcome.error ?? '', /AUTH_FAILED|confirmed/)
})
