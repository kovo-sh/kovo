/**
 * A JSON login whose JWT lists many small numeric ids, on a real loopback server with Node's own 16 KB header limit (431
 * above it). The app takes the token, so the login must confirm it: a 431 on a longer made-up token says nothing about it.
 */
import assert from 'node:assert/strict'
import { createHmac, randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { assembleJsonLoginSession } from '../src/server/boundary/auth/persona-auth-json-bundle.ts'

const HEADER_LIMIT = 16 * 1024

const base64Url = (value: unknown): string =>
  Buffer.from(JSON.stringify(value)).toString('base64url')

const signatureOf = (signed: string, key: Buffer): string =>
  createHmac('sha256', key).update(signed).digest('base64url')

function signedJwt(claims: Record<string, unknown>, key: Buffer): string {
  const signed = `${base64Url({ alg: 'HS256', typ: 'JWT' })}.${base64Url(claims)}`
  return `${signed}.${signatureOf(signed, key)}`
}

/** About 6 KB: a member of 1000 projects with ids of 3 or 4 digits. */
const memberToken = (key: Buffer): string =>
  signedJwt(
    {
      sub: '4821',
      exp: Math.floor(Date.now() / 1000) + 3_600,
      projects: Array.from({ length: 1_000 }, (_, index) => 500 + index * 3),
    },
    key,
  )

/** Signs in with `body` against an app that answers `/me` only for a bearer signed with `key`. */
async function login(t: TestContext, body: unknown, key: Buffer) {
  const server = createServer({ maxHeaderSize: HEADER_LIMIT }, (req, res) => {
    const bearer = req.headers.authorization?.replace('Bearer ', '') ?? ''
    const [header, payload, signature] = bearer.split('.')
    const valid = signature !== undefined && signature === signatureOf(`${header}.${payload}`, key)
    res.writeHead(valid ? 200 : 401, { 'content-type': 'application/json' })
    res.end(JSON.stringify(valid ? { user: 'member' } : { error: 'unauthorized' }))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const exchanges: Array<{ bearer: string | null; status: number }> = []
  const result = assembleJsonLoginSession(new Response(null, { status: 200 }), body, {
    loginUrl: new URL('/login', origin),
    csrfCookies: [],
    tokenJsonPath: undefined,
    tokenCarrier: undefined,
    refreshToken: null,
    submittedSecrets: [],
    probe: async credential => {
      const headers: Record<string, string> = credential ? { authorization: credential.value } : {}
      const res = await fetch(`${origin}/me`, { headers: { ...headers, connection: 'close' } })
      const bearer = credential?.value.replace('Bearer ', '') ?? null
      exchanges.push({ bearer, status: res.status })
      return {
        status: res.status,
        body: await res.text(),
        wwwAuthenticate: null,
        redirectTo: null,
      }
    },
  })
  const outcome = await result.then(
    ({ session }) => ({ bearer: session.value, error: null }),
    (error: unknown) => ({ bearer: null, error: String(error) }),
  )
  // The host's own record of the wire: which answers each kind of request got.
  const wire = exchanges.map(({ bearer, status }) => ({ length: bearer?.length ?? 0, status }))
  return { outcome, exchanges, wire }
}

test('a large JWT within the header limit is confirmed as the bearer of the login', async t => {
  const key = randomBytes(32)
  const token = memberToken(key)
  assert.ok(token.length < HEADER_LIMIT / 2, 'the real token is well within the limit')
  const { outcome, wire } = await login(t, { access_token: token }, key)
  const seen = `token of ${token.length}; wire ${JSON.stringify(wire)}`
  assert.equal(outcome.error, null, seen)
  assert.ok(outcome.bearer === token, seen)
})

test('clean twin: a large JWT the app refuses never becomes the bearer', async t => {
  const token = memberToken(randomBytes(32))
  const { outcome, exchanges } = await login(t, { access_token: token }, randomBytes(32))
  assert.equal(outcome.bearer, null)
  assert.match(outcome.error ?? '', /none could be confirmed/)
  assert.ok(exchanges.every(({ status }) => status !== 200))
})

test('clean twin: an opaque value longer than the header limit is skipped unsent', async t => {
  const image = randomBytes(HEADER_LIMIT).toString('base64url')
  const { outcome, exchanges } = await login(t, { image }, randomBytes(32))
  assert.equal(outcome.bearer, null)
  assert.match(outcome.error ?? '', /none could be confirmed/)
  assert.ok(exchanges.some(({ status }) => status === 431))
  assert.ok(exchanges.every(({ bearer }) => bearer !== image))
})
