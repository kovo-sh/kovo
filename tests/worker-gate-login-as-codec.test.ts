/**
 * `user.loginAs` external-flow requests over real loopback wire, through the production prove host and its script realm:
 *  - `json` / `form` / `query` are encoded by the codec `user.fetch` uses, and the vault password reaches the wire alone;
 *  - a request key the host does not know refuses with nothing sent;
 *  - a refused sign-in never registers a user, whatever cookie the refusal sets;
 *  - a `307` / `308` resends method and body, and never carries a password to an origin its persona has no login on.
 * Hermetic, `$0`, <5s.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { parseAuthHandshakeSpec } from '../src/server/verify/coding-prove/prove-auth-handshake-spec.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

/** Holds characters that a form and a JSON string must each escape. */
const PASSWORD = 'vault&pw="0f3a+9c%1e'
const EMAIL = 'alice@login-codec.example'
const SID = 'session-cookie-value-4b7e21'
const CSRF = 'csrf-cookie-value-90ad33'
const SIGNED_IN = 'coding_prove.auth_handshake.signed_in'

interface Seen {
  readonly method: string
  readonly url: string
  readonly type: string | undefined
  readonly body: string
}

async function startApp(t: TestContext, foreign = '') {
  const seen: Seen[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8')
      const url = req.url ?? '/'
      const type = req.headers['content-type']
      seen.push({ method: req.method ?? '', url, type, body })
      const send = (status: number, headers: Record<string, string> = {}): void => {
        res.writeHead(status, { 'content-type': 'application/json', ...headers }).end('{}')
      }
      const session = { 'set-cookie': `sid=${SID}; Path=/; HttpOnly` }
      const { pathname } = new URL(url, 'http://app')
      if (pathname === '/me') return send(req.headers.cookie?.includes(SID) ? 200 : 401)
      if (pathname === '/csrf') return send(200, { 'set-cookie': `csrf=${CSRF}; Path=/` })
      if (pathname === '/gone') return send(404, { 'set-cookie': `csrf=${CSRF}; Path=/` })
      if (pathname === '/moved-307') return send(307, { location: '/login' })
      if (pathname === '/moved-308') return send(308, { location: '/login' })
      if (pathname === '/moved-away') return send(307, { location: `${foreign}/login` })
      if (pathname === '/found') return send(302, { location: '/me', ...session })
      if (pathname === '/signup') return send(409)
      if (pathname !== '/login' || req.method !== 'POST') return send(404)
      const fields: Record<string, unknown> =
        type === 'application/json'
          ? (JSON.parse(body) as Record<string, unknown>)
          : type === 'application/x-www-form-urlencoded'
            ? Object.fromEntries(new URLSearchParams(body))
            : {}
      return fields['email'] === EMAIL && fields['password'] === PASSWORD
        ? send(200, session)
        : send(401, { 'set-cookie': `csrf=${CSRF}; Path=/` })
    })
  })
  return { origin, seen }
}

async function harness(t: TestContext) {
  const idp = await startApp(t)
  const app = await startApp(t, idp.origin)
  const counters: string[] = []
  const jars = new Map<string, Map<string, string>>()
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `login-codec-${randomUUID()}`,
    targetOrigin: app.origin,
    allowedOrigins: [app.origin, idp.origin],
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    credentialVault: {
      kind: 'bound',
      loginPersona: async () => ({ kind: 'mint_fault', fault: 'unused' }),
      personaLoginUniverse: () => 'canonical_only',
      personaLoginOrigins: () => new Set([app.origin]),
      vaultSecret: (_persona, slot) =>
        slot === 'password' ? PASSWORD : slot === 'email' ? EMAIL : null,
      stepUpFactorCode: () => null,
    },
    onCounter: name => counters.push(name),
    send: async (_persona: string, req: RuntimeHttpRequest, signal: AbortSignal) => {
      const key = `${req.session ?? 'run'}\0${new URL(req.url).origin}`
      const jar = jars.get(key) ?? new Map<string, string>()
      jars.set(key, jar)
      const cookie = [...jar].map(([n, v]) => `${n}=${v}`).join('; ')
      const res = await fetch(req.url, {
        ...(req.method === undefined ? {} : { method: req.method }),
        headers: { ...(req.headers ?? {}), ...(cookie === '' ? {} : { cookie }) },
        ...(req.body === undefined ? {} : { body: req.body }),
        redirect: 'manual',
        signal,
      })
      for (const line of res.headers.getSetCookie()) {
        const [name = '', value = ''] = (line.split(';')[0] ?? '').split('=')
        jar.set(name, value)
      }
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers.entries()),
        body: await res.text(),
      }
    },
    endSession: () => {},
  })
  /** Signs in with `steps` (script source) and reports the new user, or how `loginAs` refused. */
  const signIn = async (steps: string) => {
    const out = await host.runExploreScript({
      script: `
        const { anon, owner } = kovo.users
        const email = owner.secret('email'), password = owner.secret('password')
        const cookie = { kind: 'set_cookie' }
        return await anon.loginAs({ label: 'x', steps: [${steps}] }).then(
          async u => ({ user: [u.authenticated, (await u.fetch('/me')).status] }),
          e => ({ code: e.code, status: e.status, message: String(e.message) }))`,
    })
    const text = JSON.stringify(out)
    assert.equal(out.ok, true, text)
    for (const secret of [PASSWORD, SID, CSRF])
      assert.ok(!text.includes(JSON.stringify(secret).slice(1, -1)), 'custody stays on the host')
    return out.returnValue as Record<string, unknown>
  }
  return { app, idp, counters, signIn }
}

const step = (request: string, capture = ', capture: cookie') =>
  `{ request: { method: 'POST', ${request} }${capture} }`
const GOOD = "url: '/login', json: { email, password }"
const BAD = "url: '/login', json: { email, password: 'wrong' }"

describe('loginAs steps use the user.fetch request codec', () => {
  for (const [name, carrier, type] of [
    ['json', 'json: { email, password }', 'application/json'],
    ['form', 'form: { email, password }', 'application/x-www-form-urlencoded'],
    [
      'a URLSearchParams form',
      'form: new URLSearchParams({ email, password })',
      'application/x-www-form-urlencoded',
    ],
  ] as const)
    it(`${name} sends its body and Content-Type, the vault values in its own escaping`, async t => {
      const h = await harness(t)
      const out = await h.signIn(step(`url: '/login', query: { next: '/a b' }, ${carrier}`))
      assert.deepEqual(out, { user: [true, 200] })
      const sent = h.app.seen[0]!
      assert.deepEqual([sent.method, sent.url, sent.type], ['POST', '/login?next=%2Fa+b', type])
      assert.ok(h.counters.includes(SIGNED_IN))
    })

  it('a Content-Type the script sets wins, from a Headers object too', async t => {
    const h = await harness(t)
    const type = 'application/vnd.app+json'
    await h.signIn(step(`${GOOD}, headers: new Headers({ 'content-type': '${type}' })`))
    assert.equal(h.app.seen[0]!.type, type)
  })

  for (const [name, request, problem] of [
    // Past the script type check, as a value built at run time is.
    [
      'an unknown key',
      `url: '/login', ...JSON.parse('{"data":{}}')`,
      /unknown step\.request key\(s\): data/,
    ],
    ['two body carriers', `${GOOD}, form: { email }`, /only one body carrier/],
    ['a FormData body', "url: '/login', body: new FormData()", /FormData|multipart/],
    ['a secret in the query', "url: '/login', query: { password }", /secret_in_url/],
  ] as const)
    it(`${name} refuses with nothing sent`, async t => {
      const h = await harness(t)
      // A good first step would be sent, were the flow not read whole before its first hop.
      const first = name === 'a secret in the query' ? '' : `${step(GOOD)}, `
      const out = await h.signIn(first + step(request))
      assert.match(String(out['message']), problem)
      assert.deepEqual([h.app.seen.length, h.counters.includes(SIGNED_IN)], [0, false])
    })

  it('an unknown key is a typed misuse', () => {
    const request = { method: 'POST', url: '/login', data: {} }
    assert.throws(
      () => parseAuthHandshakeSpec({ mode: 'external_flow', label: 'x', steps: [{ request }] }),
      ProveSandboxApiMisuseError,
    )
  })
})

describe('a refused sign-in registers nobody', () => {
  const csrf = "{ request: { method: 'GET', url: '/csrf' } }"
  for (const [name, steps] of [
    ['a 401 that sets a cookie', step(BAD)],
    ['the same without a declared capture', step(BAD, '')],
    ['a CSRF cookie fetched before the 401', `${csrf}, ${step(BAD, '')}`],
    ['a page that sets a cookie after the 401', `${step(BAD, '')}, ${csrf}`],
    ['a 401 behind a 307', step(BAD.replace('/login', '/moved-307'))],
  ] as const)
    it(name, async t => {
      const h = await harness(t)
      const out = await h.signIn(steps)
      assert.deepEqual([out['code'], out['status']], ['login_rejected', 401])
      assert.ok(!h.counters.includes(SIGNED_IN))
    })

  it('a cookie only an error page set is no session', async t => {
    const h = await harness(t)
    const out = await h.signIn("{ request: { method: 'GET', url: '/gone' } }")
    assert.equal(out['code'], 'no_session_established')
  })

  it('a refused sign-up before a sign-in that succeeds still signs in', async t => {
    const h = await harness(t)
    const signUp = step("url: '/signup', json: { email, password }", '')
    assert.deepEqual(await h.signIn(`${signUp}, ${step(GOOD)}`), { user: [true, 200] })
  })
})

describe('redirects', () => {
  it('a 302 is followed as a bare GET and its cookie is captured', async t => {
    const h = await harness(t)
    const out = await h.signIn(step(GOOD.replace('/login', '/found')))
    assert.deepEqual(out, { user: [true, 200] })
    const next = h.app.seen[1]!
    assert.deepEqual([next.method, next.url, next.type, next.body], ['GET', '/me', undefined, ''])
  })

  for (const status of [307, 308])
    it(`a ${status} resends method, Content-Type and body`, async t => {
      const h = await harness(t)
      const out = await h.signIn(step(GOOD.replace('/login', `/moved-${status}`)))
      assert.deepEqual(out, { user: [true, 200] })
      const [first, resent] = h.app.seen
      assert.deepEqual(resent, { ...first!, url: '/login' })
      assert.equal(resent!.method, 'POST')
    })

  it('a 307 to an origin the persona has no login on never gets the password', async t => {
    const h = await harness(t)
    const out = await h.signIn(step(GOOD.replace('/login', '/moved-away')))
    assert.equal(out['code'], 'secret_foreign_origin')
    assert.deepEqual([h.app.seen.length, h.idp.seen.length], [1, 0])
  })
})
