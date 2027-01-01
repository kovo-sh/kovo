/**
 * JSON login persona over real loopback HTTP: the login body holds only what the operator and the CSRF pre-fetch gave,
 * and a refresh is sent once, in the declared grant format, with rotated `Set-Cookie` records merged into custody and a
 * throttled answer reported as the typed rate-limit error.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingHttpHeaders } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import type { TestContext } from 'node:test'
import { personaLoginConfigSchema } from '../src/domain/persona.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import { createProjectPersona, resolveRunPersonas } from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { SignInFailed, succeeded } from './helpers/sign-in-result.ts'

const EMAIL = 'member@app-a.example'
const PASSWORD = 'fixture-password-7c1e'

interface Seen {
  readonly method: string
  readonly path: string
  readonly headers: IncomingHttpHeaders
  readonly body: string
}

interface Answer {
  readonly status?: number
  readonly headers?: Record<string, string | string[]>
  readonly body?: string
}

type Routes = Record<string, (seen: Seen) => Answer>

let dir = ''
let storage: Store
let env: Disposable

before(() => {
  env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  dir = mkdtempSync(join(tmpdir(), 'kovo-auth-rfc6749-'))
  storage = new Store(dir)
})

after(() => {
  storage.close()
  rmSync(dir, { recursive: true, force: true })
  env[Symbol.dispose]()
})

const json = (value: unknown, rest: Answer = {}): Answer => ({
  ...rest,
  headers: { 'content-type': 'application/json', ...rest.headers },
  body: JSON.stringify(value),
})

async function signIn(t: TestContext, routes: Routes, config: Record<string, unknown>) {
  const seen: Seen[] = []
  const server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (chunk: Buffer) => chunks.push(chunk))
    req.on('end', () => {
      const entry: Seen = {
        method: req.method ?? '',
        path: req.url ?? '',
        headers: req.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      }
      seen.push(entry)
      const answer = routes[`${entry.method} ${entry.path}`]?.(entry) ?? { status: 404 }
      res.writeHead(answer.status ?? 200, answer.headers).end(answer.body)
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'app-a',
    environment: 'local-lab',
    seeds: [origin],
  })
  const { csrf, ...rest } = config
  const { id, handle } = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'member',
    roleLabel: 'Member',
    authKind: 'login',
    originAllowlist: [origin],
    secret: PASSWORD,
    canaryMarkers: [],
    loginConfig: personaLoginConfigSchema.parse({
      adapter: 'json',
      email: EMAIL,
      loginUrl: `${origin}/login`,
      refreshUrl: `${origin}/auth/refresh`,
      ...(csrf ? { csrfPrefetchUrl: `${origin}/csrf` } : {}),
      ...rest,
    }),
  })
  const manager = new PersonaAuthManager({ timeoutMs: 2_000 })
  t.after(() => manager.stopAll())
  const result = succeeded(await manager.authenticatePersona(storage, projectId, id, t.signal))
  const session = () => resolveRunPersonas(storage, projectId, [id]).get(handle)?.session
  const cookies = () =>
    Object.fromEntries((session()?.bundle?.cookies ?? []).map(c => [c.name, c.value]))
  const requests = (path: string) => seen.filter(entry => entry.path === path)
  return { result, session, cookies, requests }
}

const tokenLogin = (): Answer =>
  json(
    { access_token: 'access-token-1-3f9a', refresh_token: 'refresh+token/1=3f9a' },
    {
      headers: { 'set-cookie': ['sid=session-cookie-1; Path=/; HttpOnly', 'old=stale-1; Path=/'] },
    },
  )

/** A strict-schema login: any body key it does not declare is a 422. */
const strictLogin =
  (allowed: Record<string, unknown>) =>
  ({ body }: Seen): Answer => {
    const want = { email: EMAIL, password: PASSWORD, ...allowed }
    const sorted = (value: object) => JSON.stringify(Object.entries(value).sort())
    return sorted(JSON.parse(body) as object) === sorted(want)
      ? tokenLogin()
      : json({ error: 'unrecognized_keys' }, { status: 422 })
  }

test('a strict-schema login accepts the CSRF field and no key Kovo made up', async t => {
  const { result } = await signIn(
    t,
    {
      'GET /csrf': () => json({ csrfToken: 'csrf-1' }),
      'POST /login': strictLogin({ csrfToken: 'csrf-1' }),
    },
    { csrf: true, tokenJsonPath: 'access_token' },
  )
  assert.equal(result.headerType, 'bearer')
})

test('a boolean login field the operator declared reaches the wire as a boolean', async t => {
  const { result } = await signIn(
    t,
    { 'POST /login': strictLogin({ json: true, realm: 'staff' }) },
    { tokenJsonPath: 'access_token', extraBodyFields: { json: true, realm: 'staff' } },
  )
  assert.equal(result.headerType, 'bearer')
})

test('a CSRF token past the first 100,000 characters of the pre-fetched page is read', async t => {
  const page = `<html><!--${'x'.repeat(150_000)}--><meta name="csrf-token" content="late-token"></html>`
  const { requests } = await signIn(
    t,
    {
      'GET /csrf': () => ({ headers: { 'content-type': 'text/html' }, body: page }),
      'POST /login': tokenLogin,
    },
    { csrf: true, tokenJsonPath: 'access_token' },
  )
  assert.equal(requests('/login')[0]?.headers['x-csrf-token'], 'late-token')
})

test('rfc6749_form sends the RFC 6749 form grant and merges the rotated cookies', async t => {
  const { result, session, cookies, requests } = await signIn(
    t,
    {
      'POST /login': tokenLogin,
      'POST /auth/refresh': () =>
        json(
          { access_token: 'access-token-2-b21c', refresh_token: 'refresh-token-2-b21c' },
          {
            headers: {
              'set-cookie': [
                'sid=session-cookie-2; Path=/; HttpOnly',
                'old=; Path=/; Max-Age=0',
                'region=eu; Path=/',
              ],
            },
          },
        ),
    },
    {
      tokenJsonPath: 'access_token',
      refreshGrantKind: 'rfc6749_form',
      extraBodyFields: { client_id: 'spa', grant_type: 'password' },
    },
  )
  assert.deepEqual(cookies(), { sid: 'session-cookie-1', old: 'stale-1' })
  succeeded(await result.refresh!(t.signal))
  succeeded(await result.refresh!(t.signal))

  const sent = requests('/auth/refresh')
  assert.equal(sent[0]?.headers['content-type'], 'application/x-www-form-urlencoded')
  assert.deepEqual(
    sent.map(({ body }) => [...new URLSearchParams(body)]),
    ['refresh+token/1=3f9a', 'refresh-token-2-b21c'].map(token => [
      ['grant_type', 'refresh_token'],
      ['refresh_token', token],
      ['client_id', 'spa'],
    ]),
  )
  assert.equal(session()?.value, 'access-token-2-b21c')
  assert.equal(session()?.bundle?.headers?.Authorization, 'Bearer access-token-2-b21c')
  assert.deepEqual(cookies(), { sid: 'session-cookie-2', region: 'eu' })
})

test('a refused refresh grant is sent once and never retried in another format', async t => {
  for (const refreshGrantKind of ['rfc6749_form', 'json_body', undefined] as const) {
    const { result, session, requests } = await signIn(
      t,
      {
        'POST /login': tokenLogin,
        'POST /auth/refresh': () => json({ error: 'invalid_grant' }, { status: 400 }),
      },
      { tokenJsonPath: 'access_token', ...(refreshGrantKind ? { refreshGrantKind } : {}) },
    )
    await assert.rejects(result.refresh!(t.signal).then(succeeded), /JSON refresh failed \(400\)/)
    assert.equal(requests('/auth/refresh').length, 1)
    assert.equal(session()?.value, 'access-token-1-3f9a')
  }
})

/** Signs in with cookies alone; the refresh cookie rides only under `/auth`. */
const cookieLogin = (): Answer =>
  json(
    { ok: true },
    {
      headers: {
        'set-cookie': [
          'sid=session-cookie-1; Path=/; HttpOnly',
          'renew=renew-cookie-1; Path=/auth; HttpOnly',
          'elsewhere=other-path-1; Path=/admin; HttpOnly',
        ],
      },
    },
  )

/** `/` answers the signed-in account with its own page. */
const cookieHome = ({ headers }: Seen): Answer =>
  headers.cookie?.includes('sid=') ? json({ me: 'member' }) : json({}, { status: 401 })

test('cookie_only renews a cookie session from its path-scoped cookies with no body', async t => {
  const { result, session, cookies, requests } = await signIn(
    t,
    {
      'GET /': cookieHome,
      'POST /login': cookieLogin,
      'POST /auth/refresh': ({ headers }) => {
        const next = headers.cookie?.includes('renew=renew-cookie-1') ? 2 : 3
        return {
          status: 204,
          headers: {
            'set-cookie': [
              `sid=session-cookie-${next}; Path=/; HttpOnly`,
              `renew=renew-cookie-${next}; Path=/auth; HttpOnly`,
            ],
          },
        }
      },
    },
    { refreshGrantKind: 'cookie_only', refreshIntervalSec: 600 },
  )
  assert.equal(result.headerType, 'cookie')
  assert.equal(result.refreshIntervalSec, 600)
  succeeded(await result.refresh!(t.signal))
  succeeded(await result.refresh!(t.signal))

  const sent = requests('/auth/refresh')
  const sentCookies = sent.map(({ headers }) => (headers.cookie ?? '').split('; ').sort())
  assert.deepEqual(sentCookies, [
    ['renew=renew-cookie-1', 'sid=session-cookie-1'],
    ['renew=renew-cookie-2', 'sid=session-cookie-2'],
  ])
  assert.deepEqual(
    sent.map(({ body }) => body),
    ['', ''],
  )
  assert.equal(session()?.headerType, 'cookie')
  assert.deepEqual(cookies(), {
    sid: 'session-cookie-3',
    renew: 'renew-cookie-3',
    elsewhere: 'other-path-1',
  })
})

test('cookie_only fails closed when the answer rotates no cookie', async t => {
  const { result, cookies } = await signIn(
    t,
    {
      'GET /': cookieHome,
      'POST /login': cookieLogin,
      'POST /auth/refresh': () => json({ ok: true }),
    },
    { refreshGrantKind: 'cookie_only' },
  )
  const held = cookies()
  await assert.rejects(result.refresh!(t.signal).then(succeeded), /set no session cookie/)
  assert.deepEqual(cookies(), held)
})

test('a cookie session without a declared cookie grant has no refresh of its own', async t => {
  const { result } = await signIn(t, { 'GET /': cookieHome, 'POST /login': cookieLogin }, {})
  assert.equal(result.refresh, undefined)
})

test('a throttled refresh is the typed rate-limit error, with the wait asked for', async t => {
  const { result, requests } = await signIn(
    t,
    {
      'POST /login': tokenLogin,
      'POST /auth/refresh': () => ({ status: 429, headers: { 'retry-after': '30' } }),
    },
    { tokenJsonPath: 'access_token', refreshGrantKind: 'rfc6749_form' },
  )
  await assert.rejects(result.refresh!(t.signal).then(succeeded), (err: unknown) => {
    assert.ok(err instanceof SignInFailed)
    assert.equal(err.kind, 'rate_limited')
    assert.equal(err.retryAfterSec, 30)
    return true
  })
  assert.equal(requests('/auth/refresh').length, 1)
  assert.equal(requests('/login').length, 1, 'the refresh itself never posts the password')
})

test('clean twin: Retry-After on an accepted refresh does not discard the rotated session', async t => {
  const { result, session } = await signIn(
    t,
    {
      'POST /login': tokenLogin,
      'POST /auth/refresh': () =>
        json({ access_token: 'access-token-2-b21c' }, { headers: { 'retry-after': '30' } }),
    },
    { tokenJsonPath: 'access_token' },
  )
  succeeded(await result.refresh!(t.signal))
  assert.equal(session()?.value, 'access-token-2-b21c')
})

test('a redirected refresh fails closed and its target never sees the grant', async t => {
  const { result, requests } = await signIn(
    t,
    {
      'POST /login': tokenLogin,
      'POST /auth/refresh': () => ({ status: 307, headers: { location: '/elsewhere' } }),
    },
    { tokenJsonPath: 'access_token', refreshGrantKind: 'rfc6749_form' },
  )
  await assert.rejects(
    result.refresh!(t.signal).then(succeeded),
    (err: unknown) => err instanceof PersonaAuthError && /unexpected 307/.test(err.message),
  )
  assert.equal(requests('/elsewhere').length, 0)
})

test('a refresh grant kind is one of the declared formats and needs a refresh URL', () => {
  const base = { adapter: 'json', email: EMAIL }
  const refreshUrl = 'https://app-a.example/auth/refresh'
  const accepts = (config: object) =>
    personaLoginConfigSchema.safeParse({ ...base, ...config }).success
  assert.equal(accepts({ refreshUrl, refreshGrantKind: 'cookie_only' }), true)
  assert.equal(accepts({ refreshUrl, refreshGrantKind: 'auto' }), false)
  assert.equal(accepts({ refreshGrantKind: 'cookie_only' }), false)
  assert.equal(accepts({ extraBodyFields: { remember: 1 } }), false)
})
