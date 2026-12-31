/**
 * What proves a sign-in, and what a refresh keeps: a JSON login's cookie counts only when the app tells it apart from an
 * anonymous visitor; a sibling origin's bearer never stands in for the target's; a context-wide IndexedDB read failure
 * keeps every origin's stored databases.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import type { Briefing } from '../benchmarks/realistic-bench/lib/types.ts'
import { probeVerifyPath } from '../scripts/benchmark-realistic-cell-support.ts'
import { mergeRefreshObservedHeaders } from '../src/server/boundary/auth/auth-wire-observer.ts'
import {
  carryUnreadPlanes,
  readContextStorageState,
} from '../src/server/boundary/auth/context-storage-state.ts'
import { assembleJsonLoginSession } from '../src/server/boundary/auth/persona-auth-json-bundle.ts'
import type { JsonLoginReplayProbe } from '../src/server/boundary/auth/persona-auth-json-bundle.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import type { PlaywrightStorageState } from '../src/server/boundary/custody/vault-types.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { observedOnRefresh } from './helpers/refresh-observed-headers.ts'

const APP = requireCanonicalOrigin('https://app.app-a.example')
const API = requireCanonicalOrigin('https://api.app-a.example')
const IDP = requireCanonicalOrigin('https://login.app-a.example')

describe('a JSON login that only sets a cookie', () => {
  type Answer = { status: number; body: string }
  const login = (probe: JsonLoginReplayProbe | null) =>
    assembleJsonLoginSession(
      new Response(null, { status: 200, headers: { 'set-cookie': 'c=value-5d21; Path=/' } }),
      { success: false, error: 'unknown account' },
      {
        loginUrl: new URL(`${APP}/api/login`),
        csrfCookies: [],
        tokenJsonPath: undefined,
        tokenCarrier: undefined,
        refreshToken: null,
        submittedSecrets: [],
        probe,
      },
    )
  const answering =
    (anonymous: Answer | null, signedIn: Answer | null): JsonLoginReplayProbe =>
    async (_credential, cookies) => {
      const answer = cookies ? signedIn : anonymous
      return answer && { ...answer, wwwAuthenticate: null, redirectTo: null }
    }
  const refusedAs = (reason: string) => (err: unknown) =>
    err instanceof PersonaAuthError &&
    err.code === 'AUTH_FAILED' &&
    err.message.includes(`(${reason})`) &&
    err.message.includes('Set verifyPath')

  const ok = (body: string): Answer => ({ status: 200, body })
  for (const [name, probe, reason] of [
    ['the shared shell', answering(ok('<p>shell</p>'), ok('<p>shell</p>')), 'same_as_anonymous'],
    [
      'a shell that differs only in its nonce',
      answering(ok('<script nonce="a1">x</script>'), ok('<script nonce="b2">x</script>')),
      'same_as_anonymous',
    ],
    [
      'a refusal of both',
      answering({ status: 401, body: '' }, { status: 401, body: '' }),
      'same_as_anonymous',
    ],
    ['no probe', null, 'probe_unavailable'],
    ['no answer', answering(ok('a'), null), 'probe_error'],
    [
      'an error answer to the cookie',
      answering(ok('a'), { status: 500, body: 'b' }),
      'probe_error',
    ],
    ['a throttled baseline', answering({ status: 429, body: '' }, ok('a')), 'probe_error'],
  ] as const)
    it(`is refused on ${name}`, async () => {
      await assert.rejects(login(probe), refusedAs(reason))
    })

  for (const [name, anonymous] of [
    ['refuses', { status: 401, body: '' }],
    ['redirects', { status: 302, body: '' }],
    ['answers with its public page to', ok('{"me":null}')],
  ] as const)
    it(`is a session where the app ${name} an anonymous visitor`, async () => {
      const { session, tokenSource } = await login(answering(anonymous, ok('{"me":"member"}')))
      assert.equal(session.headerType, 'cookie')
      assert.equal(session.value, 'c=value-5d21')
      assert.deepEqual(tokenSource, { kind: 'cookie_only' })
    })
})

describe('a refresh where only the sibling API origin sent a bearer', () => {
  const nowMs = Date.now()
  const jwt = (exp: number) =>
    `${Buffer.from('{"alg":"HS256"}').toString('base64url')}.${Buffer.from(JSON.stringify({ exp })).toString('base64url')}.c2ln`
  const [dead, stored] = [jwt(nowMs / 1000 - 60), jwt(nowMs / 1000 + 900)]
  const siblingOnly = observedOnRefresh(APP, [`${API}/me`, { authorization: 'Bearer api-fresh' }])

  for (const [shape, prior] of [
    [
      'per-origin',
      { priorObservedHeadersByOrigin: { [APP]: { Authorization: `Bearer ${dead}` } } },
    ],
    ['single-map', { priorObservedHeaders: { Authorization: `Bearer ${dead}` } }],
  ] as const)
    it(`gives the target its own stored token (${shape} capture)`, () => {
      const merged = mergeRefreshObservedHeaders({
        ...{ targetOrigin: APP, nowMs, ...prior },
        freshByOrigin: siblingOnly,
        storageJwt: () => stored,
      })
      assert.deepEqual(merged.observedHeadersByOrigin, {
        [APP]: { Authorization: `Bearer ${stored}` },
        [API]: { Authorization: 'Bearer api-fresh' },
      })
      assert.equal(merged.observedHeaders.Authorization, `Bearer ${stored}`)
    })

  it('clean twin: a bearer the target itself sent is kept, and storage is never read', () => {
    const merged = mergeRefreshObservedHeaders({
      ...{ targetOrigin: APP, nowMs },
      freshByOrigin: observedOnRefresh(
        APP,
        [`${APP}/me`, { authorization: 'Bearer app-fresh' }],
        [`${API}/me`, { authorization: 'Bearer api-fresh' }],
      ),
      storageJwt: () => assert.fail('wire truth wins'),
    })
    assert.equal(merged.observedHeadersByOrigin?.[APP]?.Authorization, 'Bearer app-fresh')
    assert.equal(merged.observedHeadersByOrigin?.[API]?.Authorization, 'Bearer api-fresh')
    assert.equal(
      merged.observedHeaders.Authorization,
      'Bearer app-fresh',
      'the target wins the flat map',
    )
  })
})

describe('an IndexedDB read that fails for the whole context', () => {
  const db = (name: string) => [{ name, version: 1, stores: [] }]
  const local = (value: string) => [{ name: 'k', value }]
  const prior: PlaywrightStorageState = {
    cookies: [],
    origins: [
      { origin: APP, localStorage: local('old'), indexedDB: db('app') },
      { origin: IDP, localStorage: local('old'), indexedDB: db('idp') },
      { origin: API, localStorage: local('gone') },
    ],
  }
  const page = { url: () => `${APP}/home`, evaluate: (async () => ({})) as never }
  const read = (indexedDbReadable: boolean) =>
    readContextStorageState(
      {
        storageState: async options => {
          if (options?.indexedDB && !indexedDbReadable) throw new Error('not serializable')
          return { cookies: [], origins: [{ origin: APP, localStorage: local('new') }] }
        },
      },
      page,
    )

  it('keeps the stored databases of every origin, and only those', async t => {
    t.mock.method(console, 'warn', () => undefined)
    const fresh = await read(false)
    assert.deepEqual(fresh.unread, [
      { plane: 'indexeddb', scope: 'context', detail: 'not serializable' },
    ])
    assert.deepEqual(carryUnreadPlanes(fresh, prior, APP).origins, [
      { origin: APP, localStorage: local('new'), indexedDB: db('app') },
      { origin: IDP, localStorage: [], indexedDB: db('idp') },
    ])
  })

  it('a saved session leaves out what Firestore keeps in the browser, and nothing else', async () => {
    const origin = (databases: object) => ({
      origin: APP,
      localStorage: local('new'),
      ...databases,
    })
    const readWith = async (names: readonly string[]) => {
      const indexedDB = names.flatMap(db)
      const storageState = async () => ({ cookies: [], origins: [origin({ indexedDB })] })
      return (await readContextStorageState({ storageState }, page)).state.origins
    }
    const documents = 'firestore/[DEFAULT]/app-a/main'
    const session = [
      'firebaseLocalStorageDb',
      'my-firestore/x',
      'firestore/a/main',
      'firestore/a/b/mine',
    ]
    assert.deepEqual(await readWith([documents, ...session]), [
      origin({ indexedDB: session.flatMap(db) }),
    ])
    assert.deepEqual(await readWith([documents]), [origin({ indexedDB: [] })])
  })

  it('clean twin: databases that were read as gone stay gone', async () => {
    assert.deepEqual(carryUnreadPlanes(await read(true), prior, APP).origins, [
      { origin: APP, localStorage: local('new') },
    ])
  })
})

describe('the realistic benchmark names a page that proves its cookie logins', () => {
  /** A lab app: a shared shell at every unknown path, and `mePath` for the signed-in account alone. */
  const startLab = (t: Pick<TestContext, 'after'>, mePath: string) =>
    listenDisposable(t, (req, res) => {
      req.resume()
      const signedIn = req.headers.cookie?.includes('sid=member-7c1e')
      if (req.method === 'POST') res.setHeader('set-cookie', 'sid=member-7c1e; Path=/; HttpOnly')
      else if (req.url === mePath) res.statusCode = signedIn ? 200 : 401
      res.end(req.url === mePath && signedIn ? '{"me":"member"}' : '<p>shell</p>')
    })
  const personas: Briefing['personas'] = [
    { id: 'persona_a', email: 'a@lab.test', password: 'pw', tenant: 't', role: 'member' },
  ]
  const route = (routeKey: string, method: string, path: string) => ({
    ...{ routeKey, method, path, params: [] },
  })

  it('takes the current-user route of the API reference', async t => {
    const { origin } = await startLab(t, '/v9/me')
    const apiReference = [
      route('login', 'POST', '/v9/in'),
      route('health', 'GET', '/health'),
      route('me', 'GET', '/v9/me'),
    ]
    assert.equal(await probeVerifyPath({ origin, personas, apiReference }, '/v9/in'), '/v9/me')
  })

  it('finds it beside the login route in black-box mode', async t => {
    const { origin } = await startLab(t, '/api/session')
    assert.equal(await probeVerifyPath({ origin, personas }, '/api/auth/login'), '/api/session')
  })

  it('names none when every page is the shared shell', async t => {
    const { origin } = await startLab(t, '/nowhere')
    assert.equal(await probeVerifyPath({ origin, personas }, '/api/auth/login'), null)
  })
})
