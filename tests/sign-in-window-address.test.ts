/**
 * Real Chromium: a sign-in that opens a window (a provider's popup) at an address that gives no page. The failure names the
 * address, and why. Also what a form that stayed on its page says of the password, by what the wire shows.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import type { CapturedExchange } from '../src/server/boundary/auth/credential-provenance.ts'
import { typedSecretAnswer } from '../src/server/boundary/auth/login-observation.ts'
import { acceptedSecret } from '../src/server/boundary/auth/sign-in-accepted.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  ACCOUNT,
  FORM,
  ON_SUBMIT,
  signInAt,
  type DriveOptions,
} from './helpers/form-login-driver.ts'
import { chromiumGap } from './helpers/real-sign-in-browser.ts'
import { signInFlowApp, type FlowRoute } from './helpers/sign-in-flow-app.ts'
import { withEnv } from './helpers/with-env.ts'

const SKIP = await chromiumGap()

/** `host:port` of a loopback port on which nobody listens any more. */
async function deadAddress(t: TestContext): Promise<string> {
  const { origin, close } = await listenDisposable(t, () => {}, { host: '127.0.0.1' })
  await close()
  return new URL(origin).host
}

async function failedSignIn(
  t: TestContext,
  routes: Record<string, FlowRoute>,
  drive: DriveOptions = {},
): Promise<PersonaAuthError> {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const app = await signInFlowApp(t, routes)
  const ended = await signInAt(app.origin, { timeoutMs: 8_000, ...drive })
  assert.ok(ended instanceof PersonaAuthError, String(ended))
  return ended
}

const opens = (url: string) =>
  `<button type="button" onclick="window.open('${url}', 'w', 'width=400')">Sign in with a window</button>`

test('a window that opens where nobody answers is named, without its query', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const at = await deadAddress(t)
  const { message, code } = await failedSignIn(
    t,
    { 'GET /login': { body: opens(`http://${at}/emulator/handler?apiKey=q-1#f-1`) } },
    { gateway: { origin: `http://${at}`, publicHeaders: [] } },
  )
  assert.equal(code, 'AUTH_FAILED')
  assert.ok(
    message.includes(`The sign-in opened ${at}/emulator/handler, but nothing answered there`),
    message,
  )
  assert.match(message, /refused the connection/)
  assert.doesNotMatch(message, /q-1|f-1|apiKey/)
})

test('each address a control led to that the account may not go to is named with the reason', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { message } = await failedSignIn(t, {
    'GET /login': {
      body:
        opens('http://localhost:9099/emulator/handler?apiKey=q-1') +
        `<button type="button" onclick="location.href='/start?s=q-2'">Other</button>`,
    },
    'GET /start': {
      status: 302,
      headers: { location: 'https://accounts.example.test/o/authorize?state=q-3#f-3' },
    },
  })
  assert.match(
    message,
    /The sign-in opened localhost:9099\/emulator\/handler, but Kovo did not allow/,
  )
  assert.match(
    message,
    /The sign-in opened accounts\.example\.test\/o\/authorize, but Kovo did not/,
  )
  assert.doesNotMatch(message, /q-\d|f-\d/)
})

test('a frame of the page is no window of the sign-in', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const body = '<iframe src="https://ads.example.test/banner"></iframe><button>Nothing</button>'
  const { message } = await failedSignIn(t, { 'GET /login': { body } })
  assert.doesNotMatch(message, /ads\.example\.test/)
})

/** The page sends a digest, and shows its form again whatever the app says. */
const DIGEST = `${FORM}${ON_SUBMIT(`
  const digest = [...fields.get('password')].reverse().join('') + '-digest'
  await write('/api/session', JSON.stringify({ proof: digest }), { 'content-type': 'application/json' })
`)}`

test('a refusal of a request that sent a digest is no "refused nobody"', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { message, code } = await failedSignIn(t, {
    'GET /login': { body: DIGEST },
    'POST /api/session': { status: 401, json: {} },
  })
  assert.equal(code, 'AUTH_FAILED')
  assert.match(message, /the app answered POST http:\S+\/api\/session with HTTP 401/)
  assert.match(message, /nothing shows whether that request carried the password/)
  assert.doesNotMatch(message, /refused nobody/)
})

test('a refusal from before the password was typed is none of the sign-in', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { message } = await failedSignIn(t, {
    'GET /login': {
      body: `${FORM}<script>fetch('/api/me?v=1')</script>${ON_SUBMIT('return')}`,
    },
    'GET /api/me': { status: 401, json: {} },
  })
  assert.match(message, /the app refused nobody/)
})

const APP = 'http://app-a:3000'
const exchange = (over: Partial<CapturedExchange>): CapturedExchange => ({
  ...{ method: 'POST', url: `${APP}/login`, resourceType: 'fetch', requestHeaders: {} },
  ...{ status: 401, responseHeaders: {}, requestBody: { kind: 'empty' } },
  ...over,
})
const answerTo = (exchanges: CapturedExchange[], whole = true, before: CapturedExchange[] = []) =>
  typedSecretAnswer({
    ...{ exchanges: [...before, ...exchanges], sinceTyped: { exchanges, whole } },
    ...{ account: ACCOUNT.email, secrets: [ACCOUNT.password] },
    responderOf: origin => (origin === APP ? 'app' : null),
  })

test('what became of the typed password is one of three things', async () => {
  const text = (value: string) => ({ kind: 'text', text: value }) as const
  const typed = exchange({ requestBody: text(JSON.stringify({ p: ACCOUNT.password })) })
  assert.deepEqual(await answerTo([typed]), { kind: 'secret_answered' })
  const unread = exchange({ requestBody: { kind: 'unobserved', why: 'unread' } })
  const digest = exchange({ requestBody: text('{"proof":"a1"}'), status: 200 })
  for (const [seen, status] of [
    [[unread], 401],
    [[digest], 200],
    [[unread, digest], 401],
  ] as const) {
    const request = { responder: 'app', method: 'POST', url: `${APP}/login`, status }
    assert.deepEqual(await answerTo([...seen]), { kind: 'unseen', request })
  }
  assert.deepEqual(await answerTo([], false), { kind: 'unseen', request: null })
  const nothing = { kind: 'nothing_sent' }
  assert.deepEqual(await answerTo([], true, [unread]), nothing, 'it was sent before')
  assert.deepEqual(await answerTo([exchange({})]), nothing, 'an empty body carries nothing')
  const missing = exchange({ method: 'GET', url: `${APP}/a.js?v=1`, resourceType: 'script' })
  assert.deepEqual(await answerTo([missing]), nothing)
  const elsewhere = { ...unread, url: 'https://stats.example.test/e' }
  assert.deepEqual(await answerTo([elsewhere]), nothing)
})

const CLERK = 'https://clerk.app-a.test'
const jwt = (claims: object) =>
  [{ alg: 'RS256', typ: 'JWT' }, claims, 'signature']
    .map(part => Buffer.from(JSON.stringify(part)).toString('base64url'))
    .join('.')
const TOKEN = jwt({ sub: 'user_1' })
const json = (value: unknown) => ({ kind: 'text', text: JSON.stringify(value) }) as const
const acceptedBy = (exchanges: CapturedExchange[]) =>
  acceptedSecret({
    ...{ exchanges, account: ACCOUNT.email, secrets: [ACCOUNT.password] },
    ...{ typed: [ACCOUNT.email, ACCOUNT.password], hidden: [ACCOUNT.password] },
    responderOf: origin => (origin === APP ? 'app' : origin === CLERK ? 'identity_provider' : null),
    serviceAt: origin => (origin === APP ? null : new URL(origin).host),
  })
/** The answer of `url` to the typed password. */
const toPassword = (url: string, body: unknown, status = 200) =>
  exchange({
    ...{ url, status, responseBody: JSON.stringify(body) },
    requestBody: json({ password: ACCOUNT.password }),
  })
const ATTEMPT = `${CLERK}/v1/client/sign_ins/sia_1/attempt_first_factor`
/** What Clerk answers a right password with; its session token stands in it, or comes with the next request and is no yes. */
const clerkSaysYes = (last_active_token: { jwt: string } | null) =>
  toPassword(ATTEMPT, {
    response: { status: 'complete', created_session_id: 'sess_1' },
    client: { sessions: [{ id: 'sess_1', last_active_token }] },
  })
const withToken = (over: Partial<CapturedExchange>) =>
  exchange({ url: `${APP}/api/session`, requestBody: json({ token: TOKEN }), ...over })

test('a signed token of the account in the answer to the password is a yes, whichever service gives it', async () => {
  const none = { service: 'clerk.app-a.test', answer: null }
  assert.deepEqual(await acceptedBy([clerkSaysYes({ jwt: TOKEN })]), none)
  const later = exchange({
    ...{ url: `${CLERK}/v1/client/sessions/sess_1/tokens`, status: 200 },
    responseBody: JSON.stringify({ jwt: TOKEN }),
  })
  // What a later request gets is no answer to the password.
  assert.equal(await acceptedBy([clerkSaysYes(null), later]), null)
  assert.deepEqual(await acceptedBy([toPassword(`${APP}/login`, { token: TOKEN })]), {
    ...{ service: null, answer: null },
  })
})

test('no such token, one of nobody, one from before or an error after it is no yes', async () => {
  const yes = clerkSaysYes({ jwt: TOKEN })
  const no = (status: number) => toPassword(ATTEMPT, { errors: [{ code: 'x' }] }, status)
  for (const [why, exchanges] of [
    ['no token', [clerkSaysYes(null)]],
    ['a public key of the app', [toPassword(ATTEMPT, { key: jwt({ role: 'anon' }) })]],
    ['not signed', [toPassword(ATTEMPT, { token: `${TOKEN.split('.', 2).join('.')}.` })]],
    ['in an error', [toPassword(ATTEMPT, { token: TOKEN }, 401)]],
    ['the last answer refuses', [yes, no(422)]],
    ['given before', [{ ...yes, requestBody: json({}) }, clerkSaysYes({ jwt: TOKEN })]],
    ['of another host', [clerkSaysYes(null), withToken({ responseBody: `{"t":"${TOKEN}"}` })]],
    ['nothing carried the password', [{ ...yes, requestBody: json({}) }]],
  ] as const)
    assert.equal(await acceptedBy([...exchanges]), null, why)
})

test("the app's answer to that token is its last error, else its last answer, however the page sends it", async () => {
  const yes = clerkSaysYes({ jwt: TOKEN })
  const empty = { kind: 'empty' } as const
  const ways: readonly Partial<CapturedExchange>[] = [
    {},
    { requestHeaders: { authorization: `Bearer ${TOKEN}` }, requestBody: empty, method: 'GET' },
    { requestHeaders: { cookie: `a=1; __session=${TOKEN}` }, requestBody: empty, method: 'GET' },
  ]
  for (const way of ways) {
    const said = await acceptedBy([
      yes,
      withToken({ ...way, status: 403, responseBody: `{"message":"No seat for ${TOKEN}"}` }),
      withToken({ ...way, status: 200 }),
    ])
    assert.deepEqual(said?.answer, {
      ...{ responder: 'app', method: way.method ?? 'POST', url: `${APP}/api/session` },
      ...{ status: 403, codes: [], message: 'No seat for [redacted]' },
    })
    assert.equal((await acceptedBy([yes, withToken({ ...way, status: 204 })]))?.answer?.status, 204)
  }
  const besides = [
    withToken({ resourceType: 'image', requestHeaders: { cookie: `s=${TOKEN}` } }),
    exchange({ url: `${APP}/api/me`, requestBody: json({ id: 1 }) }),
    // What the service says to its own token is not the app's word.
    withToken({ url: `${CLERK}/v1/client/touch` }),
  ]
  assert.equal((await acceptedBy([yes, ...besides]))?.answer, null)
})

test('a token the service gives after the yes is followed to the app when it is of the same account, and only then', async () => {
  const yes = clerkSaysYes({ jwt: TOKEN })
  const next = (claims: object) => {
    const token = jwt(claims)
    const responseBody = JSON.stringify({ jwt: token })
    return [
      exchange({ url: `${CLERK}/v1/client/sessions/sess_1/tokens`, responseBody }),
      withToken({ requestBody: json({ token }), status: 403 }),
    ]
  }
  const newer = await acceptedBy([yes, ...next({ sub: 'user_1', n: 2 })])
  assert.equal(newer?.answer?.status, 403)
  const guests = await acceptedBy([yes, ...next({ sub: 'guest-1' })])
  assert.deepEqual(guests, { service: 'clerk.app-a.test', answer: null })
})

test("the lab's Firebase gives its tokens by name, and the app may get either", async () => {
  const [service, renewal] = ['https://identitytoolkit.googleapis.com/v1/accounts', 'renewal-1']
  const yes = toPassword(`${service}:signInWithPassword?key=k`, {
    ...{ idToken: TOKEN, refreshToken: renewal, localId: 'ada' },
  })
  const said = await acceptedBy([yes, withToken({ requestBody: json({ renewal }), status: 401 })])
  assert.equal(said?.answer?.status, 401)
  // Another call of the service that repeats the account signs nobody in.
  const read = toPassword(`${service}:lookup?key=k`, { idToken: 'no-token', refreshToken: renewal })
  assert.equal(await acceptedBy([read]), null)
})

test('an error to the hand-off is the word of the app, whatever a read with the token got after it', async () => {
  const read = { method: 'GET', requestBody: { kind: 'empty' } } as const
  const said = await acceptedBy([
    clerkSaysYes({ jwt: TOKEN }),
    withToken({ status: 403 }),
    withToken({
      ...{ ...read, url: `${APP}/api/me`, status: 500 },
      requestHeaders: { authorization: `Bearer ${TOKEN}` },
    }),
  ])
  assert.deepEqual([said?.answer?.method, said?.answer?.status], ['POST', 403])
})

test('a one-time code has a yes of its own, and the one to the password is none', async () => {
  const CODE = '424242'
  const toCode = (body: unknown) =>
    exchange({
      ...{ url: `${APP}/code`, requestBody: json({ code: CODE }), status: 200 },
      responseBody: JSON.stringify(body),
    })
  const accepted = (...exchanges: CapturedExchange[]) =>
    acceptedSecret({
      ...{ exchanges, account: ACCOUNT.email, secrets: [ACCOUNT.password, CODE] },
      ...{ typed: [ACCOUNT.email, ACCOUNT.password, CODE], hidden: [ACCOUNT.password] },
      ...{ responderOf: () => 'app', serviceAt: () => null },
    })
  const pending = toPassword(`${APP}/login`, { pending: jwt({ sub: 'user_1', step: 'code' }) })
  assert.deepEqual(await accepted(pending, toCode({ token: TOKEN })), {
    ...{ service: null, answer: null },
  })
  assert.equal(await accepted(pending, toCode({ ok: false })), null)
  assert.equal(await accepted(pending), null)
})
