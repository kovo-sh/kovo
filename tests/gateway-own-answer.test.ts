/**
 * An answer Kovo's own proxy made (its time limit ran out, the app refused or dropped the connection) says so and why, all
 * the way to the words of `kovo persona test`; a 502 of the app stays the app's. The proxy and the CLI code run for real.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, request, type RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import { resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import type { CapturedExchange } from '../src/server/boundary/auth/credential-provenance.ts'
import { signInErrorResponses } from '../src/server/boundary/auth/login-observation.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import { describeSignInFailure } from '../src/server/boundary/auth/sign-in-failure.ts'
import { createLoopbackProxy } from '../src/server/boundary/egress/gateway.ts'
import { OWN_ANSWER_HEADER } from '../src/server/boundary/egress/gateway-headers.ts'
import { CANONICAL_TARGET_DIAL } from '../src/server/core/ports/universe-dial.ts'
import { admitAnyForward, noLabTarget } from './helpers/admit-any-forward.ts'
import { withCause } from './helpers/sign-in-cause.ts'
import { SignInFailed } from './helpers/sign-in-result.ts'

const cli = await import(
  pathToFileURL(resolve(import.meta.dirname, '../packages/cli/src/persona-sign-in-observed.mjs'))
    .href
)

const EMAIL = 'ada@lab.test'
const BODY = JSON.stringify({ email: EMAIL, password: 'loopback-pass-1' })
const AGAIN = 'kovo persona test ada --project project-1'

/** An app on a loopback port; with no listener, a port that refuses every connection. */
async function appAt(t: TestContext, listener: RequestListener | null): Promise<string> {
  const server = createServer(listener ?? (() => {}))
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const { port } = server.address() as AddressInfo
  const close = async () => {
    server.closeAllConnections()
    await new Promise(done => server.close(done))
  }
  if (listener === null) await close()
  else t.after(close)
  return `http://127.0.0.1:${port}`
}

/** The sign-in POST as the wire observer captures it, sent through the real proxy with a short time limit. */
async function signInPost(t: TestContext, origin: string): Promise<CapturedExchange> {
  const proxy = await createLoopbackProxy({
    targetDial: CANONICAL_TARGET_DIAL,
    admitForward: admitAnyForward,
    labTargetOrigin: noLabTarget,
    allowLocalLab: true,
    allowHttp: true,
    allowedOrigins: [origin],
    allowLocalLabOrigin: at => at === origin,
    timeoutMs: 300,
  })
  t.after(() => proxy.close())
  const url = `${origin}/api/auth/login`
  const requestHeaders = { 'content-type': 'application/json' }
  const req = request({
    ...{ host: '127.0.0.1', port: proxy.port, method: 'POST', path: url, agent: false },
    headers: {
      ...requestHeaders,
      host: new URL(url).host,
      'proxy-authorization': proxy.authorizationHeader,
    },
  }).end(BODY)
  const [res] = await once(req, 'response')
  let responseBody = ''
  for await (const chunk of res) responseBody += String(chunk)
  return {
    ...{ method: 'POST', url, resourceType: 'fetch', requestHeaders, responseBody },
    status: res.statusCode,
    responseHeaders: res.headers,
    requestBody: { kind: 'text', text: BODY },
  }
}

const answersTo = (exchange: CapturedExchange) =>
  signInErrorResponses({
    exchanges: [exchange],
    typed: [EMAIL],
    responderOf: () => 'app',
    secrets: [],
  })

type FailedSignIn = Parameters<typeof describeSignInFailure>[0]

/** The server's error for a form that stayed on its page after `exchange`, and what the CLI says of it. */
async function failedSignIn(exchange: CapturedExchange, over: Partial<FailedSignIn> = {}) {
  const hidden = { first: () => hidden, count: async () => 0 }
  const page = { url: () => `${new URL(exchange.url).origin}/login`, locator: () => hidden }
  const field = { kind: 'default', selector: 'input' }
  const sinceTyped = { exchanges: [exchange], whole: true }
  const failed = {
    stopped: {
      kind: 'threw',
      error: new PersonaAuthError('INVALID_CREDENTIALS', 'The app refused the credentials.'),
    },
    ...{ page, step: 'completion', codeTyped: false, mailed: false, cover: null },
    pageError: null,
    policy: {},
    observer: {
      settleCustody: async () => ({
        ...{ exchanges: [exchange], truncated: false, sinceTyped },
        ...{ beforeNetworkChange: [], sinceNetworkChange: [exchange] },
      }),
    },
    blocks: {
      opening: () => ({ kind: 'answered', status: 200 }),
      provider: () => 'not_asked',
      blockedRequests: () => [],
      failedWindows: () => [],
    },
    ...{ typedSecrets: [], account: EMAIL, networkChanged: false, droppedBeforeSecret: false },
    ...{ typed: [EMAIL], responderOf: () => 'app', secretsIn: () => [] },
    // A lab with a sign-in provider: nothing may look for that way in after an unanswered request.
    providerSearch: {
      signIn: { vendorRoutes: { kind: 'none' }, idpOrigins: ['http://idp.test'] },
      ...{ loginUrl: exchange.url, assertLive: () => assert.fail('looked for another way in') },
      openSignInPage: () => assert.fail('looked for another way in'),
    },
    ...{ emailField: field, passwordField: field, validatedLoginUrl: exchange.url },
    ...over,
  } as unknown as FailedSignIn
  const error = await describeSignInFailure(failed)
  const seen = cli.parseSignInObservation(JSON.parse(JSON.stringify(error.observation)))
  const [fix, ...more] = cli.signInObservationFix(seen, ['ada'], 'project-1', { kind: 'unknown' })
  assert.deepEqual(more, [])
  return { error, said: cli.describeSignInObservation(seen, 'refer') as string, fix }
}

const UNANSWERED: ReadonlyArray<{
  name: string
  app: RequestListener | null
  why: string
  server: RegExp
  said: RegExp
}> = [
  {
    name: "the proxy's own time limit",
    app: () => {},
    why: 'time_limit',
    server: /did not answer POST .* within Kovo's own time limit/,
    said: /the app was too slow: it did not answer POST \/api\/auth\/login within Kovo's own time limit/,
  },
  {
    // Node reports the response it tears down as a reset: the limit is still the reason.
    name: 'the time limit after the app sent only its headers',
    app: (_req, res) => void res.writeHead(200).flushHeaders(),
    why: 'time_limit',
    server: /within Kovo's own time limit/,
    said: /the app was too slow/,
  },
  {
    name: 'a refused connection',
    app: null,
    why: 'connection_refused',
    server: /refused the connection for POST/,
    said: /the app did not answer POST \/api\/auth\/login: it refused the connection/,
  },
  {
    name: 'a dropped connection',
    app: req => void req.socket.destroy(),
    why: 'connection_reset',
    server: /closed the connection before it answered POST/,
    said: /the app did not answer POST \/api\/auth\/login: it closed the connection first/,
  },
  {
    name: 'an answer that is no HTTP',
    app: req => void req.socket.end('nonsense, not a status line\r\n\r\n'),
    why: 'unreadable_answer',
    server: /answer to POST .* was not readable as HTTP/,
    said: /the app answered POST \/api\/auth\/login with something that is not readable as HTTP/,
  },
]

describe('an answer the proxy made itself', () => {
  for (const { name, app, why, server, said } of UNANSWERED) {
    test(`${name} is ${why}, and leads to the same test again`, async t => {
      const exchange = await signInPost(t, await appAt(t, app))
      assert.equal(exchange.responseHeaders['x-kovo-egress-denied'], 'upstream_error')
      assert.deepEqual(answersTo(exchange), [
        {
          ...{ responder: 'kovo_proxy', askedOf: 'app', method: 'POST', url: exchange.url },
          ...{ status: 502, why },
        },
      ])
      const seen = await failedSignIn(exchange)
      assert.equal(seen.error.kind, 'not_completed', 'no one refused the credentials')
      assert.match(seen.error.message, server)
      assert.match(seen.said, said)
      assert.doesNotMatch(seen.said, /HTTP 502/)
      assert.equal(seen.fix.command, AGAIN)
      assert.match(seen.fix.text, /run the same `kovo persona test` command again/)
      assert.match(seen.fix.text, /The account is not the problem/)
      assert.doesNotMatch(seen.fix.text, /not a Kovo failure|remove the persona/)
    })
  }
})

describe("a 502 of the app stays the app's", () => {
  test('its own words and fix are unchanged, even when it claims to be the proxy', async t => {
    const origin = await appAt(t, (_req, res) => {
      const headers = { 'content-type': 'application/json', [OWN_ANSWER_HEADER]: 'time_limit' }
      res.writeHead(502, headers).end('{"error":"db_down"}')
    })
    const exchange = await signInPost(t, origin)
    assert.equal(exchange.responseHeaders[OWN_ANSWER_HEADER], undefined, 'the proxy strips it')
    const [answer, ...more] = answersTo(exchange)
    assert.deepEqual(more, [])
    assert.equal(answer?.responder, 'app')
    const seen = cli.parseSignInObservation(
      withCause({ step: 'completion', errorResponses: [answer] }),
    )
    assert.match(
      cli.describeSignInObservation(seen, 'refer'),
      /the app answered POST \/api\/auth\/login with HTTP 502 \(db_down\)/,
    )
    const [fix] = cli.signInObservationFix(seen, ['ada'], 'project-1', { kind: 'unknown' })
    assert.match(fix.text, /The HTTP 502 is the app's answer to what Kovo typed, not a Kovo/)
    assert.equal(fix.command, AGAIN)
  })

  test('over https the proxy sees no response, so the mark there is only what the app says', () => {
    const [answer] = answersTo({
      ...{ method: 'POST', url: 'https://app-a.test/login', requestHeaders: {}, status: 502 },
      responseHeaders: { [OWN_ANSWER_HEADER]: 'time_limit' },
      requestBody: { kind: 'text', text: BODY },
    })
    assert.equal(answer?.responder, 'app')
  })
})

describe('an answer to the password after the page lost a request it made before to a network change', () => {
  const PASSWORD = 'loopback-pass-1'
  const lost = {
    ...{ typed: [EMAIL, PASSWORD], typedSecrets: [PASSWORD] },
    ...{ networkChanged: true, droppedBeforeSecret: true },
    // Without a sign-in provider there is no other way in to look for.
    providerSearch: { signIn: { vendorRoutes: { kind: 'none' }, idpOrigins: [] } },
  } as unknown as Partial<FailedSignIn>
  const answer = (status: number, said: unknown, body: string = BODY): CapturedExchange => ({
    ...{ method: 'POST', url: 'http://app-a.test/login', resourceType: 'fetch', status },
    requestHeaders: {
      'content-type': body.startsWith('{')
        ? 'application/json'
        : 'application/x-www-form-urlencoded',
    },
    ...{ responseHeaders: {}, requestBody: { kind: 'text', text: body } },
    responseBody: typeof said === 'string' ? said : JSON.stringify(said),
  })
  const RAILS = new URLSearchParams({ 'user[email]': EMAIL, 'user[password]': PASSWORD }).toString()

  for (const [what, exchange] of [
    ['403 with a code of its form token', answer(403, { error: 'invalid_csrf_token' })],
    ['403 without a word', answer(403, '')],
    ['419', answer(419, { message: 'CSRF token mismatch.' })],
    ['the form once more', answer(200, '<form><input name="password" type="password"></form>')],
    [
      'a sentence that only mentions the password',
      answer(400, { error: 'Send the password with a token' }),
    ],
  ] as const)
    test(`${what} does not say that the password was refused`, async () => {
      const { error } = await failedSignIn(exchange, lost)
      assert.deepEqual(
        [error.kind, error.observation?.cause.kind],
        ['not_completed', 'network_changed'],
      )
    })

  for (const [what, exchange] of [
    ['401', answer(401, { error: 'Unauthorized' })],
    ['a locked account', answer(403, { error: 'account_locked' })],
    ['423', answer(423, '')],
    [
      'a code that names the password',
      answer(422, { errors: [{ code: 'form_password_incorrect' }] }),
    ],
    ['a code that names the account', answer(400, { code: 'EMAIL_NOT_FOUND' })],
    ['a code that names a field of a record', answer(422, { error: 'password-invalid' }, RAILS)],
  ] as const)
    test(`${what} says that the account was refused`, async () => {
      const { error } = await failedSignIn(exchange, lost)
      assert.deepEqual(
        [error.kind, error.observation?.cause.kind],
        ['credentials_refused', 'error_answer'],
      )
    })

  test('without such a loss every answer to the password judges it, as before', async () => {
    const { error } = await failedSignIn(answer(403, ''), { ...lost, droppedBeforeSecret: false })
    assert.equal(error.kind, 'credentials_refused')
  })
})
