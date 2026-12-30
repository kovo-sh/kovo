/**
 * A second review of Kovo's Firebase sign-in, of its repairs alone, by somebody who wrote neither: the moment a request is let go,
 * the token field of a scan's browser, `oauth2.googleapis.com`, the headers that stay with Kovo, and the one search for secrets.
 * Counted is what arrived. A test marked `expectFailure` shows a point that does not hold today; it fails by itself once the
 * point holds, and the mark goes then. In a real browser: `tests/ui/firebase-sign-in-repairs-review-browser.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  SignInCustodyGate,
  type SignInStepIntent,
} from '../src/server/boundary/auth/form-login-write-guard.ts'
import {
  readSignInRequest,
  type SignInDestination,
} from '../src/server/boundary/auth/sign-in-write-surface.ts'
import {
  LabVendorSession,
  matchLabVendorHost,
} from '../src/server/boundary/egress/lab-vendor-route.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { ADA, SHOP, startFirebaseLab } from './helpers/firebase-sign-in-lab.ts'
import {
  arrivals,
  holding,
  ID_TOKEN,
  LOOKUP_URL,
  RENEWAL,
  SIGN_IN_URL,
  startReviewLab,
  vendorBrowser,
  wellBehaved,
  type Asked,
  type ReviewLab,
} from './helpers/firebase-sign-in-review-lab.ts'
import { openSlowWire } from './helpers/firebase-sign-in-slow-wire.ts'

const TYPED = { password: ADA.password, account: ADA.email }
const RIGHT = JSON.stringify({ email: ADA.email, password: ADA.password, returnSecureToken: true })
const OAUTH2 = 'https://oauth2.googleapis.com/token'
const SECRET: SignInStepIntent = { kind: 'secret', typed: ADA.password, account: ADA.email }
const signInBrowser = (lab: Pick<ReviewLab, 'routes'>, password = ADA.password) =>
  vendorBrowser(lab, { kind: 'sign_in', typed: () => ({ password, account: ADA.email }) }, [
    password,
  ])

/** The production route with its signal and its session in the hands of the test. */
function sending({ routes }: Pick<ReviewLab, 'routes'>, body: string) {
  const session = new LabVendorSession({ kind: 'sign_in', typed: () => TYPED })
  const over = new AbortController()
  const url = new URL(SIGN_IN_URL)
  const match = matchLabVendorHost(routes, url)
  assert.ok(match.kind === 'vendor')
  const headers = asRawCallerHeaders({ 'content-type': 'application/json' })
  const asked = { method: 'POST', url, headers, body: Buffer.from(body) }
  const outcome = session
    .exchange(match, asked, [ADA.password], over.signal)
    .then(ended => (ended.kind === 'refused' ? ended.code : ended.kind))
  return { outcome, endSession: () => session.end(), endStep: () => over.abort() }
}

describe('the moment a request leaves', () => {
  for (const how of ['endSession', 'endStep'] as const) {
    test(`a tunnel that stands without its handshake sends nothing after ${how}`, async t => {
      const held = Promise.withResolvers<void>()
      const host = new URL(SIGN_IN_URL).hostname
      const wire = await openSlowWire(t, host, { handshake: () => held.promise })
      const sent = sending(wire, RIGHT)
      await wire.tunnelled
      await new Promise(done => setTimeout(done, 100))
      sent[how]()
      assert.equal(await sent.outcome, 'aborted')
      held.resolve()
      await new Promise(done => setTimeout(done, 300))
      assert.equal(wire.got(), '')
    })

    test(`the rest of a body under way does not follow after ${how}`, async t => {
      const wire = await openSlowWire(t, new URL(SIGN_IN_URL).hostname, { stopsReading: true })
      // More than the sockets on the way can hold, and the password is behind it.
      const body = JSON.stringify({ pad: 'x'.repeat(60_000_000), ...ADA })
      const sent = sending(wire, body)
      await wire.first
      sent[how]()
      assert.equal(await sent.outcome, 'aborted')
      wire.readOn()
      await wire.gone
      assert.match(wire.got(), /^POST \/v1\/accounts:signInWithPassword/)
      assert.ok(wire.got().length < body.length)
      assert.ok(!wire.got().includes(ADA.password))
    })
  }

  test("a stand-in's request that began in a step gets its answer after the step", async t => {
    const lab = await startReviewLab(t, came => ({ ...wellBehaved(came), afterMs: 500 }))
    const gate = new SignInCustodyGate({ allowLocalLab: true })
    gate.beginAnonymous()
    const url = new URL(`https://${SHOP}/slow`)
    const match = matchLabVendorHost(lab.routes, url)
    assert.ok(match.kind === 'vendor')
    const headers = asRawCallerHeaders({})
    const session = new LabVendorSession({ kind: 'sign_in', typed: () => gate.typedPassword() })
    let stepOver = false
    const { outcome } = await gate.withSubmit(SECRET, 5, async () => {
      const request = await readSignInRequest({
        ...{ id: 'slow', method: 'POST', url, destination: 'idp', target: 'subresource' },
        ...{ headers, body: { kind: 'none' }, declaredHeaders: { operator: headers, lab: [] } },
      })
      assert.equal((await gate.onBeforeRequest(request)).kind, 'continue')
      const signal = AbortSignal.any([AbortSignal.timeout(10_000), ...gate.endsWith(request)])
      const asked = { method: 'POST', url, headers, body: null }
      const outcome = session.exchange(match, asked, [ADA.password], signal).then(ended => {
        assert.ok(stepOver, 'the answer came after the step')
        return ended.kind
      })
      return { outcome }
    })
    stepOver = true
    assert.equal(await outcome, 'answered')
    assert.deepEqual(arrivals(lab), ['shop /slow'])
  })
})

const base64url = (value: unknown) =>
  Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url')
const token = (claims: object) =>
  [{ alg: 'RS256', typ: 'JWT' }, claims, 'a signature of the test'].map(base64url).join('.')
const claimsFor = (project: string) => ({
  ...{ iss: `https://securetoken.google.com/${project}`, aud: project, sub: 'ada' },
})

describe("the read's token field in a scan's browser", () => {
  const scan = (lab: Pick<ReviewLab, 'routes'>, more: readonly string[] = []) =>
    vendorBrowser(lab, { kind: 'scan', passwords: () => [ADA.password] }, [
      ...[ADA.password, ID_TOKEN, RENEWAL],
      ...more,
    ])

  test('is one field with one text: no second one, no list, no other letter case', async t => {
    const lab = await startReviewLab(t)
    const right = JSON.stringify({ idToken: ID_TOKEN })
    for (const body of [
      JSON.stringify({ idToken: [ID_TOKEN] }),
      JSON.stringify({ idToken: { value: ID_TOKEN } }),
      JSON.stringify({ IdToken: ID_TOKEN }),
      JSON.stringify({ idtoken: ID_TOKEN }),
      JSON.stringify({ id_token: ID_TOKEN }),
      JSON.stringify({ idToken: ID_TOKEN, idtoken: RENEWAL }),
      JSON.stringify({ idToken: ID_TOKEN, IDTOKEN: ID_TOKEN }),
      JSON.stringify({ idToken: ` ${ID_TOKEN}` }),
      JSON.stringify({ idToken: `Bearer ${ID_TOKEN}` }),
      JSON.stringify({ idToken: `${ID_TOKEN}.${RENEWAL}` }),
      // Of two fields of one name the last one counts, for the judge and for the service.
      right.replace('}', `,"idToken":"${RENEWAL}"}`),
    ])
      assert.match(await scan(lab)({ url: LOOKUP_URL, body }), /^sign_in_service_refused/, body)
    assert.deepEqual(lab.came, [])
    const twice = `{"idToken":"${RENEWAL}",${right.slice(1)}`
    assert.equal(await scan(lab)({ url: LOOKUP_URL, body: twice }), 'answered 200')
    assert.deepEqual(
      lab.came.map(({ body }) => body),
      [right],
    )
  })

  test('a token for a project that is not this lab arrives, and the service itself refuses it', async t => {
    const lab = await startFirebaseLab(t)
    const other = JSON.stringify({ idToken: token(claimsFor('another-project')) })
    assert.equal(await scan(lab)({ url: LOOKUP_URL, body: other }), 'answered 400')
    assert.deepEqual(
      lab.arrived.map(({ answer }) => JSON.parse(answer).error.message),
      ['INVALID_ID_TOKEN'],
    )
  })

  const IN_CLAIMS =
    'the token is searched as it is written, and nobody reads its claims, though `isIdToken` just decoded them ' +
    '(lab-vendor-route.ts, `#judge`, `inToken`)'
  test('takes no token whose claims hold the password', { expectFailure: IN_CLAIMS }, async t => {
    const lab = await startReviewLab(t)
    const idToken = token({ ...claimsFor('app-a'), note: ADA.password })
    await scan(lab)({ url: LOOKUP_URL, body: JSON.stringify({ idToken }) })
    const claims = lab.came.map(({ body }) =>
      Buffer.from(JSON.parse(body).idToken.split('.')[1], 'base64url').toString('utf8'),
    )
    assert.ok(!claims.some(text => text.includes(ADA.password)), claims.join())
  })

  const HALVES =
    'a part of the token counts as another secret inside it (lab-vendor-route.ts, `#judge`, `others`)'
  test(
    'takes the token of an app that keeps it in two cookies',
    { expectFailure: HALVES },
    async t => {
      const lab = await startReviewLab(t)
      const at = ID_TOKEN.lastIndexOf('.')
      const halves = [ID_TOKEN.slice(0, at), ID_TOKEN.slice(at + 1)]
      const body = JSON.stringify({ idToken: ID_TOKEN })
      assert.equal(await scan(lab, halves)({ url: LOOKUP_URL, body }), 'answered 200')
    },
  )
})

describe("the lab's Google at `oauth2.googleapis.com`", () => {
  const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
  /** After a sign-in, so that the tokens are known too. */
  async function signedIn(t: Parameters<typeof startReviewLab>[0], password?: string) {
    const lab = await startReviewLab(t)
    const send = signInBrowser(lab, password)
    const body = JSON.stringify({ email: ADA.email, password: password ?? ADA.password })
    assert.equal(await send({ url: SIGN_IN_URL, body }), 'answered 200')
    lab.came.length = 0
    return { lab, send }
  }

  test('gets no password and no token in a body, an address, a path or the value of a header', async t => {
    const { lab, send } = await signedIn(t)
    for (const secret of [ADA.password, ID_TOKEN, RENEWAL]) {
      const escaped = secret.replaceAll('a', '%61')
      const asks: Asked[] = [
        { url: OAUTH2, headers: FORM, body: `grant_type=refresh_token&refresh_token=${secret}` },
        { url: OAUTH2, headers: FORM, body: `refresh_token=${escaped}` },
        { url: OAUTH2, headers: FORM, body: `${escaped}=1` },
        { url: OAUTH2, body: JSON.stringify({ deep: [{ secret }] }) },
        { url: `${OAUTH2}?t=${secret}` },
        { url: `${OAUTH2}/${secret}`, method: 'GET' },
        { url: `${OAUTH2}/${escaped}`, method: 'GET' },
        // The headers that stay with Kovo on the way to Firebase are sent on here, and searched.
        ...['x-note', 'x-client-version', 'x-firebase-client', 'accept-language', 'referer'].map(
          name => ({ url: OAUTH2, headers: { [name]: `v ${secret}` } }),
        ),
      ]
      for (const asked of asks)
        assert.match(await send(asked), /^persona_secret_in_request/, JSON.stringify(asked))
      // The header that is made for one is taken off.
      const signed = { url: OAUTH2, headers: { authorization: `Bearer ${secret}` } }
      assert.equal(await send(signed), 'answered 200')
    }
    assert.equal(lab.came.length, 3)
    assert.deepEqual(
      [ADA.password, ID_TOKEN, RENEWAL].flatMap(secret => holding(lab, secret)),
      [],
    )
  })

  const NAMES =
    'the name of a header is searched only beside a body that was read, not beside bytes or none; before the repairs a ' +
    'browser reached this host with nothing at all (secret-search.ts, `searchSecrets`)'
  test('gets no password as the name of a header', { expectFailure: NAMES }, async t => {
    const { lab, send } = await signedIn(t)
    await send({ url: OAUTH2, method: 'GET', headers: { [`x-${ADA.password}`]: '1' } })
    assert.deepEqual(holding(lab, ADA.password), [])
  })

  const JSON_ESCAPES =
    'a JSON body is searched as it is written, and JSON writes a quote or a backslash with an escape; before the repairs a ' +
    'browser reached this host with nothing at all (secret-search.ts, `unescapedTexts`)'
  test('gets no password that JSON has to escape', { expectFailure: JSON_ESCAPES }, async t => {
    const password = 'lab-"ada"-pass-1'
    const { lab, send } = await signedIn(t, password)
    await send({ url: OAUTH2, body: JSON.stringify({ password }) })
    assert.deepEqual(
      lab.came.map(({ body }) => JSON.parse(body).password).filter(value => value === password),
      [],
    )
  })
})

test('what a page puts in a header that stays with Kovo arrives nowhere', async t => {
  const lab = await startReviewLab(t)
  const names = [
    ...['x-client-version', 'x-firebase-client', 'x-firebase-gmpid', 'x-firebase-locale'],
    ...['x-firebase-appcheck', 'accept', 'accept-language', 'content-type', 'content-language'],
    ...['content-x', 'if-match', 'cache-control', 'range', 'user-agent', 'referer', 'origin'],
    ...['x-requested-with', 'x-forwarded-for', 'x-csrf-token', 'next-router-state-tree'],
  ]
  const headers = Object.fromEntries(names.map(name => [name, ADA.password]))
  assert.equal(await signInBrowser(lab)({ url: SIGN_IN_URL, body: RIGHT, headers }), 'answered 200')
  assert.deepEqual(
    lab.came.map(({ headers: got, body }) => [JSON.stringify(got).includes(ADA.password), body]),
    [[false, RIGHT]],
  )
  // To any other host they go on, and are searched.
  for (const name of names)
    assert.match(
      await signInBrowser(lab)({ url: `https://${SHOP}/`, headers: { [name]: ADA.password } }),
      /^persona_secret_in_request/,
      name,
    )
  assert.equal(lab.came.length, 1)
})

describe('an outside host, after the service gave its tokens', () => {
  const OUTSIDE = 'https://parts.example.test'
  let hops = 0
  async function afterSignIn(
    asks: (left: (path: string, headers?: Record<string, string>) => Promise<boolean>) => unknown,
  ) {
    const gate = new SignInCustodyGate({ allowLocalLab: true })
    gate.beginAnonymous()
    const ask = async ({ url: href, method = 'GET', headers = {}, body }: Asked) => {
      const url = new URL(href)
      const destination: SignInDestination = url.origin === OUTSIDE ? 'other' : 'account_service'
      const request = await readSignInRequest({
        ...{ id: `hop-${++hops}`, method, url, destination, target: 'subresource' },
        headers: asRawCallerHeaders(headers),
        body: body === undefined ? { kind: 'none' } : { kind: 'bytes', bytes: Buffer.from(body) },
        declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
      })
      return { request, left: (await gate.onBeforeRequest(request)).kind === 'continue' }
    }
    await gate.withSubmit(SECRET, 5, async () => {
      const { request, left } = await ask({ url: SIGN_IN_URL, method: 'POST', body: RIGHT })
      assert.ok(left)
      gate.onBeforeResponse(request, {
        ...{ kind: 'answered', status: 200, redirect: null },
        delivery: { kind: 'read', setsCookie: false, values: [ID_TOKEN, RENEWAL] },
      })
      await asks(async (path, headers) => {
        const asked = headers === undefined ? {} : { headers }
        return (await ask({ url: `${OUTSIDE}/${path}`, ...asked })).left
      })
    })
  }

  test('gets no token wherever one stands, also in a very long address', async () => {
    await afterSignIn(async left => {
      const every = [...RENEWAL].map(c => `%${c.charCodeAt(0).toString(16)}`).join('')
      const long = 'a%20'.repeat(200_000)
      for (const path of [
        RENEWAL,
        every,
        `${long}${every}`,
        `?q=${every}`,
        `#${every}`,
        `%${every}`,
      ])
        assert.ok(!(await left(path)), path.slice(-200))
      // In a query a token written with escapes twice is found; its value was read once already.
      assert.ok(!(await left(`?q=${every.replaceAll('%', '%25')}`)))
      assert.ok(!(await left('', { 'X-Note': RENEWAL })))
      assert.ok(!(await left('', { [`X-${RENEWAL}`]: '1' })))
      assert.ok(await left(long))
    })
  })

  const LATIN =
    'an address whose escapes are no UTF-8 is refused though it holds no token, and was let go before the repairs ' +
    '(sign-in-account-service.ts, `leakIn`)'
  test('still gets an address with an escape of Latin-1', { expectFailure: LATIN }, async () => {
    await afterSignIn(async left => assert.ok(await left('caf%E9.png')))
  })
})
