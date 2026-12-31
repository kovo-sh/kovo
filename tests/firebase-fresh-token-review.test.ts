/**
 * A review of the renewal that Kovo's sign-in browser may ask of the lab's Firebase service, by somebody who did not write it:
 * the parts that need no browser. The service is a program of the test and misbehaves; counted is what arrived there. A test
 * marked `expectFailure` shows a point that does not hold today. In a browser: `tests/ui/firebase-fresh-token-review.test.ts`.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { CapturedExchange } from '../src/server/boundary/auth/credential-provenance.ts'
import { OUTSIDE_SCAN } from '../src/server/boundary/egress/lab-firestore-turns.ts'
import {
  SignInCustodyGate,
  type SignInStepIntent,
} from '../src/server/boundary/auth/form-login-write-guard.ts'
import { acceptedSecret } from '../src/server/boundary/auth/sign-in-accepted.ts'
import { readSignInRequest } from '../src/server/boundary/auth/sign-in-write-surface.ts'
import type { FirebaseBrowser } from '../src/server/boundary/egress/lab-firebase-service.ts'
import {
  LabVendorSession,
  matchLabVendorHost,
} from '../src/server/boundary/egress/lab-vendor-route.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { ADA, BOB, SHOP, WEB_KEY } from './helpers/firebase-sign-in-lab.ts'
import {
  holding,
  ID_TOKEN,
  LOOKUP_URL,
  RENEWAL,
  SIGN_IN_URL,
  startReviewLab,
  vendorBrowser,
  type Asked,
  type ReviewLab,
} from './helpers/firebase-sign-in-review-lab.ts'
import {
  FORM_TYPE,
  formOf,
  freshOf,
  jwt,
  RENEW_URL,
  renewalsAt,
  renewedAs,
  renewingService,
} from './helpers/firebase-fresh-token-review.ts'
import { scanBrowser } from './helpers/scan-browser.ts'

const SIGN_IN_BROWSER: FirebaseBrowser = {
  kind: 'sign_in',
  turns: OUTSIDE_SCAN,
  typed: () => ({ password: ADA.password, account: ADA.email }),
}
const SIGNS_IN: Asked = {
  url: SIGN_IN_URL,
  body: JSON.stringify({ email: ADA.email, password: ADA.password, returnSecureToken: true }),
}
const typed = (type: string) => ({ 'content-type': type })
const renews = (token: string, over: Partial<Asked> = {}): Asked => ({
  ...{ url: RENEW_URL, headers: typed(FORM_TYPE), body: formOf(token) },
  ...over,
})
/** A sign-in browser that signed Ada in at `lab`. */
async function signedIn(lab: ReviewLab) {
  const send = vendorBrowser(lab, SIGN_IN_BROWSER)
  assert.equal(await send(SIGNS_IN), 'answered 200')
  return send
}

describe('the form of a renewal', () => {
  test('however a page writes the right one, the two fields arrive and nothing else', async t => {
    const lab = await startReviewLab(t, renewingService())
    const send = await signedIn(lab)
    const [grant, token] = ['grant_type=refresh_token', `refresh_token=${RENEWAL}`]
    const ways: readonly Partial<Asked>[] = [
      { body: `${token}&${grant}` },
      { body: `?${grant}&&${token}&` },
      { body: `%67rant_type=refresh%5Ftoken&refresh%5ftoken=${RENEWAL.replace('A', '%41')}` },
      { headers: typed('text/plain') },
      { headers: typed('application/json') },
      { headers: { ...typed(FORM_TYPE), 'x-client-version': 'a text', 'x-firebase-gmpid': '1:2' } },
    ]
    for (const over of ways)
      assert.equal(await send(renews(RENEWAL, over)), 'answered 200', JSON.stringify(over))
    const came = renewalsAt(lab)
    assert.equal(came.length, ways.length)
    for (const { body, headers, path, method } of came) {
      assert.deepEqual(body.split('&').sort(), [grant, token])
      assert.deepEqual(
        [method, path, headers['content-type']],
        ['POST', RENEW_URL.slice(34), FORM_TYPE],
      )
      for (const own of ['x-client-version', 'x-firebase-gmpid', 'authorization', 'cookie'])
        assert.equal(headers[own], undefined, own)
    }
  })

  test('no other form, address or method arrives', async t => {
    const lab = await startReviewLab(t, renewingService())
    const send = await signedIn(lab)
    const [grant, token] = ['grant_type=refresh_token', `refresh_token=${RENEWAL}`]
    const part = `--x\r\ncontent-disposition: form-data; name=`
    const host = 'https://securetoken.googleapis.com'
    const query = RENEW_URL.split('?')[1]
    const misuses: Readonly<Record<string, Partial<Asked>>> = {
      'both twice': { body: `${grant}&${token}&${grant}&${token}` },
      'the grant twice': { body: `${grant}&${grant}&${token}` },
      'one of each case': { body: `${grant}&${token}&Refresh_Token=x` },
      'the token field in capitals': { body: `${grant}&REFRESH_TOKEN=${RENEWAL}` },
      'as a list': { body: `${grant}&refresh_token[]=${RENEWAL}` },
      'the grant in capitals': { body: `grant_type=REFRESH_TOKEN&${token}` },
      'the token in small letters': { body: formOf(RENEWAL.toLowerCase()) },
      'a space after the token': { body: `${grant}&${token}+` },
      'a line after the token': { body: `${grant}&${token}\n` },
      'fields in one escaped name': { body: `${grant}%26${token}` },
      'separated otherwise': { body: `${grant};${token}` },
      'as JSON': {
        headers: typed('application/json'),
        body: JSON.stringify({ grant_type: 'refresh_token', refresh_token: RENEWAL }),
      },
      'as parts': {
        headers: typed('multipart/form-data; boundary=x'),
        body: `${part}"grant_type"\r\n\r\nrefresh_token\r\n${part}"refresh_token"\r\n\r\n${RENEWAL}\r\n--x--\r\n`,
      },
      'all in the address': { url: `${RENEW_URL}&${grant}&${token}`, body: '' },
      'the token in the address': { url: `${RENEW_URL}&${token}`, body: grant },
      'the token in the address too': { url: `${RENEW_URL}&${token}` },
      'the token in the address, half escaped': {
        url: `${RENEW_URL}&t=${RENEWAL.replaceAll('e', '%65')}`,
      },
      'the token in a header': { headers: { ...typed(FORM_TYPE), 'x-note': `<${RENEWAL}>` } },
      'the token as the name of a header': { headers: { ...typed(FORM_TYPE), [RENEWAL]: '1' } },
      'the ID token in a header': { headers: { ...typed(FORM_TYPE), 'x-note': ID_TOKEN } },
      'the password in the address': { url: `${RENEW_URL}&p=${ADA.password}` },
      'by PUT': { method: 'PUT' },
      'a dot after the host': { url: `${host}.${RENEW_URL.slice(34)}` },
      'a slash after the path': { url: `${host}/v1/token/?${query}` },
      'two slashes': { url: `${host}//v1/token?${query}` },
      'an older version': { url: `${host}/v1beta/token?${query}` },
    }
    for (const [what, over] of Object.entries(misuses))
      assert.match(await send(renews(RENEWAL, over)), /^sign_in_service_refused/, what)
    assert.deepEqual(renewalsAt(lab), [])
    assert.equal(await send(renews(RENEWAL)), 'answered 200')
  })

  test("no text of the page's own arrives beside the form, another browser's token least of all", async t => {
    const lab = await startReviewLab(t, renewingService())
    const send = await signedIn(lab)
    const elsewhere = freshOf(99).refresh
    await send(renews(RENEWAL, { url: `${RENEW_URL}&refresh_token=${elsewhere}` }))
    await send(renews(RENEWAL, { headers: { ...typed(FORM_TYPE), 'x-note': elsewhere } }))
    assert.deepEqual(holding(lab, elsewhere), [])
  })
})

describe('whose renewal token it is', () => {
  test('one of another browser, account, lab or service renews nothing here', async t => {
    const [lab, second] = [
      await startReviewLab(t, renewingService()),
      await startReviewLab(t, renewingService()),
    ]
    const ada = await signedIn(lab)
    const BOBS = freshOf(7).refresh
    assert.equal(await ada(renews(RENEWAL)), 'answered 200')
    lab.came.length = 0
    const others: readonly FirebaseBrowser[] = [
      SIGN_IN_BROWSER,
      {
        kind: 'sign_in',
        turns: OUTSIDE_SCAN,
        typed: () => ({ password: BOB.password, account: BOB.email }),
      },
      scanBrowser(() => [ADA.password]),
      { kind: 'no_account' },
    ]
    for (const place of [lab, second])
      for (const browser of others) {
        const secrets = [ADA.password, ID_TOKEN, RENEWAL, freshOf(1).id, freshOf(1).refresh]
        const send = vendorBrowser(place, browser, secrets)
        for (const token of [RENEWAL, freshOf(1).refresh, BOBS])
          assert.match(await send(renews(token)), /^sign_in_service_refused/)
      }
    assert.match(await ada(renews(BOBS)), /^sign_in_service_refused/)
    assert.deepEqual([...lab.came, ...second.came], [])
  })

  test('each renewal gives a token that renews again, and the one before still does', async t => {
    const lab = await startReviewLab(t, renewingService())
    const send = await signedIn(lab)
    const tokens = [RENEWAL, freshOf(1).refresh, freshOf(2).refresh, RENEWAL]
    for (const token of tokens) assert.equal(await send(renews(token)), 'answered 200')
    assert.deepEqual(
      renewalsAt(lab).map(({ body }) => body),
      tokens.map(formOf),
    )
    // The one sign-in of this browser stays used.
    assert.match(await send(SIGNS_IN), /had already signed in/)
  })
})

/** The first `opens` connections to the lab pass its gate, and every later one waits there. */
async function heldLab(t: TestContext, opens: number) {
  const [held, reached] = [Promise.withResolvers<void>(), Promise.withResolvers<void>()]
  let seen = 0
  const holds = async () => {
    if (++seen <= opens) return
    reached.resolve()
    await held.promise
  }
  const lab = await startReviewLab(t, renewingService(), { holds })
  return { lab, reached: reached.promise, open: held.resolve }
}

describe('when a renewal is asked for', () => {
  test('before the sign-in and until its answer is here, none arrives', async t => {
    const answers = renewingService()
    const lab = await startReviewLab(t, came =>
      came.path.includes('signIn')
        ? { body: '{}', ...(answers(came) as object), afterMs: 150 }
        : answers(came),
    )
    const send = vendorBrowser(lab, SIGN_IN_BROWSER)
    assert.match(await send(renews(RENEWAL)), /^sign_in_service_refused/)
    const signing = send(SIGNS_IN)
    assert.match(await send(renews(RENEWAL)), /^sign_in_service_refused/)
    assert.equal(await signing, 'answered 200')
    assert.deepEqual(renewalsAt(lab), [])
    const both = await Promise.all([send(renews(RENEWAL)), send(renews(RENEWAL))])
    assert.deepEqual(both, ['answered 200', 'answered 200'])
    assert.equal(renewalsAt(lab).length, 2)
  })

  test('one that waits for its connection ends with its browser, and none follows', async t => {
    const { lab, reached, open } = await heldLab(t, 1)
    const session = new LabVendorSession(SIGN_IN_BROWSER)
    const ask = async ({ url: href, headers = {}, body = '' }: Asked) => {
      const url = new URL(href)
      const match = matchLabVendorHost(lab.routes, url)
      assert.ok(match.kind === 'vendor')
      const asked = {
        method: 'POST',
        url,
        headers: asRawCallerHeaders(headers),
        body: Buffer.from(body),
      }
      const outcome = await session.exchange(
        match,
        asked,
        [ADA.password],
        new AbortController().signal,
      )
      return outcome.kind === 'refused' ? outcome.code : outcome.kind
    }
    assert.equal(await ask(SIGNS_IN), 'answered')
    const waiting = ask(renews(RENEWAL))
    await reached
    session.end()
    assert.equal(await waiting, 'aborted')
    open()
    assert.equal(await ask(renews(RENEWAL)), 'aborted')
    assert.deepEqual(renewalsAt(lab), [])
  })
})

describe('what a renewal answers', () => {
  /** Where the tokens of `answer` arrive when the page sends each to a stand-in afterwards. */
  const leaksOf = async (t: TestContext, answer: string, status = 200) => {
    const lab = await startReviewLab(
      t,
      renewingService(() => ({ status, body: answer })),
    )
    const send = await signedIn(lab)
    assert.equal(await send(renews(RENEWAL)), `answered ${status}`)
    const { id, refresh } = freshOf(1)
    for (const token of [id, refresh])
      await send({ url: `https://${SHOP}/?t=${token}`, method: 'GET' })
    return [id, refresh].filter(
      token => holding({ came: lab.came.filter(({ host }) => host === SHOP) }, token).length > 0,
    )
  }
  const { id, refresh } = freshOf(1)

  test('its tokens go to no stand-in and to no other call, under each name the service has for them', async t => {
    assert.deepEqual(await leaksOf(t, renewedAs(1)), [])
    assert.deepEqual(await leaksOf(t, JSON.stringify({ idToken: id, refreshToken: refresh })), [])
    assert.deepEqual(
      await leaksOf(t, JSON.stringify({ access_token: id, refresh_token: refresh })),
      [],
    )
    // A redirect that gives them is an answer too.
    assert.deepEqual(await leaksOf(t, renewedAs(1), 302), [])

    const lab = await startReviewLab(t, renewingService())
    const send = await signedIn(lab)
    assert.equal(await send(renews(RENEWAL)), 'answered 200')
    lab.came.length = 0
    for (const url of [`${LOOKUP_URL}&t=${refresh}`, `${RENEW_URL}&t=${id}`])
      assert.match(
        await send({
          ...renews(RENEWAL),
          url,
          ...(url.includes('lookup') ? { body: `{"idToken":"${id}"}` } : {}),
        }),
        /^sign_in_service_refused/,
      )
    assert.match(
      await send({ url: LOOKUP_URL, body: JSON.stringify({ idToken: refresh }) }),
      /^sign_in_service_refused/,
    )
    assert.deepEqual(lab.came, [])
    assert.equal(
      await send({ url: LOOKUP_URL, body: JSON.stringify({ idToken: id }) }),
      'answered 200',
    )
  })

  test('one that breaks off gives nothing, and the next renewal passes', async t => {
    const lab = await startReviewLab(
      t,
      renewingService(n =>
        n === 1
          ? { body: renewedAs(1), headers: { 'content-length': '9000' } }
          : { body: renewedAs(n) },
      ),
    )
    const send = await signedIn(lab)
    assert.match(await send(renews(RENEWAL)), /^vendor_unreachable: .* broke off/)
    assert.equal(await send(renews(RENEWAL)), 'answered 200')
    assert.match(await send(renews(freshOf(1).refresh)), /^sign_in_service_refused/)
    assert.equal(renewalsAt(lab).length, 2)
  })

  for (const [what, answer, status] of [
    ['under other names', JSON.stringify({ token: id, renewal: refresh }), 200],
    ['one level down', JSON.stringify({ tokens: JSON.parse(renewedAs(1)) }), 200],
    ['in an answer that is no whole JSON', renewedAs(1).slice(0, -1), 200],
    ['in an error', renewedAs(1), 400],
  ] as const)
    test(
      `its tokens go to no stand-in, ${what}`,
      {
        expectFailure:
          'a token is known by its field in a whole answer without an error (said in the module)',
      },
      async t => assert.deepEqual(await leaksOf(t, answer, status), []),
    )
})

const APP = 'http://127.0.0.1:3000'
/** The judge of the page's writes, asked and answered by hand. */
function gateOf() {
  const gate = new SignInCustodyGate({ allowLocalLab: true })
  gate.beginAnonymous()
  let hops = 0
  const reads = ({ url: href, headers = {}, body = '' }: Asked) => {
    const url = new URL(href)
    return readSignInRequest({
      ...{ id: `hop-${++hops}`, method: 'POST', url, headers: asRawCallerHeaders({ ...headers }) },
      destination: url.origin === APP ? 'exact' : 'account_service',
      ...{ target: 'subresource', body: { kind: 'bytes', bytes: Buffer.from(body) } },
      sentBy: 'app_page',
      declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
    })
  }
  const answer = (
    request: Awaited<ReturnType<typeof reads>>,
    status = 200,
    values: readonly string[] = [],
  ) =>
    gate.onBeforeResponse(request, {
      ...{ kind: 'answered', status, redirect: null },
      delivery: { kind: 'tokens', idTokens: values.slice(0, 1), refreshTokens: values.slice(1) },
    })
  /** Ask, and answer at once. */
  const send = async (asked: Asked, status = 200, values: readonly string[] = []) => {
    const request = await reads(asked)
    const { kind } = await gate.onBeforeRequest(request)
    if (kind === 'continue') answer(request, status, values)
    return kind
  }
  return { gate, reads, answer, send }
}
const SECRET: SignInStepIntent = { kind: 'secret', typed: ADA.password, account: ADA.email }
const handOver = (token: string): Asked => ({
  ...{ url: `${APP}/api/session`, headers: typed('application/json') },
  body: JSON.stringify({ idToken: token }),
})

describe('the hand-off after a renewal', () => {
  test('of two at once with an old and a new token the second waits for the answer to the first, however often the page renews', async () => {
    const { gate, reads, answer, send } = gateOf()
    await gate.withSubmit(SECRET, 5, async () => {
      assert.equal(await send(SIGNS_IN, 200, [ID_TOKEN, RENEWAL]), 'continue')
      for (let n = 1; n <= 100; n++)
        assert.equal(
          await send(renews(RENEWAL), 200, [freshOf(n).id, freshOf(n).refresh]),
          'continue',
        )
      const both = await Promise.all([reads(handOver(ID_TOKEN)), reads(handOver(freshOf(100).id))])
      const [first, second] = both.map(request => gate.onBeforeRequest(request))
      assert.equal((await first)?.kind, 'continue')
      let left = false
      void second?.then(() => (left = true))
      // A renewal that comes in between opens nothing for the one that waits.
      assert.equal(await send(renews(RENEWAL), 200, [freshOf(101).id]), 'continue')
      assert.equal(await send({ ...handOver(ID_TOKEN), url: `${APP}/api/other` }), 'refuse')
      assert.equal(left, false)
      answer(both[0])
      assert.equal((await second)?.kind, 'continue')
      answer(both[1])
    })
    await gate.withSubmit({ kind: 'mfa', typed: '424242' }, 5, async () => {
      assert.equal(await send(renews(RENEWAL), 200, [freshOf(102).id]), 'continue')
      for (const token of [ID_TOKEN, freshOf(1).id, freshOf(102).id]) {
        assert.equal(await send(handOver(token)), 'continue')
        assert.equal(await send({ ...handOver(token), url: `${APP}/api/other` }), 'refuse')
      }
      assert.equal(await send(handOver(freshOf(103).id)), 'refuse', 'nobody gave that one')
      assert.equal(
        await send(handOver(RENEWAL)),
        'refuse',
        'a renewal token alone hands nothing over',
      )
    })
    assert.equal(gate.serviceTokens().length, 2 + 200 + 2)
  })

  test('one that got no answer is not followed by another with a fresh token; one that got an error is', async () => {
    for (const [end, then] of [
      ['lost', 'refuse'],
      ['error', 'continue'],
    ] as const) {
      const { gate, reads, answer, send } = gateOf()
      await gate.withSubmit(SECRET, 5, async () => {
        await send(SIGNS_IN, 200, [ID_TOKEN, RENEWAL])
        const request = await reads(handOver(ID_TOKEN))
        assert.equal((await gate.onBeforeRequest(request)).kind, 'continue')
        if (end === 'lost') gate.onBeforeResponse(request, { kind: 'lost' })
        else answer(request, 500)
        await send(renews(RENEWAL), 200, [freshOf(1).id])
        assert.equal(await send(handOver(freshOf(1).id)), then)
        assert.equal(await send(handOver(freshOf(1).id)), then)
        const elsewhere = await gate.onBeforeRequest(
          await reads({ ...handOver(freshOf(1).id), url: `${APP}/api/other` }),
        )
        assert.ok(elsewhere.kind === 'refuse')
        const done = `the app had already handed over a token of this sign-in, with POST ${APP}/api/session, `
        assert.ok(elsewhere.reason.startsWith(done), elsewhere.reason)
        assert.equal(elsewhere.reason.endsWith('which got no answer'), end === 'lost')
      })
    }
  })

  test('one that waits for a hand-off leaves when that got an error, and not when it got no answer', async () => {
    for (const [end, then] of [
      ['lost', 'refuse'],
      ['error', 'continue'],
    ] as const) {
      const { gate, reads, answer, send } = gateOf()
      await gate.withSubmit(SECRET, 5, async () => {
        await send(SIGNS_IN, 200, [ID_TOKEN, RENEWAL])
        const both = await Promise.all([reads(handOver(ID_TOKEN)), reads(handOver(ID_TOKEN))])
        await gate.onBeforeRequest(both[0])
        const second = gate.onBeforeRequest(both[1])
        if (end === 'lost') gate.onBeforeResponse(both[0], { kind: 'lost' })
        else answer(both[0], 500)
        assert.equal((await second).kind, then)
        gate.onBeforeResponse(both[1], { kind: 'lost' })
      })
    }
  })
})

describe('whether the password was accepted', () => {
  const CODE = '424242'
  const json = (value: unknown) => ({ kind: 'text', text: JSON.stringify(value) }) as const
  const exchange = (
    url: string,
    sent: unknown,
    status: number,
    answer: unknown,
  ): CapturedExchange => ({
    ...{ method: 'POST', url, status, requestHeaders: { 'content-type': 'application/json' } },
    ...{ requestBody: json(sent), responseHeaders: {}, responseBody: JSON.stringify(answer) },
  })
  const accepted = (exchanges: CapturedExchange[], codes: readonly string[] = []) =>
    acceptedSecret({
      ...{ exchanges, account: ADA.email, secrets: [ADA.password, ...codes] },
      ...{ typed: [ADA.email, ADA.password, ...codes], hidden: [ADA.password] },
      responderOf: origin => (origin === APP ? 'app' : 'identity_provider'),
      serviceAt: origin => (origin === APP ? null : new URL(origin).host),
    })
  const right = { email: ADA.email, password: ADA.password }
  const guest = jwt({ sub: 'guest-1', role: 'anonymous' })
  const SERVICES = {
    Firebase: [
      SIGN_IN_URL,
      400,
      `https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=${WEB_KEY}`,
    ],
    Clerk: [
      'https://clerk.app-a.test/v1/client/sign_ins',
      422,
      'https://clerk.app-a.test/v1/client',
    ],
    Supabase: [
      'https://db.app-a.test/auth/v1/token?grant_type=password',
      400,
      'https://db.app-a.test/auth/v1/signup',
    ],
  } as const

  test('a refusal of each service is none, though it gives a guest a token right after', async () => {
    for (const [name, [url, status, after]] of Object.entries(SERVICES))
      assert.equal(
        await accepted([
          exchange(url, right, status, { error: 'invalid' }),
          exchange(after, {}, 200, { access_token: guest }),
        ]),
        null,
        name,
      )
  })

  test('a refusal that the app answers with HTTP 200 is none, though the page gets a guest token after it', async () =>
    assert.equal(
      await accepted([
        exchange(`${APP}/graphql`, right, 200, { errors: [{ message: 'Wrong password' }] }),
        exchange(`${APP}/graphql`, { query: 'guest' }, 200, { data: { token: guest } }),
      ]),
      null,
    ))

  test('a refused one-time code is none, though the password before it got a token', async () => {
    const pending = exchange(`${APP}/login`, right, 200, {
      pending: jwt({ sub: 'ada', step: 'code' }),
    })
    for (const [sent, status] of [
      [{ code: CODE }, 401],
      [{ code: Number(CODE) }, 401],
      [{ code: CODE }, 200],
    ] as const)
      assert.equal(
        await accepted([pending, exchange(`${APP}/code`, sent, status, { ok: false })], [CODE]),
        null,
        JSON.stringify([sent, status]),
      )
  })

  test('a refused one-time code is none when the page sends each digit by itself', async () => {
    const pending = exchange(`${APP}/login`, right, 200, {
      pending: jwt({ sub: 'ada', step: 'code' }),
    })
    const refused = exchange(`${APP}/code`, { digits: [...CODE] }, 401, { ok: false })
    assert.equal(await accepted([pending, refused], [CODE]), null)
  })
})
