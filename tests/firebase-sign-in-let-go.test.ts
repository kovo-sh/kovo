/**
 * When a request of Kovo's browsers to a host of the lab is let go, and what counts as a secret in it: it is judged once more
 * when its connection stands, a stopped browser ends what is under way, and one search finds a token however it is written
 * (`lab-vendor-route.ts`, `secret-search.ts`, `lab-firebase-service.ts`). Counted is what arrived. Beside the review of the
 * same sign-in, `tests/firebase-sign-in-review-service.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import {
  SignInCustodyGate,
  type SignInStepIntent,
} from '../src/server/boundary/auth/form-login-write-guard.ts'
import { OUTSIDE_SCAN } from '../src/server/boundary/egress/lab-firestore-turns.ts'
import { shownAddress, shownPath } from '../src/server/boundary/auth/login-observation.ts'
import {
  readSignInRequest,
  type SignInDestination,
} from '../src/server/boundary/auth/sign-in-write-surface.ts'
import { openLabVendorRelay } from '../src/server/boundary/browser/lab-vendor-relay.ts'
import {
  LabVendorSession,
  matchLabVendorHost,
} from '../src/server/boundary/egress/lab-vendor-route.ts'
import { asRawCallerHeaders, toLosslessHeaderList } from '../src/server/core/http/header-planes.ts'
import { ADA, BOB, SHOP } from './helpers/firebase-sign-in-lab.ts'
import {
  arrivals,
  holding,
  LOOKUP_URL,
  RENEWAL,
  SIGN_IN_URL,
  startReviewLab,
  vendorBrowser,
  wellBehaved,
  type Asked,
} from './helpers/firebase-sign-in-review-lab.ts'
import { scanBrowser } from './helpers/scan-browser.ts'

const TYPED = { password: ADA.password, account: ADA.email }
const RIGHT = JSON.stringify({ email: ADA.email, password: ADA.password, returnSecureToken: true })
const base64url = (value: unknown) =>
  Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url')
const token = (claims: object, signature = 'a signature of the test') =>
  [{ alg: 'RS256', typ: 'JWT' }, claims, signature].map(base64url).join('.')
const CLAIMS = { iss: 'https://securetoken.google.com/app-a', aud: 'app-a', sub: 'ada' }
const ID_TOKEN = token(CLAIMS)

/** A lab whose gate holds every connection back until `open`; `reached`: one is waiting there. */
async function heldLab(t: TestContext) {
  const [held, reached] = [Promise.withResolvers<void>(), Promise.withResolvers<void>()]
  const holds = () => (reached.resolve(), held.promise)
  const lab = await startReviewLab(t, wellBehaved, { holds })
  return { lab, reached: reached.promise, open: held.resolve }
}
type Lab = Awaited<ReturnType<typeof startReviewLab>>
/** Ask a stand-in, which gets no secret and so would answer at any time. */
const askShop = (lab: Lab, session: LabVendorSession, signal = new AbortController().signal) => {
  const url = new URL(`https://${SHOP}/visit`)
  const match = matchLabVendorHost(lab.routes, url)
  assert.ok(match.kind === 'vendor')
  const asked = { method: 'GET', url, headers: asRawCallerHeaders({}), body: null }
  return session.exchange(match, asked, [ADA.password], signal)
}
const codeOf = (outcome: Awaited<ReturnType<typeof askShop>>) =>
  outcome.kind === 'refused' ? outcome.code : outcome.kind

describe('a request that waits for its connection', () => {
  test('to any host of the lab ends with its browser, and none follows', async t => {
    const { lab, reached, open } = await heldLab(t)
    const session = new LabVendorSession()
    const waiting = askShop(lab, session)
    await reached
    session.end()
    assert.equal(codeOf(await waiting), 'aborted')
    open()
    assert.equal(codeOf(await askShop(lab, session)), 'aborted')
    // The next browser is another one.
    assert.equal(codeOf(await askShop(lab, new LabVendorSession())), 'answered')
    assert.deepEqual(arrivals(lab), ['shop /visit'])
  })

  for (const how of ['its signal', 'closing it'] as const)
    test(`ends with the relay of its browser: ${how}`, async t => {
      const { lab, reached, open } = await heldLab(t)
      const session = new LabVendorSession()
      const stop = new AbortController()
      const relay = await openLabVendorRelay(lab.routes, {
        custody: { session, secrets: () => [ADA.password] },
        signal: stop.signal,
        onRefused: () => undefined,
      })
      t.after(() => relay.close())
      // What the route handler of the same browser sends goes by the same session.
      const waiting = askShop(lab, session)
      await reached
      if (how === 'its signal') stop.abort()
      else await relay.close()
      assert.equal(codeOf(await waiting), 'aborted')
      open()
      assert.equal(codeOf(await askShop(lab, session)), 'aborted')
      assert.deepEqual(lab.came, [])
    })

  test('leaves as it is judged then: a password typed anew meanwhile does not arrive', async t => {
    const { lab, reached, open } = await heldLab(t)
    let typed = TYPED
    const send = vendorBrowser(lab, { kind: 'sign_in', turns: OUTSIDE_SCAN, typed: () => typed })
    const waiting = send({ url: SIGN_IN_URL, body: RIGHT })
    await reached
    typed = { password: BOB.password, account: BOB.email }
    open()
    assert.match(await waiting, /^sign_in_service_refused: the password in it was not the one/)
    assert.deepEqual(lab.came, [])
  })
})

describe("the read's token field in a scan's browser", () => {
  const SESSION = 'app-session-of-ada_0123456789abcdef'
  const read = async (lab: Lab, idToken: string) => {
    const secrets = [ADA.password, SESSION, ID_TOKEN, RENEWAL]
    const send = vendorBrowser(
      lab,
      scanBrowser(() => [ADA.password]),
      secrets,
    )
    return await send({ url: LOOKUP_URL, body: JSON.stringify({ idToken }) })
  }
  test('takes a signed token that Firebase issued for a project', async t => {
    const lab = await startReviewLab(t)
    assert.equal(await read(lab, ID_TOKEN), 'answered 200')
    assert.deepEqual(
      lab.came.map(({ body }) => JSON.parse(body)),
      [{ idToken: ID_TOKEN }],
    )
  })
  test('takes no token of this account that is something else', async t => {
    const lab = await startReviewLab(t)
    for (const [what, other] of [
      ['of another issuer', token({ ...CLAIMS, iss: 'https://idp.example.test' })],
      ['for another project than its issuer', token({ ...CLAIMS, aud: 'app-b' })],
      ['for no project', token({ iss: 'https://securetoken.google.com/', aud: '' })],
      ['without claims', token({})],
      ['without a signature', token(CLAIMS, '')],
      ['that is a renewal token', RENEWAL],
    ] as const) {
      const send = vendorBrowser(
        lab,
        scanBrowser(() => []),
        [other],
      )
      const asked = { url: LOOKUP_URL, body: JSON.stringify({ idToken: other }) }
      assert.match(await send(asked), /^sign_in_service_refused/, what)
    }
    assert.deepEqual(lab.came, [])
  })
  test('takes no token with another secret inside', async t => {
    const lab = await startReviewLab(t)
    // Its signature is text a page may choose, and the secret stands in it as it is.
    const [head, claims] = ID_TOKEN.split('.')
    assert.match(await read(lab, `${head}.${claims}.${SESSION}0`), /^sign_in_service_refused/)
    assert.deepEqual(lab.came, [])
  })
})

describe('what else of a request reaches a host of the lab', () => {
  test('a header the library writes stays with Kovo, and one a page adds is searched', async t => {
    const lab = await startReviewLab(t)
    const ask = (headers: Record<string, string>) =>
      vendorBrowser(lab, { kind: 'sign_in', turns: OUTSIDE_SCAN, typed: () => TYPED })({
        ...{ url: SIGN_IN_URL, body: RIGHT, headers },
      })
    assert.equal(await ask({ 'x-client-version': `Chrome/${ADA.password}` }), 'answered 200')
    assert.deepEqual(
      lab.came.map(({ headers }) => JSON.stringify(headers).includes(ADA.password)),
      [false],
    )
    assert.match(await ask({ 'x-note': ADA.password }), /^sign_in_service_refused/)
    assert.match(await ask({ [`x-${ADA.password}`]: '1' }), /^sign_in_service_refused/)
    assert.equal(lab.came.length, 1)
  })

  test("the lab's Google at `oauth2.googleapis.com` gets no password and no token", async t => {
    const lab = await startReviewLab(t, came =>
      came.path.includes('signIn')
        ? { body: JSON.stringify({ idToken: ID_TOKEN, refreshToken: RENEWAL }) }
        : {},
    )
    const send = vendorBrowser(lab, { kind: 'sign_in', turns: OUTSIDE_SCAN, typed: () => TYPED })
    assert.equal(await send({ url: SIGN_IN_URL, body: RIGHT }), 'answered 200')
    for (const secret of [ADA.password, ID_TOKEN, RENEWAL])
      assert.match(
        await send({
          url: 'https://oauth2.googleapis.com/token',
          body: JSON.stringify({ secret }),
        }),
        /^persona_secret_in_request/,
      )
    assert.equal(lab.came.length, 1)
  })
})

const APP = 'https://app-a.example'
const OUTSIDE = 'https://parts.example.test'
const SECRET: SignInStepIntent = { kind: 'secret', typed: ADA.password, account: ADA.email }
let hops = 0
/** The judge of a sign-in page's requests. */
function judged() {
  const gate = new SignInCustodyGate({ allowLocalLab: true })
  gate.beginAnonymous()
  const ask = async (
    { url, method = 'POST', body }: Asked,
    lines: readonly (readonly [string, string])[] = [],
  ) => {
    const at = new URL(url)
    const destination: SignInDestination =
      at.origin === APP ? 'exact' : at.origin === OUTSIDE ? 'other' : 'account_service'
    const read = await readSignInRequest({
      ...{ id: `hop-${++hops}`, method, url: at, destination, target: 'subresource' },
      headers: asRawCallerHeaders({}),
      body: body === undefined ? { kind: 'none' } : { kind: 'bytes', bytes: Buffer.from(body) },
      sentBy: 'app_page',
      declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
    })
    const request = { ...read, headers: toLosslessHeaderList([...read.headers, ...lines]) }
    const ruling = await gate.onBeforeRequest(request)
    const why = ruling.kind === 'refuse' ? ruling.reason : 'left'
    const answer = (status: number, values: string[] = []) =>
      gate.onBeforeResponse(request, {
        ...{ kind: 'answered', status, redirect: null },
        delivery: { kind: 'tokens', idTokens: values.slice(0, 1), refreshTokens: values.slice(1) },
      })
    return { request, why, answer }
  }
  return { gate, ask }
}
const signsIn: Asked = { url: SIGN_IN_URL, body: RIGHT }

describe('the judge of a page that signed in at the service', () => {
  test('the request with the password ends with its step, and no other request does', async () => {
    const { gate, ask } = judged()
    const ends = await gate.withSubmit(SECRET, 5, async () => {
      const { request, why } = await ask(signsIn)
      assert.equal(why, 'left')
      const other = await ask({
        url: 'https://identitytoolkit.googleapis.com/v1/projects',
        method: 'GET',
      })
      assert.deepEqual(gate.endsWith(other.request), [])
      const signals = gate.endsWith(request)
      assert.deepEqual(
        signals.map(({ aborted }) => aborted),
        [false],
      )
      return signals
    })
    assert.deepEqual(
      ends.map(({ aborted }) => aborted),
      [true],
    )
  })

  test('an outside host gets no token however it is written, and any address without one', async () => {
    const { gate, ask } = judged()
    await gate.withSubmit(SECRET, 5, async () => {
      ;(await ask(signsIn)).answer(200, [ID_TOKEN, RENEWAL])
      const read = async (path: string, lines: [string, string][] = []) =>
        (await ask({ url: `${OUTSIDE}/${path}`, method: 'GET' }, lines)).why
      const escaped = RENEWAL.replace('r', '%72')
      assert.match(await read(`a/${escaped}/b`), /only the app and that service get/)
      // The first of two lines of one name counts like the last.
      const twice: [string, string][] = [
        ['x-note', RENEWAL],
        ['x-note', 'other'],
      ]
      assert.match(await read('', twice), /only the app and that service get/)
      assert.match(await read(`${escaped}/%zz`), /malformed percent escape/)
      assert.equal(await read('logo%20small.png?size=100%25', [['x-note', 'other']]), 'left')
    })
  })

  test('the hand-off has its token in the query or the body, and in no path', async () => {
    for (const [asked, leaves] of [
      [{ url: `${APP}/api/session?token=${ID_TOKEN}` }, true],
      [{ url: `${APP}/api/session`, body: JSON.stringify({ idToken: ID_TOKEN }) }, true],
      [{ url: `${APP}/api/session/${ID_TOKEN}` }, false],
    ] as const) {
      const { gate, ask } = judged()
      await gate.withSubmit(SECRET, 5, async () => {
        ;(await ask(signsIn)).answer(200, [ID_TOKEN])
        const { why } = await ask(asked)
        if (leaves) assert.equal(why, 'left', asked.url)
        else
          assert.match(
            why,
            /as a value of its query or body, and one that a script sends with the account.s user id and its email address in place of the token, as two whole values of its query or body$/,
          )
      })
    }
  })
})

test('an address in a log hides a token, also one written with escapes', () => {
  const at = (path: string) => shownAddress(`${APP}${path}`, [ID_TOKEN, RENEWAL])
  assert.equal(at(`/api/session/${ID_TOKEN}`), `${APP}/api/session/[redacted]`)
  assert.equal(at(`/api/${RENEWAL.replace('r', '%72')}`), `${APP}/[redacted]`)
  assert.equal(at('/api/logo%20small'), `${APP}/api/logo%20small`)
  assert.equal(shownPath(`/s/${ID_TOKEN}/x`, [ID_TOKEN]), '/s/[redacted]/x')
})

test('nothing of the password is in what a refused request says', async t => {
  const lab = await startReviewLab(t)
  const send = vendorBrowser(
    lab,
    scanBrowser(() => [ADA.password]),
  )
  const said = await send({ url: LOOKUP_URL, body: JSON.stringify({ idToken: ADA.password }) })
  assert.ok(!said.includes(ADA.password), said)
  assert.deepEqual(holding(lab, ADA.password), [])
})
