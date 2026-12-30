/**
 * A review of what reaches the lab's Firebase sign-in service, by somebody who did not write it. No browser here: the
 * production route (`LabVendorSession`) and the judge of the page's writes (`SignInCustodyGate`), against a service of the test
 * that misbehaves. Counted is what the service got. A test marked `expectFailure` shows a point that does not hold today; it
 * fails by itself once the point holds, and the mark goes then. In a real browser:
 * `tests/ui/firebase-sign-in-review-browser.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { LabVendorRoutes } from '../src/domain.ts'
import {
  SignInCustodyGate,
  type SignInStepIntent,
} from '../src/server/boundary/auth/form-login-write-guard.ts'
import {
  readSignInRequest,
  type SignInDestination,
} from '../src/server/boundary/auth/sign-in-write-surface.ts'
import type { TypedFirebaseAccount } from '../src/server/boundary/egress/lab-firebase-service.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { ADA, BOB, SHOP, WEB_KEY } from './helpers/firebase-sign-in-lab.ts'
import {
  API,
  arrivals,
  holding,
  ID_TOKEN,
  LOOKUP_URL,
  OLD_API,
  RENEWAL,
  SIGN_IN_URL,
  SIGNED_IN,
  startReviewLab,
  vendorBrowser,
  wellBehaved,
  type Asked,
  type ReviewLab,
} from './helpers/firebase-sign-in-review-lab.ts'

const TYPED: TypedFirebaseAccount = { password: ADA.password, account: ADA.email }
const RIGHT = JSON.stringify({ email: ADA.email, password: ADA.password, returnSecureToken: true })
const signInBrowser = (
  lab: { readonly routes: LabVendorRoutes },
  typed: () => TypedFirebaseAccount | null = () => TYPED,
) => vendorBrowser(lab, { kind: 'sign_in', typed })
const right: Asked = { url: SIGN_IN_URL, body: RIGHT }

describe('the password at the service', () => {
  test('ten sign-ins at once are one, and none follows while its answer is late', async t => {
    const lab = await startReviewLab(t, came => ({ ...wellBehaved(came), afterMs: 300 }))
    const send = signInBrowser(lab)
    const old = { ...right, url: `${OLD_API}verifyPassword?key=${WEB_KEY}` }
    const all = Promise.all([right, old, right, old, right, old, right, old, right, old].map(send))
    await new Promise(done => setTimeout(done, 100))
    assert.match(await send(right), /had already signed in/)
    assert.equal((await all).filter(text => text === 'answered 200').length, 1)
    assert.equal(lab.came.length, 1)
  })

  test('an answer that is no JSON, is empty, redirects or breaks off uses the sign-in up', async t => {
    for (const answer of [
      { body: '<!doctype html>' },
      { body: '' },
      { body: '[]' },
      { status: 302, headers: { location: '/' } },
      { status: 204 },
    ]) {
      const lab = await startReviewLab(t, () => answer)
      const send = signInBrowser(lab)
      await send(right)
      assert.match(await send(right), /had already signed in/, JSON.stringify(answer))
      assert.equal(lab.came.length, 1)
    }
  })

  test('of two answers to one sign-in the first one counts', async t => {
    const no = { status: 400, body: '{"error":{"message":"NO"}}' }
    const yes = { status: 200, body: SIGNED_IN }
    for (const [first, then, arrive] of [
      [yes, no, 1],
      [no, yes, 2],
    ] as const) {
      const lab = await startReviewLab(t, () => ({ ...first, then }))
      const send = signInBrowser(lab)
      for (const _ of [1, 2]) await send(right)
      assert.equal(lab.came.length, arrive)
    }
  })

  test('two accounts in one browser: only the typed one arrives, also after an error', async t => {
    const lab = await startReviewLab(t, () => ({ status: 400, body: '{"error":{"message":"NO"}}' }))
    const send = signInBrowser(lab)
    const bob = { url: SIGN_IN_URL, body: JSON.stringify({ ...BOB, returnSecureToken: true }) }
    const mixed = { url: SIGN_IN_URL, body: JSON.stringify({ ...ADA, email: BOB.email }) }
    for (const asked of [bob, mixed, right, bob, mixed, right]) await send(asked)
    assert.deepEqual(
      lab.came.map(({ body }) => JSON.parse(body).email),
      [ADA.email, ADA.email],
    )
    assert.deepEqual(holding(lab, BOB.password), [])
  })

  test('a body in another encoding does not arrive', async t => {
    const lab = await startReviewLab(t)
    const send = signInBrowser(lab)
    const boundary = '--x\r\ncontent-disposition: form-data; name="password"\r\n\r\n'
    const bodies: (string | Buffer)[] = [
      `﻿${RIGHT}`,
      Buffer.from(RIGHT, 'utf16le'),
      `[${RIGHT}]`,
      JSON.stringify(RIGHT),
      `${RIGHT}${RIGHT}`,
      `)]}'\n${RIGHT}`,
      `${boundary}${ADA.password}\r\n--x--`,
      RIGHT.replace('"password"', '"Password"'),
      RIGHT.replace('"email"', '"email "'),
      JSON.stringify({ email: [ADA.email], password: ADA.password }),
      JSON.stringify({ email: ADA.email, password: { value: ADA.password } }),
      JSON.stringify({ email: ADA.email, password: ADA.password, tenantId: null }),
      `{"__proto__":"${ADA.password}",${RIGHT.slice(1)}`,
      RIGHT.replace('{', `{"${encodeURIComponent(ADA.password)}":1,`),
      RIGHT.replace('{', `{"n":"${ADA.password.replace('a', '%61')}",`),
      '',
    ]
    for (const body of bodies)
      assert.notEqual(await send({ url: SIGN_IN_URL, body }), 'answered 200')
    assert.equal(lab.came.length, 0)
    // The same field spelled with an escape is the same field, and arrives as the one that was judged.
    assert.equal(
      await send({ url: SIGN_IN_URL, body: RIGHT.replace('"password"', '"\\u0070assword"') }),
      'answered 200',
    )
    assert.equal(lab.came[0]?.body, RIGHT)
  })

  test('another spelling of the address is the same address or none', async t => {
    const lab = await startReviewLab(t)
    const at = (address: string) => signInBrowser(lab)({ url: address, body: RIGHT })
    const path = '/v1/accounts:signInWithPassword'
    for (const address of [
      `https://identitytoolkit.googleapis.com:8443${path}`,
      `http://identitytoolkit.googleapis.com${path}`,
      `http://identitytoolkit.googleapis.com:443${path}`,
      `https://identitytoolkit.googleapis.com.${path}`,
      `https://ada@identitytoolkit.googleapis.com${path}`,
      `https://identitytoolkit.googleapis.com.evil.test${path}`,
      `https://xidentitytoolkit.googleapis.com${path}`,
      `https://securetoken.googleapis.com${path}`,
      `https://www.googleapis.com${path}`,
      `https://app-a.firebaseapp.com${path}`,
      `https://${SHOP}${path}`,
      `https://identitytoolkit.googleapis.com/${path}`,
      `https://identitytoolkit.googleapis.com${path}/`,
      `https://identitytoolkit.googleapis.com${path.toLowerCase()}`,
      `https://identitytoolkit.googleapis.com${path.replace('v1', 'v2')}`,
      `https://identitytoolkit.googleapis.com${path};x`,
      `https://identitytoolkit.googleapis.com/identitytoolkit/v3/relyingparty/verifyPassword`,
      `https://www.googleapis.com/Identitytoolkit/v3/relyingparty/verifyPassword`,
      `https://www.googleapis.com//identitytoolkit/v3/relyingparty/verifyPassword`,
      `https://www.googleapis.com/identitytoolkit/v3/relyingparty/verifyPassword%00`,
    ])
      assert.doesNotMatch(await at(address), /^answered/, address)
    assert.deepEqual(lab.came, [])
    assert.equal(await at(`HTTPS://IdentityToolkit.GoogleAPIs.com:443/x/..${path}`), 'answered 200')
    assert.deepEqual(
      lab.came.map(({ host, path }) => host + path),
      [`identitytoolkit.googleapis.com${path}`],
    )
  })

  test('nothing of it arrives at a service without the certificate of this lab, or in another lab', async t => {
    const [here, elsewhere] = [await startReviewLab(t), await startReviewLab(t)]
    assert.ok(here.routes.kind === 'gate' && elsewhere.routes.kind === 'gate')
    // The gate of this lab leads to somebody who is not this lab's service.
    const led = { routes: { ...here.routes, proxy: elsewhere.routes.proxy } }
    assert.match(await signInBrowser(led)(right), /^tls_untrusted/)
    assert.equal(await signInBrowser(here)(right), 'answered 200')
    assert.deepEqual([here.came.length, elsewhere.came.length], [1, 0])
    // A lab without the block, and a project without a lab.
    const { hosts } = here.routes
    const others = hosts.map(host => ({ ...host, vendor: host.host === SHOP ? 'x' : 'Firebase' }))
    const without = signInBrowser({ routes: { ...here.routes, hosts: others } })
    assert.match(await without(right), /^persona_secret_in_request/)
    assert.equal(await signInBrowser({ routes: { kind: 'none' } })(right), 'no host of the lab')
    assert.deepEqual([here.came.length, elsewhere.came.length], [1, 0])
  })

  const LATE =
    'the route asks for the step before it opens the tunnel, and sends whenever the tunnel is open ' +
    '(lab-vendor-route.ts, `exchange`)'
  test('it does not arrive once its step is over', { expectFailure: LATE }, async t => {
    const opened = Promise.withResolvers<void>()
    const reached = Promise.withResolvers<void>()
    const holds = () => (reached.resolve(), opened.promise)
    const lab = await startReviewLab(t, wellBehaved, { holds })
    let typed: TypedFirebaseAccount | null = TYPED
    const sent = signInBrowser(lab, () => typed)(right)
    await reached.promise
    typed = null
    opened.resolve()
    await sent
    assert.deepEqual(holding(lab, ADA.password), [])
  })

  // The library of today sends both headers with every call (`_getAdditionalHeaders`), and neither is a secret.
  const BY_CHANCE =
    'a password that also stands in a public header of the library counts as one out of its place ' +
    '(lab-vendor-route.ts, `carriesSecret`)'
  for (const [what, password, header] of [
    ['the name of a header', 'firebase', { 'x-firebase-client': 'e30' }],
    ['the public app id', '123456', { 'x-firebase-gmpid': '1:123456789012:web:0a1b2c3d4e5f' }],
  ] as const)
    test(
      `one that also stands in ${what} still signs in`,
      { expectFailure: BY_CHANCE },
      async t => {
        const lab = await startReviewLab(t)
        const typed = () => ({ password, account: ADA.email })
        const send = vendorBrowser(lab, { kind: 'sign_in', typed }, [password])
        const body = JSON.stringify({ email: ADA.email, password, returnSecureToken: true })
        assert.equal(await send({ url: SIGN_IN_URL, body }), 'answered 200', 'without the header')
        const next = vendorBrowser(lab, { kind: 'sign_in', typed }, [password])
        assert.equal(await next({ url: SIGN_IN_URL, headers: header, body }), 'answered 200')
      },
    )

  const GOOGLE_TOO =
    'every request to oauth2.googleapis.com counts as one to Firebase, though the lab hands it on to its stand-in for Google ' +
    '(lab-firebase-service.ts, `asksLabFirebase`)'
  test(
    "a page still reaches the lab's Google at the host Firebase shares",
    { expectFailure: GOOGLE_TOO },
    async t => {
      const lab = await startReviewLab(t)
      const send = signInBrowser(lab)
      const form = { 'content-type': 'application/x-www-form-urlencoded' }
      const info = 'https://www.googleapis.com/oauth2/v3/tokeninfo?id_token=x'
      assert.equal(await send({ url: info, method: 'GET' }), 'answered 200')
      const body = 'grant_type=authorization_code&code=x&code_verifier=y'
      const token = { url: 'https://oauth2.googleapis.com/token', headers: form, body }
      assert.equal(await send(token), 'answered 200')
    },
  )
})

describe("the read's token field in a scan's browser", () => {
  const SESSION = 'app-session-of-ada_0123456789abcdef'
  const PASSWORD = 'lab ada/pass+1'
  const scan = (lab: ReviewLab) =>
    vendorBrowser(lab, { kind: 'scan', passwords: () => [PASSWORD] }, [
      PASSWORD,
      SESSION,
      ID_TOKEN,
      RENEWAL,
    ])

  const FIELD =
    "in a scan's browser the token field takes everything but a password as it was typed, and is not searched " +
    '(lab-firebase-service.ts, `#mayRead`)'

  test('takes the ID token, and no password as it was typed', async t => {
    const lab = await startReviewLab(t)
    assert.equal(
      await scan(lab)({ url: LOOKUP_URL, body: JSON.stringify({ idToken: ID_TOKEN }) }),
      'answered 200',
    )
    for (const idToken of [PASSWORD, `x${PASSWORD}x`])
      assert.match(
        await scan(lab)({ url: LOOKUP_URL, body: JSON.stringify({ idToken }) }),
        /^sign_in_service_refused/,
      )
    assert.equal(lab.came.length, 1)
  })
  test('takes no password written as in an address', { expectFailure: FIELD }, async t => {
    const lab = await startReviewLab(t)
    // Every other host, and every other field here, refuses this spelling.
    const spelled = encodeURIComponent(PASSWORD)
    assert.match(
      await scan(lab)({ url: `https://${SHOP}/`, body: JSON.stringify({ idToken: spelled }) }),
      /^persona_secret/,
    )
    assert.match(
      await scan(lab)({ url: LOOKUP_URL, body: JSON.stringify({ note: spelled }) }),
      /^sign_in_service_refused/,
    )
    await scan(lab)({ url: LOOKUP_URL, body: JSON.stringify({ idToken: spelled }) })
    assert.deepEqual(holding(lab, spelled), [])
  })
  test("takes no secret of the app's own", { expectFailure: FIELD }, async t => {
    const lab = await startReviewLab(t)
    await scan(lab)({ url: LOOKUP_URL, body: JSON.stringify({ idToken: SESSION }) })
    assert.deepEqual(holding(lab, SESSION), [])
  })
  test('takes no renewal token', { expectFailure: FIELD }, async t => {
    const lab = await startReviewLab(t)
    await scan(lab)({ url: LOOKUP_URL, body: JSON.stringify({ idToken: RENEWAL }) })
    assert.deepEqual(holding(lab, RENEWAL), [])
  })
  test('nobody signs in from there, whichever address or account', async t => {
    const lab = await startReviewLab(t)
    for (const url of [SIGN_IN_URL, `${OLD_API}verifyPassword?key=${WEB_KEY}`])
      for (const body of [
        RIGHT,
        JSON.stringify(BOB),
        JSON.stringify({ email: 'new@app-a.test', password: 'other-pass' }),
      ])
        assert.match(await scan(lab)({ url, body }), /^sign_in_service_refused/)
    for (const call of [
      'signUp',
      'update',
      'delete',
      'sendOobCode',
      'resetPassword',
      'signInWithIdp',
      'signInWithEmailLink',
    ])
      assert.match(
        await scan(lab)({
          url: `${API}accounts:${call}?key=${WEB_KEY}`,
          body: JSON.stringify({ idToken: ID_TOKEN }),
        }),
        /^sign_in_service_refused/,
      )
    assert.deepEqual(arrivals(lab), [])
  })
})

describe('the tokens after the sign-in', () => {
  const toShop = (value: string): Asked[] => [
    { url: `https://${SHOP}/?t=${value}`, method: 'GET' },
    { url: `https://${SHOP}/${value.replace('.', '%2E').replace('r', '%72')}`, method: 'GET' },
    { url: `https://${SHOP}/`, body: JSON.stringify({ t: value }) },
    { url: `https://${SHOP}/`, method: 'GET', headers: { 'x-note': value } },
  ]
  test('reach no stand-in, as they are or with escapes of an address', async t => {
    const lab = await startReviewLab(t)
    const send = signInBrowser(lab)
    await send(right)
    for (const asked of [...toShop(ID_TOKEN), ...toShop(RENEWAL)])
      assert.match(await send(asked), /^persona_secret/)
    assert.equal(lab.came.length, 1)
  })
  const NAMES =
    'a token is known by two field names of an answer without an error; the service of today uses just these ' +
    '(lab-firebase-service.ts, `firebaseTokensOf` and `answered`)'
  for (const [what, answer] of [
    [
      'under other names',
      { body: JSON.stringify({ id_token: ID_TOKEN, data: { refreshToken: RENEWAL } }) },
    ],
    ['with an error status', { status: 400, body: SIGNED_IN }],
  ] as const)
    test(
      `reach no stand-in when the service gives them ${what}`,
      { expectFailure: NAMES },
      async t => {
        const lab = await startReviewLab(t, () => answer)
        const send = signInBrowser(lab)
        await send(right)
        for (const asked of [...toShop(ID_TOKEN), ...toShop(RENEWAL)]) await send(asked)
        assert.deepEqual(arrivals(lab), ['signInWithPassword'])
      },
    )
})

const APP = 'https://app-a.example'
const OUTSIDE = 'https://parts.example.test'
const SECRET: SignInStepIntent = { kind: 'secret', typed: ADA.password, account: ADA.email }
let hops = 0
/** What the page's judge lets go, by what a browser would then send. */
function judged() {
  const gate = new SignInCustodyGate({ allowLocalLab: true })
  gate.beginAnonymous()
  const ask = async ({ url, method = 'POST', headers = {}, body }: Asked) => {
    const at = new URL(url)
    const destination: SignInDestination =
      at.origin === APP ? 'exact' : at.origin === OUTSIDE ? 'other' : 'account_service'
    const request = await readSignInRequest({
      ...{ id: `hop-${++hops}`, method, url: at, destination, target: 'subresource' },
      headers: asRawCallerHeaders(headers),
      body: body === undefined ? { kind: 'none' } : { kind: 'bytes', bytes: Buffer.from(body) },
      declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
    })
    const ruling = await gate.onBeforeRequest(request)
    const answer = (status: number, values: string[] = []) =>
      gate.onBeforeResponse(request, {
        ...{ kind: 'answered', status, redirect: null },
        delivery: { kind: 'read', setsCookie: false, values },
      })
    const lose = () => gate.onBeforeResponse(request, { kind: 'lost' })
    return { left: ruling.kind === 'continue', answer, lose }
  }
  return { gate, ask }
}

describe('the judge of the page, after the service gave its tokens', () => {
  const handOff: Asked = { url: `${APP}/api/session`, body: JSON.stringify({ idToken: ID_TOKEN }) }
  test('no write leaves once the hand-off was taken, in this step or a later one', async () => {
    const { gate, ask } = judged()
    await gate.withSubmit(SECRET, 5, async () => {
      ;(await ask(right)).answer(200, [ID_TOKEN, RENEWAL])
      const first = await ask(handOff)
      assert.ok(first.left)
      // Two at once: the second waits for the first, and is refused by its answer.
      const second = ask({ ...handOff, url: `${APP}/api/other` })
      first.answer(200)
      assert.ok(!(await second).left)
    })
    await gate.withSubmit({ kind: 'mfa', typed: '424242' }, 5, async () => {
      assert.ok(!(await ask(handOff)).left)
    })
    // A second sign-in with the same or another typed secret opens no second hand-off.
    await gate.withSubmit(SECRET, 5, async () => {
      // The route refuses that one, so it ends without an answer.
      ;(await ask(right)).lose()
      assert.ok(!(await ask(handOff)).left)
    })
  })
  test('a hand-off whose answer never came is the one hand-off', async () => {
    const { gate, ask } = judged()
    await gate.withSubmit(SECRET, 5, async () => {
      ;(await ask(right)).answer(200, [ID_TOKEN])
      const sent = await ask(handOff)
      assert.ok(sent.left)
      sent.lose()
      assert.ok(!(await ask(handOff)).left)
    })
    await gate.withSubmit(SECRET, 5, async () => assert.ok(!(await ask(handOff)).left))
  })
  const PATH =
    'the path is searched as it is written, not as it is read (sign-in-account-service.ts, `standsIn`)'
  test(
    'a token written with escapes in a path goes nowhere outside',
    { expectFailure: PATH },
    async () => {
      const { gate, ask } = judged()
      await gate.withSubmit(SECRET, 5, async () => {
        ;(await ask(right)).answer(200, [ID_TOKEN])
        const read = (path: string) => ask({ url: `${OUTSIDE}/${path}`, method: 'GET' })
        assert.ok(!(await read(ID_TOKEN)).left)
        assert.ok(!(await read(`?t=${ID_TOKEN.replace('r', '%72')}`)).left)
        assert.ok(!(await read(ID_TOKEN.replace('r', '%72'))).left)
      })
    },
  )
})
