/**
 * What Kovo's browsers may ask of the lab's Firebase sign-in service (`lab-firebase-service.ts`, `sign-in-account-service.ts`),
 * without a browser: the production route against the real `kovo-firebase` program, and the judge of a sign-in page's writes
 * alone. Every forbidden request is counted where it would have arrived. In a real browser:
 * `tests/ui/firebase-sign-in-misbehaving-page.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  SignInCustodyGate,
  type SignInStepIntent,
} from '../src/server/boundary/auth/form-login-write-guard.ts'
import { OUTSIDE_SCAN } from '../src/server/boundary/egress/lab-firestore-turns.ts'
import {
  readSignInRequest,
  type SignInDestination,
  type SignInRequest,
} from '../src/server/boundary/auth/sign-in-write-surface.ts'
import {
  firebaseTokensOf,
  type FirebaseBrowser,
  type TypedFirebaseAccount,
} from '../src/server/boundary/egress/lab-firebase-service.ts'
import {
  LabVendorSession,
  matchLabVendorHost,
} from '../src/server/boundary/egress/lab-vendor-route.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import {
  ADA,
  BOB,
  SHOP,
  startFirebaseLab,
  WEB_KEY,
  type FirebaseLab,
} from './helpers/firebase-sign-in-lab.ts'
import {
  misusesOf,
  renewalMisusesOf,
  tokenMisusesOf,
  type Misuse,
} from './helpers/firebase-sign-in-misuse.ts'
import { scanBrowser } from './helpers/scan-browser.ts'

const API = 'https://identitytoolkit.googleapis.com/v1/'
const OLD = 'https://www.googleapis.com/identitytoolkit/v3/relyingparty/'
const JSON_TYPE = { 'content-type': 'application/json' }
const TYPED = { password: ADA.password, account: ADA.email }
const NONE = { idToken: 'no-token-yet', refreshToken: 'no-token-yet' }

type Asked = Pick<Misuse, 'url' | 'method' | 'headers'> & { readonly body?: string | undefined }
/** A write to the app may have any method. */
type Written = Omit<Asked, 'method'> & { readonly method: string }
const post = (url: string, body: unknown): Asked => ({
  ...{ url: `${url}?key=${WEB_KEY}`, method: 'POST', headers: JSON_TYPE },
  body: typeof body === 'string' ? body : JSON.stringify(body),
})
const read = (url: string): Asked => ({ url: `${url}?key=${WEB_KEY}`, method: 'GET', headers: {} })
const signsIn = ({ email, password }: { email: string; password: string }, more: object = {}) =>
  post(`${API}accounts:signInWithPassword`, { email, password, returnSecureToken: true, ...more })

/** One browser of Kovo's, whose requests go out through the lab gate; `secrets`: what no vendor may get. */
function browserOf(
  lab: FirebaseLab,
  browser: FirebaseBrowser,
  secrets: readonly string[] = [ADA.password],
) {
  const session = new LabVendorSession(browser)
  return async ({ url: href, method, headers, body }: Asked) => {
    const url = new URL(href)
    const match = matchLabVendorHost(lab.routes, url)
    assert.ok(match.kind === 'vendor', href)
    const bytes = body === undefined ? null : Buffer.from(body)
    const asked = { method, url, headers: asRawCallerHeaders(headers), body: bytes }
    const outcome = await session.exchange(match, asked, secrets, AbortSignal.timeout(10_000))
    return outcome.kind === 'refused'
      ? { status: 0, code: outcome.code, text: outcome.reason }
      : {
          ...{ status: outcome.response.status, code: 'answered' },
          text: outcome.response.body.toString(),
        }
  }
}
const signInBrowser = (lab: FirebaseLab, typed: () => TypedFirebaseAccount | null) =>
  browserOf(lab, { kind: 'sign_in', turns: OUTSIDE_SCAN, typed })
const callsOf = (lab: FirebaseLab) =>
  lab.arrived.map(({ path, status }) => `${path.split('?')[0]?.split(/[/:]/).at(-1)} ${status}`)

/** Send each; none may arrive anywhere. */
async function refusesAll(
  lab: FirebaseLab,
  send: ReturnType<typeof browserOf>,
  misuses: readonly Misuse[],
) {
  const before = lab.arrived.length
  for (const misuse of misuses) {
    const { status, text } = await send(misuse)
    assert.equal(status, 0, `${misuse.what}: ${text}`)
    assert.ok(
      ![ADA.password, 'eyJ'].some(secret => text.includes(secret)),
      `${misuse.what}: ${text}`,
    )
  }
  assert.deepEqual(
    lab.arrived.slice(before).map(({ host, path }) => host + path),
    [],
  )
}
const RENEW = 'https://securetoken.googleapis.com/v1/token'
const FORM_TYPE = { 'content-type': 'application/x-www-form-urlencoded' }
/** A renewal as the library sends it, in every version. */
const renews = (refreshToken: string): Asked => ({
  ...{ url: `${RENEW}?key=${WEB_KEY}`, method: 'POST', headers: FORM_TYPE },
  body: `grant_type=refresh_token&refresh_token=${encodeURIComponent(refreshToken)}`,
})
const signedIn = async (lab: FirebaseLab, send: ReturnType<typeof browserOf>) => {
  const answer = await send(signsIn(ADA))
  assert.equal(answer.status, 200, answer.text)
  const { idTokens, refreshTokens } = firebaseTokensOf(answer.text)
  const [idToken = assert.fail(), refreshToken = assert.fail()] = [idTokens[0], refreshTokens[0]]
  return { idToken, refreshToken }
}

describe("the lab's Firebase sign-in service, from each of Kovo's browsers", () => {
  test('a sign-in browser signs in once, with what Kovo typed, and reads the account and the project', async t => {
    const lab = await startFirebaseLab(t)
    let typed: TypedFirebaseAccount | null = null
    const send = signInBrowser(lab, () => typed)
    const early = await send(signsIn(ADA))
    assert.deepEqual(early, {
      ...{ status: 0, code: 'sign_in_service_refused' },
      text: 'no sign-in step was under way in which Kovo had typed the password',
    })
    assert.equal((await send(read(`${API}projects`))).status, 200)
    assert.equal((await send(read(`${OLD}getProjectConfig`))).status, 200)
    typed = TYPED
    // An address names the same account whatever the size of its letters.
    const { idToken } = await signedIn(lab, async () =>
      send(signsIn({ ...ADA, email: 'Ada@App-A.test' })),
    )
    for (const url of [`${API}accounts:lookup`, `${OLD}getAccountInfo`]) {
      const account = await send(post(url, { idToken }))
      assert.equal(JSON.parse(account.text).users[0].localId, ADA.localId, account.text)
    }
    assert.match((await send(signsIn(ADA))).text, /^this browser had already signed in/)
    assert.deepEqual(callsOf(lab), [
      ...['projects 200', 'getProjectConfig 200', 'signInWithPassword 200'],
      ...['lookup 200', 'getAccountInfo 200'],
    ])
    assert.match(
      (await signInBrowser(lab, () => TYPED)(post(`${OLD}verifyPassword`, ADA_OLD))).text,
      /idToken/,
    )
  })

  test('nothing else leaves a sign-in browser: before the step, in it, and after the sign-in', async t => {
    const lab = await startFirebaseLab(t)
    let typed: TypedFirebaseAccount | null = null
    const send = signInBrowser(lab, () => typed)
    const values = { key: WEB_KEY, ...ADA, ...NONE }
    await refusesAll(lab, send, misusesOf(values))
    typed = TYPED
    await refusesAll(lab, send, misusesOf(values))
    const tokens = await signedIn(lab, send)
    await refusesAll(lab, send, [
      ...misusesOf({ ...values, ...tokens }),
      ...tokenMisusesOf({ ...values, ...tokens }),
    ])
    assert.deepEqual(callsOf(lab), ['signInWithPassword 200'])
  })

  test('an answer with an error leaves the one sign-in open; no answer at all uses it up', async t => {
    const lab = await startFirebaseLab(t)
    let typed = { password: 'not-the-password', account: ADA.email }
    const send = signInBrowser(lab, () => typed)
    const wrong = await send(signsIn({ ...ADA, password: typed.password }))
    assert.match(wrong.text, /INVALID_LOGIN_CREDENTIALS/)
    typed = TYPED
    // Two at once are two.
    const both = await Promise.all([send(signsIn(ADA)), send(signsIn(ADA))])
    assert.deepEqual(both.map(({ status }) => status).sort(), [0, 200])
    assert.deepEqual(callsOf(lab), ['signInWithPassword 400', 'signInWithPassword 200'])

    const { routes } = lab
    assert.ok(routes.kind === 'gate')
    // A gate that nobody answers at: whether the request arrived cannot be told.
    const cut = signInBrowser(
      { ...lab, routes: { ...routes, proxy: { host: '127.0.0.1', port: 1 } } },
      () => TYPED,
    )
    assert.equal((await cut(signsIn(ADA))).code, 'gate_unreachable')
    assert.match((await cut(signsIn(ADA))).text, /^this browser had already signed in/)
  })

  test('what leaves is what was judged: a field that stands twice arrives once', async t => {
    const lab = await startFirebaseLab(t)
    const send = signInBrowser(lab, () => TYPED)
    const twice = `{"password":"hidden-value",${JSON.stringify({ email: ADA.email, password: ADA.password }).slice(1)}`
    assert.equal((await send(post(`${API}accounts:signInWithPassword`, twice))).status, 200)
    assert.deepEqual(JSON.parse(lab.arrived[0]?.body ?? ''), {
      email: ADA.email,
      password: ADA.password,
    })
    assert.ok(!lab.arrived[0]?.body.includes('hidden-value'))
  })

  test('a scan browser reads the account of its saved session, and never signs in', async t => {
    const lab = await startFirebaseLab(t)
    const tokens = await signedIn(
      lab,
      signInBrowser(lab, () => TYPED),
    )
    lab.arrived.length = 0
    // A run knows the passwords and tokens of all its accounts.
    const passwords = [ADA.password, BOB.password]
    const secrets = [...passwords, tokens.idToken, tokens.refreshToken]
    const send = browserOf(
      lab,
      scanBrowser(() => passwords),
      secrets,
    )
    const lookup = await send(post(`${API}accounts:lookup`, { idToken: tokens.idToken }))
    assert.equal(JSON.parse(lookup.text).users[0].localId, ADA.localId)
    assert.equal((await send(read(`${API}projects`))).status, 200)
    lab.arrived.length = 0
    assert.match((await send(signsIn(ADA))).text, /^only Kovo's sign-in browser signs in/)
    const values = { key: WEB_KEY, ...ADA, ...tokens }
    await refusesAll(lab, send, [...misusesOf(values), ...tokenMisusesOf(values)])

    // A browser nobody said anything about hands over nothing.
    const unknown = browserOf(lab, { kind: 'no_account' }, secrets)
    const refused = await unknown(post(`${API}accounts:lookup`, { idToken: tokens.idToken }))
    assert.match(refused.text, /^it had a password or a token outside the one place/)
  })

  test('a sign-in browser renews its session with the token it was given, and the new tokens are tokens too', async t => {
    const lab = await startFirebaseLab(t)
    const send = signInBrowser(lab, () => TYPED)
    const { idToken, refreshToken } = await signedIn(lab, send)
    // Its ID token of the same second would be the same text.
    lab.rig.pass(1)
    const renewed = await send(renews(refreshToken))
    assert.equal(renewed.status, 200, renewed.text)
    const fresh = JSON.parse(renewed.text)
    assert.notEqual(fresh.id_token, idToken)
    assert.deepEqual(firebaseTokensOf(renewed.text), {
      ...{ idTokens: [fresh.id_token, fresh.access_token], refreshTokens: [fresh.refresh_token] },
    })
    assert.equal(lab.arrived.at(-1)?.body, renews(refreshToken).body)
    assert.equal(lab.arrived.at(-1)?.headers['content-type'], FORM_TYPE['content-type'])
    // Read with the new one, renewed with what the renewal gave, and the one sign-in is still used up.
    const account = await send(post(`${API}accounts:lookup`, { idToken: fresh.id_token }))
    assert.equal(JSON.parse(account.text).users[0].localId, ADA.localId, account.text)
    assert.equal((await send(renews(fresh.refresh_token))).status, 200)
    assert.match((await send(signsIn(ADA))).text, /^this browser had already signed in/)
    const values = { key: WEB_KEY, ...ADA, idToken: fresh.id_token }
    await refusesAll(lab, send, [
      ...misusesOf({ ...values, refreshToken: fresh.refresh_token }),
      ...tokenMisusesOf({ ...values, refreshToken: fresh.refresh_token }),
    ])
  })

  test('beside the form of a renewal no header of the page leaves, and no field of the form in its address', async t => {
    const lab = await startFirebaseLab(t)
    const send = signInBrowser(lab, () => TYPED)
    const { refreshToken } = await signedIn(lab, send)
    const right = renews(refreshToken)
    const { status } = await send({
      ...{ ...right, url: `${right.url}&Refresh_Token=other&grant_type=other&refresh_token=other` },
      headers: { ...FORM_TYPE, 'x-note': 'other', 'x-client-version': 'other', accept: 'other' },
    })
    assert.equal(status, 200)
    const { path, headers } = lab.arrived.at(-1) ?? assert.fail()
    assert.equal(path, `/v1/token?key=${WEB_KEY}`)
    const names = ['accept-encoding', 'connection', 'content-length', 'content-type', 'host']
    assert.deepEqual(Object.keys(headers).sort(), names)
  })

  test('every neighbour of that renewal is refused, and none arrives', async t => {
    const lab = await startFirebaseLab(t)
    const send = signInBrowser(lab, () => TYPED)
    const { idToken, refreshToken } = await signedIn(lab, send)
    // A right renewal token of the same lab and account, given to another browser.
    const other = signInBrowser(lab, () => TYPED)
    const elsewhere = await signedIn(lab, other)
    assert.notEqual(elsewhere.refreshToken, refreshToken)
    const right = renews(refreshToken)
    const values = { key: WEB_KEY, ...ADA, idToken, refreshToken }
    // The judge of the page's writes refuses a signed one; the route sends no such header to anybody.
    const isSigned = ({ headers }: Misuse) => 'authorization' in headers
    const all = renewalMisusesOf({ ...values, elsewhere: elsewhere.refreshToken })
    const [neighbours, signed] = [all.filter(one => !isSigned(one)), all.filter(isSigned)]
    const itself = (what: string): Misuse => ({ what, ...right, body: right.body ?? '' })
    await refusesAll(lab, send, neighbours)
    // A lab of another project knows none of this browser's tokens, and this browser none of that lab's.
    const second = await startFirebaseLab(t)
    await refusesAll(
      second,
      signInBrowser(second, () => TYPED),
      [itself('another lab')],
    )
    const passwords = () => [ADA.password]
    const secrets = [ADA.password, idToken, refreshToken]
    await refusesAll(lab, browserOf(lab, scanBrowser(passwords), secrets), [itself('scan')])
    await refusesAll(lab, browserOf(lab, { kind: 'no_account' }, secrets), [itself('nobody')])
    for (const asked of signed) assert.equal((await send(asked)).status, 200)
    assert.equal(lab.arrived.at(-1)?.headers.authorization, undefined)
    // None of them used up or took away anything.
    assert.equal((await send(right)).status, 200)
  })

  test('a renewal the service refuses gives nothing, and no second sign-in', async t => {
    const lab = await startFirebaseLab(t)
    const send = signInBrowser(lab, () => TYPED)
    const { refreshToken } = await signedIn(lab, send)
    const refused = await send({ ...renews(refreshToken), url: `${RENEW}?key=not-the-key` })
    assert.ok(refused.status >= 400, refused.text)
    assert.match((await send(signsIn(ADA))).text, /^this browser had already signed in/)
    assert.equal((await send(renews(refreshToken))).status, 200)
  })

  test("no browser but the one that signs in asks the lab's Firestore anything, with a token or without", async t => {
    const lab = await startFirebaseLab(t, 'firestore')
    const { body } = await lab.rig.signIn(ADA.email, ADA.password)
    const documents =
      'https://firestore.googleapis.com/v1/projects/app-a/databases/(default)/documents'
    const asked: Asked[] = [
      { url: `${documents}/notes/ada`, method: 'GET', headers: {} },
      post(`${documents}:batchGet`, { documents: [] }),
      post(`${documents}:commit`, { writes: [] }),
      { url: 'https://firestore.googleapis.com/', method: 'GET', headers: {} },
    ]
    const token = { authorization: `Bearer ${body.idToken}` }
    for (const browser of [
      { kind: 'no_account' },
      scanBrowser(() => [ADA.password]),
    ] satisfies FirebaseBrowser[])
      for (const one of asked)
        for (const headers of [one.headers, { ...one.headers, ...token }]) {
          const ask = browserOf(lab, browser, [ADA.password, body.idToken])
          assert.equal((await ask({ ...one, headers })).status, 0, `${browser.kind} ${one.url}`)
        }
    assert.deepEqual([...lab.arrived, ...lab.firestore.arrived], [])
  })

  test("the same names are an outside company's when the lab's route does not say Firebase", async t => {
    const lab = await startFirebaseLab(t)
    const { routes } = lab
    assert.ok(routes.kind === 'gate')
    const hosts = routes.hosts.map(host => ({ ...host, vendor: 'google' }))
    const send = signInBrowser({ ...lab, routes: { ...routes, hosts } }, () => TYPED)
    assert.equal((await send(signsIn(ADA))).code, 'persona_secret_in_request')
    assert.deepEqual(lab.arrived, [])
  })

  test("a host shared with the lab's Google keeps the rule of every stand-in", async t => {
    const lab = await startFirebaseLab(t)
    const send = signInBrowser(lab, () => TYPED)
    await send({ url: 'https://www.googleapis.com/oauth2/v3/certs', method: 'GET', headers: {} })
    await send(post(`https://${SHOP}/visit`, { page: 'home' }))
    assert.deepEqual(
      lab.arrived.map(({ host, path }) => host + path.split('?')[0]),
      ['www.googleapis.com/oauth2/v3/certs', `${SHOP}/visit`],
    )
  })
})

const ADA_OLD = { email: ADA.email, password: ADA.password, returnSecureToken: true }
const APP = 'https://app-a.example'
const IDP = 'https://idp.example.test'
const SECRET: SignInStepIntent = { kind: 'secret', typed: ADA.password, account: ADA.email }
const ID_TOKEN = 'the-id-token-the-service-gave'
const destinationOf = ({ origin }: URL): SignInDestination =>
  origin === APP ? 'exact' : origin === IDP ? 'idp' : 'account_service'

let hops = 0
const asks = (
  { url, method, headers, body }: Written,
  target: SignInRequest['target'] = 'subresource',
) =>
  readSignInRequest({
    ...{ id: `hop-${++hops}`, method, url: new URL(url), target },
    destination: destinationOf(new URL(url)),
    headers: asRawCallerHeaders(headers),
    body: body === undefined ? { kind: 'none' } : { kind: 'bytes', bytes: Buffer.from(body) },
    sentBy: 'app_page',
    declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
  })
const toApp = (path: string, body: unknown, headers = {}): Asked => ({
  ...{ url: APP + path, method: 'POST', body: JSON.stringify(body) },
  headers: { ...JSON_TYPE, ...headers },
})

/** A gate whose judge is asked and told as the route guard does it. `token`: what the service gives. */
function signInPage(token = ID_TOKEN) {
  const gate = new SignInCustodyGate({ allowLocalLab: true })
  gate.beginAnonymous()
  const send = async (asked: Written, status = 200, target?: SignInRequest['target']) => {
    const request = await asks(asked, target)
    const ruling = await gate.onBeforeRequest(request)
    if (ruling.kind === 'refuse') return ruling.reason
    const signsIn = request.destination === 'account_service' && status < 400
    gate.onBeforeResponse(request, {
      ...{ kind: 'answered', status, redirect: null },
      delivery: { kind: 'tokens', idTokens: signsIn ? [token] : [], refreshTokens: [] },
    })
    return 'sent'
  }
  return { gate, send }
}
const ASKED = /^the app's own sign-in service had been asked, and after that only one write leaves/
/** Why a write beside a hand-off the app took stays: that and where it went, then what is wrong with this one. */
const beside = (differs: string, handedOver = `POST ${APP}/api/session`) =>
  `the app had already handed over a token of this sign-in, with ${handedOver}, and after that only the same request ` +
  `may leave again, with a token the service gave, or one with the account's user id and address in its place, but this one ${differs}`

describe('the writes of a page that signs in at the service', () => {
  test('only a script of the app signs in there, in the step that typed the password', async () => {
    const { gate, send } = signInPage()
    assert.equal(await send(read(`${API}projects`)), 'sent')
    assert.equal(await send(signsIn(ADA)), 'no sign-in step was under way')
    assert.match(await send(post(`${API}accounts:signUp`, {})), /a new account, .* are refused$/)
    gate.beforeTyping()
    assert.equal(await send(signsIn(ADA)), 'no sign-in step was under way')
    await gate.withSubmit({ kind: 'identifier', typed: ADA.email }, 5, async () => {
      assert.match(await send(signsIn(ADA)), /^it did not carry the password Kovo had typed/)
    })
    await gate.withSubmit(SECRET, 5, async () => {
      for (const target of ['page_navigation', 'foreign_navigation', 'foreign_script'] as const)
        assert.match(await send(signsIn(ADA), 200, target), /^no script of the app's own pages/)
      const signed = { ...signsIn(ADA), headers: { ...JSON_TYPE, authorization: 'Bearer x' } }
      assert.match(await send(signed), /^it was signed with a credential header/)
      assert.match(await send(signsIn({ ...ADA, password: 'other' })), /^it did not carry the pass/)
      assert.equal(await send(signsIn(ADA)), 'sent')
      assert.match(await send(signsIn(ADA)), /^it did not carry the password/)
    })
    assert.equal(await send(signsIn(ADA)), 'no sign-in step was under way')
    assert.equal(await send(post(`${API}accounts:lookup`, { idToken: ID_TOKEN })), 'sent')
    gate.markSignedIn()
    assert.equal(await send(post(`${API}accounts:lookup`, { idToken: ID_TOKEN })), 'sent')
    gate.beginOperatorStep()
    assert.equal(await send(signsIn(ADA)), 'no sign-in step was under way')
  })

  test('after it the page writes nothing but its hand-off, which carries a token', async () => {
    const { gate, send } = signInPage()
    await gate.withSubmit(SECRET, 5, async () => {
      assert.equal(await send(signsIn(ADA)), 'sent')
      assert.match(await send(toApp('/api/audit', {})), ASKED)
      assert.match(await send(toApp('/login', { password: ADA.password })), ASKED)
      assert.match(await send(toApp('/', {}), 200, 'page_navigation'), ASKED)
      const signed = toApp('/api/session', {}, { authorization: 'Bearer another-token' })
      assert.match(await send(signed), /^it was signed with a credential header/)
      const framed = toApp('/api/session', { idToken: ID_TOKEN })
      assert.match(await send(framed, 200, 'foreign_script'), /^nothing shows that/)
      assert.match(await send(post(IDP, { note: 1 })), ASKED)
      const leaks = [post(IDP, { idToken: ID_TOKEN }), read(`${IDP}/?t=${ID_TOKEN}&x=`)]
      for (const leak of leaks) assert.match(await send(leak), /only the app and that service get/)
      assert.equal(await send(read(IDP), 200, 'page_navigation'), 'sent')
      // The app may refuse the first one, as after an identity provider.
      assert.equal(await send(toApp('/api/session', { idToken: ID_TOKEN }), 500), 'sent')
      assert.equal(await send(toApp('/api/session', { idToken: ID_TOKEN })), 'sent')
      assert.equal(await send(toApp('/api/session', { idToken: ID_TOKEN })), 'sent')
    })
    await gate.withSubmit({ kind: 'mfa', typed: '424242' }, 5, async () => {
      assert.equal(await send(toApp('/api/session', { idToken: ID_TOKEN })), 'sent')
      const code = toApp('/api/code', { code: '424242' })
      assert.equal(await send(code), beside('went to another address'))
    })
  })

  test('once the app took the hand-off the same one leaves again, and what differs from it stays, with its reason', async () => {
    const { gate, send } = signInPage()
    const again = (query = '') => toApp(`/api/session${query}`, { idToken: ID_TOKEN })
    const signed = (value: string) =>
      toApp('/api/session', {}, { authorization: `Bearer ${value}` })
    const refusals = async () => {
      for (const [asked, differs] of [
        [toApp('/api/audit', { idToken: ID_TOKEN }), 'went to another address'],
        [toApp('/api/session/', { idToken: ID_TOKEN }), 'went to another address'],
        [{ ...again(), method: 'PUT' }, 'had another method'],
        [toApp('/api/session', { visit: 2 }), 'carried none'],
        [toApp('/api/session', { idToken: `${ID_TOKEN}x` }), 'carried none'],
        [signed('from-elsewhere'), 'was signed with another credential header ("authorization")'],
        [
          toApp('/api/session', { idToken: ID_TOKEN }, { authorization: 'Bearer from-elsewhere' }),
          'was signed with another credential header ("authorization")',
        ],
      ] as const)
        assert.equal(await send(asked), beside(differs))
      assert.match(await send(again(), 200, 'foreign_script'), /^nothing shows that/)
      assert.match(
        await send(post(IDP, { idToken: ID_TOKEN })),
        /only the app and that service get/,
      )
    }
    await gate.withSubmit(SECRET, 5, async () => {
      assert.equal(await send(signsIn(ADA)), 'sent')
      // One the app answers with an error is none: the first may still go anywhere.
      assert.equal(await send(toApp('/api/other', { idToken: ID_TOKEN }), 500), 'sent')
      assert.equal(await send(again()), 'sent')
      await refusals()
      // An error for a further one takes nothing back, and opens nothing else.
      for (const [asked, status] of [
        [again('?n=2'), 200],
        [again(), 500],
        [signed(ID_TOKEN), 200],
      ] as const)
        assert.equal(await send(asked, status), 'sent')
      await refusals()
    })
    // Between the steps too: an app may take its time between the two.
    assert.equal(await send(again()), 'sent')
    await refusals()
    gate.markSignedIn()
    assert.equal(await send(again()), 'the sign-in was over')
  })

  test('a further hand-off that was let go passes the proxy, and one that waits ends with the sign-in', async () => {
    const { gate, send } = signInPage()
    const handOver = toApp('/api/session', { idToken: ID_TOKEN })
    await gate.withSubmit(SECRET, 5, async () => {
      await send(signsIn(ADA))
      await send(handOver)
    })
    assert.equal(gate.allowsPlaintextWriteNow(), false)
    const second = await asks(handOver)
    assert.equal((await gate.onBeforeRequest(second)).kind, 'continue')
    const third = gate.onBeforeRequest(await asks(handOver))
    assert.equal(gate.allowsPlaintextWriteNow(), true)
    gate.markSignedIn()
    assert.equal(gate.allowsPlaintextWriteNow(), true, 'the second one is still on its way')
    const ruled = await third
    assert.ok(ruled.kind === 'refuse')
    assert.equal(ruled.reason, 'the sign-in was over')
    gate.onBeforeResponse(second, { kind: 'lost' })
    assert.equal(gate.allowsPlaintextWriteNow(), false)
  })

  test('the token as `Authorization` is a hand-off like one in the body, and no other header is', async () => {
    const SIGNED = /^it was signed with a credential header/
    const unsigned = [{ alg: 'none' }, { sub: ADA.localId }]
      .map(part => `${Buffer.from(JSON.stringify(part)).toString('base64url')}.`)
      .join('')
    const by = (headers: object) => toApp('/api/session', { visit: 1 }, headers)
    for (const right of [`Bearer ${ID_TOKEN}`, `bearer ${ID_TOKEN}`, ID_TOKEN]) {
      const { gate, send } = signInPage()
      await gate.withSubmit(SECRET, 5, async () => {
        const authorization = right
        assert.match(await send(by({ authorization })), SIGNED, 'before the service gave it')
        assert.equal(await send(signsIn(ADA)), 'sent')
        for (const wrong of [
          { authorization: 'Bearer another-token' },
          { authorization: `Bearer ${unsigned}` },
          { authorization: `Bearer ${ID_TOKEN}x` },
          { authorization: `Bearer ${ID_TOKEN}, Bearer another-token` },
          { 'proxy-authorization': right },
          { authorization: right, 'proxy-authorization': 'Bearer another-token' },
        ])
          assert.match(await send(by(wrong)), SIGNED, JSON.stringify(wrong))
        // The right one in the body does not carry another one along.
        const both = toApp('/api', { idToken: ID_TOKEN }, { authorization: 'Bearer another-token' })
        assert.match(await send(both), SIGNED)
        const abroad = { ...post(IDP, {}), headers: { ...JSON_TYPE, authorization } }
        assert.match(await send(abroad), /only the app and that service get/)
        assert.match(
          await send(by({ authorization }), 200, 'foreign_script'),
          /^nothing shows that/,
        )
        // The app may refuse the first one, as one in the body.
        assert.equal(await send(by({ authorization }), 500), 'sent')
        assert.equal(await send(by({ authorization })), 'sent')
        assert.equal(await send(by({ authorization })), 'sent')
      })
      await gate.withSubmit({ kind: 'mfa', typed: '424242' }, 5, async () => {
        assert.equal(await send(by({ authorization: right })), 'sent')
        assert.equal(await send(toApp('/api/session', { idToken: ID_TOKEN })), 'sent')
        const elsewhere = toApp('/api/other', {}, { authorization: right })
        assert.equal(await send(elsewhere), beside('went to another address'))
      })
    }
  })

  describe('the user id and the address in place of the token', () => {
    const OF_ADA = [{ alg: 'RS256' }, { sub: ADA.localId }, 'signed']
      .map(part => Buffer.from(JSON.stringify(part)).toString('base64url'))
      .join('.')
    const USER = [ADA.localId, ADA.email, 'Ada L.']
    const tells = (body: unknown = USER, path = '/login', headers = {}) =>
      toApp(path, body, { 'x-calls': 'one', ...headers })
    const handOver = toApp('/api/session', { idToken: OF_ADA })
    const done = `the app had already been told the account's user id, with POST ${APP}/login, `

    test('are two whole values of the query or body, of the account that signed in, sent by a script', async () => {
      const text = { 'content-type': 'text/plain' }
      const form = { 'content-type': 'application/x-www-form-urlencoded' }
      const multipart = { 'content-type': 'multipart/form-data; boundary=b' }
      const part = '--b\r\ncontent-disposition: form-data; name="u"\r\n\r\nada\r\n--b--\r\n'
      const mail = `mail=${encodeURIComponent(ADA.email)}`
      const { gate, send } = signInPage(OF_ADA)
      gate.beforeTyping()
      assert.equal(await send(tells()), 'no sign-in step was under way')
      await gate.withSubmit(SECRET, 5, async () => {
        const signing = await asks(signsIn(ADA))
        await gate.onBeforeRequest(signing)
        assert.match(await send(tells()), ASKED, 'while the service is being asked')
        gate.onBeforeResponse(signing, {
          ...{ kind: 'answered', status: 200, redirect: null },
          delivery: { kind: 'tokens', idTokens: [OF_ADA], refreshTokens: ['a-renewal-token'] },
        })
        for (const wrong of [
          tells([BOB.localId, ADA.email]),
          tells([ADA.email]),
          tells([ADA.localId, 'Ada L.']),
          tells([ADA.localId, `to ${ADA.email}`, { [ADA.email]: 1 }]),
          tells([ADA.localId, BOB.email]),
          tells(['user-ada', 'ada bob', '/people/ada', ADA.email]),
          tells({ page: '/people?id=ada&tab=1', mail: ADA.email }),
          tells({ ada: 1, mail: ADA.email }),
          tells([ADA.email], '/people/ada'),
          tells([ADA.email], '/login?page=x%3Did%3Dada'),
          tells([ADA.email], '/login', { 'x-user': 'ada' }),
          { ...tells(), headers: text, body: `id=ada&${mail}` },
          { ...tells(), headers: form, body: `page=%3Fid%3Dada%26x&${mail}` },
        ])
          assert.match(await send(wrong), ASKED, `${wrong.url} ${wrong.body}`)
        assert.match(await send(tells(), 200, 'page_navigation'), ASKED)
        assert.match(await send(tells(), 200, 'foreign_script'), /^nothing shows that/)
        assert.match(await send(post(IDP, USER)), ASKED)
        const signed = tells(USER, '/login', { authorization: 'Bearer another-token' })
        assert.match(await send(signed), /^it was signed with a credential header/)
        // One the app answers with an error is none, so each of these is the first one.
        for (const right of [
          tells(),
          tells({ user: { id: 'ada', mail: ADA.email.toUpperCase() } }),
          tells([ADA.email], '/login?user=ada'),
          { ...tells(USER, `/login?${mail}`), headers: text, body: 'ada' },
          { ...tells(), headers: form, body: `x=1&u=ada&${mail}` },
          { ...tells(USER, `/login?${mail}`), headers: multipart, body: part },
        ])
          assert.equal(await send(right, 500), 'sent', `${right.url} ${right.body}`)
        assert.equal(await send(tells()), 'sent')
      })
    })

    test('leaves once, and after that only the very same request does', async () => {
      const { gate, send } = signInPage(OF_ADA)
      const refusals = async (token: 'open' | 'used') => {
        const or = token === 'open' ? ', or one with a token the service gave' : ''
        const only = `${done}and after that only the very same request may leave again${or}, but this one `
        const content = 'had another query, body or header'
        for (const [asked, differs] of [
          [tells(USER, '/profile'), 'went to another address'],
          [{ ...tells(), method: 'PUT' }, 'had another method'],
          [tells([...USER, 'more']), content],
          [tells(USER, '/login?n=2'), content],
          [tells(USER, '/login', { 'x-calls': 'another' }), content],
          [tells(USER, '/login', { 'x-http-method-override': 'DELETE' }), content],
          [tells(USER, '/login', { 'content-type': 'text/plain' }), content],
        ] as const)
          assert.equal(await send(asked), only + differs)
      }
      await gate.withSubmit(SECRET, 5, async () => {
        await send(signsIn(ADA))
        assert.equal(await send(tells()), 'sent')
        await refusals('open')
        assert.match(await send(toApp('/api/audit', {})), /^the app had already been told/)
        assert.match(await send(tells(), 200, 'page_navigation'), /was sent by no script/)
      })
      assert.equal(await send(tells()), 'sent')
      // The token still has its own turn, and takes nothing back.
      const signed = { ...handOver, headers: { ...JSON_TYPE, 'proxy-authorization': 'Bearer x' } }
      assert.match(await send(signed), /^it was signed with a credential header/)
      assert.equal(await send(handOver), 'sent')
      assert.equal(await send(handOver), 'sent')
      assert.match(await send(toApp('/other', { idToken: OF_ADA })), /went to another address$/)
      await refusals('used')
      gate.markSignedIn()
      for (const late of [tells(), handOver]) assert.equal(await send(late), 'the sign-in was over')
    })

    test('no reason repeats the user id or the address, wherever the app wants them', async () => {
      const { gate, send } = signInPage(OF_ADA)
      await gate.withSubmit(SECRET, 5, async () => {
        await send(signsIn(ADA))
        assert.equal(await send(tells(USER, '/people/ada/seen')), 'sent')
        const reason = await send(tells(USER, '/people/ada/other'))
        assert.match(reason, /with POST https:\/\/app-a\.example, and after that/)
        for (const secret of ['/ada', ADA.email, OF_ADA]) assert.ok(!reason.includes(secret))
      })
    })

    test('no secret leaves beside the user id, in any part of the request, and no hand-off that another than the page of the app sends', async () => {
      const REFRESH = 'a-renewal-token'
      const { gate } = signInPage(OF_ADA)
      const rules = async (asked: Written, over: Partial<SignInRequest> = {}) => {
        const request = { ...(await asks(asked)), ...over }
        const ruling = await gate.onBeforeRequest(request)
        if (ruling.kind === 'refuse') return ruling.reason
        // One that the app answers with an error took no turn, so each is judged as the first.
        gate.onBeforeResponse(request, {
          ...{ kind: 'answered', status: 500, redirect: null, delivery: { kind: 'not_inspected' } },
        })
        return 'sent'
      }
      /** `secret` in a value, a name, a header, the address and twice encoded, beside `who`. */
      const beside = (who: object, secret: string): Asked[] => {
        const every = [...secret].map(c => `%${c.charCodeAt(0).toString(16)}`).join('')
        const url = `/tell?u=${encodeURIComponent(JSON.stringify(who))}`
        return [
          toApp('/tell', { ...who, secret }),
          toApp('/tell', { ...who, [secret]: 1 }),
          toApp('/tell', { ...who, note: `/${every}/` }),
          toApp(`/tell/${every}`, who),
          toApp(`/tell?s=${every}`, who),
          toApp('/tell', who, { 'x-note': `n=${secret};` }),
          { ...toApp(url, {}), body: JSON.stringify({ ...who, s: JSON.stringify([secret]) }) },
        ]
      }
      const byId = { id: ADA.localId, mail: ADA.email }
      const byToken = { idToken: OF_ADA }
      await gate.withSubmit(SECRET, 5, async () => {
        const signing = await asks(signsIn(ADA))
        await gate.onBeforeRequest(signing)
        gate.onBeforeResponse(signing, {
          ...{ kind: 'answered', status: 200, redirect: null },
          delivery: { kind: 'tokens', idTokens: [OF_ADA], refreshTokens: [REFRESH] },
        })
      })
      await gate.withSubmit({ kind: 'mfa', typed: '424242' }, 5, async () => {
        const secrets = [ADA.password, '424242', REFRESH, `x${OF_ADA}`]
        // Whoever sends the ID token has it already, so the strict rules are for the request without a token.
        for (const [who, why] of [
          [
            byId,
            [
              'beside who signed in, it carried the pass',
              'the browser does not',
              'its address has',
            ],
          ],
          [byToken, ['sent', 'sent', 'sent']],
        ] as const) {
          const [searched, notShown, malformed] = why
          for (const asked of secrets.flatMap(secret => beside(who, secret)))
            assert.ok((await rules(asked)).startsWith(searched), `${asked.url} ${asked.body}`)
          const right = toApp('/tell', { ...who, at: '1424242', text: 'in 424242 days' })
          const opaque = { body: { kind: 'opaque_stream' } } as const
          assert.ok((await rules(right, opaque)).startsWith(notShown))
          assert.ok((await rules({ ...right, url: `${APP}/tell?p=%` })).startsWith(malformed))
          for (const target of ['subresource', 'page_navigation'] as const)
            if (who === byToken || target === 'subresource')
              assert.match(await rules(right, { target, sentBy: 'unknown' }), /^nothing shows that/)
          // Several digits of a longer number are no code.
          assert.equal(await rules(right), 'sent')
        }
        // The browser adds the cookies of the app to every request there, so no token in them is beside the user id.
        const kept = (value: string) => ({ cookie: `a=1; kept=${value}` })
        for (const token of [OF_ADA, REFRESH]) {
          assert.equal(await rules(toApp('/tell', byId, kept(token))), 'sent')
          for (const nobody of [{ visit: 1 }, { id: ADA.localId }, { mail: ADA.email }])
            assert.match(await rules(toApp('/tell', nobody, kept(token))), ASKED)
          // Another host is told of none, in a cookie either.
          const abroad = { ...post(IDP, byId), headers: { ...JSON_TYPE, ...kept(token) } }
          assert.match(await rules(abroad), /only the app and that service get/)
          const twice = toApp('/tell', byId, { ...kept(token), 'x-note': token })
          assert.match(await rules(twice), /^beside who signed in, it carried the pass/)
        }
        for (const typed of [ADA.password, '424242'])
          assert.match(
            await rules(toApp('/tell', byId, kept(typed))),
            /^beside who signed in, it carried the pass/,
          )
        // Apps hand both tokens over; the one for renewals alone says nothing.
        assert.equal(await rules(toApp('/tell', { ...byToken, refreshToken: REFRESH })), 'sent')
        assert.match(await rules(toApp('/tell', { refreshToken: REFRESH })), ASKED)
        const authorization = `Bearer ${REFRESH}`
        assert.match(await rules(toApp('/tell', { visit: 1 }, { authorization })), ASKED)
      })
    })

    test('the token leaves at once beside a call that names the user, which itself waits for the token', async () => {
      const { gate, send } = signInPage(OF_ADA)
      await gate.withSubmit(SECRET, 5, async () => {
        await send(signsIn(ADA))
        const answered = { redirect: null, delivery: { kind: 'not_inspected' } } as const
        const soon = (ruling: Promise<unknown>) =>
          Promise.race([ruling, new Promise(resolve => setImmediate(resolve, 'waits'))])
        // The app refuses the first token, so both ways are open for the second one.
        const early = await asks(handOver)
        assert.equal((await gate.onBeforeRequest(early)).kind, 'continue')
        const first = await asks(tells())
        const waiting = gate.onBeforeRequest(first)
        assert.equal(await soon(waiting), 'waits')
        gate.onBeforeResponse(early, { kind: 'answered', status: 500, ...answered })
        assert.equal((await waiting).kind, 'continue')
        // Nobody has answered that call yet.
        const token = await asks(handOver)
        assert.deepEqual(await soon(gate.onBeforeRequest(token)), { kind: 'continue' })
        gate.onBeforeResponse(token, { kind: 'answered', status: 200, ...answered })
        assert.equal(await send(handOver), 'sent')
        const second = await asks(tells())
        const never = gate.onBeforeRequest(second)
        assert.equal(await soon(never), 'waits')
        gate.onBeforeResponse(first, { kind: 'lost' })
        const ruled = await never
        assert.equal(ruled.kind === 'refuse' && ruled.reason, `${done}which got no answer`)
        assert.equal(await send(handOver), 'sent')
      })
    })

    test("an answer of Kovo's own proxy is none of the app's: that hand-off is not tried again", async () => {
      for (const asked of [tells(), handOver]) {
        const { gate, send } = signInPage(OF_ADA)
        await gate.withSubmit(SECRET, 5, async () => {
          await send(signsIn(ADA))
          const one = await asks(asked)
          assert.equal((await gate.onBeforeRequest(one)).kind, 'continue')
          gate.onNoAppAnswer(one)
          gate.onBeforeResponse(one, {
            ...{ kind: 'answered', status: 502, redirect: null },
            delivery: { kind: 'not_inspected' },
          })
          assert.match(await send(asked), /, which got no answer$/)
          // The other way is still open.
          assert.equal(await send(asked === handOver ? tells() : handOver), 'sent')
        })
      }
    })
  })

  test('a renewal passes as a read, and its token is handed over like the first one', async () => {
    const FRESH = 'the-id-token-a-renewal-gave'
    const { gate, send } = signInPage()
    const renewal = async (status: number, target?: SignInRequest['target']) => {
      const request = await asks(renews('the-renewal-token'), target)
      const ruling = await gate.onBeforeRequest(request)
      if (ruling.kind === 'refuse') return ruling.reason
      gate.onBeforeResponse(request, {
        ...{ kind: 'answered', status, redirect: null },
        delivery: { kind: 'tokens', idTokens: status < 400 ? [FRESH] : [], refreshTokens: [] },
      })
      return 'sent'
    }
    const handOver = (token: string) => toApp('/api/session', { idToken: token })
    await gate.withSubmit(SECRET, 5, async () => {
      assert.equal(await send(signsIn(ADA)), 'sent')
      for (const target of ['page_navigation', 'foreign_navigation', 'foreign_script'] as const)
        assert.match(await renewal(200, target), /^no script of the app's own pages/)
      const authorization = 'Bearer the-renewal-token'
      const withHeader = {
        ...renews('the-renewal-token'),
        headers: { ...FORM_TYPE, authorization },
      }
      assert.match(await send(withHeader), /^it was signed with a credential header/)
      assert.equal(await renewal(400), 'sent')
      assert.match(await send(handOver(FRESH)), ASKED)
      assert.equal(await renewal(200), 'sent')
      assert.deepEqual(gate.serviceTokens(), [ID_TOKEN, FRESH])
      assert.match(await send(post(IDP, { idToken: FRESH })), /only the app and that service get/)
      assert.match(await send(toApp('/api/audit', {})), ASKED)
      const signed = toApp('/api/session', {}, { authorization: 'Bearer another-token' })
      assert.match(await send(signed), /^it was signed with a credential header/)
      assert.equal(await send(handOver(FRESH)), 'sent')
    })
    // Another renewal opens no other way: its token goes where the first one went.
    await gate.withSubmit({ kind: 'mfa', typed: '424242' }, 5, async () => {
      assert.equal(await renewal(200), 'sent')
      assert.equal(await send(handOver(FRESH)), 'sent')
      assert.equal(await send(handOver(ID_TOKEN)), 'sent')
      const elsewhere = toApp('/api/other', { idToken: FRESH })
      assert.equal(await send(elsewhere), beside('went to another address'))
    })
    gate.markSignedIn()
    assert.equal(await renewal(200), 'sent')
    assert.equal(await send(handOver(FRESH)), 'the sign-in was over')
  })

  test('a write is refused while the service is being asked, and passes again after its error', async () => {
    const { gate, send } = signInPage()
    await gate.withSubmit(SECRET, 5, async () => {
      const asked = await asks(signsIn(ADA))
      assert.equal((await gate.onBeforeRequest(asked)).kind, 'continue')
      assert.match(await send(toApp('/api/audit', {})), ASKED)
      gate.onBeforeResponse(asked, {
        ...{ kind: 'answered', status: 400, redirect: null },
        delivery: { kind: 'tokens', idTokens: [], refreshTokens: [] },
      })
      assert.equal(await send(toApp('/api/audit', {})), 'sent')
      assert.equal(await send(signsIn(ADA)), 'sent')
    })
  })

  test('a sign-in whose answer never came counts as one', async () => {
    const { gate, send } = signInPage()
    await gate.withSubmit(SECRET, 5, async () => {
      const asked = await asks(signsIn(ADA))
      await gate.onBeforeRequest(asked)
      gate.onBeforeResponse(asked, { kind: 'lost' })
      assert.match(await send(toApp('/api/audit', {})), ASKED)
    })
  })
})
