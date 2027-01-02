/**
 * Real Chromium: a sign-in ends only with what the account proved itself by. A page that goes on without a password field, or
 * that gives cookies to every visitor, is no sign-in of an account whose password was never asked for.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import {
  askedAgain,
  withCode,
  provenSignIn,
  refusalCode,
  signInByHand,
  type SignInProof,
} from '../src/server/boundary/auth/sign-in-proof.ts'
import { FormNotSentError } from '../src/server/boundary/auth/sign-in-submit.ts'
import { hasLabFirebase } from '../src/server/boundary/egress/lab-firebase-service.ts'
import { signInAt } from './helpers/form-login-driver.ts'
import { chromiumGap, signedInAs, SESSION_COOKIE } from './helpers/real-sign-in-browser.ts'
import { signInFlowApp, type FlowRoute } from './helpers/sign-in-flow-app.ts'
import { withEnv } from './helpers/with-env.ts'
import { SignInFailed } from './helpers/sign-in-result.ts'

const SKIP = await chromiumGap()
/** What the app gives everybody who opens a page. */
const VISITOR = { 'set-cookie': 'visitor=anonymous_visitor_0123456789abcdef; Path=/' }
const ADDRESS = (action: string) => `<form method="post" action="${action}">
  <input name="email" type="email" autocomplete="username"><button type="submit">Continue</button></form>`

async function signIn(t: TestContext, routes: Record<string, FlowRoute>) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const app = await signInFlowApp(t, routes)
  const startedMs = Date.now()
  const ended = await signInAt(app.origin, { timeoutMs: 3_000 })
  t.diagnostic(`took ${Date.now() - startedMs} ms`)
  return { ended, origin: app.origin, writes: app.writes }
}

/** Kovo says that the password was never asked for, on which page, and what helps; it blames no account. */
function assertNeverAsked({ ended, origin }: Awaited<ReturnType<typeof signIn>>, page: string) {
  assert.ok(ended instanceof SignInFailed, JSON.stringify(ended))
  assert.equal(ended.kind, 'not_completed', ended.message)
  assert.match(ended.message, /The sign-in of ada on \S+\/login never asked for its password/)
  assert.ok(ended.message.includes(`${origin}${page} showed neither`), ended.message)
  assert.match(ended.message, /What helps: .*sign-in URL.*--storage-state/)
  assert.equal(ended.observation?.cause.kind, 'no_secret_step')
}

test('an address-first form that goes on without asking for the password is no sign-in, whatever cookies it sets', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const went = await signIn(t, {
    'GET /login': { headers: VISITOR, body: ADDRESS('/start') },
    'POST /start': { status: 303, headers: { location: '/welcome?for=alice' } },
    'GET /welcome': { headers: VISITOR, body: '<h1>Welcome</h1>' },
  })
  assertNeverAsked(went, '/welcome')
  assert.deepEqual(went.writes, ['POST /start'])
})

test('a hidden password field that never shows is no typed password', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const hidden = '<dialog><input name="next" type="password"></dialog>'
  const went = await signIn(t, {
    'GET /login': { headers: VISITOR, body: ADDRESS('/start') },
    'POST /start': { status: 303, headers: { location: '/welcome' } },
    'GET /welcome': { headers: VISITOR, body: `<h1>Welcome</h1>${hidden}` },
  })
  assertNeverAsked(went, '/welcome')
})

test('a form that asks for a code and for no password signs in by that code', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const code = `<form method="post" action="/verify"><input name="code" autocomplete="one-time-code">
    <button type="submit">Sign in</button></form>`
  const { ended, writes } = await signIn(t, {
    'GET /login': { headers: VISITOR, body: ADDRESS('/start') },
    'POST /start': { status: 303, headers: { location: '/code' } },
    'GET /code': { body: code },
    'POST /verify': (_req, body) =>
      body.includes('424242')
        ? { status: 303, headers: { ...SESSION_COOKIE, location: '/home' } }
        : { status: 401 },
  })
  assert.ok(!(ended instanceof Error), String(ended))
  assert.ok(ended.value.includes('sid=real_browser_session'))
  assert.deepEqual(writes, ['POST /start', 'POST /verify'])
})

test('a password page after the address still signs in', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const password = `<form method="post" action="/enter"><input name="password" type="password">
    <button type="submit">Sign in</button></form>`
  const { ended, writes } = await signIn(t, {
    'GET /login': { body: ADDRESS('/start') },
    'POST /start': { status: 303, headers: { location: '/password' } },
    'GET /password': { body: password },
    'POST /enter': { status: 303, headers: { ...SESSION_COOKIE, location: '/home' } },
  })
  signedInAs(ended)
  assert.deepEqual(writes, ['POST /start', 'POST /enter'])
})

test('a browser the app signs in by itself proves nothing of the account', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const signedInAlready = { status: 303, headers: { ...SESSION_COOKIE, location: '/home' } }
  await t.test('its page asks for nothing', async t => {
    const { ended } = await signIn(t, {
      'GET /login': signedInAlready,
      'GET /home': { body: '<h1>Your account</h1>' },
    })
    assert.ok(ended instanceof SignInFailed, JSON.stringify(ended))
    assert.match(ended.message, /^Could not locate an email\/username or password input/)
  })
  await t.test('its page has a field for an address that signs nobody in', async t => {
    const went = await signIn(t, {
      'GET /login': signedInAlready,
      'GET /home': { body: `<h1>Your account</h1>${ADDRESS('/newsletter')}` },
      'POST /newsletter': { status: 303, headers: { location: '/thanks' } },
    })
    assertNeverAsked(went, '/thanks')
  })
})

test('each proof of a sign-in says what an app that asks again refused', () => {
  const at = { account: 'ada', loginUrl: 'http://app-a-web:3000/login' }
  const said: { readonly [Kind in SignInProof['kind']]: readonly [SignInProof, string, RegExp] } = {
    password: [{ kind: 'password' }, 'INVALID_CREDENTIALS', /credentials rejected/],
    one_time_code: [{ kind: 'one_time_code' }, 'INVALID_CREDENTIALS', /credentials rejected/],
    mailed: [{ kind: 'mailed', secret: 'link' }, 'AUTH_FAILED', /opened the link/],
    lab_provider: [{ kind: 'lab_provider' }, 'AUTH_FAILED', /refused the provider's answer/],
    provider_page: [{ kind: 'provider_page' }, 'AUTH_FAILED', /refused the provider's answer/],
  }
  for (const [proof, code, message] of Object.values(said)) {
    assert.equal(refusalCode(proof), code)
    const stop = askedAgain(proof, { ...at, otherwise: 'Use a cookie', atProvider: false })
    assert.deepEqual([stop.kind, stop.ended, stop.code], ['told', 'without_session', code])
    assert.match(stop.message, message)
    assert.equal(provenSignIn(proof, { ...at, page: 'p', byHand: '' }), proof)
    assert.equal(withCode(proof, false), proof, 'a second factor adds no proof')
  }
  const asks = { ...at, otherwise: 'Use a cookie', atProvider: true }
  const atProvider = askedAgain({ kind: 'provider_page' }, asks)
  assert.equal(atProvider.code, 'AUTH_FAILED')
  assert.match(atProvider.message, /the provider's own page still asks to sign in/)
})

test('a code is a proof of its own only when nothing proved the account before', () => {
  const notAsked = { kind: 'none', because: 'password_not_asked' } as const
  assert.deepEqual(withCode(notAsked, false), { kind: 'one_time_code' })
  assert.deepEqual(withCode(notAsked, true), { kind: 'provider_page' })
  const mailed = { kind: 'none', because: 'mailed_code_not_typed' } as const
  assert.deepEqual(withCode(mailed, false), { kind: 'mailed', secret: 'code' })
  const at = {
    ...{ account: 'ada', loginUrl: 'http://app-a-web:3000/login', page: 'the page' },
    byHand: signInByHand(false),
  }
  for (const [because, message] of [
    ['password_not_asked', /never asked for its password/],
    ['password_not_sent', /did not send its password/],
    ['mailed_code_not_typed', /did not take the code the app mailed/],
  ] as const)
    assert.throws(() => provenSignIn({ kind: 'none', because }, at), message)
})

test("in a lab with Kovo's Firebase no session made by hand is advised, wherever the sign-in stopped", () => {
  const hosts = [{ host: 'identitytoolkit.googleapis.com', vendor: 'firebase', label: 'Firebase' }]
  const gate = { kind: 'gate', proxy: { host: '127.0.0.1', port: 1 }, caPem: null } as const
  assert.equal(hasLabFirebase({ ...gate, hosts }), true)
  assert.equal(hasLabFirebase({ ...gate, hosts: [{ ...hosts[0]!, vendor: 'google' }] }), false)
  assert.equal(hasLabFirebase({ kind: 'none' }), false)
  const at = { account: 'ada', loginUrl: 'http://app-a-web:3000/login', page: 'the page' }
  const said = (labFirebase: boolean): string[] => {
    const byHand = signInByHand(labFirebase)
    const asked = () =>
      provenSignIn({ kind: 'none', because: 'password_not_asked' }, { ...at, byHand })
    const sent = new FormNotSentError({ kind: 'button_off' }, null, 'the page', byHand)
    const messages = [sent.message]
    assert.throws(asked, ({ message }: Error) => messages.push(message) > 0)
    return messages
  }
  for (const message of said(true)) {
    assert.match(message, /tell the user that Kovo cannot sign in to this account/)
    assert.doesNotMatch(message, /storage-state/)
  }
  for (const message of said(false)) assert.match(message, /`--storage-state <file>`\.$/)
})
