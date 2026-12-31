/**
 * Real Chromium: a sign-in form whose button is switched off until its library has loaded. The production driver waits for the
 * button within the time of the step, never presses Enter into nothing, and says so when the button stays off. Also a window
 * that opens only when Kovo goes for the button that opens the form.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import type {
  AuthBrowserLocator,
  AuthBrowserPage,
} from '../src/server/boundary/auth/auth-browser-driver.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import { signInByHand } from '../src/server/boundary/auth/sign-in-proof.ts'
import { prepareSubmit } from '../src/server/boundary/auth/sign-in-submit.ts'
import { ACCOUNT, signInAt } from './helpers/form-login-driver.ts'
import { chromiumGap, SESSION_COOKIE } from './helpers/real-sign-in-browser.ts'
import { signInFlowApp } from './helpers/sign-in-flow-app.ts'
import { withEnv } from './helpers/with-env.ts'

const SKIP = await chromiumGap()
const LOADS_MS = 3_000
const VISITOR = { 'set-cookie': 'visitor=anonymous_visitor_0123456789abcdef; Path=/' }
const EMAIL = '<input name="email" type="email">'
const PASSWORD = '<input name="password" type="password">'
const OFF = '<button type="submit" disabled>Sign in</button>'
const form = (inside: string) => `<form id="in" method="post" action="/enter">${inside}</form>`
const onceLoaded = (run: string) => `<script>setTimeout(() => { ${run} }, ${LOADS_MS})</script>`
const TURN_ON = `document.querySelector('#in button').disabled = false`

async function signIn(t: TestContext, page: string, timeoutMs = 10_000) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const sent: string[] = []
  const app = await signInFlowApp(t, {
    'GET /login': { headers: VISITOR, body: page },
    'POST /enter': (_req, body) => {
      sent.push(body)
      const fields = new URLSearchParams(body)
      const known =
        fields.get('email') === ACCOUNT.email && fields.get('password') === ACCOUNT.password
      return {
        status: 303,
        headers: known ? { ...SESSION_COOKIE, location: '/home' } : { location: '/login' },
      }
    },
  })
  const startedMs = Date.now()
  const ended = await signInAt(app.origin, { timeoutMs })
  const tookMs = Date.now() - startedMs
  t.diagnostic(`took ${tookMs} ms`)
  return { ended, tookMs, sent, origin: app.origin, writes: app.writes }
}

/** The form signed in with one whole submit; the visitor's cookie came with it. */
function assertSignedIn({ ended, sent }: Awaited<ReturnType<typeof signIn>>): void {
  if (ended instanceof Error) throw ended
  assert.match(ended.value, /sid=real_browser_session/)
  assert.equal(sent.length, 1)
}

function buttonOff({ ended, writes }: Awaited<ReturnType<typeof signIn>>): PersonaAuthError {
  assert.ok(ended instanceof PersonaAuthError, JSON.stringify(ended))
  assert.equal(ended.code, 'AUTH_FAILED', ended.message)
  assert.equal(ended.observation?.cause.kind, 'button_off', ended.message)
  assert.match(ended.message, /its button "Sign in" stayed switched off/)
  assert.match(ended.message, /refused nobody/)
  assert.deepEqual(writes, [])
  return ended
}

test('a button that turns on after three seconds is waited for', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  assertSignedIn(await signIn(t, form(EMAIL + PASSWORD + OFF) + onceLoaded(TURN_ON)))
})

test('another form with a button that is on is never submitted for it', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const search =
    '<form method="post" action="/search"><input name="q"><button type="submit">Find</button></form>'
  const went = await signIn(t, search + form(EMAIL + PASSWORD + OFF) + onceLoaded(TURN_ON))
  assertSignedIn(went)
  assert.deepEqual(went.writes, ['POST /enter'])
})

test('a button that never turns on is named, within the time of the step', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const went = await signIn(t, form(EMAIL + PASSWORD + OFF), 3_000)
  const { message, observation } = buttonOff(went)
  assert.ok(message.includes(`on ${went.origin}/login,`), message)
  assert.match(message, /What helps: /)
  assert.equal(observation?.step, 'password')
})

test('an address-first form whose button never turns on is no sign-in either', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { observation } = buttonOff(await signIn(t, form(EMAIL + OFF), 3_000))
  assert.equal(observation?.step, 'identifier')
})

test('a button that wants another field names it and is not waited for', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const fields = `${EMAIL}${PASSWORD}<input name="workspace" required>`
  const { message } = buttonOff(await signIn(t, form(fields + OFF), 3_000))
  assert.match(message, /still wants its field "workspace"/)
})

test('a password field that shows once the library is there is filled in before the form is sent', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const later = `<div id="step" hidden>${PASSWORD}</div>`
  assertSignedIn(
    await signIn(
      t,
      form(EMAIL + later + OFF) +
        onceLoaded(`document.getElementById('step').hidden = false; ${TURN_ON}`),
    ),
  )
})

test('a button that turns on together with the password field sends no form without a password', async () => {
  // What the page shows at each look: both changed after Kovo had looked for a password field and before it saw the button.
  const waiting = {
    kind: 'shown',
    kept: true,
    wantsPassword: false,
    off: { words: 'Go', lacks: null },
  }
  const looks: unknown[] = [waiting, { ...waiting, wantsPassword: true, off: null }]
  const none = { filter: () => none, count: async () => 0 }
  const page = { waitForTimeout: async () => {}, locator: () => none }
  const field = {
    evaluateAll: async () => looks.shift() ?? assert.fail('the form is known by now'),
  }
  const submit = await prepareSubmit(
    page as unknown as AuthBrowserPage,
    field as unknown as AuthBrowserLocator,
    {
      ...{
        within: '',
        step: 'identifier',
        persona: 'ada',
        timeoutMs: 10_000,
        instead: '#password',
      },
      ...{ typeAgain: null, formPressedOpen: false, shown: text => text, takes: () => {} },
      byHand: signInByHand(false),
      covering: { cover: null, pressed: null, spentMs: 0 },
    },
  )
  assert.deepEqual(submit, { kind: 'went_on' })
})

test('a form that its library draws anew, and so empties, is filled in again', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const live = JSON.stringify(EMAIL + PASSWORD + OFF.replace(' disabled', ''))
  const redraw = onceLoaded(`document.getElementById('in').innerHTML = ${live}`)
  for (const before of [EMAIL + OFF, EMAIL + PASSWORD + OFF])
    assertSignedIn(await signIn(t, form(before) + redraw))
})

test('a window that opens over the button once Kovo goes for it is named', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const news = `<div id="news" role="dialog" aria-modal="true" style="position:fixed;inset:0;background:#fffa">
    <h2>What is new</h2></div>`
  const { ended, writes } = await signIn(
    t,
    `<main><button type="button">Sign in</button></main>
     <script>document.querySelector('button').addEventListener('mouseenter', () => {
       document.body.insertAdjacentHTML('beforeend', ${JSON.stringify(news)}) }, { once: true })</script>`,
  )
  assert.ok(ended instanceof PersonaAuthError, String(ended))
  assert.equal(ended.code, 'AUTH_FAILED')
  assert.match(ended.message, /^Could not locate an email/)
  assert.match(
    ended.message,
    /<div id="news" role="dialog"> \("What is new"\) lies over the control/,
  )
  assert.doesNotMatch(ended.message, /Kovo pressed 1 of its controls/)
  assert.deepEqual(writes, [])
})
