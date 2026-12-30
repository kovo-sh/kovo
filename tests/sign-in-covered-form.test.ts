/**
 * Real Chromium: a window that lies over the sign-in form takes the click, so nothing is sent. The production driver tries
 * Escape once, names the window when it stays, and never calls that a refusal: only an app that answered a request with the
 * password refused the account.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import { signInAt } from './helpers/form-login-driver.ts'
import { chromiumGap, signedInAs, SESSION_COOKIE } from './helpers/real-sign-in-browser.ts'
import { signInFlowApp, type FlowRoute } from './helpers/sign-in-flow-app.ts'
import { withEnv } from './helpers/with-env.ts'

const SKIP = await chromiumGap()

const FORM = `<form method="post" action="/enter"><input name="email" type="email">
  <input name="password" type="password"><button type="submit">Go</button></form>`
const OVER = 'position:fixed;inset:0;background:#fffa'
/**
 * An announcement as a component library shows it: the page behind it is `aria-hidden`, and the focus stays inside.
 * `escape`: whether that key closes it.
 */
const announcement = (
  escape: boolean,
) => `<div id="news" role="dialog" aria-modal="true" style="${OVER}">
  <h2>What is new</h2><button type="button" id="later">Later</button></div>
  <script>
    const page = document.querySelector('main')
    const news = document.getElementById('news')
    page.setAttribute('aria-hidden', 'true')
    document.addEventListener('focusin', event => {
      if (news.isConnected && !news.contains(event.target)) document.getElementById('later').focus()
    })
    document.addEventListener('keydown', event => {
      if (event.key !== 'Escape' || !${escape}) return
      news.remove()
      page.removeAttribute('aria-hidden')
    })
  </script>`

async function signIn(t: TestContext, page: string, routes: Record<string, FlowRoute> = {}) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const app = await signInFlowApp(t, {
    'GET /login': { body: page },
    'POST /enter': { status: 303, headers: { ...SESSION_COOKIE, location: '/home' } },
    ...routes,
  })
  const startedMs = Date.now()
  const ended = await signInAt(app.origin)
  t.diagnostic(`took ${Date.now() - startedMs} ms`)
  return { ended, writes: app.writes }
}

/** Kovo names the window, says that nothing was sent, and blames no account. */
function assertCovered(ended: Awaited<ReturnType<typeof signIn>>['ended'], name: RegExp): string {
  assert.ok(ended instanceof PersonaAuthError, String(ended))
  assert.equal(ended.code, 'AUTH_FAILED', ended.message)
  assert.match(ended.message, name)
  assert.match(ended.message, /refused nobody/)
  assert.doesNotMatch(ended.message, /credentials rejected|refused these credentials/)
  return ended.message
}

test('an announcement that stays over the form is named, and no refusal is claimed', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { ended, writes } = await signIn(t, `<main>${FORM}</main>${announcement(false)}`)
  const message = assertCovered(ended, /<div id="news" role="dialog"> \("What is new"\)/)
  assert.match(message, /Escape/)
  assert.deepEqual(writes, [])
})

test('an announcement whose own button takes the Enter key is still named when it sends something', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { ended, writes } = await signIn(
    t,
    `<main>${FORM}</main>${announcement(false)}
     <script>document.getElementById('later').onclick = () => fetch('/seen?later')</script>`,
  )
  assertCovered(ended, /<div id="news" role="dialog"> \("What is new"\)/)
  assert.deepEqual(writes, [])
})

test('an announcement that Escape closes is closed, and the account signs in', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { ended, writes } = await signIn(t, `<main>${FORM}</main>${announcement(true)}`)
  signedInAs(ended)
  assert.deepEqual(writes, ['POST /enter'])
})

test('a plain layer that takes the click on the submit button is named', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { ended, writes } = await signIn(t, `${FORM}<div id="veil" style="${OVER}"></div>`)
  assertCovered(ended, /<div id="veil">/)
  assert.deepEqual(writes, [])
})

test('Escape is not pressed in a dialog that holds the form itself', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { ended, writes } = await signIn(
    t,
    `<div role="dialog" id="box">${FORM}</div><div id="veil" style="${OVER}"></div>
     <script>addEventListener('keydown', e => { if (e.key === 'Escape') fetch('/seen?escape') })</script>`,
  )
  const message = assertCovered(ended, /<div id="veil">/)
  assert.doesNotMatch(message, /pressed Escape/)
  assert.deepEqual(writes, [])
})

test('an announcement over a home page is closed before its controls are tried', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { ended, writes } = await signIn(
    t,
    `<main><button type="button" id="in">Sign in</button><div id="slot"></div></main>${announcement(true)}
     <script>document.getElementById('in').onclick = () => {
       document.getElementById('slot').innerHTML = ${JSON.stringify(FORM)} }</script>`,
  )
  signedInAs(ended)
  assert.deepEqual(writes, ['POST /enter'])
})

test('an announcement that stays over a home page is named as what took the click', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { ended, writes } = await signIn(
    t,
    `<main><button type="button">Sign in</button></main>${announcement(false)}`,
  )
  assert.ok(ended instanceof PersonaAuthError, String(ended))
  assert.equal(ended.code, 'AUTH_FAILED')
  assert.match(ended.message, /<div id="news" role="dialog"> \("What is new"\)/)
  assert.deepEqual(writes, [])
})

test('an announcement that Escape closed is still named when the time ran out on its page', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  // None of the buttons opens a form, and there is no time to try them all.
  const buttons = Array.from({ length: 40 }, (_, i) => `<button type="button">Item ${i}</button>`)
  const { ended, writes } = await signIn(
    t,
    `<main>${buttons.join('')}</main>${announcement(true)}`,
  )
  assert.ok(ended instanceof PersonaAuthError, String(ended))
  assert.equal(ended.code, 'AUTH_FAILED')
  assert.match(ended.message, /Its time was over before it had tried them all\./)
  assert.match(
    ended.message,
    /<div id="news" role="dialog"> \("What is new"\)\. Kovo closed it with Escape/,
  )
  assert.doesNotMatch(ended.message, /it stayed/)
  assert.deepEqual(writes, [])
})

test('an app that answers the password with a refusal did refuse the account', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { ended, writes } = await signIn(t, FORM, {
    'POST /enter': { status: 303, headers: { location: '/login' } },
  })
  assert.ok(ended instanceof PersonaAuthError, String(ended))
  assert.equal(ended.code, 'INVALID_CREDENTIALS')
  assert.deepEqual(writes, ['POST /enter'])
})

test('a form whose script sends nothing refused nobody', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { ended, writes } = await signIn(
    t,
    `${FORM}<script>document.forms[0].onsubmit = () => false</script>`,
  )
  assert.ok(ended instanceof PersonaAuthError, String(ended))
  assert.equal(ended.code, 'AUTH_FAILED')
  assert.match(ended.message, /refused nobody/)
  assert.deepEqual(writes, [])
})
