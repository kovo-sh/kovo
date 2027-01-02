/**
 * Real Chromium: a window that opens over the sign-in form makes the page behind it inert, so Kovo's typing fails, or goes to
 * the window without any error. The production driver then does what it does before a press: Escape once, unless that could
 * close the form itself, one more try, and a message that names what stayed.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { ACCOUNT, signInAt } from './helpers/form-login-driver.ts'
import { chromiumGap, signedInAs, SESSION_COOKIE } from './helpers/real-sign-in-browser.ts'
import { routedProvider, signInFlowApp } from './helpers/sign-in-flow-app.ts'
import { withEnv } from './helpers/with-env.ts'
import { SignInFailed } from './helpers/sign-in-result.ts'

const SKIP = await chromiumGap()

const FORM = `<form method="post" action="/enter"><input name="email" type="email">
  <input name="password" type="password"><button type="submit">Go</button></form>`
const CODE_FORM = `<form method="post" action="/code"><input name="code" autocomplete="one-time-code">
  <button type="submit">Go</button></form>`
const REPORTS_ESCAPE = `<script>
  addEventListener('keydown', event => { if (event.key === 'Escape') fetch('/seen?escape') }, true)
</script>`
const NEWS = /<dialog id="news"> \("What is new"\) lies over/

/** The browser's own modal window with a field that takes the focus. `opens`: the script that calls `show()`. */
const modal = (closes: 'on_escape' | 'never', opens = 'show()') => `<dialog id="news">
  <h2>What is new</h2><input name="newsletter"><button type="button">Later</button></dialog><script>
  const news = document.getElementById('news')
  const show = () => news.showModal()
  if (${closes === 'never'}) news.addEventListener('keydown', event => {
    if (event.key === 'Escape') event.preventDefault()
  })
  ${opens}
</script>`

/** A window of a component library: it marks the rest of the page `inert`, and leaves the form itself uncovered. */
const inertPage = (closes: 'on_escape' | 'never') => `<div id="news" role="dialog"
  style="position:fixed;bottom:0;right:0"><h2>What is new</h2><button type="button">Later</button></div><script>
  const page = document.querySelector('main')
  page.inert = true
  document.addEventListener('keydown', event => {
    if (event.key !== 'Escape' || ${closes === 'never'}) return
    document.getElementById('news').remove()
    page.inert = false
  })
</script>`

/** Sign in at an app that takes only the account's own address and password, and then the lab's code when it has a page for it. */
async function signIn(t: TestContext, login: string, codePage: string | null = null) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const back = { status: 303, headers: { location: '/login' } }
  const home = { status: 303, headers: { ...SESSION_COOKIE, location: '/home' } }
  const app = await signInFlowApp(t, {
    'GET /login': { body: login },
    'POST /enter': (_req, body) => {
      const sent = new URLSearchParams(body)
      if (sent.get('email') !== ACCOUNT.email || sent.get('password') !== ACCOUNT.password)
        return back
      return codePage === null ? home : { status: 303, headers: { location: '/code' } }
    },
    'GET /code': { body: codePage ?? '' },
    'POST /code': (_req, body) =>
      new URLSearchParams(body).get('code') === '424242' ? home : back,
  })
  const ended = await signInAt(app.origin)
  return { ended, writes: app.writes, seen: app.seen }
}

type Ended = Awaited<ReturnType<typeof signIn>>['ended']

/** Kovo names the window in its own words, blames no account and gives no advice on one. */
function assertNamed(ended: Ended, name: RegExp, escape: 'pressed' | 'not_pressed'): void {
  assert.ok(ended instanceof SignInFailed, String(ended))
  assert.equal(ended.kind, 'not_completed', ended.message)
  assert.match(ended.message, /^Kovo could not fill in the sign-in form, so the app refused nobody/)
  assert.match(ended.message, name)
  assert.equal(/pressed Escape once/.test(ended.message), escape === 'pressed', ended.message)
  assert.doesNotMatch(ended.message, /inert|Call log|Timeout/)
  assert.equal(ended.observation?.cause.kind, 'unexplained')
}

test('a modal window that opens over the form and stays is named', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { ended, writes } = await signIn(t, `<main>${FORM}</main>${modal('never')}`)
  assertNamed(ended, NEWS, 'pressed')
  assert.deepEqual(writes, [])
})

test('a window over the form of a page that is not of the app says that, and nothing is pressed or typed there', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const asked: string[] = []
  const reports = `<script>
    addEventListener('keydown', event => fetch('/seen?key=' + event.key), true)
    addEventListener('input', () => fetch('/seen?typed'), true)
    fetch('/seen?shown')
  </script>`
  const other = await routedProvider(t, 'payments', ({ url = '' }) => {
    asked.push(url)
    return { body: `<main>${FORM}</main>${reports}${modal('never')}` }
  })
  const app = await signInFlowApp(t, {
    'GET /login': { status: 302, headers: { location: `${other.origin}/form` } },
  })
  const ended = await signInAt(app.origin, { vendorRoutes: other.routes })
  assert.ok(ended instanceof SignInFailed, String(ended))
  assert.match(
    ended.message,
    /^The sign-in page is on idp\.example\.test, .* so Kovo typed none there\.$/,
  )
  assert.equal(ended.kind, 'not_completed')
  assert.deepEqual([asked, app.writes], [['/form', '/seen?shown'], []])
})

test('a window that makes the page inert and stays is named, though it lies beside the field', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { ended, writes } = await signIn(t, `<main>${FORM}</main>${inertPage('never')}`)
  assertNamed(ended, /<div id="news" role="dialog"> \("What is new"\)/, 'pressed')
  assert.deepEqual(writes, [])
})

for (const [name, over] of [
  ['a modal window', modal('on_escape')],
  ['a window that makes the page inert', inertPage('on_escape')],
  [
    'a modal window that opens as Kovo types the password',
    modal(
      'on_escape',
      "document.forms[0].password.addEventListener('focus', show, { once: true })",
    ),
  ],
] as const)
  test(`${name} is closed with Escape, and the form gets the whole account`, async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const { ended, writes } = await signIn(t, `<main>${FORM}</main>${over}`)
    signedInAs(ended)
    assert.deepEqual(writes, ['POST /enter'])
  })

for (const [name, form] of [
  ['a modal dialog', `<dialog id="box">${FORM}</dialog><script>box.showModal()</script>`],
  ['a dialog of the page', `<div role="dialog" id="box">${FORM}</div>`],
] as const)
  test(`a window over a form that is itself in ${name} is named, and Escape is not pressed`, async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const { ended, writes, seen } = await signIn(t, form + modal('on_escape') + REPORTS_ESCAPE)
    assertNamed(ended, NEWS, 'not_pressed')
    assert.deepEqual([writes, seen], [[], []])
  })

test('a form Kovo opened with a press stays open under a window that is named', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { ended, writes, seen } = await signIn(
    t,
    `<main><button type="button" id="in">Sign in</button><div id="slot"></div></main>
     ${modal('on_escape', '')}${REPORTS_ESCAPE}<script>
     document.getElementById('in').onclick = () => {
       document.getElementById('slot').innerHTML = ${JSON.stringify(FORM)}
       show()
     }</script>`,
  )
  assertNamed(ended, NEWS, 'not_pressed')
  assert.deepEqual([writes, seen], [[], []])
})

test('a window over the code field that stays is named, and no code is sent', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { ended, writes } = await signIn(t, FORM, `<main>${CODE_FORM}</main>${modal('never')}`)
  assertNamed(ended, NEWS, 'pressed')
  assert.deepEqual(writes, ['POST /enter'])
})

test('a window over the code field that Escape closes gets no digit of the code', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { ended, writes } = await signIn(t, FORM, `<main>${CODE_FORM}</main>${modal('on_escape')}`)
  signedInAs(ended)
  assert.deepEqual(writes, ['POST /enter', 'POST /code'])
})

for (const [name, form] of [
  ['a disabled field', FORM.replace('type="email"', 'type="email" disabled')],
  [
    'a disabled group of fields that takes no click',
    `<fieldset disabled style="pointer-events:none">${FORM}</fieldset>`,
  ],
  ['a form that is inert by itself', `<main inert>${FORM}</main>`],
] as const)
  test(`${name} with nothing over it keeps the browser's own error`, async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const { ended, writes, seen } = await signIn(t, form + REPORTS_ESCAPE)
    assert.ok(ended instanceof SignInFailed, String(ended))
    assert.match(ended.message, /^The sign-in browser failed at step identifier on /)
    assert.match(ended.message, /element is (not enabled|inert)/)
    assert.doesNotMatch(ended.message, /lies over|Escape/)
    assert.deepEqual([writes, seen], [[], []])
  })

test('a window over the link that leads to the sign-in is named, and the link is not followed', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const link = '<a href="/authorize?client_id=app-a&response_type=code">Continue</a>'
  const { ended } = await signIn(t, `<main>${link}</main>${modal('never')}`)
  assert.ok(ended instanceof SignInFailed, String(ended))
  assert.match(ended.message, /^Kovo could not open the sign-in form, so the app refused nobody/)
  assert.match(ended.message, NEWS)
})
