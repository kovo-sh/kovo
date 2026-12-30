/**
 * Real Chromium: a sign-in form that shows its button switched on before the script that hears a press is there. A press that
 * nothing followed is done once more when the page is more ready, and never when the page sent something: the app counts the
 * requests here. When that does nothing either, the message says that nothing was sent, and blames no account.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import { ACCOUNT, signInAt } from './helpers/form-login-driver.ts'
import { mailSignInApp } from './helpers/mail-sign-in-app.ts'
import { chromiumGap, SESSION_COOKIE } from './helpers/real-sign-in-browser.ts'
import { signInFlowApp, type FlowRoute } from './helpers/sign-in-flow-app.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const SKIP = await chromiumGap()
const LOADS_MS = 3_000
const LIMIT_MS = 10_000
const EMAIL = '<input name="email" type="email">'
const PASSWORD = '<input name="password" type="password">'
/** A form whose own handler does nothing until `hear` gives it one; `fetch('/seen?press')` counts what the page heard of Kovo's presses. */
const form = (
  inside: string,
) => `<form id="in" onsubmit="return false">${inside}<button>Sign in</button></form>
  <p id="says" role="alert"></p>
  <script>addEventListener('click', event => {
    if (event.target.tagName === 'BUTTON') fetch('/seen?press')
  }, true)</script>`
const FORM = form(EMAIL + PASSWORD)
/** Sends the form by a write, and goes where the answer says. */
const SENDS = `const send = async (fields = new FormData(document.getElementById('in'))) => {
  const answer = await fetch('/enter', { method: 'POST', body: new URLSearchParams(fields) })
  if (answer.ok) location.href = (await answer.json()).next
  else document.getElementById('says').textContent = 'Wrong password'
}
const hear = heard => { document.getElementById('in').onsubmit = () => { heard(); return false } };`
const script = (run: string) => `<script>${SENDS}${run}</script>`
const onceLoaded = (run: string) => script(`setTimeout(() => { ${run} }, ${LOADS_MS})`)
const LIBRARY = '<script async src="/library.js"></script>'

type Routes = Record<string, FlowRoute>
const library = (run: string): Routes => ({
  'GET /library.js': {
    ...{ headers: { 'content-type': 'text/javascript' }, body: Buffer.from(SENDS + run) },
    afterMs: LOADS_MS,
  },
})

interface Script {
  readonly routes?: Routes
  readonly timeoutMs?: number
  /** How long the app takes to answer the form. */
  readonly afterMs?: number
}

async function signIn(t: TestContext, page: string, over: Script = {}) {
  const { routes = {}, timeoutMs = LIMIT_MS, afterMs = 0 } = over
  const app = await signInFlowApp(t, {
    'GET /login': { body: page },
    'POST /enter': (_req, body) => {
      const sent = new URLSearchParams(body)
      const known = sent.get('email') === ACCOUNT.email && sent.get('password') === ACCOUNT.password
      return known
        ? { headers: SESSION_COOKIE, json: { next: '/home' }, afterMs }
        : { status: 422, json: {}, afterMs }
    },
    ...routes,
  })
  const startedMs = Date.now()
  const ended = await signInAt(app.origin, { timeoutMs })
  t.diagnostic(`took ${Date.now() - startedMs} ms`)
  const presses = app.seen.filter(said => said === 'press').length
  return { ended, presses, writes: app.writes, seen: app.seen, origin: app.origin }
}

type Went = Awaited<ReturnType<typeof signIn>>

function assertSignedIn({ ended, writes, presses }: Went, pressed = 2): void {
  if (ended instanceof Error) throw ended
  assert.match(ended.value, /sid=real_browser_session/)
  assert.deepEqual(writes, ['POST /enter'])
  assert.equal(presses, pressed)
}

/** Nothing was sent: the message says it, and has no advice on the account. */
function notSent({ ended, writes }: Went): PersonaAuthError {
  assert.ok(ended instanceof PersonaAuthError, JSON.stringify(ended))
  assert.equal(ended.code, 'AUTH_FAILED', ended.message)
  assert.equal(ended.observation?.cause.kind, 'form_not_sent', ended.message)
  assert.match(ended.message, /the app refused nobody: the page sent nothing when Kovo pressed/)
  assert.match(ended.message, /What helps: /)
  assert.doesNotMatch(ended.message, /Check the password|cannot see whether/)
  assert.deepEqual(writes, [])
  return ended
}

// Each case waits for a page of its own for most of its time.
describe('a press that nothing followed', { concurrency: 4 }, () => {
  test('a button that does nothing for three seconds is pressed once more', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    assertSignedIn(await signIn(t, FORM + onceLoaded('hear(() => send())')))
  })

  test('a form that waits for its library is sent soon after that came, not at the end of the step', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const late = "<script>setTimeout(() => fetch('/seen?late'), 30_000)</script>"
    const routes = library('hear(() => send())')
    const went = await signIn(t, FORM + LIBRARY + late, { routes, timeoutMs: 60_000 })
    assertSignedIn(went)
    assert.ok(!went.seen.includes('late'))
  })

  test('a page that goes on loading what it needs is pressed when all of that is there', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const slow = { json: {}, afterMs: 1_000 }
    const routes = {
      ...library(
        "fetch('/client').then(() => fetch('/environment')).then(() => hear(() => send()))",
      ),
      ...{ 'GET /client': slow, 'GET /environment': slow },
    }
    assertSignedIn(await signIn(t, FORM + LIBRARY, { routes, timeoutMs: 15_000 }))
  })

  test('a page whose script empties the form when it starts gets the values once more', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const empties = "document.getElementById('in').reset(); hear(() => send())"
    assertSignedIn(await signIn(t, FORM + onceLoaded(empties)))
  })

  test('a script that empties the form and keeps its own copy of it hears of the whole account', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    // As a component does whose state starts empty: a change of one field draws them all from that state.
    const starts = `document.getElementById('in').reset(); const state = { email: '', password: '' }
      const fields = document.getElementById('in').elements
      document.getElementById('in').addEventListener('input', ({ target }) => {
        state[target.name] = target.value
        for (const name in state) fields[name].value = state[name]
      })
      hear(() => send(state))`
    assertSignedIn(await signIn(t, FORM + onceLoaded(starts)))
  })

  test('the address step and the password step are each pressed again when their script is late', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const asks = onceLoaded("hear(() => { location.href = '/password' })")
    const signs = `hear(() => send([['email', '${ACCOUNT.email}'], ...new FormData(document.getElementById('in'))]))`
    const routes = { 'GET /password': { body: form(PASSWORD) + onceLoaded(signs) } }
    assertSignedIn(await signIn(t, form(EMAIL) + asks, { routes }), 4)
  })

  test('a form for a mailed link is pressed again when its script is late', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const ask = `hear(() => fetch('/request', { method: 'POST', body: new URLSearchParams(new FormData(document.getElementById('in'))) }))`
    const app = await mailSignInApp(t, 'link', undefined, form(EMAIL) + onceLoaded(ask))
    const ended = await signInAt(app.origin, { mail: app.mail(), timeoutMs: LIMIT_MS })
    assert.ok(!(ended instanceof Error), String(ended))
    assert.deepEqual(app.writes, ['POST /request'])
  })

  test('a button that never does anything: nothing was sent, and nobody refused the account', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const went = await signIn(t, FORM, { timeoutMs: 4_000 })
    const { message, observation } = notSent(went)
    assert.ok(message.includes(`on ${went.origin}/login,`), message)
    assert.match(message, /pressed its button "Sign in", twice, although Kovo filled in/)
    assert.equal(observation?.step, 'password')
    assert.equal(went.presses, 2)
  })

  test('an address step whose button never does anything says the same', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const { observation } = notSent(await signIn(t, form(EMAIL), { timeoutMs: 4_000 }))
    assert.equal(observation?.step, 'identifier')
  })

  test('a form that the browser keeps back for a field of its own names that field', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const native = `<form method="post" action="/enter">${EMAIL}${PASSWORD}<input name="workspace" required>
      <button>Sign in</button></form>`
    const { message } = notSent(await signIn(t, native, { timeoutMs: 4_000 }))
    assert.match(message, /still wants its field "workspace", which Kovo does not fill in/)
  })

  test('a form that is answered after four seconds is sent once', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const live = script('hear(() => send())')
    assertSignedIn(await signIn(t, FORM + live, { afterMs: 4_000 }), 1)
    // A script that came with a request of its own at the press shows that the page is more ready, and still sends nothing twice.
    assertSignedIn(
      await signIn(t, FORM + live + LIBRARY, { afterMs: 6_000, routes: library('') }),
      1,
    )
  })

  test('a form that first reads something slow is sent once', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const routes = { 'GET /token': { json: {}, afterMs: 5_000 } }
    const reads = script("hear(() => fetch('/token').then(() => send()))")
    assertSignedIn(await signIn(t, FORM + reads, { routes, timeoutMs: 6_000 }), 1)
  })

  test('a step that sent something else is not pressed again, whatever came of it', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const digest = script("hear(() => fetch('/digest', { method: 'POST', body: '{}' }))")
    for (const status of [200, 500]) {
      const routes = { 'POST /digest': { status, json: {} } }
      const { ended, presses, writes } = await signIn(t, FORM + digest, {
        routes,
        timeoutMs: 4_000,
      })
      assert.ok(ended instanceof PersonaAuthError, JSON.stringify(ended))
      assert.deepEqual([presses, writes], [1, ['POST /digest']])
    }
  })

  test('a message the page shows without sending anything is its answer to the press', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const refuses = script(
      "hear(() => { document.getElementById('says').textContent = 'Wrong password' })",
    )
    const { ended, presses, writes } = await signIn(t, FORM + refuses, { timeoutMs: 4_000 })
    assert.ok(ended instanceof PersonaAuthError, JSON.stringify(ended))
    assert.equal(ended.code, 'AUTH_FAILED', ended.message)
    assert.match(ended.message, /refused nobody/)
    assert.deepEqual([presses, writes], [1, []])
  })
})
