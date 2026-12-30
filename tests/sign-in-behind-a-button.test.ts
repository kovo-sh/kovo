/**
 * Real Chromium: an app without a sign-in page of its own opens its form from a control of the home page. The production
 * driver finds that control by pressing the page's controls, each in a browser of its own, and types nothing when it finds
 * none or cannot tell which. Also a page whose policy asks for its scripts over https, where a lab does not answer.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import { signInAt, type DriveOptions } from './helpers/form-login-driver.ts'
import { chromiumGap, signedInAs, SESSION_COOKIE } from './helpers/real-sign-in-browser.ts'
import { signInFlowApp, type FlowRoute } from './helpers/sign-in-flow-app.ts'
import { withEnv } from './helpers/with-env.ts'

const SKIP = await chromiumGap()
/** The limit of a real sign-in step: the whole search for the control ends within it. */
const STEP_TIMEOUT_MS = 15_000

/** `open(name, fields)` shows a form in a dialog, as a client-rendered app does; its submit posts to `/api/<name>`. */
const SCRIPT = `
  const EMAIL = '<input name="email" type="email" autocomplete="username">'
  const PASSWORD = '<input name="password" type="password">'
  const NEW_PASSWORD = '<input name="password" type="password" autocomplete="new-password">'
  const open = (name, fields) => {
    document.querySelector('[role=dialog]')?.remove()
    document.body.insertAdjacentHTML('beforeend', '<div role="dialog"><h2>' + name + '</h2><form>' + fields +
      '<button type="submit">' + name + '</button></form></div>')
    const form = document.querySelector('[role=dialog] form')
    form.onsubmit = async event => {
      event.preventDefault()
      const body = JSON.stringify({ email: form.email.value, password: form.password.value })
      const answer = await fetch('/api/' + name, { method: 'POST', body, headers: { 'content-type': 'application/json' } })
      if (answer.ok) location.href = '/home'
    }
  }
  const press = (id, run) => document.getElementById(id)?.addEventListener('click', run)
  press('theme', () => document.body.classList.toggle('dark'))
  press('in', () => open('enter', EMAIL + PASSWORD))
  press('start', () => open('enter', EMAIL + PASSWORD))
  press('staff', () => open('staff', EMAIL + PASSWORD))
  press('up', () => open('join', EMAIL + NEW_PASSWORD))
  press('stats', () => fetch('/api/opened', { method: 'POST', body: '{}' }))
`
const control = (id: string, label: string) => `<button id="${id}" type="button">${label}</button>`
const HOME = (controls: string) =>
  `<header>${controls}</header><main><p>Welcome</p></main><script>${SCRIPT}</script>`

async function signIn(
  t: TestContext,
  home: string,
  more: { routes?: Record<string, FlowRoute>; drive?: DriveOptions; host?: string } = {},
) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const app = await signInFlowApp(t, {
    'GET /login': { body: home },
    'POST /api/enter': { json: { ok: true }, headers: SESSION_COOKIE },
    ...more.routes,
  })
  const origin =
    more.host === undefined ? app.origin : `http://${more.host}:${new URL(app.origin).port}`
  const startedMs = Date.now()
  const ended = await signInAt(origin, { timeoutMs: STEP_TIMEOUT_MS, ...more.drive })
  t.diagnostic(`took ${Date.now() - startedMs} ms`)
  return { ended, origin, writes: app.writes }
}

/** The sign-in failed as something Kovo could not do, not as an account the app refused. */
function failure(ended: Awaited<ReturnType<typeof signIn>>['ended']): PersonaAuthError {
  assert.ok(ended instanceof PersonaAuthError, String(ended))
  assert.equal(ended.code, 'AUTH_FAILED', ended.message)
  return ended
}

test('a form behind a button of the home page is opened and signed in at', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { ended, writes } = await signIn(
    t,
    HOME(control('theme', 'Dunkel') + control('in', 'Anmelden')),
  )
  signedInAs(ended)
  assert.deepEqual(writes, ['POST /api/enter'])
})

test('two buttons that open the same form are one way in', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { ended, writes } = await signIn(
    t,
    HOME(control('in', 'Sign in') + control('start', 'Get started')),
  )
  signedInAs(ended)
  assert.deepEqual(writes, ['POST /api/enter'])
})

test('a form that asks for a new password is no sign-in form', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { ended, writes } = await signIn(t, HOME(control('up', 'Join') + control('in', 'Sign in')))
  signedInAs(ended)
  assert.deepEqual(writes, ['POST /api/enter'])
})

test('a form that asks for a new password hides no form beside it that asks for the address first', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const enter = `<form method="post" action="/start"><input name="email" type="email"><button>Go on</button></form>`
  const join = `<form method="post" action="/join"><input name="email" type="email">
    <input name="password" type="password" autocomplete="new-password"><button>Join</button></form>`
  const { ended, writes } = await signIn(t, `<a href="/enter">Account</a>`, {
    routes: {
      'GET /enter': { body: join + enter },
      'POST /start': { status: 303, headers: { location: '/password' } },
      'GET /password': {
        body: `<form method="post" action="/enter"><input name="password" type="password"><button>Go</button></form>`,
      },
      'POST /enter': { status: 303, headers: { ...SESSION_COOKIE, location: '/home' } },
    },
  })
  signedInAs(ended)
  assert.deepEqual(writes, ['POST /start', 'POST /enter'])
})

test('a link of the home page that leads to the form is followed', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const form = `<form method="post" action="/enter"><input name="email" type="email">
    <input name="password" type="password"><button>Go</button></form>`
  const { ended, writes } = await signIn(
    t,
    `<a href="/about">A</a><a href="/enter">B</a><a href="/enter">C</a>`,
    {
      routes: {
        'GET /enter': { body: form },
        'POST /enter': { status: 303, headers: { ...SESSION_COOKIE, location: '/home' } },
      },
    },
  )
  signedInAs(ended)
  assert.deepEqual(writes, ['POST /enter'])
})

test('two buttons that open two forms are named, and nothing is typed', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { ended, writes } = await signIn(
    t,
    HOME(control('in', 'Members') + control('staff', 'Staff')),
  )
  const { message, observation } = failure(ended)
  assert.match(message, /^Could not locate an email\/username or password input on /)
  assert.match(message, /2 of its controls open different sign-in forms: "Members", "Staff"/)
  assert.equal(observation?.step, 'open_sign_in')
  assert.deepEqual(writes, [])
})

test('a page none of whose controls opens a form says what Kovo pressed', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { ended, writes } = await signIn(
    t,
    HOME(control('theme', 'Dark') + control('up', 'Join') + '<a href="/about">About</a>'),
  )
  const { message } = failure(ended)
  assert.match(message, /^Could not locate an email\/username or password input on /)
  assert.match(message, /pressed 3 of its controls .*"Dark", "Join", "About"/)
  assert.deepEqual(writes, [])
})

test('what a pressed control sends is judged as before: a script may write, a form Kovo submits by it may not', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const guest = '<form method="post" action="/guest"><button type="submit">Guest</button></form>'
  const { ended, writes } = await signIn(
    t,
    HOME(control('stats', 'More') + guest + control('in', 'Sign in')),
  )
  signedInAs(ended)
  assert.deepEqual(writes, ['POST /api/opened', 'POST /api/enter'])
})

test('outside a local lab Kovo presses no control it does not know', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { ended, writes } = await signIn(
    t,
    HOME(control('stats', 'More') + control('in', 'Sign in')),
    { drive: { plaintext: 'https_only', timeoutMs: 3_000 } },
  )
  assert.match(failure(ended).message, /^Could not locate an email.*\/login\.$/)
  assert.deepEqual(writes, [])
})

/**
 * The home page of a lab app at a name of the lab network, whose controls are dead without its script. The name exists, and
 * one of its addresses is private.
 */
async function signInWithScript(
  t: TestContext,
  page: { head?: string; script?: (origin: string) => string; headers?: Record<string, string> },
) {
  const { head = '', script = () => '', headers = {} } = page
  const home: FlowRoute = req => ({
    headers,
    body: `${head}${control('in', 'Sign in')}<script src="${script(String(req.headers.host))}/app.js"></script>`,
  })
  return await signIn(t, '', {
    host: 'app-a-web',
    routes: {
      'GET /login': home,
      // Bytes: a string would get the doctype of a page.
      'GET /app.js': { body: Buffer.from(SCRIPT), headers: { 'content-type': 'text/javascript' } },
    },
    drive: { resolveHost: async () => ['127.0.0.1', '10.0.0.9'] },
  })
}

test('a page whose header asks for its scripts over https is signed in at: Kovo hands it on without that rule', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { ended, writes } = await signInWithScript(t, {
    headers: { 'content-security-policy': 'upgrade-insecure-requests' },
  })
  signedInAs(ended)
  assert.deepEqual(writes, ['POST /api/enter'])
})

/** The sign-in failed because the page's script was asked for over https; what was said of it. */
function refusedOverHttps({ ended, origin, writes }: Awaited<ReturnType<typeof signIn>>): string {
  const { message, observation } = failure(ended)
  const [script] = observation?.blockedRequests ?? []
  assert.ok(message.includes(`the lab's address ${origin} answers only http`), message)
  assert.ok(script?.reason.includes(`${origin} answers only http`), script?.reason)
  assert.deepEqual([script?.resourceType, script?.needed], ['script', true])
  const said = JSON.stringify([message, observation?.blockedRequests])
  assert.doesNotMatch(said, /does not resolve/)
  assert.deepEqual(writes, [])
  return said
}

const META = (policy: string) => `<meta http-equiv="Content-Security-Policy" content="${policy}">`

test('a page whose <meta> tag asks for its scripts over https is told as that, naming the tag and the rule', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  for (const [head, headers] of [
    [META('upgrade-insecure-requests'), {}],
    // The rule of the header is taken out, the one of the tag stays.
    [
      META('img-src *; Upgrade-Insecure-Requests'),
      { 'content-security-policy': 'font-src *; upgrade-insecure-requests' },
    ],
  ] as const) {
    const said = refusedOverHttps(await signInWithScript(t, { head, headers }))
    assert.match(said, /a <meta> tag of the page .* the rule upgrade-insecure-requests/)
  }
})

test('the rule is also seen while the page waits for the request it is about', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const waits = `<script>
    const asking = new XMLHttpRequest()
    asking.open('GET', '/app.js', false)
    try { asking.send() } catch {}
  </script>`
  const { ended } = await signInWithScript(t, { head: META('upgrade-insecure-requests') + waits })
  const { message } = failure(ended)
  assert.match(message, /a <meta> tag of the page .* the rule upgrade-insecure-requests/)
})

test('a page that names the https address itself is not said to have the rule', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  for (const head of ['', META('img-src *')]) {
    const page = { head, script: (host: string) => `https://${host}` }
    const said = refusedOverHttps(await signInWithScript(t, page))
    assert.doesNotMatch(said, /upgrade-insecure-requests|<meta>/)
  }
})
