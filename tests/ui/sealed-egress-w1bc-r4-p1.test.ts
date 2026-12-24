/**
 * UI tier (real Chromium): a form login in a page that writes in the background, over a real loopback app, the real
 * sign-in driver and its egress proxy. Only the sign-in itself reaches the app; what reached it is read off the app.
 * The proxy and the judge without a browser: `tests/sealed-egress-w1bc-r4-p1.test.ts`.
 */
import assert from 'node:assert/strict'
import { before, describe, test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import type { LabVendorRoutes } from '../../src/domain.ts'
import { browserLoginStrategy } from '../../src/server/boundary/auth/persona-auth-login.ts'
import { PersonaAuthManager } from '../../src/server/boundary/auth/persona-auth.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault.ts'
import {
  chattyLoginApp,
  codeLoginApp,
  steppedLoginApp,
  type SteppedLoginOptions,
} from '../helpers/chatty-login-app.ts'
import { loopbackLoginProject } from '../helpers/persona-loopback-login-lab.ts'
import { formPostIdp, ON_LOAD_WRITE, signInFlowApp } from '../helpers/sign-in-flow-app.ts'

/** The sign-in form, posted by the page's own script instead of the browser. */
const SCRIPTED = `<script>
  document.getElementById('login').addEventListener('submit', async event => {
    event.preventDefault()
    const body = JSON.stringify(Object.fromEntries(new FormData(event.target)))
    const headers = { 'content-type': 'application/json' }
    const answer = await fetch('/login', { method: 'POST', headers, body })
    if (answer.ok) location.href = '/home'
  })
</script>`

/** The same after a read of its own (a CSRF token, say): the write comes long after the click returned. */
const READ_FIRST = SCRIPTED.replace(
  'const answer =',
  `await fetch('/csrf?slow').then(() => new Promise(done => setTimeout(done, 300)))
    const answer =`,
)

/** A beacon the form sends ahead of its own submit, and a read that says it did. */
const BEACON = `<script>
  document.getElementById('login').addEventListener('submit', () => {
    const queued = navigator.sendBeacon('/ingest', 'submit')
    const say = new XMLHttpRequest()
    say.open('GET', '/seen?beacon=' + queued, false)
    say.send()
  })
</script>`

before(async () => {
  // A headless launch may use the headless shell alone, so only a launch tells whether there is a browser.
  const browser = await chromium.launch({ headless: true })
  await browser.close()
})

describe('a form login in a page that writes in the background', () => {
  for (const [kind, extra] of [
    ['a submitted form', ''],
    ["the page's own script", SCRIPTED],
    ['a script that reads before it posts', READ_FIRST],
  ] as const) {
    test(`signs in by ${kind}, and nothing else the page writes reaches the app`, async t => {
      const app = await chattyLoginApp(t, extra)
      const { storage, projectId, personaId } = loopbackLoginProject(t, app.origin)
      const manager = new PersonaAuthManager({ resolveHost: async () => ['127.0.0.1'] })
      const result = await manager.authenticatePersona(storage, projectId, personaId)
      assert.match(result.session?.value ?? '', /sid=loopback_session_/)
      assert.deepEqual(app.writes, ['POST /login'])
      assert.deepEqual(app.seen, ['refused,refused'], 'the page did try')
    })
  }

  test('a beacon sent ahead of the form submit takes nothing from the sign-in', async t => {
    const app = await chattyLoginApp(t, BEACON)
    const { storage, projectId, personaId } = loopbackLoginProject(t, app.origin)
    const manager = new PersonaAuthManager({ resolveHost: async () => ['127.0.0.1'] })
    const result = await manager.authenticatePersona(storage, projectId, personaId)
    assert.match(result.session?.value ?? '', /sid=loopback_session_/)
    assert.deepEqual([...app.writes].sort(), ['POST /ingest', 'POST /login'])
    assert.ok(app.seen.includes('beacon=true'), 'the page did send it')
  })
})

/** The production manager's strategy dependencies (launcher, egress proxy, credential-target checks). */
class LabManager extends PersonaAuthManager {
  deps() {
    return this.strategyDeps
  }
}

const ACCOUNT = { email: 'alice@lab.test', password: 'loopback-pass-1' }

/** One sign-in on `origin` by the production driver: its session value, or the error it ended with. */
async function drive(
  origin: string,
  vendorRoutes: LabVendorRoutes = { kind: 'none' },
  timeoutMs = 5_000,
): Promise<unknown> {
  const persona = {
    ...{ id: 'persona-code', handle: 'ada', roleLabel: 'User A', authKind: 'login' },
    ...{ originAllowlist: [origin], headerName: null, canaryMarkers: [], secret: ACCOUNT.password },
  } as unknown as ResolvedPersona
  return await browserLoginStrategy(
    new LabManager({ resolveHost: async () => ['127.0.0.1'], timeoutMs }).deps(),
    persona,
    { adapter: 'browser_session', email: ACCOUNT.email, loginUrl: `${origin}/login` },
    ...([ACCOUNT.email, ACCOUNT.password, origin, 'local_lab'] as const),
    {
      ...{ idpOrigins: [], assetOrigins: [], vendorRoutes },
      emailCode: { kind: 'vendor_test_code', code: '424242' },
    },
    { issuedOn: () => [], withdraw: () => {} },
    ...([undefined, null, false] as const),
  ).then(
    result => result.session?.value ?? '',
    (error: unknown) => error,
  )
}

describe('a one-time code that submits itself on its last digit', () => {
  for (const autoSubmit of ['navigation', 'fetch', 'slow fetch beside a button'] as const)
    test(`completes the sign-in by ${autoSubmit}, once`, async t => {
      const app = await codeLoginApp(t, autoSubmit)
      assert.match(String(await drive(app.origin)), /sid=loopback_session_/)
      assert.deepEqual(app.writes, ['POST /login', 'POST /verify'])
    })
})

/** A page script's helpers: a write that reports whether it left, and the sign-in form's submit handler. */
const ON_SUBMIT = (run: string) => `<script>
  const write = (path, body, headers = {}) => fetch(path, { method: 'POST', body, headers })
  const say = (name, sent) => sent.then(() => 'sent', () => 'refused').then(how => fetch('/seen?' + name + '=' + how))
  document.getElementById('login').addEventListener('submit', async event => {
    event.preventDefault()
    const form = event.target
    const fields = new URLSearchParams(new FormData(form))
    ${run}
  })
</script>`
const FORM = `<form id="login" method="post" action="/login"><input name="username" autocomplete="username">
  <input name="password" type="password"><button type="submit">Go</button></form>`
const SESSION = { 'set-cookie': 'sid=loopback_session_0123456789abcdef; Path=/' }
const LANDED = { status: 303, headers: { ...SESSION, location: '/home' } }
const TOKEN = 'k7Qp2xV9mB4tR8wZ1cN6'

describe('what a page may write while the host drives a sign-in step', () => {
  test('telemetry sent before the form submits itself: the sign-in goes through', async t => {
    const run = `await write('/ingest', 'submit'); form.submit()`
    const app = await signInFlowApp(t, {
      'GET /login': { body: FORM + ON_SUBMIT(run) },
      'POST /ingest': { status: 204 },
      'POST /login': LANDED,
      'GET /home': { body: ON_LOAD_WRITE },
    })
    assert.match(String(await drive(app.origin)), /sid=loopback_session_/)
    assert.deepEqual(app.writes, ['POST /ingest', 'POST /login'])
    assert.deepEqual(app.seen, ['landing=refused'])
  })

  test('a token the sign-in answered with signs no later write', async t => {
    const run = `const { token } = await (await write('/login', fields)).json()
      await say('graphql', write('/graphql', '{}', { authorization: 'Bearer ' + token }))`
    const app = await signInFlowApp(t, {
      'GET /login': { body: FORM + ON_SUBMIT(run) },
      'POST /login': { json: { token: TOKEN } },
    })
    await drive(app.origin)
    assert.deepEqual(app.writes, ['POST /login'])
    assert.deepEqual(app.seen, ['graphql=refused'])
  })

  test('nor does one it answered with in a header', async t => {
    const run = `const token = (await write('/login', fields)).headers.get('x-any')
      await say('plain', write('/ingest', '{}'))
      await say('graphql', write('/graphql', '{}', { authorization: 'Bearer ' + token }))`
    const app = await signInFlowApp(t, {
      'GET /login': { body: FORM + ON_SUBMIT(run) },
      'POST /login': { headers: { 'x-any': TOKEN }, json: { ok: true } },
    })
    await drive(app.origin)
    assert.deepEqual(app.writes, ['POST /login', 'POST /ingest'])
    assert.deepEqual(app.seen, ['plain=sent', 'graphql=refused'])
  })

  test('nor does a cookie, however short', async t => {
    const run = `await write('/login', fields); await say('graphql', write('/graphql', '{}'))`
    const app = await signInFlowApp(t, {
      'GET /login': { body: FORM + ON_SUBMIT(run) },
      'POST /login': { headers: { 'set-cookie': 'sid=1; Path=/; HttpOnly' }, json: { ok: true } },
    })
    await drive(app.origin)
    assert.deepEqual(app.writes, ['POST /login'])
    assert.deepEqual(app.seen, ['graphql=refused'])
  })

  test('a framed or popup form submit never leaves, and the sign-in does', async t => {
    const run = `const extra = document.getElementById('extra')
      window.open('about:blank', 'popup')
      for (extra.target of ['frame', 'popup']) { extra.submit(); await new Promise(done => setTimeout(done, 300)) }
      form.submit()`
    const app = await signInFlowApp(t, {
      'GET /login': {
        body: `${FORM}<iframe name="frame"></iframe>
          <form id="extra" method="post" action="/poll"><input name="d" value="40"></form>${ON_SUBMIT(run)}`,
      },
      'POST /login': LANDED,
      'GET /home': {},
    })
    assert.match(String(await drive(app.origin)), /sid=loopback_session_/)
    assert.deepEqual(app.writes, ['POST /login'])
  })

  test('a form hidden before it posts still signs in', async t => {
    const run = `form.hidden = true
      await fetch('/csrf'); await new Promise(done => setTimeout(done, 300))
      if ((await write('/login', fields)).ok) location.href = '/home'`
    const app = await signInFlowApp(t, {
      'GET /login': { body: FORM + ON_SUBMIT(run) },
      'POST /login': { headers: SESSION, json: { ok: true } },
      'GET /home': {},
    })
    assert.match(String(await drive(app.origin)), /sid=loopback_session_/)
    assert.deepEqual(app.writes, ['POST /login'])
  })

  test('a 307 back to the sign-in itself finds no pass left', async t => {
    const app = await signInFlowApp(t, {
      'GET /login': { body: FORM },
      'POST /login': { status: 307, headers: { location: '/login' } },
    })
    await drive(app.origin, { kind: 'none' }, 2_000)
    assert.deepEqual(app.writes, ['POST /login'])
  })
})

describe('a sign-in through an identity provider that hands back by a write', () => {
  const START = `<form method="post" action="/start"><button type="submit">Weiter</button></form>`
  const EXCHANGE = `<script>
    const query = new URLSearchParams(location.search)
    fetch('/api/sessionLogin', { method: 'POST', body: query })
      .then(answer => { if (answer.ok) location.href = '/home' })
  </script>`

  test('an OpenID Connect form_post callback signs in', async t => {
    const idp = await formPostIdp(t, origin => ({
      body: `<form id="back" method="post" action="${origin}/callback"><input name="code" value="c-1"></form>
        <script>document.getElementById('back').submit()</script>`,
    }))
    const app = await signInFlowApp(t, {
      'GET /login': { body: START },
      'POST /start': { status: 303, headers: { location: idp.signInUrl } },
      'POST /callback': LANDED,
      'GET /home': { body: ON_LOAD_WRITE },
    })
    idp.returnTo(app.origin)
    assert.match(String(await drive(app.origin, idp.routes)), /sid=loopback_session_/)
    assert.deepEqual(idp.signIns, [ACCOUNT.email])
    assert.deepEqual(app.writes, ['POST /start', 'POST /callback'])
    assert.deepEqual(app.seen, ['landing=refused'])
  })

  test('a redirect back to a page that exchanges the code signs in, and then writes nothing', async t => {
    const idp = await formPostIdp(t, origin => ({
      ...{ status: 302, headers: { location: `${origin}/callback?code=c-1` } },
    }))
    const app = await signInFlowApp(t, {
      'GET /login': { body: START },
      'POST /start': { status: 303, headers: { location: idp.signInUrl } },
      'GET /callback': { body: EXCHANGE },
      'POST /api/sessionLogin': { headers: SESSION, json: { ok: true } },
      'GET /home': { body: ON_LOAD_WRITE },
    })
    idp.returnTo(app.origin)
    assert.match(String(await drive(app.origin, idp.routes)), /sid=loopback_session_/)
    assert.deepEqual(app.writes, ['POST /start', 'POST /api/sessionLogin'])
    assert.deepEqual(app.seen, ['landing=refused'])
  })

  test("a page script's own write to the provider, then the app's session exchange, signs in", async t => {
    const idp = await formPostIdp(t, () => ({
      headers: { 'access-control-allow-origin': '*' },
      json: { idToken: TOKEN },
    }))
    const run = `const { idToken } = await (await write('${idp.signInUrl}', fields.get('username'))).json()
      if ((await write('/api/sessionLogin', idToken)).ok) location.href = '/home'`
    const app = await signInFlowApp(t, {
      'GET /login': { body: FORM + ON_SUBMIT(run) },
      'POST /api/sessionLogin': { headers: SESSION, json: { ok: true } },
      'GET /home': { body: ON_LOAD_WRITE },
    })
    assert.match(String(await drive(app.origin, idp.routes)), /sid=loopback_session_/)
    assert.deepEqual(app.writes, ['POST /api/sessionLogin'])
    assert.deepEqual(app.seen, ['landing=refused'])
  })
})

/** A form nobody sees that submits itself, as the page's own main-frame navigation. */
const hiddenSubmit = (action: string, when: 'parsing' | 'loaded') => {
  const submit = `document.getElementById('hidden').submit()`
  const run = when === 'parsing' ? submit : `addEventListener('load', () => ${submit})`
  return `<form id="hidden" method="post" action="${action}"></form><script>${run}</script>`
}

const HOME = { status: 303, location: '/home' } as const

async function signIn(t: TestContext, options: SteppedLoginOptions, timeoutMs = 15_000) {
  const app = await steppedLoginApp(t, options)
  const { storage, projectId, personaId } = loopbackLoginProject(t, app.origin)
  const manager = new PersonaAuthManager({ resolveHost: async () => ['127.0.0.1'], timeoutMs })
  const session = await manager.authenticatePersona(storage, projectId, personaId).then(
    result => result.session?.value ?? '',
    (error: unknown) => error,
  )
  return { session, writes: app.writes }
}

describe('a sign-in in steps', () => {
  const plain = { identifierExtra: '', landingExtra: '', answer: HOME }
  for (const [passwordSubmit, how] of [
    ['button', 'a click'],
    ['none', 'Enter'],
  ] as const) {
    test(`the identifier by a click, the password by ${how}`, async t => {
      const { session, writes } = await signIn(t, { ...plain, passwordSubmit })
      assert.match(String(session), /sid=loopback_session_/)
      assert.deepEqual(writes, ['POST /identify', 'POST /login'])
    })
  }

  test('a hidden form that submits itself never reaches the app, before or after the sign-in', async t => {
    const { session, writes } = await signIn(t, {
      ...{ passwordSubmit: 'button', answer: HOME },
      identifierExtra: hiddenSubmit('/logout', 'loaded'),
      landingExtra: hiddenSubmit('/account/terms/accept', 'loaded'),
    })
    assert.match(String(session), /sid=loopback_session_/)
    assert.deepEqual(writes, ['POST /identify', 'POST /login'])
  })

  test('one that submits itself while the page still parses writes nothing either', async t => {
    // Playwright never sees that page finish loading, so the sign-in ends there.
    const identifierExtra = hiddenSubmit('/logout', 'parsing')
    const options = { ...plain, passwordSubmit: 'button', identifierExtra } as const
    const { writes } = await signIn(t, options, 3_000)
    assert.ok(!writes.includes('POST /logout'), String(writes))
  })

  for (const status of [307, 308] as const) {
    test(`a ${status} that repeats the sign-in's write elsewhere is refused at the proxy`, async t => {
      const { writes } = await signIn(t, {
        ...{ ...plain, passwordSubmit: 'button' },
        answer: { status, location: '/account/terms/accept' },
      })
      assert.deepEqual(writes, ['POST /identify', 'POST /login'])
    })
  }
})
