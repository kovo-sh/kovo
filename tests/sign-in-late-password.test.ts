/**
 * Real Chromium: a password step that comes a moment after the address. Kovo waits for it within the time of the step, whatever
 * the page shows meanwhile: one that is only loading cannot be told from one that went on without a password.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import type { FormChoice } from '../src/server/boundary/auth/sign-in-seen.ts'
import { ACCOUNT, signInAt, type DriveOptions } from './helpers/form-login-driver.ts'
import { chromiumGap, SESSION_COOKIE } from './helpers/real-sign-in-browser.ts'
import { signInFlowApp, type FlowAnswer, type FlowRoute } from './helpers/sign-in-flow-app.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const SKIP = await chromiumGap()
const LIMIT_MS = 8_000
/** Later than Kovo's look for the form, and than the text it types there. */
const LEAVES_MS = 1_500
const EMAIL = '<input name="email" type="email">'
const PASSWORD = '<input name="password" type="password">'
const VISITOR = { 'set-cookie': 'visitor=anonymous_visitor_0123456789abcdef; Path=/' }
const page = (button: 'on' | 'off', run: string, more = '') => `<main id="app">
  <form id="in" onsubmit="return false">${EMAIL}<button${button === 'off' ? ' disabled' : ''}>Go on</button></form>${more}</main>
  <script>
    const app = document.getElementById('app')
    const after = (ms, run) => setTimeout(run, ms)
    const PASSWORD_FORM = '<form id="secret" method="post" action="/enter">${PASSWORD}<button>Sign in</button></form>'
    const leave = () => document.getElementById('in').remove()
    const ask = () => app.insertAdjacentHTML('beforeend', PASSWORD_FORM)
    const onPress = run => document.getElementById('in').addEventListener('submit', run)
    ${run}
  </script>`

async function signIn(
  t: TestContext,
  body: string,
  routes: Record<string, FlowRoute> = {},
  drive: DriveOptions = {},
) {
  const app = await signInFlowApp(t, {
    'GET /login': { headers: VISITOR, body },
    'POST /enter': (_req, sent) =>
      new URLSearchParams(sent).get('password') === ACCOUNT.password
        ? { status: 303, headers: { ...SESSION_COOKIE, location: '/home' } }
        : { status: 422 },
    ...routes,
  })
  const startedMs = Date.now()
  const ended = await signInAt(app.origin, { timeoutMs: LIMIT_MS, ...drive })
  const tookMs = Date.now() - startedMs
  t.diagnostic(`${ended instanceof Error ? ended.message : 'signed in'} | ${tookMs} ms`)
  return { ended, tookMs, writes: app.writes }
}

/** The session came, beside the cookie of every visitor. */
function assertSignedIn({ ended }: Awaited<ReturnType<typeof signIn>>): void {
  if (ended instanceof Error) throw ended
  assert.match(ended.value, /sid=real_browser_session/)
}

function assertNeverAsked({ ended, writes }: Awaited<ReturnType<typeof signIn>>): void {
  assert.ok(ended instanceof PersonaAuthError, JSON.stringify(ended))
  assert.equal(ended.code, 'AUTH_FAILED', ended.message)
  assert.match(ended.message, /never asked for its password/)
  assert.equal(ended.observation?.cause.kind, 'no_secret_step')
  assert.deepEqual(writes, [])
}

describe('a password step that comes late', { concurrency: 4 }, () => {
  /** The step is in the page all the time, and moves in: until then it has no height. */
  const SLIDES = `<style>#step { height: 0; overflow: hidden; visibility: hidden }
    #step.in { height: 80px; visibility: visible }</style>
    <div id="step"><form method="post" action="/enter">${PASSWORD}<button>Sign in</button></form></div>`
  const slideIn = "document.getElementById('step').className = 'in'"
  for (const lateMs of [300, 3_000]) {
    const cases: Record<string, string> = {
      'slides in after the press': page(
        'on',
        `onPress(() => after(${lateMs}, () => { leave(); ${slideIn} }))`,
        SLIDES,
      ),
      'slides in after the address form left by itself': page(
        'off',
        `after(${LEAVES_MS}, () => { leave(); app.append('Welcome back'); after(${lateMs}, () => { ${slideIn} }) })`,
        SLIDES,
      ),
      'is drawn after the press took the address form away': page(
        'on',
        `onPress(() => { leave(); after(${lateMs}, ask) })`,
      ),
      'is drawn after the address form left while its button was off': page(
        'off',
        `after(${LEAVES_MS}, () => { leave(); after(${lateMs}, ask) })`,
      ),
    }
    for (const [what, body] of Object.entries(cases))
      test(`${what}, ${lateMs} ms later`, async t => {
        if (SKIP !== null) return t.skip(SKIP)
        const went = await signIn(t, body)
        assertSignedIn(went)
        assert.deepEqual(went.writes, ['POST /enter'])
      })
  }

  test('is drawn by a timer while the page says that it is loading', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const loading = `leave(); app.append('Loading'); after(2_000, ask)`
    for (const body of [
      page('off', `after(${LEAVES_MS}, () => { ${loading} })`),
      page('on', `onPress(() => { ${loading} })`),
    ])
      assertSignedIn(await signIn(t, body))
  })

  test('is loaded while the page says that it is loading', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const run = `after(${LEAVES_MS}, () => { leave(); app.append('One moment'); fetch('/step').then(ask) })`
    const went = await signIn(t, page('off', run), {
      'GET /step': { json: {}, afterMs: 3_000 },
    })
    assertSignedIn(went)
  })

  test('shows, and hides again until the app has answered the address', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const run = `onPress(() => {
      leave(); ${slideIn}
      after(500, () => { document.getElementById('step').className = '' })
      after(2_500, () => { ${slideIn} })
      fetch('/start', { method: 'POST', body: 'x' })
    })`
    assertSignedIn(
      await signIn(t, page('on', run, SLIDES), { 'POST /start': { json: {}, afterMs: 1_500 } }),
    )
  })

  test('is drawn after the address form went away and came back empty', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const again = `<form id="in" onsubmit="leave(); ask(); return false">${EMAIL}<button>Go on</button></form>`
    const run = `after(${LEAVES_MS}, () => { leave(); after(1_000, () => app.insertAdjacentHTML('beforeend', '${again}')) })`
    assertSignedIn(await signIn(t, page('off', run)))
  })

  test('shows while Kovo goes for the button: no form leaves with an empty password', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const body = `<form id="in" method="post" action="/enter">${EMAIL}<span></span><button>Go on</button></form>
      <script>document.querySelector('button').addEventListener('mouseenter', () => {
        document.querySelector('span').innerHTML = '${PASSWORD}' }, { once: true })</script>`
    const went = await signIn(t, body)
    assertSignedIn(went)
    assert.deepEqual(went.writes, ['POST /enter'])
  })

  test('is told from the password field of another form that shows all the time', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const other = `<form method="post" action="/unlock"><input name="access" type="password"><button>Unlock</button></form>`
    const own = `<form id="in" method="post" action="/enter">${EMAIL}<span hidden>${PASSWORD}</span><button>Go on</button></form>
      <script>document.getElementById('in').addEventListener('submit', event => {
        const step = document.querySelector('#in span')
        if (!step.hidden) return
        event.preventDefault()
        setTimeout(() => { step.hidden = false }, 1_000)
      })</script>`
    const went = await signIn(t, own + other)
    assertSignedIn(went)
    assert.deepEqual(went.writes, ['POST /enter'])
  })

  test('a code field that comes instead is no reason to wait on', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const code = `<form method="post" action="/verify"><input name="code" autocomplete="one-time-code"><button>Sign in</button></form>`
    const run = `after(${LEAVES_MS}, () => { leave(); after(300, () => app.insertAdjacentHTML('beforeend', '${code}')) })`
    const went = await signIn(t, page('off', run), {
      'POST /verify': { status: 303, headers: { ...SESSION_COOKIE, location: '/home' } },
    })
    assertSignedIn(went)
    assert.ok(went.tookMs < LIMIT_MS, `${went.tookMs} ms`)
  })

  test('never comes: the page went on to something else without it', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const welcome = `after(${LEAVES_MS}, () => { leave(); app.append('Welcome') })`
    const went = await signIn(t, page('off', welcome))
    assertNeverAsked(went)
    assert.ok(went.tookMs < 2 * LIMIT_MS, `the step's time passes once: ${went.tookMs} ms`)
    const elsewhere = `after(${LEAVES_MS}, () => { location.href = '/welcome' })`
    const left = await signIn(t, page('off', elsewhere), {
      'GET /welcome': { headers: VISITOR, body: '<h1>Welcome</h1>' },
    })
    assertNeverAsked(left)
    assert.ok(left.tookMs < 2 * LIMIT_MS, `the step's time passes once: ${left.tookMs} ms`)
  })

  test('never comes in the time of the step: the page is still loading then', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const run = `after(${LEAVES_MS}, () => { leave(); app.append('Loading'); after(${2 * LIMIT_MS}, ask) })`
    assertNeverAsked(await signIn(t, page('off', run)))
  })

  test('never comes: a hidden password field alone is no question for it', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const run = `after(${LEAVES_MS}, () => { leave(); app.append('Welcome') })`
    assertNeverAsked(await signIn(t, page('off', run, SLIDES)))
  })

  test('never comes after the press either', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    assertNeverAsked(
      await signIn(t, page('on', "onPress(() => { leave(); app.append('Welcome') })")),
    )
  })
})

/** A form that makes an account stands in the page beside the one to sign in with. */
describe('the password field of another form', { concurrency: 4 }, () => {
  const JOIN = `<form method="post" action="/join">${EMAIL}
    <input name="password" type="password" autocomplete="new-password"><button type="submit">Join</button></form>`
  /** Nothing in its fields says that it makes an account. */
  const PLAIN_JOIN = `<form method="post" action="/join"><input name="nick">
    <input name="password" type="password"><button type="submit">Join</button></form>`
  const ADDRESS = `<form method="post" action="/start">${EMAIL}<button>Go on</button></form>`
  const SECRET = '<input name="secret" type="password">'
  const enter: FlowRoute = (_req, sent) =>
    new URLSearchParams(sent).get('secret') === ACCOUNT.password
      ? { status: 303, headers: { ...SESSION_COOKIE, location: '/home' } }
      : { status: 303, headers: { location: '/login' } }
  const APP: Record<string, FlowRoute> = {
    'POST /start': { status: 303, headers: { location: '/password' } },
    'GET /password': {
      body: `${JOIN}<form method="post" action="/enter">${SECRET}<button>Sign in</button></form>`,
    },
    'POST /enter': enter,
  }

  for (const [where, body] of Object.entries({
    'after the address form': ADDRESS + JOIN,
    'before the address form': JOIN + ADDRESS,
    'before the address form, and nothing marks it': PLAIN_JOIN + ADDRESS,
  }))
    for (const passwordField of ['secret', undefined])
      test(`stands ${where}, the account's field ${passwordField ? '' : 'not '}declared`, async t => {
        if (SKIP !== null) return t.skip(SKIP)
        const went = await signIn(t, body, APP, { ...(passwordField ? { passwordField } : {}) })
        assertSignedIn(went)
        assert.deepEqual(went.writes, ['POST /start', 'POST /enter'])
        assert.ok(went.tookMs < LIMIT_MS, `no step waits for the other form: ${went.tookMs} ms`)
      })

  test('stands beside a one-page form without the declared field: nothing is sent', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const onePage = `<form method="post" action="/enter">${EMAIL}${PASSWORD}<button>Sign in</button></form>`
    for (const body of [onePage, JOIN + onePage]) {
      const { ended, writes } = await signIn(t, body, APP, { passwordField: 'secret' })
      assert.ok(ended instanceof PersonaAuthError, JSON.stringify(ended))
      assert.match(ended.message, /Declared login passwordField "secret" was not found/)
      assert.deepEqual(writes, [])
    }
  })

  test('stays in the page after the sign-in worked: the account is signed in', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const own = `<form id="in">${EMAIL}${SECRET}<button>Sign in</button></form><script>
      document.getElementById('in').addEventListener('submit', async event => {
        event.preventDefault()
        const form = event.target
        await fetch('/enter', { method: 'POST', body: new URLSearchParams(new FormData(form)) })
        form.remove()
      })</script>`
    for (const join of [JOIN, PLAIN_JOIN]) {
      const went = await signIn(t, join + own, {
        'POST /enter': (_req, sent) =>
          new URLSearchParams(sent).get('secret') === ACCOUNT.password
            ? { headers: SESSION_COOKIE }
            : { status: 401 },
      })
      assertSignedIn(went)
      assert.deepEqual(went.writes, ['POST /enter'])
      assert.ok(went.tookMs < LIMIT_MS, `no step waits for the other form: ${went.tookMs} ms`)
    }
  })

  test('is all that is left when no password is asked for: Kovo does not type there', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const welcome = { body: `<h1>Welcome</h1>${PLAIN_JOIN}`, headers: VISITOR }
    const { ended, writes } = await signIn(
      t,
      PLAIN_JOIN + ADDRESS,
      { ...APP, 'GET /password': welcome },
      { timeoutMs: 3_000 },
    )
    assert.ok(ended instanceof PersonaAuthError, JSON.stringify(ended))
    assert.match(ended.message, /never asked for its password/)
    assert.deepEqual(writes, ['POST /start'])
  })

  test('says nothing against a refusal: the form Kovo filled in shows again', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    // Some apps mark the field of their own sign-in as one for a new password, so that no browser fills it in.
    const marked = SECRET.replace('>', ' autocomplete="new-password">')
    const refuse = { status: 303, headers: { location: '/login' } }
    for (const body of [
      `<form method="post" action="/enter">${EMAIL}${marked}<button>Sign in</button></form>`,
      ADDRESS + JOIN,
    ]) {
      const routes = { ...APP, 'POST /enter': refuse }
      const { ended } = await signIn(t, body, routes, { timeoutMs: 3_000 })
      assert.ok(ended instanceof PersonaAuthError, JSON.stringify(ended))
      assert.equal(ended.code, 'INVALID_CREDENTIALS', ended.message)
    }
  })
})

/** Two forms that both take a password account's address, and nothing in their fields says which one makes an account. */
describe('a sign-in form beside one that makes an account', { concurrency: 4 }, () => {
  const JOIN = `<form method="post" action="/join">${EMAIL}${PASSWORD}<button type="submit">Join</button></form>`
  const OWN = `<form method="post" action="/enter"><input name="login" type="email">
    <input name="secret" type="password"><button>Sign in</button></form>`
  const ADDRESS = `<form method="post" action="/start"><input name="login" type="email"><button>Go on</button></form>`
  const back = { status: 303, headers: { location: '/login' } }
  const known = (sent: string, name: string): FlowAnswer =>
    new URLSearchParams(sent).get(name) === ACCOUNT.password
      ? { status: 303, headers: { ...SESSION_COOKIE, location: '/home' } }
      : back
  const APP: Record<string, FlowRoute> = {
    'POST /join': back,
    'POST /enter': (_req, sent) => known(sent, 'secret'),
    'POST /start': { status: 303, headers: { location: '/password' } },
    'GET /password': {
      body: `<form method="post" action="/enter"><input name="secret" type="password"><button>Sign in</button></form>`,
    },
  }
  const orders = (join: string, own: string) => ({ first: join + own, last: own + join })
  const OVER = 'position:fixed;inset:0;width:100%;height:100%;max-width:none;max-height:none'
  const MODAL = `<script>document.getElementById('box').showModal()</script>`
  // Fields that no form owns, each pair in a box of its own.
  const loose = (html: string, path: string) =>
    html
      .replace(/<form[^>]*>/, `<div data-to="${path}">`)
      .replace('</form>', '</div>')
      .replace(' type="submit"', '')
  const LOOSE = `<script>document.addEventListener('keydown', async event => {
    const box = event.target.closest('[data-to]')
    if (event.key !== 'Enter' || box === null) return
    const body = new URLSearchParams([...box.querySelectorAll('input')].map(field => [field.name, field.value]))
    await fetch(box.dataset.to, { method: 'POST', body })
    location.href = '/home' })</script>`

  const DIALOGS = {
    'a dialog that is open over the page': [JOIN, `<dialog open style="${OVER}">${OWN}</dialog>`],
    'a dialog opened with showModal()': [JOIN, `<dialog id="box">${OWN}</dialog>`, MODAL],
    'a box over an inert page': [`<main inert>${JOIN}</main>`, `<div role="dialog">${OWN}</div>`],
    'a dialog, and no form owns a field': [
      loose(JOIN, '/join'),
      `<dialog id="box">${loose(OWN, '/enter')}</dialog>`,
      LOOSE + MODAL,
    ],
  }
  for (const [what, [join = '', own = '', after = '']] of Object.entries(DIALOGS))
    for (const [where, body] of Object.entries(orders(join, own)))
      test(`in ${what}, the other form ${where}`, async t => {
        if (SKIP !== null) return t.skip(SKIP)
        const went = await signIn(t, body + after, APP)
        assertSignedIn(went)
        assert.deepEqual(went.writes, ['POST /enter'])
      })

  test('in a page under a dialog that asks to make an account: the names of its fields say so', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const body = `${OWN}<dialog id="box">${JOIN}</dialog>${MODAL}`
    const without = await signIn(t, body, APP, { timeoutMs: 3_000 })
    assert.deepEqual(without.writes, ['POST /join'])
    assert.equal(formsOf(without).others[0]?.button, 'Sign in')
    const named = await signIn(t, body, APP, { emailField: 'login', passwordField: 'secret' })
    assertSignedIn(named)
    assert.deepEqual(named.writes, ['POST /enter'])
  })

  test('is not under what decorates its own fields', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const label = '<span style="position:absolute;inset:0">Password</span>'
    const decorated = OWN.replace('<input name="login" type="email">', field => {
      return `<span style="position:relative">${field}${label}</span>`
    })
    const went = await signIn(t, decorated + JOIN, APP)
    assertSignedIn(went)
    assert.deepEqual(went.writes, ['POST /enter'])
  })

  /** The refusal, and the forms it names. */
  function formsOf({ ended }: Awaited<ReturnType<typeof signIn>>): FormChoice {
    assert.ok(ended instanceof PersonaAuthError, JSON.stringify(ended))
    assert.equal(ended.code, 'INVALID_CREDENTIALS', ended.message)
    const forms = ended.observation?.forms
    assert.ok(forms, ended.message)
    return forms
  }
  const joined = { emailField: 'email', passwordField: 'password', button: 'Join' }

  for (const [where, body] of Object.entries(orders(JOIN, ADDRESS))) {
    test(`asks for the address alone, the other form ${where}: a refusal names both`, async t => {
      if (SKIP !== null) return t.skip(SKIP)
      const went = await signIn(t, body, APP, { timeoutMs: 3_000 })
      assert.deepEqual(went.writes, ['POST /join'])
      assert.deepEqual(formsOf(went), {
        typedInto: joined,
        others: [{ emailField: 'login', passwordField: null, button: 'Go on' }],
      })
      assert.ok(went.ended instanceof Error)
      assert.match(
        went.ended.message,
        /The page showed 2 forms that could be the sign-in\. Kovo typed the password into this one: address field "email", password field "password" and the button "Join"\. Kovo left out: address field "login" and the button "Go on"\.$/,
      )
    })

    for (const names of [{ emailField: 'login' }, { emailField: 'login', passwordField: 'secret' }])
      test(`asks for the address alone, the other form ${where}: with ${Object.keys(names).join(' and ')}`, async t => {
        if (SKIP !== null) return t.skip(SKIP)
        const went = await signIn(t, body, APP, names)
        assertSignedIn(went)
        assert.deepEqual(went.writes, ['POST /start', 'POST /enter'])
      })
  }

  test('has an address field of the same name: the name of its password field tells it', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const same = ADDRESS.replace('name="login"', 'name="email"')
    const names = { emailField: 'email', passwordField: 'secret' }
    const went = await signIn(t, JOIN + same, APP, names)
    assertSignedIn(went)
    assert.deepEqual(went.writes, ['POST /start', 'POST /enter'])
  })

  test('that mails a link beside the password form changes nothing, and a refusal names it', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    for (const body of Object.values(orders(ADDRESS, OWN))) {
      const went = await signIn(t, body, APP)
      assertSignedIn(went)
      assert.deepEqual(went.writes, ['POST /enter'])
    }
    const refused = await signIn(
      t,
      ADDRESS + OWN,
      { ...APP, 'POST /enter': back },
      { timeoutMs: 3_000 },
    )
    assert.equal(formsOf(refused).typedInto.passwordField, 'secret')
  })

  /** The form that makes an account, asking for something more; what tells it is that Kovo does not have that. */
  const asking = (more: string, form = JOIN) => form.replace('><input', `>${more}<input`)
  const NAME = '<input name="full">'
  const CHOICE = '<select name="plan"><option value="">Plan</option><option>Team</option></select>'
  const CODE = '<input name="code" autocomplete="one-time-code">'
  const COMPLETE = {
    'a name': [asking(NAME), OWN],
    'a choice': [asking(CHOICE), OWN],
    'a longer text': [asking('<textarea name="about"></textarea>'), OWN],
    'a second address': [asking('<input name="username">'), OWN],
    'a name, and no form owns a field': [
      loose(asking(NAME), '/join'),
      loose(OWN, '/enter') + LOOSE,
    ],
    'a name, while the sign-in shows a code field': [
      asking(NAME),
      OWN.replace('<button>', `${CODE}<button>`),
    ],
    'a name, while the sign-in has one filled in, one hidden and one switched off': [
      asking(NAME),
      asking(
        '<input name="org" value="lab"><input name="trap" hidden><input name="old" disabled>' +
          '<label><input name="keep" type="checkbox">Stay</label>',
        OWN,
      ),
    ],
  }
  for (const [what, [join = '', own = '']] of Object.entries(COMPLETE))
    test(`is told from one that also asks for ${what}, first and last`, async t => {
      if (SKIP !== null) return t.skip(SKIP)
      for (const body of Object.values(orders(join, own))) {
        const went = await signIn(t, body, APP)
        assertSignedIn(went)
        assert.deepEqual(went.writes, ['POST /enter'])
      }
    })

  test('asks for the address alone: nothing is sent to one that also asks for a name', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const later = `${asking(NAME)}<form method="post" action="/enter">
      <input name="secret" type="password"><button>Sign in</button></form>`
    for (const body of Object.values(orders(asking(NAME), ADDRESS)))
      for (const step of [APP['GET /password'] ?? {}, { body: later }]) {
        const went = await signIn(t, body, { ...APP, 'GET /password': step })
        assertSignedIn(went)
        assert.deepEqual(went.writes, ['POST /start', 'POST /enter'])
      }
  })

  /** The form with these fields marked as required, so that it says of the others that they are not. */
  const requiring = (form: string, ...names: string[]) =>
    names.reduce((html, name) => html.replace(`name="${name}"`, `name="${name}" required`), form)
  const ORG = '<input name="org">'
  const OPTIONAL = {
    'a text it can do without': requiring(asking(ORG, OWN), 'login', 'secret'),
    'a choice it can do without': requiring(asking(CHOICE, OWN), 'login', 'secret'),
    'a code the account does not have': OWN.replace('<button>', `${CODE}<button>`),
  }
  for (const [what, own] of Object.entries(OPTIONAL))
    test(`shows ${what}: nothing is sent to a form for an address alone`, async t => {
      if (SKIP !== null) return t.skip(SKIP)
      const news = `<form method="post" action="/news"><input name="reader" type="email"><button>Subscribe</button></form>`
      for (const body of Object.values(orders(news, own))) {
        const went = await signIn(t, body, APP, { code: 'none', timeoutMs: 3_000 })
        assertSignedIn(went)
        assert.deepEqual(went.writes, ['POST /enter'])
      }
    })

  test('asks for the address alone: a form that requires a name still comes after it', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const join = requiring(asking(NAME), 'email', 'password', 'full')
    for (const body of Object.values(orders(join, ADDRESS))) {
      const went = await signIn(t, body, APP)
      assertSignedIn(went)
      assert.deepEqual(went.writes, ['POST /start', 'POST /enter'])
    }
  })

  test('is one of two that ask for more, or for a code the account does not have: the first is used', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const company = '<input name="company">'
    const own = asking(company, OWN)
    const { first, last } = orders(asking(NAME + company), own)
    const refused = await signIn(t, first, APP, { timeoutMs: 3_000 })
    assert.deepEqual(refused.writes, ['POST /join'])
    assert.equal(formsOf(refused).others[0]?.passwordField, 'secret')
    const code = OWN.replace('<button>', `${CODE}<button>`)
    for (const body of [last, own, code + asking(NAME)]) {
      const went = await signIn(t, body, APP, { code: 'none' })
      assertSignedIn(went)
      assert.deepEqual(went.writes, ['POST /enter'])
    }
    const without = await signIn(t, code + JOIN, APP, { code: 'none', timeoutMs: 3_000 })
    assert.deepEqual(without.writes, ['POST /join'])
  })

  test('is under a dialog that asks for more: what is on top still comes first', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    for (const own of [OWN, ADDRESS]) {
      const body = `${own}<dialog id="box">${asking(NAME)}</dialog>${MODAL}`
      const went = await signIn(t, body, APP, { timeoutMs: 3_000 })
      assert.deepEqual(went.writes, ['POST /join'])
      assert.equal(formsOf(went).others.length, 1)
    }
  })

  test('that is alone, or beside a form marked as one for a new password: a refusal names none', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const marked = JOIN.replace('type="password"', 'type="password" autocomplete="new-password"')
    for (const body of [OWN, marked + OWN]) {
      const { ended } = await signIn(t, body, { ...APP, 'POST /enter': back }, { timeoutMs: 3_000 })
      assert.ok(ended instanceof PersonaAuthError, JSON.stringify(ended))
      assert.equal(ended.code, 'INVALID_CREDENTIALS', ended.message)
      assert.equal(ended.observation?.forms, null)
      assert.doesNotMatch(ended.message, /could be the sign-in/)
    }
  })
})
