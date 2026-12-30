/**
 * Real Chromium: Kovo and Playwright mean the same by "shown". An address-first page may keep an empty password field that
 * nobody sees, for password managers: Kovo takes that for no question for the password, and one that Playwright calls visible
 * for the one it is.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import type { AuthBrowserPage } from '../../src/server/boundary/auth/auth-browser-driver.ts'
import { PersonaAuthError } from '../../src/server/boundary/auth/persona-auth-types.ts'
import { coverOf } from '../../src/server/boundary/auth/sign-in-cover.ts'
import { seeing } from '../../src/server/boundary/auth/sign-in-fields.ts'
import { ACCOUNT, signInAt } from '../helpers/form-login-driver.ts'
import { chromiumGap, SESSION_COOKIE, signedInAs } from '../helpers/real-sign-in-browser.ts'
import { signInFlowApp } from '../helpers/sign-in-flow-app.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const SKIP = await chromiumGap()
const LOADS_MS = 1_000
const EMAIL = '<input name="email" type="email">'
const kept = (style: string) => `<input name="kept" type="password" tabindex="-1" style="${style}">`
const BARE = 'position:absolute;border:0;padding:0;'
/** Each password field of an address form, and whether Playwright calls it visible. */
const KEPT = {
  'of zero size': { field: kept(`${BARE}width:0;height:0`), visible: false },
  'of zero height': { field: kept(`${BARE}height:0`), visible: false },
  'of zero size that must be filled in': {
    field: kept(`${BARE}width:0;height:0`).replace('>', ' aria-required="true">'),
    visible: false,
  },
  'of one pixel': { field: kept(`${BARE}width:1px;height:1px`), visible: true },
  'outside the page': { field: kept('position:absolute;left:-9999px'), visible: true },
  'with opacity 0': { field: kept('opacity:0'), visible: true },
} as const

/** The app takes the address first; a password that came with it signs in too. */
async function signIn(t: TestContext, field: string, button: 'on' | 'off') {
  const sent: string[] = []
  const known = (body: string, name: string) =>
    new URLSearchParams(body).get(name) === ACCOUNT.password
  const home = { status: 303, headers: { ...SESSION_COOKIE, location: '/home' } }
  const app = await signInFlowApp(t, {
    'GET /login': {
      body: `<form id="in" method="post" action="/start">${EMAIL}${field}
        <button type="submit"${button === 'off' ? ' disabled' : ''}>Go on</button></form>
        <script>setTimeout(() => { document.querySelector('#in button').disabled = false }, ${LOADS_MS})</script>`,
    },
    'POST /start': (_req, body) => {
      sent.push(body)
      return known(body, 'kept') ? home : { status: 303, headers: { location: '/password' } }
    },
    'GET /password': {
      body: `<form method="post" action="/enter"><input name="password" type="password"><button>Sign in</button></form>`,
    },
    'POST /enter': (_req, body) => (known(body, 'password') ? home : { status: 422 }),
  })
  const startedMs = Date.now()
  const ended = await signInAt(app.origin, { timeoutMs: 6_000 })
  t.diagnostic(
    `${ended instanceof Error ? ended.message : 'signed in'} | ${app.writes.join(', ')} | ${Date.now() - startedMs} ms`,
  )
  return { ended, sent, writes: app.writes }
}

describe('a password field kept in an address form', { concurrency: 3 }, () => {
  for (const [what, { field, visible }] of Object.entries(KEPT))
    for (const button of ['on', 'off'] as const)
      test(`${what}, the button ${button}`, async t => {
        if (SKIP !== null) return t.skip(SKIP)
        const { ended, sent, writes } = await signIn(t, field, button)
        signedInAs(ended)
        assert.deepEqual(writes, visible ? ['POST /start'] : ['POST /start', 'POST /enter'])
        const typed = new URLSearchParams(sent[0]).get('kept')
        assert.equal(typed, visible ? ACCOUNT.password : '')
      })

  test('that the page keeps before its real one is not the one Kovo types into', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const app = await signInFlowApp(t, {
      'GET /login': {
        body: `<form id="in" method="post" action="/enter">${EMAIL}${KEPT['of zero size'].field}
          <input id="real" name="password" type="password" hidden><button>Go on</button></form>
          <script>document.getElementById('in').addEventListener('submit', event => {
            const real = document.getElementById('real')
            if (!real.hidden) return
            event.preventDefault()
            document.querySelector('[name="email"]').hidden = true
            real.hidden = false
          })</script>`,
      },
      'POST /enter': (_req, body) =>
        new URLSearchParams(body).get('password') === ACCOUNT.password
          ? { status: 303, headers: { ...SESSION_COOKIE, location: '/home' } }
          : { status: 422 },
    })
    signedInAs(await signInAt(app.origin, { timeoutMs: 6_000 }))
  })
})

/**
 * The address form keeps a password field in a box of no height that cuts it off. That field is visible to Playwright, so Kovo
 * types the password there, and only what the page then sends tells whether the app got it.
 */
describe('a password field in a box that cuts it off', { concurrency: 4 }, () => {
  const BOX = `<div id="box" style="height:0;overflow:hidden">${kept('')}</div>`
  const ENTER = `<form method="post" action="/enter"><input name="password" type="password"><button>Sign in</button></form>`
  /** `onAddress` runs in the page once Kovo pressed; `sends` is what that sends of the form. */
  async function signInAtBox(
    t: TestContext,
    onAddress: string,
    {
      knows = ACCOUNT.password,
      timeoutMs,
      asks = ENTER,
      visitor = () => ({}),
    }: {
      knows?: string
      timeoutMs: number
      /** The page that asks for the password. */
      asks?: string
      /** What each answer gives every visitor. */
      visitor?: () => Record<string, string>
    },
  ) {
    /** Each write that reached the app, and the passwords in it. */
    const sent: [string, number][] = []
    const got = (path: string, body: string) =>
      void sent.push([path, body.split(ACCOUNT.password).length - 1])
    const enter = (_req: unknown, body: string) => {
      got('/enter', body)
      return new URLSearchParams(body).get('password') === knows
        ? { status: 303, headers: { ...SESSION_COOKIE, location: '/home' } }
        : { status: 303, headers: { location: '/password' } }
    }
    const app = await signInFlowApp(t, {
      'GET /login': () => ({
        headers: visitor(),
        body: `<main><form id="in" method="post" action="/start">${EMAIL}${BOX}<button>Go on</button></form></main><script>
          const form = document.getElementById('in')
          const start = body => fetch('/start', { method: 'POST', body })
          form.addEventListener('submit', async event => { ${onAddress} })</script>`,
      }),
      'POST /start': (_req, body) => {
        got('/start', body)
        return { status: 303, headers: { ...visitor(), location: '/password' } }
      },
      'GET /password': () => ({ headers: visitor(), body: asks }),
      'POST /enter': enter,
    })
    const startedMs = Date.now()
    const ended = await signInAt(app.origin, { timeoutMs })
    t.diagnostic(
      `${ended instanceof Error ? ended.message : 'signed in'} | ${JSON.stringify(sent)} | ${Date.now() - startedMs} ms`,
    )
    return { ended, sent }
  }
  const refused = (ended: unknown): void => {
    assert.ok(ended instanceof PersonaAuthError, JSON.stringify(ended))
    assert.equal(ended.code, 'INVALID_CREDENTIALS', ended.message)
    assert.equal(ended.observation?.cause.kind, 'credentials_refused', ended.message)
  }
  const ALONE = `event.preventDefault(); await start('email=' + form.email.value);`
  const NEXT_PAGE = `${ALONE} location.href = '/password'`

  const WAYS = {
    'another page': NEXT_PAGE,
    'another page, after the form itself went without that field': `form.kept.removeAttribute('name')`,
    'the same page, in place of the form': `${ALONE} document.querySelector('main').innerHTML = ${JSON.stringify(ENTER)}`,
    'the same page, below the form that stays': `${ALONE} form.insertAdjacentHTML('afterend', ${JSON.stringify(ENTER)})`,
  }
  for (const [where, onAddress] of Object.entries(WAYS))
    test(`the page took the address alone, and asks for the password on ${where}`, async t => {
      if (SKIP !== null) return t.skip(SKIP)
      const { ended, sent } = await signInAtBox(t, onAddress, { timeoutMs: 3_000 })
      signedInAs(ended)
      assert.deepEqual(sent, [
        ['/start', 0],
        ['/enter', 1],
      ])
    })

  test('a form that makes an account, first on the page that asks, does not get the password', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    let answers = 0
    const { ended, sent } = await signInAtBox(t, NEXT_PAGE, {
      timeoutMs: 3_000,
      asks: `<form method="post" action="/join">${EMAIL}<input name="one" type="password">
        <input name="two" type="password"><button>Join</button></form>${ENTER}`,
      // A cookie that is another with each answer is no session.
      visitor: () => ({ 'set-cookie': `visitor=anonymous_visitor_${++answers}_89abcdef; Path=/` }),
    })
    if (ended instanceof Error) throw ended
    assert.match(ended.value, /sid=real_browser_session/)
    assert.deepEqual(sent, [
      ['/start', 0],
      ['/enter', 1],
    ])
  })

  test('a wrong password reaches the app once, and is refused', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const { ended, sent } = await signInAtBox(t, NEXT_PAGE, { knows: 'another', timeoutMs: 3_000 })
    refused(ended)
    assert.deepEqual(sent, [
      ['/start', 0],
      ['/enter', 1],
    ])
  })

  test('a password that left is not typed again when the page asks for it', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    // As JSON, in an address, and in a body that no browser shows, each without the address of the account.
    const ways = [
      `event.preventDefault(); await start(JSON.stringify({ user: { secret: form.kept.value } })); location.href = '/password'`,
      `event.preventDefault(); await fetch('/seen?with=' + form.kept.value); location.href = '/password'`,
      `event.preventDefault()
       await start(new Blob([form.kept.value], { type: 'application/octet-stream' })); location.href = '/password'`,
    ]
    for (const onAddress of ways) {
      const { ended, sent } = await signInAtBox(t, onAddress, { timeoutMs: 3_000 })
      assert.ok(ended instanceof PersonaAuthError, JSON.stringify(ended))
      assert.equal(ended.code, 'INVALID_CREDENTIALS', ended.message)
      assert.ok(!sent.some(([path]) => path === '/enter'), JSON.stringify(sent))
    }
  })

  test('a password that left with the address and is asked for alone was refused or not looked at', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const inJson = `event.preventDefault()
      await start(JSON.stringify({ user: form.email.value.toUpperCase(), secret: form.kept.value })); location.href = '/password'`
    for (const onAddress of ['', inJson]) {
      const { ended, sent } = await signInAtBox(t, onAddress, { timeoutMs: 3_000 })
      assert.ok(ended instanceof PersonaAuthError, JSON.stringify(ended))
      assert.equal(ended.code, 'AUTH_FAILED', ended.message)
      assert.equal(ended.observation?.cause.kind, 'password_asked_again', ended.message)
      assert.match(ended.message, /Either the password is wrong, or the app did not look at it/)
      assert.deepEqual(sent, [['/start', 1]])
    }
  })

  test('a form that asks for the address again, or for the password it just got alone, refused it', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const both = `<form method="post" action="/enter">${EMAIL}<input name="password" type="password"><button>Sign in</button></form>`
    const again = await signInAtBox(t, '', { asks: both, timeoutMs: 3_000 })
    refused(again.ended)
    assert.deepEqual(again.sent, [['/start', 1]])
    // The password step sends the address along, which it shows nobody.
    const hidden = `<input type="hidden" name="email" value="${ACCOUNT.email}"><input name="password"`
    const step = { asks: ENTER.replace('<input name="password"', hidden), knows: 'another' }
    refused((await signInAtBox(t, NEXT_PAGE, { ...step, timeoutMs: 3_000 })).ended)
  })

  test('a page that never sends the password as it is gets it typed once more, and no third time', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const hashed = `event.preventDefault(); await start('hash=' + btoa(form.kept.value)); location.href = '/login'`
    const { ended, sent } = await signInAtBox(t, hashed, { timeoutMs: 3_000 })
    assert.ok(ended instanceof PersonaAuthError, JSON.stringify(ended))
    assert.equal(ended.observation?.cause.kind, 'secret_not_judged', ended.message)
    assert.equal(sent.length, 2)
  })
})

/** The page sends only what it made from the password, so no request shows that the app has judged it. */
describe('a sign-in that sends only a hash of the password', { concurrency: 4 }, () => {
  const hash = (text: string) => Buffer.from(text).toString('base64')
  const FORM = `<form id="in">${EMAIL}<input name="password" type="password"><button>Sign in</button></form><script>
    document.getElementById('in').addEventListener('submit', async event => {
      event.preventDefault()
      const { email, password } = event.target
      const body = new URLSearchParams({ email: email.value, hash: btoa(password.value) })
      location.href = (await fetch('/enter', { method: 'POST', body })).ok ? '/home' : '/login'
    })</script>`
  const field = (name: string, more = '') => `<input name="${name}" type="password"${more}>`
  const change = (fields: string) =>
    `<form method="post" action="/change">${fields}<button>Change it</button></form>`
  const sid = (value: string) => ({ 'set-cookie': `sid=${value}_0123456789abcdef; Path=/` })

  async function signInByHash(t: TestContext, home: string, knows: string, given = 'signed_in') {
    const app = await signInFlowApp(t, {
      // Each visitor has a cookie of the same name, and the sign-in gives it another value.
      'GET /login': req => ({ headers: req.headers.cookie ? {} : sid('visitor'), body: FORM }),
      'POST /enter': (_req, body) =>
        new URLSearchParams(body).get('hash') === hash(knows)
          ? { headers: sid(given) }
          : { status: 401 },
      'GET /home': { body: home },
    })
    const ended = await signInAt(app.origin, { timeoutMs: 3_000 })
    t.diagnostic(`${ended instanceof Error ? ended.message : 'signed in'} | ${app.writes.join()}`)
    return { ended, writes: app.writes }
  }

  for (const [what, fields] of Object.entries({
    'the old and the new one': field('old') + field('new') + field('repeat'),
    'a new one': field('new', ' autocomplete="new-password"'),
  }))
    test(`works, and lands on a form for changing it that asks for ${what}`, async t => {
      if (SKIP !== null) return t.skip(SKIP)
      const { ended, writes } = await signInByHash(t, change(fields), ACCOUNT.password)
      if (ended instanceof Error) throw ended
      assert.match(ended.value, /sid=signed_in/)
      assert.deepEqual(writes, ['POST /enter'])
    })

  test('works, and lands on a form for one password: the session is there, so nothing is typed', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    // The session is a cookie, or a token that the page stores while the cookie stays what it was.
    const claims = [{ alg: 'none' }, { sub: 'alice' }].map(part => hash(JSON.stringify(part)))
    const store = `<script>localStorage.setItem('session', '${[...claims, 'c2lnbmF0dXJl'].join('.').replaceAll('=', '')}')</script>`
    for (const [home, given] of [
      ['', 'signed_in'],
      [store, 'visitor'],
    ] as const) {
      const lands = change(field('old')) + home
      const { ended, writes } = await signInByHash(t, lands, ACCOUNT.password, given)
      assert.deepEqual(writes, ['POST /enter'])
      // That form may as well be the next step of the sign-in, so Kovo claims neither.
      assert.ok(ended instanceof PersonaAuthError, JSON.stringify(ended))
      assert.equal(ended.observation?.cause.kind, 'secret_not_judged', ended.message)
    }
  })

  test('is refused: the password is typed once more at most', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const { ended, writes } = await signInByHash(t, change(field('old')), 'another')
    assert.ok(ended instanceof PersonaAuthError, JSON.stringify(ended))
    assert.deepEqual(writes, ['POST /enter', 'POST /enter'])
  })
})

describe('a form that shows both of its fields', { concurrency: 2 }, () => {
  for (const [what, known] of [
    ['signs in', true],
    ['is refused', false],
  ] as const)
    test(`${what} with one request, and no second typing`, async t => {
      if (SKIP !== null) return t.skip(SKIP)
      const sent: string[] = []
      const app = await signInFlowApp(t, {
        'GET /login': {
          body: `<form method="post" action="/enter">${EMAIL}<input name="password" type="password"><button>Sign in</button></form>
            <script>document.querySelector('[type=password]').addEventListener('change', () => fetch('/seen?typed'))</script>`,
        },
        'POST /enter': (_req, body) => {
          sent.push(body)
          return known
            ? { status: 303, headers: { ...SESSION_COOKIE, location: '/home' } }
            : { status: 303, headers: { location: '/login' } }
        },
      })
      const ended = await signInAt(app.origin, { timeoutMs: 6_000 })
      if (known) signedInAs(ended)
      else assert.equal(ended instanceof PersonaAuthError && ended.code, 'INVALID_CREDENTIALS')
      assert.equal(sent.length, 1)
      assert.deepEqual(app.seen, ['typed'])
    })
})

describe('what a look into the page calls shown', () => {
  test('is what Playwright calls visible', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const browser = await chromium.launch()
    t.after(() => browser.close())
    const page = await browser.newPage()
    const styles = [
      ...['', 'display:none', 'visibility:hidden', 'visibility:collapse', 'opacity:0'],
      ...['width:0', 'height:0', 'width:1px;height:1px', 'position:fixed;left:-9999px'],
      ...['transform:scale(0)', 'clip-path:inset(50%)', 'display:contents'],
    ]
    await page.setContent(
      styles
        .flatMap(style => [
          `<input class="see" style="${BARE.replace('absolute', 'relative')}${style}">`,
          `<div class="see" style="${style}">text</div>`,
          `<div class="see" style="${style}"></div>`,
          `<div class="see" style="${style}"><b hidden>text</b></div>`,
          `<div class="see" style="${style}"><i style="display:contents"><b>text</b></i></div>`,
          `<div style="${style}"><button class="see">Go</button></div>`,
        ])
        .join('') +
        `<details><summary>more</summary><input class="see"></details>
         <div style="content-visibility:hidden"><input class="see"></div>`,
    )
    const all = page.locator('.see')
    const ours = await all.evaluateAll(seeing((elements, isShown) => elements.map(isShown)))
    const theirs = await Promise.all((await all.all()).map(one => one.isVisible()))
    assert.deepEqual(ours, theirs)
    assert.deepEqual(new Set(ours), new Set([true, false]))
  })

  test('a modal window that is an empty box around what it shows is still named', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const browser = await chromium.launch()
    t.after(() => browser.close())
    const page = await browser.newPage()
    await page.setContent(`<main inert><button>Sign in</button></main>
      <div id="news" role="dialog" aria-modal="true" style="position:relative">
        <div style="position:fixed;inset:0"><h2>What is new</h2></div></div>`)
    const button = (page as unknown as AuthBrowserPage).locator('main button')
    assert.equal(await coverOf(button), '<div id="news" role="dialog"> ("What is new")')
    await page.locator('#news').evaluate(news => void (news.style.display = 'none'))
    assert.equal(await coverOf(button), null)
  })

  test('Playwright calls each what this table says', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const browser = await chromium.launch()
    t.after(() => browser.close())
    const page = await browser.newPage()
    for (const [what, { field, visible }] of Object.entries(KEPT)) {
      await page.setContent(`<form>${field}</form>`)
      assert.equal(await page.locator('input').isVisible(), visible, what)
    }
  })
})
