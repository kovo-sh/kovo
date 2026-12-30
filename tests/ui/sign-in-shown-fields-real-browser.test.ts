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
