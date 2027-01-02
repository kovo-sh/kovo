/**
 * Real Chromium: a sign-in page with a form for a mailed link and one for a password. For an account that signs in by the link,
 * Kovo sends the form that takes the address alone, whichever comes first, and for one with a password the other; when it sent none that asks for a
 * mail, it says that and never points at the app's mail log. The account is called by its name, for its address is hidden.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { ACCOUNT, signInAt } from './helpers/form-login-driver.ts'
import { mailSignInApp } from './helpers/mail-sign-in-app.ts'
import { chromiumGap } from './helpers/real-sign-in-browser.ts'
import { SignInFailed } from './helpers/sign-in-result.ts'

const SKIP = await chromiumGap()
const cli: any = await import(
  pathToFileURL(
    join(import.meta.dirname, '..', 'packages', 'cli', 'src', 'persona-sign-in-observed.mjs'),
  ).href
)

const PASSWORD_FORM = `<form method="post" action="/password"><input type="email" name="email" autocomplete="email">
  <input type="password" name="password"><button type="submit">Sign in</button></form>`
const LINK_FORM = `<form method="post" action="/request"><input type="email" name="email">
  <button>Mail me a link</button></form>`
const SCRIPTED = (run: string) => `<div class="card"><input id="mail" type="email" name="email">
  <button type="button" id="go">Mail me a link</button></div>
  <script>document.getElementById('go').onclick = () => { ${run} }</script>`
const ASK = `fetch('/request', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams({ email: document.getElementById('mail').value }) })`

const signIn = async (t: TestContext, page: string) => {
  const app = await mailSignInApp(t, 'link', undefined, page)
  const ended = await signInAt(app.origin, { mail: app.mail(), timeoutMs: 4_000 })
  return { app, ended }
}

describe('an account that signs in by a mailed link', { concurrency: 3 }, () => {
  for (const [where, page] of [
    ['after the password form', PASSWORD_FORM + LINK_FORM],
    ['before the password form', LINK_FORM + PASSWORD_FORM],
    [
      'after the password form, with another one behind a closed tab',
      `<div hidden>${LINK_FORM.replace('/request', '/password')}</div>${PASSWORD_FORM}${LINK_FORM}`,
    ],
  ] as const)
    test(`the form for a mailed link is sent when it stands ${where}`, async t => {
      if (SKIP !== null) return t.skip(SKIP)
      const { app, ended } = await signIn(t, page)
      assert.ok(!(ended instanceof Error), String(ended))
      assert.match(ended.value, /sid=mail_session_/)
      assert.deepEqual(app.writes, ['POST /request'])
    })
})

const REGISTER = `<form method="post" action="/register"><input type="email" name="email">
  <input type="password" name="password" autocomplete="new-password"><button>Join</button></form>`
/** Tabs beside the form for a password: a press shows the form of its own in the place of that one. */
const TABS = (tabs: Readonly<Record<string, string>>) => `
  ${Object.keys(tabs).map(name => `<button type="button" role="tab" data-form="${name}">${name}</button>`)}
  <div id="panel">${PASSWORD_FORM}</div>
  ${Object.entries(tabs).map(([name, form]) => `<template id="${name}">${form}</template>`)}
  <script>for (const tab of document.querySelectorAll('[role=tab]')) tab.onclick = () => {
    document.getElementById('panel').innerHTML = document.getElementById(tab.dataset.form).innerHTML
  }</script>`

// Each has an app and a browser page of its own and mostly waits, so they run side by side.
describe('a page whose form for a mail is hidden or sends nothing', { concurrency: true }, () => {
  test('the form for a mailed link is found behind a tab, also after one that shows a form to register', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const pages = [TABS({ B: LINK_FORM }), TABS({ A: REGISTER, B: LINK_FORM })]
    const signInOn = async (page: string) => {
      const app = await mailSignInApp(t, 'link', undefined, page)
      const ended = await signInAt(app.origin, { mail: app.mail(), timeoutMs: 15_000 })
      assert.ok(!(ended instanceof Error), String(ended))
      assert.match(ended.value, /sid=mail_session_/)
      assert.deepEqual(app.writes, ['POST /request'])
      assert.deepEqual(app.used, app.issued)
    }
    await Promise.all(pages.map(signInOn))
  })

  test('two tabs with different forms for a mail are named, and nothing is typed', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const other = LINK_FORM.replace('Mail me a link', 'Send me the news')
    const app = await mailSignInApp(t, 'link', undefined, TABS({ A: LINK_FORM, B: other }))
    const ended = await signInAt(app.origin, { mail: app.mail(), timeoutMs: 15_000 })
    assert.ok(ended instanceof SignInFailed, String(ended))
    assert.match(
      ended.message,
      /asks for a password too\. 2 of its controls open different .*"A", "B"/,
    )
    assert.deepEqual(app.writes, [])
  })

  test('tabs without a form for a mail end in what is said of a page without one', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const { app, ended } = await signIn(t, TABS({ A: REGISTER }))
    assert.match(unasked(ended), /asks for a password too, .*no message to ada came/)
    assert.deepEqual(app.issued, [])
  })

  /** How a sign-in that asked for no mail ended: the message, and what `kovo persona test` advises. */
  function unasked(ended: unknown) {
    assert.ok(ended instanceof SignInFailed, String(ended))
    assert.equal(ended.observation?.cause.kind, 'mail_not_requested', ended.message)
    const seen = cli.parseSignInObservation(JSON.parse(JSON.stringify(ended.observation)))
    const fixes: { text: string; command: string }[] = cli.signInObservationFix(
      ...[seen, ['ada'], 'project-1', null],
    )
    assert.ok(!ended.message.includes(ACCOUNT.email), ended.message)
    assert.match(ended.message, /\bada\b/)
    assert.doesNotMatch(JSON.stringify(fixes), /kovo lab mail/)
    assert.match(fixes[0]!.text, /--login-url/)
    return ended.message
  }

  test('one form for both asks for no mail as Kovo sends it, and that is what it says', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const signInWith = async (required: string) => {
      const both = PASSWORD_FORM.replace('name="password"', `name="password"${required}`).replace(
        '</form>',
        '<button type="button">Mail me a link</button></form>',
      )
      const { app, ended } = await signIn(t, both)
      assert.match(unasked(ended), /asks for a password too, .*no message to ada came/)
      assert.deepEqual(app.issued, [])
    }
    await Promise.all(['', ' required'].map(signInWith))
  })

  test('a form for a mail whose button does nothing is said not to be sent', async t => {
    if (SKIP !== null) return t.skip(SKIP)
    // The page goes on asking for other things of its own.
    const busy = "<script>setInterval(() => fetch('/seen?poll'), 1500)</script>"
    const dead = LINK_FORM.replace('<button>', '<button onclick="event.preventDefault()">')
    const signInOn = async (page: string) => {
      const { app, ended } = await signIn(t, page)
      assert.match(unasked(ended), /saw the page send nothing with the address of ada/)
      assert.deepEqual(app.writes, [])
    }
    await Promise.all([dead, PASSWORD_FORM + dead + busy].map(signInOn))
  })
})

test('a form that was sent and brought no mail still points at the mail of the app', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const app = await mailSignInApp(t, 'link', () => [], PASSWORD_FORM + LINK_FORM)
  const ended = await signInAt(app.origin, { mail: app.mail(), timeoutMs: 2_000 })
  assert.ok(ended instanceof SignInFailed, String(ended))
  assert.equal(ended.observation?.cause.kind, 'mail_not_used')
  assert.match(ended.message, /The app sent no message to ada after/)
})

test('fields without a form go by what stands around them', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const login = `<div class="card"><input type="email" name="login"><input type="password">
    <button type="button">Sign in</button></div>`
  const { app, ended } = await signIn(t, login + SCRIPTED(ASK).replace('type="button" ', ''))
  assert.ok(!(ended instanceof Error), String(ended))
  assert.deepEqual(app.writes, ['POST /request'])
})

test('an address the page sends in lower case was sent', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const ask = ASK.replace("('mail').value", "('mail').value.toLowerCase()")
  const lower = SCRIPTED(ask).replace('type="button" ', '')
  const app = await mailSignInApp(t, 'link', () => [], lower)
  const options = { mail: app.mail(), timeoutMs: 2_000, email: 'Alice.Lovelace@Lab.test' }
  const ended = await signInAt(app.origin, options)
  assert.deepEqual(app.writes, ['POST /request'])
  assert.ok(ended instanceof SignInFailed, String(ended))
  assert.equal(ended.observation?.cause.kind, 'mail_not_used', ended.message)
  assert.match(ended.message, /The app sent no message to ada after/)
})

// The page asks for the address first and shows the password that its form holds after that.
const PASSWORD_LATER = `<form method="post" action="/password" id="steps"><input type="email" name="email">
  <input type="password" name="password" hidden><button>Next</button></form>
  <script>document.getElementById('steps').onsubmit = event => {
    const { password } = event.target.elements
    if (password.hidden) { event.preventDefault(); password.hidden = false }
  }</script>`
const SUBMITS = (form: string) => form.replace(/<button[^>]*>/, '<button type="submit">')
const PLAIN = (form: string) => form.replace(/<button[^>]*>/, '<button>')

describe('an account with a password beside a form for a link', { concurrency: 3 }, () => {
  for (const [how, link, password] of [
    ['as the apps write them', LINK_FORM, PASSWORD_FORM],
    ['when only the link form names its button a submit', SUBMITS(LINK_FORM), PLAIN(PASSWORD_FORM)],
    ['when the password shows after the address', SUBMITS(LINK_FORM), PASSWORD_LATER],
  ] as const)
    for (const [order, page] of [
      ['first', link + password],
      ['last', password + link],
    ] as const)
      test(`a password account signs in with the link form ${order}, ${how}`, async t => {
        if (SKIP !== null) return t.skip(SKIP)
        const app = await mailSignInApp(t, 'link', undefined, page)
        const ended = await signInAt(app.origin, { timeoutMs: 4_000 })
        assert.ok(!(ended instanceof Error), String(ended))
        assert.match(ended.value, /sid=mail_session_/)
        assert.deepEqual(app.writes, ['POST /password'])
        assert.deepEqual(app.issued, [], 'nobody asked for a mail')
      })
})
