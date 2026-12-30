/**
 * UI tier (real Chromium): an account that signs in with a mailed link or code, by the production driver, CDP gate and
 * egress proxy on a loopback app. What the driver refuses, and the gate alone: `tests/persona-mail-link.test.ts`.
 */
import assert from 'node:assert/strict'
import { before, describe, test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import { PersonaAuthError } from '../../src/server/boundary/auth/persona-auth-types.ts'
import { signInAt } from '../helpers/form-login-driver.ts'
import { mailSignInApp } from '../helpers/mail-sign-in-app.ts'

before(async () => {
  const browser = await chromium.launch({ headless: true })
  await browser.close()
})

for (const secret of ['link', 'code'] as const)
  test(`signs in by ${secret} twice, each time with a fresh mail, and the signed-in page writes nothing`, async t => {
    const app = await mailSignInApp(t, secret)
    const sessions: string[] = []
    for (let i = 0; i < 2; i++) {
      const result = await signInAt(app.origin, { mail: app.mail() })
      assert.ok(!(result instanceof Error), String(result))
      sessions.push(result.value)
    }
    for (const value of sessions) assert.match(value, /sid=mail_session_/)
    assert.notEqual(sessions[0], sessions[1])
    assert.deepEqual(app.used, app.issued)
    const each = secret === 'link' ? ['POST /request'] : ['POST /request', 'POST /verify']
    assert.deepEqual(app.writes, [...each, ...each])
    assert.deepEqual(app.landed, ['landing=refused', 'landing=refused'])
  })

test('a mailed link that leaves the lab is never opened', async t => {
  const app = await mailSignInApp(t, 'link', normal => [
    { ...normal, links: ['https://app-a.example/verify?token=abc'] },
  ])
  const result = await signInAt(app.origin, { mail: app.mail(), timeoutMs: 2_000 })
  assert.ok(result instanceof Error)
  assert.match(result.message, /no lab origin/)
  assert.deepEqual(app.used, [])
})

const CONFIRM = (token: string, { more = '', to = '/confirm', method = 'post' } = {}) =>
  `<form method="${method}" action="${to}"><input type="hidden" name="token" value="${token}">${more}
    <button>Weiter</button></form>`
const BY_SCRIPT = `<button id="go">Weiter</button><script>
  document.getElementById('go').onclick = async () => {
    await fetch('/confirm', { method: 'POST', body: new URLSearchParams(location.search) })
    location.href = '/home'
  }</script>`

/** One sign-in with a page behind the link; whatever comes of it, the link is opened once and its token never shown. */
async function behindLink(t: TestContext, page: (token: string) => string) {
  const app = await mailSignInApp(t, 'link', undefined, undefined, page)
  const ended = await signInAt(app.origin, { mail: app.mail() })
  assert.deepEqual(app.opened, app.issued, 'the link is opened once')
  return { app, ended }
}

describe('the page behind a mailed link', { concurrency: 3 }, () => {
  for (const [how, page, write] of [
    ['a form', (token: string) => CONFIRM(token), ['POST /confirm']],
    ['a form that only reads', (token: string) => CONFIRM(token, { method: 'get' }), []],
    ['a script', () => BY_SCRIPT, ['POST /confirm']],
    [
      'a form, and gives every visitor a cookie',
      (token: string) => `<script>document.cookie = 'visitor=1'</script>${CONFIRM(token)}`,
      ['POST /confirm'],
    ],
  ] as const)
    test(`signs in by the one press of its one button: ${how}`, async t => {
      const { app, ended } = await behindLink(t, page)
      assert.ok(!(ended instanceof Error), String(ended))
      assert.match(ended.value, /sid=mail_session_/)
      assert.deepEqual(app.used, app.issued)
      assert.deepEqual(app.writes, ['POST /request', ...write])
      assert.deepEqual(app.landed, ['landing=refused'], 'the signed-in page writes nothing')
    })

  test('is not pressed when it signed in by itself', async t => {
    const { app, ended } = await behindLink(
      t,
      () => `<script>document.cookie = 'sid=mail_session_by_itself'</script>
        <form method="post" action="/logout"><button>Weiter</button></form>`,
    )
    assert.ok(!(ended instanceof Error), String(ended))
    assert.match(ended.value, /sid=mail_session_by_itself/)
    assert.deepEqual(app.writes, ['POST /request'])
  })

  const away = 'http://127.0.0.1:9'
  for (const [what, page, says] of [
    [
      'a field',
      (token: string) => CONFIRM(token, { more: '<input name="nick">' }),
      /\/verify shows a form with the field "nick" and the button "Weiter"/,
    ],
    [
      'two forms',
      (token: string) => CONFIRM(token) + CONFIRM(token).replace('Weiter', 'Abmelden'),
      /shows a form with the button "Weiter".*; a form with the button "Abmelden"/,
    ],
    [
      'a button that leads to another origin',
      (token: string) => CONFIRM(token, { to: `${away}/confirm` }),
      /shows a form with the button "Weiter" \(sent to http:\/\/127\.0\.0\.1:9\)/,
    ],
  ] as const)
    test(`is left alone and told when it shows ${what}`, async t => {
      const { app, ended } = await behindLink(t, page)
      assert.ok(ended instanceof PersonaAuthError, String(ended))
      assert.match(ended.message, says)
      assert.match(ended.message, /so it pressed nothing/)
      assert.ok(!ended.message.includes(app.issued[0]!), ended.message)
      assert.deepEqual(app.writes, ['POST /request'])
      assert.deepEqual(app.used, [])
    })

  test('is pressed once, and a button that does nothing is no sign-in', async t => {
    const { app, ended } = await behindLink(t, () => '<button>Weiter</button>')
    assert.ok(ended instanceof PersonaAuthError, String(ended))
    assert.match(ended.message, /pressed the one button of its page, "Weiter", but the app did not/)
    assert.deepEqual(app.writes, ['POST /request'])
  })
})
