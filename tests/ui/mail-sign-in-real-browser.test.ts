/**
 * UI tier (real Chromium): an account that signs in with a mailed link or code, by the production driver, CDP gate and
 * egress proxy on a loopback app. What the driver refuses, and the gate alone: `tests/persona-mail-link.test.ts`.
 */
import assert from 'node:assert/strict'
import { before, test } from 'node:test'
import { chromium } from 'playwright-core'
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
