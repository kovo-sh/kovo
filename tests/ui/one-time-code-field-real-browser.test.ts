/**
 * UI tier (real Chromium): the production sign-in driver asks for a one-time code only when the page shows a code field.
 * A signed-in page may keep a hidden "enable two-factor" input, or show inputs whose name merely contains the letters
 * `otp` ("footprint"); a visible code field, also one that shows a moment late or behind a hidden one, is still answered.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import { ASKED_BY_HOST } from '../../src/server/boundary/auth/sign-in-marks.ts'
import type { AuthBrowserDriver } from '../../src/server/boundary/auth/auth-browser-driver.ts'
import { OUTSIDE_SCAN } from '../../src/server/boundary/egress/lab-firestore-turns.ts'
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import {
  launchDefaultChromium,
  PersonaAuthManager,
} from '../../src/server/boundary/auth/persona-auth.ts'
import { CLOSE_AFTER_SIGN_IN } from '../../src/server/boundary/auth/persona-auth-types.ts'
import { OTP_INPUT } from '../../src/server/boundary/auth/sign-in-fields.ts'
import { runSignInPair } from '../../src/server/boundary/auth/sign-in-pair.ts'
import type { PersonaSignIn } from '../../src/server/boundary/custody/lab-sign-in-providers.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault.ts'
import { listenDisposable } from '../helpers/disposable.ts'
import { withEnv } from '../helpers/with-env.ts'
import { SignInFailed, succeeded } from '../helpers/sign-in-result.ts'

const EMAIL = 'ada@app-a.test'
const PASSWORD = 'real-code-field-pass-4e8b'
const CODE = '424242'
const SESSION = 'sid=code_field_session_0123456789abcdef'
/** Why Playwright's Chromium cannot start with the production sign-in launch options here; null when it can. */
const SKIP = await launchDefaultChromium(undefined, {
  launch: async options => (await chromium.launch(options)) as unknown as AuthBrowserDriver,
}).then(
  async browser => {
    await browser.close()
    return null
  },
  (error: unknown) => `no Playwright Chromium on this node: ${String(error)}`,
)

class LabManager extends PersonaAuthManager {
  deps() {
    return this.strategyDepsFor(ASKED_BY_HOST)
  }
}

/** Sign in to an app that shows `landing` after a correct password; `typed` counts input into the landing page. */
async function signIn(t: TestContext, landing: string, emailCode: PersonaSignIn['emailCode']) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const seen = { typed: 0, codes: [] as string[] }
  // Without a code step the password alone signs in; with one, only the right code does.
  const needsCode = landing.includes('action="/code"')
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const body = new URLSearchParams(raw)
    const to = (location: string, cookie: Record<string, string> = {}) =>
      res.writeHead(303, { location, ...cookie }).end()
    const session = { 'set-cookie': `${SESSION}; Path=/` }
    if (req.method === 'POST' && req.url === '/login') {
      const ok = body.get('email') === EMAIL && body.get('password') === PASSWORD
      return ok ? to('/landing', needsCode ? {} : session) : to('/')
    }
    if (req.method === 'POST' && req.url === '/code') {
      const code = [...body.values()].find(value => value !== '') ?? ''
      seen.codes.push(code)
      return code === CODE ? to('/home', session) : to('/landing')
    }
    if (req.url === '/typed') seen.typed += 1
    const page =
      req.url === '/landing'
        ? `${landing}<script>addEventListener('input', () => fetch('/typed'))</script>`
        : req.url === '/'
          ? `<form method="post" action="/login"><input name="email" type="email">
             <input name="password" type="password"><button type="submit">Go</button></form>`
          : '<p>signed in</p>'
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end(`<!doctype html>${page}`)
  })
  const manager = new LabManager({ resolveHost: async () => ['127.0.0.1'], timeoutMs: 4_000 })
  const persona = {
    id: 'persona-code-field',
    handle: 'ada',
    roleLabel: 'User A',
    originAllowlist: [origin],
    authKind: 'login',
    headerName: null,
    secret: PASSWORD,
    canaryMarkers: [],
  } as unknown as ResolvedPersona
  const result = runSignInPair(
    manager.deps(),
    {
      persona,
      config: { adapter: 'browser_session', email: EMAIL, loginUrl: `${origin}/` },
      email: EMAIL,
      password: PASSWORD,
      targetOrigin: origin,
      plaintext: 'local_lab',
      signIn: {
        idpOrigins: [],
        assetOrigins: [],
        listedOrigins: [],
        emailCode,
        vendorRoutes: { kind: 'none' },
        publicHeaders: [],
        gateway: { kind: 'none' },
      },
      afterSignIn: CLOSE_AFTER_SIGN_IN,
      changeTurns: OUTSIDE_SCAN,
      signal: undefined,
      tenantId: null,
      persist: false,
      peerCredentials: () => new Set(),
    },
    { kind: 'no_run' },
    () => {},
  ).then(succeeded)
  return { result, seen }
}

const HAS_CODE: PersonaSignIn['emailCode'] = { kind: 'vendor_test_code', code: CODE }
const NO_CODE: PersonaSignIn['emailCode'] = { kind: 'none' }
const codeForm = (inputs: string) =>
  `<form method="post" action="/code">${inputs}<button type="submit">Verify</button></form>`

for (const [who, emailCode] of [
  ['without a code', NO_CODE],
  ['with a code', HAS_CODE],
] as const) {
  test(`an account ${who} signs in to a page with a hidden code field and a visible "footprint"`, async t => {
    if (SKIP !== null) return t.skip(SKIP)
    const landing = '<input name="otp" hidden><input name="footprint"><input name="notPublic">'
    const { result, seen } = await signIn(t, landing, emailCode)
    assert.match((await result).session?.value ?? '', new RegExp(SESSION))
    assert.equal(seen.typed, 0, 'nothing is typed into the signed-in page')
  })
}

test('a visible one-time-code field without a code is still MFA_REQUIRED', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const landing = codeForm('<input name="code" autocomplete="one-time-code">')
  const { result, seen } = await signIn(t, landing, NO_CODE)
  await assert.rejects(result, (error: unknown) => {
    assert.ok(error instanceof SignInFailed)
    assert.deepEqual([error.kind, error.by], ['blocked', 'second_factor'])
    assert.equal(error.observation?.step, 'one_time_code')
    return true
  })
  assert.deepEqual(seen.codes, [])
})

test('a visible code field behind a hidden one is the field that is filled', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const landing = codeForm('<input name="otp" hidden><input name="user[otp_attempt]">')
  const { result, seen } = await signIn(t, landing, HAS_CODE)
  assert.match((await result).session?.value ?? '', new RegExp(SESSION))
  assert.deepEqual(new Set(seen.codes), new Set([CODE]))
})

/** Six one-character boxes: a digit moves the focus on, and the page joins them into the one field it posts. */
const SEGMENTED = codeForm(
  `<input type="hidden" name="code">
   ${'<input class="box" maxlength="1" inputmode="numeric" autocomplete="one-time-code">'.repeat(6)}`,
).concat(`<script>
  const boxes = [...document.querySelectorAll('.box')]
  boxes[0].value = '9'
  boxes.forEach((box, i) => box.addEventListener('input', () => {
    if (box.value.length > 1) box.value = box.value.slice(0, 1)
    if (box.value !== '') boxes[i + 1]?.focus()
    document.querySelector('[name=code]').value = boxes.map(b => b.value).join('')
  }))
</script>`)

test('a code split over one-character boxes is typed one digit per box', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { result, seen } = await signIn(t, SEGMENTED, HAS_CODE)
  assert.match((await result).session?.value ?? '', new RegExp(SESSION))
  assert.deepEqual(new Set(seen.codes), new Set([CODE]))
})

test('a wrong code in one-character boxes stays MFA_REQUIRED', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const { result, seen } = await signIn(t, SEGMENTED, { kind: 'vendor_test_code', code: '131313' })
  await assert.rejects(
    result,
    (error: unknown) => error instanceof SignInFailed && error.by === 'second_factor',
  )
  assert.deepEqual(new Set(seen.codes), new Set(['131313']))
})

test('a code field the page shows a moment after it loaded still starts the code step', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const landing = `<div id="step" hidden>${codeForm('<input name="otp">')}</div>
    <script>setTimeout(() => { document.getElementById('step').hidden = false }, 800)</script>`
  const { result, seen } = await signIn(t, landing, HAS_CODE)
  assert.match((await result).session?.value ?? '', new RegExp(SESSION))
  assert.deepEqual(new Set(seen.codes), new Set([CODE]))
})

test('a code field is named by the word otp or totp, not by letters inside another word', async t => {
  if (SKIP !== null) return t.skip(SKIP)
  const browser = await chromium.launch()
  t.after(() => browser.close())
  const page = await browser.newPage()
  const matches = async (name: string) => {
    await page.setContent(`<input name="${name}">`)
    return (await page.locator(OTP_INPUT).count()) > 0
  }
  const names = ['otp', 'OTP', 'otpCode', 'otp_code', 'emailOtp', 'smsOtpCode', 'loginOTPCode']
  names.push('user_otp', 'user_otp_code', 'user[otp_attempt]', 'mfa.otp.value', 'login-otp-code')
  names.push('totp', 'totpCode', 'user_totp_code', 'data[totp]')
  for (const name of names) assert.equal(await matches(name), true, name)
  for (const name of ['footprint', 'carbon_footprint', 'notPublic', 'NotPublic', 'hotpink'])
    assert.equal(await matches(name), false, name)
})
