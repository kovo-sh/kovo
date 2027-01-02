/**
 * UI tier (real Chromium): a session cookie that the open page of a sign-in renews by itself keeps the `SameSite` its
 * `Set-Cookie` line said, so a CSRF proof that needs it confirms after a renewal as it did right after the sign-in. The
 * attribute comes from the wire by way of the vault and the broker's attestation; the other facts of the proof are the test's.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { before, test, type TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import { launchDefaultChromium } from '../../src/server/boundary/auth/persona-auth.ts'
import { attestVaultCookieSameSite } from '../../src/server/boundary/transport/broker-vault-cookie-samesite.ts'
import {
  evaluateCsrfBypass,
  type ProtocolReadArm,
} from '../../src/server/kernel/oracles/protocol-state.ts'
import { FORM, signInResultAt } from '../helpers/form-login-driver.ts'
import { PRE_W1_ARM_IDENTITY } from '../helpers/pre-w1-arm-identity.ts'
import { PERIODIC } from '../helpers/refresh-trigger.ts'
import { heldSessionOf } from '../helpers/session-file-state.ts'
import { signInFlowApp } from '../helpers/sign-in-flow-app.ts'
import { succeeded } from '../helpers/sign-in-result.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
// A missing browser fails here, by name, and not as a sign-in that did not work.
before(async () => {
  const browser = await chromium.launch({ headless: true })
  await browser.close()
})

const START_SEC = Math.floor(Date.now() / 1_000)
/** The `n`th token of the account; each ends a minute after the one before. */
const token = (n: number): string =>
  [
    { alg: 'HS256', typ: 'JWT' },
    { iss: 'app-a', sub: 'alice', iat: START_SEC + n, exp: START_SEC + 600 + n * 60 },
    'lab signature, never verified here',
  ]
    .map(part => Buffer.from(JSON.stringify(part)).toString('base64url'))
    .join('.')

const CANARY = 'kovo-csrf-canary-5e1c7a90b2'

/** A cross-site form POST that wrote as the victim, whose session cookie was issued with `sameSite`. */
function csrfProof(origin: string, sameSite: string | null) {
  const cross = 'https://other-site.example.net'
  const arm = (
    seq: number,
    method: string,
    status: number,
    facts: Partial<ProtocolReadArm>,
  ): ProtocolReadArm => ({
    ...{ exchangeId: `x-${seq}`, seq, origin, method, pathAndQuery: '/api/items/i-1', status },
    armIdentity: PRE_W1_ARM_IDENTITY,
    ...facts,
  })
  const victim = { principalId: 'victim', credentialFingerprint: 'fp-victim' }
  const form = { 'content-type': 'application/x-www-form-urlencoded' }
  const readback = (seq: number, name: string) =>
    arm(seq, 'GET', 200, { principalId: 'victim', responseJson: { id: 'i-1', name } })
  return evaluateCsrfBypass({
    canary: CANARY,
    validCsrfControl: arm(1, 'POST', 200, {
      ...{ ...victim, csrfToken: 'valid', requestOrigin: origin, requestHeaders: {} },
      ...{ requestJson: { name: 'ctl' }, responseJson: { ok: true } },
    }),
    unauthControl: arm(2, 'POST', 401, {
      ...{ csrfToken: 'missing', requestOrigin: cross, requestHeaders: {} },
      ...{ requestJson: { name: 'anon' }, responseJson: { error: 'login_required' } },
    }),
    beforeReadback: readback(4, 'ctl'),
    crossOriginProbe: arm(5, 'POST', 200, {
      ...{ ...victim, credentialCarrier: 'cookie', csrfToken: 'missing', requestOrigin: cross },
      ...{ requestHeaders: { origin: cross, 'sec-fetch-site': 'cross-site', ...form } },
      ...{ requestJson: { name: CANARY }, responseJson: { ok: true } },
    }),
    afterReadback: readback(6, CANARY),
    transcript: [],
    sessionCookieSameSite: sameSite,
  })
}

/** An app whose open page renews its cookie when told; `renewedBy`: who sets the new one. */
async function openPageOf(t: TestContext, attributes: string, renewedBy: 'answer' | 'script') {
  let due: number | null = null
  const app = await signInFlowApp(t, {
    'GET /login': { body: FORM },
    'POST /login': {
      status: 303,
      headers: { 'set-cookie': `app_session=${token(1)}; ${attributes}`, location: '/home' },
    },
    'GET /home': {
      body: `<p>home</p><script>setInterval(async () => {
        const { set } = await (await fetch('/renew')).json()
        if (set === undefined) return
        if (set !== null) document.cookie = set
        await fetch('/seen?renewed')
      }, 50)</script>`,
    },
    'GET /renew': () => {
      if (due === null) return { json: {} }
      const line = `app_session=${token(due)}; ${attributes}`
      due = null
      return renewedBy === 'script'
        ? { json: { set: line } }
        : { headers: { 'set-cookie': line }, json: { set: null } }
    },
  })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-renewed-samesite-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const sessionPath = join(dir, 'session.json')
  const stop = new AbortController()
  t.after(() => stop.abort())
  const { refresh } = await signInResultAt(app.origin, {
    ...{ timeoutMs: 8_000, launchBrowser: launchDefaultChromium },
    keeps: {
      afterSignIn: { kind: 'keep_open', until: stop.signal, changedByRun: () => false },
      sessionPath,
    },
  })
  assert.ok(refresh, 'the page stays open')
  /** The verdict on the session that Kovo holds, which has to be the `n`th. */
  const proofWith = (n: number) => {
    const records = heldSessionOf(sessionPath).bundle?.cookies ?? []
    const attested = attestVaultCookieSameSite({
      vaultCookieNames: ['app_session'],
      vaultCookies: new Map([['app_session', token(n)]]),
      ...{ records, jarCookies: [], reissued: new Set<string>() },
    })
    assert.deepEqual(
      records.map(({ value }) => value),
      [token(n)],
    )
    return csrfProof(app.origin, attested?.['app_session'] ?? null)
  }
  const renewTo = async (n: number): Promise<void> => {
    due = n
    while (app.seen.length < n - 1) await new Promise(done => setTimeout(done, 20))
    assert.equal(succeeded(await refresh(undefined, PERIODIC)), 'renewed')
  }
  return { app, proofWith, renewTo }
}

const BLOCKED = 'csrf_bypass_csrf_cookie_samesite_blocks_cross_site'

test('a CSRF proof confirms with a cookie that the open page renewed by itself', async t => {
  const page = await openPageOf(t, 'Path=/; Secure; SameSite=None', 'answer')
  const first = page.proofWith(1)
  assert.equal(first.confirmed, true, first.reason)
  for (const n of [2, 3]) {
    await page.renewTo(n)
    const renewed = page.proofWith(n)
    assert.equal(renewed.confirmed, true, `after renewal ${n - 1}: ${renewed.reason}`)
  }
  assert.deepEqual(page.app.writes, ['POST /login'], 'Kovo signed in once')
})

for (const [name, attributes, renewedBy] of [
  ['a renewed `SameSite=Lax` cookie', 'Path=/; SameSite=Lax', 'answer'],
  ['a cookie that only a script of the page set anew', 'Path=/; Secure; SameSite=None', 'script'],
] as const)
  test(`clean twin: ${name} confirms nothing`, async t => {
    const page = await openPageOf(t, attributes, renewedBy)
    await page.renewTo(2)
    assert.equal(page.proofWith(2).rejectedBy, BLOCKED)
  })
