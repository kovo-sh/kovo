/**
 * UI tier (real Chromium): the production browser sign-in driver (`runSignInPair`, the default sandboxed
 * Chromium launcher and the form-login egress proxy) against local fixture pages (`tests/fixtures/sign-in-pages/`),
 * each one structural shape of a real auth widget: hidden submit decoys before the visible control, an untyped submit
 * button, a late-rendered form, an identifier → password → one-time-code flow, an Enter-only form, a sign-in API that
 * answers 403 with a JSON error envelope, a form that never renders, a submit control that never holds still and one that
 * another element covers.
 * Fake locators cannot catch a driver assumption about how a real page renders; this suite runs the real thing.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import { ASKED_BY_HOST } from '../../src/server/boundary/auth/sign-in-marks.ts'
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { existsSync, readFileSync } from 'node:fs'
import { createServer, type IncomingMessage } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join, resolve } from 'node:path'
import { after, before, test } from 'node:test'
import { chromium } from 'playwright-core'
import type { PersonaSignIn } from '../../src/server/boundary/custody/lab-sign-in-providers.ts'
import { OUTSIDE_SCAN } from '../../src/server/boundary/egress/lab-firestore-turns.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault.ts'
import { runSignInPair } from '../../src/server/boundary/auth/sign-in-pair.ts'
import {
  PersonaAuthError,
  PersonaAuthManager,
} from '../../src/server/boundary/auth/persona-auth.ts'
import {
  CLOSE_AFTER_SIGN_IN,
  PersonaRateLimitedError,
} from '../../src/server/boundary/auth/persona-auth-types.ts'

const PAGES = resolve(import.meta.dirname, '../fixtures/sign-in-pages')
const EMAIL = 'ada@app-a.test'
const PASSWORD = 'real-browser-pass-7c1d'
const CODE = '424242'
/** The sign-in step budget: long enough for the late-rendered form, short enough to keep the never-rendered case fast. */
const STEP_TIMEOUT_MS = 4_000

const SESSION = 'sid=real_browser_session_0123456789abcdef; Path=/'
/** Synthetic JSON error envelope in the `errors[]` shape an identity provider answers an outdated client SDK with. */
const REFUSAL = {
  errors: [
    {
      code: 'action_blocked',
      message: 'Action blocked',
      long_message:
        'This app uses an outdated SDK version, so signing in is not available right now',
      meta: { kind: 'sdk_outdated' },
    },
  ],
}

async function readBody(req: IncomingMessage): Promise<Record<string, string>> {
  let raw = ''
  for await (const chunk of req) raw += String(chunk)
  if ((req.headers['content-type'] ?? '').includes('json'))
    return JSON.parse(raw) as Record<string, string>
  return Object.fromEntries(new URLSearchParams(raw))
}

/** The loopback sign-in lab: fixture pages, their sign-in APIs, and `/home` once signed in. */
async function signInLab(): Promise<{ origin: string; close: () => Promise<void> }> {
  const server = createServer(async (req, res) => {
    const path = new URL(req.url ?? '/', 'http://lab').pathname
    const json = (status: number, body: unknown, headers: Record<string, string> = {}) => {
      res.writeHead(status, { 'content-type': 'application/json', ...headers })
      res.end(JSON.stringify(body))
    }
    if (req.method === 'POST') {
      const body = await readBody(req)
      const known = (body.identifier ?? body.username) === EMAIL
      if (path === '/form-login') {
        const ok = known && body.password === PASSWORD
        res.writeHead(303, {
          location: ok ? '/home' : '/',
          ...(ok ? { 'set-cookie': SESSION } : {}),
        })
        return res.end()
      }
      if (path === '/api/sign-in') {
        return known && body.password === PASSWORD
          ? json(200, { ok: true }, { 'set-cookie': SESSION })
          : json(401, { error: 'invalid_credentials' })
      }
      if (path === '/api/identify') return json(known ? 200 : 404, { ok: known })
      if (path === '/api/password') return json(known && body.password === PASSWORD ? 200 : 401, {})
      if (path === '/api/code') {
        return known && body.code === CODE
          ? json(200, { ok: true }, { 'set-cookie': SESSION })
          : json(401, { error: 'invalid_code' })
      }
      if (path === '/api/refusing-sign-in') return json(403, REFUSAL)
      if (path === '/api/limited-identify')
        return json(429, { error: 'too_many_requests' }, { 'retry-after': '42' })
      return json(404, {})
    }
    if (path === '/home') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      return res.end('<!doctype html><p>signed in</p>')
    }
    const file = join(PAGES, path.slice(1))
    // An anonymous cookie, as a CSRF-protected app sets: it must never pass for a session.
    if (path === '/rate-limited-csrf.html') {
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'set-cookie': 'csrftoken=anonymous_csrf_0123456789; Path=/',
      })
      return res.end(readFileSync(join(PAGES, 'rate-limited.html')))
    }
    if (path.endsWith('.html') && existsSync(file)) {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      return res.end(readFileSync(file))
    }
    res.writeHead(404).end()
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: async () => {
      server.closeAllConnections()
      await new Promise(done => server.close(done))
    },
  }
}

/** The production manager's strategy dependencies (launcher, egress proxy, credential-target checks). */
class LabManager extends PersonaAuthManager {
  deps() {
    return this.strategyDepsFor(ASKED_BY_HOST)
  }
}

const SIGN_IN: PersonaSignIn = {
  idpOrigins: [],
  assetOrigins: [],
  listedOrigins: [],
  emailCode: { kind: 'vendor_test_code', code: CODE },
  vendorRoutes: { kind: 'none' },
  publicHeaders: [],
  gateway: { kind: 'none' },
}

let lab: { origin: string; close: () => Promise<void> } | null = null
const chromiumMissing = existsSync(chromium.executablePath())
  ? null
  : `Playwright chromium not installed at ${chromium.executablePath()}`
const priorLocalLab = process.env.KOVO_ALLOW_LOCAL_LAB

before(async () => {
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  lab = await signInLab()
})
after(async () => {
  if (priorLocalLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
  else process.env.KOVO_ALLOW_LOCAL_LAB = priorLocalLab
  await lab?.close()
})

/** Run the real sign-in driver on one fixture page. */
async function signIn(page: string) {
  const origin = lab!.origin
  const manager = new LabManager({
    resolveHost: async () => ['127.0.0.1'],
    timeoutMs: STEP_TIMEOUT_MS,
  })
  const persona = {
    id: `persona-${page}`,
    handle: 'ada',
    roleLabel: 'User A',
    originAllowlist: [origin],
    authKind: 'login',
    headerName: null,
    secret: PASSWORD,
    canaryMarkers: [],
  } as unknown as ResolvedPersona
  return await runSignInPair(
    manager.deps(),
    {
      persona,
      config: { adapter: 'browser_session', email: EMAIL, loginUrl: `${origin}/${page}` },
      email: EMAIL,
      password: PASSWORD,
      targetOrigin: origin,
      plaintext: 'local_lab',
      signIn: SIGN_IN,
      afterSignIn: CLOSE_AFTER_SIGN_IN,
      changeTurns: OUTSIDE_SCAN,
      signal: undefined,
      tenantId: null,
      persist: false,
      peerCredentials: () => new Set(),
    },
    { kind: 'no_run' },
    () => {},
  )
}

async function signInFailure(page: string): Promise<PersonaAuthError> {
  const error = await signIn(page).then(
    () => assert.fail(`${page} must not sign in`),
    (e: unknown) => e,
  )
  assert.ok(error instanceof PersonaAuthError, `a PersonaAuthError, got ${String(error)}`)
  assert.ok(error.observation, 'every sign-in failure carries what the browser saw')
  assert.doesNotMatch(JSON.stringify(error.observation), new RegExp(PASSWORD))
  return error
}

const signedIn = (result: Awaited<ReturnType<typeof signIn>>) => {
  assert.equal(result.headerType, 'cookie')
  assert.match(result.session?.value ?? '', /sid=real_browser_session_0123456789abcdef/)
}

test('hidden and aria-hidden submit decoys are skipped: the visible untyped "Continue" signs in', async t => {
  if (chromiumMissing) return t.skip(chromiumMissing)
  signedIn(await signIn('hidden-submit-first.html'))
})

test('an untyped visible button is the submit control of a form that ignores Enter', async t => {
  if (chromiumMissing) return t.skip(chromiumMissing)
  signedIn(await signIn('untyped-submit.html'))
})

test('a sign-in form rendered after load is waited for, then signs in', async t => {
  if (chromiumMissing) return t.skip(chromiumMissing)
  signedIn(await signIn('late-render.html'))
})

test('a stepped identifier → password → one-time-code flow signs in step by step', async t => {
  if (chromiumMissing) return t.skip(chromiumMissing)
  signedIn(await signIn('stepped.html'))
})

test('a page with no submit control at all signs in by Enter in the last filled field', async t => {
  if (chromiumMissing) return t.skip(chromiumMissing)
  signedIn(await signIn('enter-only.html'))
})

test("the sign-in API's 403 JSON error is recorded with its status, codes and message, secret-free", async t => {
  if (chromiumMissing) return t.skip(chromiumMissing)
  const error = await signInFailure('provider-refusal.html')
  assert.equal(error.code, 'INVALID_CREDENTIALS')
  assert.equal(error.observation?.step, 'completion')
  assert.deepEqual(error.observation?.errorResponses, [
    {
      responder: 'app',
      method: 'POST',
      url: `${lab!.origin}/api/refusing-sign-in`,
      status: 403,
      codes: ['action_blocked', 'sdk_outdated'],
      message: REFUSAL.errors[0]!.long_message,
    },
  ])
})

for (const page of ['rate-limited.html', 'rate-limited-csrf.html']) {
  test(`a throttled email check on ${page} is rate limiting with the wait asked for, never bad credentials`, async t => {
    if (chromiumMissing) return t.skip(chromiumMissing)
    const error = await signInFailure(page)
    assert.ok(error instanceof PersonaRateLimitedError, String(error))
    assert.equal(error.code, 'RATE_LIMITED')
    assert.equal(error.retryAfterSec, 42)
    assert.match(
      error.message,
      /answered POST .*\/api\/limited-identify with HTTP 429 and asked to wait 42 s/,
    )
    assert.equal(error.observation?.errorResponses[0]?.status, 429)
  })
}

test('a form that never renders fails opening the sign-in page with what the browser saw', async t => {
  if (chromiumMissing) return t.skip(chromiumMissing)
  const error = await signInFailure('never-renders.html')
  assert.equal(error.code, 'AUTH_FAILED')
  assert.deepEqual(error.observation, {
    step: 'open_sign_in',
    url: `${lab!.origin}/never-renders.html`,
    httpStatus: 200,
    pageLoad: 'finished',
    inputs: { identifier: false, password: false, oneTimeCode: false, ssoLink: false },
    errorResponses: [],
    blockedRequests: [],
    providerControl: null,
    notRunning: null,
    forms: null,
    cause: { kind: 'no_form', scriptHosts: [] },
  })
})

test('a browser error (a click that times out) keeps the observation at the step it happened on', async t => {
  if (chromiumMissing) return t.skip(chromiumMissing)
  const error = await signInFailure('moving-submit.html')
  assert.equal(error.code, 'AUTH_FAILED')
  assert.match(error.message, /failed at step password .*Timeout/s)
  assert.equal(error.observation?.step, 'password')
  assert.deepEqual(error.observation?.inputs, {
    identifier: true,
    password: true,
    oneTimeCode: false,
    ssoLink: false,
  })
})

test('a submit control under another element names that element at the step it happened on', async t => {
  if (chromiumMissing) return t.skip(chromiumMissing)
  const error = await signInFailure('covered-submit.html')
  assert.equal(error.code, 'AUTH_FAILED')
  assert.match(
    error.message,
    /^Kovo could not submit the sign-in form.* takes the click: <div> lies over/,
  )
  assert.equal(error.observation?.step, 'password')
  assert.deepEqual(error.observation?.inputs, {
    identifier: true,
    password: true,
    oneTimeCode: false,
    ssoLink: false,
  })
})
