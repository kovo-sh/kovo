import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { PersonaAuthError, PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import type { PlaywrightFormBrowserLike } from '../src/server/boundary/auth/persona-auth.ts'
import {
  buildPersonaHeader,
  createProjectPersona,
  deleteProjectPersona,
  listProjectPersonas,
  personaSecrets,
  resolveRunPersonas,
} from '../src/server/boundary/custody/vault.ts'
import { redact } from '../src/server/redact.ts'
import { Store } from '../src/server/store.ts'
import { testPersonaAuth } from '../src/server/worker-session-reader.ts'
import { settledWaitFor } from './helpers/settled-locator-wait.ts'
import { fakeRoleButtons } from './helpers/fake-sign-in-page.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { scriptedSignInBrowser, type PageScript } from './helpers/scripted-sign-in-browser.ts'
import { withEnv } from './helpers/with-env.ts'

const targetOrigin = 'https://app.northstar.example'
const secondaryOrigin = 'https://docs.northstar.example'
const publicAddr = { address: '93.184.216.34', family: 4 as const }

function makeFakeJwt(payload: Record<string, unknown>, sigSuffix: string): string {
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url')
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url')
  return `${header}.${body}.sig_${sigSuffix}_998877665544332211`
}

function makeGrant(overrides: Partial<Grant> = {}): Grant {
  return {
    tier: 2,
    maxRpsPerOrigin: 20,
    canRead: origin => origin === targetOrigin || origin === secondaryOrigin,
    audit: () => undefined,
    ...overrides,
  }
}

test('JSON login, automatic bearer refresh rotation, header injection, zero secret leakage, and clean deletion', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-json-life-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())

  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'JSON Login Project',
    seeds: [targetOrigin, secondaryOrigin],
    environment: 'public',
  })

  const rawPassword = 'UltraSecretJsonPassword!42'
  const email = 'kovo-a@northstar.example'
  const refresh1 = 'json_refresh_token_super_secret_9876543210'
  const refresh2 = 'json_refresh_token_rotated_secret_0123456789'
  const nowSec = Math.floor(Date.now() / 1000)
  const jwt1 = makeFakeJwt({ sub: 'user_json_1', iat: nowSec, exp: nowSec + 600 }, 'initial_jwt_v1')
  const jwt2 = makeFakeJwt({ sub: 'user_json_1', iat: nowSec + 1, exp: nowSec + 1_200 }, 'rotated_jwt_v2')

  const created = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'user_a',
    roleLabel: 'User A (Control)',
    originAllowlist: [targetOrigin],
    authKind: 'login',
    loginConfig: {
      adapter: 'json',
      email,
      loginUrl: `${targetOrigin}/api/auth/login`,
      refreshUrl: `${targetOrigin}/api/auth/refresh`,
      refreshIntervalSec: 35,
    },
    secret: rawPassword,
    canaryMarkers: [],
  })

  // Auto-appended email to canaryMarkers & PublicPersona never leaks password
  const listed = listProjectPersonas(storage, projectId)
  assert.equal(listed.length, 1)
  assert.equal(listed[0].authKind, 'login')
  assert.equal(listed[0].loginConfig?.email, email)
  assert.ok(listed[0].canaryMarkers.includes(email))
  assert.ok(!JSON.stringify(listed).includes(rawPassword))

  // SQLite file contains zero passwords
  const sqliteRaw = readFileSync(join(dir, 'kovo.sqlite'))
  assert.ok(!sqliteRaw.includes(rawPassword), 'Raw password must never be stored in SQLite.')

  // Credential file is strictly 0600 JSON { v: 1, email, password }
  const credDir = join(dir, 'credentials')
  const filesBefore = readdirSync(credDir)
  assert.equal(filesBefore.length, 1)
  const credPath = join(credDir, filesBefore[0])
  assert.equal(statSync(credPath).mode & 0o777, 0o600)
  const credJson = JSON.parse(readFileSync(credPath, 'utf8')) as Record<string, unknown>
  assert.deepEqual(credJson, { v: 1, email, password: rawPassword })

  // Before authentication, buildPersonaHeader MUST return null (never emit raw password!)
  const resolvedBefore = resolveRunPersonas(storage, projectId, [created.id])
  const personaBefore = resolvedBefore.get('user_a')!
  assert.equal(buildPersonaHeader(personaBefore, targetOrigin), null)

  // Mock JSON login + refresh_token rotation
  let refreshCount = 0
  const mockFetch: typeof fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
    const method = (init?.method ?? 'GET').toUpperCase()
    const body = JSON.parse(String(init?.body ?? '{}')) as Record<string, string>
    if (url === `${targetOrigin}/api/auth/login` && method === 'POST') {
      assert.equal(body.email, email)
      assert.equal(body.password, rawPassword)
      return Response.json({ access_token: jwt1, refresh_token: refresh1 })
    }
    if (url === `${targetOrigin}/api/auth/refresh` && method === 'POST') {
      assert.equal(body.refresh_token, refresh1)
      refreshCount += 1
      return Response.json({ access_token: jwt2, refresh_token: refresh2 })
    }
    // Token replay probe: only the minted bearer reaches the authenticated view (a lone token is never trusted unprobed).
    const auth = new Headers(init?.headers).get('authorization')
    if (method === 'GET' && (auth === `Bearer ${jwt1}` || auth === `Bearer ${jwt2}`)) return Response.json({ me: 'user_a' })
    return new Response('not found', { status: 404 })
  }

  const authManager = new PersonaAuthManager({ fetchImpl: mockFetch, resolveHost: async () => [publicAddr.address] })
  t.after(() => authManager.stopAll())

  const authRes = await authManager.authenticatePersona(storage, projectId, created.id)
  assert.equal(authRes.adapterUsed, 'json')
  assert.equal(authRes.headerType, 'bearer')
  assert.equal(authRes.refreshIntervalSec, 35)
  assert.ok(typeof authRes.refresh === 'function')

  // Companion .session file exists and is strictly 0600
  const sessionPath = credPath + '.session'
  assert.ok(existsSync(sessionPath))
  assert.equal(statSync(sessionPath).mode & 0o777, 0o600)

  // Live refresh on existing ResolvedPersona picks up the minted bearer, never on a non-allowlisted origin
  assert.deepEqual(buildPersonaHeader(personaBefore, targetOrigin), { Authorization: `Bearer ${jwt1}` })
  assert.equal(buildPersonaHeader(personaBefore, secondaryOrigin), null)

  // RequestBroker injects the minted bearer on the allowlisted origin, strips it on cross-origin redirect, and scrubs echoes
  const sentAuth: Array<{ origin: string; authorization?: string }> = []
  const broker = new RequestBroker({
    resolve: async () => [publicAddr],
    transport: async (url, _addr, _sig, opts) => {
      const authorization = opts?.headers?.Authorization
      sentAuth.push({ origin: url.origin, authorization })
      if (url.pathname === '/cross') {
        return { status: 302, headers: { location: secondaryOrigin + '/dest' } }
      }
      if (!authorization) return { status: 401, headers: { 'content-type': 'application/json' }, body: '{"error":"anon"}' }
      return {
        status: 200,
        headers: {
          'content-type': 'application/json',
          'x-echo': `${rawPassword} ${refresh1} ${jwt1} ${jwt2}`,
        },
        body: JSON.stringify({ pw: rawPassword, refresh: refresh1, j1: jwt1, j2: jwt2 }),
      }
    },
  })

  const grant = makeGrant({ personas: resolvedBefore, secrets: personaSecrets(resolvedBefore) })
  const ex1 = await broker.executeHttp(
    {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: targetOrigin, method: 'GET', pathAndQuery: '/cross', persona: 'user_a', followRedirects: true },
    grant,
    AbortSignal.timeout(5_000),
  )
  assert.deepEqual(sentAuth, [
    { origin: targetOrigin, authorization: `Bearer ${jwt1}` },
    { origin: secondaryOrigin, authorization: undefined },
  ])
  const serialized1 = JSON.stringify(ex1)
  assert.ok(!serialized1.includes(rawPassword), 'Raw password leaked!')
  assert.ok(!serialized1.includes(jwt1), 'Initial JWT leaked!')

  // Trigger refresh_token rotation -> jwt2
  await authRes.refresh!()
  assert.equal(refreshCount, 1)
  assert.deepEqual(buildPersonaHeader(personaBefore, targetOrigin), { Authorization: `Bearer ${jwt2}` })

  // Even on a brand-new resolveRunPersonas(), personaSecrets() scrubs password, both refresh tokens, and both JWTs
  const freshResolved = resolveRunPersonas(storage, projectId, [created.id])
  const freshSecrets = personaSecrets(freshResolved)
  const probeText = `pw=${rawPassword} r1=${refresh1} r2=${refresh2} old=${jwt1} new=${jwt2}`
  const scrubbed = redact(probeText, freshSecrets)
  assert.ok(!scrubbed.includes(rawPassword), 'Password not scrubbed!')
  assert.ok(!scrubbed.includes(refresh1), 'Initial refresh token not scrubbed!')
  assert.ok(!scrubbed.includes(refresh2), 'Rotated refresh token not scrubbed!')
  assert.ok(!scrubbed.includes(jwt1), 'Initial JWT not scrubbed!')
  assert.ok(!scrubbed.includes(jwt2), 'Rotated JWT not scrubbed!')

  // Verify SQLite STILL has zero password, refresh tokens, or JWTs
  const sqliteAfter = readFileSync(join(dir, 'kovo.sqlite'))
  for (const secret of [rawPassword, refresh1, refresh2, jwt1, jwt2]) assert.ok(!sqliteAfter.includes(secret))

  // End-to-end testPersonaAuth reports a signed-in diff vs anonymous + the JSON API adapter label
  const testResult = await testPersonaAuth(storage, broker, { projectId, personaId: created.id }, authManager)
  assert.equal(testResult.ok, true)
  assert.equal(testResult.status, 200)
  assert.match(testResult.authHint, /diff vs anonymous \(HTTP 401\).*JSON API/)

  // startRunRefreshers emits a clean persona.authenticated event with ZERO secrets and stopRunRefreshers cleans up
  const { id: runId } = storage.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'Test login persona refresher lifecycle',
    sourceMode: 'public',
    capabilityTier: 2,
    approvedPersonaIds: [created.id],
    budgetUsd: 10,
    budgetRequests: 0,
    maxRpsPerOrigin: 5,
    workerConcurrency: 2,
    workerMaxTurns: 20,
  })
  const started = await authManager.startRunRefreshers(storage, runId, projectId, [created.id])
  assert.equal(started.length, 1)
  assert.equal(started[0].adapterUsed, 'json')
  const runEvents = storage.eventsAfter(runId, 0)
  const authEvt = runEvents.find(e => e.kind === 'persona.authenticated')
  assert.ok(authEvt, 'Expected persona.authenticated run event')
  for (const secret of [rawPassword, refresh1, refresh2, jwt1, jwt2]) assert.ok(!JSON.stringify(authEvt).includes(secret))
  authManager.stopRunRefreshers(runId, 'run')

  // Clean deletion removes BOTH credential file AND .session companion file (the approving run goes first,
  // since deleting a persona a run still approves would shrink that run's redaction keyring).
  storage.deleteRun(runId)
  deleteProjectPersona(storage, { requestId: randomUUID(), projectId, personaId: created.id })
  assert.equal(existsSync(credPath), false)
  assert.equal(existsSync(sessionPath), false)
})

test('JSON adapter immediately refuses CAPTCHA / Cloudflare Turnstile and MFA without writing session', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-captcha-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())

  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Captcha Guard Project',
    seeds: [targetOrigin],
    environment: 'public',
  })

  const created = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'user_captcha',
    roleLabel: 'Test User',
    originAllowlist: [targetOrigin],
    authKind: 'login',
    loginConfig: {
      adapter: 'json',
      email: 'captcha@northstar.example',
      loginUrl: `${targetOrigin}/api/auth/login`,
    },
    secret: 'Password123!',
    canaryMarkers: [],
  })

  // 1. CAPTCHA / Turnstile rejection
  const captchaManager = new PersonaAuthManager({
    resolveHost: async () => [publicAddr.address],
    fetchImpl: async () => new Response(JSON.stringify({
      error: 'captcha_required',
      message: 'CAPTCHA verification failed (Cloudflare Turnstile challenges.cloudflare.com required)',
    }), { status: 400, headers: { 'content-type': 'application/json' } }),
  })
  await assert.rejects(
    captchaManager.authenticatePersona(storage, projectId, created.id),
    err => err instanceof PersonaAuthError && err.code === 'CAPTCHA_DETECTED' && /CAPTCHA|Turnstile/i.test(err.message),
  )

  // 2. MFA / needs_second_factor rejection
  const mfaManager = new PersonaAuthManager({
    resolveHost: async () => [publicAddr.address],
    fetchImpl: async () => new Response(JSON.stringify({
      ok: false, error: 'needs_second_factor',
    }), { status: 200, headers: { 'content-type': 'application/json' } }),
  })
  await assert.rejects(
    mfaManager.authenticatePersona(storage, projectId, created.id),
    err => err instanceof PersonaAuthError && err.code === 'MFA_REQUIRED' && /MFA|second factor/i.test(err.message),
  )

  // No .session file should exist
  const files = readdirSync(join(dir, 'credentials'))
  assert.equal(files.filter(f => f.endsWith('.session')).length, 0)
})

test('JSON API (Set-Cookie & Bearer) login with zero secret leaks', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-json-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())

  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'JSON Login Project',
    seeds: [targetOrigin],
    environment: 'public',
  })

  // --- 1. JSON Set-Cookie ---
  const jsonCookieSecret = 'better_auth_session_cookie_val_998877665544'
  const pCookie = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'json_cookie',
    roleLabel: 'Better Auth User',
    originAllowlist: [targetOrigin],
    authKind: 'login',
    loginConfig: {
      adapter: 'json',
      email: 'better@northstar.example',
      loginUrl: `${targetOrigin}/api/auth/sign-in/email`,
    },
    secret: 'BetterAuthPass!1',
    canaryMarkers: [],
  })

  const jsonCookieManager = new PersonaAuthManager({
    fetchImpl: async (_url, init) => {
      const parsed = JSON.parse(String(init?.body ?? '{}')) as Record<string, string>
      assert.equal(parsed.email, 'better@northstar.example')
      assert.equal(parsed.password, 'BetterAuthPass!1')
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: {
          'content-type': 'application/json',
          'set-cookie': `better-auth.session_token=${jsonCookieSecret}; Path=/; HttpOnly; Secure`,
        },
      })
    },
  })

  const resCookie = await jsonCookieManager.authenticatePersona(storage, projectId, pCookie.id)
  assert.equal(resCookie.adapterUsed, 'json')
  assert.equal(resCookie.headerType, 'cookie')
  const resolvedCookie = resolveRunPersonas(storage, projectId, [pCookie.id])
  assert.deepEqual(
    buildPersonaHeader(resolvedCookie.get('json_cookie')!, targetOrigin),
    { Cookie: `better-auth.session_token=${jsonCookieSecret}` },
  )
  assert.ok(!redact(jsonCookieSecret, personaSecrets(resolvedCookie)).includes(jsonCookieSecret))

  // --- 2. JSON Bearer via custom fields + tokenJsonPath ---
  const bearerTok = 'json_custom_nested_bearer_token_1122334455'
  const pBearer = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'json_bearer',
    roleLabel: 'API Bearer User',
    originAllowlist: [targetOrigin],
    authKind: 'login',
    loginConfig: {
      adapter: 'json',
      email: 'api@northstar.example',
      loginUrl: `${targetOrigin}/api/v2/login`,
      emailField: 'username',
      passwordField: 'passphrase',
      tokenJsonPath: 'data.auth.accessToken',
    },
    secret: 'CustomApiPass!2',
    canaryMarkers: [],
  })

  const jsonBearerManager = new PersonaAuthManager({
    fetchImpl: async (_url, init) => {
      const parsed = JSON.parse(String(init?.body ?? '{}')) as Record<string, string>
      assert.equal(parsed.username, 'api@northstar.example')
      assert.equal(parsed.passphrase, 'CustomApiPass!2')
      return new Response(JSON.stringify({ data: { auth: { accessToken: bearerTok } } }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })
    },
  })

  const resBearer = await jsonBearerManager.authenticatePersona(storage, projectId, pBearer.id)
  assert.equal(resBearer.adapterUsed, 'json')
  assert.equal(resBearer.headerType, 'bearer')
  const resolvedBearer = resolveRunPersonas(storage, projectId, [pBearer.id])
  assert.deepEqual(
    buildPersonaHeader(resolvedBearer.get('json_bearer')!, targetOrigin),
    { Authorization: `Bearer ${bearerTok}` },
  )
})

/** Structural selector kinds the universal browser login probes (mirrors `login-affordances.data.json`). */
function selectorKind(selector: string): 'identifier' | 'password' | 'otp' | 'submit' | 'sso' | 'other' {
  if (selector.includes('one-time-code')) return 'otp'
  if (selector.includes('data-kovo-sso')) return 'sso'
  if (selector.includes('autocomplete~="username"')) return 'identifier'
  if (selector === 'input[type="password"]') return 'password'
  if (selector === 'button[type="submit"]') return 'submit'
  return 'other'
}

test('browser_session login succeeds on clean login forms', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-browser-login-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())

  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Browser Login Project',
    seeds: [targetOrigin],
    environment: 'public',
  })

  const pForm = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'form_user',
    roleLabel: 'Form User',
    originAllowlist: [targetOrigin],
    authKind: 'login',
    loginConfig: {
      adapter: 'browser_session',
      email: 'form@northstar.example',
      loginUrl: `${targetOrigin}/login`,
    },
    secret: 'FormPassword!9',
    canaryMarkers: [],
  })

  const resolveHost = async () => [publicAddr.address]

  // Clean single-page login form (identifier + password rendered together) succeeds & captures allowlisted cookies
  const filledValues: string[] = []
  let submitted = false
  const cleanBrowser: PlaywrightFormBrowserLike = {
    newContext: async () => ({
      route: async () => undefined,
      newPage: async () => ({
        goto: async () => undefined,
        waitForTimeout: async () => undefined,
        waitForLoadState: async () => undefined,
        url: () => (submitted ? `${targetOrigin}/dashboard` : `${targetOrigin}/login`),
        frames: () => [{ url: () => `${targetOrigin}/login` }],
        evaluate: async () => ({ captcha: false, mfa: false }) as never,
        getByRole: fakeRoleButtons,
        locator: (selector: string) => {
          const kind = selectorKind(selector)
          const present = !submitted && (kind === 'identifier' || kind === 'password' || kind === 'submit')
          return {
            count: async () => (present ? 1 : 0),
            waitFor: settledWaitFor(async () => (present ? 1 : 0)),
            first() { return this },
            and() { return this },
            filter() { return this },
            press: async () => undefined,
            fill: async (v: string) => { filledValues.push(`${kind}:${v}`) },
            click: async () => { if (kind === 'submit') submitted = true },
          }
        },
        close: async () => undefined,
      }),
      cookies: async () => [{ name: 'sid', value: 'form_session_cookie_1234567890abcdef', domain: 'app.northstar.example' }],
      close: async () => undefined,
    }),
    close: async () => undefined,
  }

  const cleanManager = new PersonaAuthManager({ launchBrowser: async () => cleanBrowser, resolveHost })
  const res = await cleanManager.authenticatePersona(storage, projectId, pForm.id)
  assert.equal(res.adapterUsed, 'browser_session')
  assert.equal(res.headerType, 'cookie')
  assert.deepEqual(filledValues, ['identifier:form@northstar.example', 'password:FormPassword!9'])
  assert.equal(submitted, true)
  const resolved = resolveRunPersonas(storage, projectId, [pForm.id])
  assert.deepEqual(
    buildPersonaHeader(resolved.get('form_user')!, targetOrigin),
    { Cookie: 'sid=form_session_cookie_1234567890abcdef' },
  )
})

test('browser_session login fails closed when the login page renders no credential inputs', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-browser-noinput-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())

  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Browser Login No Inputs',
    seeds: [targetOrigin],
    environment: 'public',
  })
  const persona = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'no_inputs',
    roleLabel: 'No Inputs',
    originAllowlist: [targetOrigin],
    authKind: 'login',
    // No loginUrl: the universal browser login opens the app root (<targetOrigin>/), never a guessed sign-in path.
    loginConfig: { adapter: 'browser_session', email: 'none@northstar.example' },
    secret: 'NoInputsPassword!1',
    canaryMarkers: [],
  })

  const visited: string[] = []
  const clicked: string[] = []
  const emptyBrowser: PlaywrightFormBrowserLike = {
    newContext: async () => ({
      route: async () => undefined,
      newPage: async () => ({
        goto: async (url: string) => { visited.push(url) },
        waitForTimeout: async () => undefined,
        waitForLoadState: async () => undefined,
        url: () => `${targetOrigin}/login`,
        frames: () => [],
        evaluate: async () => ({ captcha: false }) as never,
        getByRole: fakeRoleButtons,
        locator: (selector: string) => ({
          count: async () => 0,
          waitFor: settledWaitFor(async () => 0),
          first() { return this },
          and() { return this },
          filter() { return this },
          press: async () => undefined,
          fill: async () => { throw new Error('nothing to fill') },
          click: async () => { clicked.push(selectorKind(selector)) },
        }),
        close: async () => undefined,
      }),
      cookies: async () => [],
      close: async () => undefined,
    }),
    close: async () => undefined,
  }

  const manager = new PersonaAuthManager({ launchBrowser: async () => emptyBrowser, resolveHost: async () => [publicAddr.address] })
  await assert.rejects(
    manager.authenticatePersona(storage, projectId, persona.id),
    err =>
      err instanceof PersonaAuthError &&
      err.code === 'AUTH_FAILED' &&
      /Could not locate an email\/username or password input/.test(err.message),
  )
  assert.deepEqual(visited, [`${targetOrigin}/`])
  assert.deepEqual(clicked, [])
  assert.equal(readdirSync(join(dir, 'credentials')).filter(f => f.endsWith('.session')).length, 0)
})

/**
 * Fake login page whose rendered inputs are exact selector strings, so a declared field resolves only through its
 * exact `input[name="..."]` selector and an undeclared one only through the structural affordance catalog.
 */
function declaredFieldBrowser(rendered: ReadonlySet<string>) {
  const filled: string[] = []
  let submitted = false
  const browser: PlaywrightFormBrowserLike = {
    newContext: async () => ({
      route: async () => undefined,
      newPage: async () => ({
        goto: async () => undefined,
        waitForTimeout: async () => undefined,
        waitForLoadState: async () => undefined,
        url: () => (submitted ? `${targetOrigin}/dashboard` : `${targetOrigin}/login`),
        frames: () => [{ url: () => `${targetOrigin}/login` }],
        evaluate: async () => ({ captcha: false, mfa: false }) as never,
        getByRole: fakeRoleButtons,
        locator: (selector: string) => {
          const present = !submitted && rendered.has(selector)
          return {
            count: async () => (present ? 1 : 0),
            waitFor: settledWaitFor(async () => (present ? 1 : 0)),
            first() { return this },
            and() { return this },
            filter() { return this },
            press: async () => undefined,
            fill: async (v: string) => { filled.push(`${selector}=${v}`) },
            click: async () => { if (selector === 'button[type="submit"]') submitted = true },
          }
        },
        close: async () => undefined,
      }),
      cookies: async () => [{ name: 'sid', value: 'declared_field_cookie_1234567890abcd', domain: 'app.northstar.example' }],
      close: async () => undefined,
    }),
    close: async () => undefined,
  }
  return { browser, filled, isSubmitted: () => submitted }
}

async function declaredFieldLogin(
  t: { after(fn: () => void): void },
  fields: { emailField?: string; passwordField?: string },
  rendered: ReadonlySet<string>,
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-declared-field-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Declared Field Login',
    seeds: [targetOrigin],
    environment: 'public',
  })
  const persona = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'declared_field',
    roleLabel: 'Declared Field',
    originAllowlist: [targetOrigin],
    authKind: 'login',
    loginConfig: { adapter: 'browser_session', email: 'declared@northstar.example', loginUrl: `${targetOrigin}/login`, ...fields },
    secret: 'DeclaredPassword!7',
    canaryMarkers: [],
  })
  const fake = declaredFieldBrowser(rendered)
  const manager = new PersonaAuthManager({ launchBrowser: async () => fake.browser, resolveHost: async () => [publicAddr.address] })
  return { ...fake, dir, run: () => manager.authenticatePersona(storage, projectId, persona.id) }
}

const AFFORDANCE_IDENTIFIER =
  'input[autocomplete~="username"], input[autocomplete~="email"], input[type="email"], input[name="identifier"], ' +
  'input[name*="email" i], input[name*="user" i]'
const AFFORDANCE_PASSWORD = 'input[type="password"]'
const SUBMIT = 'button[type="submit"]'

test('browser_session login fills a declared emailField by exact bracketed name the affordance catalog misses', async t => {
  // `<input autocomplete="login" type="text" name="person[login_identity]">` matches no identifier affordance.
  const login = await declaredFieldLogin(
    t,
    { emailField: 'person[login_identity]' },
    new Set(['input[name="person[login_identity]"]', AFFORDANCE_PASSWORD, SUBMIT]),
  )
  const res = await login.run()
  assert.equal(res.adapterUsed, 'browser_session')
  assert.deepEqual(login.filled, [
    'input[name="person[login_identity]"]=declared@northstar.example',
    `${AFFORDANCE_PASSWORD}=DeclaredPassword!7`,
  ])
  assert.equal(login.isSubmitted(), true)
})

test('browser_session login fills a declared passwordField by exact name', async t => {
  const login = await declaredFieldLogin(
    t,
    { passwordField: 'credentials[pass_phrase]' },
    new Set([AFFORDANCE_IDENTIFIER, 'input[name="credentials[pass_phrase]"]', SUBMIT]),
  )
  await login.run()
  assert.deepEqual(login.filled, [
    `${AFFORDANCE_IDENTIFIER}=declared@northstar.example`,
    'input[name="credentials[pass_phrase]"]=DeclaredPassword!7',
  ])
  assert.equal(login.isSubmitted(), true)
})

test('browser_session login fails closed when a declared emailField or passwordField is absent', async t => {
  const rendered = new Set([AFFORDANCE_IDENTIFIER, AFFORDANCE_PASSWORD, SUBMIT])
  for (const [fields, label, name] of [
    [{ emailField: 'account[handle]' }, 'emailField', 'account[handle]'],
    [{ passwordField: 'account[secret]' }, 'passwordField', 'account[secret]'],
  ] as const) {
    const login = await declaredFieldLogin(t, fields, rendered)
    await assert.rejects(
      login.run(),
      err =>
        err instanceof PersonaAuthError &&
        err.code === 'AUTH_FAILED' &&
        err.message.includes(`Declared login ${label} "${name}" was not found`),
    )
    // The declared field never falls back to the catalog: no password is filled and nothing is submitted.
    assert.ok(!login.filled.some(entry => entry.endsWith('=DeclaredPassword!7')), label)
    assert.equal(login.isSubmitted(), false, label)
    assert.equal(readdirSync(join(login.dir, 'credentials')).filter(f => f.endsWith('.session')).length, 0)
  }
})

test('two accounts of a cookieless header-only app bootstrap: the first failed sign-in is recorded for the second', async t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const password = 'header-only-pass-41d7'
  const emailOf = (handle: string) => `${handle}@app-a.test`
  const singleOf = (handle: string) => ({ 'x-session': `Hs-${handle}-9Qw3Lm7Z` })
  const bundleOf = (handle: string) => ({
    'access-token': `At-${handle}-4Rt8Yc2P`,
    client: `Cl-${handle}-6Bn1Vx5K`,
    uid: emailOf(handle),
  })
  for (const issuedTo of [singleOf, bundleOf]) {
    const { origin } = await listenDisposable(t, async (req, res) => {
      let raw = ''
      for await (const chunk of req) raw += String(chunk)
      const reply = (status: number, body: unknown) =>
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      if (req.method === 'POST') {
        const { email } = JSON.parse(raw) as { email: string }
        return void reply(200, issuedTo(email.split('@')[0]!))
      }
      const user = ['ada', 'bea'].find(handle =>
        Object.entries(issuedTo(handle)).every(([name, value]) => req.headers[name] === value),
      )
      reply(user ? 200 : 401, user ? { user: { email: emailOf(user) } } : {})
    })
    const dir = mkdtempSync(join(tmpdir(), 'kovo-header-only-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const storage = new Store(dir)
    t.after(() => storage.close())
    const { id: projectId } = storage.createProject({
      ...{ requestId: randomUUID(), name: 'Header only', seeds: [origin] },
      environment: 'local-lab',
    })
    const page: PageScript = {
      signedIn: (send, { body }) =>
        send('GET', '/api/me', JSON.parse(body) as Record<string, string>),
      cookies: [],
    }
    const manager = new PersonaAuthManager({
      launchBrowser: scriptedSignInBrowser(origin, page),
      timeoutMs: 2_000,
      resolveHost: async () => ['127.0.0.1'],
    })
    const [ada, bea] = ['ada', 'bea'].map(
      handle =>
        createProjectPersona(storage, {
          ...{ requestId: randomUUID(), projectId, handle, roleLabel: 'Member' },
          ...{ originAllowlist: [origin], authKind: 'login', secret: password, canaryMarkers: [] },
          loginConfig: { adapter: 'browser_session', email: emailOf(handle) },
        }).id,
    ) as [string, string]
    const persona = (id: string) => [...resolveRunPersonas(storage, projectId, [id]).values()][0]!
    const signIn = (id: string, persist = true) =>
      manager.authenticatePersona(storage, projectId, id, undefined, undefined, { persist })
    const noPeer = (err: unknown) =>
      err instanceof PersonaAuthError &&
      err.code === 'AUTH_FAILED' &&
      /no_peer.*sign a second account in/.test(err.message)

    await assert.rejects(signIn(ada, false), noPeer)
    await assert.rejects(signIn(bea), noPeer, 'an unpersisted sign-in leaves nothing to compare with')
    await assert.rejects(signIn(bea), noPeer, 'an account is no peer of itself')
    const recorded = persona(bea)
    assert.equal(recorded.session, null, 'recorded headers are no session')
    assert.equal(statSync(recorded.sessionPath!).mode & 0o777, 0o600)

    await signIn(ada)
    assert.deepEqual(buildPersonaHeader(persona(ada), origin), issuedTo('ada'))
    await signIn(bea)
    assert.deepEqual(buildPersonaHeader(persona(bea), origin), issuedTo('bea'))

    // With its only peer gone a later sign-in proves nothing: the session already held stays.
    deleteProjectPersona(storage, { requestId: randomUUID(), projectId, personaId: ada })
    await assert.rejects(signIn(bea), noPeer)
    assert.deepEqual(buildPersonaHeader(persona(bea), origin), issuedTo('bea'))
  }
})
