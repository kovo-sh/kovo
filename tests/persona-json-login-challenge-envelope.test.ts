/**
 * JSON-login challenge classification: only the typed wire-auth-error envelope (or a `423`) aborts a credential
 * response as CAPTCHA / MFA / lockout. A 2xx login (or CSRF prefetch page) whose JSON / HTML merely mentions a
 * challenge vendor or an MFA setting mints the session like any other successful login.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { PersonaAuthError, PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import type { PersonaLoginConfig } from '../src/domain.ts'
import { Store } from '../src/server/store.ts'
import { signedInHome } from './helpers/cookie-login-probe.ts'
import { SignInFailed, succeeded } from './helpers/sign-in-result.ts'

const APP = 'https://app.challenge.example'
const EMAIL = 'member@app.challenge.example'

function setup(t: TestContext, loginConfig: Partial<PersonaLoginConfig> = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-json-challenge-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Challenge Envelope',
    seeds: [APP],
    environment: 'public',
  })
  const persona = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'member',
    roleLabel: 'Member',
    originAllowlist: [APP],
    authKind: 'login',
    loginConfig: { adapter: 'json', email: EMAIL, loginUrl: `${APP}/api/login`, ...loginConfig },
    secret: 'Password123!',
    canaryMarkers: [],
  })
  return { storage, projectId, personaId: persona.id }
}

type Responder = (url: string, init?: RequestInit) => Response

function manager(respond: Responder): PersonaAuthManager {
  return new PersonaAuthManager({
    resolveHost: async () => ['93.184.216.34'],
    fetchImpl: async (url, init) => respond(String(url), init),
  })
}

const json = (body: unknown, status = 200, headers: Record<string, string> = {}): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  })

test('2xx JSON login mentioning recaptcha / turnstile / two_factor_enabled mints a cookie session', async t => {
  const { storage, projectId, personaId } = setup(t)
  const result = succeeded(
    await manager((_url, init) => {
      if (init?.method === 'GET') return signedInHome(init)
      return json(
        {
          ok: true,
          user: {
            email: EMAIL,
            two_factor_enabled: true,
            second_factor: 'totp',
            mfa_required: false,
          },
          security: { captcha: 'recaptcha', widget: 'cf-turnstile', note: 'verify you are human' },
        },
        200,
        { 'set-cookie': 'sid=session_cookie_value_123456; Path=/; HttpOnly; Secure' },
      )
    }).authenticatePersona(storage, projectId, personaId),
  )
  assert.equal(result.headerType, 'cookie')
  assert.match(result.session?.value ?? '', /sid=session_cookie_value_123456/)
})

test('2xx JSON bearer login whose payload reports needs_second_factor as a field value still succeeds', async t => {
  const { storage, projectId, personaId } = setup(t, { tokenJsonPath: 'data.access_token' })
  const result = succeeded(
    await manager(() =>
      json({
        data: {
          access_token: 'opaque_bearer_token_abcdef123456',
          status: 'needs_second_factor_enrolment_hint',
        },
        hcaptcha: { sitekey: 'public-site-key' },
      }),
    ).authenticatePersona(storage, projectId, personaId),
  )
  assert.equal(result.headerType, 'bearer')
  assert.equal(result.session?.value, 'opaque_bearer_token_abcdef123456')
})

test('CSRF prefetch page embedding a challenge widget script still seeds the CSRF token', async t => {
  const { storage, projectId, personaId } = setup(t, { csrfPrefetchUrl: `${APP}/signin` })
  const seen: Record<string, string>[] = []
  const result = succeeded(
    await manager((url, init) => {
      if (url.endsWith('/signin')) {
        return new Response(
          '<html><head><meta name="csrf-token" content="csrf_meta_token_42">' +
            '<script src="https://www.google.com/recaptcha/api.js"></script></head>' +
            '<body><div class="cf-turnstile"></div>Verify you are human</body></html>',
          { status: 200, headers: { 'content-type': 'text/html' } },
        )
      }
      if (init?.method === 'GET') return signedInHome(init)
      seen.push(Object.fromEntries(new Headers(init?.headers).entries()))
      return json({ ok: true }, 200, { 'set-cookie': 'sid=after_csrf_cookie_7788; Path=/; Secure' })
    }).authenticatePersona(storage, projectId, personaId),
  )
  assert.equal(result.headerType, 'cookie')
  assert.equal(seen[0]?.['x-csrf-token'], 'csrf_meta_token_42')
})

test('typed wire-auth-error envelopes abort with CAPTCHA / MFA / lockout codes', async t => {
  const cases: Array<[string, () => Response, string]> = [
    ['captcha_required 400', () => json({ error: 'captcha_required' }, 400), 'captcha'],
    [
      'mfa_required 200 ok:false',
      () => json({ ok: false, error: 'mfa_required' }),
      'second_factor',
    ],
    ['needs_second_factor 401', () => json({ code: 'needs_second_factor' }, 401), 'second_factor'],
    ['423 lockout', () => json({ message: 'locked' }, 423), 'AUTH_FAILED'],
  ]
  for (const [label, respond, want] of cases) {
    const { storage, projectId, personaId } = setup(t)
    await assert.rejects(
      manager(respond).authenticatePersona(storage, projectId, personaId).then(succeeded),
      (err: unknown) =>
        (err instanceof SignInFailed ? err.by : err instanceof PersonaAuthError && err.code) ===
        want,
      label,
    )
  }
})

test('challenge wording in a failed login body stays an ordinary credential failure', async t => {
  const { storage, projectId, personaId } = setup(t)
  await assert.rejects(
    manager(() =>
      json({ error: 'invalid_credentials', message: 'recaptcha two_factor turnstile' }, 401),
    )
      .authenticatePersona(storage, projectId, personaId)
      .then(succeeded),
    (err: unknown) => err instanceof SignInFailed && err.kind === 'credentials_refused',
  )
})
