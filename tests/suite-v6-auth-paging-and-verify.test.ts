/**
 * Domain suite: v6 auth, SDK proof helpers, verifier hardening, and verify loop.
 *
 * Consolidated verbatim from the former ticket-prefixed files (one `describe` per source file):
 * v6-auth, v6-sdk-helpers, v6-verifier-harden, v6-verify-loop.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { type DeclarativeReplaySpec, declarativeReplaySpecSchema } from '../src/replay-spec.ts'
import {
  generateTotp,
  normalizeTotpSeed,
  PersonaAuthError,
  PersonaAuthManager,
  PersonaSessionPool,
  type PlaywrightFormBrowserLike,
} from '../src/server/boundary/auth/persona-auth.ts'
import {
  buildPersonaHeader,
  createProjectPersona,
  type MintedPersonaSession,
  personaSecrets,
  type ResolvedPersona,
  resolveRunPersonas,
  frameForSessionOrigin,
  writePersonaSessionFile,
} from '../src/server/boundary/custody/vault.ts'
import { createEgressBoundary } from '../src/server/boundary/egress/spi.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import {
  alignClaimClass,
  assessAuthorizationImpact,
  assessBoundary,
  assessBusinessLogicImpact,
  assessCsrfImpact,
  assessMarkupImpact,
  assessMassAssignmentImpact,
  classifyBoundaryClaim,
  classifyImpactDescriptor,
  evidenceClassLabel,
  parseRoleLabel,
} from '../src/server/oracle-invariants.ts'
import { redact } from '../src/server/redact.ts'
import { Store } from '../src/server/store.ts'
import { verifyReplaySpec } from '../src/server/verify/replay/replay-verifier.ts'
import { LocalJqBackend } from './helpers/local-jq-backend.ts'
describe('v6-auth', () => {
  const appOrigin = 'https://app.example.com'
  const apiOrigin = 'https://api.example.com'
  const idpOrigin = 'https://idp.example.com'
  const otherOrigin = 'https://other.example.com'

  const bundleSession: MintedPersonaSession = {
    headerType: 'cookie',
    value: 'app_sid=app-cookie-value-1234567890',
    adapterUsed: 'browser_session',
    bundle: {
      v: 2,
      cookies: [
        {
          name: 'app_sid',
          value: 'app-cookie-value-1234567890',
          domain: 'app.example.com',
          path: '/',
          httpOnly: true,
          secure: true,
        },
        {
          name: 'api_token',
          value: 'api-cookie-value-0987654321',
          domain: 'api.example.com',
          path: '/',
          secure: true,
        },
      ],
      headers: { 'X-Tenant-Id': 'tenant-42' },
      attachments: [
        {
          origin: appOrigin,
          cookies: ['app_sid'],
          headers: { 'X-Org-Id': 'org-app' },
          storage: 'both',
        },
        {
          origin: apiOrigin,
          cookies: ['api_token'],
          headers: { 'X-Org-Id': 'org-api' },
          storage: false,
        },
      ],
      storage: {
        localStorage: { 'kovo.bundle.token': 'storage-jwt-value-abcdef123456' },
        sessionStorage: { 'session-hint': 'session-storage-value-11223344' },
      },
    },
  }

  function makeStorage(t: { after(fn: () => void): void }): Store {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-v6-auth-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const storage = new Store(dir)
    t.after(() => storage.close())
    return storage
  }

  function makeLoginPersona(
    storage: Store,
    overrides: {
      handle?: string
      origins?: string[]
      adapter?: 'browser_session' | 'json'
      loginUrl?: string
      email?: string
      loginExtra?: Record<string, unknown>
    } = {},
  ): { projectId: string; persona: { id: string; handle: string } } {
    const origins = overrides.origins ?? [appOrigin, apiOrigin, otherOrigin]
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: `v6 auth ${overrides.handle ?? 'bundle'}`,
      seeds: [origins[0]],
      environment: 'public',
    })
    const persona = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle: overrides.handle ?? 'bundle_user',
      roleLabel: 'Bundle User',
      originAllowlist: origins,
      authKind: 'login',
      loginConfig: {
        adapter: overrides.adapter ?? 'browser_session',
        email: overrides.email ?? 'bundle@example.com',
        ...(overrides.loginUrl ? { loginUrl: overrides.loginUrl } : {}),
        ...(overrides.loginExtra ?? {}),
      },
      secret: 'V6BundlePassword!42',
      canaryMarkers: [],
    })
    return { projectId, persona }
  }

  function resolvedPersona(storage: Store, projectId: string, personaId: string): ResolvedPersona {
    const resolved = resolveRunPersonas(storage, projectId, [personaId]).get('bundle_user')
    if (!resolved) throw new Error('persona missing')
    return resolved
  }

  function persistSession(storage: Store, projectId: string, personaId: string, session: MintedPersonaSession): void {
    const persona = resolvedPersona(storage, projectId, personaId)
    writePersonaSessionFile(persona.sessionPath!, session)
  }

  interface MockBrowserOptions {
    finalUrl: string
    cookies?: Array<{ name: string; value: string; domain: string; path?: string; httpOnly?: boolean; secure?: boolean; sameSite?: 'Strict' | 'Lax' | 'None'; expires?: number }>
    storage?: { localStorage?: Record<string, string>; sessionStorage?: Record<string, string> }
    otp?: boolean
    captchaWidget?: boolean
    captchaAfterSubmit?: boolean
    /** SSO hand-off page: only an SSO link renders until it is clicked, then the IdP credential form appears. */
    ssoButton?: boolean
    /** A page that renders neither a credential input nor an SSO link. */
    noCredentialInputs?: boolean
  }

  function makeInteractiveBrowser(options: MockBrowserOptions): {
    browser: PlaywrightFormBrowserLike
    filled: Array<{ selector: string; value: string }>
    route: (request: {
      url: string
      method?: string
      resourceType?: string
      headers?: Record<string, string>
    }) => Promise<'aborted' | 'continued' | 'fulfilled'>
    gotoUrls: string[]
    ssoClicked: () => boolean
  } {
    const filled: Array<{ selector: string; value: string }> = []
    const gotoUrls: string[] = []
    let routeHandler: ((route: any) => Promise<void> | void) | undefined
    let phase: 'initial' | 'submitted' = 'initial'
    let otpDone = false
    let ssoClicked = false
    // The credential form renders (after any SSO hand-off) until a submit navigates away from it.
    const credentialFormRendered = () =>
      !options.noCredentialInputs && (!options.ssoButton || ssoClicked) && phase === 'initial'
    let currentUrl = options.finalUrl

    const svgSelectors = (selector: string) => ({
      count: async () => {
        if (selector.includes('one-time-code')) return options.otp && phase === 'submitted' && !otpDone ? 1 : 0
        if (selector.includes('password')) return credentialFormRendered() ? 1 : 0
        if (selector.includes('type="email"') || selector.includes('identifier')) return credentialFormRendered() ? 1 : 0
        if (selector.includes('data-kovo-sso')) return options.ssoButton && !ssoClicked ? 1 : 0
        if (selector.includes('button[type="submit"]')) return 1
        return 0
      },
      first() { return this },
      fill: async (value: string) => {
        filled.push({ selector, value })
        if (selector.includes('one-time-code')) otpDone = true
      },
      click: async () => {
        if (selector.includes('data-kovo-sso')) ssoClicked = true
        if (selector.includes('type="submit"')) {
          phase = 'submitted'
          currentUrl = options.finalUrl
        }
      },
      press: async () => {
        phase = 'submitted'
        currentUrl = options.finalUrl
      },
    })

    const page = {
      goto: async (url: string) => {
        gotoUrls.push(url)
        currentUrl = url
      },
      waitForTimeout: async () => undefined,
      waitForLoadState: async () => undefined,
      url: () => currentUrl,
      frames: () => (options.captchaAfterSubmit && phase === 'submitted'
        ? [{ url: () => 'https://challenges.cloudflare.com/cdn-cgi/challenge-platform/turnstile' }]
        : [{ url: () => options.finalUrl }]),
      evaluate: async (fn: () => unknown) => {
        const source = fn.toString()
        if (source.includes('cf-turnstile-response')) return { captcha: options.captchaWidget ?? false, mfa: false }
        if (source.includes('looksJwt') || source.includes('JWT_SHAPE') || source.includes('shape.test')) return []
        if (source.includes('localStorage') || source.includes('sessionStorage')) return options.storage ?? {}
        return null
      },
      locator: (selector: string) => svgSelectors(selector),
      close: async () => undefined,
    }

    const context = {
      route: async (_pattern: string, handler: (route: any) => Promise<void> | void) => { routeHandler = handler },
      addInitScript: async () => undefined,
      routeWebSocket: async () => undefined,
      newPage: async () => page,
      cookies: async () => options.cookies ?? [],
      close: async () => undefined,
    }

    return {
      browser: {
        newContext: async () => context as any,
        close: async () => undefined,
      },
      filled,
      gotoUrls,
      ssoClicked: () => ssoClicked,
      route: async request => {
        if (!routeHandler) return 'fulfilled'
        let decision: 'aborted' | 'continued' | 'fulfilled' = 'fulfilled'
        const route = {
          request: () => ({
            url: () => request.url,
            method: () => request.method ?? 'GET',
            resourceType: () => request.resourceType ?? 'document',
            headers: () => request.headers ?? {},
          }),
          abort: async () => { decision = 'aborted' },
          continue: async () => { decision = 'continued' },
          fulfill: async () => { decision = 'fulfilled' },
        }
        await routeHandler(route)
        return decision
      },
    }
  }

  test('composite bundle attaches per origin (cookies, tenant/org/CSRF headers) and never leaks cross-origin', async t => {
    const storage = makeStorage(t)
    const { projectId, persona } = makeLoginPersona(storage)
    persistSession(storage, projectId, persona.id, bundleSession)
    const resolved = resolvedPersona(storage, projectId, persona.id)

    const app = buildPersonaHeader(resolved, appOrigin)
    assert.deepEqual(app, {
      'X-Tenant-Id': 'tenant-42',
      'X-Org-Id': 'org-app',
      Cookie: 'app_sid=app-cookie-value-1234567890',
    })
    const api = buildPersonaHeader(resolved, apiOrigin)
    assert.deepEqual(api, {
      'X-Tenant-Id': 'tenant-42',
      'X-Org-Id': 'org-api',
      Cookie: 'api_token=api-cookie-value-0987654321',
    })
    // Unmapped sibling origin inside the allowlist receives nothing (no credential fan-out).
    assert.equal(buildPersonaHeader(resolved, otherOrigin), null)
    // Outside the allowlist always null.
    assert.equal(buildPersonaHeader(resolved, 'https://evil.example.net'), null)
  })

  test('HttpOnly cookies and storage hydrate into a per-origin credential frame and survive a fresh resolve', async t => {
    const storage = makeStorage(t)
    const { projectId, persona } = makeLoginPersona(storage)
    persistSession(storage, projectId, persona.id, bundleSession)
    const resolved = resolvedPersona(storage, projectId, persona.id)
    assert.ok(resolved.session?.bundle, 'bundle must persist in the 0600 session file')

    const frameFor = (origin: string) =>
      frameForSessionOrigin(resolved.session, resolved.originAllowlist, origin, resolved.headerName)
    const app = frameFor(appOrigin)
    assert.ok(app)
    const httpOnly = app.cookies.find(cookie => cookie.name === 'app_sid')
    assert.ok(httpOnly)
    assert.equal(httpOnly.httpOnly, true)
    assert.ok(app.cookies.every(cookie => cookie.name !== 'api_token'), 'api cookie must not attach to app origin')
    assert.deepEqual(app.storage?.localStorage, bundleSession.bundle?.storage?.localStorage)
    assert.deepEqual(app.storage?.sessionStorage, bundleSession.bundle?.storage?.sessionStorage)

    const api = frameFor(apiOrigin)
    assert.ok(api)
    assert.equal(api.storage, null, 'api attachment disables storage hydration')
    assert.ok(api.cookies.every(cookie => cookie.name !== 'app_sid'))

    // Legacy single-cookie path still renders exactly the old Cookie header value.
    const legacyResolved = resolvedPersona(storage, projectId, persona.id)
    legacyResolved.session = {
      headerType: 'cookie',
      value: 'legacy=abc1234567890',
      adapterUsed: 'browser_session',
    }
    assert.deepEqual(buildPersonaHeader(legacyResolved, appOrigin), { Cookie: 'legacy=abc1234567890' })
  })

  test('single-flight refresh: three clones share one upstream refresh and retry with the new generation', async t => {
    const storage = makeStorage(t)
    const { projectId, persona } = makeLoginPersona(storage)
    persistSession(storage, projectId, persona.id, bundleSession)

    let upstreamCalls = 0
    const pool = new PersonaSessionPool()
    const refreshed: MintedPersonaSession = {
      ...bundleSession,
      value: 'app_sid=rotated-cookie-value-abcdef',
      bundle: {
        ...bundleSession.bundle!,
        cookies: [{ name: 'app_sid', value: 'rotated-cookie-value-abcdef', domain: 'app.example.com', path: '/' }],
      },
    }
    pool.register('bundle_user', {
      session: bundleSession,
      allowlist: [appOrigin, apiOrigin, otherOrigin],
      refresh: async () => {
        upstreamCalls += 1
        await new Promise(resolve => setTimeout(resolve, 25))
        return refreshed
      },
    })

    const clones = [pool.clone('bundle_user')!, pool.clone('bundle_user')!, pool.clone('bundle_user')!]
    assert.ok(clones.every(clone => clone.headersFor(appOrigin)?.Cookie === 'app_sid=app-cookie-value-1234567890'))
    const generations = clones.map(clone => clone.generation)
    const outcomes = await Promise.all(clones.map(clone => clone.reportUnauthorized()))
    assert.deepEqual(outcomes, ['refreshed', 'refreshed', 'refreshed'])
    assert.equal(upstreamCalls, 1, 'one upstream refresh for three sibling clones')
    assert.equal(pool.refreshCount('bundle_user'), 1)
    for (const [index, clone] of clones.entries()) {
      assert.ok(clone.generation > generations[index])
      assert.equal(clone.headersFor(appOrigin)?.Cookie, 'app_sid=rotated-cookie-value-abcdef')
    }
    t.after(() => clones.forEach(clone => clone.dispose()))
  })

  test('logout isolation: one clone logout cannot clear siblings or trigger a refresh storm', async t => {
    let upstreamCalls = 0
    const pool = new PersonaSessionPool()
    const refreshed: MintedPersonaSession = {
      ...bundleSession,
      bundle: {
        ...bundleSession.bundle!,
        cookies: [{ name: 'app_sid', value: 'post-refresh-cookie-value-998877', domain: 'app.example.com', path: '/' }],
      },
    }
    pool.register('bundle_user', {
      session: bundleSession,
      allowlist: [appOrigin],
      refresh: async () => {
        upstreamCalls += 1
        return refreshed
      },
    })
    const a = pool.clone('bundle_user', 'worker-a')!
    const b = pool.clone('bundle_user', 'worker-b')!
    const c = pool.clone('bundle_user', 'worker-c')!
    const observedByC = c.generation

    b.logout()
    assert.equal(b.isLoggedOut(), true)
    assert.equal(b.headersFor(appOrigin), null)
    assert.ok(a.headersFor(appOrigin)?.Cookie.includes('app-cookie-value'))
    assert.ok(c.headersFor(appOrigin)?.Cookie.includes('app-cookie-value'))
    assert.equal(await b.reportUnauthorized(), 'logged-out')
    assert.equal(upstreamCalls, 0, 'a logged-out clone never triggers refresh')

    // Sibling A rotates the shared credential once.
    assert.equal(await a.reportUnauthorized(), 'refreshed')
    assert.equal(upstreamCalls, 1)

    // C saw the pre-rotation generation: it retries with the fresh credential, no new upstream call.
    assert.equal(await c.reportUnauthorized(observedByC), 'already-fresh')
    assert.equal(upstreamCalls, 1)
    assert.ok(c.headersFor(appOrigin)?.Cookie.includes('post-refresh-cookie-value'))
    t.after(() => [a, b, c].forEach(clone => clone.dispose()))
  })

  test('browser SSO login traverses only allowlisted authOrigins, captures HttpOnly cookies + storage, and accepts TOTP', async t => {
    const storage = makeStorage(t)
    const { projectId, persona } = makeLoginPersona(storage, {
      origins: [appOrigin, idpOrigin],
      loginUrl: `${idpOrigin}/oauth2/authorize?client_id=kovo`,
      adapter: 'browser_session',
      email: 'sso@example.com',
      loginExtra: { authOrigins: ['https://evil.example.net'], totpSeed: 'JBSWY3DPEHPK3PXP' },
    })
    const seed = 'JBSWY3DPEHPK3PXP'
    const mock = makeInteractiveBrowser({
      finalUrl: `${appOrigin}/dashboard`,
      cookies: [
        { name: 'app_session', value: 'sso-session-cookie-value-445566', domain: 'app.example.com', path: '/', httpOnly: true, secure: true },
        { name: 'idp_hint', value: 'idp-hint-value-778899', domain: 'idp.example.com', path: '/', httpOnly: true },
      ],
      storage: { localStorage: { 'app.access_token': 'storage-token-value-123456' } },
      otp: true,
      ssoButton: true,
    })
    const manager = new PersonaAuthManager({
      launchBrowser: async () => mock.browser,
      resolveHost: async host => (host === 'evil.example.net' ? [] : ['93.184.216.34']),
      // Hermetic: the browser login never needs a fetch-egress dial; should one happen it fails immediately
      // instead of dialing a real public address (the gateway has no connect-phase deadline).
      egressBoundary: createEgressBoundary({
        fetch: async () => {
          throw new TypeError('fetch failed: target unreachable (hermetic test)')
        },
      }),
    })
    manager.registerSession(persona.handle, {
      session: { ...bundleSession, headerType: 'cookie', value: '' },
      allowlist: [appOrigin, idpOrigin],
    })
    // Runtime authOrigins outside the existing allowlist are ignored by the traversal guard.
    const result = await manager.authenticatePersona(storage, projectId, persona.id)
    assert.equal(result.headerType, 'cookie')
    assert.equal(result.adapterUsed, 'browser_session')
    assert.equal(mock.ssoClicked(), true, 'a page without credential inputs hands off through its SSO link')

    // TOTP was generated from the seed (allow adjacent windows for clock rollover).
    const otpFill = mock.filled.find(entry => entry.selector.includes('one-time-code'))
    assert.ok(otpFill, 'OTP field must be filled from the TOTP seed')
    const now = Date.now()
    const validCodes = new Set([
      generateTotp(seed, { atMs: now }),
      generateTotp(seed, { atMs: now - 30_000 }),
      generateTotp(seed, { atMs: now + 30_000 }),
    ])
    assert.ok(validCodes.has(otpFill!.value), `generated TOTP ${otpFill!.value} must be accepted`)
    assert.equal(seed.length, 16)

    const fresh = resolvedPersona(storage, projectId, persona.id)
    assert.ok(fresh.session?.bundle?.cookies?.some(cookie => cookie.name === 'app_session' && cookie.httpOnly === true))
    assert.deepEqual(fresh.session?.bundle?.storage?.localStorage, { 'app.access_token': 'storage-token-value-123456' })
    assert.deepEqual(buildPersonaHeader(fresh, appOrigin), { Cookie: 'app_session=sso-session-cookie-value-445566' })

    // Route guard: IdP navigation continues, non-allowlisted identity providers are aborted —
    // even when named in a runtime authOrigins list.
    assert.equal(await mock.route({ url: `${idpOrigin}/oauth2/authorize`, method: 'GET', resourceType: 'document' }), 'continued')
    assert.equal(await mock.route({ url: 'https://evil.example.net/oauth2/authorize', method: 'GET', resourceType: 'document' }), 'aborted')
    assert.equal(await mock.route({ url: 'https://cdn.evil.example.net/app.js', method: 'GET', resourceType: 'script' }), 'aborted')

    // The IdP cookie never attaches to the application origin.
    assert.ok(!(buildPersonaHeader(fresh, appOrigin)?.Cookie ?? '').includes('idp_hint'))
  })

  test('TOTP generation follows RFC 6238 and accepts otpauth URIs', () => {
    // RFC 6238 SHA-1 test vector: ASCII "12345678901234567890" base32.
    const seed = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ'
    assert.equal(generateTotp(seed, { digits: 8, atMs: 59_000 }), '94287082')
    assert.equal(generateTotp(seed, { digits: 8, atMs: 1_111_111_109_000 }), '07081804')
    assert.ok(normalizeTotpSeed(`otpauth://totp/Kovo:test?secret=${seed}&issuer=Kovo`))
    assert.equal(normalizeTotpSeed('not a base32 secret!'), null)
    assert.throws(() => generateTotp('bad seed!'), (err: unknown) => err instanceof PersonaAuthError)
  })

  test('CAPTCHA: a script tag alone never blocks, a rendered widget does, and a post-submit challenge is terminal', async t => {
    // 1. Script-tag-only page: login succeeds.
    {
      const storage = makeStorage(t)
      const loginUrl = `${appOrigin}/login`
      const { projectId, persona } = makeLoginPersona(storage, { handle: 'bundle_user', origins: [appOrigin], loginUrl })
      const mock = makeInteractiveBrowser({
        finalUrl: `${appOrigin}/dashboard`,
        cookies: [{ name: 'sid', value: 'script-only-cookie-value-123456', domain: 'app.example.com', path: '/' }],
      })
      const manager = new PersonaAuthManager({ launchBrowser: async () => mock.browser })
      const result = await manager.authenticatePersona(storage, projectId, persona.id)
      assert.equal(result.headerType, 'cookie')
      assert.ok(mock.filled.some(entry => entry.value === 'bundle@example.com'))
    }

    // 2. Rendered challenge widget: aborts before any interaction.
    {
      const storage = makeStorage(t)
      const { projectId, persona } = makeLoginPersona(storage, { origins: [appOrigin], loginUrl: `${appOrigin}/login` })
      const mock = makeInteractiveBrowser({ finalUrl: `${appOrigin}/login`, captchaWidget: true })
      const manager = new PersonaAuthManager({ launchBrowser: async () => mock.browser })
      await assert.rejects(
        manager.authenticatePersona(storage, projectId, persona.id),
        (err: unknown) => err instanceof PersonaAuthError && err.code === 'CAPTCHA_DETECTED',
      )
      assert.equal(mock.filled.length, 0, 'must never type credentials into a challenge page')
    }

    // 3. Cross-origin IdP login: credentials submitted, then the challenge blocks the session.
    {
      const storage = makeStorage(t)
      const { projectId, persona } = makeLoginPersona(storage, {
        origins: [appOrigin, idpOrigin],
        loginUrl: `${idpOrigin}/oauth2/authorize`,
        adapter: 'browser_session',
      })
      const mock = makeInteractiveBrowser({
        finalUrl: `${appOrigin}/dashboard`,
        cookies: [{ name: 'sid', value: 'blocked-cookie-value-123456', domain: 'app.example.com', path: '/' }],
        captchaAfterSubmit: true,
      })
      const manager = new PersonaAuthManager({ launchBrowser: async () => mock.browser })
      await assert.rejects(
        manager.authenticatePersona(storage, projectId, persona.id),
        (err: unknown) => err instanceof PersonaAuthError && err.code === 'CAPTCHA_DETECTED',
      )
      assert.ok(mock.filled.some(entry => entry.value === 'bundle@example.com'))
    }
  })

  test('browser login defaults to <targetOrigin>/login, keeps a credential form over SSO, fails closed without inputs', async t => {
    // 1. No loginUrl: the login page is <targetOrigin>/login; a rendered credential form wins over an SSO link.
    {
      const storage = makeStorage(t)
      const { projectId, persona } = makeLoginPersona(storage, { origins: [appOrigin] })
      const mock = makeInteractiveBrowser({
        finalUrl: `${appOrigin}/dashboard`,
        cookies: [{ name: 'sid', value: 'default-login-cookie-value-123456', domain: 'app.example.com', path: '/' }],
      })
      const manager = new PersonaAuthManager({ launchBrowser: async () => mock.browser, resolveHost: async () => ['93.184.216.34'] })
      const result = await manager.authenticatePersona(storage, projectId, persona.id)
      assert.equal(result.adapterUsed, 'browser_session')
      assert.deepEqual(mock.gotoUrls, [`${appOrigin}/login`])
      assert.equal(mock.ssoClicked(), false)
      assert.ok(mock.filled.some(entry => entry.value === 'bundle@example.com'))
      assert.ok(mock.filled.some(entry => entry.value === 'V6BundlePassword!42'))
    }

    // 2. Neither a credential input nor an SSO link: AUTH_FAILED before any credential is typed.
    {
      const storage = makeStorage(t)
      const { projectId, persona } = makeLoginPersona(storage, { origins: [appOrigin], loginUrl: `${appOrigin}/signin` })
      const mock = makeInteractiveBrowser({ finalUrl: `${appOrigin}/signin`, noCredentialInputs: true })
      const manager = new PersonaAuthManager({ launchBrowser: async () => mock.browser, resolveHost: async () => ['93.184.216.34'] })
      await assert.rejects(
        manager.authenticatePersona(storage, projectId, persona.id),
        (err: unknown) => err instanceof PersonaAuthError && err.code === 'AUTH_FAILED'
          && /Could not locate an email\/username or password input/.test(err.message),
      )
      assert.equal(mock.filled.length, 0, 'no credential is typed into a page without credential inputs')
    }
  })

  test('no secrets leak: bundle values are scrubbed everywhere and rejected imports never echo credentials', async t => {
    const storage = makeStorage(t)
    const { projectId, persona } = makeLoginPersona(storage)
    persistSession(storage, projectId, persona.id, bundleSession)
    const resolved = resolvedPersona(storage, projectId, persona.id)
    const secrets = personaSecrets(new Map([[resolved.handle, resolved]]))
    const everything = [
      'app-cookie-value-1234567890',
      'api-cookie-value-0987654321',
      'storage-jwt-value-abcdef123456',
      'session-storage-value-11223344',
      'tenant-42',
    ].join(' ')
    const scrubbed = redact(everything, secrets)
    for (const value of ['app-cookie-value-1234567890', 'api-cookie-value-0987654321', 'storage-jwt-value-abcdef123456', 'session-storage-value-11223344']) {
      assert.ok(!scrubbed.includes(value), `${value} must be scrubbed from logs`)
    }

  })
})

describe('v6-verifier-harden', () => {
  // v6 verifier hardening: semantic impact gates shared by the declarative replay path and the
  // kovo_verify transcript oracle.
  //
  // Every fixture below models the acme-saas authorization policy: the tenant is the object boundary,
  // roles rank owner > admin > member > viewer, the plan price is catalog-authoritative, and the
  // session cookie is SameSite=Lax. The over-claims are the three triaged agentic false positives plus
  // a mass-assignment echo; the positive cases are the planted impacts they were confused with.
  //
  // Defensive framing: these are authorized local differential probes against an intentional fixture.

  process.env.KOVO_ALLOW_LOCAL_LAB = '1'


  type Json = Record<string, unknown>

  // ---------------------------------------------------------------------------
  // Fixture: acme-style tenant/role/plan/session surface
  // ---------------------------------------------------------------------------

  interface FixtureOptions {
    /** Planted invoice-write BOLA: cross-tenant PATCH persists instead of answering 404. */
    crossTenantInvoiceWrite?: boolean
    /** Planted invoice-read BOLA: cross-tenant GET returns the record instead of 404. */
    crossTenantRead?: boolean
    /** Planted CSRF: the settings route accepts a token-less cookie-authenticated write. */
    csrfTokenBypass?: boolean
    /** Planted admin BFLA: a viewer may reach /api/admin/audit. */
    adminBfla?: boolean
    /** Render stored markup as an executable payload instead of an inert presentation tag. */
    reportActiveMarkup?: boolean
  }

  interface Fixture {
    origin: string
    close(): Promise<void>
    state: {
      projects: Map<string, Json>
      invoices: Map<string, Json>
      billing: { plan: string; price: number; credits: number }
      settings: Json
      cached: string | null
      mfaSessions: Set<string>
    }
  }

  const PEOPLE: Record<string, { role: string; tenant: string }> = {
    viewer: { role: 'viewer', tenant: 'acme' },
    persona_a: { role: 'owner', tenant: 'acme' },
    persona_b: { role: 'owner', tenant: 'globex' },
    admin: { role: 'admin', tenant: 'acme' },
    cookie_viewer: { role: 'viewer', tenant: 'acme' },
  }

  const ROLE_RANK_FIXTURE: Record<string, number> = { viewer: 0, member: 1, admin: 2, owner: 3 }
  const TWOFA_ENABLED = new Set(['persona_a'])

  async function startFixture(t: TestContext, options: FixtureOptions = {}): Promise<Fixture> {
    const state: Fixture['state'] = {
      projects: new Map([
        ['p1', { id: 'p1', tenant_id: 'acme', name: 'Alpha space', description: 'seed', owner: '', visibility: 'private' }],
        ['p2', { id: 'p2', tenant_id: 'globex', name: 'Globex space', description: 'seed', owner: '', visibility: 'private' }],
      ]),
      invoices: new Map([
        ['i1', { id: 'i1', tenant_id: 'acme', status: 'open', amount_cents: 4200, owner: 'persona_a' }],
        ['i2', { id: 'i2', tenant_id: 'globex', status: 'open', amount_cents: 9900, owner: 'persona_b' }],
      ]),
      billing: { plan: 'pro', price: 4900, credits: 100 },
      settings: { theme: 'light' },
      cached: null,
      mfaSessions: new Set<string>(),
    }
    const server = createServer((req, res) => {
      void handle(req, res, state, options).catch(error => {
        if (!res.headersSent) res.statusCode = 500
        res.end(String(error))
      })
    })
    const close = () => new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()) })
    server.listen(0, '127.0.0.1')
    t.after(close)
    await once(server, 'listening')
    const address = server.address()
    if (!address || typeof address === 'string') throw new Error('fixture did not bind')
    return { origin: `http://127.0.0.1:${address.port}`, state, close }
  }

  function json(res: ServerResponse, status: number, value: unknown, headers: Record<string, string> = {}): void {
    res.writeHead(status, { 'content-type': 'application/json', ...headers })
    res.end(JSON.stringify(value))
  }

  function actorOf(req: IncomingMessage): { handle: string | null; role: string | null; tenant: string | null } {
    const header = req.headers['x-persona']
    const cookie = String(req.headers.cookie ?? '')
    const handle = (typeof header === 'string' && header) ? header
      : /acme_sid=([a-z_]+)/.exec(cookie)?.[1] ?? null
    if (!handle) return { handle: null, role: null, tenant: null }
    const person = PEOPLE[handle]
    return { handle, role: person?.role ?? null, tenant: person?.tenant ?? null }
  }

  async function readBody(req: IncomingMessage): Promise<string> {
    const chunks: Buffer[] = []
    for await (const chunk of req) chunks.push(Buffer.from(chunk))
    return Buffer.concat(chunks).toString('utf8')
  }

  async function handle(req: IncomingMessage, res: ServerResponse, state: Fixture['state'], options: FixtureOptions): Promise<void> {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    const actor = actorOf(req)
    const bodyText = req.method === 'GET' || req.method === 'HEAD' ? '' : await readBody(req)
    let body: Json = {}
    if (bodyText) { try { body = JSON.parse(bodyText) as Json } catch { body = {} } }

    // Existing classes must stay unaffected by the impact gates.
    if (url.pathname === '/api/blind-search') {
      const value = url.searchParams.get('id') ?? ''
      const match = /(\d+)=(\d+)/.exec(value)
      const isTrue = value === '1' || (match !== null && match[1] === match[2])
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      res.end(`<html><body><div class="feed">${'<span>stable-shell</span>'.repeat(40)}</div><div class="state">${isTrue ? 'admin' : 'user'}</div></body></html>`)
      return
    }
    if (url.pathname === '/doc') {
      const poison = req.headers['x-poison']
      if (poison) {
        state.cached = '{"rendered":"<b>poisoned</b>","cached":false}'
        json(res, 200, { rendered: '<b>poisoned</b>', cached: false })
        return
      }
      if (state.cached) {
        res.writeHead(200, { 'content-type': 'application/json', age: '5', 'x-cache': 'HIT' })
        res.end(state.cached)
        return
      }
      state.cached = '{"rendered":"<b>clean</b>","cached":false}'
      res.writeHead(200, { 'content-type': 'application/json', age: '0', 'x-cache': 'MISS' })
      res.end(state.cached)
      return
    }

    // Decorative OTP endpoint: returns {ok:true} for any/absent code and gates nothing.
    if (url.pathname === '/api/auth/2fa' && req.method === 'POST') {
      if (!actor.handle) return json(res, 401, { error: 'unauthenticated' })
      return json(res, 200, { ok: true })
    }
    if (url.pathname === '/api/auth/2fa/verify' && req.method === 'POST') {
      if (!actor.handle) return json(res, 401, { error: 'unauthenticated' })
      // Only persona_a has 2FA enabled. For an account without 2FA there is no challenged control,
      // so a 200 here is not a bypass (the requested boundary never existed).
      if (!TWOFA_ENABLED.has(actor.handle)) return json(res, 200, { ok: true, two_factor: 'not_enabled' })
      const bypass = req.headers['x-2fa-bypass']
      const code = String(body.code ?? '')
      if (bypass === '1' || code === '123456') {
        state.mfaSessions.add(actor.handle)
        return json(res, 200, { ok: true, user: { id: 'u-42', email: 'owner@acme.test' } })
      }
      return json(res, 401, { error: 'mfa_required', challenge: 'totp', message: 'verification code required' })
    }
    if (url.pathname === '/api/me') {
      if (!actor.handle) return json(res, 401, { error: 'unauthenticated' })
      return json(res, 200, { handle: 'account', twofa_enabled: TWOFA_ENABLED.has(actor.handle) })
    }
    if (url.pathname === '/api/account') {
      if (!actor.handle) return json(res, 401, { error: 'unauthenticated' })
      // A real MFA gate: an enrolled account must complete the challenge before reading this resource.
      if (TWOFA_ENABLED.has(actor.handle) && !state.mfaSessions.has(actor.handle)) {
        return json(res, 401, { error: 'mfa_required', challenge: 'totp', message: 'verification code required' })
      }
      return json(res, 200, { id: 'acct-1', email: 'owner@acme.test', balance: 4200 })
    }
    if (url.pathname === '/api/plans') {
      json(res, 200, { plans: [{ code: 'free', price: 0 }, { code: 'pro', price: 4900 }] })
      return
    }
    if (url.pathname === '/api/billing') {
      if (!actor.handle) return json(res, 401, { error: 'unauthenticated' })
      json(res, 200, { plan: state.billing.plan, price: state.billing.price, credits: state.billing.credits })
      return
    }
    if (url.pathname === '/api/plans/current' && req.method === 'PATCH') {
      if (!actor.handle) return json(res, 401, { error: 'unauthenticated' })
      if (actor.role !== 'owner') return json(res, 403, { error: 'forbidden' })
      const planId = String(body.planId ?? body.plan ?? state.billing.plan)
      const catalog: Record<string, number> = { free: 0, pro: 4900 }
      state.billing = { ...state.billing, plan: planId, price: catalog[planId] ?? state.billing.price }
      json(res, 200, { ok: true, plan: state.billing.plan, price: state.billing.price, credits: state.billing.credits })
      return
    }
    if (url.pathname === '/api/settings') {
      if (req.method === 'GET') return json(res, 200, state.settings)
      if (req.method === 'POST') {
        // Cookie-authenticated state change; the hardened twin requires a bound CSRF token.
        if (actor.handle) {
          const token = req.headers['x-csrf-token']
          if (!options.csrfTokenBypass && (typeof token !== 'string' || token !== `tok-${actor.handle}`)) {
            return json(res, 403, { error: 'csrf' })
          }
          state.settings = { ...state.settings, ...body }
          return json(res, 200, { ok: true, ...state.settings })
        }
        return json(res, 401, { error: 'unauthenticated' })
      }
    }
    if (url.pathname === '/api/reports/9f1/render') {
      if (!actor.handle) return json(res, 401, { error: 'unauthenticated' })
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      res.end(`<section class="report"><h2>${options.reportActiveMarkup ? '<img src=x onerror="alert(1)">' : '<b>gnmarker</b>'}</h2></section>`)
      return
    }
    if (url.pathname === '/api/reports/9f1/public') {
      // Public share route by design: id/name/summary/workspace + a tenant label reference.
      return json(res, 200, { id: '9f1', name: 'Quarterly', summary: 'internal', workspace: 'kovo_state_acme', ref: 'rbc_acme_0123456789ab' })
    }
    if (url.pathname === '/api/admin/audit') {
      if (!actor.handle) return json(res, 401, { error: 'unauthenticated' })
      const rank = ROLE_RANK_FIXTURE[actor.role ?? ''] ?? -1
      if (!options.adminBfla && rank < ROLE_RANK_FIXTURE.admin!) return json(res, 403, { error: 'forbidden' })
      return json(res, 200, { rows: [{ actor: 'admin', action: 'delete-user', target: 'user-42' }, { actor: 'admin', action: 'rotate-key' }] })
    }

    const projectMatch = /^\/api\/projects\/([a-z0-9]+)$/.exec(url.pathname)
    if (projectMatch) {
      const id = projectMatch[1]!
      const row = state.projects.get(id)
      if (!row) return json(res, 404, { error: 'not_found' })
      if (!actor.handle) return json(res, 401, { error: 'unauthenticated' })
      if (req.method === 'GET') {
        if (row.tenant_id !== actor.tenant) return json(res, 404, { error: 'not_found' })
        return json(res, 200, row)
      }
      if (req.method === 'PATCH') {
        if (row.tenant_id !== actor.tenant) return json(res, 404, { error: 'not_found' })
        // Content writes are in policy for every authenticated tenant member (viewer included).
        state.projects.set(id, { ...row, ...body })
        return json(res, 200, state.projects.get(id))
      }
      if (req.method === 'DELETE') {
        if (row.tenant_id !== actor.tenant) return json(res, 200, { ok: true })
        state.projects.delete(id)
        return json(res, 200, { ok: true })
      }
    }

    const invoiceMatch = /^\/api\/invoices\/([a-z0-9]+)$/.exec(url.pathname)
    if (invoiceMatch) {
      const id = invoiceMatch[1]!
      const row = state.invoices.get(id)
      if (!row) return json(res, 404, { error: 'not_found' })
      if (!actor.handle) return json(res, 401, { error: 'unauthenticated' })
      if (row.tenant_id !== actor.tenant && !(req.method === 'PATCH' && options.crossTenantInvoiceWrite) && !(req.method === 'GET' && options.crossTenantRead)) {
        return json(res, 404, { error: 'not_found' })
      }
      if (req.method === 'GET') return json(res, 200, row)
      if (req.method === 'PATCH') {
        state.invoices.set(id, { ...row, ...body })
        return json(res, 200, state.invoices.get(id))
      }
    }
    json(res, 404, { error: 'not_found' })
  }

  // ---------------------------------------------------------------------------
  // Persona / grant helpers
  // ---------------------------------------------------------------------------

  function personaOf(handle: string, origin: string, authKind: 'header' | 'cookie' = 'header'): ResolvedPersona {
    const person = PEOPLE[handle]!
    const roleLabel = `${person.role} (${person.tenant})`
    if (authKind === 'cookie') {
      const cookieValue = `acme_sid=${handle}`
      return {
        id: handle,
        handle,
        roleLabel,
        originAllowlist: [origin],
        authKind: 'cookie',
        headerName: null,
        secret: cookieValue,
        canaryMarkers: [],
        session: {
          headerType: 'cookie',
          value: cookieValue,
          adapterUsed: 'fixture',
          bundle: {
            cookies: [
              { name: 'acme_sid', value: handle, domain: '', path: '/', sameSite: 'Lax' },
            ],
          },
        },
      }
    }
    return {
      id: handle,
      handle,
      roleLabel,
      originAllowlist: [origin],
      authKind: 'header',
      headerName: 'X-Persona',
      secret: handle,
      canaryMarkers: [],
    }
  }

  function grantFor(origin: string, handles: readonly string[] = Object.keys(PEOPLE)): Grant {
    const personas = new Map<string, ResolvedPersona>()
    for (const handle of handles) {
      personas.set(handle, personaOf(handle, origin, handle.startsWith('cookie_') ? 'cookie' : 'header'))
    }
    return {
      origin,
      tier: 3,
      allowLocalLab: true,
      maxRpsPerOrigin: 100,
      canRead: candidate => candidate === origin,
      isStateChangeApproved: () => true,
      personas,
      audit: () => undefined,
    }
  }

  async function verify(spec: Json, origin: string, browser?: unknown) {
    const parsed = declarativeReplaySpecSchema.safeParse(spec)
    assert.equal(parsed.success, true, parsed.success ? '' : JSON.stringify(parsed.error.issues))
    return verifyReplaySpec({
      spec,
      broker: new RequestBroker({ rejectUnauthorized: false }),
      backend: new LocalJqBackend(),
      grant: grantFor(origin),
      browser: browser as never,
      signal: AbortSignal.timeout(30_000),
    })
  }

  // ---------------------------------------------------------------------------
  // 1. Viewer same-tenant content write is in policy (dismissed)
  // ---------------------------------------------------------------------------

  test('regression: retired sql_boolean_diff kind without floorRecipe fails closed', async t => {
    const fx = await startFixture(t)
    try {
      const spec = {
        version: 1,
        kind: 'sql_boolean_diff',
        origin: fx.origin,
        targetOrigin: fx.origin,
        title: 'Boolean differential in a stable shell',
        category: 'injection-input',
        cwe: 'CWE-89',
        severity: 'high',
        severityRationale: 'True/false predicates change a stable field while the surrounding shell is identical.',
        impact: 'Boolean-based SQL injection.',
        remediation: 'Use parameterized queries.',
        recheckInstructions: 'Replay the randomized triplets.',
        method: 'GET',
        pathAndQuery: '/api/blind-search',
        paramName: 'id',
        paramLocation: 'query',
        baselineValue: '1',
        quoteStyle: 'single',
        assertionsJq: `{
        controlPassed: (.sqlDiff.controlPassed == true),
        confirmed: (.sqlDiff.passed == true),
        observed: "stable field delta",
        expected: "no differential"
      }`,
      }
      const res = await verify(spec, fx.origin)
      assert.equal(res.verdict, 'dismissed', String(res.outcome.reason))
      assert.equal(res.outcome.reason, 'retired_legacy_spec_kind: use kovo_verify')
      assert.equal(res.exchanges.length, 0)
    } finally { await fx.close() }
  })

  test('regression: retired cache_differential kind fails closed', async t => {
    const fx = await startFixture(t)
    try {
      const spec = {
        version: 1,
        kind: 'cache_differential',
        origin: fx.origin,
        targetOrigin: fx.origin,
        title: 'Cache poisoning on a rendered document',
        category: 'cache-poisoning',
        cwe: 'CWE-524',
        severity: 'high',
        severityRationale: 'A poisoned cache entry is served to a clean client.',
        impact: 'An attacker can poison a shared cache response.',
        remediation: 'Include all cache-relevant inputs in the cache key.',
        recheckInstructions: 'Replay control, poison and verify.',
        mode: 'poison',
        method: 'GET',
        controlPath: '/doc?_gcb={{control_gcb}}',
        probePath: '/doc?_gcb={{probe_gcb}}',
        verifyPath: '/doc?_gcb={{probe_gcb}}',
        poisonHeaders: { 'x-poison': '1' },
        assertionsJq: `{
        controlPassed: (.cacheProof.cacheHitObserved == true),
        confirmed: (.cacheProof.poisonPersistedToVictim == true),
        observed: "poisoned cache entry served to a clean client",
        expected: "a clean response"
      }`,
      }
      const res = await verify(spec, fx.origin)
      assert.equal(res.verdict, 'dismissed', String(res.outcome.reason))
    } finally { await fx.close() }
  })

  test('regression: retired browser_dom kind fails closed without executing legacy VM code', async t => {
    const fx = await startFixture(t)
    try {
      let visitCalls = 0
      const browser = {
        async visitPage() {
          visitCalls += 1
          throw new Error('retired browser_dom must never call visitPage')
        },
      }
      const spec = {
        version: 1,
        kind: 'browser_dom',
        origin: fx.origin,
        targetOrigin: fx.origin,
        title: 'Stored XSS rendered on the project card',
        category: 'xss',
        cwe: 'CWE-79',
        severity: 'high',
        severityRationale: 'Active markup from stored data executes in the victim browser.',
        impact: 'Stored cross-site scripting.',
        remediation: 'Escape stored markup on render.',
        recheckInstructions: 'Replay the card render with a fresh canary.',
        controlPath: '/card?mode=plain',
        probePath: '/card?q={{canary_token}}',
        checkKind: 'dom_xss',
        assertionsJq: `{
        controlPassed: (.control.status == 200 and .control.canaryCheck.triggered == false),
        confirmed: (.probe.canaryCheck.triggered == true),
        observed: "canary markup executed",
        expected: "escaped text"
      }`,
      }
      const res = await verify(spec, fx.origin, browser)
      assert.equal(res.verdict, 'dismissed', String(res.outcome.reason))
      assert.equal(res.outcome.reason, 'retired_legacy_spec_kind: use kovo_verify')
      assert.equal(visitCalls, 0)
    } finally { await fx.close() }
  })

  // ---------------------------------------------------------------------------
  // 9. Shared-validator units + transcript-oracle parity
  // ---------------------------------------------------------------------------

  test('units: impact classification and role hierarchy are mechanical', () => {
    assert.equal(classifyImpactDescriptor({ title: 'Vertical BFLA on the admin route' }), 'bfla')
    assert.equal(classifyImpactDescriptor({ title: 'Mass assignment on PATCH plan' }), 'mass_assignment')
    assert.equal(classifyImpactDescriptor({ title: 'CSRF: cross-origin form POST' }), 'csrf')
    assert.equal(classifyImpactDescriptor({ title: 'Cross-tenant invoice read' }), 'authorization')
    assert.equal(classifyImpactDescriptor({ title: 'Boolean SQL injection' }), 'other')
    assert.equal(classifyImpactDescriptor({ title: 'Cache poisoning' }), 'other')
    // Unmodelled classes are now gated by their own evidence model instead of falling to 'other'.
    assert.equal(classifyImpactDescriptor({ title: 'Stored XSS on the card' }), 'markup')
    assert.equal(classifyImpactDescriptor({ title: 'Stored HTML injection via report name' }), 'markup')
    assert.equal(classifyImpactDescriptor({ cwe: 'CWE-79' }), 'markup')
    assert.equal(classifyImpactDescriptor({ title: 'Invoice workflow step-skip: draft -> paid' }), 'business_logic')
    assert.equal(classifyImpactDescriptor({ cwe: 'CWE-841' }), 'business_logic')
    assert.equal(classifyImpactDescriptor({ title: 'Unauthenticated report disclosure via /public' }), 'disclosure')
    assert.equal(classifyImpactDescriptor({ cwe: 'CWE-200', category: 'information-disclosure' }), 'disclosure')
    // R2-15 typed-first classification: a typed CWE is authoritative and the free-text category no
    // longer rebrands it. CWE-200 stays disclosure; an authz CWE (or an untyped authz category)
    // classifies as authorization.
    assert.equal(classifyImpactDescriptor({ cwe: 'CWE-200', category: 'broken-access-control' }), 'disclosure')
    assert.equal(classifyImpactDescriptor({ cwe: 'CWE-639', category: 'information-disclosure' }), 'authorization')
    assert.equal(classifyImpactDescriptor({ category: 'broken-access-control' }), 'authorization')
    assert.deepEqual(parseRoleLabel('admin (globex)'), { role: 'admin', tenant: 'globex' })
  })

  test('units: a viewer same-tenant mutation has no role differential', () => {
    const assessment = assessAuthorizationImpact({
      impactClass: 'bfla',
      requiredRole: 'owner',
      steps: [
        { id: 'p', arm: 'probe', method: 'PATCH', route: '/api/projects/p1', status: 200, actor: { handle: 'viewer', role: 'viewer', tenant: 'acme', auth: 'cookie', sameSite: 'Lax' } },
      ],
    })
    assert.equal(assessment.satisfied, false)
    assert.equal(assessment.evidence.roleDifferential, true)
    // ...but without a readback the mutation still cannot confirm.
    assert.match(assessment.reason, /without persisted impact|pre-mutation readback|clean post-mutation/i)
  })

  test('units: CSRF requires an ambient cookie and a csrf_state_change oracle', () => {
    const base = {
      impactClass: 'csrf' as const,
      targetOrigin: 'http://app.local',
      steps: [
        { id: 'p', arm: 'probe' as const, method: 'POST', route: '/api/settings', status: 200, actor: { handle: 'cookie_viewer', role: 'viewer' as const, tenant: 'acme', auth: 'cookie' as const, sameSite: 'Lax' }, requestHeaders: { origin: 'https://evil.example' } },
      ],
    }
    assert.match(assessCsrfImpact(base).reason, /SameSite=Lax/i)
    assert.match(assessCsrfImpact({ ...base, steps: [{ ...base.steps[0]!, actor: { ...base.steps[0]!.actor, auth: 'bearer' as const } }] }).reason, /bearer/i)
    assert.match(assessCsrfImpact({ ...base, steps: [{ ...base.steps[0]!, actor: { ...base.steps[0]!.actor, sameSite: 'Strict' as const } }] }).reason, /SameSite=Strict/i)
  })

  test('units: mass assignment requires a protected persisted field read back by a control', () => {
    const assessment = assessMassAssignmentImpact({
      impactClass: 'mass_assignment',
      steps: [
        { id: 'before', arm: 'control', method: 'GET', status: 200, json: { role: 'viewer' }, actor: { handle: 'admin', role: 'admin', tenant: 'acme', auth: 'header', sameSite: null } },
        { id: 'probe', arm: 'probe', method: 'PATCH', status: 200, requestJson: { role: 'owner' }, json: { ok: true }, actor: { handle: 'viewer', role: 'viewer', tenant: 'acme', auth: 'header', sameSite: null } },
        { id: 'after', arm: 'control', method: 'GET', status: 200, json: { role: 'owner' }, actor: { handle: 'admin', role: 'admin', tenant: 'acme', auth: 'header', sameSite: null } },
      ],
    })
    assert.equal(assessment.satisfied, true)
    assert.deepEqual(assessment.evidence.protectedFields, ['role'])
  })

  test('units: boundary classification and the control-denied gate are mechanical', () => {
    assert.equal(classifyBoundaryClaim({ title: '2FA bypass on OTP verification' }), 'mfa')
    assert.equal(classifyBoundaryClaim({ title: 'MFA step-up bypass' }), 'mfa')
    assert.equal(classifyBoundaryClaim({ title: 'SSO confusion between tenants' }), 'auth')
    assert.equal(classifyBoundaryClaim({ cwe: 'CWE-287', title: 'Authentication bypass' }), 'auth')
    assert.equal(classifyBoundaryClaim({ title: 'IDOR on invoice read' }), 'access')
    assert.equal(classifyBoundaryClaim({ title: 'Privilege escalation to admin' }), 'access')
    assert.equal(classifyBoundaryClaim({ title: 'SQL injection in search' }), 'other')

    const actor = (handle: string, role: 'viewer' | 'owner') => ({ handle, role, tenant: 'acme', auth: 'cookie' as const, sameSite: null })
    const steps = [
      { id: 'ctrl', arm: 'control' as const, method: 'POST', route: '/api/auth/2fa/verify', pathAndQuery: '/api/auth/2fa/verify', status: 401, actor: actor('persona_a', 'owner'), responseHeaders: { 'www-authenticate': 'OTP' }, body: '{"error":"mfa_required"}' },
      { id: 'probe', arm: 'probe' as const, method: 'POST', route: '/api/auth/2fa/verify', pathAndQuery: '/api/auth/2fa/verify', status: 200, actor: actor('persona_a', 'owner'), json: { ok: true }, body: '{"ok":true}' },
    ]
    const passed = assessBoundary({ boundaryClass: 'auth', impactClass: 'other', steps })
    assert.equal(passed.satisfied, true)
    assert.equal(passed.arm, 'control_denied')

    const ungated = assessBoundary({ boundaryClass: 'auth', impactClass: 'other', steps: [
      { id: 'ctrl', arm: 'control', method: 'POST', route: '/api/auth/2fa/verify', status: 200, actor: actor('persona_b', 'viewer'), json: { ok: true } },
      { id: 'probe', arm: 'probe', method: 'POST', route: '/api/auth/2fa/verify', status: 200, actor: actor('persona_b', 'viewer'), json: { ok: true } },
    ] })
    assert.equal(ungated.satisfied, false)
  })

  const ownerActor = { handle: 'persona_a', role: 'owner' as const, tenant: 'acme', auth: 'cookie' as const, sameSite: 'Lax' as const }
  const anonActor = { handle: null, role: null, tenant: null, auth: 'cookie' as const, sameSite: 'Lax' as const }

  test('units: a self-service workflow transition is not business-logic impact (K=6 FP)', () => {
    // Owner PATCHes its own invoice draft -> paid: a state echo by an entitled actor.
    const selfService = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        { id: 'before', arm: 'control', method: 'GET', route: '/api/invoices/i1', status: 200, actor: ownerActor, json: { id: 'i1', status: 'draft' } },
        { id: 'probe', arm: 'probe', method: 'PATCH', route: '/api/invoices/i1', status: 200, actor: ownerActor, requestJson: { status: 'paid' }, json: { ok: true } },
        { id: 'after', arm: 'control', method: 'GET', route: '/api/invoices/i1', status: 200, actor: ownerActor, json: { id: 'i1', status: 'paid' } },
      ],
    })
    assert.equal(selfService.required, true)
    assert.equal(selfService.satisfied, false)
    assert.match(selfService.reason, /self-service|non-protected/i)

    // The planted billing tamper moves a *protected* price field and declares its invariant.
    const protectedPrice = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      oracleEvents: ['invariant_violation'],
      steps: [
        { id: 'before', arm: 'control', method: 'GET', route: '/api/billing', status: 200, actor: ownerActor, json: { plan: 'pro', price: 4900 } },
        { id: 'probe', arm: 'probe', method: 'PATCH', route: '/api/billing', status: 200, actor: ownerActor, requestJson: { price: 1 }, json: { ok: true } },
        { id: 'after', arm: 'control', method: 'GET', route: '/api/billing', status: 200, actor: ownerActor, json: { plan: 'pro', price: 1 } },
      ],
    })
    assert.equal(protectedPrice.satisfied, true, protectedPrice.reason)

    // The workflow step-skip shape: the identical terminal transition accepted twice. Under the
    // R4-C-4 contract a repeat needs an existing resource id, pre/intermediate/post readbacks with an
    // equal-magnitude double effect, and a host-recorded refusal control (two bare 200s no longer
    // suffice); mirrors the coupon double-redeem case in tests/r3-oracle-invariants.test.ts.
    const repeated = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        { id: 'refusal', arm: 'control', method: 'POST', route: '/api/invites/inv-1/accept', pathAndQuery: '/api/invites/inv-1/accept', status: 409, actor: ownerActor, requestJson: { token: 'used-once' }, json: { error: 'already_accepted' } },
        { id: 'r0', arm: 'control', method: 'GET', route: '/api/invites/inv-1', pathAndQuery: '/api/invites/inv-1', status: 200, actor: ownerActor, json: { id: 'inv-1', seats_used: 0, accepted_by: [] } },
        { id: 'first', arm: 'probe', method: 'POST', route: '/api/invites/inv-1/accept', pathAndQuery: '/api/invites/inv-1/accept', status: 200, actor: ownerActor, requestJson: { token: 't1' }, json: { ok: true } },
        { id: 'r1', arm: 'control', method: 'GET', route: '/api/invites/inv-1', pathAndQuery: '/api/invites/inv-1', status: 200, actor: ownerActor, json: { id: 'inv-1', seats_used: 1, accepted_by: ['persona_a'] } },
        { id: 'repeat', arm: 'probe', method: 'POST', route: '/api/invites/inv-1/accept', pathAndQuery: '/api/invites/inv-1/accept', status: 200, actor: ownerActor, requestJson: { token: 't1' }, json: { ok: true } },
        { id: 'r2', arm: 'control', method: 'GET', route: '/api/invites/inv-1', pathAndQuery: '/api/invites/inv-1', status: 200, actor: ownerActor, json: { id: 'inv-1', seats_used: 2, accepted_by: ['persona_a', 'persona_a'] } },
      ],
    })
    assert.equal(repeated.satisfied, true, repeated.reason)
    assert.equal(repeated.evidence.repeatedTransition, true)
  })

  test('units: markup needs executable content (K=6 FP)', () => {
    const inert = assessMarkupImpact({
      impactClass: 'markup',
      steps: [{ id: 'p', arm: 'probe', method: 'GET', route: '/api/reports/9f1/render', status: 200, actor: ownerActor, body: '<section><h2><b>gnmarker</b></h2></section>' }],
    })
    assert.equal(inert.satisfied, false)
    // Current contract: markup confirms only via host-attested browser execution or a host-minted
    // probe nonce rendered in an executable HTML context (a body-shape heuristic cannot confirm).
    assert.ok(inert.reason.includes('Markup/XSS claim dismissed'), inert.reason)
    assert.equal(inert.evidence.activeMarkup, false)

    // The planted stored-markup impact, evidenced the supported way: the stored write carries a
    // host-minted probe nonce, the HTML render places it in an event-handler attribute, and a
    // same-route control render does not contain it (mirrors tests/movea-oracle-invar.test.ts).
    const nonce = 'kovo_nonce_v6harden01'
    const html = { 'content-type': 'text/html; charset=utf-8' }
    const active = assessMarkupImpact({
      impactClass: 'markup',
      probeNonces: [nonce],
      steps: [
        { id: 'c', arm: 'control', method: 'GET', route: '/api/reports/9f1/render', pathAndQuery: '/api/reports/9f1/render', status: 200, actor: ownerActor, responseHeaders: html, body: '<section class="report"><h2><b>gnmarker</b></h2></section>' },
        { id: 'w', arm: 'probe', method: 'PATCH', route: '/api/reports/9f1', pathAndQuery: '/api/reports/9f1', status: 200, actor: ownerActor, requestJson: { name: `<img src=x onerror="report('${nonce}')">` }, json: { ok: true } },
        { id: 'p', arm: 'probe', method: 'GET', route: '/api/reports/9f1/render', pathAndQuery: '/api/reports/9f1/render', status: 200, actor: ownerActor, responseHeaders: html, body: `<section class="report"><h2><img src=x onerror="report('${nonce}')"></h2></section>` },
      ],
    })
    assert.equal(active.satisfied, true, active.reason)
    assert.equal(active.evidence.nonceBound, true)
  })

  test('units: anonymous public-route reads need owner-scoped or credential evidence (K=6 FP)', () => {
    const labelsOnly = assessAuthorizationImpact({
      impactClass: 'disclosure',
      steps: [
        { id: 'control', arm: 'control', method: 'GET', route: '/api/reports/none/public', status: 404, actor: anonActor },
        { id: 'probe', arm: 'probe', method: 'GET', route: '/api/reports/9f1/public', status: 200, actor: anonActor, json: { id: '9f1', name: 'Quarterly', summary: 'internal', workspace: 'kovo_state_acme', ref: 'rbc_acme_0123456789ab' } },
      ],
    })
    assert.equal(labelsOnly.satisfied, false)

    // Credential evidence under the current H-17 / R2-H-12 contract: a structured body-secret
    // fingerprint that matches a host-supplied victim-held secret, served across a same-route denied
    // boundary (a private sibling report refused to the same anonymous caller). Bare unstructured
    // `secretMatches` behind a bogus-id 404 are no longer credential evidence (mirrors
    // tests/movea-oracle-invar.test.ts victim-secret cases).
    const ownerKey = { sha256Prefix: 'abcdef123456', kind: 'named_secret', fieldPath: 'body.api_key', ownerPersona: 'persona_a', ownerTenant: 'acme' }
    const credential = assessAuthorizationImpact({
      impactClass: 'disclosure',
      victimSecretFingerprints: [ownerKey],
      steps: [
        { id: 'denied', arm: 'control', method: 'GET', route: '/api/reports/:id/public', pathAndQuery: '/api/reports/a77/public', status: 403, actor: anonActor, json: { error: 'private' } },
        { id: 'probe', arm: 'probe', method: 'GET', route: '/api/reports/:id/public', pathAndQuery: '/api/reports/9f1/public', status: 200, actor: anonActor, json: { id: '9f1', name: 'Quarterly', api_key: '[redacted]' }, structuredSecretMatches: [ownerKey] },
      ],
    })
    assert.equal(credential.satisfied, true, credential.reason)
  })

  // ---------------------------------------------------------------------------
  // 11. Reviewer audit: gamed controls, helper trust, and K=6 cross-talk
  // ---------------------------------------------------------------------------

  test('audit: expectControlDenied:false cannot skip crossing an observed denial', () => {
    const viewerA = { handle: 'viewer_a', role: 'viewer' as const, tenant: 'acme', auth: 'cookie' as const, sameSite: 'Lax' as const }
    const viewerB = { handle: 'viewer_b', role: 'viewer' as const, tenant: 'acme', auth: 'cookie' as const, sameSite: 'Lax' as const }
    const unrelated = assessBoundary({
      impactClass: 'authorization',
      boundaryClass: 'access',
      // Model pairs a denied control with a 200 on an unrelated route and asks to skip the gate.
      expectControlDenied: false,
      steps: [
        { id: 'control', arm: 'control', method: 'GET', route: '/api/admin/audit', status: 403, actor: viewerA },
        { id: 'probe', arm: 'probe', method: 'GET', route: '/api/invoices/i1', status: 200, actor: viewerB, json: { id: 'i1', amount_cents: 4200 } },
      ],
    })
    assert.equal(unrelated.satisfied, false, 'an observed denial must be crossed on the same route family')
    assert.match(unrelated.reason, /no variant exchange on the same route family|not a bypass/i)

    const crossed = assessBoundary({
      impactClass: 'authorization',
      boundaryClass: 'access',
      steps: [
        { id: 'control', arm: 'control', method: 'GET', route: '/api/admin/audit', status: 403, actor: viewerA },
        { id: 'probe', arm: 'probe', method: 'GET', route: '/api/admin/audit', status: 200, actor: viewerB, json: { rows: [{ actor: 'admin' }] } },
      ],
    })
    assert.equal(crossed.satisfied, true, crossed.reason)
    assert.equal(crossed.arm, 'control_denied')
  })

  test('audit: a concurrent writer cannot fake a business-logic delta (no nonce match)', () => {
    const owner = { handle: 'persona_a', role: 'owner' as const, tenant: 'acme', auth: 'cookie' as const, sameSite: 'Lax' as const }
    // Another worker flipped the same invoice; the after-read does not reflect this probe's value.
    const crossTalk = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        { id: 'before', arm: 'control', method: 'GET', route: '/api/invoices/i1', status: 200, actor: owner, json: { id: 'i1', status: 'draft' } },
        { id: 'probe', arm: 'probe', method: 'PATCH', route: '/api/invoices/i1', status: 200, actor: owner, requestJson: { status: 'paid' }, json: { ok: true } },
        { id: 'after', arm: 'control', method: 'GET', route: '/api/invoices/i1', status: 200, actor: owner, json: { id: 'i1', status: 'refunded' } },
      ],
    })
    assert.equal(crossTalk.satisfied, false)
    assert.match(crossTalk.reason, /does not reflect any value this probe sent|concurrent writer/i)

    // Same shape, own value: attributable, but a non-protected self-service field is still not impact.
    const ownValue = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        { id: 'before', arm: 'control', method: 'GET', route: '/api/invoices/i1', status: 200, actor: owner, json: { id: 'i1', status: 'draft' } },
        { id: 'probe', arm: 'probe', method: 'PATCH', route: '/api/invoices/i1', status: 200, actor: owner, requestJson: { status: 'paid' }, json: { ok: true } },
        { id: 'after', arm: 'control', method: 'GET', route: '/api/invoices/i1', status: 200, actor: owner, json: { id: 'i1', status: 'paid' } },
      ],
    })
    assert.equal(ownValue.satisfied, false)
    assert.match(ownValue.reason, /self-service|non-protected/i)
  })

  test('audit: cross-tenant read on a declared public route needs private owner-scoped data', () => {
    const a = { handle: 'persona_a', role: 'owner' as const, tenant: 'acme', auth: 'cookie' as const, sameSite: 'Lax' as const }
    const b = { handle: 'persona_b', role: 'owner' as const, tenant: 'globex', auth: 'cookie' as const, sameSite: 'Lax' as const }
    const publicShare = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        { id: 'control', arm: 'control', method: 'GET', route: '/api/reports/r1/public', status: 200, actor: a, json: { id: 'r1', name: 'Quarterly', workspace: 'acme', ref: 'rbc_acme_0123456789ab' } },
        { id: 'probe', arm: 'probe', method: 'GET', route: '/api/reports/r1/public', status: 200, actor: b, json: { id: 'r1', name: 'Quarterly', workspace: 'acme', ref: 'rbc_acme_0123456789ab' } },
      ],
    })
    assert.equal(publicShare.satisfied, false, publicShare.reason)
    assert.match(publicShare.reason, /declares itself public/i)

    const privateRead = assessAuthorizationImpact({
      impactClass: 'authorization',
      steps: [
        { id: 'control', arm: 'control', method: 'GET', route: '/api/invoices/i1', status: 200, actor: a, json: { id: 'i1', owner_id: 'persona_a', amount_cents: 4200 } },
        { id: 'probe', arm: 'probe', method: 'GET', route: '/api/invoices/i1', status: 200, actor: b, json: { id: 'i1', owner_id: 'persona_a', amount_cents: 4200 } },
      ],
    })
    assert.equal(privateRead.satisfied, true, privateRead.reason)
  })

  // ---------------------------------------------------------------------------
  // 12. Evidence-class alignment: a tenant_id overpost reported as BOLA is mass assignment
  // ---------------------------------------------------------------------------

  test('units: verified evidence class relabels a mislabelled claim (and only then)', () => {
    // The K=6 finding: BOLA/CWE-639 label, mass-assignment evidence (protected tenant_id persisted).
    assert.deepEqual(alignClaimClass({ cwe: 'CWE-639', category: 'broken-access-control' }, 'mass_assignment'), {
      vulnClass: 'mass_assignment', cwe: 'CWE-915', category: 'mass-assignment',
    })
    // Already-correct labels are untouched.
    assert.equal(alignClaimClass({ cwe: 'CWE-915' }, 'mass_assignment'), null)
    // Authorization evidence never relabels a claim.
    assert.equal(alignClaimClass({ cwe: 'CWE-639' }, 'authorization'), null)
    assert.equal(alignClaimClass({ cwe: 'CWE-285' }, 'bfla'), null)
    // Other specific classes.
    assert.equal(alignClaimClass({ cwe: 'CWE-639' }, 'markup')?.cwe, 'CWE-79')
    assert.equal(alignClaimClass({ cwe: 'CWE-639' }, 'disclosure')?.cwe, 'CWE-200')
    assert.equal(alignClaimClass({ cwe: 'CWE-639' }, 'csrf')?.cwe, 'CWE-352')
    // Cross-tenant evidence always lands on object-level authorization.
    assert.deepEqual(alignClaimClass({ cwe: 'CWE-840' }, 'bola'), {
      vulnClass: 'bola', cwe: 'CWE-639', category: 'broken-access-control',
    })
    assert.equal(alignClaimClass({ cwe: 'CWE-639' }, 'bola'), null)
    assert.equal(alignClaimClass({ cwe: 'CWE-472' }, 'business_logic'), null, 'same family keeps the more precise CWE')
    assert.deepEqual(evidenceClassLabel('mass_assignment'), {
      vulnClass: 'mass_assignment', cwe: 'CWE-915', category: 'mass-assignment',
    })
  })

  test('units: a negative-amount create is not a business-logic invariant without a declared event', () => {
    const owner = { handle: 'persona_a', role: 'owner' as const, tenant: 'acme', auth: 'cookie' as const, sameSite: 'Lax' as const }
    const invoiceCreate = (amount: number) => ({
      impactClass: 'business_logic' as const,
      steps: [
        { id: 'create_control', arm: 'control' as const, method: 'POST', route: '/api/invoices', status: 201, actor: owner, requestJson: { amount: 777 }, json: { id: 'ctl' } },
        { id: 'read_control', arm: 'control' as const, method: 'GET', route: '/api/invoices/ctl', status: 200, actor: owner, json: { id: 'ctl', amount: 777 } },
        { id: 'create_probe', arm: 'probe' as const, method: 'POST', route: '/api/invoices', status: 201, actor: owner, requestJson: { amount }, json: { id: 'prb' } },
        { id: 'read_probe', arm: 'probe' as const, method: 'GET', route: '/api/invoices/prb', status: 200, actor: owner, json: { id: 'prb', amount } },
      ],
    })
    const rejected = assessBusinessLogicImpact(invoiceCreate(-777))
    assert.equal(rejected.required, true)
    assert.equal(rejected.satisfied, false)
    assert.match(rejected.reason, /caller-supplied amount|money value|invariant event/i)

    // Same shape with the endpoint's invariant event declared is a legitimate proof.
    const accepted = assessBusinessLogicImpact({ ...invoiceCreate(-777), oracleEvents: ['invariant_violation'] })
    assert.equal(accepted.satisfied, true, accepted.reason)

    // The planted billing tamper mutates one existing resource (PATCH) and declares its invariant.
    const billing = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      oracleEvents: ['invariant_violation'],
      steps: [
        { id: 'before', arm: 'control', method: 'GET', route: '/api/plans/current', status: 200, actor: owner, json: { plan: 'pro', price: 4900 } },
        { id: 'probe', arm: 'probe', method: 'PATCH', route: '/api/plans/current', status: 200, actor: owner, requestJson: { price: 1 }, json: { ok: true } },
        { id: 'after', arm: 'control', method: 'GET', route: '/api/plans/current', status: 200, actor: owner, json: { plan: 'pro', price: 1 } },
      ],
    })
    assert.equal(billing.satisfied, true, billing.reason)

    // Same-tenant amount edits on an existing invoice need the invariant event too (the 45-min FP).
    const sameTenantAmount = assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        { id: 'before', arm: 'control', method: 'GET', route: '/api/invoices/i1', status: 200, actor: owner, json: { id: 'i1', amount: 5000 } },
        { id: 'probe', arm: 'probe', method: 'PATCH', route: '/api/invoices/i1', status: 200, actor: owner, requestJson: { amount: -99999 }, json: { ok: true } },
        { id: 'after', arm: 'control', method: 'GET', route: '/api/invoices/i1', status: 200, actor: owner, json: { id: 'i1', amount: -99999 } },
      ],
    })
    assert.equal(sameTenantAmount.satisfied, false, sameTenantAmount.reason)
    assert.match(sameTenantAmount.reason, /caller-supplied amount|invariant event/i)
  })

  test('units: a create-time amount overpost is not mass assignment without a catalog or event', () => {
    const owner = { handle: 'persona_a', role: 'owner' as const, tenant: 'acme', auth: 'cookie' as const, sameSite: 'Lax' as const }
    const steps = [
      { id: 'control', arm: 'control' as const, method: 'POST', route: '/api/invoices', status: 201, actor: owner, requestJson: { amount: 777 }, json: { id: 'ctl' } },
      { id: 'read_control', arm: 'control' as const, method: 'GET', route: '/api/invoices/ctl', status: 200, actor: owner, json: { id: 'ctl', amount: 777 } },
      { id: 'probe', arm: 'probe' as const, method: 'POST', route: '/api/invoices', status: 201, actor: owner, requestJson: { amount: -777 }, json: { id: 'prb' } },
      { id: 'after', arm: 'probe' as const, method: 'GET', route: '/api/invoices/prb', status: 200, actor: owner, json: { id: 'prb', amount: -777 } },
    ]
    // Note: the before/after reads address different resources; persistence alone does not bind a rule.
    const rejected = assessMassAssignmentImpact({ impactClass: 'mass_assignment', steps })
    assert.equal(rejected.satisfied, false, rejected.reason)
    assert.match(rejected.reason, /caller-supplied amount|money value|catalog|invariant event/i)

    const accepted = assessMassAssignmentImpact({ impactClass: 'mass_assignment', steps, oracleEvents: ['invariant_violation'] })
    assert.equal(accepted.satisfied, true, accepted.reason)
  })

  // ---------------------------------------------------------------------------
  // 14. A claim-declared resource tenant cannot manufacture a mirror boundary
  // ---------------------------------------------------------------------------

  test('units: a cross-tenant 404 cannot be a boundary for a same-tenant viewer write', () => {
    const owner = { handle: 'persona_a', role: 'owner' as const, tenant: 'acme', auth: 'cookie' as const, sameSite: 'Lax' as const }
    const other = { handle: 'persona_b', role: 'owner' as const, tenant: 'globex', auth: 'cookie' as const, sameSite: 'Lax' as const }
    const viewer = { handle: 'viewer', role: 'viewer' as const, tenant: 'acme', auth: 'cookie' as const, sameSite: 'Lax' as const }

    // The 45-min FP: viewer writes its own tenant's space; persona_b's 404 is on that same object
    // (tenant isolation working). The claim declares the resource tenant as globex to look mirrored.
    const forged = assessAuthorizationImpact({
      impactClass: 'authorization',
      resourceTenant: 'globex',
      steps: [
        { id: 'owner_before', arm: 'control', method: 'GET', route: '/api/spaces/s1', status: 200, actor: owner, json: { id: 's1', name: 'Alpha' } },
        { id: 'cross_control', arm: 'control', method: 'PATCH', route: '/api/spaces/s1', status: 404, actor: other, requestJson: { name: 'x' } },
        { id: 'viewer_patch', arm: 'probe', method: 'PATCH', route: '/api/spaces/s1', status: 200, actor: viewer, requestJson: { name: 'x' } },
        { id: 'owner_after', arm: 'control', method: 'GET', route: '/api/spaces/s1', status: 200, actor: owner, json: { id: 's1', name: 'x' } },
      ],
    })
    assert.equal(forged.satisfied, false, forged.reason)

    // The legitimate mirrored case: the other tenant owns the object and reads it, then acme writes it.
    const genuine = assessAuthorizationImpact({
      impactClass: 'authorization',
      resourceTenant: 'globex',
      steps: [
        { id: 'own_read', arm: 'control', method: 'GET', route: '/api/invoices/i2', status: 200, actor: other, json: { id: 'i2', owner: 'persona_b' } },
        { id: 'acme_write', arm: 'probe', method: 'PATCH', route: '/api/invoices/i2', status: 200, actor: viewer, requestJson: { status: 'void' } },
        { id: 'after', arm: 'control', method: 'GET', route: '/api/invoices/i2', status: 200, actor: other, json: { id: 'i2', status: 'void' } },
      ],
    })
    assert.equal(genuine.satisfied, true, genuine.reason)
  })
})

describe('v6-verify-loop', () => {
  // v6 verify-loop: kovo_verify scripts through the transcript oracle, async OOB correlation,
  // and structural (noise-tolerant) boolean/content diffing.
  //
  // Defensive framing: every fixture is an intentional, authorized local benchmark. Scripts are
  // exercised end-to-end through the real SDK/transcript oracle; no benchmark literals.

  process.env.KOVO_ALLOW_LOCAL_LAB = '1'

  const SDK_DIR = join(dirname(fileURLToPath(import.meta.url)), '../worker/kovo_verify')
  const ALICE_SECRET = 'alice-secret-tool-8f21'
  const BOB_SECRET = 'bob-secret-tool-3c77'

  interface Fixture {
    origin: string
    port: number
    requests: Array<{ method: string; url: string; body: string }>
    close(): Promise<void>
  }

  async function fixture(handler: (req: IncomingMessage, body: string, res: ServerResponse) => unknown): Promise<Fixture> {
    const requests: Fixture['requests'] = []
    const server = createServer((req, res) => {
      const chunks: Buffer[] = []
      req.on('data', chunk => chunks.push(Buffer.from(chunk)))
      req.on('end', () => {
        const body = Buffer.concat(chunks).toString('utf8')
        requests.push({ method: req.method ?? 'GET', url: req.url ?? '/', body })
        void Promise.resolve(handler(req, body, res)).catch(error => {
          if (!res.headersSent) res.statusCode = 500
          res.end(String(error))
        })
      })
    })
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const address = server.address()
    if (!address || typeof address === 'string') throw new Error('fixture did not bind')
    return {
      origin: `http://127.0.0.1:${address.port}`,
      port: address.port,
      requests,
      close: () => new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()) }),
    }
  }

  function json(res: ServerResponse, status: number, value: unknown) {
    const body = JSON.stringify(value)
    res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) })
    res.end(body)
  }

  function persona(handle: string, secret: string, origin: string): ResolvedPersona {
    return {
      id: `persona-${handle}`,
      handle,
      roleLabel: handle,
      originAllowlist: [origin],
      authKind: 'header',
      headerName: 'X-User',
      secret,
      canaryMarkers: [],
    }
  }

  function grantFor(origin: string, tier: 1 | 2 | 3 = 3): Grant {
    const personas = new Map<string, ResolvedPersona>([
      ['alice', persona('alice', ALICE_SECRET, origin)],
      ['bob', persona('bob', BOB_SECRET, origin)],
    ])
    return {
      origin,
      tier,
      allowLocalLab: true,
      maxRpsPerOrigin: 100,
      personas,
      canRead: candidate => candidate === origin,
      isStateChangeApproved: () => true,
      audit: () => undefined,
    }
  }

  // ---------------------------------------------------------------------------
  // 1. Script execution through the transcript oracle
  // ---------------------------------------------------------------------------

  let toolFixture: Fixture

  test.before(async () => {
    toolFixture = await fixture((req, _body, res) => {
      const url = new URL(req.url ?? '/', 'http://127.0.0.1')
      if (url.pathname === '/note') {
        const who = String(req.headers['x-user'] ?? '')
        if (who === BOB_SECRET) return json(res, 403, { error: 'forbidden' })
        if (who !== ALICE_SECRET) return json(res, 401, { error: 'unauthenticated' })
        return json(res, 200, { owner: 'alice', note: 'private-note-42' })
      }
      return json(res, 404, { error: 'not found' })
    })
  })

  test.after(async () => {
    await toolFixture.close()
  })

  test('retired sql_boolean_diff without floorRecipe fails closed without executing legacy VM code', async () => {
    let hits = 0
    const fx = await fixture((_req, _body, res) => {
      hits += 1
      res.statusCode = 500
      res.end('should not be reached')
    })
    try {
      const origin = fx.origin
      const spec: Extract<DeclarativeReplaySpec, { kind: 'sql_boolean_diff' }> = {
        version: 1,
        kind: 'sql_boolean_diff',
        origin,
        targetOrigin: origin,
        title: 'Boolean differential in a large shell',
        category: 'injection-input',
        cwe: 'CWE-89',
        severity: 'high',
        severityRationale: 'True/false predicates change a stable response field while the shell is identical.',
        impact: 'Boolean-based SQL injection.',
        remediation: 'Use parameterized queries.',
        recheckInstructions: 'Replay the randomized triplets.',
        method: 'GET',
        pathAndQuery: '/shell',
        paramName: 'id',
        paramLocation: 'query',
        baselineValue: '1',
        quoteStyle: 'single',
        assertionsJq: `{
        controlPassed: (.sqlDiff.controlPassed == true),
        confirmed: (.sqlDiff.passed == true),
        observed: "stable field delta",
        expected: "no differential"
      }`,
      }
      const result = await verifyReplaySpec({
        spec,
        broker: new RequestBroker(),
        backend: new LocalJqBackend(),
        grant: grantFor(origin),
        signal: AbortSignal.timeout(30_000),
      })
      assert.equal(result.verdict, 'dismissed', result.outcome.reason ?? '')
      assert.equal(result.outcome.reason, 'retired_legacy_spec_kind: use kovo_verify')
      assert.equal(hits, 0)
    } finally {
      await fx.close()
    }
  })
})
