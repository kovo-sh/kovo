/**
 * The three universal persona auth adapters end to end through `PersonaAuthManager.authenticatePersona`, each against
 * a 127.0.0.1 loopback app (no browser binary):
 *   - `browser_session`: a French ("Se connecter") login page driven by structural affordances; the minted cookie's
 *     provenance traces back to the login POST and the custody manifest enforces that minter (SE-42-08 telemetry).
 *   - `json`: headless JSON API login.
 *   - `imported`: imported Cookie-header / JWT custody with JWT `exp`-scheduled refresh that fails closed on expiry.
 * Plus the deterministic migration of persisted legacy adapter ids onto the three universal adapters.
 */
import { asAuthBrowserDriver, inFormField } from './helpers/auth-browser-driver-fake.ts'
import type {
  AuthBrowserDriver,
  AuthBrowserPage,
} from '../src/server/boundary/auth/auth-browser-driver.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { TestContext } from 'node:test'
import {
  canonicalPersonaLoginAdapter,
  personaLoginAdapters,
  personaLoginConfigSchema,
} from '../src/domain.ts'
import type { PersonaLoginConfig } from '../src/domain.ts'
import { traceCredentialProvenance } from '../src/server/boundary/auth/credential-provenance.ts'
import type { CapturedExchange } from '../src/server/boundary/auth/credential-provenance.ts'
import { LOGIN_AFFORDANCES } from '../src/server/boundary/auth/login-affordances.ts'
import {
  captureCustodyManifest,
  admittedRefreshTuples,
  isRefreshRequestAllowed,
} from '../src/server/boundary/auth/observed-custody-manifest.ts'
import { PersonaAuthError, PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { createProjectPersona, updateProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'
import { settledWaitFor } from './helpers/settled-locator-wait.ts'
import { fakeRoleButtons } from './helpers/fake-sign-in-page.ts'
import { SignInFailed, succeeded } from './helpers/sign-in-result.ts'

const b64url = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
const jwt = (claims: Record<string, unknown>) =>
  `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url({ sub: 'user-a', ...claims })}.c2lnbmF0dXJlLXNpZ25hdHVyZQ`
const nowSec = () => Math.floor(Date.now() / 1000)

async function loopback(
  t: TestContext,
  handler: (req: IncomingMessage, body: string, res: ServerResponse) => void,
) {
  const server = createServer((req, res) => {
    let body = ''
    req.on('data', chunk => (body += chunk))
    req.on('end', () => handler(req, body, res))
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => server.close())
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

function project(t: TestContext, origin: string) {
  const priorLocalLab = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  t.after(() => {
    if (priorLocalLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = priorLocalLab
  })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-universal-auth-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Universal auth',
    seeds: [origin],
    environment: 'local-lab',
  })
  const persona = (loginConfig: PersonaLoginConfig, secret: string) =>
    createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle: `p${randomUUID().slice(0, 8)}`,
      roleLabel: 'User A',
      originAllowlist: [origin],
      authKind: 'login',
      loginConfig,
      secret,
      canaryMarkers: [],
    }).id
  return { storage, projectId, persona }
}

test('there are exactly three universal adapters; persisted legacy ids map deterministically', () => {
  assert.deepEqual([...personaLoginAdapters].sort(), ['browser_session', 'imported', 'json'])
  const legacy: Record<string, string> = {
    auto: 'browser_session',
    form: 'browser_session',
    oidc: 'browser_session',
    clerk: 'browser_session',
    supabase: 'browser_session',
    clerk_client: 'imported',
    json: 'json',
    browser_session: 'browser_session',
    imported: 'imported',
  }
  for (const [raw, universal] of Object.entries(legacy)) {
    assert.equal(canonicalPersonaLoginAdapter(raw), universal, raw)
    if (raw !== 'clerk_client' && raw !== 'imported') {
      assert.equal(
        personaLoginConfigSchema.parse({ adapter: raw, email: 'a@b.test' }).adapter,
        universal,
      )
    }
  }
  assert.equal(canonicalPersonaLoginAdapter(undefined), 'browser_session')
  assert.equal(canonicalPersonaLoginAdapter('saml-magic'), null)
  assert.equal(canonicalPersonaLoginAdapter('__proto__'), null)
  assert.equal(
    personaLoginConfigSchema.safeParse({ adapter: 'saml-magic', email: 'a@b.test' }).success,
    false,
  )
})

interface El {
  tag: string
  attrs: Record<string, string>
  inForm: boolean
}

/** Structural matcher for the affordance catalog grammar `[form ]tag[attr(=|~=|*=)"v"( i)?]*[:not([type])]`. */
function matches(el: El, selector: string): boolean {
  const m = /^(form\s+)?([a-z]+)((?:\[[^\]]+\])*)(:not\(\[type\]\))?$/.exec(selector.trim())
  if (!m || (m[1] && !el.inForm) || el.tag !== m[2] || (m[4] && 'type' in el.attrs)) return false
  for (const [, name, op, value, flag] of m[3]!.matchAll(
    /\[([a-z-]+)(=|~=|\*=)"([^"]*)"(\s+i)?\]/g,
  )) {
    const actual = el.attrs[name!]
    if (actual === undefined) return false
    const [a, v] = flag ? [actual.toLowerCase(), value!.toLowerCase()] : [actual, value!]
    if (
      (op === '=' && a !== v) ||
      (op === '~=' && !a.split(/\s+/).includes(v)) ||
      (op === '*=' && !a.includes(v))
    )
      return false
  }
  return true
}

test('browser_session: French login page logs in structurally; cookie provenance + custody manifest enforced', async t => {
  const exchanges: CapturedExchange[] = []
  const origin = await loopback(t, (req, body, res) => {
    const url = `http://${req.headers.host}${req.url}`
    const requestHeaders = Object.fromEntries(
      Object.entries(req.headers).map(([k, v]) => [k, String(v)]),
    )
    if (req.method === 'POST' && req.url === '/connexion') {
      const form = new URLSearchParams(body)
      const ok =
        form.get('identifiant') === 'alice@exemple.test' &&
        form.get('mot_de_passe') === 'cheval-correct'
      const headers: Record<string, string> = ok
        ? { 'set-cookie': 'sid=sess_9fK2mQ7xL4vN8rT3wZ6p; HttpOnly' }
        : {}
      exchanges.push({
        requestBody: { kind: 'empty' },
        method: 'POST',
        url,
        requestHeaders,
        status: ok ? 200 : 401,
        responseHeaders: headers,
      })
      res.writeHead(ok ? 200 : 401, headers)
      return res.end()
    }
    exchanges.push({
      requestBody: { kind: 'empty' },
      method: req.method ?? 'GET',
      url,
      requestHeaders,
      status: 200,
      responseHeaders: {},
    })
    res.end('tableau de bord')
  })
  // A French page: no English text anywhere; the submit control is an untyped <form> button ("Se connecter").
  const elements: El[] = [
    { tag: 'input', attrs: { autocomplete: 'username', name: 'identifiant' }, inForm: true },
    { tag: 'input', attrs: { type: 'password', name: 'mot_de_passe' }, inForm: true },
    { tag: 'button', attrs: {}, inForm: true },
  ]
  const fields: Record<string, string> = {}
  let sid: string | null = null
  let currentUrl = ''
  const submit = async () => {
    const res = await fetch(`${origin}/connexion`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams(fields).toString(),
    })
    sid = res.headers.get('set-cookie')?.split(';')[0]?.split('=')[1] ?? null
    if (sid) currentUrl = `${origin}/tableau`
  }
  const page: AuthBrowserPage = {
    async goto(url) {
      currentUrl = url
    },
    async waitForTimeout() {},
    async waitForLoadState() {},
    url: () => currentUrl,
    locator(selectorList) {
      const hit =
        sid === null
          ? elements.find(el => selectorList.split(',').some(sel => matches(el, sel)))
          : undefined
      const locator = {
        count: async () => (hit ? 1 : 0),
        waitFor: settledWaitFor(async () => (hit ? 1 : 0)),
        first: () => locator,
        and: () => locator,
        filter: () => locator,
        isVisible: async () => Boolean(hit),
        ...inFormField,
        async fill(value: string) {
          if (hit?.attrs.name) fields[hit.attrs.name] = value
        },
        click: submit,
        press: submit,
      }
      return locator
    },
    getByRole: fakeRoleButtons,
    frames: () => [],
    evaluate: async <T>() => ({ captcha: false }) as T,
    async close() {},
  }
  const browser = asAuthBrowserDriver({
    async newContext() {
      return {
        async route() {},
        async addInitScript() {},
        async routeWebSocket() {},
        newPage: async () => page,
        storageState: async () => ({ cookies: [], origins: [] }),
        cookies: async () =>
          sid ? [{ name: 'sid', value: sid, domain: '127.0.0.1', path: '/' }] : [],
        async close() {},
      }
    },
    async close() {},
  })
  const { storage, projectId, persona } = project(t, origin)
  // A persisted legacy `form` row (pre-universal) dispatches to the universal browser login.
  const personaId = persona(
    { adapter: 'form' as never, email: 'alice@exemple.test', loginUrl: `${origin}/connexion` },
    'cheval-correct',
  )
  const manager = new PersonaAuthManager({
    launchBrowser: async () => browser,
    resolveHost: async () => ['127.0.0.1'],
  })
  const result = succeeded(
    await manager.authenticatePersona(storage, projectId, personaId, undefined, undefined, {
      persist: false,
    }),
  )
  assert.equal(result.adapterUsed, 'browser_session')
  assert.equal(result.headerType, 'cookie')
  assert.ok(result.session?.value.includes('sess_9fK2mQ7xL4vN8rT3wZ6p'))

  // The app then sends the minted cookie; provenance links it back to the exact login POST.
  await fetch(`${origin}/tableau`, { headers: { cookie: result.session!.value } })
  const trace = traceCredentialProvenance(exchanges)
  const link = trace.links.find(
    entry => entry.sink.kind === 'cookie' && entry.sink.cookieName === 'sid',
  )
  assert.ok(link, 'the session cookie traces to its minter')
  assert.deepEqual(
    [link.minter.method, link.minter.path, link.source],
    ['POST', '/connexion', { kind: 'set_cookie', cookieName: 'sid' }],
  )

  // SE-42-08: the manifest admits exactly that minter, and the decisions are counted through the manager.
  const manifest = captureCustodyManifest({ exchanges })
  const before = manager.custodyTelemetry()
  assert.equal(
    isRefreshRequestAllowed(admittedRefreshTuples(manifest, undefined), {
      method: 'POST',
      url: new URL(`${origin}/connexion`),
    }),
    true,
  )
  assert.equal(
    isRefreshRequestAllowed(admittedRefreshTuples(manifest, undefined), {
      method: 'POST',
      url: new URL(`${origin}/compte/supprimer`),
    }),
    false,
  )
  const after = manager.custodyTelemetry()
  assert.equal(after.custodyManifestEnforced - before.custodyManifestEnforced, 2)
  assert.equal(after.custodyManifestDenied - before.custodyManifestDenied, 1)
  assert.ok(after.custodyManifestEnforced > 0)
  assert.ok(after.expRefreshScheduled >= 0)
})

test('json: headless JSON API login against a loopback app', async t => {
  const token = jwt({ iat: nowSec(), exp: nowSec() + 900 })
  const origin = await loopback(t, (req, body, res) => {
    // Token replay probe: only the minted bearer reaches the authenticated view.
    if (req.method === 'GET' && req.headers.authorization === `Bearer ${token}`) {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ me: 'bob' }))
      return
    }
    const parsed = JSON.parse(body || '{}') as { email?: string; password?: string }
    const ok =
      req.url === '/api/session' &&
      parsed.email === 'bob@corp.test' &&
      parsed.password === 'pw-json-loopback'
    res.writeHead(ok ? 200 : 401, { 'content-type': 'application/json' })
    res.end(JSON.stringify(ok ? { data: { accessToken: token } } : { error: 'nope' }))
  })
  const { storage, projectId, persona } = project(t, origin)
  const personaId = persona(
    { adapter: 'json', email: 'bob@corp.test', loginUrl: `${origin}/api/session` },
    'pw-json-loopback',
  )
  const manager = new PersonaAuthManager()
  const result = succeeded(
    await manager.authenticatePersona(storage, projectId, personaId, undefined, undefined, {
      persist: false,
    }),
  )
  assert.equal(result.adapterUsed, 'json')
  assert.equal(result.headerType, 'bearer')
  assert.equal(result.session?.value, token)
})

test('imported: cookie/JWT custody, exp-scheduled refresh follows a re-import, expiry fails closed', async t => {
  const origin = await loopback(t, (_req, _body, res) => res.end())
  const { storage, projectId, persona } = project(t, origin)
  const manager = new PersonaAuthManager()

  const cookieId = persona({ adapter: 'imported' }, 'Cookie: sid=imp_7Gk2Lq9Xz4Vb8Nm3; theme=dark')
  const cookie = succeeded(
    await manager.authenticatePersona(storage, projectId, cookieId, undefined, undefined, {
      persist: false,
    }),
  )
  assert.equal(cookie.adapterUsed, 'imported')
  assert.equal(cookie.headerType, 'cookie')
  assert.equal(cookie.session?.value, 'sid=imp_7Gk2Lq9Xz4Vb8Nm3; theme=dark')
  assert.equal(cookie.refreshIntervalSec, undefined, 'no JWT exp -> no refresh loop')

  const before = manager.custodyTelemetry()
  const live = jwt({ iat: nowSec() - 60, exp: nowSec() + 3540 })
  const bearerId = persona({ adapter: 'imported' }, `Bearer ${live}`)
  const bearer = succeeded(
    await manager.authenticatePersona(storage, projectId, bearerId, undefined, undefined, {
      persist: false,
    }),
  )
  assert.equal(bearer.headerType, 'bearer')
  assert.equal(bearer.session?.value, live)
  assert.equal(bearer.expiresAt, (nowSec() + 3540) * 1000)
  // 75% of the 3600 s lifetime, minus the 60 s already elapsed.
  assert.ok(
    bearer.refreshIntervalSec! >= 2_639 && bearer.refreshIntervalSec! <= 2_641,
    String(bearer.refreshIntervalSec),
  )
  assert.ok(manager.custodyTelemetry().expRefreshScheduled > before.expRefreshScheduled)
  succeeded(await bearer.refresh!())
  // An operator re-import writes a new credential file (the old one is deleted); the next refresh reads it.
  updateProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    personaId: bearerId,
    roleLabel: 'User A',
    originAllowlist: [origin],
    authKind: 'login',
    loginConfig: { adapter: 'imported' },
    secret: jwt({ iat: nowSec() - 7200, exp: nowSec() - 3600 }),
  })
  await assert.rejects(
    bearer.refresh!().then(succeeded),
    (err: unknown) =>
      err instanceof PersonaAuthError && err.code === 'AUTH_FAILED' && /expired/.test(err.message),
  )

  // A persisted legacy `clerk_client` row maps onto `imported`; a bare opaque value is not an importable credential.
  const legacyId = persona({ adapter: 'clerk_client' as never }, 'rawopaquevalue_0123456789abcdef')
  await assert.rejects(
    manager
      .authenticatePersona(storage, projectId, legacyId, undefined, undefined, {
        persist: false,
      })
      .then(succeeded),
    (err: unknown) => err instanceof SignInFailed && err.kind === 'credentials_refused',
  )
  const expiredId = persona(
    { adapter: 'imported' },
    jwt({ iat: nowSec() - 7200, exp: nowSec() - 3600 }),
  )
  await assert.rejects(
    manager
      .authenticatePersona(storage, projectId, expiredId, undefined, undefined, {
        persist: false,
      })
      .then(succeeded),
    (err: unknown) =>
      err instanceof PersonaAuthError && err.code === 'AUTH_FAILED' && /expired/.test(err.message),
  )
})
