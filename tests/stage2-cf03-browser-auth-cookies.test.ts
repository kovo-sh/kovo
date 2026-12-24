/**
 * Browser sign-in cookie custody, on the production sign-in driver in real Chromium against a loopback lab:
 * the `SameSite` each cookie was issued with comes from the recorded wire, `Path=/app` cookies are kept, and a
 * `Domain` cookie reaches sibling hosts while its host-only twin never does.
 *
 * Defensive QA verification only: loopback-only benign sign-in lab.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { existsSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { chromium } from 'playwright-core'
import type { CapturedExchange } from '../src/server/boundary/auth/credential-provenance.ts'
import { attestIssuedSameSite } from '../src/server/boundary/auth/issued-same-site.ts'
import { PersonaAuthError, PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { CLOSE_AFTER_SIGN_IN } from '../src/server/boundary/auth/persona-auth-types.ts'
import { runSignInPair } from '../src/server/boundary/auth/sign-in-pair.ts'
import { crossSiteSeedCookies } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import { attestedCrossSiteCookies } from '../src/server/boundary/browser/cross-site-origin-server.ts'
import {
  buildSessionFromBrowserBundle,
  frameForSessionOrigin,
  normalizeBrowserStorageBundle,
} from '../src/server/boundary/custody/vault.ts'
import type { PersonaCookieRecord, ResolvedPersona } from '../src/server/boundary/custody/vault.ts'

const EMAIL = 'ada@app-a.test'
const PASSWORD = 'cookie-custody-pass-7c1d'
const chromiumMissing = existsSync(chromium.executablePath())
  ? null
  : `Playwright chromium not installed at ${chromium.executablePath()}`

const FORM = `<!doctype html><form method="post" action="/login">
<input name="email" type="email"><input name="password" type="password"><button type="submit">Go</button></form>`
/** Signed in: a closed change-password dialog keeps its password input in the DOM, and script writes one cookie. */
const HOME = `<!doctype html><p>signed in</p><div hidden><input type="password"></div>
<script>document.cookie = 'scripted=written-by-page-script; Path=/'</script>`
/** Rejected: the form is back at its identifier step with the password input hidden again. */
const REJECTED = `<!doctype html><form method="post" action="/login">
<input name="email" type="email"><div hidden><input name="password" type="password"></div>
<button type="submit">Go</button></form>`

/** What the lab's sign-in answers: its `Set-Cookie` lines, or a rejection. */
type SignInAnswer = { readonly cookies: readonly string[] } | 'rejected'
let answer: SignInAnswer = 'rejected'

const server = createServer((req, res) => {
  const path = new URL(req.url ?? '/', 'http://lab').pathname
  const html = (status: number, body: string, headers: Record<string, string | string[]> = {}) =>
    void res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers }).end(body)
  req.resume().on('end', () => {
    if (req.method === 'POST' && answer === 'rejected') return html(200, REJECTED)
    if (req.method === 'POST' && answer !== 'rejected')
      return html(303, '', { location: '/app/home', 'set-cookie': [...answer.cookies] })
    if (path === '/app/home') return html(200, HOME)
    // An anonymous cookie, as a CSRF-protected app sets.
    return html(200, FORM, { 'set-cookie': 'csrftoken=anonymous_csrf_0123456789; Path=/' })
  })
})
let port = 0
const priorLocalLab = process.env.KOVO_ALLOW_LOCAL_LAB

before(async () => {
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  port = (server.address() as AddressInfo).port
})
after(async () => {
  if (priorLocalLab === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
  else process.env.KOVO_ALLOW_LOCAL_LAB = priorLocalLab
  server.closeAllConnections()
  await new Promise(done => server.close(done))
})

class LabManager extends PersonaAuthManager {
  deps() {
    return this.strategyDeps
  }
}

/** Run the production sign-in driver against the lab. */
async function signIn(next: SignInAnswer) {
  answer = next
  const origin = `http://127.0.0.1:${port}`
  const manager = new LabManager({ resolveHost: async () => ['127.0.0.1'], timeoutMs: 4_000 })
  const persona = {
    id: 'persona-ada',
    handle: 'ada',
    roleLabel: 'User A',
    originAllowlist: [origin],
    authKind: 'login',
    headerName: null,
    secret: PASSWORD,
    canaryMarkers: [],
  } as unknown as ResolvedPersona
  const result = await runSignInPair(manager.deps(), {
    kind: 'credential',
    persona,
    config: { adapter: 'browser_session', email: EMAIL, loginUrl: `${origin}/login` },
    email: EMAIL,
    password: PASSWORD,
    targetOrigin: origin,
    plaintext: 'local_lab',
    signIn: {
      idpOrigins: [],
      assetOrigins: [],
      emailCode: { kind: 'none' },
      vendorRoutes: { kind: 'none' },
    },
    afterSignIn: CLOSE_AFTER_SIGN_IN,
    signal: undefined,
    tenantId: null,
    persist: false,
  })
  assert.ok(result.session)
  return result.session
}

const byName = (cookies: readonly PersonaCookieRecord[] | undefined, name: string) =>
  cookies?.find(cookie => cookie.name === name)

describe('browser sign-in in real Chromium', () => {
  test('keeps Path=/app cookies and attests each issued SameSite from the wire', async t => {
    if (chromiumMissing) return t.skip(chromiumMissing)
    const session = await signIn({
      cookies: [
        'sid=subpath_session_0123456789abcdef; Path=/app; HttpOnly; Secure; SameSite=None',
        'strict=strict_cookie_value_0123; Path=/; SameSite=Strict',
        'plain=plain_cookie_value_01234; Path=/',
      ],
    })
    const cookies = session.bundle?.cookies ?? []
    assert.equal(byName(cookies, 'sid')?.path, '/app')
    assert.equal(byName(cookies, 'sid')?.issuedSameSite, 'None')
    // Clean twin: the issued restriction is what custody reports, never the attachment default.
    assert.equal(byName(cookies, 'strict')?.issuedSameSite, 'Strict')
    assert.equal(byName(cookies, 'plain')?.issuedSameSite, 'omitted')
    assert.equal(byName(cookies, 'plain')?.sameSite, 'Lax')
    // A cookie page script wrote was never issued on the wire.
    assert.ok(byName(cookies, 'scripted'))
    assert.equal(byName(cookies, 'scripted')?.issuedSameSite, undefined)

    const attested = attestedCrossSiteCookies(cookies, randomBytes(32))
    assert.deepEqual(
      attested.map(c => [c.name, c.sameSite]).sort(),
      [
        ['csrftoken', 'omitted'],
        ['plain', 'omitted'],
        ['sid', 'None'],
        ['strict', 'Strict'],
      ],
      'the cross-site witness gets every wire-issued cookie of a default browser persona',
    )
  })

  test('a Domain cookie seeds a sibling host; its host-only twin stays on the issuing host', async t => {
    if (chromiumMissing) return t.skip(chromiumMissing)
    const [app, api] = [`http://app.apex-a.test:${port}`, `http://api.apex-a.test:${port}`] as const
    answer = {
      cookies: [
        'shared=apex_session_0123456789abcdef; Domain=.apex-a.test; Path=/; SameSite=Lax',
        'local=host_only_session_0123456789; Path=/; SameSite=Lax',
      ],
    }
    const browser = await chromium.launch({
      args: ['--host-resolver-rules=MAP *.test 127.0.0.1'],
    })
    try {
      const login = await browser.newContext()
      const page = await login.newPage()
      await page.goto(`${app}/login`)
      await page.click('button')
      await page.waitForURL('**/app/home')
      const bundle = normalizeBrowserStorageBundle(await login.storageState(), app)
      const session = buildSessionFromBrowserBundle(bundle, [app, api])
      const cookies = session.bundle?.cookies ?? []
      assert.equal(byName(cookies, 'shared')?.domain, '.apex-a.test')
      assert.equal(byName(cookies, 'local')?.domain, 'app.apex-a.test')

      const replayed = (origin: string) =>
        frameForSessionOrigin(session, [app, api], origin)?.cookies.map(c => c.name) ?? []
      assert.ok(replayed(app).includes('local') && replayed(app).includes('shared'))
      assert.deepEqual(replayed(api), ['shared'])

      const { seeds } = crossSiteSeedCookies(cookies, new URL(api))
      const proof = await browser.newContext()
      await proof.addCookies([...seeds])
      const request = (await (await proof.newPage()).goto(`${api}/login`))?.request()
      assert.equal(
        (await request?.allHeaders())?.cookie,
        'shared=apex_session_0123456789abcdef',
        'Chromium itself sends the seeded Domain cookie, and only it, to the sibling host',
      )
    } finally {
      await browser.close()
    }
  })

  test('a rejected sign-in that hides its password input again is not a session', async t => {
    if (chromiumMissing) return t.skip(chromiumMissing)
    await assert.rejects(
      signIn('rejected'),
      (error: unknown) => error instanceof PersonaAuthError && error.code === 'INVALID_CREDENTIALS',
    )
  })
})

describe('wire attestation fails closed', () => {
  const jar = {
    name: 'sid',
    value: 'v1',
    domain: 'app-a.test',
    path: '/',
    sameSite: 'Lax' as const,
  }
  const issuing = (...lines: string[]): CapturedExchange => ({
    method: 'POST',
    url: 'https://app-a.test/login',
    requestHeaders: {},
    status: 200,
    responseHeaders: { 'set-cookie': lines.join('\n') },
  })
  const attested = (
    exchanges: CapturedExchange[],
    prior: Parameters<typeof attestIssuedSameSite>[2] = [],
  ) => attestIssuedSameSite<PersonaCookieRecord>([jar], exchanges, prior)[0]?.issuedSameSite

  test('only an exact, unanimous, jar-consistent issue attests', () => {
    assert.equal(attested([issuing('sid=v1; Path=/')]), 'omitted')
    assert.equal(attested([]), undefined)
    assert.equal(attested([issuing('sid=v0; Path=/')]), undefined, 'another value')
    assert.equal(attested([issuing('sid=v1; Path=/admin')]), undefined, 'another slot')
    assert.equal(
      attested([issuing('sid=v1; Path=/; Domain=app-a.test')]),
      undefined,
      'another scope',
    )
    assert.equal(
      attested([issuing('sid=v1; Path=/', 'sid=v1; Path=/; SameSite=Lax')]),
      undefined,
      'diverging',
    )
    assert.equal(
      attested([issuing('sid=v1; Path=/; SameSite=Strict')]),
      undefined,
      'the jar says Lax',
    )
  })

  test('a refresh keeps the login attestation of an unchanged cookie only', () => {
    const prior = { ...jar, issuedSameSite: 'Lax' as const }
    assert.equal(attested([], [prior]), 'Lax')
    assert.equal(attested([], [{ ...prior, value: 'v0' }]), undefined)
    assert.equal(attested([issuing('sid=v1; Path=/')], [prior]), undefined)
  })

  test('an imported storageState cannot claim an attestation; a host capture keeps its own', () => {
    const origin = 'https://app-a.test'
    const claimed = {
      kind: 'browser_session',
      targetOrigin: origin,
      storageState: { cookies: [{ ...jar, expires: -1, issuedSameSite: 'None' }], origins: [] },
    }
    const issuedOf = (bundle: unknown) =>
      buildSessionFromBrowserBundle(normalizeBrowserStorageBundle(bundle), [origin]).bundle
        ?.cookies?.[0]?.issuedSameSite
    assert.equal(issuedOf(claimed), undefined)
    const custodyManifest = {
      ...{ v: 1, capturedAt: 1, refreshTuples: [], loginEntryRoutes: [], sessionEndRoutes: [] },
      truncated: false,
    }
    assert.equal(issuedOf({ ...claimed, custodyManifest }), 'None')
  })
})
