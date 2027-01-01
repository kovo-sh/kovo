/**
 * UI tier (real Chromium): the production sign-in browser signs personas in to a loopback app whose only sign-in is
 * Google, Microsoft, an Auth0 tenant or the lab's own OpenID Connect issuer (plain HTTP). The app sends the browser to the provider's name, the lab gate and the vendor relay bring it to
 * Kovo's fake provider, the browser proves the persona there without sending its password, and the app's own server
 * exchanges the code through the same gate and links the account by email. No request holds a persona's password.
 */
import type { AuthBrowserDriver } from '../../src/server/boundary/auth/auth-browser-driver.ts'
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import { mkdtempSync, rmSync } from 'node:fs'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import { registerLabVendorRoutesSchema } from '../../src/domain.ts'
import { LAB_OIDC_ISSUER } from '../../src/domain/lab-vendor-routes.ts'
import {
  launchDefaultChromium,
  PersonaAuthManager,
} from '../../src/server/boundary/auth/persona-auth.ts'
import { registerLabVendorRoutes } from '../../src/server/boundary/custody/lab-vendor-routes.ts'
import { createProjectPersona } from '../../src/server/boundary/custody/vault.ts'
import { Store } from '../../src/server/store.ts'
import { labIdpProof } from '../../src/server/core/auth/lab-idp-challenge.ts'
import { ACCOUNT, LANDED, signInAt } from '../helpers/form-login-driver.ts'
import { postForm, selfPostedForm, startIdpLab, verifiedClaims } from '../helpers/lab-idp-lab.ts'
import type { IdpLab } from '../helpers/lab-idp-lab.ts'
import { formPostIdp, signInFlowApp } from '../helpers/sign-in-flow-app.ts'
import { withEnv } from '../helpers/with-env.ts'
import { succeeded } from '../helpers/sign-in-result.ts'

const ADA = { email: 'ada@app-a.test', password: 'real-idp-pass-ada-7c1' }
const MALLORY = { email: 'mallory@app-b.test', password: 'real-idp-pass-mal-9d2' }
const chromiumGap = await launchDefaultChromium(undefined, {
  launch: async options => (await chromium.launch(options)) as unknown as AuthBrowserDriver,
}).then(
  async browser => {
    await browser.close()
    return null
  },
  (error: unknown) => `no Playwright Chromium on this node: ${String(error)}`,
)

const AUTH0_DOMAIN = 'app-a.eu.auth0.com'
const AUTH0_KEYS = `https://${AUTH0_DOMAIN}/.well-known/jwks.json`
const VERIFIER = 'a-code-verifier-of-the-app-that-is-long-enough'
const PROVIDERS = {
  google: {
    authorize: 'https://accounts.google.com/o/oauth2/v2/auth',
    token: 'https://oauth2.googleapis.com/token',
    profile: 'https://www.googleapis.com/oauth2/v3/userinfo',
    email: 'email',
  },
  microsoft: {
    authorize: 'https://login.microsoftonline.com/common/oauth2/v2.0/authorize',
    token: 'https://login.microsoftonline.com/common/oauth2/v2.0/token',
    profile: 'https://graph.microsoft.com/v1.0/me',
    email: 'mail',
  },
  oidc: {
    authorize: `${LAB_OIDC_ISSUER}/authorize`,
    token: `${LAB_OIDC_ISSUER}/token`,
    profile: `${LAB_OIDC_ISSUER}/userinfo`,
    email: 'email',
  },
  // As such an app does it: every address follows from its `AUTH0_DOMAIN`.
  auth0: {
    authorize: `https://${AUTH0_DOMAIN}/authorize`,
    token: `https://${AUTH0_DOMAIN}/oauth/token`,
    profile: `https://${AUTH0_DOMAIN}/userinfo`,
    email: 'email',
  },
} as const
type Provider = keyof typeof PROVIDERS
const AUTH0 = {
  domain: AUTH0_DOMAIN,
  clients: [{ name: 'web', redirectUris: ['/callback/auth0'], logoutUris: ['/'] }],
}

/** The signed-in page writes as soon as it loads, and then says what became of it. */
const LANDING_WRITE = `<script>
  fetch('/graphql', { method: 'POST', body: '{}' }).then(() => 'sent', () => 'refused')
    .then(outcome => fetch('/seen?' + outcome))
</script>`

/** The app: a page with one "continue" button per provider path, the provider redirect, and the callback. */
async function startApp(t: TestContext) {
  let lab: IdpLab | null = null
  const signedIn: string[] = []
  const failed: string[] = []
  const landingWrites: string[] = []
  let idToken = ''
  const clientOf = (kind: Provider) =>
    kind === 'auth0'
      ? lab!.auth0!.clients[0]!
      : lab!.config.providers.find(p => p.kind === kind)!.client
  const answer = async (req: http.IncomingMessage, res: http.ServerResponse) => {
    const url = new URL(req.url ?? '/', origin)
    const [, area, name] = url.pathname.split('/')
    const html = (status: number, text: string, headers: Record<string, string> = {}) =>
      res
        .writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers })
        .end(`<!doctype html>${text}`)
    if (url.pathname === '/graphql' || url.pathname === '/seen') {
      landingWrites.push(`${req.method} ${url.pathname}${url.search}`)
      return html(200, '')
    }
    if (url.pathname === '/me') {
      const user = /sid=user-([^;]+)-0123456789abcdef/.exec(String(req.headers.cookie ?? ''))?.[1]
      return html(user === undefined ? 401 : 200, `<p>${user ?? 'signed out'}</p>${LANDING_WRITE}`)
    }
    // The app's front page, where a browser is again after signing out: one link per provider.
    if (url.pathname === '/')
      return html(
        200,
        '<a href="/start/google">Mit Google</a> <a href="/start/auth0">Mit Auth0</a>',
      )
    // As Auth0's libraries do it: nextjs-auth0 at the address of the discovery document, express-openid-connect at the older one.
    if (area === 'logout') {
      const [address, own] =
        name === 'oidc'
          ? ['oidc/logout', { post_logout_redirect_uri: origin, id_token_hint: idToken }]
          : ['v2/logout', { returnTo: origin }]
      const query = new URLSearchParams({ client_id: clientOf('auth0').clientId, ...own })
      const location = `https://${AUTH0_DOMAIN}/${address}?${query}`
      return res.writeHead(302, { location, 'set-cookie': 'sid=; Path=/; Max-Age=0' }).end()
    }
    if (name !== 'google' && name !== 'microsoft' && name !== 'oidc' && name !== 'auth0')
      return html(404, '<p>not found</p>')
    const provider = PROVIDERS[name]
    const redirectUri = `${origin}/callback/${name}`
    const organization = url.searchParams.get('organization')
    const client = clientOf(name)
    // The app's own sign-in page: one form button, no link and no password field.
    if (area === 'login')
      return html(
        200,
        `<form method="post" action="/start/${name}"><button type="submit">Weiter</button></form>`,
      )
    if (area === 'start') {
      const query = new URLSearchParams({
        client_id: client.clientId,
        redirect_uri: redirectUri,
        response_type: 'code',
        scope: 'openid email profile',
        state: 'st-1',
        code_challenge: createHash('sha256').update(VERIFIER).digest('base64url'),
        code_challenge_method: 'S256',
        // As the apps of Auth0's tenants take it: from the address of the sign-in.
        ...(organization === null ? {} : { organization }),
      })
      return res.writeHead(302, { location: `${provider.authorize}?${query}` }).end()
    }
    const tokens = await postForm(lab!, provider.token, {
      grant_type: 'authorization_code',
      code: url.searchParams.get('code') ?? '',
      redirect_uri: redirectUri,
      client_id: client.clientId,
      client_secret: client.clientSecret ?? '',
      code_verifier: VERIFIER,
    })
    if (tokens.status !== 200) {
      failed.push(`${name} ${url.searchParams.get('error')}`)
      return html(502, '<p>sign-in failed</p>')
    }
    const { access_token: bearer, id_token } = JSON.parse(tokens.body) as Record<
      'access_token' | 'id_token',
      string
    >
    idToken = id_token
    const keys = name === 'auth0' ? JSON.parse((await lab!.ask(AUTH0_KEYS)).body) : null
    const signedInTo = keys === null ? undefined : verifiedClaims(idToken, keys)['org_id']
    const profile = await lab!.ask(provider.profile, {
      headers: { authorization: `Bearer ${bearer}` },
    })
    const email = (JSON.parse(profile.body) as Record<string, string>)[provider.email] ?? ''
    // The app shows its user with the organization of the token.
    const user = [email, signedInTo].filter(v => v !== undefined).join(' ')
    signedIn.push(`${name} ${user}`)
    return res
      .writeHead(302, {
        location: '/me',
        'set-cookie': `sid=user-${encodeURIComponent(user)}-0123456789abcdef; Path=/; HttpOnly`,
      })
      .end()
  }
  const server = http.createServer((req, res) => {
    answer(req, res).catch((error: unknown) => res.writeHead(500).end(String(error)))
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  t.after(async () => {
    server.closeAllConnections()
    await new Promise(r => server.close(r))
  })
  return { origin, signedIn, failed, landingWrites, serve: (started: IdpLab) => (lab = started) }
}

/** Every byte of every request that reaches the app or the provider: both are servers of this process. */
function recordRequests(t: TestContext): () => string {
  const seen: string[] = []
  const onRequest = (message: unknown): void => {
    const { request } = message as { request: http.IncomingMessage }
    seen.push(`${request.method} ${request.url} ${request.rawHeaders.join('\n')}`)
    request.on('data', chunk => seen.push(String(chunk)))
  }
  subscribe('http.server.request.start', onRequest)
  t.after(() => unsubscribe('http.server.request.start', onRequest))
  return () => seen.join('\n')
}

test('personas sign in to the app through Google, Microsoft, Auth0 and the lab issuer on the lab fake', async t => {
  if (chromiumGap !== null) return t.skip(chromiumGap)
  const requests = recordRequests(t)
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lab-idp-ui-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const app = await startApp(t)
  const lab = await startIdpLab(
    t,
    {
      google: { redirectUris: ['/callback/google'] },
      microsoft: { redirectUris: ['/callback/microsoft'] },
      oidc: { redirectUris: ['/callback/oidc'] },
      auth0: { ...AUTH0, organizations: true },
      accounts: [
        { ...ADA, persona: { tenant: 'org-a' } },
        { ...MALLORY, persona: { tenant: 'org-b' } },
      ],
    },
    [app.origin],
  )
  app.serve(lab)
  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: 'Lab sign-in UI',
    seeds: [app.origin],
    environment: 'local-lab',
  })
  registerLabVendorRoutes(
    store,
    registerLabVendorRoutesSchema.parse({
      requestId: randomUUID(),
      projectId,
      routes: lab.routes,
    }),
  )
  const manager = new PersonaAuthManager({ resolveHost: async () => ['127.0.0.1'] })
  const signIn = (
    handle: string,
    path: string,
    account: { email: string; password: string },
    signInVia?: 'google' | 'auth0',
  ) => {
    const { id: personaId } = createProjectPersona(store, {
      requestId: randomUUID(),
      projectId,
      handle,
      roleLabel: handle,
      originAllowlist: [app.origin],
      authKind: 'login',
      loginConfig: {
        adapter: 'browser_session',
        email: account.email,
        loginUrl: `${app.origin}${path}`,
        ...(signInVia === undefined ? {} : { signInVia }),
      },
      secret: account.password,
      canaryMarkers: [],
    })
    return manager.authenticatePersona(store, projectId, personaId).then(succeeded)
  }

  // A sign-in URL that redirects straight to the provider, and a page with one "continue" button.
  await signIn('ada', '/start/google', ADA)
  await signIn('mallory', '/login/microsoft', MALLORY)
  await signIn('ada-oidc', '/login/oidc', ADA)
  await signIn('ada-auth0', '/start/auth0', ADA)
  await signIn('mallory-auth0', '/login/auth0', MALLORY)
  assert.deepEqual(app.signedIn, [
    `google ${ADA.email}`,
    `microsoft ${MALLORY.email}`,
    `oidc ${ADA.email}`,
    `auth0 ${ADA.email}`,
    `auth0 ${MALLORY.email}`,
  ])
  assert.deepEqual(app.landingWrites, [
    'GET /seen?refused',
    'GET /seen?refused',
    'GET /seen?refused',
    'GET /seen?refused',
    'GET /seen?refused',
  ])

  await assert.rejects(
    signIn('impostor', '/start/google', { email: ADA.email, password: MALLORY.password }),
    /no account ada@app-a\.test with this password.* under `signIn\.accounts`/,
  )
  await assert.rejects(
    signIn('impostor-oidc', '/start/oidc', { email: ADA.email, password: MALLORY.password }),
    /no account ada@app-a\.test with this password/,
  )
  assert.equal(app.signedIn.length, 5, 'nobody else was signed in')

  // Two organizations of the Auth0 tenant, each in the address the sign-in starts at.
  const [ofAda, ofMallory] = lab.auth0!.organizations.map(o => o.id)
  assert.ok(ofAda !== undefined && ofMallory !== undefined)
  const into = (organization: string) => `/start/auth0?organization=${organization}`
  await signIn('ada-org', into(ofAda), ADA)
  await signIn('mallory-org', into(ofMallory), MALLORY)
  const inOrganizations = [`auth0 ${ADA.email} ${ofAda}`, `auth0 ${MALLORY.email} ${ofMallory}`]
  assert.deepEqual(app.signedIn.slice(5), inOrganizations)
  app.failed.length = 0
  await assert.rejects(signIn('mallory-astray', into(ofAda), MALLORY))
  assert.deepEqual(app.failed, ['auth0 access_denied'], 'refused at the app')
  assert.deepEqual(app.signedIn.slice(5), inOrganizations, 'and not signed in')

  // A page that offers both: each account goes to the provider it belongs to.
  await signIn('ada-of-two', '/', ADA, 'google')
  await signIn('mallory-of-two', '/', MALLORY, 'auth0')
  assert.deepEqual(app.signedIn.slice(7), [`google ${ADA.email}`, `auth0 ${MALLORY.email}`])
  const got = requests()
  assert.ok(got.includes(`account=${encodeURIComponent(ADA.email)}&proof=`), 'the sign-in forms')
  for (const { password } of [ADA, MALLORY]) assert.ok(!got.includes(password), 'no password')
})

test('a browser that signs out at Auth0 is back at the app, and is asked again at the next sign-in', async t => {
  if (chromiumGap !== null) return t.skip(chromiumGap)
  const app = await startApp(t)
  const lab = await startIdpLab(t, { auth0: AUTH0, accounts: [ADA, MALLORY] }, [app.origin])
  app.serve(lab)
  const { host, port } = lab.edge.proxy
  const browser = await chromium.launch({
    proxy: { server: `http://${host}:${port}`, bypass: '127.0.0.1' },
  })
  const context = await browser.newContext({ ignoreHTTPSErrors: true })
  t.after(async () => {
    await context.unrouteAll({ behavior: 'ignoreErrors' })
    await browser.close()
  })
  // As in `lab-firebase-real-browser.test.ts`: Chromium drops what is under way when a network interface of this computer
  // comes or goes, and Playwright's own client does not. A redirect becomes a page that leads on, so it comes through here too.
  await context.route('**/*', async route => {
    const answer = await route.fetch({ maxRedirects: 0 })
    const to = answer.headers()['location']
    if (to === undefined) await route.fulfill({ response: answer })
    else await route.fulfill({ status: 200, headers: { refresh: `0;url=${to}` }, body: '' })
  })
  const page = await context.newPage()
  /** The page the browser is asked at after the app's link, answered as `account`. */
  const signIn = async (account: typeof ADA) => {
    await page.goto(app.origin)
    await page.getByRole('link', { name: 'Mit Auth0' }).click()
    await page.waitForURL(`https://${AUTH0_DOMAIN}/kovo/sign-in?*`)
    const { origin, searchParams } = new URL(page.url())
    const asked = { origin, request: searchParams.get('request') ?? '' }
    await page.locator('[name=account]').fill(account.email)
    await page.locator('[name=proof]').fill(labIdpProof(account.password, asked, account.email))
    await page.getByRole('button', { name: 'Sign in' }).click()
    await page.waitForURL(`${app.origin}/me`)
  }
  const signOut = async (way: 'oidc' | 'v2') => {
    await page.goto(`${app.origin}/logout/${way}`)
    await page.waitForURL(`${app.origin}/`)
  }
  await signIn(ADA)
  await signOut('oidc')
  assert.equal((await page.goto(`${app.origin}/me`))?.status(), 401)
  await signIn(MALLORY)
  await signOut('v2')
  await signIn(ADA)
  // The app's landing page still writes, and the app ends before the browser does.
  await context.unrouteAll({ behavior: 'wait' })
  assert.deepEqual(
    app.signedIn,
    [ADA, MALLORY, ADA].map(({ email }) => `auth0 ${email}`),
  )
})

const FORM_POST_AT = {
  auth0: {
    ...{ authorize: PROVIDERS.auth0.authorize, token: PROVIDERS.auth0.token, keys: AUTH0_KEYS },
    asks: { response_type: 'id_token' },
  },
  microsoft: {
    ...{ authorize: PROVIDERS.microsoft.authorize, token: PROVIDERS.microsoft.token },
    keys: 'https://login.microsoftonline.com/common/discovery/v2.0/keys',
    asks: { response_type: 'code' },
  },
} as const

/**
 * An app on a lab name that signs in as express-openid-connect does (`lib/transientHandler.js`, `lib/context.js` of 3.4.1): it keeps the
 * nonce and the state in a `SameSite=None; Secure` cookie and in a second one without either, and takes the answer as a form.
 * Once somebody is signed in, its page posts the same form again.
 */
async function formPostApp(t: TestContext, provider: keyof typeof FORM_POST_AT) {
  const { authorize, token, keys, asks } = FORM_POST_AT[provider]
  const got = { cookies: [] as string[], posted: [] as string[], signedIn: [] as string[] }
  const state = `s-1 "><form action='//elsewhere.test'>&amp;é`
  const nonce = 'n-1'
  let lab: IdpLab | null = null
  const clientOf = (): { clientId: string; clientSecret: string | null } =>
    provider === 'auth0'
      ? lab!.auth0!.clients[0]!
      : lab!.config.providers.find(p => p.kind === provider)!.client
  const start = (over: Record<string, string> = {}): string =>
    `${authorize}?${new URLSearchParams({
      ...{ client_id: clientOf().clientId, redirect_uri: `${origin}/callback`, ...asks },
      ...{ response_mode: 'form_post', scope: 'openid email', state, nonce, ...over },
    })}`
  const kept = Buffer.from(JSON.stringify({ state, nonce })).toString('base64url')
  const app = await signInFlowApp(t, {
    'GET /login': () => ({
      status: 302,
      headers: {
        location: start(),
        'set-cookie': [
          `auth_verification=${kept}; Path=/; HttpOnly; Secure; SameSite=None`,
          `_auth_verification=${kept}; Path=/; HttpOnly`,
        ],
      },
    }),
    'POST /callback': async (req, body) => {
      const cookies = new Map(
        (req.headers.cookie ?? '').split('; ').map(pair => pair.split('=', 2) as [string, string]),
      )
      got.cookies.push([...cookies.keys()].join(' '))
      got.posted.push(body)
      const held = cookies.get('auth_verification') ?? cookies.get('_auth_verification') ?? ''
      if (held === '') return { status: 400, body: 'no cookie' }
      const checks = JSON.parse(Buffer.from(held, 'base64url').toString('utf8'))
      const form = Object.fromEntries(new URLSearchParams(body))
      if (form['state'] !== checks.state) return { status: 400, body: 'state mismatch' }
      const idToken =
        form['id_token'] ??
        JSON.parse(
          (
            await postForm(lab!, token, {
              ...{ grant_type: 'authorization_code', code: form['code'] ?? '' },
              ...{ redirect_uri: `${origin}/callback`, client_id: clientOf().clientId },
              client_secret: clientOf().clientSecret ?? '',
            })
          ).body,
        ).id_token
      const claims = verifiedClaims(idToken, JSON.parse((await lab!.ask(keys)).body))
      if (claims['nonce'] !== checks.nonce || claims['aud'] !== clientOf().clientId)
        return { status: 400, body: 'nonce mismatch' }
      got.signedIn.push(String(claims['email']))
      return LANDED
    },
    'GET /home': {
      body: `<form method="post" action="/callback"><input type="hidden" name="state" value="again"></form>
        <script>fetch('/seen?home').then(() => document.forms[0].submit())</script>`,
    },
  })
  const origin = app.origin.replace('127.0.0.1', 'app-a')
  const signInTo = provider === 'auth0' ? { auth0: AUTH0_FORM } : { microsoft: ONE_CALLBACK }
  lab = await startIdpLab(t, { ...signInTo, accounts: [ACCOUNT] }, [origin])
  return { ...app, origin, got, lab, start, cookie: `_auth_verification=${kept}` }
}
const ONE_CALLBACK = { redirectUris: ['/callback'] }
/** As in the library's own sample: the app has no secret. */
const AUTH0_FORM = {
  domain: AUTH0_DOMAIN,
  clients: [{ name: 'web', ...ONE_CALLBACK, public: true, clientId: 'clientIdFromTheCode' }],
}

test("the answer of Auth0 and Microsoft comes as a form: it is the one hand-over, and the app's own checks hold", async t => {
  if (chromiumGap !== null) return t.skip(chromiumGap)
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const printed: string[] = []
  t.mock.method(console, 'info', (line: unknown) => void printed.push(String(line)))
  for (const provider of ['auth0', 'microsoft'] as const) {
    printed.length = 0
    const app = await formPostApp(t, provider)
    const ended = await signInAt(app.origin, { vendorRoutes: app.lab.routes, timeoutMs: 8_000 })
    assert.ok(!(ended instanceof Error), `${provider}: ${String(ended)}`)
    assert.deepEqual(app.got.signedIn, [ACCOUNT.email], provider)
    // The browser keeps the first cookie as `Lax` over plain HTTP, and sends such a one with no form of another site.
    assert.deepEqual(app.got.cookies, ['_auth_verification'], provider)
    assert.deepEqual(app.seen, ['home'], 'the page that posts once more was there')
    assert.deepEqual(app.writes, ['POST /callback'], 'and its form never came')
    assert.deepEqual(
      printed.filter(line => line.includes('auth.sign_in_write.refused')),
      [
        JSON.stringify({
          type: 'auth.sign_in_write.refused',
          request: `POST ${app.origin}/callback`,
        }),
      ],
      'because Kovo refused it',
    )

    const post = async (body: string) => {
      const headers = { cookie: app.cookie, 'content-type': 'application/x-www-form-urlencoded' }
      const at = app.origin.replace('app-a', '127.0.0.1')
      return await (await fetch(`${at}/callback`, { method: 'POST', headers, body })).text()
    }
    const [posted = ''] = app.got.posted
    const changed = new URLSearchParams(posted)
    changed.set('state', 'another')
    assert.match(await post(String(changed)), /state mismatch/)
    const foreign = await app.lab.ask(app.start({ redirect_uri: 'https://elsewhere.test/cb' }))
    assert.deepEqual([foreign.status, foreign.location], [400, null])
    assert.doesNotMatch(foreign.body, /elsewhere/)
    const bare = await app.lab.ask(app.start({ response_type: 'id_token', nonce: '' }))
    assert.equal(selfPostedForm(bare).fields['error'], 'invalid_request', 'no nonce')
    assert.deepEqual(app.got.signedIn, [ACCOUNT.email], 'nobody else was signed in')
  }
})

/** The host of the page in {@link signInWithRoutes}, and another one. */
const [PAGE_HOST, OTHER_HOST] = ['idp.example.test', 'auth.example.test']

/**
 * One sign-in to an app that sends the browser to the same page and fields each time, on `PAGE_HOST`, in a lab whose routes
 * give each host of `vendors` to that vendor. `accepts`: the page takes the account.
 */
async function signInWithRoutes(t: TestContext, vendors: Record<string, string>, accepts = true) {
  const idp = await formPostIdp(t, origin =>
    accepts
      ? { status: 302, headers: { location: `${origin}/callback?code=c-1` } }
      : { status: 401, body: '<p>No account</p>' },
  )
  assert.equal(new URL(idp.signInUrl).hostname, PAGE_HOST)
  const app = await signInFlowApp(t, {
    'GET /login': { status: 302, headers: { location: idp.signInUrl } },
    'GET /callback': LANDED,
  })
  idp.returnTo(app.origin)
  assert.ok(idp.routes.kind === 'gate')
  const hosts = Object.entries(vendors).map(([host, vendor]) => ({ host, vendor, label: vendor }))
  const vendorRoutes = { ...idp.routes, hosts }
  const ended = await signInAt(app.origin, { vendorRoutes, timeoutMs: 2_000 })
  const requests = [...idp.arrived, ...app.arrived].map(text => Buffer.from(text))
  const holding = (text: string) => requests.filter(bytes => bytes.includes(text)).length
  const written = Buffer.from(ACCOUNT.password)
  const asked = { origin: `https://${PAGE_HOST}`, request: 'r-1' }
  const forms = (['utf8', 'base64', 'base64url', 'hex'] as const).map(e => written.toString(e))
  return {
    ended,
    reached: idp.arrived.length,
    proofs: holding(labIdpProof(ACCOUNT.password, asked, ACCOUNT.email)),
    passwords: forms.reduce((sum, form) => sum + holding(form), 0),
  }
}

test("a proof goes only to a listed vendor's page on its own host, and the password to none", async t => {
  if (chromiumGap !== null) return t.skip(chromiumGap)
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  for (const vendor of ['mock-idp', 'workos']) {
    const { ended, proofs, passwords } = await signInWithRoutes(t, { [PAGE_HOST]: vendor })
    assert.ok(!(ended instanceof Error), `${vendor}: ${String(ended)}`)
    assert.deepEqual({ proofs, passwords }, { proofs: 1, passwords: 0 }, vendor)
  }
  for (const [what, vendors, isServed] of [
    ['a vendor that is not listed', { [PAGE_HOST]: 'vendor-a' }, true],
    ['beside a listed one', { [PAGE_HOST]: 'vendor-a', [OTHER_HOST]: 'workos' }, true],
    ['a host that is no route', { [OTHER_HOST]: 'workos' }, false],
  ] as const) {
    const { ended, reached, proofs, passwords } = await signInWithRoutes(t, vendors)
    assert.ok(ended instanceof Error, what)
    assert.equal(reached > 0, isServed, `${what}: the page was shown`)
    assert.deepEqual({ proofs, passwords }, { proofs: 0, passwords: 0 }, what)
  }
  const { ended } = await signInWithRoutes(t, { [PAGE_HOST]: 'workos' }, false)
  assert.match(
    String(ended),
    /no account alice@lab\.test .* under `workos\.accounts` in \.kovo\/lab\.json/,
  )
})
