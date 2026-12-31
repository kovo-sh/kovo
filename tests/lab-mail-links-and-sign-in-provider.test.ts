/**
 * Four things a lab app with HTML-only mail and two sign-in providers needs (in-process: no Docker, no network):
 *   - a mailed link is the one a browser would open, however the template escaped it, and its token is redacted in logs;
 *   - an account goes to the provider its `provider` names when the sign-in page offers more than one;
 *   - roles given to an account that can only use Google are reported, because Google never sends them;
 *   - each boot check of Google's `tokeninfo` says which parameter it tried.
 */
import type {
  AuthBrowserLocator,
  AuthBrowserPage,
} from '../src/server/boundary/auth/auth-browser-driver.ts'
import assert from 'node:assert/strict'
import { elementOf } from './helpers/auth-browser-driver-fake.ts'
import { resolve } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import type { LabVendorRoutes } from '../src/domain.ts'
import {
  hasLabIdp,
  labIdpRequest,
  signInProviderOrigin,
  signInThrough,
} from '../src/server/boundary/auth/lab-idp-sign-in.ts'
import {
  reachSignInProvider,
  type SignInTab,
} from '../src/server/boundary/auth/provider-control.ts'
import { createSignInBlockRecorder } from '../src/server/boundary/auth/sign-in-blocked-requests.ts'
import type { PersonaSignIn } from '../src/server/boundary/custody/lab-sign-in-providers.ts'
import { MockSmtpInbox } from '../src/server/runtime/lab/ext-mock-smtp.ts'
import { labIdpConfigSchema } from '../src/server/runtime/lab/lab-idp-config.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import { labIdpCli, labRepo } from './helpers/lab-idp-lab.ts'
import { SignInPageActivity } from '../src/server/boundary/auth/sign-in-page-activity.ts'
import { LISTENS_NOWHERE } from '../src/server/boundary/egress/lab-firestore-service.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'

const cli = (rel: string): Promise<any> =>
  import(pathToFileURL(resolve(import.meta.dirname, '..', 'packages', 'cli', 'src', rel)).href)
const { boundedLogTail } = await cli('lab-network.mjs')
const { redactText } = await cli('fix-prompt.mjs')

const TOKEN = '9f3c1a7be0d2445f8a61'
const RESET = `http://app-a-web:3000/auth/reset-password?token=${TOKEN}`

function linksOf(html: string): string[] {
  const nowMs = () => 1_800_000_000_000
  const budget = 256 * 1024
  const sensors = new LabPhysicalSensorJournal(budget, nowMs, processHostOrderClock())
  const inbox = MockSmtpInbox.create(budget, nowMs, sensors)
  const session = inbox.openSession('mock-smtp', { kind: 'loopback_tcp', peerIp: '127.0.0.1' })
  const data = `Subject: Reset\r\nContent-Type: text/html; charset=utf-8\r\n\r\n${html}`
  session.feed(
    Buffer.from(
      `EHLO app\r\nMAIL FROM:<app@app-a.test>\r\nRCPT TO:<ada@app-a.test>\r\nDATA\r\n${data}\r\n.\r\n`,
    ),
  )
  const [mail] = inbox.list({ to: 'ada@app-a.test' })
  assert.ok(mail !== undefined, 'the mail was captured')
  return inbox.extractLinks(mail.seq)
}

test('a mailed link is decoded as a browser decodes it, then listed once', () => {
  const link = (separator: string) =>
    `<a href="${RESET.replace('=', separator)}">Reset password</a>`
  assert.deepEqual(linksOf(link('&#x3D;')), [RESET])
  assert.equal(new URL(linksOf(link('&#x3D;'))[0] ?? '').searchParams.get('token'), TOKEN)
  assert.deepEqual(linksOf(['&#x3D;', '&#61;', '&equals;', '='].map(link).join('\n')), [RESET])
  assert.deepEqual(
    linksOf('<a href="https&colon;//app-a.test/x?a&equals;1&amp;b&#61;2&copy=3">x</a>'),
    ['https://app-a.test/x?a=1&b=2&copy=3'],
  )
})

test('a mailed token is redacted from log lines in every escaped form', () => {
  for (const equals of ['=', '&#x3D;', '&#x3d;', '&#61;', '&equals;']) {
    const line = `<a href="http://app-a-web:3000/reset?id=7&amp;token${equals}${TOKEN}">Reset</a>`
    const wanted = `<a href="http://app-a-web:3000/reset?id=7&amp;token${equals}[redacted]">Reset</a>`
    assert.equal(redactText(line), wanted)
    assert.deepEqual(boundedLogTail(`mail sent\n${line}\n`), ['mail sent', wanted])
    assert.equal(redactText(wanted), wanted, 'a second pass changes nothing')
  }
  // The first parameter of a link or path written as plain text.
  for (const equals of ['=', '&#x3D;'])
    for (const start of ['Open http://app-a-web:3000/reset', 'GET /reset', '/reset', ''])
      assert.equal(
        redactText(`${start}?token${equals}${TOKEN}`),
        `${start}?token${equals}[redacted]`,
      )
  // The rest of a value after an escaped character is still the value; the next parameter is not.
  assert.equal(
    redactText('/reset?token&#x3D;ab&#x2F;cd&#43;ef&#x3D;&#x3D;&amp;page&#x3D;2'),
    '/reset?token&#x3D;[redacted]&amp;page&#x3D;2',
  )
  assert.equal(
    redactText('/x?page&#x3D;2&#38;token&#x3D;abc'),
    '/x?page&#x3D;2&#38;token&#x3D;[redacted]',
  )
})

const APP = 'http://app-a-web:3000'
const GOOGLE = 'https://accounts.google.com'
const OIDC = 'http://mock-idp:8080'
const AUTH0_DOMAIN = 'app-a.eu.auth0.com'

function signInWith(kinds: string[]): PersonaSignIn {
  const providers = kinds.map(kind => ({ kind, redirectUris: ['/cb'], domain: AUTH0_DOMAIN }))
  const on = { kind: 'on', providers, accounts: [] }
  const hosts = [...labIdpCli.signInRoutes(on), ...labIdpCli.labIssuerHosts(on)]
  const vendorRoutes: LabVendorRoutes = {
    kind: 'gate',
    proxy: { host: '127.0.0.1', port: 1 },
    caPem: null,
    hosts,
  }
  const none = {
    ...{ idpOrigins: [], assetOrigins: [], listedOrigins: [], publicHeaders: [] },
    gateway: { kind: 'none' as const },
  }
  return { ...none, emailCode: { kind: 'none' }, vendorRoutes }
}

/** A sign-in page whose buttons each send the browser to one of `targets`, in that order; `open` opens it once more. */
function buttonPage(targets: readonly string[]) {
  const clicked: string[] = []
  return { clicked, open: async () => buttonTab(targets, clicked) }
}

function buttonTab(targets: readonly string[], clicked: string[]): SignInTab {
  let at = `${APP}/login`
  const listeners = new Map<string, (raw: unknown) => void>()
  const frame = {}
  const locator = (selector: string): AuthBrowserLocator => {
    const isButtons = selector.startsWith('button:enabled')
    const nth = Number(selector.split(' >> nth=')[1] ?? 0)
    const self = {
      first: () => self,
      count: async () => (isButtons ? targets.length : 0),
      waitFor: async () => undefined,
      elementHandle: async () => elementOf(self),
      click: async () => {
        const target = targets[nth] ?? assert.fail(selector)
        clicked.push(target)
        const request = {
          ...{ url: () => target, method: () => 'GET', redirectedFrom: () => null },
          ...{ isNavigationRequest: () => true, frame: () => frame },
        }
        listeners.get('request')?.(request)
        at = target
        listeners.get('requestfinished')?.(request)
      },
    }
    return self as unknown as AuthBrowserLocator
  }
  const page = {
    goto: async (url: string) => void (at = url),
    waitForTimeout: (ms: number) => new Promise<void>(done => setTimeout(done, ms)),
    waitForLoadState: async () => undefined,
    url: () => at,
    locator,
    evaluate: async () => ({}),
    mainFrame: () => frame,
    on: (event: string, listener: (raw: unknown) => void) => void listeners.set(event, listener),
  } as unknown as AuthBrowserPage
  const context = { storageState: async () => ({ cookies: [], origins: [] }) }
  const activity = new SignInPageActivity(liveHostRuntime, LISTENS_NOWHERE)
  return { page, context, activity, isApp: origin => origin === APP }
}

const reach = async ({ open }: ReturnType<typeof buttonPage>, signIn: PersonaSignIn) =>
  await reachSignInProvider(
    await open(),
    {
      loginUrl: `${APP}/login`,
      signIn,
      timeoutMs: 5_000,
      blocks: createSignInBlockRecorder(),
      assertLive: () => undefined,
      openSignInPage: open,
    },
    [{ selector: 'form', state: 'visible' }],
  )

test('an account goes to its own provider when the page offers two, else to the first', async () => {
  const both = signInWith(['google', 'oidc'])
  const targets = [`${GOOGLE}/o/oauth2/v2/auth?x=1`, `${OIDC}/authorize?x=1`]
  for (const [via, origin, clicks] of [
    ['sso', GOOGLE, 1],
    ['google', GOOGLE, 1],
    ['oidc', OIDC, 2],
  ] as const) {
    const offered = buttonPage(targets)
    const { page } = await reach(offered, signInThrough(both, via))
    assert.equal(new URL(page.url()).origin, origin, via)
    assert.equal(offered.clicked.length, clicks, via)
  }
  // Every Auth0 tenant has a host of its own, so its label finds it.
  const { vendorRoutes } = signInThrough(signInWith(['google', 'auth0']), 'auth0')
  assert.ok(vendorRoutes.kind === 'gate')
  assert.deepEqual(
    vendorRoutes.hosts.map(h => h.host),
    [AUTH0_DOMAIN],
  )
})

test('an account whose provider is not on the page or not in the lab never goes to another one', async () => {
  const offered = buttonPage([`${GOOGLE}/o/oauth2/v2/auth`])
  await assert.rejects(
    reach(offered, signInThrough(signInWith(['google', 'oidc']), 'oidc')),
    /No control on .*\/login leads to the lab's sign-in provider \(OpenID Connect sign-in\)/,
  )
  const other = buttonPage([`${GOOGLE}/o/oauth2/v2/auth`])
  await assert.rejects(
    reach(other, signInThrough(signInWith(['google']), 'microsoft')),
    /the project's lab does not run it/,
  )
  assert.deepEqual(other.clicked, [])
})

test("only the sign-in page of a listed vendor, on that vendor's own host, is Kovo's", () => {
  const [AT, OTHER] = ['auth.app-a.test', 'login.app-b.test']
  const page = `https://${AT}/kovo/sign-in?request=r-1`
  const routed = (hosts: Record<string, string>): LabVendorRoutes => ({
    ...{ kind: 'gate', proxy: { host: '127.0.0.1', port: 1 }, caPem: null },
    hosts: Object.entries(hosts).map(([host, vendor]) => ({ host, vendor, label: vendor })),
  })
  const none = signInWith([])
  const isProviders = (vendorRoutes: LabVendorRoutes, url: string) =>
    signInProviderOrigin({ ...none, vendorRoutes }, url) !== null

  for (const vendor of ['mock-idp', 'workos']) {
    const own = routed({ [AT]: vendor, [OTHER]: 'stripe' })
    assert.ok(hasLabIdp(own))
    assert.equal(labIdpRequest(own, page), 'r-1', vendor)
    for (const url of [
      `https://${AT}/kovo/sign-in/?request=r-1`,
      `https://${AT}/Kovo/sign-in?request=r-1`,
      `https://${AT}/login?request=r-1`,
      `https://${AT}/kovo/sign-in`,
      `http://${AT}/kovo/sign-in?request=r-1`,
      `https://${AT}:8443/kovo/sign-in?request=r-1`,
      `https://${vendor}@${AT}/kovo/sign-in?request=r-1`,
      `https://x.${AT}/kovo/sign-in?request=r-1`,
      `https://${OTHER}/kovo/sign-in?request=r-1`,
    ])
      assert.equal(labIdpRequest(own, url), null, url)
    // The lab runs a listed vendor, but not on the host of the page.
    for (const elsewhere of [{ [OTHER]: vendor }, { [OTHER]: vendor, [AT]: 'stripe' }]) {
      assert.equal(labIdpRequest(routed(elsewhere), page), null)
      assert.equal(isProviders(routed(elsewhere), page), false)
    }
  }
  for (const vendor of ['stripe', 'firebase', 'WorkOS', 'workos-2', 'my-workos', '0', 'at', '']) {
    const other = routed({ [AT]: vendor })
    assert.equal(hasLabIdp(other), false, vendor)
    assert.equal(labIdpRequest(other, page), null, vendor)
    assert.equal(isProviders(other, page), false, vendor)
  }
  assert.equal(labIdpRequest({ kind: 'none' }, page), null)
})

const ADA = { email: 'ada@app-a.test', password: 'lab-ada', roles: ['admin'] }
const BOB = { email: 'bob@app-b.test', password: 'lab-bob' }
const google = { redirectUris: ['/auth/google/callback'] }
const oidc = { redirectUris: ['/auth/oidc/callback'] }

test('an account provider must be one the lab turns on, and the fake never receives it', t => {
  const read = (accounts: unknown[]) =>
    labIdpCli.readLabSignIn(labRepo(t, { signIn: { google, oidc, accounts } }))
  for (const provider of ['microsoft', 'okta', '', 7]) {
    const refused = read([{ ...ADA, provider }])
    assert.equal(refused.kind, 'invalid', String(provider))
    assert.match(
      refused.reason,
      /accounts\[0\]\.provider must be one signIn turns on \(google, oidc\)/,
    )
  }
  const repo = labRepo(t, {
    signIn: { google, oidc, accounts: [{ ...ADA, provider: 'oidc' }, BOB] },
  })
  const signIn = labIdpCli.readLabSignIn(repo)
  assert.deepEqual(
    signIn.accounts.map((a: { provider: unknown }) => a.provider),
    ['oidc', null],
  )
  labIdpCli.mintSignInClients(repo, signIn)
  const plan = labIdpConfigSchema.parse(labIdpCli.planLabIdp(repo, signIn, [APP]))
  assert.equal(plan.accounts.length, 2)
})

test('the return address `/` is registered with its slash and without, at every provider', t => {
  const at = { redirectUris: ['/', '/cb', 'https://app-a.test'] }
  const auth0 = { domain: AUTH0_DOMAIN, clients: [{ name: 'web', ...at }] }
  const repo = labRepo(t, {
    signIn: { google: at, microsoft: at, oidc: at, auth0, accounts: [BOB] },
  })
  const file = labIdpCli.readLabSignIn(repo)
  labIdpCli.mintSignInClients(repo, file)
  const { providers } = labIdpConfigSchema.parse(labIdpCli.planLabIdp(repo, file, [APP]))
  assert.equal(providers.length, 4)
  for (const provider of providers) {
    const [client] = provider.kind === 'auth0' ? provider.clients : [provider.client]
    // A whole address stays as the lab file has it.
    const wanted = [`${APP}/`, APP, `${APP}/cb`, 'https://app-a.test']
    assert.deepEqual(client?.redirectUris, wanted, provider.kind)
  }
})

test('signIn.oidc.audience and .scopes reach the fake, and only the plain issuer takes them', t => {
  const read = (signIn: Record<string, unknown>) => {
    const repo = labRepo(t, { signIn: { ...signIn, accounts: [ADA] } })
    return { repo, file: labIdpCli.readLabSignIn(repo) }
  }
  const served = (api: Record<string, unknown>) => {
    const { repo, file } = read({ google, oidc: { ...oidc, ...api } })
    labIdpCli.mintSignInClients(repo, file)
    const plan = labIdpConfigSchema.parse(labIdpCli.planLabIdp(repo, file, [APP]))
    const { client: _made, ...own } = plan.providers.find(p => p.kind === 'oidc')!
    return own
  }
  // A lab that sets neither gets the settings it always had: one booted before these existed can still read them.
  assert.deepEqual(served({}), { kind: 'oidc' })
  assert.deepEqual(served({ audience: 'client' }), { kind: 'oidc', audience: ['client'] })
  const both = { audience: ['https://api.app-a.test', 'orders'], scopes: ['orders:read'] }
  assert.deepEqual(served(both), { kind: 'oidc', ...both })
  for (const [signIn, reason] of [
    [{ oidc: { ...oidc, audience: 7 } }, /oidc\.audience must be the audience/],
    [{ oidc: { ...oidc, audience: ['orders', ''] } }, /oidc\.audience must be the audience/],
    [{ oidc: { ...oidc, scopes: 'orders:read' } }, /oidc\.scopes must list/],
    [{ oidc: { ...oidc, scopes: ['orders:read orders:write'] } }, /oidc\.scopes must list/],
    [{ google: { ...google, audience: 'client' } }, /google has "audience"; only signIn\.oidc/],
    [{ microsoft: { ...oidc, scopes: ['a'] } }, /microsoft has "scopes"; only signIn\.oidc/],
  ] as const) {
    const { file } = read(signIn)
    assert.equal(file.kind, 'invalid', JSON.stringify(signIn))
    assert.match(file.reason, reason)
  }
})

test('roles on an account that can only use Google are a warning naming the account', t => {
  const warned = (signIn: unknown) =>
    labIdpCli.signInWarnings(labIdpCli.readLabSignIn(labRepo(t, { signIn })))
  for (const signIn of [
    { google, accounts: [ADA, BOB] },
    { google, oidc, accounts: [{ ...ADA, provider: 'google' }, BOB] },
    { google, accounts: [{ ...ADA, roles: [], groups: ['eng'] }, BOB] },
  ]) {
    const [warning, ...more] = warned(signIn)
    assert.equal(warning.code, 'google_sends_no_roles')
    assert.match(warning.message, /ada@app-a\.test/)
    assert.doesNotMatch(warning.message, /bob@|lab-ada/)
    assert.deepEqual(more, [])
  }
  assert.deepEqual(warned({ google, accounts: [BOB] }), [])
  assert.deepEqual(warned({ google, oidc, accounts: [ADA] }), [])
  assert.deepEqual(warned({ google, oidc, accounts: [{ ...ADA, provider: 'oidc' }] }), [])
  assert.deepEqual(labIdpCli.signInWarnings({ kind: 'off' }), [])
})

test('each tokeninfo check in the boot data names the parameter it tried', async () => {
  const client = { clientId: 'app-a', clientSecret: 's3cret', redirectUris: [`${APP}/cb`] }
  const engine = {
    docker: async (_args: string[], { input }: { input: Buffer }) => {
      const { checks } = JSON.parse(String(input)) as { checks: unknown[] }
      return { code: 0, stdout: JSON.stringify(checks.map(() => 401)), stderr: '' }
    },
  }
  const { checks } = await labIdpCli.probeLabIdp(engine, {
    kovoId: 'kovo',
    config: { providers: [{ kind: 'google', client }] },
    gateAddress: '127.0.0.1',
    caPem: null,
    timeoutMs: 1_000,
  })
  const tried = checks.map((c: { tried: string }) => c.tried)
  assert.equal(new Set(tried).size, tried.length, 'no two checks read the same')
  for (const name of ['id_token', 'access_token'])
    assert.ok(tried.includes(`a forged ${name}: GET https://oauth2.googleapis.com/tokeninfo`))
  // Each forged token is of the kind the endpoint takes, so only its signature is a reason to refuse it.
  const asked: Array<{ path: string; headers: Record<string, string> }> = labIdpCli.idpChecks({
    kind: 'google',
    client,
  })
  const names = (token = '') =>
    'client_id' in JSON.parse(Buffer.from(token.split('.')[1] ?? '', 'base64url').toString())
  for (const { path, headers } of asked) {
    const query = new URLSearchParams(path.split('?')[1])
    if (headers['authorization']) assert.equal(names(headers['authorization']), true, path)
    if (query.has('access_token')) assert.equal(names(query.get('access_token')!), true, path)
    if (query.has('id_token')) assert.equal(names(query.get('id_token')!), false, path)
  }
})
