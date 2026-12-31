/**
 * An app whose sign-in page offers two providers, and shows their buttons only once its two POST reads were answered. The
 * account belongs to the second one: Kovo follows the first button, sees it lead elsewhere, and tries the next one from an
 * empty browser, where the page may ask for its settings again.
 *   - The production sign-in browser over loopback, with the lab's real fake providers (skipped, with the launch error,
 *     when this node has no Playwright Chromium).
 *   - The search alone over scripted pages, each judged by its own real write gate: no browser needed.
 */
import { elementOf } from './helpers/auth-browser-driver-fake.ts'
import assert from 'node:assert/strict'
import type { IncomingMessage } from 'node:http'
import { resolve } from 'node:path'
import { before, describe, test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import type { LabVendorRoutes } from '../src/domain.ts'
import { LAB_OIDC_ISSUER } from '../src/domain/lab-vendor-routes.ts'
import type {
  AuthBrowserLocator,
  AuthBrowserPage,
} from '../src/server/boundary/auth/auth-browser-driver.ts'
import { SignInCustodyGate } from '../src/server/boundary/auth/form-login-write-guard.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import {
  otherWayIn,
  reachSignInProvider,
  type SignInTab,
} from '../src/server/boundary/auth/provider-control.ts'
import { createSignInBlockRecorder } from '../src/server/boundary/auth/sign-in-blocked-requests.ts'
import type { SignInBlockedRequest } from '../src/server/boundary/auth/sign-in-seen.ts'
import { readSignInRequest } from '../src/server/boundary/auth/sign-in-write-surface.ts'
import { neededByPage, observeSignInPage } from '../src/server/boundary/auth/sign-in-observation.ts'
import type { PersonaSignIn } from '../src/server/boundary/custody/lab-sign-in-providers.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { ACCOUNT, signInAt } from './helpers/form-login-driver.ts'
import { postForm, startIdpLab, type IdpLab } from './helpers/lab-idp-lab.ts'
import {
  ON_LOAD_WRITE,
  routedProvider,
  signInFlowApp,
  type FlowRoute,
} from './helpers/sign-in-flow-app.ts'
import { SignInPageActivity } from '../src/server/boundary/auth/sign-in-page-activity.ts'
import { LISTENS_NOWHERE } from '../src/server/boundary/egress/lab-firestore-service.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const load = async (rel: string): Promise<any> =>
  await import(pathToFileURL(resolve(import.meta.dirname, '../packages/cli', rel)).href)
const cli = await load('src/persona-sign-in-observed.mjs')
const { refusalPage } = await load('assets/lab-workos/page.mjs')
const GOOGLE = 'https://accounts.google.com'
const READS = ['POST /api/auth.info', 'POST /api/auth.config']

type Provider = 'oidc' | 'google'
const AUTHORIZE: Record<Provider, string> = {
  oidc: `${LAB_OIDC_ISSUER}/authorize`,
  google: `${GOOGLE}/o/oauth2/v2/auth`,
}
const TOKEN: Record<Provider, string> = {
  oidc: `${LAB_OIDC_ISSUER}/token`,
  google: 'https://oauth2.googleapis.com/token',
}

/** Each of `controls` becomes a button that says nothing of where it leads, once both reads were answered. */
const LOGIN = `<div id="ways"></div><script>
  const post = path => fetch(path, { method: 'POST', body: '{}' }).then(res => res.json())
  const run = async name => {
    if (name === 'guest') await post('/api/guest')
    location.href = name === 'guest' ? '/home' : '/auth/' + name
  }
  Promise.all([post('/api/auth.info'), post('/api/auth.config')]).then(([, { controls }]) => {
    for (const name of controls) {
      const button = document.createElement('button')
      button.textContent = 'Weiter'
      button.onclick = () => run(name)
      ways.append(button)
    }
  })
</script>`

async function twoProviderApp(t: TestContext, controls: readonly (Provider | 'guest')[]) {
  const loads: string[] = []
  const signedIn: string[] = []
  let lab: IdpLab | null = null
  const clientOf = (kind: Provider) =>
    (lab?.config.providers.find(p => p.kind === kind) ?? assert.fail(kind)).client
  const start =
    (kind: Provider): FlowRoute =>
    () => {
      const query = new URLSearchParams({
        ...{ client_id: clientOf(kind).clientId, response_type: 'code', scope: 'openid email' },
        ...{ redirect_uri: `${app.origin}/callback/${kind}`, state: 'st-1' },
      })
      const headers = {
        location: `${AUTHORIZE[kind]}?${query}`,
        'set-cookie': 'state=st-1; Path=/',
      }
      return { status: 302, headers }
    }
  const back =
    (kind: Provider): FlowRoute =>
    (req: IncomingMessage) => {
      const code = new URL(req.url ?? '/', app.origin).searchParams.get('code') ?? ''
      assert.notEqual(code, '')
      codes.push([kind, code])
      const sid = `sid=second_provider_session_0123456789; Path=/; HttpOnly`
      return { status: 302, headers: { location: '/home', 'set-cookie': sid } }
    }
  const codes: [Provider, string][] = []
  const app = await signInFlowApp(t, {
    'GET /login': req => {
      const guest = req.headers.cookie?.includes('sid=guest') === true
      loads.push(guest ? 'guest' : 'signed out')
      return guest ? { status: 302, headers: { location: '/home' } } : { body: LOGIN }
    },
    'POST /api/auth.info': { json: { user: null } },
    'POST /api/auth.config': { json: { controls } },
    'POST /api/guest': { json: {}, headers: { 'set-cookie': 'sid=guest; Path=/' } },
    'GET /home': { body: ON_LOAD_WRITE },
    'GET /auth/oidc': start('oidc'),
    'GET /auth/google': start('google'),
    'GET /callback/oidc': back('oidc'),
    'GET /callback/google': back('google'),
  })
  const signIn = async (provider: Provider) => {
    const redirects = { redirectUris: ['/callback/oidc'] }
    const started = await startIdpLab(
      t,
      {
        ...{ oidc: redirects, google: { redirectUris: ['/callback/google'] } },
        accounts: [{ ...ACCOUNT, provider }],
      },
      [app.origin],
    )
    lab = started
    const session = await signInAt(app.origin, { vendorRoutes: started.routes, provider })
    // Which account the provider vouched for, from the code it handed the app.
    for (const [kind, code] of codes) {
      const { clientId, clientSecret } = clientOf(kind)
      const answer = await postForm(started, TOKEN[kind], {
        ...{ grant_type: 'authorization_code', code, client_id: clientId },
        ...{ client_secret: clientSecret, redirect_uri: `${app.origin}/callback/${kind}` },
      })
      assert.equal(answer.status, 200, answer.body)
      signedIn.push(kind)
    }
    return session
  }
  return { ...app, loads, signedIn, signIn }
}

describe('a page that posts for its settings before it shows two providers, in Chromium', () => {
  let missing: string | null = null
  before(async () => {
    try {
      const browser = await launchPlaywrightChromium<{ close(): Promise<void> }>(
        buildPlaywrightChromiumLaunchOptions(),
      )
      await browser.close()
    } catch (err) {
      missing = `no Playwright Chromium on this node: ${String(err)}`
    }
  })

  for (const [name, controls, provider, loads] of [
    ['the account on the second provider signs in', ['oidc', 'google'], 'google', 2],
    ['the account on the first provider signs in', ['oidc', 'google'], 'oidc', 1],
    ['a page with one provider is loaded once', ['google'], 'google', 1],
  ] as const)
    test(`${name}, and the page it lands on writes nothing`, async t => {
      if (missing !== null) return t.skip(missing)
      const app = await twoProviderApp(t, controls)
      const session = await app.signIn(provider)
      assert.ok(!(session instanceof Error), String(session))
      assert.match(session.value, /sid=second_provider_session_/)
      assert.deepEqual(app.signedIn, [provider])
      assert.deepEqual(app.loads, Array(loads).fill('signed out'))
      // Both reads of every load reached the app, and nothing else did: not the write of `/home`.
      assert.deepEqual(app.writes.toSorted(), Array(loads).fill(READS).flat().toSorted())
      assert.deepEqual(
        app.seen.filter(said => said !== 'landing=refused'),
        [],
      )
    })

  test('a control that signs a guest in stops the search', async t => {
    if (missing !== null) return t.skip(missing)
    const app = await twoProviderApp(t, ['guest', 'google'])
    const failed = await app.signIn('google')
    assert.ok(failed instanceof PersonaAuthError, String(failed))
    assert.match(failed.message, /No control on .*\/login leads to .*; Kovo followed 1\.$/)
    assert.deepEqual(app.loads, ['signed out', 'guest'])
    assert.equal(app.writes.filter(write => write === 'POST /api/guest').length, 1)
    assert.deepEqual(app.signedIn, [])
  })

  /** Why the account of `provider` did not sign in at `/login`, at the usual address of a lab, and what the CLI advises. */
  const failedAt = async (
    app: Awaited<ReturnType<typeof signInFlowApp>>,
    vendorRoutes: LabVendorRoutes,
    provider: 'google' | 'sso' | null,
  ) => {
    const origin = `http://shop-0123abcd-web:${new URL(app.origin).port}`
    const via = provider === null ? {} : { provider }
    const failed = await signInAt(origin, { vendorRoutes, timeoutMs: 3_000, ...via })
    assert.ok(failed instanceof PersonaAuthError, String(failed))
    const seen = cli.parseSignInObservation(JSON.parse(JSON.stringify(failed.observation)))
    const [fix] = cli.signInObservationFix(seen, ['ada'], 'project-1', null)
    return { message: failed.message, kind: failed.observation?.cause.kind, fix }
  }
  const SETTING = 'set `"secureAddress": true` in .kovo/lab.json and boot the lab again'

  test('a page that throws in place of its controls is quoted, and the setting named when it can be why', async t => {
    if (missing !== null) return t.skip(missing)
    const google = { redirectUris: ['/callback'] }
    const lab = await startIdpLab(t, { google, accounts: [ACCOUNT] }, [APP])
    const failedWith = async (script: string) => {
      const body = `<div id="root"></div><script>${script}</script>`
      return await failedAt(
        await signInFlowApp(t, { 'GET /login': { body } }),
        lab.routes,
        'google',
      )
    }
    const token = '9f3c1a7be0d2445f8a61'
    const said = `sdk-js must run on a secure origin. See https://docs.example.test/faq?code=${token}#why or ${token}`
    const insecure = await failedWith(
      `if (crypto.subtle === undefined) throw new Error(${JSON.stringify(`${said}\nstack`)})`,
    )
    assert.equal(insecure.kind, 'no_provider_control')
    assert.ok(
      insecure.message.includes(
        '; Kovo followed 0. The page itself threw an error: "sdk-js must run on a secure origin. See ' +
          'https://docs.example.test/faq or [redacted]". The page at http://shop-0123abcd-web:',
      ),
      insecure.message,
    )
    assert.ok(insecure.message.endsWith(`If the sign-in needs it, ${SETTING}.`), insecure.message)
    assert.match(insecure.fix.text, /keep the persona and correct that error first$/)

    const other = await failedWith("throw new TypeError('settings.domain is missing')")
    assert.match(other.message, / threw an error: "settings\.domain is missing"\.$/)
    const silent = await failedWith('')
    assert.match(silent.message, /; Kovo followed 0\.$/)
  })

  test("an error page of the lab's own provider is shown with its words, whoever sent the browser there", async t => {
    if (missing !== null) return t.skip(missing)
    const google = { redirectUris: ['/callback'] }
    const lab = await startIdpLab(t, { google, accounts: [ACCOUNT] }, [APP])
    const { clientId } = lab.config.providers[0]?.client ?? assert.fail('no client')
    const query = new URLSearchParams({
      ...{ client_id: clientId, response_type: 'code', scope: 'openid', state: 'st-1' },
      redirect_uri: `${APP}/elsewhere`,
    })
    const location = `${AUTHORIZE.google}?${query}`
    const app = await signInFlowApp(t, { 'GET /login': { status: 302, headers: { location } } })
    // An account that names its provider, and one that does not.
    for (const provider of ['google', null] as const) {
      const { message, kind, fix } = await failedAt(app, lab.routes, provider)
      assert.equal(kind, 'provider_refused_app')
      assert.match(
        message,
        /^The lab's sign-in provider refused the request that http:\S+\/login led to, .* it answered GET https:\/\/accounts\.google\.com\/o\/oauth2\/v2\/auth with HTTP 400 and said "invalid_request: redirect_uri is not registered"\. The app asked to be sent back to http:\/\/app-a-web:3000\/elsewhere\.$/,
      )
      assert.ok(!message.includes(clientId) && !message.includes(SETTING))
      assert.match(
        fix.text,
        /`redirectUris` .*\(the app asks for http:\/\/app-a-web:3000\/elsewhere\)/,
      )
      assert.equal(fix.command, 'kovo lab boot --json')
    }

    // The WorkOS service answers with a page.
    const why = `The redirect_uri of the request is not registered, by its exact text. Registered: ${APP}/callback.`
    const page = refusalPage(400, 'redirect_uri_not_registered', why)
    const workos = await routedProvider(t, 'workos', () => ({
      status: page.status,
      body: page.body,
    }))
    const led = await signInFlowApp(t, {
      'GET /login': {
        ...{ status: 302, headers: { location: `${workos.origin}/user_management/authorize` } },
      },
    })
    const { message } = await failedAt(led, workos.routes, 'sso')
    assert.ok(
      message.endsWith(`HTTP 400 and said "This does not work in the lab ${why}".`),
      message,
    )
  })
})

const APP = 'http://app-a-web:3000'
const ONLY_GOOGLE: PersonaSignIn = {
  ...{ idpOrigins: [GOOGLE], assetOrigins: [], listedOrigins: [], publicHeaders: [] },
  gateway: { kind: 'none' },
  ...{ emailCode: { kind: 'none' }, vendorRoutes: { kind: 'none' } },
}
/** What a scripted button does: go to a provider, sign a guest in, or open another page that also renews a cookie. */
type Control = Provider | 'guest' | 'renewing page' | 'renewing redirect'

/** Sign-in pages that show `controls` once their POST read left, each in a browser with a write gate of its own. */
function scriptedPages(controls: readonly Control[]) {
  const [gates, loads]: [SignInCustodyGate[], string[]] = [[], []]
  let hops = 0
  const ask = async (gate: SignInCustodyGate, method: string, href: string, navigates: boolean) => {
    const url = new URL(href)
    const request = await readSignInRequest({
      ...{ id: `hop-${++hops}`, method, url, headers: asRawCallerHeaders({}) },
      ...{
        body: { kind: 'none' },
        sentBy: 'app_page',
        declaredHeaders: { operator: asRawCallerHeaders({}), lab: [] },
      },
      target: navigates ? 'page_navigation' : 'subresource',
      destination: url.origin === APP ? 'exact' : 'idp',
    })
    return (await gate.onBeforeRequest(request)).kind === 'continue'
  }
  const open = async (): Promise<SignInTab> => {
    const gate = new SignInCustodyGate({ allowLocalLab: true })
    gate.beginAnonymous()
    gates.push(gate)
    const listeners = new Map<string, (raw: unknown) => void>()
    const frame = {}
    let [at, cookie, shows] = ['about:blank', 'csrf-1', false]
    const say = async (method: string, href: string, from: unknown = null) => {
      const navigates = method === 'GET'
      const left = await ask(gate, method, href, navigates)
      const request = {
        ...{ url: () => href, method: () => method, redirectedFrom: () => from },
        ...{ isNavigationRequest: () => navigates, frame: () => frame },
      }
      listeners.get('request')?.(request)
      if (navigates) at = href
      listeners.get('requestfinished')?.(request)
      return left
    }
    const load = async () => {
      loads.push(cookie)
      at = cookie === 'guest' ? `${APP}/home` : `${APP}/login`
      shows = await ask(gate, 'POST', `${APP}/api/auth.config`, false)
    }
    const follow: Record<Control, () => Promise<unknown>> = {
      oidc: () => say('GET', `${AUTHORIZE.oidc}?x=1`),
      google: () => say('GET', `${AUTHORIZE.google}?x=1`),
      guest: async () => {
        await say('POST', `${APP}/api/guest`)
        cookie = 'guest'
        await say('GET', `${APP}/home`)
      },
      'renewing page': async () => {
        cookie = 'csrf-2'
        await say('GET', `${APP}/forgot`)
      },
      'renewing redirect': async () => {
        cookie = 'csrf-2'
        await say('GET', `${APP}/register`)
        await say('GET', `${APP}/register/new`, {})
      },
    }
    const locator = (selector: string): AuthBrowserLocator => {
      const nth = Number(selector.split(' >> nth=')[1] ?? 0)
      const count = shows && selector.startsWith('button:enabled') ? controls.length : 0
      const self = {
        ...{ first: () => self, count: async () => count, waitFor: async () => undefined },
        elementHandle: async () => elementOf(self),
        click: async () => void (await follow[controls[nth] ?? assert.fail(selector)]()),
      }
      return self as unknown as AuthBrowserLocator
    }
    const page = {
      ...{ goto: load, url: () => at, locator, evaluate: async () => ({}), mainFrame: () => frame },
      waitForTimeout: (ms: number) => new Promise<void>(done => setTimeout(done, ms)),
      on: (event: string, listener: (raw: unknown) => void) => void listeners.set(event, listener),
    } as unknown as AuthBrowserPage
    await load()
    const held = () => [{ name: 'sid', value: cookie, domain: 'app-a-web', path: '/' }]
    const context = { storageState: async () => ({ cookies: held(), origins: [] }) }
    const activity = new SignInPageActivity(liveHostRuntime, LISTENS_NOWHERE)
    const isApp = (origin: string) => origin === APP
    return { page, context, activity, isApp } as unknown as SignInTab
  }
  const search = {
    ...{ loginUrl: `${APP}/login`, timeoutMs: 2_000, blocks: createSignInBlockRecorder() },
    signIn: ONLY_GOOGLE,
    ...{ assertLive: () => undefined, openSignInPage: open },
  }
  const reach = async () =>
    await reachSignInProvider(await open(), search, [{ selector: 'form', state: 'visible' }])
  const writes = (gate: SignInCustodyGate) => ask(gate, 'POST', `${APP}/api/any`, false)
  return { search, reach, gates, loads, writes }
}

describe('the search for the second provider', () => {
  test('tries it from an empty browser; the one that followed the first still writes nothing', async () => {
    const pages = scriptedPages(['oidc', 'google'])
    const { page } = await pages.reach()
    assert.equal(new URL(page.url()).origin, GOOGLE)
    assert.equal(pages.loads.length, 2)
    for (const gate of pages.gates) {
      assert.equal(await pages.writes(gate), false, 'a followed control ended what it may write')
      assert.throws(() => gate.beginAnonymous(), /only before it starts/)
    }
  })

  test('loads the page once more after the last control, and leaves an unused one open', async () => {
    const pages = scriptedPages(['oidc'])
    await assert.rejects(pages.reach(), /No control on .*; Kovo followed 1\.$/)
    assert.equal(pages.loads.length, 2)
    const [followed, unused] = pages.gates
    assert.equal(await pages.writes(followed!), false)
    assert.equal(await pages.writes(unused!), true)
  })

  test('stops at a control that signed a guest in, having asked the app once', async () => {
    const pages = scriptedPages(['guest', 'google'])
    await assert.rejects(pages.reach(), /Kovo followed 1\.$/)
    assert.deepEqual(pages.loads, ['csrf-1', 'guest'])
    assert.equal(pages.gates.length, 1, 'no further browser was opened')
  })

  test('goes on past a page that only renews a cookie, and asks the app when that was not all', async () => {
    const linked = scriptedPages(['renewing page', 'google'])
    await linked.reach()
    assert.deepEqual(linked.loads, ['csrf-1', 'csrf-1'], 'a plain link costs no extra load')
    const redirected = scriptedPages(['renewing redirect', 'google'])
    await redirected.reach()
    assert.deepEqual(redirected.loads, ['csrf-1', 'csrf-2', 'csrf-1'])
  })

  test('after a refused password form it names the provider from an empty browser too', async () => {
    const pages = scriptedPages(['oidc', 'google'])
    assert.equal(await otherWayIn(pages.search), GOOGLE)
    assert.equal(pages.loads.length, 2)
  })
})

test('a refused request is needed when the page showed no control, not when it showed one', async () => {
  const refused = (resourceType: string): SignInBlockedRequest => ({
    ...{ method: null, resourceType, url: `${APP}/api/auth.config` },
    ...{ code: 'scope_denied', reason: 'why' },
    ...{ needed: false, refusedBy: 'kovo', overHttps: false, ledNowhere: false },
  })
  const selectors = {
    ...{ identifier: '#user', password: '#pass', oneTimeCode: '#code', ssoLink: '#sso' },
    controls: ['button'],
  }
  const needed = async (step: 'provider_control' | 'password', shown: string) => {
    const locator = (selector: string) => {
      const self = { first: () => self, count: async () => (selector === shown ? 1 : 0) }
      return self
    }
    const page = { url: () => `${APP}/login`, locator } as unknown as AuthBrowserPage
    const blocked = [refused('fetch'), refused('image')]
    const seen = await observeSignInPage(page, step, selectors, [])
    return neededByPage(blocked, seen).map(request => request.needed)
  }
  assert.deepEqual(await needed('provider_control', ''), [true, false], 'an image hides no control')
  assert.deepEqual(await needed('provider_control', 'button'), [false, false])
  assert.deepEqual(await needed('provider_control', '#pass'), [false, false])
  assert.deepEqual(await needed('password', ''), [false, false], 'the page had shown its form')
})
