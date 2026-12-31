/**
 * One page in the scan browser and the same page in plain Chromium, for tests that take Chromium itself as the reference.
 * Both run the same Chromium build; the plain one holds the persona's own cookies and nothing intercepts it.
 */
import assert from 'node:assert/strict'
import { createHash, X509Certificate } from 'node:crypto'
import {
  createServer,
  type IncomingMessage,
  type RequestListener,
  type Server,
  type ServerResponse,
} from 'node:http'
import { createServer as createTlsServer } from 'node:https'
import type { AddressInfo } from 'node:net'
import type { TestContext } from 'node:test'
import type { Browser, BrowserContext, Page } from 'playwright-core'
import {
  buildPlaywrightChromiumLaunchOptions,
  loadPlaywrightChromium,
} from '../../src/server/boundary/browser/launch.ts'
import { ScopedBrowser } from '../../src/server/boundary/browser/scoped-browser.ts'
import type { PlaywrightBrowserLike } from '../../src/server/boundary/browser/scoped-browser-types.ts'
import { HOP_LEASE_ONLY } from '../../src/server/boundary/browser/wire-tap.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../../src/server/boundary/transport/broker.ts'
import { CANONICAL_LOGIN } from '../../src/server/broker-session-isolation.ts'
import { bindLiveSeamBrowser } from '../../src/server/engine/live-seam-browser.ts'
import { makeLabGrant } from '../v4-tier-helpers.ts'
import { PLAIN_LIVE_PAGE } from './live-page-test-fakes.ts'
import { SealedRunBroker } from './sealed-run-broker.ts'
import { UNGUARDED_REQUESTS } from './unguarded-requests.ts'

/** A name under which a loopback server is no trustworthy origin over plain `http:`, as a lab on another machine. */
export const PLAIN_HTTP_HOST = 'app-a.test'

export type SameSite = 'Strict' | 'Lax' | 'None'
export const SAME_SITE_LEVELS = ['Strict', 'Lax', 'None', undefined] as const

export interface TlsIdentity {
  readonly key: string
  readonly cert: string
}

export async function serveApp(
  t: TestContext,
  app: (req: IncomingMessage, res: ServerResponse) => void,
  tls: TlsIdentity | null = null,
): Promise<{ readonly server: Server; readonly port: number }> {
  const listener: RequestListener = app
  const server: Server = tls === null ? createServer(listener) : createTlsServer(tls, listener)
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return { server, port: (server.address() as AddressInfo).port }
}

/** The names of a `Cookie` header, sorted. */
export const cookieNames = (header = ''): string =>
  header
    .split(';')
    .map(pair => pair.split('=', 1)[0]!.trim())
    .filter(name => name !== '')
    .sort()
    .join(' ')

/** One `HttpOnly` cookie per level, named after it. */
export const setCookieLines = (
  prefix: string,
  levels: readonly (SameSite | undefined)[] = SAME_SITE_LEVELS,
): string[] =>
  levels.map(level => {
    const sameSite = level === undefined ? '' : `; SameSite=${level}`
    const secure = level === 'None' ? '; Secure' : ''
    return `${prefix}_${level ?? 'plain'}=besideChromium42; Path=/; HttpOnly${sameSite}${secure}`
  })

/** The persona's session: at every app's host, one cookie per level that a cookie can name. */
const sessionRecords = ({ origins }: BesideOptions) =>
  [...new Set(origins.map(origin => new URL(origin).hostname))].flatMap(domain =>
    (['Strict', 'Lax', 'None'] as const).map(sameSite => ({
      ...{ name: `held_${sameSite}`, value: 'besideChromiumSession42', domain, path: '/' },
      ...{ httpOnly: true, sameSite, secure: sameSite === 'None' },
    })),
  )

export interface BesideOptions {
  /** Every app the page may reach; the persona is signed in to each. */
  readonly origins: readonly string[]
  readonly cert?: string
}

export async function launchedChromium(t: TestContext, cert?: string): Promise<Browser> {
  const pinnedHosts = new Map(['localhost', PLAIN_HTTP_HOST].map(h => [h, ['127.0.0.1']]))
  const { args = [], ...options } = buildPlaywrightChromiumLaunchOptions({
    env: process.env,
    pinnedHosts,
  })
  const trusted =
    cert === undefined
      ? []
      : [
          `--ignore-certificate-errors-spki-list=${createHash('sha256')
            .update(new X509Certificate(cert).publicKey.export({ type: 'spki', format: 'der' }))
            .digest('base64')}`,
        ]
  const chromium = await loadPlaywrightChromium<Browser>()
  const browser = await chromium.launch({ ...options, args: [...args, ...trusted] })
  t.after(() => browser.close())
  return browser
}

export async function plainPage(t: TestContext, options: BesideOptions): Promise<Page> {
  const browser = await launchedChromium(t, options.cert)
  const context = await browser.newContext()
  await context.addCookies(sessionRecords(options))
  return await context.newPage()
}

/** What a test changes in the scan browser's own context before the host uses it. */
export type ContextHook = (context: BrowserContext) => void

/** Chromium answers a proxy's `407` for a page load alone: with one (refused) load first, a context's sockets dial. */
const openedWith = (browser: Browser, hook: ContextHook) =>
  new Proxy(browser, {
    get(target, key) {
      const member: unknown = Reflect.get(target, key)
      if (key !== 'newContext') return typeof member === 'function' ? member.bind(target) : member
      return async (options: Parameters<Browser['newContext']>[0]) => {
        const context = await target.newContext(options)
        const page = await context.newPage()
        await page.goto('http://proxy-sign-in.invalid/').catch(() => undefined)
        await page.close()
        hook(context)
        return context
      }
    },
  }) as unknown as PlaywrightBrowserLike

export async function scanPage(
  t: TestContext,
  options: BesideOptions,
  hook: ContextHook = () => undefined,
): Promise<Page> {
  const { origins, cert } = options
  const cookies = sessionRecords(options).map(cookie => ({
    ...cookie,
    issuedSameSite: cookie.sameSite,
  }))
  const viewer = {
    ...{ id: 'p_viewer', handle: 'viewer', roleLabel: 'viewer', tenantRef: 'org-a' },
    ...{ privilege: 'member', originAllowlist: origins, canaryMarkers: [] },
    ...{ authKind: 'login', headerName: null, secret: '' },
    session: {
      ...{ headerType: 'cookie', adapterUsed: 'browser_session' },
      value: [...new Set(cookies.map(({ name, value }) => `${name}=${value}`))].join('; '),
      bundle: { cookies, headers: {} },
    },
  } as unknown as ResolvedPersona
  const runId = `run-beside-${t.name.replace(/\W+/g, '-')}`
  const grant = {
    ...makeLabGrant(origins[0]!, { tier: 3, personas: new Map([['viewer', viewer]]) }),
    canRead: (o: string) => origins.includes(o),
    audit: (...a: unknown[]) => process.env.SHOW && console.log('AUDIT', ...a),
    scopePolicy: { mode: 'ephemeral_lab', targetOrigins: origins, runId },
    isStateChangeApproved: () => ({ kind: 'approved' }),
  } as unknown as Grant
  const broker = new SealedRunBroker({
    rejectUnauthorized: false,
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
  })
  const scoped = new ScopedBrowser(broker, {
    launchBrowser: async () => openedWith(await launchedChromium(t, cert), hook),
  })
  t.after(() => scoped.close())
  const runtime = bindLiveSeamBrowser(scoped, grant, [...origins], () => 'ex')
  assert.ok(runtime !== null)
  const page = await runtime.openLivePage('viewer', {
    signal: new AbortController().signal,
    universe: CANONICAL_LOGIN,
    quiesceOf: HOP_LEASE_ONLY,
    requestGuard: UNGUARDED_REQUESTS,
    dialogNonces: () => ['besideChromiumNonce0123456789abcdefAB'],
    entry: { kind: 'navigate' },
    jar: { jar: 'lease' },
    ...PLAIN_LIVE_PAGE,
  })
  t.after(() => page.close())
  return page as unknown as Page
}

const isMarker = ({ name = '' }: { readonly name?: string | RegExp | undefined }): boolean =>
  /^m[0-9a-f]{24}[sln]$/.test(String(name))

/**
 * Stretches the moment in which a `wss:` socket has the host's marker cookies out of the browser, which is as long as a
 * dial otherwise. `before_taken`: the socket waits with the markers still in; `before_returned`: they are out. `taken`
 * resolves once every marker was taken out.
 */
export function heldMarkers(at: 'before_taken' | 'before_returned') {
  const reached = Promise.withResolvers<void>()
  const go = Promise.withResolvers<void>()
  const taken = Promise.withResolvers<void>()
  let dialing = false
  let out = 0
  const hold = async (): Promise<void> => {
    reached.resolve()
    await go.promise
  }
  const hook: ContextHook = context => {
    const [add, clear] = [context.addCookies.bind(context), context.clearCookies.bind(context)]
    context.clearCookies = async filter => {
      if (filter === undefined || !isMarker(filter)) return await clear(filter)
      dialing = true
      if (at === 'before_taken') await hold()
      await clear(filter)
      if (++out === 3) taken.resolve()
    }
    context.addCookies = async cookies => {
      if (dialing && at === 'before_returned' && cookies.some(isMarker)) await hold()
      await add(cookies)
    }
  }
  return { hook, reached: reached.promise, taken: taken.promise, release: () => go.resolve() }
}
