/**
 * Which cookies another app receives from a page, what the page reads of its answers, and which cookies those answers
 * leave behind: the scan browser against the same Chromium without interception, which holds the persona's own cookies.
 * The page (`127.0.0.1`) asks one app on its own site (another port) and one on another site (`localhost`), in every
 * way a page can ask: `fetch` in each credentials mode, `XMLHttpRequest`, images, scripts, forms, beacons and frames.
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import type { Browser, Page } from 'playwright-core'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../../src/server/boundary/browser/launch.ts'
import { ScopedBrowser } from '../../src/server/boundary/browser/scoped-browser.ts'
import type { PlaywrightBrowserLike } from '../../src/server/boundary/browser/scoped-browser-types.ts'
import { HOP_LEASE_ONLY } from '../../src/server/boundary/browser/wire-tap.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../../src/server/boundary/transport/broker.ts'
import { SealedRunBroker } from '../helpers/sealed-run-broker.ts'
import { CANONICAL_LOGIN } from '../../src/server/broker-session-isolation.ts'
import { bindLiveSeamBrowser } from '../../src/server/engine/live-seam-browser.ts'
import { PLAIN_LIVE_PAGE } from '../helpers/live-page-test-fakes.ts'
import { UNGUARDED_REQUESTS } from '../helpers/unguarded-requests.ts'
import { makeLabGrant } from '../v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

async function serve(t: TestContext, app: (req: IncomingMessage, res: ServerResponse) => void) {
  const server = createServer(app)
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  return { server, port: (server.address() as AddressInfo).port }
}

const cookieNames = (header = ''): string =>
  header
    .split(';')
    .map(pair => pair.split('=', 1)[0]!.trim())
    .filter(name => name !== '')
    .sort()
    .join(' ')

/** One cookie of each `SameSite` level, and one that names none. */
const LEVELS = ['Strict', 'Lax', 'None', undefined] as const
const setCookies = (prefix: string): string[] =>
  LEVELS.map(level => {
    const sameSite = level === undefined ? '' : `; SameSite=${level}`
    const secure = level === 'None' ? '; Secure' : ''
    return `${prefix}_${level ?? 'plain'}=credentialsMode42; Path=/; HttpOnly${sameSite}${secure}`
  })

/** The page's questions to the app at `at`; what each reads goes into `out`. */
const QUESTIONS = `
  const text = r => r.type === 'opaque' ? 'opaque' : r.text()
  const read = (url, init) => fetch(url, init).then(text).catch(() => 'refused')
  const xhr = (url, withCredentials) => new Promise(done => {
    const x = new XMLHttpRequest(); x.open('GET', url); x.withCredentials = withCredentials
    x.onload = () => done(x.responseText); x.onerror = () => done('refused'); x.send()
  })
  const load = (tag, src, more) => new Promise(done => {
    const e = Object.assign(document.createElement(tag), more)
    e.onload = () => done('loaded'); e.onerror = () => done('failed'); e.src = src; document.body.append(e)
  })
  const submit = action => new Promise(done => {
    const sink = Object.assign(document.createElement('iframe'), { name: 'sink' + action })
    document.body.append(sink)
    const form = Object.assign(document.createElement('form'), { method: 'post', action, target: sink.name })
    document.body.append(form); sink.onload = () => done('sent'); form.submit()
  })
  const json = { method: 'POST', body: '{}', headers: { 'content-type': 'application/json' } }
  async function ask(at, out) {
    out.enter = await read(at + 'enter/exact', { credentials: 'include' })
    out.default_star = await read(at + 'default_star/star')
    out.default_exact = await read(at + 'default_exact/exact')
    out.default_post = await read(at + 'default_post/exact', { method: 'POST', body: 'a' })
    out.default_preflighted = await read(at + 'default_preflighted/exact', json)
    out.default_unpermitted = await read(at + 'default_unpermitted/none')
    out.omit = await read(at + 'omit/exact', { credentials: 'omit' })
    out.include_star = await read(at + 'include_star/star', { credentials: 'include' })
    out.include_exact = await read(at + 'include_exact/exact', { credentials: 'include' })
    out.include_preflighted = await read(at + 'include_preflighted/exact', { ...json, credentials: 'include' })
    out.include_preflighted_star = await read(at + 'include_preflighted_star/star', { ...json, credentials: 'include' })
    out.no_cors = await read(at + 'no_cors/star', { mode: 'no-cors' })
    out.no_cors_include = await read(at + 'no_cors_include/star', { mode: 'no-cors', credentials: 'include' })
    out.no_cors_post = await read(at + 'no_cors_post/star', { mode: 'no-cors', method: 'POST', body: 'n' })
    out.redirected = await read(at + 'redirect/exact')
    out.redirected_include = await read(at + 'redirect_include/exact', { credentials: 'include' })
    out.xhr = await xhr(at + 'xhr/exact', false)
    out.xhr_credentials = await xhr(at + 'xhr_credentials/exact', true)
    out.image = await load('img', at + 'image/none', {})
    out.image_anonymous = await load('img', at + 'image_anonymous/exact', { crossOrigin: 'anonymous' })
    out.script = await load('script', at + 'script/none', {})
    out.script_credentials = await load('script', at + 'script_credentials/exact', { crossOrigin: 'use-credentials' })
    out.form = await submit(at + 'form/none')
    out.beacon = navigator.sendBeacon(at + 'beacon/exact', 'b')
    out.held = await read(at + 'held/exact', { credentials: 'include' })
  }`

const PIXEL = Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64')

/** The other app answers on both sites; its URL names the site, the question and what the answer permits. */
async function apps(t: TestContext) {
  const arrivals: Record<string, string> = {}
  const sockets: string[] = []
  const other = await serve(t, (req, res) => {
    const [, site, name = '', permits] = (req.url ?? '').split('/')
    const origin = req.headers.origin ?? '*'
    const allow = {
      none: {},
      star: { 'access-control-allow-origin': '*', 'access-control-allow-headers': '*' },
      exact: {
        ...{ 'access-control-allow-origin': origin, 'access-control-allow-credentials': 'true' },
        'access-control-allow-headers': 'content-type',
      },
    }[permits ?? 'none']
    if (req.method === 'OPTIONS') return void res.writeHead(204, allow).end()
    const cookies = cookieNames(req.headers.cookie)
    arrivals[`${site} ${name}`] = cookies
    const sets = { enter: 'enter', default_star: 'default', default_preflighted: 'preflighted' }
    const prefix = Object.entries(sets).find(([asked]) => asked === name)?.[1]
    const headers = { ...allow, ...(prefix ? { 'set-cookie': setCookies(prefix) } : {}) }
    if (name.startsWith('redirect'))
      return void res
        .writeHead(302, { ...headers, location: `/${site}/landed_${name}/exact` })
        .end()
    if (name.startsWith('image'))
      return void res.writeHead(200, { ...headers, 'content-type': 'image/gif' }).end(PIXEL)
    if (name === 'frame') {
      const at = `http://${req.headers.host}/${site}_framed/`
      const post = `parent.postMessage(out, '*')`
      return void res.writeHead(200, { ...headers, 'content-type': 'text/html' }).end(
        `<body><script>${QUESTIONS};const out = {};(async () => {
            for (const credentials of ['same-origin', 'include', 'omit'])
              out[credentials] = await read('${at}' + credentials + '/exact', { credentials })
            ${post}
          })()</script>`,
      )
    }
    const type = name.startsWith('script') ? 'text/javascript' : 'text/plain'
    const body = name.startsWith('script') ? '' : `[${cookies}]`
    res.writeHead(200, { ...headers, 'content-type': type }).end(body)
  })
  other.server.on('upgrade', (req, socket) => {
    sockets.push(cookieNames(req.headers.cookie))
    socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n')
  })
  const sites = {
    near: `http://127.0.0.1:${other.port}`,
    far: `http://localhost:${other.port}`,
  }
  const own = await serve(t, (_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' }).end(
      `<!doctype html><body><script>${QUESTIONS}
      const framed = src => new Promise(done => {
        addEventListener('message', e => done(e.data), { once: true })
        document.body.append(Object.assign(document.createElement('iframe'), { src }))
      })
      const socket = url => new Promise(done => {
        const s = new WebSocket(url); s.onclose = () => done('closed')
      })
      addEventListener('load', async () => {
        const seen = { near: {}, far: {}, near_frame: {}, far_frame: {} }
        await ask('${sites.near}/near/', seen.near)
        await ask('${sites.far}/far/', seen.far)
        seen.near_frame = await framed('${sites.near}/near/frame/none')
        seen.far_frame = await framed('${sites.far}/far/frame/none')
        const dials = Array.from({ length: 4 }, () => socket('${sites.near.replace('http', 'ws')}/socket'))
        const asked = Array.from({ length: 12 }, (_, i) =>
          read('${sites.near}/near/beside_socket_' + i + '/exact', { credentials: 'include' }))
        seen.beside_sockets = [...new Set(await Promise.all(asked))]
        await Promise.all(dials)
        seen.after_sockets = await read('${sites.near}/near/after_sockets/exact', { credentials: 'include' })
        const p = document.createElement('p'); p.id = 'done'
        p.textContent = JSON.stringify(seen)
        document.body.append(p)
      })</script>`,
    )
  })
  return { own: `http://127.0.0.1:${own.port}`, sites, arrivals, sockets }
}

const seenBy = async (page: Page, origin: string) => {
  await page.goto(`${origin}/`)
  await page.locator('#done').waitFor({ state: 'attached' })
  return JSON.parse((await page.locator('#done').textContent()) ?? 'null')
}

type SameSite = 'Strict' | 'Lax' | 'None'
interface Held {
  readonly name: string
  readonly sameSite: SameSite | undefined
}
const HOSTS = ['127.0.0.1', 'localhost']
const VALUE = 'credentialsModeSession42'
const TOKEN = 'credentialsModeToken42'

interface PersonaCase {
  readonly name: string
  readonly persona: Partial<ResolvedPersona> | null
  /** The cookies plain Chromium holds for the same person, on both sites. */
  readonly held: readonly Held[]
}

const SESSION: readonly Held[] = LEVELS.map(sameSite => ({
  ...{ name: `held_${sameSite ?? 'plain'}`, sameSite },
}))
const recordsOf = (held: readonly Held[]) =>
  HOSTS.flatMap(domain =>
    held.map(({ name, sameSite }) => ({
      ...{ name, value: VALUE, domain, path: '/', httpOnly: true },
      ...{ issuedSameSite: sameSite ?? 'omitted' },
      ...(sameSite === undefined ? {} : { sameSite }),
      ...(sameSite === 'None' ? { secure: true } : {}),
    })),
  )

const CASES: readonly PersonaCase[] = [
  { name: 'an anonymous page', persona: null, held: [] },
  {
    ...{ name: 'a cookie persona', held: [{ name: 'sid', sameSite: undefined }] },
    persona: { authKind: 'cookie', headerName: 'Cookie', secret: `sid=${VALUE}` },
  },
  {
    ...{ name: 'a bearer persona', held: [] },
    persona: { authKind: 'bearer', headerName: null, secret: TOKEN },
  },
  {
    ...{ name: 'a header persona', held: [] },
    persona: { authKind: 'header', headerName: 'X-Tenant-Id', secret: TOKEN },
  },
  {
    ...{ name: 'a signed-in persona', held: SESSION },
    persona: {
      ...{ authKind: 'login', headerName: null, secret: '' },
      session: {
        ...{ headerType: 'cookie', adapterUsed: 'browser_session' },
        value: SESSION.map(({ name }) => `${name}=${VALUE}`).join('; '),
        bundle: { cookies: recordsOf(SESSION), headers: {} },
      } as unknown as NonNullable<ResolvedPersona['session']>,
    },
  },
]

async function launchedBrowser(t: TestContext): Promise<Browser> {
  const pinnedHosts = new Map([['localhost', ['127.0.0.1']]])
  const browser = await launchPlaywrightChromium<Browser>(
    buildPlaywrightChromiumLaunchOptions({ env: process.env, pinnedHosts }),
  )
  t.after(() => browser.close())
  return browser
}

/** Chromium answers a proxy's `407` for a page load alone: with one (refused) load first, a context's sockets dial. */
const signedInToTheProxy = (browser: Browser) =>
  new Proxy(browser, {
    get(target, key) {
      const member: unknown = Reflect.get(target, key)
      if (key !== 'newContext') return typeof member === 'function' ? member.bind(target) : member
      return async (options: Parameters<Browser['newContext']>[0]) => {
        const context = await target.newContext(options)
        const page = await context.newPage()
        await page.goto('http://proxy-sign-in.invalid/').catch(() => undefined)
        await page.close()
        return context
      }
    },
  }) as unknown as PlaywrightBrowserLike

async function inPlainChromium(t: TestContext, held: readonly Held[]) {
  const { own, sites, arrivals, sockets } = await apps(t)
  const context = await (await launchedBrowser(t)).newContext()
  await context.addCookies(
    recordsOf(held).map(({ issuedSameSite: _issued, ...cookie }) => ({
      ...{ sameSite: 'Lax' as const },
      ...cookie,
    })),
  )
  const seen = await seenBy(await context.newPage(), own)
  assert.equal(sockets.length, 4)
  assert.ok(sites.near)
  return { seen, arrivals }
}

async function inScanBrowser(t: TestContext, persona: PersonaCase['persona'], runId: string) {
  const { own, sites, arrivals, sockets } = await apps(t)
  const origins = [own, sites.near, sites.far]
  const viewer = {
    ...{ id: 'p_viewer', handle: 'viewer', roleLabel: 'viewer', tenantRef: 'org-a' },
    ...{ privilege: 'member', originAllowlist: origins, canaryMarkers: [] },
    ...persona,
  } as unknown as ResolvedPersona
  const grant = {
    ...makeLabGrant(own, { tier: 3, personas: new Map([['viewer', viewer]]) }),
    canRead: (o: string) => origins.includes(o),
    scopePolicy: { mode: 'ephemeral_lab', targetOrigins: origins, runId },
    isStateChangeApproved: () => ({ kind: 'approved' }),
  } as unknown as Grant
  const scoped = new ScopedBrowser(new SealedRunBroker({ rejectUnauthorized: false }), {
    launchBrowser: async () => signedInToTheProxy(await launchedBrowser(t)),
  })
  t.after(() => scoped.close())
  const recorded: unknown[] = []
  const runtime = bindLiveSeamBrowser(scoped, grant, origins, ex => {
    recorded.push(ex)
    return 'ex'
  })
  assert.ok(runtime !== null)
  const page = await runtime.openLivePage(persona === null ? 'anonymous' : 'viewer', {
    signal: new AbortController().signal,
    universe: CANONICAL_LOGIN,
    quiesceOf: HOP_LEASE_ONLY,
    requestGuard: UNGUARDED_REQUESTS,
    dialogNonces: () => ['scanBrowserCredentialsNonce0123456789abc'],
    entry: { kind: 'navigate' },
    jar: { jar: 'lease' },
    ...PLAIN_LIVE_PAGE,
  })
  t.after(() => page.close())
  const asked = page.waitForRequest(r => r.url().endsWith('/near/include_exact/exact'))
  const seen = await seenBy(page as unknown as Page, own)
  // The host's marker cookies: no app received one, and neither a script nor the record sees one.
  assert.equal(cookieNames((await asked).headers().cookie), '')
  assert.equal(sockets.length, 4)
  assert.deepEqual([...new Set(sockets)], [''], 'a socket leaves without a marker')
  assert.doesNotMatch(JSON.stringify(recorded), /\bm[0-9a-f]{24}[sln]\b/)
  return { seen, arrivals }
}

/**
 * Chromium shows a `no-cors` request alike in the default mode and with `include`, though only the second carries
 * cookies. The scan browser sends the read without them and the write with them; the page reads neither answer.
 */
const UNTOLD = [
  ['no_cors_include', 'none'],
  ['no_cors_post', 'those of include'],
] as const

describe('the cookies of a cross-origin request', () => {
  for (const [at, { name, persona, held }] of CASES.entries())
    test(`${name}: the scan browser sends, reads and stores what plain Chromium does`, async t => {
      const [plain, scan] = await Promise.all([
        inPlainChromium(t, held),
        inScanBrowser(t, persona, `run-cors-credentials-${at}`),
      ])
      // The reference is no empty one: it tells the modes and the sites apart.
      assert.equal(plain.seen.near.default_star, '[]')
      assert.notEqual(plain.seen.near.include_exact, '[]')
      assert.notEqual(plain.seen.near.include_exact, plain.seen.far.include_exact)
      for (const site of ['near', 'far'])
        for (const [name, cookies] of UNTOLD) {
          const [asked, include] = [`${site} ${name}`, `${site} include_exact`]
          assert.equal(plain.arrivals[asked], cookies === 'none' ? plain.arrivals[include] : '')
          assert.equal(scan.arrivals[asked], cookies === 'none' ? '' : plain.arrivals[include])
          for (const { arrivals } of [plain, scan]) delete arrivals[asked]
        }
      assert.deepEqual(scan.arrivals, plain.arrivals)
      assert.deepEqual(scan.seen, plain.seen)
    })
})
