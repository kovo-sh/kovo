/**
 * Cross-site tests on a lab app whose policy says `upgrade-insecure-requests`, in a real Chromium: the framed page's script
 * loads and its form is sent over plain HTTP, while the wire record, the clickjacking proof and a script's
 * `response.headers()` all keep the policy the app sent. A target that is no approved lab is left alone.
 *
 * The app is a loopback server under the plain name of a service (the one name lookup is answered here): a name that
 * `kovo lab boot` gives never leads to this computer. Cases skip, with the launch
 * error, when this node has no Playwright Chromium.
 */
import assert from 'node:assert/strict'
import dns from 'node:dns/promises'
import http from 'node:http'
import { syncBuiltinESMExports } from 'node:module'
import type { AddressInfo } from 'node:net'
import { before, describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { crossSiteHostNow } from '../src/server/boundary/browser/browser-witness-wire-ledger.ts'
import {
  openCrossSiteLiveOrigin,
  type CrossSiteLiveOrigin,
  type CrossSiteOriginPageSession,
} from '../src/server/boundary/browser/cross-site-browser-session.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import type { PersonaCookieRecord } from '../src/server/boundary/custody/vault-bundle.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import type { CrossSiteWireLog } from '../src/server/core/ports/browser-witness.ts'
import {
  judgeCrossSiteClickjacking,
  type CrossSiteClickjackingArm,
} from '../src/server/verify/coding-prove/prove-cross-site-clickjacking.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const LAB_HOST = 'shop-web'
const realLookup = dns.lookup
dns.lookup = (async (host: string, options: never) =>
  host === LAB_HOST
    ? [{ address: '127.0.0.1', family: 4 }]
    : await realLookup(host, options)) as typeof dns.lookup
syncBuiltinESMExports()

const CSP = 'content-security-policy'
const UPGRADE = 'upgrade-insecure-requests'
const PAGE = '<!doctype html><title>account</title><main></main><script src="/app.js"></script>'
const APP_JS = `document.querySelector('main').innerHTML = '<form method="post" action="/archive" style="margin:0">' +
  '<button style="width:300px;height:100px">Archive</button></form>'`

/** A lab app whose account page is empty until its script drew the form; `policies` = its CSP lines, one per header. */
async function startApp(t: TestContext, policies: readonly string[]) {
  const seen: string[] = []
  const server = http.createServer((req, res) => {
    req.resume()
    seen.push(`${req.method} ${req.url}`)
    if (req.url === '/app.js')
      return void res.writeHead(200, { 'content-type': 'text/javascript' }).end(APP_JS)
    res.setHeader(CSP, policies)
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end(req.method === 'POST' ? '<p>Archived</p>' : PAGE)
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(async () => {
    server.closeAllConnections()
    await new Promise(resolve => server.close(resolve))
  })
  return { origin: `http://${LAB_HOST}:${(server.address() as AddressInfo).port}`, seen }
}

async function openCrossSite(
  t: TestContext,
  origin: string,
  allowLocalLab: boolean,
): Promise<CrossSiteLiveOrigin> {
  const cookie: PersonaCookieRecord = {
    ...{ name: 'sid', value: 'lab-session-0123456789abcdef', domain: LAB_HOST, path: '/' },
    ...{ secure: false, httpOnly: true, sameSite: 'Lax', issuedSameSite: 'Lax' },
  }
  const session = { headerType: 'cookie', value: '', adapterUsed: 'test' }
  const owner = {
    ...{ authKind: 'login', secret: '', originAllowlist: [] },
    session: { ...session, bundle: { cookies: [cookie] } },
  }
  const grant = makeLabGrant(origin, { allowLocalLab }) as unknown as Grant
  const teardown = new AbortController()
  const opened = await openCrossSiteLiveOrigin(
    {
      ...{ targetOrigin: origin, universe: CANONICAL_LOGIN, upstreams: new Map() },
      ...{ cookieSource: { kind: 'persona_baseline' }, signal: teardown.signal },
      custody: { kind: 'guarded', admit: async () => undefined },
    },
    { ...grant, personas: new Map([['owner', owner]]) } as unknown as Grant,
    new RequestBroker(),
  )
  if (opened.kind !== 'open') throw new Error(opened.reason)
  // An aborted origin closes at once: a script Chromium asks for at https never settles its page.
  t.after(async () => {
    teardown.abort()
    await opened.close()
  })
  const frame = `<iframe src="${origin}/account" width="400" height="160"></iframe>`
  opened.setRoutes(new Map([['/', { status: 200, headerEntries: [], body: frame }]]))
  return opened
}

/** The recorded policy lines of every document the target answered at `path`, and whether each record is sealed. */
function recordedPolicies(log: CrossSiteWireLog, url: string) {
  assert.equal(log.kind, 'lossless')
  return log.exchanges
    .filter(({ exchange }) => exchange.url === url && exchange.resourceType === 'document')
    .map(({ exchange: { sealed, responseHeaders } }) => {
      if (responseHeaders.kind !== 'lossless') return { sealed, policies: 'truncated' }
      const names = responseHeaders.lines.map(l => l.name.toLowerCase())
      assert.deepEqual(
        names.filter(n => n.startsWith('x-kovo-')),
        [],
        'the host line is no part of the record',
      )
      const policies = responseHeaders.lines.filter(l => l.name.toLowerCase() === CSP)
      return { sealed, policies: policies.map(l => l.value) }
    })
}

const readback = (stateDigest: string) => {
  const sent = crossSiteHostNow()
  return { lossless: true, stateDigest, hostSpan: { sent, done: crossSiteHostNow() } }
}
/** Let the host clock pass, so two facts taken in a row never share a stamp. */
const tick = () => new Promise(resolve => setTimeout(resolve, 5))

/**
 * SYNTHETIC: `session` with the two `Sec-Fetch-*` request lines added to its framed document. Chromium sends none to a
 * plain-HTTP origin other than loopback, and the kernel refuses a load without them before it reads the framing policy, so
 * on its own no such lab confirms. Every response line is the recorded one.
 */
function withFetchMetadata(session: CrossSiteOriginPageSession): CrossSiteOriginPageSession {
  const added = [
    { name: 'Sec-Fetch-Site', value: 'cross-site' },
    { name: 'Sec-Fetch-Dest', value: 'iframe' },
  ]
  const wireLog = (): CrossSiteWireLog => {
    const log = session.wireLog()
    const exchanges = log.exchanges.map(entry => {
      const { requestHeaders } = entry.exchange
      if (requestHeaders.kind !== 'lossless') return entry
      const lines = [...requestHeaders.lines, ...added]
      const exchange = { ...entry.exchange, requestHeaders: { ...requestHeaders, lines } }
      return { ...entry, exchange }
    })
    return { ...log, exchanges }
  }
  return { ...session, wireLog }
}

/**
 * One arm: the page that frames the target, and one click in the frame. Its state is given, not read: over plain HTTP no
 * session cookie rides into a cross-site frame, so this app cannot tell the owner's click from anyone's.
 */
async function framedClick(
  xs: CrossSiteLiveOrigin,
  persona: string | null,
  after: string,
  click: (page: CrossSiteOriginPageSession['page']) => Promise<void>,
) {
  const session = await xs.newPage(persona, AbortSignal.timeout(30_000), { kind: 'unarmed' })
  const beforeReadback = readback('state-0')
  await tick()
  let stability: ReturnType<typeof readback> | null = null
  session.setBeforeClickHook(async () => {
    await tick()
    stability = readback('state-0')
    await tick()
  })
  await session.page.goto(`${xs.origin}/`, { timeout: 10_000 })
  await click(session.page)
  await session.drain()
  await tick()
  const arm: CrossSiteClickjackingArm = {
    ...{ session: withFetchMetadata(session), beforeReadback, afterReadback: readback(after) },
    actions: () => ['click'],
  }
  return { arm, session, stability }
}

describe('cross-site tests on a lab app that asks browsers for https (real Chromium)', () => {
  let missing: string | null = null
  before(async () => {
    try {
      const options = buildPlaywrightChromiumLaunchOptions()
      await (await launchPlaywrightChromium<{ close(): Promise<void> }>(options)).close()
    } catch (err) {
      missing = `no Playwright Chromium on this node: ${String(err)}`
    }
  })

  for (const [what, policies, reasonCode] of [
    ['alone', [UPGRADE], 'confirmed'],
    ['beside frame-ancestors', [`frame-ancestors http:; ${UPGRADE}`], 'confirmed'],
    ['in a header of its own beside frame-ancestors', [UPGRADE, 'frame-ancestors *'], 'confirmed'],
    // Chromium shows this frame, and the kernel takes no host list as proof: only the recorded policy can refuse it.
    [
      'beside a frame-ancestors host list',
      [`${UPGRADE}; frame-ancestors http://*.invalid`],
      'clickjacking_framing_refused',
    ],
  ] as const)
    test(`the framed page works, and the proof reads the policy as sent (${what})`, async t => {
      if (missing !== null) return t.skip(missing)
      const app = await startApp(t, policies)
      const xs = await openCrossSite(t, app.origin, true)
      const click = (page: CrossSiteOriginPageSession['page']) =>
        page.frameLocator('iframe').getByRole('button').click({ timeout: 5_000 })
      const twin = await framedClick(xs, null, 'state-0', click)
      const victim = await framedClick(xs, 'owner', 'state-1', click)
      const once = ['GET /account', 'GET /app.js', 'POST /archive']
      assert.deepEqual(
        app.seen.filter(line => once.includes(line)),
        [...once, ...once],
      )
      const sent = [{ sealed: true, policies: [policies.join(', ')] }]
      for (const { session } of [twin, victim]) {
        assert.deepEqual(recordedPolicies(session.wireLog(), `${app.origin}/account`), sent)
        assert.deepEqual(recordedPolicies(session.wireLog(), `${app.origin}/archive`), sent)
      }
      const judged = judgeCrossSiteClickjacking(
        {
          ...{ targetOrigin: app.origin, embedderOrigin: xs.origin },
          ...{ victim: victim.arm, twin: twin.arm, preClickStabilityReadback: victim.stability },
        },
        evaluate => evaluate(),
      )
      assert.equal(judged.reasonCode, reasonCode, JSON.stringify(judged))
    })

  test("clean twin: frame-ancestors 'none' beside the directive still refuses the frame", async t => {
    if (missing !== null) return t.skip(missing)
    const policy = `${UPGRADE}; frame-ancestors 'none'`
    const app = await startApp(t, [policy])
    const xs = await openCrossSite(t, app.origin, true)
    const onFrame = (page: CrossSiteOriginPageSession['page']) => page.locator('iframe').click()
    const twin = await framedClick(xs, null, 'state-0', onFrame)
    const victim = await framedClick(xs, 'owner', 'state-1', onFrame)
    const [recorded] = recordedPolicies(victim.session.wireLog(), `${app.origin}/account`)
    assert.deepEqual(recorded?.policies, [policy])
    const judged = judgeCrossSiteClickjacking(
      {
        ...{ targetOrigin: app.origin, embedderOrigin: xs.origin },
        ...{ victim: victim.arm, twin: twin.arm, preClickStabilityReadback: victim.stability },
      },
      evaluate => evaluate(),
    )
    assert.equal(judged.confirmed, false)
    assert.match(judged.reasonCode, /clickjacking_(framed_document_unsealed|framing_refused)/)
    assert.ok(!app.seen.includes('POST /archive'))
  })

  test('a target page opened by itself works, and a script reads the policy as sent', async t => {
    if (missing !== null) return t.skip(missing)
    const app = await startApp(t, [UPGRADE])
    const xs = await openCrossSite(t, app.origin, true)
    const { page } = await xs.newPage(null, AbortSignal.timeout(30_000), { kind: 'unarmed' })
    const response = await page.goto(`${app.origin}/account`, { timeout: 10_000 })
    const headers = response?.headers() ?? {}
    assert.equal(headers[CSP], UPGRADE)
    assert.ok(!Object.keys(headers).some(name => name.startsWith('x-kovo-')))
    const posted = page.waitForResponse(r => r.request().method() === 'POST')
    await page.getByRole('button').click({ timeout: 5_000 })
    assert.equal((await posted).headers()[CSP], UPGRADE)
    assert.ok(app.seen.includes('POST /archive'))
  })

  test(
    'a target that is no approved lab is unchanged: its page keeps the directive',
    { timeout: 30_000 },
    async t => {
      if (missing !== null) return t.skip(missing)
      const app = await startApp(t, [UPGRADE])
      const xs = await openCrossSite(t, app.origin, false)
      const session = await xs.newPage(null, AbortSignal.timeout(30_000), { kind: 'unarmed' })
      await session.page.goto(`${xs.origin}/`, { waitUntil: 'commit' })
      const secureScript = `${app.origin.replace('http:', 'https:')}/app.js`
      const asked = () => session.wireLog().exchanges.some(e => e.exchange.url === secureScript)
      const recorded = () => recordedPolicies(session.wireLog(), `${app.origin}/account`)
      while (!asked() || recorded()[0]?.sealed !== true) await tick()
      assert.deepEqual(recorded(), [{ sealed: true, policies: [UPGRADE] }])
      assert.deepEqual(app.seen, ['GET /account'], 'Chromium asked for the script at https')
    },
  )
})
