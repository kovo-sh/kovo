/**
 * Redirects to a lab's faked vendor hosts never leave the lab, in a real headless Chromium.
 *
 * Playwright hands only the first URL of a redirect chain to request routing, so the app's `307` to
 * `https://billing.stripe.com` and every portal `303` after it reach Chromium's own network. The lab vendor relay
 * (`browser/lab-vendor-relay.ts`) closes that below routing: the context's loopback proxy sends every connection to a
 * declared vendor host to the relay, which sends it through the lab gate. These tests launch the production scan
 * browser launch (`launchChromium`, pinned to the relay CA) with no route handler at all, so every hop below is a
 * native Chromium navigation: app `307` -> vendor `303` chain, meta refresh, a form post, script navigation and a
 * subresource. A last test pairs a routed first request with unrouted redirect hops on one vendor session.
 *
 * Outer edges only: a 127.0.0.1 CONNECT proxy stands in for the lab gate, a 127.0.0.1 HTTPS server (its leaf issued
 * by the CLI's real lab CA code) for the Emulate sidecar's front, and the proxy's DNS resolver for the real vendor's
 * public address: every name it is asked for is recorded, so a direct connection attempt to a vendor host is seen.
 */
import { admitAnyForward, noLabTarget } from '../helpers/admit-any-forward.ts'
import assert from 'node:assert/strict'
import http from 'node:http'
import https from 'node:https'
import net from 'node:net'
import type { AddressInfo } from 'node:net'
import { join, resolve } from 'node:path'
import { after, before, describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import type { Browser, BrowserContext } from 'playwright-core'
import type { LabVendorRoutes } from '../../src/domain.ts'
import { CANONICAL_TARGET_DIAL } from '../../src/server/core/ports/universe-dial.ts'
import { EgressGateway } from '../../src/server/boundary/egress/gateway.ts'
import type { EgressLoopbackProxy } from '../../src/server/boundary/egress/gateway.ts'
import type { VirtualUpstreamMap } from '../../src/server/boundary/egress/gateway-virtual-upstream.ts'
import { answerLabVendorHop } from '../../src/server/boundary/egress/lab-vendor-hop.ts'
import {
  LabVendorSession,
  matchLabVendorHost,
} from '../../src/server/boundary/egress/lab-vendor-route.ts'
import type { LabVendorRefusal } from '../../src/server/boundary/egress/lab-vendor-route.ts'
import { newHardenedBrowserContext } from '../../src/server/boundary/browser/launch.ts'
import {
  openLabVendorRelay,
  withLabVendorRelay,
} from '../../src/server/boundary/browser/lab-vendor-relay.ts'
import { launchChromium } from '../../src/server/boundary/browser/scoped-browser-launch-guards.ts'
import { asRawCallerHeaders } from '../../src/server/core/http/header-planes.ts'

const ROOT = resolve(import.meta.dirname, '..', '..')
const labCa = await import(pathToFileURL(join(ROOT, 'packages', 'cli', 'src', 'lab-ca.mjs')).href)
const layer = (file: string) =>
  import(pathToFileURL(join(ROOT, 'packages', 'cli', 'assets', 'emulate-compat', file)).href)
const { loadFixes } = await layer('layer.mjs')
const { createProxy } = await layer('proxy.mjs')
const { signatureV4 } = await layer('s3/signature.mjs')

const CHECKOUT = 'checkout.stripe.com'
const PORTAL = 'billing.stripe.com'
const S3_BUCKET_HOST = 'app-a-uploads.s3.us-east-1.amazonaws.com'
const S3_KEY = { accessKeyId: 'KOVOFAKEBROWSER', secretAccessKey: 'kovofakebrowser' }
const VENDOR_HOSTS = [CHECKOUT, PORTAL, S3_BUCKET_HOST]
const PERSONA_TOKEN = 'persona-bearer-token-7Qz'
const PERSONA_COOKIE = 'persona-session-cookie-0001'
const PERSONA_PASSWORD = 'persona-password-Zx81'
const NAV_TIMEOUT_MS = 15_000

interface SeenRequest {
  readonly method: string
  readonly host: string
  readonly path: string
  readonly headers: http.IncomingHttpHeaders
  readonly body: string
}

/** The compatibility layer's real S3 fake, as the lab's HTTPS front hands it a connection. */
async function startS3Fake(): Promise<http.Server> {
  const seed = { aws: { s3: { buckets: [{ name: 'app-a-uploads' }] } } }
  const env = {
    KOVO_S3_ACCESS_KEY_ID: S3_KEY.accessKeyId,
    KOVO_S3_SECRET_ACCESS_KEY: S3_KEY.secretAccessKey,
  }
  const fixes = await loadFixes(['aws'], seed, { env, log: () => {}, fronted: [] })
  // Port 1 is Emulate: the S3 fake never forwards to it.
  return createProxy({ service: 'aws', upstreamPort: 1, fixes: fixes.get('aws'), log: () => {} })
}

/** A presigned PUT the way an app's server hands one to its page. */
function presignedPut(): string {
  const amzDate = new Date().toISOString().replace(/[-:]|\.\d+/g, '')
  const query = new URLSearchParams({
    'X-Amz-Algorithm': 'AWS4-HMAC-SHA256',
    'X-Amz-Credential': `${S3_KEY.accessKeyId}/${amzDate.slice(0, 8)}/us-east-1/s3/aws4_request`,
    'X-Amz-Date': amzDate,
    'X-Amz-Expires': '60',
    'X-Amz-SignedHeaders': 'host',
  })
  const { signature } = signatureV4({
    request: {
      method: 'PUT',
      path: '/a.png',
      search: `?${query}`,
      headers: new Headers({ host: S3_BUCKET_HOST }),
    },
    signedHeaders: ['host'],
    payload: 'UNSIGNED-PAYLOAD',
    amzDate,
    region: 'us-east-1',
    secret: S3_KEY.secretAccessKey,
  })
  return `https://${S3_BUCKET_HOST}/a.png?${query}&X-Amz-Signature=${signature}`
}

/** The fake vendor front (Emulate's HTTPS front, a lab-CA leaf) and the stand-in lab gate CONNECT proxy before it. */
async function startLab() {
  const ca = labCa.createLabCa('app-a', Date.now())
  const leaf = labCa.issueLeaf(ca, VENDOR_HOSTS, Date.now())
  const seen: SeenRequest[] = []
  const s3 = await startS3Fake()
  const front = https.createServer({ key: leaf.key, cert: leaf.cert }, (req, res) => {
    if (req.headers.host === S3_BUCKET_HOST) return void s3.emit('request', req, res)
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const host = String(req.headers.host)
      const path = req.url ?? '/'
      seen.push({
        method: req.method ?? '',
        host,
        path,
        headers: req.headers,
        body: Buffer.concat(chunks).toString(),
      })
      const page = (title: string) => {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
        res.end(`<!doctype html><title>${title}</title><p>${title}</p>`)
      }
      const redirect = (status: number, location: string, extra: Record<string, string> = {}) => {
        res.writeHead(status, { location, ...extra })
        res.end()
      }
      if (host === PORTAL && path === '/p/session/bps_1')
        return redirect(303, '/p/login', { 'set-cookie': '__portal=p1; Path=/; Secure; HttpOnly' })
      if (host === PORTAL && path === '/p/login') {
        // The portal's own session cookie must come back to it (kept host-side by the vendor session).
        if (req.headers.cookie !== '__portal=p1') return page('portal lost its session')
        return redirect(303, `https://${CHECKOUT}/c/pay/cs_1`)
      }
      if (host === CHECKOUT && path === '/c/pay/cs_1') return page('fake checkout')
      if (host === CHECKOUT && path === '/c/pay/cs_1/confirm' && req.method === 'POST')
        return redirect(303, '/c/pay/cs_1/done')
      if (host === CHECKOUT && path === '/c/pay/cs_1/done') return page('payment confirmed')
      if (host === CHECKOUT && path === '/pixel.gif') {
        res.writeHead(200, { 'content-type': 'image/gif' })
        return res.end(
          Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64'),
        )
      }
      res.writeHead(404)
      res.end()
    })
  })
  await new Promise<void>(r => front.listen(0, '127.0.0.1', r))
  const frontPort = (front.address() as AddressInfo).port
  const connects: string[] = []
  const tunnels = new Set<net.Socket>()
  const gate = http.createServer((_req, res) => res.writeHead(400).end())
  gate.on('connect', (req, socket: net.Socket, head: Buffer) => {
    connects.push(String(req.url))
    tunnels.add(socket)
    const [host, port] = String(req.url).split(':')
    if (!VENDOR_HOSTS.includes(String(host)) || port !== '443') {
      socket.end('HTTP/1.1 403 Forbidden\r\nconnection: close\r\n\r\n')
      return
    }
    const upstream = net.connect(frontPort, '127.0.0.1', () => {
      tunnels.add(upstream)
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      if (head.length > 0) upstream.write(head)
      upstream.pipe(socket).pipe(upstream)
    })
    upstream.on('error', () => socket.destroy())
    socket.on('error', () => upstream.destroy())
  })
  await new Promise<void>(r => gate.listen(0, '127.0.0.1', r))
  const routes: LabVendorRoutes = {
    kind: 'gate',
    proxy: { host: '127.0.0.1', port: (gate.address() as AddressInfo).port },
    caPem: ca.cert,
    hosts: VENDOR_HOSTS.map(host => ({ host, vendor: 'stripe', label: 'Stripe' })),
  }
  return {
    routes,
    seen,
    connects,
    close: async () => {
      for (const s of tunnels) s.destroy()
      gate.closeAllConnections()
      front.closeAllConnections()
      await Promise.all([new Promise(r => gate.close(r)), new Promise(r => front.close(r))])
    },
  }
}

/** The lab app (plain HTTP on loopback): every way a page leaves for a faked vendor host. */
async function startApp() {
  const server = http.createServer((req, res) => {
    const html = (body: string) => {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      res.end(`<!doctype html><title>app</title>${body}`)
    }
    switch (req.url) {
      case '/billing':
        res.writeHead(307, { location: `https://${PORTAL}/p/session/bps_1` })
        return res.end()
      case '/meta':
        return html(`<meta http-equiv="refresh" content="0;url=https://${CHECKOUT}/c/pay/cs_1">`)
      case '/form':
        return html(
          `<form method="post" action="https://${CHECKOUT}/c/pay/cs_1/confirm"><input name="note" value="hello">` +
            '</form><script>document.forms[0].submit()</script>',
        )
      case '/leak':
        return html(
          `<form method="post" action="https://${CHECKOUT}/c/pay/cs_1/confirm">` +
            `<input name="pw" value="${PERSONA_PASSWORD}"></form><script>document.forms[0].submit()</script>`,
        )
      case '/script':
        return html(
          `<img src="https://${CHECKOUT}/pixel.gif" onload="location.assign('https://${PORTAL}/p/session/bps_1')">`,
        )
      case '/upload':
        return html(`<script>
          const file = new File([new Uint8Array([137, 80, 255, 0]), '100%zz'], 'a.png', { type: 'image/png' })
          fetch(${JSON.stringify(presignedPut())}, { method: 'PUT', body: file })
            .then(r => { document.title = 'upload ' + r.status }, e => { document.title = 'upload ' + e })
        </script>`)
      default:
        res.writeHead(404)
        return res.end()
    }
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return {
    origin,
    close: () => {
      server.closeAllConnections()
      return new Promise(r => server.close(r))
    },
  }
}

let chromiumGap: string | null = null
let browser: Browser | null = null
before(async () => {
  try {
    browser = (await launchChromium({ env: process.env })) as unknown as Browser
  } catch (err) {
    chromiumGap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})
after(async () => {
  await browser?.close()
})

describe('redirects to faked vendor hosts never leave the lab (real Chromium)', () => {
  const closers: Array<() => Promise<unknown>> = []
  after(async () => {
    for (const close of closers.reverse()) await close()
  })

  /** Names the proxy's DNS resolver was asked for: the stand-in for the real vendor's public address. */
  const resolved: string[] = []

  /**
   * A lab context exactly as the scan browser builds one: the app's exact-origin loopback proxy plus `upstreams`
   * (the relay's, or none for the control), a persona `Authorization` header on every request, the persona's cookie.
   */
  async function labContext(
    app: { origin: string },
    upstreams: VirtualUpstreamMap,
    extraOrigins: string[] = [],
  ) {
    const origins = new Set([app.origin, ...extraOrigins])
    const proxy: EgressLoopbackProxy = await EgressGateway.createLoopbackProxy({
      targetDial: CANONICAL_TARGET_DIAL,
      admitForward: admitAnyForward,
      labTargetOrigin: noLabTarget,
      allowLocalLab: true,
      allowLoopbackOrigin: o => o === app.origin,
      allowLocalLabOrigin: o => o === app.origin,
      allowOrigin: o =>
        origins.has(o) || {
          allowed: false,
          reason: `proxy admits only ${[...origins].join(', ')}`,
        },
      allowConnectPort: (port, host) => port === 443 && extraOrigins.includes(`https://${host}`),
      resolveHost: async host => {
        resolved.push(host)
        return ['127.0.0.1']
      },
      virtualUpstreams: upstreams,
    })
    const context = await newHardenedBrowserContext<BrowserContext>(browser!, {
      ignoreHTTPSErrors: false,
      javaScriptEnabled: true,
      serviceWorkers: 'block',
      proxy: proxy.proxyConfig,
      extraHTTPHeaders: { authorization: `Bearer ${PERSONA_TOKEN}` },
    })
    await context.addCookies([{ name: 'sid', value: PERSONA_COOKIE, url: app.origin }])
    return { proxy, context }
  }

  async function relayedLab() {
    const lab = await startLab()
    const app = await startApp()
    const session = new LabVendorSession()
    const refusals: Array<{ url: string; code: LabVendorRefusal }> = []
    const relay = await openLabVendorRelay(lab.routes, {
      custody: { session, secrets: () => [PERSONA_PASSWORD, PERSONA_TOKEN, PERSONA_COOKIE] },
      signal: new AbortController().signal,
      onRefused: (url, code) => refusals.push({ url: url.href, code }),
    })
    const { proxy, context } = await labContext(app, relay.upstreams)
    const relayed = withLabVendorRelay(proxy, relay)
    closers.push(lab.close, app.close, () => relayed.close())
    closers.push(() => context.close())
    return { lab, app, session, refusals, context }
  }

  function assertCredentialless(seen: readonly SeenRequest[]) {
    assert.ok(seen.length > 0, 'the fake vendor was reached')
    for (const req of seen) {
      assert.equal(
        req.headers.authorization,
        undefined,
        `no persona Authorization reaches ${req.host}${req.path}`,
      )
      assert.ok(
        !String(req.headers.cookie ?? '').includes(PERSONA_COOKIE),
        `no persona cookie reaches ${req.path}`,
      )
      assert.ok(!req.body.includes(PERSONA_PASSWORD), `no persona password reaches ${req.path}`)
    }
  }

  const assertNoVendorLookup = () =>
    assert.deepEqual(
      resolved.filter(host => VENDOR_HOSTS.includes(host)),
      [],
      'the proxy never resolved a vendor host: no direct connection toward the real vendor',
    )

  test('app 307 -> vendor 303 chain -> second vendor host: every hop goes through the lab gate', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { lab, app, context } = await relayedLab()
    const page = await context.newPage()
    const res = await page.goto(`${app.origin}/billing`, { timeout: NAV_TIMEOUT_MS })
    assert.equal(page.url(), `https://${CHECKOUT}/c/pay/cs_1`)
    assert.equal(res?.status(), 200)
    assert.equal(await page.title(), 'fake checkout')
    assert.deepEqual(
      lab.seen.map(r => `${r.method} ${r.host}${r.path}`),
      [`GET ${PORTAL}/p/session/bps_1`, `GET ${PORTAL}/p/login`, `GET ${CHECKOUT}/c/pay/cs_1`],
    )
    assert.ok(lab.connects.includes(`${PORTAL}:443`) && lab.connects.includes(`${CHECKOUT}:443`))
    assert.ok(lab.connects.every(c => c === `${PORTAL}:443` || c === `${CHECKOUT}:443`))
    assert.equal(
      lab.seen[1]?.headers.cookie,
      '__portal=p1',
      "the portal's own cookie comes back to it only",
    )
    assert.equal(lab.seen[2]?.headers.cookie, undefined, 'another vendor host never gets it')
    assertCredentialless(lab.seen)
    assertNoVendorLookup()
  })

  test('a page uploads a file to a presigned S3 URL: preflight and PUT reach the lab S3 fake', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { lab, app, refusals, context } = await relayedLab()
    const page = await context.newPage()
    await page.goto(`${app.origin}/upload`, { timeout: NAV_TIMEOUT_MS })
    await page.waitForFunction(() => document.title.startsWith('upload '), null, {
      timeout: NAV_TIMEOUT_MS,
    })
    assert.equal(await page.title(), 'upload 200', JSON.stringify(refusals))
    assert.ok(lab.connects.includes(`${S3_BUCKET_HOST}:443`))
    assertNoVendorLookup()
  })

  test('a meta refresh, a form post and a script navigation after a vendor subresource all go through the lab gate', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { lab, app, context } = await relayedLab()
    const page = await context.newPage()

    await page.goto(`${app.origin}/meta`, { timeout: NAV_TIMEOUT_MS })
    await page.waitForURL(`https://${CHECKOUT}/c/pay/cs_1`, { timeout: NAV_TIMEOUT_MS })
    assert.equal(await page.title(), 'fake checkout')

    await page.goto(`${app.origin}/form`, { timeout: NAV_TIMEOUT_MS })
    await page.waitForURL(`https://${CHECKOUT}/c/pay/cs_1/done`, { timeout: NAV_TIMEOUT_MS })
    assert.equal(await page.title(), 'payment confirmed')
    const post = lab.seen.find(r => r.method === 'POST')
    assert.equal(post?.body, 'note=hello', 'the form body reached the fake vendor intact')

    await page.goto(`${app.origin}/script`, { timeout: NAV_TIMEOUT_MS })
    await page.waitForURL(`https://${CHECKOUT}/c/pay/cs_1`, { timeout: NAV_TIMEOUT_MS })
    assert.ok(
      lab.seen.some(r => r.host === CHECKOUT && r.path === '/pixel.gif'),
      'the vendor subresource loaded',
    )
    assert.ok(lab.seen.some(r => r.host === PORTAL && r.path === '/p/login'))
    assertCredentialless(lab.seen)
    assertNoVendorLookup()
  })

  test('a hop holding a persona secret is refused at the relay and never reaches any vendor', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { lab, app, refusals, context } = await relayedLab()
    const page = await context.newPage()
    const denied = page.waitForResponse(r => r.url() === `https://${CHECKOUT}/c/pay/cs_1/confirm`, {
      timeout: NAV_TIMEOUT_MS,
    })
    await page.goto(`${app.origin}/leak`, { timeout: NAV_TIMEOUT_MS })
    const res = await denied
    assert.equal(res.status(), 403)
    assert.equal(res.headers()['x-kovo-egress-denied'], 'persona_secret_in_request')
    assert.deepEqual(refusals, [
      { url: `https://${CHECKOUT}/c/pay/cs_1/confirm`, code: 'persona_secret_in_request' },
    ])
    assert.deepEqual(lab.seen, [], 'nothing reached the fake vendor')
    assertNoVendorLookup()
  })

  test('control: without the relay the same redirect leaves through the proxy toward the real vendor address', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const lab = await startLab()
    const app = await startApp()
    // The proxy admits the vendor host on its ordinary path, as a context that lets the redirect through would.
    const { proxy, context } = await labContext(app, new Map(), [`https://${PORTAL}`])
    closers.push(
      lab.close,
      app.close,
      () => proxy.close(),
      () => context.close(),
    )
    const before = resolved.length
    const page = await context.newPage()
    await page.goto(`${app.origin}/billing`, { timeout: NAV_TIMEOUT_MS }).catch(() => undefined)
    assert.ok(
      resolved.slice(before).includes(PORTAL),
      'the redirect hop is a direct connection attempt: the proxy resolved the real vendor name',
    )
    assert.deepEqual(lab.connects, [], 'and never went through the lab gate')
    resolved.splice(before)
  })

  test("a routed first request and the redirect hops after it share the context's vendor session", async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { lab, session, context } = await relayedLab()
    let routed = 0
    // The shape both production route handlers take: a vendor request routing sees is answered on the same session.
    await context.route('**/*', async route => {
      const url = new URL(route.request().url())
      const match = matchLabVendorHost(lab.routes, url)
      if (match.kind !== 'vendor') return route.abort('blockedbyclient')
      routed += 1
      await answerLabVendorHop(
        route,
        session,
        match,
        {
          method: route.request().method(),
          url,
          headers: asRawCallerHeaders(route.request().headers()),
          body: route.request().postDataBuffer(),
        },
        [PERSONA_PASSWORD],
        AbortSignal.timeout(NAV_TIMEOUT_MS),
      )
    })
    const page = await context.newPage()
    await page.goto(`https://${PORTAL}/p/session/bps_1`, { timeout: NAV_TIMEOUT_MS })
    assert.equal(page.url(), `https://${CHECKOUT}/c/pay/cs_1`)
    assert.equal(await page.title(), 'fake checkout')
    assert.equal(routed, 1, 'routing saw only the first URL; the relay carried the 303 hops')
    assert.equal(
      lab.seen[1]?.headers.cookie,
      '__portal=p1',
      'the cookie set on the routed answer came back on a relay hop',
    )
    assertCredentialless(lab.seen)
    assertNoVendorLookup()
  })
})
