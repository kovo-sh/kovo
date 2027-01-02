/**
 * Mode 2 cross-site infrastructure calibration: loopback-proxy virtual upstreams (fixed loopback dial, 421 on a
 * misdirected `Host`, no CONNECT to plain HTTP, a sibling port such as `kovo-xs-*.invalid:6379` refused, no
 * `Proxy-Authorization` forwarded), the ephemeral P-256 CA / leaf, strict persona cookie seeding, the Mode 2 launch
 * guard, and real Chromium: the SameSite matrix on a cross-site fetch, a bad HTTPS target cert still failing
 * (`ignoreHTTPSErrors: false`), the OOPIF CDP witness (ExtraInfo + two-stage hit-test + trusted `postMessage`), and
 * `page.route()` forbidden. Real-Chromium cases skip (with the launch error) only when this node has no Playwright
 * Chromium; loopback only.
 */
import { viewportPoint } from '../src/server/boundary/browser/cross-site-cdp-witness.ts'
import assert from 'node:assert/strict'
import { X509Certificate } from 'node:crypto'
import http from 'node:http'
import https from 'node:https'
import type { AddressInfo, Socket } from 'node:net'
import { connect } from 'node:net'
import { after, before, describe, test } from 'node:test'

import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import {
  crossSiteSeedCookies,
  openCrossSiteBrowserSession,
  type CrossSiteBrowserSession,
} from '../src/server/boundary/browser/cross-site-browser-session.ts'
import {
  crossSiteVirtualScheme,
  mintCrossSiteCertificates,
  mintCrossSiteVirtualHost,
} from '../src/server/boundary/browser/cross-site-proxy.ts'
import {
  buildCrossSitePlaywrightChromiumLaunchOptions,
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import type { BrowserSeedCookie } from '../src/server/boundary/browser/scoped-browser.ts'
import {
  custodyCookieOfRecord,
  recordOfCustodyCookie,
} from '../src/server/boundary/custody/session-snapshot-codec.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { createCrossSiteLoopbackProxy } from '../src/server/boundary/browser/cross-site-proxy.ts'
import { CANONICAL_TARGET_DIAL } from '../src/server/core/ports/universe-dial.ts'
import type { EgressLoopbackProxy } from '../src/server/boundary/egress/gateway-types.ts'

// ---------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------

interface Recorded {
  readonly path: string
  readonly cookie: string | null
  readonly proxyAuthorization: string | null
}

async function listen(server: http.Server | https.Server): Promise<number> {
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return (server.address() as AddressInfo).port
}

function closeServer(server: http.Server | https.Server): Promise<void> {
  server.closeAllConnections()
  return new Promise(resolve => server.close(() => resolve()))
}

const FRAME_PAGE = `<!doctype html><meta charset="utf-8">
<style>body{margin:0}#target-btn{position:absolute;left:10px;top:10px;width:120px;height:40px}</style>
<button id="target-btn">transfer</button>
<script>parent.postMessage('frame-ready', '*')</script>`

/** Loopback target: records every request's Cookie, serves an OOPIF page, a redirect, and a JSON read. */
async function startTarget(): Promise<{
  origin: string
  seen: Recorded[]
  close: () => Promise<void>
}> {
  const seen: Recorded[] = []
  const server = http.createServer((req, res) => {
    seen.push({
      path: req.url ?? '',
      cookie: req.headers.cookie ?? null,
      proxyAuthorization: req.headers['proxy-authorization'] ?? null,
    })
    if (req.url === '/frame') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
      return void res.end(FRAME_PAGE)
    }
    if (req.url?.startsWith('/redirect?to=')) {
      res.writeHead(302, { location: decodeURIComponent(req.url.slice('/redirect?to='.length)) })
      return void res.end()
    }
    res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' })
    res.end('{"ok":true}')
  })
  const port = await listen(server)
  return { origin: `http://127.0.0.1:${port}`, seen, close: () => closeServer(server) }
}

const cookie = (name: string, extra: Partial<BrowserSeedCookie>): BrowserSeedCookie => ({
  name,
  value: `${name}-value`,
  domain: '127.0.0.1',
  path: '/',
  ...extra,
})

let chromiumGap: string | null = null
before(async () => {
  try {
    const browser = await launchPlaywrightChromium<{ close(): Promise<void> }>(
      buildPlaywrightChromiumLaunchOptions({ env: process.env }),
    )
    await browser.close()
  } catch (err) {
    chromiumGap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})

// ---------------------------------------------------------------------------------------------
// Unit: certificates, scheme, seeding, launch guard
// ---------------------------------------------------------------------------------------------

describe('cross-site origin primitives (unit)', () => {
  test('ephemeral ECDSA P-256 CA (cA, pathlen:0) issues a serverAuth leaf for the virtual host only', () => {
    const host = mintCrossSiteVirtualHost()
    assert.match(host, /^kovo-xs-[0-9a-f]{16}\.invalid$/)
    const { ca, leaf } = mintCrossSiteCertificates(host)
    const caCert = new X509Certificate(ca.der)
    const leafCert = new X509Certificate(leaf.der)
    assert.equal(caCert.ca, true)
    assert.equal(leafCert.ca, false)
    assert.equal(caCert.publicKey.asymmetricKeyDetails?.namedCurve, 'prime256v1')
    assert.ok(caCert.verify(caCert.publicKey), 'self-signed CA')
    assert.ok(leafCert.verify(caCert.publicKey), 'leaf signed by the session CA')
    assert.ok(leafCert.checkIssued(caCert))
    assert.equal(leafCert.checkHost(host), host)
    assert.equal(leafCert.checkHost('127.0.0.1'), undefined)
    assert.deepEqual(leafCert.keyUsage, ['1.3.6.1.5.5.7.3.1'])
    const other = mintCrossSiteCertificates(host)
    assert.ok(
      !leafCert.verify(new X509Certificate(other.ca.der).publicKey),
      'a fresh CA per launch',
    )
  })

  test('HTTPS virtual origin for https and loopback http targets; plain HTTP only for a non-loopback http alias', () => {
    assert.equal(crossSiteVirtualScheme(new URL('https://app.example.test')), 'https:')
    assert.equal(crossSiteVirtualScheme(new URL('http://127.0.0.1:3000')), 'https:')
    assert.equal(crossSiteVirtualScheme(new URL('http://localhost:3000')), 'https:')
    assert.equal(crossSiteVirtualScheme(new URL('http://mock-idp:8080')), 'http:')
  })

  test('strict seeding: Lax/Strict/None+Secure kept, omitted -> explicit Lax, None without Secure and foreign-keyed Partitioned dropped', () => {
    const target = new URL('http://127.0.0.1:9')
    const chips = (name: string, extra: Partial<BrowserSeedCookie>) =>
      cookie(name, { secure: true, sameSite: 'None', partitioned: true, ...extra })
    const { seeds, dropped } = crossSiteSeedCookies(
      [
        cookie('lax', { sameSite: 'Lax', httpOnly: true }),
        cookie('strict', { sameSite: 'Strict' }),
        cookie('none_secure', { sameSite: 'None', secure: true, httpOnly: true }),
        cookie('omitted', {}),
        cookie('none_plain', { sameSite: 'None' }),
        chips('chips', {}),
        chips('chips_own', { partitionKey: 'http://127.0.0.1' }),
        chips('chips_foreign', { partitionKey: 'https://embedder.example' }),
        chips('chips_plain', { secure: false, sameSite: 'Lax' }),
        cookie('expired', { expires: Date.now() - 60_000 }),
        { ...cookie('other_host', {}), domain: 'other.example.test' },
      ].map(custodyCookieOfRecord),
      target,
    )
    assert.deepEqual(
      seeds.map(c => [c.name, c.sameSite, c.secure, c.httpOnly ?? false]),
      [
        ['lax', 'Lax', false, true],
        ['strict', 'Strict', false, false],
        ['none_secure', 'None', true, true],
        ['omitted', 'Lax', false, false],
        ['chips', 'None', true, false],
        ['chips_own', 'None', true, false],
      ],
    )
    for (const seed of seeds) {
      const own = seed.name.startsWith('chips')
      assert.equal(seed.partitionKey, own ? 'http://127.0.0.1' : undefined, seed.name)
      assert.equal(seed._crHasCrossSiteAncestor, own ? false : undefined, seed.name)
    }
    assert.deepEqual(dropped, [
      { name: 'none_plain', reason: 'samesite_none_without_secure' },
      { name: 'chips_foreign', reason: 'partitioned' },
      { name: 'chips_plain', reason: 'partitioned' },
      { name: 'expired', reason: 'expired' },
    ])
  })

  test('persona cookies: issued bundle first; a static Cookie persona only for an allowlisted origin', () => {
    const target = new URL('http://127.0.0.1:9/api/me')
    const issued = cookie('sid', { sameSite: 'None', secure: true })
    const bundle = {
      authKind: 'login',
      secret: 'pw',
      originAllowlist: [],
      session: { bundle: { cookies: [issued] } },
    }
    const held = (persona: unknown) =>
      new RequestBroker()
        .effectiveCrossSiteCookies({ persona: 'owner' }, target, {
          personas: new Map(persona === undefined ? [] : [['owner', persona]]),
        } as unknown as Grant)
        .map(recordOfCustodyCookie)
    assert.deepEqual(held(bundle), [issued])
    const staticPersona = (allow: string[], authKind = 'cookie') =>
      ({
        authKind,
        secret: 'sid=s-1; csrftoken=t-2',
        originAllowlist: allow,
        session: null,
      }) as never
    assert.deepEqual(held(staticPersona(['http://127.0.0.1:9'])), [
      { name: 'sid', value: 's-1', domain: '127.0.0.1', path: '/' },
      { name: 'csrftoken', value: 't-2', domain: '127.0.0.1', path: '/' },
    ])
    assert.deepEqual(held(staticPersona(['http://127.0.0.1:10'])), [])
    assert.deepEqual(held(staticPersona(['http://127.0.0.1:9'], 'bearer')), [])
    assert.deepEqual(held(undefined), [])
  })

  test('launchPlaywrightChromium rejects the SPKI allowlist outside a Mode 2 launch', async () => {
    const pin = { kind: 'cross_site_ca_spki' as const, spkiSha256Base64: `${'A'.repeat(43)}=` }
    const launched: string[][] = []
    const launcher = async (opts: { args: string[] }) => (launched.push(opts.args), {})
    const mode2 = buildCrossSitePlaywrightChromiumLaunchOptions(pin)
    await launchPlaywrightChromium(mode2, launcher)
    assert.ok(
      launched[0]?.includes(`--ignore-certificate-errors-spki-list=${pin.spkiSha256Base64}`),
    )
    const forged = { ...mode2, args: [...mode2.args] }
    await assert.rejects(
      launchPlaywrightChromium(forged, launcher),
      /outside a Mode 2 cross-site launch/,
    )
    const plain = buildPlaywrightChromiumLaunchOptions()
    await assert.rejects(
      launchPlaywrightChromium(
        { ...plain, args: [...plain.args, '--ignore-certificate-errors'] },
        launcher,
      ),
      /--ignore-certificate-errors/,
    )
    assert.throws(
      () => buildCrossSitePlaywrightChromiumLaunchOptions({ ...pin, spkiSha256Base64: 'x,y' }),
      /cross_site_spki_pin_invalid/,
    )
    assert.equal(launched.length, 1)
    const http2 = buildCrossSitePlaywrightChromiumLaunchOptions(null)
    assert.ok(
      !http2.args.some(a => a.startsWith('--ignore-certificate-errors')),
      'plain-HTTP Mode 2 adds no TLS override',
    )
  })
})

// ---------------------------------------------------------------------------------------------
// Gateway: virtual upstreams
// ---------------------------------------------------------------------------------------------

/** One raw HTTP/1.1 exchange against the loopback proxy (status line + head only). */
function rawProxy(proxy: EgressLoopbackProxy, request: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket: Socket = connect(proxy.port, '127.0.0.1')
    let buf = ''
    socket.on('data', chunk => {
      buf += chunk.toString('latin1')
      if (buf.includes('\r\n\r\n')) {
        socket.destroy()
        resolve(buf)
      }
    })
    socket.on('error', reject)
    socket.on('close', () => resolve(buf))
    socket.write(request.replaceAll('\n', '\r\n'))
  })
}

describe('loopback proxy virtual upstreams', () => {
  const cleanups: Array<() => Promise<void>> = []
  after(async () => {
    for (const c of cleanups.reverse()) await c()
  })

  test('dials only the registered loopback port; 421 / sibling port / CONNECT-to-HTTP fail closed', async () => {
    const target = await startTarget()
    cleanups.push(target.close)
    const virtualSeen: Recorded[] = []
    const virtual = http.createServer((req, res) => {
      virtualSeen.push({
        path: req.url ?? '',
        cookie: null,
        proxyAuthorization: req.headers['proxy-authorization'] ?? null,
      })
      res.writeHead(200, { 'content-type': 'text/plain' }).end(`virtual ${req.headers.host}`)
    })
    const virtualPort = await listen(virtual)
    cleanups.push(() => (virtual.closeAllConnections(), closeServer(virtual)))
    const host = mintCrossSiteVirtualHost()
    const proxy = await createCrossSiteLoopbackProxy(
      new URL(target.origin),
      {
        targetDial: CANONICAL_TARGET_DIAL,
        virtualUpstreams: new Map([
          [
            `http://${host}:80`,
            { host: '127.0.0.1' as const, port: virtualPort, allowConnect: false },
          ],
        ]),
      },
      { kind: 'unobserved' },
      { kind: 'read_only' },
      () => false,
    )
    cleanups.push(() => proxy.close())
    const auth = `Proxy-Authorization: ${proxy.authorizationHeader}\n`

    const ok = await rawProxy(proxy, `GET http://${host}/doc HTTP/1.1\nHost: ${host}\n${auth}\n`)
    assert.match(ok, /^HTTP\/1\.1 200/)
    assert.deepEqual(virtualSeen, [{ path: '/doc', cookie: null, proxyAuthorization: null }])

    const misdirected = await rawProxy(
      proxy,
      `GET http://${host}/doc HTTP/1.1\nHost: other.invalid\n${auth}\n`,
    )
    assert.match(misdirected, /^HTTP\/1\.1 421/)
    assert.match(misdirected, /virtual_upstream_misdirected/i)

    const sibling = await rawProxy(
      proxy,
      `GET http://${host}:6379/ HTTP/1.1\nHost: ${host}:6379\n${auth}\n`,
    )
    assert.match(sibling, /^HTTP\/1\.1 403/)
    assert.match(sibling, /virtual_upstream_port_mismatch/i)

    const tunnel = await rawProxy(proxy, `CONNECT ${host}:80 HTTP/1.1\nHost: ${host}:80\n${auth}\n`)
    assert.match(tunnel, /^HTTP\/1\.1 403/)
    assert.match(tunnel, /virtual_upstream_connect_denied/i)

    const siblingTunnel = await rawProxy(
      proxy,
      `CONNECT ${host}:6379 HTTP/1.1\nHost: ${host}:6379\n${auth}\n`,
    )
    assert.match(siblingTunnel, /^HTTP\/1\.1 403/)

    const unauthenticated = await rawProxy(
      proxy,
      `GET http://${host}/doc HTTP/1.1\nHost: ${host}\n\n`,
    )
    assert.match(unauthenticated, /^HTTP\/1\.1 407/)
    assert.equal(
      virtualSeen.length,
      1,
      'only the one admitted request reached the virtual upstream',
    )
  })
})

// ---------------------------------------------------------------------------------------------
// Real Chromium: Mode 2 session
// ---------------------------------------------------------------------------------------------

describe('Mode 2 cross-site Chromium session (real Chromium)', () => {
  const cleanups: Array<() => Promise<void>> = []
  after(async () => {
    for (const c of cleanups.reverse()) await c()
  })

  async function open(
    targetOrigin: string,
    seeds: readonly BrowserSeedCookie[],
  ): Promise<CrossSiteBrowserSession> {
    const session = await openCrossSiteBrowserSession({
      target: new URL(targetOrigin),
      virtualHost: mintCrossSiteVirtualHost(),
      seeds,
      origin: {
        scheme: crossSiteVirtualScheme(new URL(targetOrigin)),
        universe: CANONICAL_LOGIN,
        extraUpstreams: new Map(),
        custody: { kind: 'read_only' },
        isLabOrigin: () => false,
        wsCookies: { kind: 'unobserved' },
      },
      signal: AbortSignal.timeout(30_000),
    })
    assert.equal(session.kind, 'open', JSON.stringify(session))
    if (session.kind !== 'open') throw new Error('unreachable')
    cleanups.push(() => session.close())
    return session
  }

  test('SameSite matrix on a real cross-site fetch: only None+Secure rides; omitted is Lax; page.route forbidden', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const target = await startTarget()
    cleanups.push(target.close)
    const { seeds } = crossSiteSeedCookies(
      [
        cookie('lax', { sameSite: 'Lax' }),
        cookie('strict', { sameSite: 'Strict' }),
        cookie('none_secure', { sameSite: 'None', secure: true, httpOnly: true }),
        cookie('omitted', {}),
        cookie('none_plain', { sameSite: 'None' }),
      ].map(custodyCookieOfRecord),
      new URL(target.origin),
    )
    const session = await open(target.origin, seeds)
    assert.match(session.canaryOrigin, /^https:\/\/kovo-xs-[0-9a-f]{16}\.invalid$/)
    assert.equal(await session.page.evaluate(() => location.origin), session.canaryOrigin)
    assert.equal(
      await session.page.evaluate(() => document.cookie),
      '',
      'no cookie on the virtual origin',
    )
    const url = `${target.origin}/api/read`
    const outcome = await session.page.evaluate(
      u =>
        fetch(u, { credentials: 'include', mode: 'no-cors' }).then(
          () => 'sent',
          e => String(e),
        ),
      url,
    )
    assert.equal(outcome, 'sent')
    assert.deepEqual(
      target.seen.filter(r => r.path === '/api/read').map(r => r.cookie),
      ['none_secure=none_secure-value'],
    )
    // The page's promise settles before CDP reports the response that ties the ExtraInfo to this one hop.
    await session.witness.drain(AbortSignal.timeout(5_000))
    const extra = session.witness.requests().find(r => r.url === url && r.extraInfoSeen)
    assert.ok(extra, 'Network.requestWillBeSentExtraInfo observed for the cross-site read')
    assert.deepEqual(extra.attachedCookieNames, ['none_secure'])
    assert.deepEqual(extra.blockedCookies.map(b => b.name).sort(), ['lax', 'omitted', 'strict'])
    assert.ok(
      !JSON.stringify(session.witness.requests()).includes('-value'),
      'cookie values never leave CDP',
    )
    assert.throws(
      () => session.page.route('**/*', () => undefined),
      /cross_site_page_route_forbidden/,
    )
    assert.throws(
      () => session.page.context().route('**/*', () => undefined),
      /cross_site_page_route_forbidden/,
    )
  })

  test('a redirect to the virtual host on a sibling port (:6379) is refused by the proxy', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const target = await startTarget()
    cleanups.push(target.close)
    const session = await open(target.origin, [])
    const sibling = `${session.canaryOrigin}:6379/`
    const viaRedirect = `${target.origin}/redirect?to=${encodeURIComponent(sibling)}`
    const outcome = await session.page.evaluate(
      u =>
        fetch(u, { mode: 'no-cors' }).then(
          () => 'reached',
          e => `error:${String(e)}`,
        ),
      viaRedirect,
    )
    assert.match(outcome, /^error:TypeError/)
    const direct = await session.page.evaluate(
      u =>
        fetch(u, { mode: 'no-cors' }).then(
          () => 'reached',
          e => `error:${String(e)}`,
        ),
      sibling,
    )
    assert.match(direct, /^error:TypeError/)
  })

  test('ignoreHTTPSErrors stays false: an untrusted HTTPS target certificate fails while the virtual origin loads', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { ca, leaf } = mintCrossSiteCertificates('127.0.0.1')
    const pem = (der: Buffer) =>
      `-----BEGIN CERTIFICATE-----\n${der.toString('base64')}\n-----END CERTIFICATE-----\n`
    const bad = https.createServer(
      { key: leaf.key.export({ type: 'pkcs8', format: 'pem' }), cert: pem(leaf.der) + pem(ca.der) },
      (_req, res) => res.writeHead(200).end('should never be read'),
    )
    const port = await listen(bad)
    cleanups.push(() => (bad.closeAllConnections(), closeServer(bad)))
    const origin = `https://127.0.0.1:${port}`
    const session = await open(origin, [])
    assert.equal(await session.page.evaluate(() => document.title), 'kovo cross-site canary')
    const outcome = await session.page.evaluate(
      u =>
        fetch(u, { mode: 'no-cors' }).then(
          () => 'reached',
          e => `error:${String(e)}`,
        ),
      `${origin}/`,
    )
    assert.match(outcome, /^error:TypeError/)
  })

  test('OOPIF witness: auto-attached target, frame ExtraInfo, two-stage hit-test, trusted postMessage only', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const target = await startTarget()
    cleanups.push(target.close)
    const session = await open(target.origin, [
      cookie('none_secure', { sameSite: 'None', secure: true }),
    ])
    const { page, witness } = session
    await page.evaluate(src => {
      const frame = document.createElement('iframe')
      frame.src = src
      frame.style.cssText = 'position:absolute;left:0;top:0;width:400px;height:300px;border:0'
      document.body.style.margin = '0'
      document.body.append(frame)
      return new Promise(resolve => frame.addEventListener('load', resolve, { once: true }))
    }, `${target.origin}/frame`)
    const frame = page.frames().find(f => f.url() === `${target.origin}/frame`)
    assert.ok(
      frame,
      'the cross-site iframe loaded (the paused OOPIF was instrumented, then resumed)',
    )
    const log = witness.messageLog()
    assert.equal(log.kind, 'complete', JSON.stringify(log))

    const inFrame = `${target.origin}/api/in-frame`
    assert.equal(await frame.evaluate(u => fetch(u).then(r => r.status), inFrame), 200)
    await page.evaluate(() => new Promise(r => setTimeout(r, 50)))
    const oopifReq = witness.requests().find(r => r.url === inFrame)
    assert.ok(oopifReq, JSON.stringify(witness.requests()))
    assert.equal(oopifReq.target, 'oopif')
    assert.equal(oopifReq.extraInfoSeen, true)
    assert.deepEqual(
      oopifReq.attachedCookieNames,
      ['none_secure'],
      'a same-site frame request carries its cookie',
    )

    const hit = await witness.hitTest(viewportPoint(40, 25))
    assert.equal(hit.kind, 'hit', JSON.stringify(hit))
    if (hit.kind === 'hit') {
      assert.equal(hit.controlComputed.nodeName, 'IFRAME')
      assert.deepEqual(hit.iframeComputed, { nodeName: 'BUTTON', elementId: 'target-btn' })
    }
    const outside = await witness.hitTest(viewportPoint(600, 500))
    assert.deepEqual([outside.kind, outside.kind === 'miss' && outside.stage], ['miss', 'control'])

    await frame.evaluate(() => parent.postMessage('from-frame', '*'))
    await page.evaluate(() =>
      window.dispatchEvent(
        new MessageEvent('message', { data: 'forged', origin: 'https://forged.test' }),
      ),
    )
    await page.evaluate(() => new Promise(r => setTimeout(r, 100)))
    const messages = witness.messageLog().messages.filter(m => m.target === 'page')
    assert.ok(
      messages.some(m => m.isTrusted && m.origin === target.origin),
      JSON.stringify(messages),
    )
    assert.ok(
      messages.some(m => !m.isTrusted && m.origin === 'https://forged.test'),
      'script-dispatched is untrusted',
    )
    assert.ok(!messages.some(m => m.isTrusted && m.origin === 'https://forged.test'))
  })
})
