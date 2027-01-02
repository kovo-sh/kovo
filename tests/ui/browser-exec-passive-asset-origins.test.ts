/**
 * UI tier (real Chromium) twin of the backend `tests/browser-exec-passive-asset-origins.test.ts` gate contract.
 * Document-referenced passive subresources (real Chromium + real `RequestBroker` over loopback): a target page
 * whose widget is a `<script src>` on a SECOND origin only renders (and executes a planted attestation call) when the
 * scoped browser admits that exact referenced URL as a credential-free passive GET. Pins:
 *   - vulnerable widget: the armed probe attests, its clean control (same page, no payload) does not, and the asset
 *     origin sees zero cookies / `Authorization`; the widget is fetched once and both arms run its SHA-256-pinned bytes;
 *   - escaped clean twin (same second-origin pattern, text-only widget): never attests (0 FP);
 *   - an unreferenced third-party origin and an unreferenced URL on the referenced origin stay refused and are reported
 *     in the visit's `subresources.denied` (0 FP);
 *   - an SRI `integrity` mismatch is refused fail-closed (the vulnerable widget never runs), a matching one loads;
 *   - an unarmed (no C-8 nonce) visit keeps refusing the referenced widget.
 */
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { existsSync } from 'node:fs'
import type { IncomingHttpHeaders, RequestListener } from 'node:http'
import { after, before, describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { chromium, type Browser } from 'playwright-core'
import {
  KOVO_EXECUTION_ATTESTATION_BINDING,
  ScopedBrowser,
} from '../../src/server/boundary/browser/scoped-browser.ts'
import type {
  BrowserVisitResult,
  PlaywrightBrowserLike,
} from '../../src/server/boundary/browser/scoped-browser-types.ts'
import type { Grant } from '../../src/server/boundary/transport/broker.ts'
import { listenDisposable, type DisposableListener } from '../helpers/disposable.ts'
import { withEnv } from '../helpers/with-env.ts'
import { assertLayoutGates } from './_gates.ts'
import { CANONICAL_LOGIN } from '../../src/server/broker-session-isolation.ts'
import { UNGUARDED_REQUESTS } from '../helpers/unguarded-requests.ts'
import { SealedRunBroker } from '../helpers/sealed-run-broker.ts'

/** Renders `data-x` as markup (vulnerable) — the planted attestation call executes when the widget runs. */
const VULN_WIDGET = `document.getElementById('w').innerHTML = document.getElementById('w').dataset.x;`
/** Renders `data-x` as text (escaped clean twin). */
const SAFE_WIDGET = `document.getElementById('w').textContent = document.getElementById('w').dataset.x;`
const sri = (body: string) => `sha384-${createHash('sha384').update(body, 'utf8').digest('base64')}`

let target = ''
let asset = ''
let foreign = ''
const assetHits = new Map<string, number>()
const assetHeaders: IncomingHttpHeaders[] = []
let foreignHits = 0
const listeners: DisposableListener[] = []
let chrome: Browser | null = null
/** Listeners close in this file's own `after` (registered once, below). */
const hook: Pick<TestContext, 'after'> = { after: () => undefined }

const attr = (s: string) => s.replace(/&/g, '&amp;').replace(/"/g, '&quot;')

function page(widget: string, payload: string, extra = ''): string {
  return (
    `<html><body><div id="w" data-x="${attr(payload)}"></div>` +
    `<script src="${asset}${widget}"${extra}></script></body></html>`
  )
}

async function listen(handler: RequestListener): Promise<string> {
  const l = await listenDisposable(hook, handler, { host: '127.0.0.1' })
  listeners.push(l)
  return l.origin
}

/** One real Chromium for every visit: each isolated visit opens (and closes) its own context on it. */
function sharedChromium(): PlaywrightBrowserLike {
  assert.ok(chrome)
  const shared = chrome
  return {
    newContext: options => shared.newContext(options) as never,
    isConnected: () => shared.isConnected(),
    close: async () => undefined,
  }
}

before(async () => {
  const executable = chromium.executablePath()
  assert.ok(existsSync(executable), `Playwright chromium not installed at ${executable}`)
  chrome = await chromium.launch()
  asset = await listen((req, res) => {
    const path = req.url ?? '/'
    assetHits.set(path, (assetHits.get(path) ?? 0) + 1)
    assetHeaders.push(req.headers)
    const body = path.startsWith('/safe') ? SAFE_WIDGET : VULN_WIDGET
    // Every refetch would differ by a trailing comment: pinned arms must see the FIRST bytes only.
    const n = assetHits.get(path)
    res.writeHead(200, {
      'content-type': 'application/javascript',
      'access-control-allow-origin': '*',
    })
    res.end(`${body}\n// fetch ${n}`)
  })
  foreign = await listen((_req, res) => {
    foreignHits += 1
    res.writeHead(200, { 'content-type': 'application/javascript' }).end(VULN_WIDGET)
  })
  target = await listen((req, res) => {
    const url = new URL(req.url ?? '/', target)
    const p = url.searchParams.get('p') ?? 'hello'
    res.setHeader('set-cookie', 'sid=target-session-secret; Path=/')
    res.setHeader('content-type', 'text/html; charset=utf-8')
    switch (url.pathname) {
      case '/vuln':
        return void res.end(page('/widget.js', p))
      case '/clean':
        return void res.end(page('/safe-widget.js', p))
      case '/unarmed':
        return void res.end(page('/unarmed-widget.js', p))
      case '/sri-bad':
        return void res.end(
          page('/sri-widget.js', p, ` integrity="${sri('tampered')}" crossorigin="anonymous"`),
        )
      case '/sri-ok':
        return void res.end(
          page(
            '/sri-ok-widget.js',
            p,
            ` integrity="${sri(`${VULN_WIDGET}\n// fetch 1`)}" crossorigin="anonymous"`,
          ),
        )
      case '/unref':
        // Inline code (never a document reference) pulls an unreferenced origin and an unreferenced asset URL.
        return void res.end(
          `<html><body><div id="w" data-x="${attr(p)}"></div><script>` +
            `for (const u of ['${foreign}/widget.js', '${asset}/unlisted.js']) {` +
            ` const s = document.createElement('script'); s.src = u; document.body.appendChild(s) }` +
            `</script></body></html>`,
        )
      default:
        res.statusCode = 404
        return void res.end()
    }
  })
})

after(async () => {
  await chrome?.close()
  for (const l of listeners) await l.close()
})

function grantFor(origin: string): Grant {
  return {
    origin,
    tier: 2,
    maxRpsPerOrigin: 1000,
    allowLocalLab: true,
    canRead: o => o === origin,
    audit: () => undefined,
  }
}

const nonce = () => randomBytes(24).toString('base64url')
const plant = (n: string) =>
  `<img src="/missing.png" onerror="${KOVO_EXECUTION_ATTESTATION_BINDING}('${n}')">`

async function visit(
  browser: ScopedBrowser,
  grant: Grant,
  path: string,
  n: string,
): Promise<BrowserVisitResult> {
  return browser.visitPage(
    {
      runId: null,
      universe: CANONICAL_LOGIN,
      requestGuard: UNGUARDED_REQUESTS,
      origin: target,
      pathAndQuery: path,
      attestationNonce: n,
      waitAfterLoadMs: 150,
      timeoutMs: 8_000,
    },
    grant,
    AbortSignal.timeout(10_000),
  )
}

const attested = (r: BrowserVisitResult) => r.attestation?.verified === true

describe('document-referenced passive subresources', () => {
  test('second-origin widget: probe attests, control and escaped twin do not; credential-free and pinned', async () => {
    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const browser = new ScopedBrowser(new SealedRunBroker({ rejectUnauthorized: false }), {
        launchBrowser: async () => sharedChromium(),
      })
      try {
        const grant = grantFor(target)
        const n = nonce()
        const probe = await visit(browser, grant, `/vuln?p=${encodeURIComponent(plant(n))}`, n)
        const control = await visit(browser, grant, '/vuln', n)
        const twin = await visit(browser, grant, `/clean?p=${encodeURIComponent(plant(n))}`, n)

        assert.equal(
          attested(probe),
          true,
          'the referenced second-origin widget ran the planted call',
        )
        assert.equal(attested(control), false, 'no payload, no attestation')
        assert.equal(attested(twin), false, 'escaped clean twin never attests (0 FP)')
        // Fetched once (read-through pin); both arms ran the same SHA-256-pinned bytes.
        assert.equal(assetHits.get('/widget.js'), 1)
        const probePin = probe.subresources?.pinned.find(p => p.href === `${asset}/widget.js`)
        const controlPin = control.subresources?.pinned.find(p => p.href === `${asset}/widget.js`)
        assert.ok(probePin && controlPin)
        assert.equal(probePin.sha256, controlPin.sha256)
        assert.equal(
          probePin.sha256,
          createHash('sha256').update(`${VULN_WIDGET}\n// fetch 1`).digest('hex'),
        )
        assert.ok((probe.subresources?.documentBytes ?? 0) > 0)
        assert.deepEqual(probe.subresources?.denied, [])
        // Zero target cookies / Authorization on any asset hop.
        for (const h of assetHeaders) {
          assert.equal(h.cookie, undefined)
          assert.equal(h.authorization, undefined)
        }
        // Layout gate on the rendered fixture (a direct, ungated page: after every wire assertion above).
        assert.ok(chrome)
        const fixture = await chrome.newPage()
        await fixture.goto(`${target}/vuln`)
        await assertLayoutGates(fixture, { label: 'passive-asset fixture /vuln' })
        await fixture.close()
      } finally {
        await browser.close()
      }
    })
  })

  test('unreferenced origins and URLs stay refused and are reported in subresources.denied', async () => {
    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const browser = new ScopedBrowser(new SealedRunBroker({ rejectUnauthorized: false }), {
        launchBrowser: async () => sharedChromium(),
      })
      try {
        const n = nonce()
        const r = await visit(
          browser,
          grantFor(target),
          `/unref?p=${encodeURIComponent(plant(n))}`,
          n,
        )
        assert.equal(attested(r), false)
        assert.equal(foreignHits, 0, 'an unreferenced third-party origin never receives a request')
        assert.equal(
          assetHits.get('/unlisted.js'),
          undefined,
          'unreferenced URL on a known origin refused',
        )
        const denied = new Map(r.subresources?.denied.map(d => [d.origin, d.count]))
        assert.ok((denied.get(foreign) ?? 0) >= 1, JSON.stringify(r.subresources))
        assert.ok((denied.get(asset) ?? 0) >= 1, JSON.stringify(r.subresources))
        assert.ok(r.blockedOrigins.includes(foreign))
        // An unarmed (non-attested) visit never admits document-referenced third-party code.
        const unarmed = await browser.visitPage(
          {
            runId: null,
            universe: CANONICAL_LOGIN,
            requestGuard: UNGUARDED_REQUESTS,
            origin: target,
            pathAndQuery: '/unarmed',
            waitAfterLoadMs: 50,
            timeoutMs: 8_000,
          },
          grantFor(target),
          AbortSignal.timeout(10_000),
        )
        assert.equal(assetHits.get('/unarmed-widget.js'), undefined)
        assert.ok(unarmed.subresources?.denied.some(d => d.origin === asset))
      } finally {
        await browser.close()
      }
    })
  })

  test('SRI integrity mismatch is refused fail-closed; a matching digest loads', async () => {
    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const browser = new ScopedBrowser(new SealedRunBroker({ rejectUnauthorized: false }), {
        launchBrowser: async () => sharedChromium(),
      })
      try {
        const grant = grantFor(target)
        const n = nonce()
        const bad = await visit(browser, grant, `/sri-bad?p=${encodeURIComponent(plant(n))}`, n)
        assert.equal(attested(bad), false, 'tampered widget bytes never run (0 FP)')
        assert.ok(bad.subresources?.denied.some(d => d.origin === asset))
        assert.deepEqual(bad.subresources?.pinned, [])
        const ok = await visit(browser, grant, `/sri-ok?p=${encodeURIComponent(plant(n))}`, n)
        assert.equal(attested(ok), true, 'an SRI-verified widget loads and runs')
      } finally {
        await browser.close()
      }
    })
  })
})
