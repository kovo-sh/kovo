/**
 * UI tier (real Chromium) twin of the backend `tests/browser-runtime-origin-attestation.test.ts` contract.
 * C-8 runtime-origin attestation against real Chromium: the attestor reads the invoking frame's security origin from
 * the browser host (CDP `Page.getFrameTree`), never from page-writable main-world `self.origin` (a `[Replaceable]`
 * attribute). A payload running in an opaque-origin document (`<iframe sandbox="allow-scripts" srcdoc>` or
 * `CSP: sandbox allow-scripts`) that overwrites `self.origin` with the target origin must never verify (0 FP), while
 * genuinely same-origin execution keeps verifying (0 FN).
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { after, before, describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { chromium } from 'playwright-core'
import type { Browser, Page } from 'playwright-core'

import { createHostExecutionAttestor } from '../../src/server/boundary/browser/scoped-browser.ts'
import { NO_PRIOR_NONCES } from '../../src/server/boundary/browser/scoped-browser-attestor.ts'
import type {
  BrowserExecutionAttestation,
  PlaywrightPage,
} from '../../src/server/boundary/browser/scoped-browser-types.ts'
import { listenDisposable } from '../helpers/disposable.ts'
import type { DisposableListener } from '../helpers/disposable.ts'
import { assertLayoutGates } from './_gates.ts'

const NONCE = 'kovo_att_runtime_origin_fixture_0123456789'
const SETTLED = 'kovo-binding-settled'
const SETTLE_MS = 10_000

/**
 * Payload: spoof `self.origin` to the target origin, present the nonce, then log once the call is dispatched. The CDP
 * `Runtime.addBinding` transport is fire-and-forget (returns nothing to the page), so the host drains its in-flight
 * ancestry reads before the snapshot.
 */
const payload = (origin: string, sink: string): string =>
  `<script>try { self.origin = ${JSON.stringify(origin)} } catch (e) {}` +
  `__kovoAttestExecution(${JSON.stringify(NONCE)}, ${JSON.stringify(sink)});` +
  `console.log(${JSON.stringify(SETTLED)})</script>`

const attr = (html: string): string => html.replaceAll('&', '&amp;').replaceAll('"', '&quot;')

function routes(origin: string): Record<string, { csp?: string; body: string }> {
  return {
    '/same-origin': { body: `<p>app</p>${payload(origin, 'legit:main')}` },
    '/same-origin-srcdoc': {
      body: `<iframe srcdoc="${attr(payload(origin, 'legit:srcdoc'))}"></iframe>`,
    },
    '/sandboxed-srcdoc': {
      body: `<iframe sandbox="allow-scripts" srcdoc="${attr(payload(origin, 'spoof:srcdoc'))}"></iframe>`,
    },
    // Same-URL siblings with differing security origins: the host cannot tell them apart, so it fails closed.
    '/mixed-srcdoc': {
      body:
        `<iframe srcdoc="<p>inert</p>"></iframe>` +
        `<iframe sandbox="allow-scripts" srcdoc="${attr(payload(origin, 'spoof:mixed'))}"></iframe>`,
    },
    '/csp-sandbox': { csp: 'sandbox allow-scripts', body: payload(origin, 'spoof:csp') },
    '/csp-sandbox-frame': { body: '<iframe src="/csp-sandbox"></iframe>' },
  }
}

let browser: Browser | null = null

before(async () => {
  if (existsSync(chromium.executablePath())) browser = await chromium.launch()
})
after(async () => {
  await browser?.close()
})

/** Loopback fixture app (torn down with the test). */
async function fixtureApp(t: TestContext): Promise<DisposableListener> {
  const server: DisposableListener = await listenDisposable(
    t,
    (req: IncomingMessage, res: ServerResponse) => {
      const route = routes(server.origin)[new URL(req.url ?? '/', server.origin).pathname]
      if (!route) {
        res.writeHead(404).end()
        return
      }
      res.writeHead(200, {
        'content-type': 'text/html',
        ...(route.csp ? { 'content-security-policy': route.csp } : {}),
      })
      res.end(route.body)
    },
  )
  return server
}

async function visit(
  server: DisposableListener,
  path: string,
): Promise<{ snap: BrowserExecutionAttestation; page: Page }> {
  assert.ok(browser)
  const attestor = createHostExecutionAttestor({
    now: Date.now,
    nonce: NONCE,
    expectedOrigin: server.origin,
    priorNonces: NO_PRIOR_NONCES,
  })
  const page = await browser.newPage()
  assert.deepEqual(await attestor.attachToPage(page as unknown as PlaywrightPage), {
    kind: 'attached',
  })
  const settled = page.waitForEvent('console', { predicate: m => m.text() === SETTLED })
  await page.goto(`${server.origin}${path}`)
  await settled
  await attestor.settleShortBinding(
    page as unknown as PlaywrightPage,
    AbortSignal.timeout(SETTLE_MS),
  )
  await assertLayoutGates(page, { label: `runtime-origin fixture ${path}` })
  return { snap: attestor.snapshot(), page }
}

describe('C-8 runtime origin is read from the browser host, not page-writable self.origin', () => {
  test('sandboxed srcdoc overwriting self.origin with the target origin never verifies', async t => {
    if (browser === null)
      return t.skip(`Playwright chromium not installed at ${chromium.executablePath()}`)
    const server = await fixtureApp(t)
    for (const path of ['/sandboxed-srcdoc', '/mixed-srcdoc']) {
      const { snap, page } = await visit(server, path)
      const sandboxed = page.frames().at(-1)
      assert.ok(sandboxed, path)
      assert.equal(sandboxed.url(), 'about:srcdoc', path)
      // The spoof took: main-world `self.origin` in the opaque frame names the target origin.
      assert.equal(await sandboxed.evaluate('self.origin'), server.origin, path)
      assert.equal(snap.verified, false, path)
      assert.equal(snap.callbackCount, 0, path)
      assert.equal(snap.rejectedAttempts, 1, path)
      assert.equal(snap.frameOrigin, null, path)
      await page.close()
    }
  })

  test('CSP sandbox allow-scripts document (top-level and framed) overwriting self.origin never verifies', async t => {
    if (browser === null)
      return t.skip(`Playwright chromium not installed at ${chromium.executablePath()}`)
    const server = await fixtureApp(t)
    for (const path of ['/csp-sandbox', '/csp-sandbox-frame']) {
      const { snap, page } = await visit(server, path)
      const csp = page.frames().find(f => f.url() === `${server.origin}/csp-sandbox`)
      assert.ok(csp, path)
      assert.equal(await csp.evaluate('self.origin'), server.origin, path)
      assert.equal(snap.verified, false, path)
      assert.equal(snap.rejectedAttempts, 1, path)
      assert.deepEqual(snap.callbacks, [], path)
      await page.close()
    }
  })

  test('genuine same-origin execution (main frame, fragment URL, unsandboxed srcdoc) still verifies', async t => {
    if (browser === null)
      return t.skip(`Playwright chromium not installed at ${chromium.executablePath()}`)
    const server = await fixtureApp(t)
    for (const [path, frameUrl] of [
      ['/same-origin', `${server.origin}/same-origin`],
      ['/same-origin#frag', `${server.origin}/same-origin#frag`],
      ['/same-origin-srcdoc', 'about:srcdoc'],
    ] as const) {
      const { snap, page } = await visit(server, path)
      assert.equal(snap.verified, true, path)
      assert.equal(snap.callbackCount, 1, path)
      assert.equal(snap.rejectedAttempts, 0, path)
      assert.equal(snap.frameOrigin, server.origin, path)
      assert.deepEqual(
        snap.callbacks?.map(c => [c.frameUrl, c.runtimeOrigin]),
        [[frameUrl, server.origin]],
        path,
      )
      await page.close()
    }
  })
})
