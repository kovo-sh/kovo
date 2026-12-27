/**
 * DJ-CBR-1a unmocked live chain: `CodingProveHost.runProofScript` -> `kovo.crossSite` + `xs.newPage` (auto-armed with
 * the round's host-minted `browserExecNonce`) -> real Chromium (Mode-2 virtual cross-site origin, OOPIF attestor +
 * isolated-world `postMessage` witness over CDP) -> sealed CDP wire records + receipts -> host B4 replay twin ->
 * `sealHostBrowserExecRound` -> `evaluateCausalProofWithKis` -> the untouched `browser_exec` kernel
 * (`messageGate` + `browser_sink`). Zero internal mocks: only the loopback target app and the Chromium launch are real
 * outer edges. A node without Playwright Chromium skips (never a silent pass).
 *
 * Cases: the framed TP, the popup TP (`todo`: an open popup arming race, below), and four clean twins that each pin
 * their exact rejection: same-origin-only receiver, M3 sandboxed opaque-origin receiver, M2 canary self-call, and M1
 * an execution delivered by the frame URL's `#fragment` beside a dropped message.
 */
import assert from 'node:assert/strict'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { openCrossSiteLiveOrigin } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { type Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { ProveBrowserBinding } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const PRINCIPAL_A = 'principal_a'

/**
 * How the loopback app's `/widget` page handles a `message` event: render any-origin data as HTML, render only
 * same-origin data, or drop a foreign message after rendering the page's own `#fragment` (the M1 leak channel).
 */
type Receiver = 'any_origin_html' | 'same_origin_only' | 'fragment_on_foreign_message'

interface App {
  readonly origin: string
  close(): Promise<void>
}

const HANDLERS: Record<Receiver, string> = {
  any_origin_html: 'out.innerHTML = String(e.data)',
  same_origin_only: 'if (e.origin !== location.origin) return; out.innerHTML = String(e.data)',
  fragment_on_foreign_message:
    'if (e.origin !== location.origin) { out.innerHTML = decodeURIComponent(location.hash.slice(1)); return }' +
    ' out.textContent = String(e.data)',
}

/** A target-origin widget; opened as a popup it tells its opener it is ready (the common popup-widget handshake). */
const widget = (receiver: Receiver): string =>
  '<!doctype html><meta charset="utf-8"><title>widget</title><main id="out"></main><script>' +
  'const out = document.getElementById("out");' +
  `addEventListener("message", e => { ${HANDLERS[receiver]} });` +
  'if (window.opener) window.opener.postMessage("ready", "*")</script>'

async function startApp(receiver: Receiver): Promise<App> {
  const server = http.createServer((req, res) => {
    if (req.url === '/widget') {
      res.writeHead(200, {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store',
      })
      res.end(widget(receiver))
      return
    }
    res.writeHead(404, { 'content-type': 'text/plain' })
    res.end('not found')
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  return {
    origin: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>(resolve => {
        server.close(() => resolve())
        server.closeAllConnections()
      }),
  }
}

function hostFor(app: App) {
  const grant = {
    tier: 1,
    canRead: (o: string) => o === app.origin,
    audit: () => undefined,
    personas: new Map(),
  } as unknown as Grant
  const unused = async (): Promise<never> => {
    throw new Error('unused in cross-site test')
  }
  const browserPort: ProveBrowserBinding = {
    kind: 'bound',
    forRound: () => ({ visitPage: unused, runSession: unused, openLivePage: unused }),
    crossOriginRead: { kind: 'unavailable', reason: 'test_unused' },
    crossSite: {
      kind: 'bound',
      open: req =>
        openCrossSiteLiveOrigin({ ...req, upstreams: new Map() }, grant, new RequestBroker()),
    },
  }
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'cross-site-postmessage-exec-live',
    targetOrigin: app.origin,
    browserPort,
    personas: attestedPersonas([
      { id: PRINCIPAL_A, tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (_persona, req) => {
      const res = await fetch(req.url, { method: req.method, headers: req.headers, body: req.body })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers.entries()),
        body: await res.text(),
      }
    },
  })
}

/** The round's nonce-calling payload and the target widget URL (shared by every cross-site page below). */
const PRELUDE = `
  const n = kovo.mint('browserExecNonce')
  const payload = '<img src=x onerror="__kovoAttestExecution(\\'' + n + '\\')">'
  const target = kovo.origin + '/widget'
`

/** An `<iframe>` embedder (optionally sandboxed) that posts `payload` to the framed widget once it loads. */
const framedScript = (opts: { readonly sandbox: boolean; readonly fragment: boolean }): string =>
  PRELUDE +
  `
  const src = ${opts.fragment ? "target + '#' + encodeURIComponent(payload)" : 'target'}
  const xs = await kovo.crossSite({
    '/': '<!doctype html><iframe id="f"${opts.sandbox ? ' sandbox="allow-scripts"' : ''} src="' + src + '"></iframe><script>' +
      'const f = document.getElementById("f");' +
      'f.addEventListener("load", () => f.contentWindow.postMessage(' + JSON.stringify(payload) + ', "*"))' +
      '</script>',
  })
  const page = await xs.newPage()
  await page.goto(xs.origin + '/')
  await page.waitForLoadState('networkidle')
`

/** The cross-site page frames the widget and posts it the nonce-calling payload once the frame loads. */
const POST_MESSAGE_SCRIPT = framedScript({ sandbox: false, fragment: false })

/** The cross-site page opens the widget as a popup and posts it the payload once the popup says it is ready. */
const POPUP_SCRIPT =
  PRELUDE +
  `
  const xs = await kovo.crossSite({
    '/': '<!doctype html><script>' +
      'const w = window.open(' + JSON.stringify(target) + ');' +
      'addEventListener("message", e => { if (e.data === "ready") w.postMessage(' + JSON.stringify(payload) + ', "*") })' +
      '</script>',
  })
  const page = await xs.newPage()
  const [popup] = await Promise.all([page.waitForEvent('popup'), page.goto(xs.origin + '/')])
  await popup.locator('#out img').waitFor({ state: 'attached' })
  await popup.waitForLoadState('networkidle')
`

/**
 * Open host gap (not an FP: the round fails closed). A popup is attached when Chromium creates it, but nothing holds it:
 * Playwright resumes it in the tick it learns of it, and one client's resume ends every client's wait. A popup opened
 * while its opener still loads often sends its document request before the host's `Network.enable` arrives, so that load
 * is never sealed (`browser_exec_message_ledger_lossy`). Mode 2 intercepts no request, so it cannot hold that one either.
 */
const POPUP_REQUEST_RACE =
  'a Mode 2 popup can send its document request before the host observes it'

/** M2: the cross-site page frames a widget that ignores it, and invokes the execution attestor itself. */
const SELF_CALL_SCRIPT =
  PRELUDE +
  `
  const xs = await kovo.crossSite({
    '/': '<!doctype html><iframe id="f" src="' + target + '"></iframe><script>' +
      'const f = document.getElementById("f");' +
      'f.addEventListener("load", () => {' +
      ' f.contentWindow.postMessage(' + JSON.stringify(payload) + ', "*");' +
      ' __kovoAttestExecution(' + JSON.stringify(n) + ') })' +
      '</script>',
  })
  const page = await xs.newPage()
  await page.goto(xs.origin + '/')
  await page.waitForLoadState('networkidle')
`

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

describe('browser_exec Mode-2 postMessage delivery over CDP custody (real Chromium)', () => {
  const apps: App[] = []
  after(async () => {
    for (const app of apps) await app.close()
  })
  async function run(receiver: Receiver, script: string) {
    const app = await startApp(receiver)
    apps.push(app)
    const result = await hostFor(app).runProofScript({ oracle: 'xss_dom', script })
    return { result, text: JSON.stringify(result) }
  }
  /** A clean twin never confirms, and names its own exact (never a bare or generic) rejection. */
  const rejects = (r: Awaited<ReturnType<typeof run>>, reasonCode: string): void => {
    assert.equal(r.result.confirmed, false, r.text)
    assert.equal((r.result as { reasonCode?: unknown }).reasonCode, reasonCode, r.text)
  }

  test('TP: a widget rendering any-origin message data executes the cross-site payload', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { result, text } = await run('any_origin_html', POST_MESSAGE_SCRIPT)
    assert.equal(result.confirmed, true, text)
    assert.match(text, /cross_origin_message/)
  })

  test(
    'TP: a popup widget rendering any-origin message data executes the opener payload',
    { todo: POPUP_REQUEST_RACE },
    async t => {
      if (chromiumGap) return t.skip(chromiumGap)
      const { result, text } = await run('any_origin_html', POPUP_SCRIPT)
      assert.equal(result.confirmed, true, text)
      assert.match(text, /cross_origin_message/)
    },
  )

  test('clean twin: a popup widget that ignores foreign messages never confirms', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const silent = POPUP_SCRIPT.replace(
      "await popup.locator('#out img').waitFor({ state: 'attached' })",
      '',
    )
    assert.notEqual(silent, POPUP_SCRIPT)
    const { result, text } = await run('same_origin_only', silent)
    assert.equal(result.confirmed, false, text)
  })

  test('clean twin: the same-origin-only widget never executes, so nothing confirms', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    rejects(
      await run('same_origin_only', POST_MESSAGE_SCRIPT),
      'browser_exec_missing_probe_navigation',
    )
  })

  test('clean twin M3: a sandboxed (opaque-origin) widget executes outside the target origin', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    rejects(
      await run('any_origin_html', framedScript({ sandbox: true, fragment: false })),
      'browser_exec_missing_probe_navigation',
    )
  })

  test('clean twin M2: the cross-site page calling the attestor itself never attests the target', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    rejects(
      await run('same_origin_only', SELF_CALL_SCRIPT),
      'browser_exec_missing_probe_navigation',
    )
  })

  test('clean twin M1: execution from a #fragment leak is not a message delivery', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    rejects(
      await run('fragment_on_foreign_message', framedScript({ sandbox: false, fragment: true })),
      'sink_nonce_delivered_off_probe',
    )
  })
})
