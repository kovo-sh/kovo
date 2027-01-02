/**
 * A genuine cross-origin `postMessage` execution on an app that holds an answered XHR open (a streaming transport such as
 * SockJS `xhr_streaming`), through the unmocked host, real Chromium and the kernel. The replay twin's page never reports
 * that XHR's end, and must be judged all the same. The page drain's 10 s budget is shortened to keep the test fast.
 * A node without Playwright Chromium skips (never a silent pass).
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

/** How `/widget` handles a foreign message: render it, ignore it, or render the page's own `#fragment` instead. */
type Receiver = 'any_origin_html' | 'same_origin_only' | 'fragment_on_foreign_message'

interface App {
  readonly origin: string
  /** Streaming XHRs the app answered and left open. */
  readonly streams: () => number
  close(): Promise<void>
}

const HANDLERS: Record<Receiver, string> = {
  any_origin_html: 'out.innerHTML = String(e.data)',
  same_origin_only: 'if (e.origin !== location.origin) return; out.innerHTML = String(e.data)',
  fragment_on_foreign_message:
    'if (e.origin !== location.origin) out.innerHTML = decodeURIComponent(location.hash.slice(1))',
}

const widget = (receiver: Receiver): string =>
  '<!doctype html><meta charset="utf-8"><title>widget</title><main id="out"></main><script>' +
  'const out = document.getElementById("out");' +
  `addEventListener("message", e => { ${HANDLERS[receiver]} });` +
  'const connect = () => { const x = new XMLHttpRequest(); x.open("POST", "/xhr_streaming"); x.send() };' +
  'addEventListener("load", () => setTimeout(connect, 0))</script>'

async function startApp(receiver: Receiver): Promise<App> {
  let streams = 0
  const server = http.createServer((req, res) => {
    if (req.url === '/xhr_streaming') {
      res.writeHead(200, { 'content-type': 'application/javascript', 'cache-control': 'no-store' })
      res.write('o\n')
      streams += 1
      return
    }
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
    streams: () => streams,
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
    runId: 'cross-site-postmessage-exec-streaming-xhr-live',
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

/** An embedder that frames the widget and posts it the nonce-calling payload once it loads. */
const script = (fragment: boolean, executes: boolean): string => `
  const n = kovo.mint('browserExecNonce')
  const payload = '<img src=x onerror="__kovoAttestExecution(\\'' + n + '\\')">'
  const target = kovo.origin + '/widget'
  const src = ${fragment ? "target + '#' + encodeURIComponent(payload)" : 'target'}
  const xs = await kovo.crossSite({
    '/': '<!doctype html><iframe id="f" src="' + src + '"></iframe><script>' +
      'const f = document.getElementById("f");' +
      'f.addEventListener("load", () => f.contentWindow.postMessage(' + JSON.stringify(payload) + ', "*"))' +
      '</script>',
  })
  const page = await xs.newPage()
  await page.goto(xs.origin + '/')
  ${executes ? "await page.frameLocator('#f').locator('#out img').waitFor({ state: 'attached' })" : ''}
`

// The one outer edge faked here is the clock: the page drain's own budget, and no other timeout.
const PAGE_DRAIN_MS = 10_000
const realTimeout = AbortSignal.timeout
before(() => {
  AbortSignal.timeout = ms => realTimeout.call(AbortSignal, ms === PAGE_DRAIN_MS ? 1_000 : ms)
})
after(() => {
  AbortSignal.timeout = realTimeout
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

describe('browser_exec postMessage delivery on an app with a held-open XHR (real Chromium)', () => {
  async function run(receiver: Receiver, source: string) {
    const app = await startApp(receiver)
    try {
      const result = await hostFor(app).runProofScript({ oracle: 'xss_dom', script: source })
      return { result, text: JSON.stringify(result), streams: app.streams() }
    } finally {
      await app.close()
    }
  }

  test('TP: the execution confirms although neither page ever finishes loading its XHR', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { result, text, streams } = await run('any_origin_html', script(false, true))
    assert.equal(result.confirmed, true, text)
    assert.match(text, /cross_origin_message/)
    assert.equal(
      streams,
      4,
      'two proof rounds, each a probe page and its replay twin holding one stream',
    )
  })

  test('clean twin: a widget that ignores foreign messages never confirms', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { result, text } = await run('same_origin_only', script(false, false))
    assert.equal(result.confirmed, false, text)
    assert.match(text, /browser_exec_missing_probe_navigation/)
  })

  test('clean twin: a #fragment execution is judged against its streaming twin and rejected', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { result, text, streams } = await run('fragment_on_foreign_message', script(true, true))
    assert.equal(result.confirmed, false, text)
    assert.match(text, /sink_nonce_delivered_off_probe/)
    assert.equal(streams, 2, 'the replay twin ran')
  })
})
