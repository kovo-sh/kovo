/**
 * DJ-CBR-1a unmocked live chain: `CodingProveHost.runProofScript` -> `kovo.crossSite` + `xs.newPage` (auto-armed with
 * the round's host-minted `browserExecNonce`) -> real Chromium (Mode-2 virtual cross-site origin, OOPIF attestor +
 * isolated-world `postMessage` witness over CDP) -> sealed CDP wire records + receipts -> host B4 replay twin ->
 * `settleHostBrowserExecRound` -> `evaluateCausalProofWithKis` -> the untouched `browser_exec` kernel
 * (`messageGate` + `browser_sink`). Zero internal mocks: only the loopback target app and the Chromium launch are real
 * outer edges. A node without Playwright Chromium skips (never a silent pass).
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
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { ProveBrowserBinding } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const PRINCIPAL_A = 'principal_a'

/** How the loopback app's `/widget` page handles a `message` event. */
type Receiver = 'any_origin_html' | 'same_origin_only'

interface App {
  readonly origin: string
  close(): Promise<void>
}

/** A target-origin widget whose `message` handler renders the data as HTML (or, fixed, only same-origin data). */
const widget = (receiver: Receiver): string =>
  '<!doctype html><meta charset="utf-8"><title>widget</title><main id="out"></main><script>' +
  'addEventListener("message", e => {' +
  (receiver === 'same_origin_only' ? 'if (e.origin !== location.origin) return;' : '') +
  'document.getElementById("out").innerHTML = String(e.data) })</script>'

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
      open: req => openCrossSiteLiveOrigin({ ...req, upstreams: new Map() }, grant, () => []),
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

/** The cross-site page frames the widget and posts it the nonce-calling payload once the frame loads. */
const POST_MESSAGE_SCRIPT = `
  const n = kovo.mint('browserExecNonce')
  const payload = '<img src=x onerror="__kovoAttestExecution(\\'' + n + '\\')">'
  const target = kovo.origin + '/widget'
  const xs = await kovo.crossSite({
    '/': '<!doctype html><iframe id="f" src="' + target + '"></iframe><script>' +
      'const f = document.getElementById("f");' +
      'f.addEventListener("load", () => f.contentWindow.postMessage(' + JSON.stringify(payload) + ', "*"))' +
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
  async function run(receiver: Receiver) {
    const app = await startApp(receiver)
    apps.push(app)
    const result = await hostFor(app).runProofScript({
      oracle: 'xss_dom',
      script: POST_MESSAGE_SCRIPT,
    })
    return { result, text: JSON.stringify(result) }
  }

  test('TP: a widget rendering any-origin message data executes the cross-site payload', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { result, text } = await run('any_origin_html')
    assert.equal(result.confirmed, true, text)
    assert.match(text, /cross_origin_message/)
  })

  test('clean twin: the same-origin-only widget never executes, so nothing confirms', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { result, text } = await run('same_origin_only')
    assert.equal(result.confirmed, false, text)
  })
})
