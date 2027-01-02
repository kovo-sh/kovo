/** An interactive `ScopedBrowser` visit in a real Chromium. This file holds only the browser test, so it is in no backend gate. */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import { test } from 'node:test'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { withEnv } from './helpers/with-env.ts'

function makeLabGrant(origin: string, overrides: Partial<Grant> = {}): Grant {
  return {
    origin,
    tier: 2,
    maxRpsPerOrigin: 30,
    allowLocalLab: true,
    canRead: o => o === origin,
    audit: () => {},
    ...overrides,
  }
}

test('B3 interactive ScopedBrowser: 100% broker-proxied, unapproved origin blocked, sink hook active', async t => {
  await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
    const broker = new RequestBroker({ rejectUnauthorized: false })
    const sig = AbortSignal.timeout(30_000)

    // Interactive ScopedBrowser: 100% broker-proxied page with external third-party script blocked + fill/click/sink hook
    let thirdPartyHit = false
    const thirdParty = createServer((_req, res) => {
      thirdPartyHit = true
      res.writeHead(200, { 'Content-Type': 'application/javascript' }).end('window.__thirdParty = 1;')
    })
    thirdParty.listen(0, '127.0.0.1')
    await once(thirdParty, 'listening')
    t.after(() => { thirdParty.closeAllConnections(); return new Promise<void>(r => thirdParty.close(() => r())) })
    const tpAddr = thirdParty.address()
    if (!tpAddr || typeof tpAddr === 'string') throw new Error('no address')
    const tpOrigin = `http://127.0.0.1:${tpAddr.port}`

    const interactiveApp = createServer((req, res) => {
      if (req.url === '/api/ping') {
        res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({ pong: true }))
        return
      }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }).end(`<!doctype html><html><body>
        <script src="${tpOrigin}/evil.js"></script>
        <input id="q" />
        <button id="go">Go</button>
        <div id="sink"></div>
        <script>
          document.getElementById('go').addEventListener('click', () => {
            const v = document.getElementById('q').value;
            document.getElementById('sink').innerHTML = '<span>' + v + '</span>';
            fetch('/api/ping');
          });
        </script>
      </body></html>`)
    })
    interactiveApp.listen(0, '127.0.0.1')
    await once(interactiveApp, 'listening')
    t.after(() => { interactiveApp.closeAllConnections(); return new Promise<void>(r => interactiveApp.close(() => r())) })
    const iaAddr = interactiveApp.address()
    if (!iaAddr || typeof iaAddr === 'string') throw new Error('no address')
    const iaOrigin = `http://127.0.0.1:${iaAddr.port}`

    const browser = new ScopedBrowser(broker)
    t.after(() => browser.close()) // the warm pooled Chromium lives until close()
    const canary = 'kovoSinkMarker9876'
    const visit = await browser.visitPage({
      runId: null, universe: CANONICAL_LOGIN, requestGuard: UNGUARDED_REQUESTS,
      origin: iaOrigin,
      pathAndQuery: '/',
      enableSinkHook: true,
      actions: [
        { type: 'fill', selector: '#q', value: canary },
        { type: 'click', selector: '#go' },
        { type: 'wait_for_xhr', urlPattern: '/api/ping', timeoutMs: 4_000 },
      ],
      timeoutMs: 20_000,
    }, makeLabGrant(iaOrigin, { tier: 2 }), sig)

    assert.equal(thirdPartyHit, false, 'unapproved third-party origin must NEVER be dialed directly')
    assert.ok(visit.blockedOrigins.includes(tpOrigin), 'unapproved third-party origin must appear in blockedOrigins')
    assert.ok(visit.exchanges.length >= 2, 'document and XHR must be fulfilled through RequestBroker')
    assert.ok(visit.domSinkTraces.some(tr => tr.sink === 'innerHTML' && tr.preview.includes(canary)), 'dom_xss_sink_hook must capture innerHTML canary trace')
    assert.ok(visit.actionResults?.every(r => r.ok), `all safe browser actions must succeed: ${JSON.stringify(visit.actionResults)}`)
  })
})
