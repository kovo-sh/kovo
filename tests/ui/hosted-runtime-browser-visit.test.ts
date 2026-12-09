/**
 * UI tier (real Chromium): the hosted `createKovoScanRuntime`'s ONE production `ScopedBrowser` renders end to end over
 * the runtime send. A rendered visit rides the runtime send (persona cookie injected host-side, exchanges recorded in
 * the runtime's fact log) and the persona secret never reaches the projected result. The hermetic binding contract
 * (bound / unavailable modes, `RuntimeSendBroker` scope + scrubbing) lives in `tests/kovo-scan-runtime-browser-port.test.ts`.
 *
 * Defensive QA verification only: benign loopback GETs against a host-owned fixture; the "secret" is a fixture canary.
 */
import assert from 'node:assert/strict'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { createKovoScanRuntime } from '../../src/server/app/kovo-scan-runtime-adapter.ts'

const SESSION_CANARY = 'sid-canary-7f3a9c2e41d8b6'
const PERSONAS = {
  alice: { cookies: { sid: SESSION_CANARY }, tenant: 't-a', role: 'member' },
} as const

let server: Server
let origin = ''
const seenCookies: string[] = []

before(async () => {
  server = createServer((req, res) => {
    seenCookies.push(req.headers.cookie ?? '')
    if (req.url === '/app') {
      res.writeHead(200, { 'content-type': 'text/html' })
      res.end(
        '<html><head><title>Fixture</title></head><body><div id="out">loading</div><script>' +
          "fetch('/api/me').then(r => r.text()).then(t => { document.getElementById('out').textContent = t })" +
          '</script></body></html>',
      )
      return
    }
    if (req.url === '/api/me') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ echo: req.headers.cookie ?? '' }))
      return
    }
    res.writeHead(404).end()
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})

after(async () => {
  server.closeAllConnections()
  await new Promise<void>(resolve => server.close(() => resolve()))
})

describe('hosted runtime rendered visit (real Chromium)', () => {
  it('(d) rides the runtime send with host-injected persona credentials and never projects the secret', async () => {
    const prior = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    const rt = createKovoScanRuntime({ target: origin, personas: PERSONAS, llm: null })
    try {
      seenCookies.length = 0
      const before = rt.broker.factLogCount()
      const result = await rt.browser.visitPage!('alice', `${origin}/app`, { timeoutMs: 15_000 })
      assert.equal(result.status, 200)
      assert.equal(result.title, 'Fixture')
      assert.ok(
        seenCookies.some(c => c.includes(`sid=${SESSION_CANARY}`)),
        'persona cookie injected host-side',
      )
      assert.ok(
        rt.broker.factLogCount() > before,
        'browser exchanges are recorded by the runtime send',
      )
      assert.ok(
        (rt.counters()['browser.wire_exchanges'] ?? 0) >= 2,
        'document + XHR both ride the runtime send',
      )
      const xhr = result.exchanges.find(x => x.url.endsWith('/api/me'))
      assert.equal(xhr?.status, 200)
      assert.match(xhr?.bodyPreview ?? '', /\[redacted\]/)
      assert.ok(
        !JSON.stringify(result).includes(SESSION_CANARY),
        'persona secret never reaches the projection',
      )
    } finally {
      rt.dispose()
      if (prior === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
      else process.env.KOVO_ALLOW_LOCAL_LAB = prior
    }
  })
})
