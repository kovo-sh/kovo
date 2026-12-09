/**
 * Rung-1 loopback (no LLM, no Docker): the hosted `createKovoScanRuntime` binds ONE production `ScopedBrowser`
 * (`bindLiveSeamBrowser` spine) for BOTH `rt.browser.visitPage` / `runSession` and the prove host's `kovo.browser`.
 *
 *   (a) default runtime: `browserBinding` is `bound`, `browser.bound` counted, `rt.browser` exposes visit/session, and
 *       an explore round's `kovo.browser.visit` reaches the bound port (`browser_origin_denied`, never
 *       `browser_unavailable`);
 *   (b) `browserMode: unavailable` is explicit: `browser.unavailable` counted, no visit/session, and `kovo.browser`
 *       fails closed with the typed `browser_unavailable` misuse;
 *   (c) `RuntimeSendBroker` (the ScopedBrowser's broker) routes every exchange through the runtime send, refuses
 *       off-scope / authority-smuggling paths before any send, scrubs persona secrets, and mirrors only non-credential
 *       jar cookies;
 *   (d) the real-Chromium end-to-end visit lives in the UI tier: `tests/ui/hosted-runtime-browser-visit.test.ts`.
 *
 * Defensive QA verification only: benign loopback GETs against a host-owned fixture; the "secret" is a fixture canary.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import {
  RuntimeSendBroker,
  type RuntimeBrowserDeps,
} from '../src/server/app/kovo-scan-runtime-browser.ts'
import { RUNTIME_EXCHANGE_ID_HEADER } from '../src/server/app/kovo-scan-runtime-broker-hop.ts'
import { BrokerDenied, type Grant } from '../src/server/boundary/transport/broker.ts'
import type {
  RuntimeHttpRequest,
  RuntimeHttpResponse,
} from '../src/server/core/ports/kovo-scan-runtime.ts'

const SESSION_CANARY = 'sid-canary-7f3a9c2e41d8b6'
const PERSONAS = {
  alice: { cookies: { sid: SESSION_CANARY }, tenant: 't-a', role: 'member' },
} as const

const origin = 'http://127.0.0.1:9' // never dialed: (a)/(b) only exercise binding + scope refusal

const OFF_SCOPE_VISIT = `return await kovo.browser.visit('alice', 'https://off-scope.invalid/x')`

describe('hosted runtime browser binding', () => {
  it('(a) binds ONE ScopedBrowser for rt.browser and the prove host by default', async () => {
    const rt = createKovoScanRuntime({ target: origin, personas: PERSONAS, llm: null })
    try {
      assert.deepEqual(rt.browserBinding, { kind: 'bound' })
      assert.equal(rt.counters()['browser.bound'], 1)
      assert.equal(typeof rt.browser.visitPage, 'function')
      assert.equal(typeof rt.browser.runSession, 'function')
      await assert.rejects(
        rt.browser.visitPage!('alice', 'https://off-scope.invalid/'),
        /off-scope origin/,
      )
      const out = await rt.kernel.runExploreScript({ script: OFF_SCOPE_VISIT })
      assert.equal(out.ok, false)
      assert.equal(out.error?.reasonCode, 'browser_origin_denied')
      assert.equal(rt.counters()['coding_prove.browser.unavailable'], undefined)
    } finally {
      rt.dispose()
    }
  })

  it('(b) an explicit unavailable mode fails closed with browser_unavailable', async () => {
    const rt = createKovoScanRuntime({
      target: origin,
      personas: PERSONAS,
      llm: null,
      browserMode: { kind: 'unavailable', reason: 'hermetic_no_chromium' },
    })
    try {
      assert.deepEqual(rt.browserBinding, { kind: 'unavailable', reason: 'hermetic_no_chromium' })
      assert.equal(rt.counters()['browser.unavailable'], 1)
      assert.equal(rt.counters()['browser.bound'], undefined)
      assert.equal(rt.browser.visitPage, undefined)
      assert.equal(rt.browser.runSession, undefined)
      const out = await rt.kernel.runExploreScript({ script: OFF_SCOPE_VISIT })
      assert.equal(out.ok, false)
      assert.equal(out.error?.reasonCode, 'browser_unavailable')
      assert.equal(rt.counters()['coding_prove.browser.unavailable'], 1)
    } finally {
      rt.dispose()
    }
  })
})

describe('RuntimeSendBroker', () => {
  const ORIGIN = 'https://app.example.test'
  const calls: Array<{ persona: string; req: RuntimeHttpRequest; follow: boolean }> = []
  const jar = new Map([
    ['sid', SESSION_CANARY],
    ['XSRF-TOKEN', 'xsrf-value-1'],
  ])
  const deps: RuntimeBrowserDeps = {
    allowedOrigins: [ORIGIN],
    personas: PERSONAS,
    send: async (persona, req, follow): Promise<RuntimeHttpResponse> => {
      calls.push({ persona, req, follow })
      return {
        status: 200,
        headers: {
          'content-type': 'application/json; charset=utf-8',
          'set-cookie': 'XSRF-TOKEN=rotated; Path=/\nother=1; HttpOnly',
          [RUNTIME_EXCHANGE_ID_HEADER]: 'rt:x1',
        },
        body: `{"leak":"${SESSION_CANARY}"}`,
      }
    },
    personaJar: () => jar,
    bump: () => undefined,
    now: Date.now,
  }
  const audits: string[] = []
  const grant: Grant = {
    canRead: o => o === ORIGIN,
    audit: (outcome, o) => audits.push(`${outcome}:${o}`),
  }

  it('(c) routes through the runtime send, refuses off-scope before any send, and scrubs persona secrets', async () => {
    const broker = new RuntimeSendBroker(deps, [
      { value: SESSION_CANARY, placeholder: '[redacted]' },
    ])
    const signal = new AbortController().signal
    const ex = await broker.executeHttp(
      {
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/me?x=1',
        headers: { accept: '*/*' },
        persona: 'alice',
        followRedirects: true,
      },
      grant,
      signal,
    )
    assert.equal(calls.length, 1)
    assert.deepEqual(calls[0], {
      persona: 'alice',
      req: { method: 'GET', url: `${ORIGIN}/api/me?x=1`, headers: { accept: '*/*' } },
      follow: true,
    })
    assert.equal(ex.status, 200)
    assert.equal(ex.mediaType, 'application/json')
    assert.equal(ex.personaHandle, 'alice')
    assert.equal(ex.respHeaders[RUNTIME_EXCHANGE_ID_HEADER], undefined)
    assert.deepEqual(
      ex.setCookies.map(c => c.name),
      ['XSRF-TOKEN', 'other'],
    )
    assert.ok(!ex.body.includes(SESSION_CANARY) && ex.body.includes('[redacted]'))

    for (const req of [
      { origin: 'https://evil.example.test', method: 'GET' as const, pathAndQuery: '/' },
      { origin: ORIGIN, method: 'GET' as const, pathAndQuery: '@evil.example.test/x' },
    ]) {
      await assert.rejects(broker.executeHttp(req, grant, signal), BrokerDenied)
    }
    assert.equal(calls.length, 1, 'refused exchanges never reach the runtime send')
    assert.equal(audits.filter(a => a.startsWith('denied:')).length, 2)

    assert.deepEqual(
      broker.sessionCookiesForBrowser({ persona: 'alice' }, ORIGIN).map(c => [c.name, c.value]),
      [['XSRF-TOKEN', 'xsrf-value-1']],
      'persona credential cookies are never mirrored into the page',
    )
    assert.deepEqual(
      broker.sessionCookiesForBrowser({ persona: 'alice' }, 'https://evil.example.test'),
      [],
    )
    assert.deepEqual(broker.sessionCookiesForBrowser({ persona: 'mallory' }, ORIGIN), [])
    assert.deepEqual(
      broker.getRegisteredSecrets().map(s => s.value),
      [SESSION_CANARY],
    )
  })
})
