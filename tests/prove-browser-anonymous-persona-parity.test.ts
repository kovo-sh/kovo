/**
 * Persona parity: `user.newPage()` accepts the canonical unauthenticated persona exactly like `user.fetch`
 * (`dispatchPersonaOf`): a configured handle passes as-is, an explicit unauthenticated alias resolves to
 * `anonymous` (the port is driven with that canonical id, so no persona vault entry / credential attaches), and any
 * other unregistered handle still fails closed with `sandbox_api_misuse` before the port is ever called.
 *
 * Hermetic: a recording in-memory browser port; no Chromium, no network, well under 5s.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type { RuntimeBrowserVisitResult } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { ProveBrowserPort } from '../src/server/verify/coding-prove/prove-browser.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { withRenderedLivePages } from './helpers/rendered-live-page.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'

const ORIGIN = 'http://127.0.0.1:9'

function visitResult(url: string): RuntimeBrowserVisitResult {
  return {
    status: 200,
    finalUrl: url,
    title: 'Public',
    domText: '',
    domHtml: '',
    domHtmlTruncated: false,
    exchangesOmitted: 0,
    exchanges: [],
    console: [],
    steps: [],
    c8Attested: false,
    hydration: QUIESCED_HYDRATION,
    c8Attestation: null,
  }
}

/** Recording port: every call's persona lands in `calls` (an unreached port records nothing). */
function recordingPort(): ProveBrowserPort & { readonly calls: string[] } {
  const calls: string[] = []
  const runtime = withRenderedLivePages(
    {
      visitPage: async (persona, url) => {
        calls.push(`visit:${persona}`)
        return visitResult(url)
      },
    },
    undefined,
    persona => void calls.push(`click:${persona}`),
  )
  const openLivePage: ProveBrowserPort['openLivePage'] = (persona, opts) => {
    calls.push(`open:${persona}`)
    return runtime.openLivePage(persona, opts)
  }
  return { ...runtime, openLivePage, calls }
}

function hostOver(port: ProveBrowserPort) {
  return createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'prove-browser-anonymous-persona-parity',
    targetOrigin: ORIGIN,
    personas: [
      { id: 'alice', tenant: 't-a', role: 'admin', authenticated: true, routingHeaders: {} },
    ],
    send: async () => ({ status: 200, headers: {}, body: '{}' }),
    browserPort: {
      kind: 'bound',
      forRound: () => port,
      crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
      crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
    },
  })
}

/** One script opening a page of `persona` (a source literal), loading `/` and clicking when `click`. */
const pageScript = (persona: string, click = false) =>
  `const id = ${persona}
   const page = await kovo.user(id).newPage()
   await page.goto('/')
   ${click ? "await page.locator('#go').click()" : ''}
   return page.title()`

describe('browser anonymous persona parity with user.fetch', () => {
  test('canonical anonymous and its `anon` slot drive the port as `anonymous`', async () => {
    const port = recordingPort()
    const host = hostOver(port)
    for (const [persona, click] of [
      ["'anonymous'", false],
      ["'anon'", true],
      ["'alice'", false],
    ] as const) {
      const out = await host.runExploreScript({ script: pageScript(persona, click) })
      assert.equal(out.ok, true, `${persona}: ${JSON.stringify(out.error)}`)
      assert.equal(out.returnValue, 'Public')
    }
    assert.deepEqual(port.calls, [
      'open:anonymous',
      'visit:anonymous',
      'open:anonymous',
      'visit:anonymous',
      'click:anonymous',
      'visit:anonymous',
      'open:alice',
      'visit:alice',
    ])
  })

  test('unregistered persona names still fail closed before the port is reached', async () => {
    const port = recordingPort()
    const host = hostOver(port)
    for (const persona of [
      "['mal', 'lory'].join('')",
      "['Anony', 'mous'].join('')",
      "['unauth', 'enticated'].join('')",
      "''",
      '42',
    ]) {
      const out = await host.runExploreScript({ script: pageScript(persona, true) })
      assert.equal(out.ok, false, `${persona}: ${JSON.stringify(out)}`)
      assert.equal(out.error?.reasonCode, 'sandbox_api_misuse', JSON.stringify(out.error))
    }
    assert.deepEqual(port.calls, [], 'no page opened and nothing loaded')
  })

  test('the CodingProveHost sandbox exposes the same parity to scripts', async () => {
    const port = recordingPort()
    const host = hostOver(port)
    const ok = await host.runExploreScript({
      script: `const page = await kovo.user('anonymous').newPage()
        await page.goto('/')
        const visited = await page.title()
        await page.locator('#go').click()
        return [visited, await page.title()]`,
    })
    assert.equal(ok.ok, true, JSON.stringify(ok.error))
    assert.deepEqual(ok.returnValue, ['Public', 'Public'])
    const refused = await host.runExploreScript({
      script:
        "const id = ['mal', 'lory'].join(''); await (await kovo.user(id).newPage()).goto('/')",
    })
    assert.equal(refused.ok, false, JSON.stringify(refused))
    assert.equal(refused.error?.reasonCode, 'sandbox_api_misuse', JSON.stringify(refused.error))
    assert.match(refused.error?.message ?? '', /mallory/)
    assert.deepEqual(port.calls, [
      'open:anonymous',
      'visit:anonymous',
      'click:anonymous',
      'visit:anonymous',
    ])
  })
})
