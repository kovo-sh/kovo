/**
 * Persona parity: the host browser bridge (`createProveBrowserApi`) and `user.newPage()` accept the canonical
 * unauthenticated persona exactly like `user.fetch` (`dispatchPersonaOf`): a configured handle passes as-is, an explicit unauthenticated alias resolves to
 * `anonymous` (the port is driven with that canonical id, so no persona vault entry / credential attaches), and any
 * other unregistered handle still fails closed with `browser_persona_denied` before the port is ever called.
 *
 * Hermetic: a recording in-memory browser port; no Chromium, no network, well under 5s.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type { RuntimeBrowserVisitResult } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  createProveBrowserApi,
  type ProveBrowserPort,
} from '../src/server/verify/coding-prove/prove-browser.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { testBrowserCustody } from './helpers/prove-browser-custody.ts'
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
  const runtime = withRenderedLivePages({
    visitPage: async (persona, url) => {
      calls.push(`visit:${persona}`)
      return visitResult(url)
    },
    runSession: async (persona, url) => {
      calls.push(`session:${persona}`)
      return visitResult(url)
    },
  })
  return { ...runtime, calls }
}

function api(port: ProveBrowserPort) {
  return createProveBrowserApi({
    browserPort: port,
    emitCounter: () => {},
    onCapturedExchange: () => {},
    allowedOrigins: [ORIGIN],
    personas: ['alice'],
    custody: testBrowserCustody(),
  })
}

const denied = (e: unknown) =>
  e instanceof ProveSandboxApiMisuseError && e.reasonCode === 'browser_persona_denied'

describe('browser anonymous persona parity with user.fetch', () => {
  test('canonical anonymous and its aliases drive the port as `anonymous`', async () => {
    const port = recordingPort()
    const b = api(port)
    assert.equal((await b.visit('anonymous', '/')).title, 'Public')
    await b.visit('anon', '/')
    await b.session('unauthenticated', '/', [{ kind: 'click', selector: '#go' }])
    await b.visit('alice', '/')
    assert.deepEqual(port.calls, [
      'visit:anonymous',
      'visit:anonymous',
      'session:anonymous',
      'visit:alice',
    ])
  })

  test('unregistered persona names still fail closed before the port is reached', async () => {
    const port = recordingPort()
    const b = api(port)
    await assert.rejects(b.visit('mallory', '/'), denied)
    await assert.rejects(b.session('Anonymous', '/', [{ kind: 'click', selector: '#go' }]), denied)
    await assert.rejects(b.visit('', '/'), denied)
    await assert.rejects(b.visit(42 as never, '/'), denied)
    assert.deepEqual(port.calls, [])
  })

  test('the CodingProveHost sandbox exposes the same parity to scripts', async () => {
    const port = recordingPort()
    const host = createCodingProveHost({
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
    assert.deepEqual(port.calls, ['visit:anonymous', 'session:anonymous'])
  })
})
