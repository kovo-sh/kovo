/**
 * A page inside a lab fork still loads the public passive assets its document names (`<5s`, no Chromium): a CDN script is
 * fetched from the host that serves it, since no fork has a copy, while an asset on a loopback host, which may be the
 * live target under another name, is refused. Real WireTap and broker; the transport is the scripted edge.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  classifyBrowserHttpRequest,
  resolvePersonaForBrowserRequest,
} from '../src/server/boundary/browser/scoped-browser.ts'
import {
  HOP_LEASE_ONLY,
  interceptBrowserRequest,
  type WireTapRoute,
  type WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  createLoopbackTargetDial,
  forkServableOrigin,
} from '../src/server/core/ports/universe-dial.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const LIVE = 'http://127.0.0.1:4100'
const ALIAS = 'http://localhost:4100'
const CDN = 'https://cdn.example.com'

async function loadScript(origin: string) {
  const dialed: string[] = []
  const broker = new SealedRunBroker({
    resolve: async host => [
      host === 'cdn.example.com'
        ? { address: '93.184.216.34', family: 4 }
        : { address: '127.0.0.1', family: 4 },
    ],
    transport: async at => {
      dialed.push(new URL(at).origin)
      const headers = { 'content-type': 'text/javascript' }
      return { status: 200, headers, body: 'ok()', bodyBytes: 4 }
    },
  })
  let answer = 'none'
  const route: WireTapRoute = {
    request: () => ({
      url: () => `${origin}/lib.js`,
      method: () => 'GET',
      headers: () => ({}),
      postData: () => null,
      resourceType: () => 'script',
      isNavigationRequest: () => false,
      frame: () => ({ parentFrame: () => null }),
    }),
    abort: async () => void (answer = 'refused'),
    fulfill: async res => void (answer = String(res.body)),
  }
  const forkDial = {
    forkId: 'f1',
    loopbackOrigin: 'http://127.0.0.1:41001',
    canonicalOrigin: LIVE,
    s0Epoch: null,
    templateId: null,
  }
  const site: WireTapSite = {
    ...{ broker, tier: 3, allowLocalLab: true, assetScope: { origins: [CDN, ALIAS] } },
    grant: {
      ...{ canRead: (o: string) => o === LIVE, audit: () => undefined, tier: 3 },
      ...{ personas: new Map(), allowLocalLab: true, allowHttp: true },
    } as unknown as Grant,
    ...{ persona: undefined, pageOrigin: LIVE, brokerScope: { runId: 'fork-assets', forkDial } },
    beforeWireSend: async () => undefined,
    ...{ quiesceOf: HOP_LEASE_ONLY, requestGuard: UNGUARDED_REQUESTS, secrets: [] },
    ...{ timeoutMs: 2_000, signal: AbortSignal.timeout(2_000), xhrBodyBudget: { chars: 0 } },
    ...{ onDenied: () => undefined, onRecord: () => undefined },
  }
  const context = { addInitScript: async () => undefined, route: async () => undefined }
  const deps = {
    classify: classifyBrowserHttpRequest,
    resolvePersona: resolvePersonaForBrowserRequest,
  }
  await interceptBrowserRequest(route, context, deps, site)
  await broker.closeTransport()
  return { answer, dialed }
}

test('a fork page loads a public CDN script from its own host, never one on a loopback host', async () => {
  assert.deepEqual(await loadScript(CDN), { answer: 'ok()', dialed: [CDN] })
  assert.deepEqual(await loadScript(ALIAS), { answer: 'refused', dialed: [] })
})

test('a page may fork exactly where the proxy can dial a fork of its target', () => {
  for (const [host, servable] of [
    ['http://127.0.0.1', true],
    ['http://localhost', true],
    ['http://[::1]', true],
    ['https://localhost', true],
    ['https://app-a.test', false],
  ] as const) {
    const canonicalOrigin = `${host}:4100`
    const dial = {
      forkId: 'f1',
      loopbackOrigin: `${host}:41001`,
      canonicalOrigin,
      s0Epoch: null,
      templateId: null,
    }
    assert.equal(forkServableOrigin(canonicalOrigin), servable, host)
    assert.equal(createLoopbackTargetDial(dial) !== null, servable, host)
  }
})
