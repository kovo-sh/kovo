/**
 * Browser custody for composed chains: (1) every same-origin XHR/fetch record a WireTap captures carries the immutable
 * host-minted id of the ONE context that issued it (distinct contexts never share an id; documents and cross-origin
 * records carry none). The cross-site WebSocket witness is CDP custody now (`cross-site-ws-recorder.ts`, pinned in
 * `tests/cross-site-cswsh-live-chromium.test.ts`).
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { wireTapDeps } from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import { HOP_LEASE_ONLY, installWireTap } from '../src/server/boundary/browser/wire-tap.ts'
import type {
  WireTapContext,
  WireTapRecord,
  WireTapRoute,
  WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type {
  Grant,
  PublicAddress,
  RawHttpResponse,
} from '../src/server/boundary/transport/broker.ts'
import { realGrant } from './helpers/real-grant.ts'

const APP = 'https://app.example.test'
const API = 'https://api.example.test'
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/

const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }
const jsonOk = async (): Promise<RawHttpResponse> => ({
  status: 200,
  headers: { 'content-type': 'application/json' },
  body: '{"ok":true}',
  bodyBytes: 11,
})
/** Real `RequestBroker`; only the outer-edge DNS resolver and wire transport are stubbed (200 JSON). */
const wireBroker = new RequestBroker({ resolve: async () => [publicAddr], transport: jsonOk })

function tapGrant(t: TestContext): Grant {
  return realGrant(t, { environment: 'public', origins: [APP, API], capabilityTier: 1 }).grant
}

/** One fake Playwright context: captures the WireTap route handler and drives requests through it. */
async function tappedContext(t: TestContext): Promise<{
  records: WireTapRecord[]
  fire: (url: string, resourceType: string) => Promise<void>
}> {
  let handler: ((route: WireTapRoute) => Promise<void> | void) | null = null
  const context: WireTapContext = {
    route: async (_pattern, h) => {
      handler = h
    },
  }
  const records: WireTapRecord[] = []
  const site: WireTapSite = {
    broker: wireBroker,
    grant: tapGrant(t),
    tier: 1,
    allowLocalLab: false,
    assetScope: undefined,
    pageOrigin: APP,
    persona: undefined,
    brokerScope: {},
    beforeWireSend: async () => undefined,
    quiesceOf: HOP_LEASE_ONLY,
    requestGuard: { kind: 'unguarded' },
    secrets: [],
    timeoutMs: 2_000,
    signal: AbortSignal.timeout(4_000),
    xhrBodyBudget: { chars: 0 },
    onDenied: () => undefined,
    onRecord: rec => {
      records.push(rec)
    },
  }
  await installWireTap(context, wireTapDeps, () => site)
  const fire = async (url: string, resourceType: string) => {
    assert.ok(handler, 'installWireTap registers exactly one route handler')
    await handler({
      request: () => ({
        url: () => url,
        method: () => 'GET',
        headers: () => ({}),
        postData: () => null,
        resourceType: () => resourceType,
        isNavigationRequest: () => resourceType === 'document',
        frame: () => ({ parentFrame: () => null }),
      }),
      abort: async () => undefined,
      fulfill: async () => undefined,
    })
  }
  return { records, fire }
}

describe('WireTap wireTapContextId provenance', () => {
  test('same-origin XHR/fetch carry their own context id; contexts never share one', async t => {
    const a = await tappedContext(t)
    const b = await tappedContext(t)
    await a.fire(`${APP}/api/me`, 'fetch')
    await a.fire(`${APP}/api/orders`, 'xhr')
    await a.fire(`${API}/v1/me`, 'fetch')
    await a.fire(`${APP}/`, 'document')
    await b.fire(`${APP}/api/me`, 'fetch')

    assert.equal(a.records.length, 4)
    const [aFetch, aXhr, aCross, aDoc] = a.records
    assert.ok(aFetch?.wireTapContextId && UUID_RE.test(aFetch.wireTapContextId))
    assert.equal(aXhr?.wireTapContextId, aFetch.wireTapContextId, 'one immutable id per context')
    assert.equal(aCross?.wireTapContextId, undefined, 'cross-origin exchanges are never attributed')
    assert.equal(aDoc?.wireTapContextId, undefined, 'documents are never attributed')

    const bFetch = b.records[0]
    assert.ok(bFetch?.wireTapContextId && UUID_RE.test(bFetch.wireTapContextId))
    assert.notEqual(bFetch.wireTapContextId, aFetch.wireTapContextId)
  })
})
