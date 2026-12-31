/**
 * CORS over the passive subresource pins: one page pins the bytes of a CDN script, a later page loads them in another
 * mode. (The real-Chromium cases are in `tests/ui/scan-browser-cors-preflight.test.ts`.)
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  createSubresourcePinStore,
  PassiveSubresourceGate,
} from '../src/server/boundary/browser/passive-subresource-gate.ts'
import type { WireTapRoute } from '../src/server/boundary/browser/wire-tap.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

test('a pinned subresource is judged by each request, not by the one that pinned it', async () => {
  const grant = makeLabGrant('https://app-a.example', { canRead: () => false }) as unknown as Grant
  const href = 'https://cdn.example/lib.js'
  const gate = new PassiveSubresourceGate({
    grant,
    assetScope: () => undefined,
    allowLocalLab: false,
    ledger: {
      referenceFor: () => ({ href, kind: 'script', integrity: null }),
      recordPinned: () => undefined,
    } as unknown as ConstructorParameters<typeof PassiveSubresourceGate>[0]['ledger'],
    pins: createSubresourcePinStore().valueFor(grant, 'run'),
    refuse: (url, reason) => assert.fail(`${url} refused: ${reason}`),
  })
  const allowOriginFor = async (headers: Record<string, string>) => {
    const fulfilled: (Record<string, string> | undefined)[] = []
    const route = {
      request: () => ({
        ...{ url: () => href, method: () => 'GET', headers: () => headers },
        resourceType: () => 'script',
      }),
      abort: () => Promise.reject(new Error('aborted')),
      fulfill: async (r: { headers?: Record<string, string> }) => void fulfilled.push(r.headers),
    } as unknown as WireTapRoute
    await gate.intercept(route, r => r.fulfill({ status: 200, headers: {}, body: 'x' }))
    assert.equal(fulfilled.length, 1)
    return fulfilled[0]?.['access-control-allow-origin']
  }
  assert.equal(await allowOriginFor({}), undefined, 'a no-cors load needs no permission')
  const refused = await allowOriginFor({ origin: 'https://app-a.example' })
  assert.ok(refused !== undefined && refused !== 'https://app-a.example')
  assert.equal(await allowOriginFor({ origin: 'null' }), refused, 'a sandboxed frame is no reader')
})
