/**
 * CORS over the passive subresource pins: one page pins the bytes of a CDN script, a later page loads them in another
 * mode. (The real-Chromium cases are in `tests/ui/scan-browser-cors-pinned-script.test.ts`.)
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import {
  createSubresourcePinStore,
  PassiveSubresourceGate,
} from '../src/server/boundary/browser/passive-subresource-gate.ts'
import { PassiveSubresourceLedger } from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import type { WireTapRoute } from '../src/server/boundary/browser/wire-tap.ts'
import { realGrant } from './helpers/real-grant.ts'

interface CdnAnswer {
  readonly headers: Record<string, string>
  readonly body: string
}

/** Loads one CDN script through one gate; `answer` is the CDN's to a request naming `origin` (`''`: none). */
function cdnScript(t: TestContext, answer: (origin: string) => CdnAnswer) {
  const { grant } = realGrant(t, { origins: ['https://app-a.example'], environment: 'public' })
  const href = 'https://cdn.example/lib.js'
  const ledger = new PassiveSubresourceLedger()
  ledger.observeDocument('https://app-a.example/', `<script src="${href}"></script>`)
  const gate = new PassiveSubresourceGate({
    grant,
    assetScope: () => undefined,
    allowLocalLab: false,
    ledger,
    pins: createSubresourcePinStore().valueFor(grant, 'run'),
    refuse: (url, reason) => assert.fail(`${url} refused: ${reason}`),
  })
  return async (origin: string) => {
    const fulfilled: { headers?: Record<string, string>; body?: string | Buffer }[] = []
    let asked = 0
    const route: WireTapRoute = {
      request: () => ({
        ...{ url: () => href, method: () => 'GET', resourceType: () => 'script' },
        ...{ postData: () => null, isNavigationRequest: () => false, frame: () => ({}) },
        headers: (): Record<string, string> => (origin === '' ? {} : { origin }),
      }),
      abort: () => Promise.reject(new Error('aborted')),
      fulfill: async r => void fulfilled.push(r),
    }
    await gate.intercept(route, r => {
      asked += 1
      return r.fulfill({ status: 200, ...answer(origin) })
    })
    assert.equal(fulfilled.length, 1)
    const { headers, body } = fulfilled[0]!
    return { allowed: headers?.['access-control-allow-origin'], body: String(body), asked }
  }
}

test('a pinned subresource is judged by each request, not by the one that pinned it', async t => {
  const load = cdnScript(t, () => ({ headers: {}, body: 'x' }))
  assert.equal((await load('')).allowed, undefined, 'a no-cors load needs no permission')
  const refused = (await load('https://app-a.example')).allowed
  assert.ok(refused !== undefined && refused !== 'https://app-a.example')
  assert.equal((await load('null')).allowed, refused, 'a sandboxed frame is no reader')
})

test('each kind of request is pinned to the answer the CDN gave to it', async t => {
  let answers = 0
  const load = cdnScript(t, (origin): CdnAnswer => ({
    headers: origin === '' ? {} : { 'access-control-allow-origin': origin },
    body: `answer ${(answers += 1)}`,
  }))
  const [appA, appB] = ['https://app-a.example', 'https://app-b.example']
  assert.deepEqual(await load(''), { allowed: undefined, body: 'answer 1', asked: 1 })
  assert.deepEqual(await load(appA), { allowed: appA, body: 'answer 2', asked: 1 })
  assert.deepEqual(await load(appB), { allowed: appB, body: 'answer 3', asked: 1 })
  assert.deepEqual(await load(''), { allowed: undefined, body: 'answer 1', asked: 0 })
  assert.deepEqual(await load(appA), { allowed: appA, body: 'answer 2', asked: 0 })
})
