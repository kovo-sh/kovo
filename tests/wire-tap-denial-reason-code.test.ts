/**
 * WireTap ledger dispositions for broker denials are classified by the type of the broker's error, never by regex over the human-facing error message.
 *
 * H1-NEON-1: a declared body Chromium attests empty is sent; one it says exists but does not show is refused (B5).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'
import { operationLedgerForRun } from '../src/server/boundary/ledger/operation-ledger.ts'
import {
  classifyBrowserHttpRequest,
  resolvePersonaForBrowserRequest,
} from '../src/server/boundary/browser/scoped-browser.ts'
import { HOP_LEASE_ONLY, interceptBrowserRequest } from '../src/server/boundary/browser/wire-tap.ts'
import type {
  WireTapContext,
  WireTapDeps,
  WireTapRoute,
  WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import { BrokerDenied, type RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type {
  Grant,
  PublicAddress,
  RawHttpResponse,
} from '../src/server/boundary/transport/broker.ts'
import { exposesNoBody } from '../src/server/boundary/browser/wire-tap-native-hops.ts'
import { loopbackLivePages, VAULT_COOKIE } from './helpers/loopback-live-pages.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const APP = 'https://app.lab'
const deps: WireTapDeps = {
  classify: classifyBrowserHttpRequest,
  resolvePersona: resolvePersonaForBrowserRequest,
}
const noopContext: WireTapContext = {
  route: async () => undefined,
}

function grant(): Grant {
  return {
    origin: APP,
    tier: 2,
    maxRpsPerOrigin: 50,
    canRead: (origin: string) => origin === APP,
    audit: () => undefined,
  }
}

function site(runId: string, broker: RequestBroker): WireTapSite {
  return {
    broker,
    grant: grant(),
    tier: 1,
    allowLocalLab: false,
    assetScope: undefined,
    pageOrigin: APP,
    persona: undefined,
    brokerScope: { runId },
    beforeWireSend: async () => undefined,
    quiesceOf: HOP_LEASE_ONLY,
    requestGuard: { kind: 'unguarded' },
    secrets: [],
    timeoutMs: 5_000,
    signal: AbortSignal.timeout(5_000),
    xhrBodyBudget: { chars: 0 },
    onDenied: () => undefined,
    onRecord: () => undefined,
  }
}

/** Drive one GET through the real WireTap seam; returns its single recorded ledger row. */
async function tapOnce(
  broker: RequestBroker,
  headers: Record<string, string> = {},
  path = '/api/orders',
): Promise<{ disposition: string; denyReason: string | undefined }> {
  const runId = `run-${randomUUID()}`
  let aborted: string | null = null
  const route: WireTapRoute = {
    request: () => ({
      url: () => `${APP}${path}`,
      method: () => 'GET',
      headers: () => headers,
      postData: () => null,
      resourceType: () => 'fetch',
      isNavigationRequest: () => false,
      frame: () => ({ parentFrame: () => null }),
    }),
    abort: async code => {
      aborted = code ?? 'aborted'
    },
    fulfill: async () => {
      throw new Error('a denied request must never be fulfilled')
    },
  }
  await interceptBrowserRequest(route, noopContext, deps, site(runId, broker))
  assert.equal(aborted, 'blockedbyclient')
  const rows = operationLedgerForRun(runId).snapshot().rows
  assert.equal(rows.length, 1)
  return { disposition: rows[0]!.disposition, denyReason: rows[0]!.denyReason ?? undefined }
}

const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }

/**
 * A real broker over a stub outer-edge wire transport that answers every dial with a `302` to `location` (the broker
 * admits the redirect hop itself).
 */
function wireBroker(location: string | null, dialed: string[] = []): RequestBroker {
  const transport = async (url: URL): Promise<RawHttpResponse> => {
    dialed.push(url.href)
    const body = location === null ? '{}' : ''
    const headers: Record<string, string> =
      location === null ? { 'content-type': 'application/json' } : { location }
    return {
      status: location === null ? 200 : 302,
      headers,
      body,
      bodyBytes: Buffer.byteLength(body),
    }
  }
  return new SealedRunBroker({
    resolve: async () => [publicAddr],
    transport,
  })
}

describe('WireTap broker-denial disposition is keyed on the error type', () => {
  test('real policy-coded denials (redirect hop out_of_scope, malformed_path) record denied_policy', async () => {
    const dialed: string[] = []
    const offGrant = await tapOnce(wireBroker('https://quota.other.lab/rate-limit', dialed))
    assert.deepEqual(offGrant, { disposition: 'denied_policy', denyReason: 'broker_denied' })
    assert.deepEqual(dialed, [`${APP}/api/orders`], 'the off-grant redirect hop is never dialed')
    const malformed = await tapOnce(wireBroker(null), {}, '/api/orders%2F1')
    assert.deepEqual(malformed, { disposition: 'denied_policy', denyReason: 'broker_denied' })
  })

  test('the real broker denials carry policy codes; a refused redirect settles its 3xx with one', async () => {
    const codeOf = (broker: RequestBroker, g: Grant = grant(), pathAndQuery = '/api/orders') =>
      broker
        .executeHttp(
          {
            hopCustody: 'host_choreography',
            egress: { plane: 'script_http', roundId: null },
            origin: APP,
            method: 'GET',
            pathAndQuery,
            followRedirects: true,
          },
          g,
          AbortSignal.timeout(5_000),
        )
        .then(
          res => res.redirectOutcome,
          (e: unknown) => (e instanceof BrokerDenied ? e.reasonCode : e),
        )
    // A real grant scope policy that targets only another origin: the broker's own scope check refuses the dial.
    const offPolicy: Grant = {
      ...grant(),
      scopePolicy: { mode: 'ephemeral_lab', targetOrigins: ['https://other.lab'] },
    }
    assert.equal(await codeOf(wireBroker(null), offPolicy), 'out_of_scope')
    assert.deepEqual(await codeOf(wireBroker('https://quota.other.lab/rate-limit')), {
      kind: 'redirect_refused',
      reasonCode: 'out_of_scope',
      refusedTarget: 'https://quota.other.lab/rate-limit',
    })
    assert.equal(await codeOf(wireBroker(null), grant(), '/api/orders%2F1'), 'malformed_path')
  })

  test('a real header denial whose message names budget-exhausted records denied_policy (no message classification)', async () => {
    const headers = { 'X-Budget-Exhausted': '1', 'x-budget-exhausted': '1' }
    const thrown = await wireBroker(null)
      .executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin: APP,
          method: 'GET',
          pathAndQuery: '/api/orders',
          headers,
        },
        grant(),
        AbortSignal.timeout(5_000),
      )
      .then(
        () => null,
        (e: unknown) => e,
      )
    assert.ok(thrown instanceof BrokerDenied)
    assert.equal(thrown.reasonCode, 'invalid_header')
    assert.match(thrown.message, /budget-exhausted/)
    const row = await tapOnce(wireBroker(null), headers)
    assert.deepEqual(row, { disposition: 'denied_policy', denyReason: 'broker_denied' })
  })
})

describe('a declared request body is empty only when Chromium says so', () => {
  test('exposesNoBody: hasPostData with unread bytes is never an empty body', () => {
    const request = { url: `${APP}/x`, method: 'POST' }
    assert.equal(exposesNoBody(request), true)
    assert.equal(exposesNoBody({ ...request, hasPostData: false }), true)
    assert.equal(
      exposesNoBody({ ...request, hasPostData: true, postDataEntries: [{ bytes: '' }] }),
      true,
    )
    for (const postDataEntries of [undefined, [], [{}], [{ bytes: '' }, {}], [{ bytes: 'eA==' }]])
      assert.equal(
        exposesNoBody({
          ...request,
          hasPostData: true,
          ...(postDataEntries ? { postDataEntries } : {}),
        }),
        false,
        JSON.stringify(postDataEntries),
      )
  })

  /** One page `fetch` of the real page: its answer's status, or `refused`. */
  const PAGE = `<!doctype html><p id=out></p><script>
    const typed = { 'content-type': 'application/json' }
    const stream = () => new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode('{}')); c.close() } })
    const send = (path, init) => fetch(path, { headers: typed, ...init }).then(r => r.status, () => 'refused')
    ;(async () => {
      const out = []
      for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) out.push(await send('/empty', { method }))
      out.push(await send('/empty', { method: 'POST', body: '' }))
      out.push(await send('/empty', { method: 'POST', body: new Blob([]) }))
      out.push(await send('/text', { method: 'POST', body: '{"a":1}' }))
      out.push(await send('/stream', { method: 'POST', duplex: 'half', body: stream() }))
      document.querySelector('#out').textContent = out.join()
      document.body.dataset.done = '1'
    })()
  </script>`

  // A delete may destroy seeded state, so the shared lab refuses it; a round on its own lab copy sends it.
  for (const [custody, deleted] of [
    ['isolated_prove', '204'],
    ['shared_explore', 'refused'],
  ] as const)
    test(`${custody}: empty typed writes reach the app as the persona; an unreadable upload is refused (0 FP)`, async t => {
      const app = await loopbackLivePages(t, (hit, res) => {
        if (hit.path === '/')
          return void res.writeHead(200, { 'content-type': 'text/html' }).end(PAGE)
        res.writeHead(hit.cookie.includes(VAULT_COOKIE) ? 204 : 401).end()
      })
      if (app === null) return
      const live = await app.open({ jar: 'lease' }, custody)
      try {
        await live.goto(app.origin)
        await live.locator('body[data-done]').waitFor()
        assert.equal(
          await live.locator('#out').textContent(),
          `204,204,204,${deleted},204,204,204,refused`,
        )
      } finally {
        await live.close()
      }
      assert.deepEqual(
        app.hits.slice(1).map(h => `${h.method} ${h.path} ${h.body}`.trim()),
        [
          ...['POST /empty', 'PUT /empty', 'PATCH /empty'],
          ...(deleted === '204' ? ['DELETE /empty'] : []),
          ...['POST /empty', 'POST /empty', 'POST /text {"a":1}'],
        ],
        'a refused write never reaches the app, not even body-less',
      )
    })
})
