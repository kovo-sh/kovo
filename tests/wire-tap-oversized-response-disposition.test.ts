/**
 * A target that answers with a body too large for the page did answer: the WireTap records `sent` with
 * `delivery: 'body_over_page_ceiling'`, so Phase-0 folds the endpoint into the surface. A wire failure on the same
 * route stays `failed_network` and names no endpoint (clean twin).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { after, describe, test } from 'node:test'
import { operationLedgerForRun } from '../src/server/boundary/ledger/operation-ledger.ts'
import {
  classifyBrowserHttpRequest,
  resolvePersonaForBrowserRequest,
} from '../src/server/boundary/browser/scoped-browser.ts'
import { HOP_LEASE_ONLY, interceptBrowserRequest } from '../src/server/boundary/browser/wire-tap.ts'
import type { DeniedRequest } from '../src/server/boundary/browser/wire-tap-nav-ledger.ts'
import type { Grant, RawHttpResponse } from '../src/server/boundary/transport/broker.ts'
import {
  foldOperationLedgerIntoSurface,
  type Phase0SurfaceFinalizeInput,
} from '../src/server/discovery/providers/index.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { realRunStore } from './helpers/real-run-store.ts'

const APP = 'https://app.example'
const grant: Grant = {
  origin: APP,
  tier: 2,
  maxRpsPerOrigin: 1000,
  canRead: o => o === APP,
  audit: () => undefined,
}

/** One page `fetch` of `/api/export?format=csv` through the real tap and broker; `answer` is the wire's reply. */
async function tapExport(answer: (maxBodyBytes: number) => RawHttpResponse) {
  const runId = `run-${randomUUID()}`
  const denied: DeniedRequest[] = []
  const settled: string[] = []
  const broker = new SealedRunBroker({
    resolve: async () => [{ address: '93.184.216.34', family: 4 }],
    transport: async (_url, _addr, _signal, options) => answer(options?.maxBodyBytes ?? 0),
  })
  await interceptBrowserRequest(
    {
      request: () => ({
        url: () => `${APP}/api/export?format=csv`,
        method: () => 'GET',
        headers: () => ({}),
        postData: () => null,
        resourceType: () => 'fetch',
        isNavigationRequest: () => false,
        frame: () => ({ parentFrame: () => null }),
      }),
      abort: async () => void settled.push('abort'),
      fulfill: async () => void settled.push('fulfill'),
    },
    { route: async () => undefined },
    { classify: classifyBrowserHttpRequest, resolvePersona: resolvePersonaForBrowserRequest },
    {
      broker,
      grant,
      tier: 1,
      allowLocalLab: false,
      assetScope: undefined,
      pageOrigin: APP,
      persona: undefined,
      brokerScope: { runId },
      beforeWireSend: async () => undefined,
      quiesceOf: HOP_LEASE_ONLY,
      requestGuard: UNGUARDED_REQUESTS,
      secrets: [],
      timeoutMs: 5_000,
      signal: AbortSignal.timeout(5_000),
      xhrBodyBudget: { chars: 0 },
      onDenied: d => void denied.push(d),
      onRecord: () => undefined,
    },
  )
  const { store } = realRunStore(after, { runs: [runId] })
  foldOperationLedgerIntoSurface({
    runId,
    grant,
    storage: store,
  } as unknown as Phase0SurfaceFinalizeInput)
  const endpoints = store.listEndpoints(runId).map(e => `${e.method} ${e.pathTemplate}`)
  const params = store.listEndpointParams(runId).map(p => p.name)
  const rows = operationLedgerForRun(runId).snapshot().rows
  assert.equal(rows.length, 1)
  const { disposition, delivery, denyReason } = rows[0]!
  const outcome = { disposition, delivery, denyReason }
  return { outcome, settled, endpoints, params, codes: denied.map(d => d.reason) }
}

const json = (body: string, bodyBytes: number, bodyTruncated: boolean): RawHttpResponse => ({
  status: 200,
  headers: { 'content-type': 'application/json' },
  body,
  bodyBytes,
  ...(bodyTruncated ? { bodyTruncated } : {}),
})

describe('WireTap records an answered over-ceiling response as sent', () => {
  test('over the page ceiling: aborted for the page, sent in the ledger, folded into the surface', async () => {
    const got = await tapExport(max => json('x'.repeat(max), max + 1, true))
    assert.deepEqual(got.outcome, {
      disposition: 'sent',
      delivery: 'body_over_page_ceiling',
      denyReason: undefined,
    })
    assert.deepEqual(got.settled, ['abort'], 'never fulfilled in part')
    const [{ detail, ...refusal } = { detail: '' }, ...others] = got.codes.map(r => {
      assert.ok(r.kind === 'broker_failed')
      return r
    })
    assert.deepEqual(refusal, { kind: 'broker_failed', code: 'response_body_ceiling' })
    assert.deepEqual(others, [])
    assert.match(detail, /^BrowserResponseTruncated KOVO_BROWSER_RESPONSE_TRUNCATED: /)
    assert.deepEqual(got.endpoints, ['GET /api/export'])
    assert.deepEqual(got.params, ['format'])
  })

  test('a whole answer is fulfilled; a wire failure stays failed_network and names no endpoint', async () => {
    const whole = await tapExport(() => json('{}', 2, false))
    assert.deepEqual(whole.outcome, {
      disposition: 'sent',
      delivery: 'fulfilled',
      denyReason: undefined,
    })
    assert.deepEqual(whole.settled, ['fulfill'])
    const failed = await tapExport(() => {
      throw new Error('upstream reset')
    })
    assert.deepEqual(failed.outcome, {
      disposition: 'failed_network',
      delivery: undefined,
      denyReason: 'network_error',
    })
    assert.deepEqual(failed.endpoints, [])
  })
})
