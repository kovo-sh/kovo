/**
 * WireTap ledger dispositions for broker denials are classified by the structured `BrokerDenied.reasonCode`
 * (closed-enum admission code), never by regex over the human-facing error message.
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
import { BrokerDenied, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'
import type { RequestAdmissionEngineOptions } from '../src/server/boundary/transport/request-admission.ts'

const APP = 'https://app.lab'
const deps: WireTapDeps = {
  classify: classifyBrowserHttpRequest,
  resolvePersona: resolvePersonaForBrowserRequest,
}
const noopContext: WireTapContext = {
  addInitScript: async () => undefined,
  route: async () => undefined,
}

function grant(): Grant {
  return {
    origin: APP,
    tier: 2,
    maxRpsPerOrigin: 50,
    canRead: (origin: string) => origin === APP,
    audit: () => undefined,
  } as unknown as Grant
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
): Promise<{ disposition: string; denyReason: string | undefined }> {
  const runId = `run-${randomUUID()}`
  let aborted: string | null = null
  const route: WireTapRoute = {
    request: () => ({
      url: () => `${APP}/api/orders`,
      method: () => 'GET',
      headers: () => ({}),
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

/** A real broker whose admission engine runs the given budget / rate-limit hooks (denies before any dial). */
function hookedBroker(
  hooks: Pick<RequestAdmissionEngineOptions, 'budgetCheck' | 'rateLimitCheck'>,
): RequestBroker {
  return new RequestBroker({ admissionEngine: new RequestAdmissionEngine({ env: {}, ...hooks }) })
}

/** A broker stub that throws a hand-built denial (only for the policy-code negative cases). */
function throwingBroker(err: Error): RequestBroker {
  return {
    executeHttp: async () => {
      throw err
    },
    sessionCookiesForBrowser: () => [],
  } as unknown as RequestBroker
}

describe('WireTap broker-denial disposition is keyed on BrokerDenied.reasonCode', () => {
  test('real admission budget hook denial (no code supplied -> budget_exhausted) records budget_exhausted', async () => {
    // Message deliberately free of budget/quota/rate-limit words: classification must come from the code alone.
    const broker = hookedBroker({
      budgetCheck: () => ({ allowed: false, reason: 'Run allowance spent.' }),
    })
    const row = await tapOnce(broker)
    assert.deepEqual(row, { disposition: 'budget_exhausted', denyReason: 'broker_budget' })
  })

  test('real admission rate-limit hook denial (rate_limited) records budget_exhausted', async () => {
    const broker = hookedBroker({
      rateLimitCheck: () => ({ allowed: false, reason: 'Slow down.', retryAfterMs: 250 }),
    })
    const row = await tapOnce(broker)
    assert.deepEqual(row, { disposition: 'budget_exhausted', denyReason: 'broker_budget' })
  })

  test('the real budget denial carries the structured code through toBrokerDenied', async () => {
    const broker = hookedBroker({
      budgetCheck: () => ({ allowed: false, reason: 'Run allowance spent.' }),
    })
    const thrown = await broker
      .executeHttp(
        {
          hopCustody: 'host_choreography',
          origin: APP,
          method: 'GET',
          pathAndQuery: '/api/orders',
        },
        grant(),
        AbortSignal.timeout(5_000),
      )
      .then(
        () => null,
        (e: unknown) => e,
      )
    assert.ok(thrown instanceof BrokerDenied)
    assert.equal(thrown.reasonCode, 'budget_exhausted')
  })

  test('policy-coded denial whose message mentions quota / rate limit records denied_policy', async () => {
    const quota = await tapOnce(
      throwingBroker(new BrokerDenied('Tenant quota page is out of scope.', 'out_of_scope')),
    )
    assert.deepEqual(quota, { disposition: 'denied_policy', denyReason: 'broker_denied' })
    const rate = await tapOnce(
      throwingBroker(new BrokerDenied('Rate limit admin endpoint denied.', 'explicit_denylist')),
    )
    assert.deepEqual(rate, { disposition: 'denied_policy', denyReason: 'broker_denied' })
  })

  test('uncoded denial whose message says "budget exhausted" records denied_policy (no message classification)', async () => {
    const row = await tapOnce(throwingBroker(new BrokerDenied('Request budget exhausted for run.')))
    assert.deepEqual(row, { disposition: 'denied_policy', denyReason: 'broker_denied' })
  })
})
