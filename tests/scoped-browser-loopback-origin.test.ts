/**
 * Scoped-browser loopback origins: an explicitly granted `http://127.0.0.1:<port>` target navigates through the
 * ONE WireTap classifier without the process-level local-lab opt-in (hosted arena runtime grant), while
 * non-granted loopback ports, foreign origins, and plaintext public origins still abort with `blockedbyclient`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import {
  classifyBrowserHttpRequest,
  wireTapDeps,
} from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import { HOP_LEASE_ONLY, interceptBrowserRequest } from '../src/server/boundary/browser/wire-tap.ts'
import type {
  WireTapContext,
  WireTapRoute,
  WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import type { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

/** Placeholder ports for the pure classifier cases (nothing dials them); WireTap cases use an ephemeral listener. */
const TARGET = 'http://127.0.0.1:13101'
const OTHER_LOOPBACK = 'http://127.0.0.1:13102'
const FOREIGN = 'https://foreign.example'
const PLAINTEXT_PUBLIC = 'http://public.example'
const noopContext: WireTapContext = {
  route: async () => undefined,
}

function grantFor(allowed: readonly string[]): Grant {
  const set = new Set(allowed)
  return { tier: 2, canRead: (o: string) => set.has(o), audit: () => undefined } as unknown as Grant
}

function classify(url: string, allowed: readonly string[], allowLocalLab = false) {
  const grant = grantFor(allowed)
  return classifyBrowserHttpRequest({
    method: 'GET',
    url,
    tier: 2,
    canRead: o => grant.canRead(o),
    allowLocalLab,
    scopePolicy: undefined,
  })
}

/** Ephemeral loopback target: every request the real broker sends lands here (path + query recorded). */
async function loopbackTarget(t: TestContext) {
  const sent: string[] = []
  const listener = await listenDisposable(t, (req, res) => {
    sent.push(req.url ?? '')
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end('<html></html>')
  })
  const broker = new SealedRunBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  return { origin: listener.origin, sent, broker }
}

/** Drive one document navigation through the real WireTap seam; returns the abort code or the fulfilled status. */
async function navigate(
  broker: RequestBroker,
  url: string,
  pageOrigin: string,
  allowed: readonly string[],
) {
  const site: WireTapSite = {
    broker,
    grant: grantFor(allowed),
    tier: 2,
    allowLocalLab: false,
    assetScope: undefined,
    pageOrigin,
    persona: undefined,
    brokerScope: { runId: `run-${randomUUID()}` },
    beforeWireSend: async () => undefined,
    quiesceOf: HOP_LEASE_ONLY,
    requestGuard: { kind: 'unguarded' },
    secrets: [],
    timeoutMs: 2_000,
    signal: AbortSignal.timeout(2_000),
    xhrBodyBudget: { chars: 0 },
    onDenied: () => undefined,
    onRecord: () => undefined,
  }
  let aborted: string | null = null
  let fulfilled: number | null = null
  const route: WireTapRoute = {
    request: () => ({
      url: () => url,
      method: () => 'GET',
      headers: () => ({}),
      postData: () => null,
      resourceType: () => 'document',
      isNavigationRequest: () => true,
      frame: () => ({ parentFrame: () => null }),
    }),
    abort: async code => {
      aborted = code ?? 'aborted'
    },
    fulfill: async init => {
      fulfilled = init.status ?? 200
    },
  }
  await interceptBrowserRequest(route, noopContext, wireTapDeps, site)
  return { aborted, fulfilled }
}

describe('scoped-browser loopback origin scope', () => {
  test('explicitly granted http loopback origin is admitted without the local-lab opt-in', () => {
    assert.deepEqual(classify(`${TARGET}/`, [TARGET]), {
      allowed: true,
      assetHydration: false,
      readOnlyGraphql: false,
      reason: null,
    })
  })

  test('non-granted loopback port, foreign origin, and plaintext public origin stay denied', () => {
    assert.equal(classify(`${OTHER_LOOPBACK}/`, [TARGET]).reason, 'out_of_scope')
    assert.equal(classify(`${FOREIGN}/`, [TARGET]).reason, 'out_of_scope')
    // Granted but plaintext and non-loopback: the protocol gate still requires the local-lab opt-in.
    assert.equal(classify(`${PLAINTEXT_PUBLIC}/`, [PLAINTEXT_PUBLIC]).reason, 'invalid_protocol')
    assert.equal(classify(`${PLAINTEXT_PUBLIC}/`, [PLAINTEXT_PUBLIC], true).allowed, true)
  })

  test('WireTap navigates the granted loopback target through the broker (no blockedbyclient)', async t => {
    const target = await loopbackTarget(t)
    const out = await navigate(target.broker, `${target.origin}/`, target.origin, [target.origin])
    assert.equal(out.aborted, null)
    assert.equal(out.fulfilled, 200)
    assert.deepEqual(target.sent, ['/'])
  })

  test('WireTap aborts non-granted loopback and foreign navigations before any broker send', async t => {
    const target = await loopbackTarget(t)
    const other = await loopbackTarget(t)
    for (const url of [`${other.origin}/`, `${FOREIGN}/`, `${PLAINTEXT_PUBLIC}/`]) {
      const out = await navigate(target.broker, url, target.origin, [
        target.origin,
        PLAINTEXT_PUBLIC,
      ])
      assert.equal(out.aborted, 'blockedbyclient', url)
      assert.equal(out.fulfilled, null, url)
    }
    assert.deepEqual(target.sent, [], 'the granted target saw no request')
    assert.deepEqual(other.sent, [], 'the non-granted loopback port saw no request')
  })
})
