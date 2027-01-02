/**
 * Deep Audit R2 L05 regressions (browser boundary):
 *  - P0-1: the `safe_interactive` destructive guard resolves the effective verb through the canonical
 *    `detectMethodOverride` (header / `_method` carriers) and never matches URL paths against vocabulary.
 *  - P0-3: the WireTap static-chunk cache is partitioned by `(forkId, personaId, origin, url)` and never stores
 *    credential-varying (`Vary: Cookie|Authorization|*`) or private / no-store responses.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  classifyBrowserHttpRequest,
  harvestDestructiveReason,
  resolvePersonaForBrowserRequest,
} from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import { HOP_LEASE_ONLY, interceptBrowserRequest } from '../src/server/boundary/browser/wire-tap.ts'
import type {
  WireTapContext,
  WireTapDeps,
  WireTapRoute,
  WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type {
  Grant,
  PublicAddress,
  RawHttpResponse,
} from '../src/server/boundary/transport/broker.ts'
import type { RuntimeForkDial } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const APP = 'https://app.da2.example'

function harvest(
  method: string,
  path: string,
  opts: { body?: string; headers?: Record<string, string> } = {},
) {
  return classifyBrowserHttpRequest({
    method,
    url: `${APP}${path}`,
    body: opts.body ?? null,
    tier: 2,
    canRead: origin => origin === APP,
    allowLocalLab: false,
    scopePolicy: undefined,
    ...(opts.headers ? { headers: opts.headers } : {}),
    harvestMode: 'safe_interactive',
  })
}

describe('safe_interactive destructive guard uses the canonical method-override resolver', () => {
  test('override carriers resolving to DELETE are hard-aborted', () => {
    const form = { 'content-type': 'application/x-www-form-urlencoded' }
    const cases = [
      harvest('POST', '/api/projects/7?_method=delete'),
      harvest('POST', '/api/projects/7', { headers: { 'X-HTTP-Method-Override': 'DELETE' } }),
      harvest('POST', '/api/projects/7', { headers: { 'x-http-method': 'delete' } }),
      harvest('POST', '/api/projects/7', { headers: form, body: '_method=DELETE&id=7' }),
      harvest('POST', '/api/projects/7', { body: '{"_method":"DELETE","id":7}' }),
      harvest('DELETE', '/api/projects/7'),
    ]
    for (const verdict of cases) {
      assert.equal(verdict.allowed, false)
      assert.equal(verdict.reason, 'harvest_delete_blocked')
    }
  })

  test('benign paths are never vocabulary-matched (no path wordlist)', () => {
    for (const path of ['/catalog/outlets', '/blog/output', '/api/dialog/outbox']) {
      assert.equal(harvest('GET', path).allowed, true, path)
      assert.equal(harvestDestructiveReason({ method: 'GET', url: new URL(`${APP}${path}`) }), null)
    }
    assert.equal(harvest('POST', '/catalog/outlets', { body: '{"name":"north"}' }).allowed, true)
  })

  test('non-DELETE overrides stay admitted; unscannable bodies fail closed', () => {
    const put = harvest('POST', '/api/drafts/1', {
      headers: { 'x-http-method-override': 'PUT' },
      body: '{"title":"x"}',
    })
    assert.equal(put.allowed, true)
    assert.equal(
      harvestDestructiveReason({
        method: 'POST',
        url: new URL(`${APP}/api/drafts/1`),
        headers: { 'content-type': 'application/json' },
        body: '{"_method": "DEL',
      }),
      'harvest_override_unscannable',
    )
  })
})

// ---- static-chunk cache ---------------------------------------------------------------------------------------------

const deps: WireTapDeps = {
  classify: classifyBrowserHttpRequest,
  resolvePersona: resolvePersonaForBrowserRequest,
}
const noopContext: WireTapContext = {
  route: async () => undefined,
}

const persona = (handle: string): ResolvedPersona => ({
  id: `p-${handle}`,
  handle,
  roleLabel: handle,
  tenantRef: null,
  originAllowlist: [APP],
  authKind: 'bearer',
  headerName: null,
  secret: `tok_${handle}_chunk_cache_persona_secret`,
  canaryMarkers: [],
})
const PERSONAS = [persona('alice'), persona('bob')]
const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }

/**
 * Real `RequestBroker` over a stub outer-edge transport serving the chunk. The transport sees only wire bytes: it
 * recovers which persona sent the hop from the bearer the broker put on the wire and echoes it into the chunk body.
 */
function harness(runId: string, respHeaders: Record<string, string>) {
  const calls: Array<{ path: string; persona: string | undefined }> = []
  const transport = async (
    url: URL,
    _addr: PublicAddress,
    _signal: AbortSignal,
    options?: { headers?: Record<string, string> },
  ): Promise<RawHttpResponse> => {
    const auth = Object.entries(options?.headers ?? {}).find(
      ([k]) => k.toLowerCase() === 'authorization',
    )?.[1]
    const who = PERSONAS.find(p => auth === `Bearer ${p.secret}`)?.handle
    calls.push({ path: `${url.pathname}${url.search}`, persona: who })
    const body = `self.persona=${JSON.stringify(who ?? null)}`
    return {
      status: 200,
      headers: { 'content-type': 'application/javascript', ...respHeaders },
      body,
      bodyBytes: Buffer.byteLength(body),
    }
  }
  const broker = new SealedRunBroker({ resolve: async () => [publicAddr], transport })
  const grant: Grant = {
    origin: APP,
    tier: 2,
    maxRpsPerOrigin: 1000,
    canRead: (origin: string) => origin === APP,
    audit: () => undefined,
    personas: new Map(PERSONAS.map(p => [p.handle, p])),
  }
  const site = (persona: string | undefined, forkDial?: RuntimeForkDial): WireTapSite => ({
    broker,
    grant,
    tier: 2,
    allowLocalLab: false,
    assetScope: undefined,
    pageOrigin: APP,
    persona,
    brokerScope: { runId, forkDial },
    beforeWireSend: async () => undefined,
    quiesceOf: HOP_LEASE_ONLY,
    requestGuard: { kind: 'unguarded' },
    secrets: [],
    timeoutMs: 5_000,
    signal: AbortSignal.timeout(5_000),
    xhrBodyBudget: { chars: 0 },
    onDenied: () => undefined,
    onRecord: () => undefined,
  })
  const load = async (persona: string | undefined, forkDial?: RuntimeForkDial): Promise<string> => {
    let body = ''
    const route: WireTapRoute = {
      request: () => ({
        url: () => `${APP}/static/app.js`,
        method: () => 'GET',
        headers: () => ({}),
        postData: () => null,
        resourceType: () => 'script',
        isNavigationRequest: () => false,
        frame: () => ({ parentFrame: () => null }),
      }),
      abort: async () => {
        throw new Error('chunk request must not be aborted')
      },
      fulfill: async response => {
        body = String(response.body ?? '')
      },
    }
    await interceptBrowserRequest(route, noopContext, deps, site(persona, forkDial))
    return body
  }
  return { calls, load }
}

describe('WireTap static-chunk cache never crosses personas', () => {
  test('immutable chunks are partitioned by persona and replayed only to the same persona', async () => {
    const runId = 'run-da2-chunk-persona'
    try {
      const { calls, load } = harness(runId, {
        'cache-control': 'public, max-age=31536000, immutable',
      })
      assert.equal(await load('alice'), 'self.persona="alice"')
      assert.equal(await load('bob'), 'self.persona="bob"')
      assert.equal(await load('alice'), 'self.persona="alice"')
      assert.equal(await load('bob'), 'self.persona="bob"')
      assert.deepEqual(
        calls.map(c => c.persona),
        ['alice', 'bob'],
        'each persona fetches once; replays stay inside its own partition',
      )
    } finally {
      runAllRunDisposers(runId)
    }
  })

  test("a live chunk is never replayed into a lab fork's page, on the same grant and run", async () => {
    const runId = 'run-da2-chunk-fork'
    try {
      const { calls, load } = harness(runId, { 'cache-control': 'public, immutable' })
      assert.equal(await load('alice'), 'self.persona="alice"')
      // No forwarder serves this https origin, so a hop that misses the cache is refused: only a replay has a body.
      const dial = {
        forkId: 'f1',
        loopbackOrigin: 'http://127.0.0.1:9',
        canonicalOrigin: APP,
        s0Epoch: null,
        templateId: null,
      }
      assert.equal(await load('alice', dial), '')
      assert.equal(await load('alice'), 'self.persona="alice"')
      assert.equal(calls.length, 1)
    } finally {
      runAllRunDisposers(runId)
    }
  })

  for (const [label, headers] of [
    [
      'Vary: Cookie',
      { 'cache-control': 'public, max-age=60, immutable', vary: 'Accept-Encoding, Cookie' },
    ],
    ['Vary: Authorization', { 'cache-control': 'immutable', vary: 'authorization' }],
    ['Vary: *', { 'cache-control': 'immutable', vary: '*' }],
    ['Cache-Control: private', { 'cache-control': 'private, max-age=60, immutable' }],
    ['Cache-Control: no-store', { 'cache-control': 'no-store, immutable' }],
    ['Cache-Control: public, x-max-age=60', { 'cache-control': 'public, x-max-age=60' }],
    ['Cache-Control: public, max-age=+60', { 'cache-control': 'public, max-age=+60' }],
    ['Cache-Control: public, max-age=6e1', { 'cache-control': 'public, max-age=6e1' }],
    ['Cache-Control: public, max-age=0', { 'cache-control': 'public, max-age=0' }],
  ] as const) {
    test(`${label} responses are never cached`, async () => {
      const runId = `run-da2-chunk-${label}`
      try {
        const { calls, load } = harness(runId, headers)
        await load('alice')
        await load('alice')
        assert.equal(calls.length, 2)
      } finally {
        runAllRunDisposers(runId)
      }
    })
  }

  for (const cacheControl of [
    'public, max-age="3600"',
    'Public, MAX-AGE=3600',
    'max-age=60 , public',
  ]) {
    test(`RFC 9111 directive parsing admits ${cacheControl}`, async () => {
      const runId = `run-da2-chunk-admit-${cacheControl}`
      try {
        const { calls, load } = harness(runId, { 'cache-control': cacheControl })
        assert.equal(await load('alice'), 'self.persona="alice"')
        assert.equal(await load('alice'), 'self.persona="alice"')
        assert.equal(calls.length, 1, 'second load replays the cached chunk')
      } finally {
        runAllRunDisposers(runId)
      }
    })
  }
})
