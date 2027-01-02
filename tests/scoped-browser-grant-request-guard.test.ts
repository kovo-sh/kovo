/**
 * The render sweep's pre-send fence (`BrowserRequestGuard`) is a REQUIRED member of every browser visit seam: the
 * isolated `BrowserVisitRequest`, the grant's `ScopedBrowserVisitOptions` and the `ScopedBrowserRuntime` `opts`
 * argument. An absent guard used to fall back silently to `UNGUARDED_REQUESTS`, so any wrapper that rebuilt the options
 * without the field disabled the fence with no type error. Unfenced callers now name `UNGUARDED_REQUESTS` explicitly.
 *
 * Hermetic: in-memory ports; no Chromium, no network, well under 5s.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { createBrowserPort } from '../src/server/boundary/browser/port.ts'
import {
  bindScopedBrowserGrant,
  withBrowserQuiesce,
  type ScopedBrowserRuntime,
  type ScopedBrowserVisitOptions,
} from '../src/server/boundary/browser/scoped-browser-grant.ts'
import type {
  BrowserVisitRequest,
  BrowserVisitResult,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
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
import type { BrowserRequestGuard } from '../src/server/boundary/browser/wire-tap-request-guard.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { STATE_CHANGE_APPROVED } from '../src/server/boundary/transport/request-admission.ts'
import type { RuntimeBrowserVisitResult } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { scopedRenderSweepPort } from '../src/server/verify/coding-prove/prove-browser-render-sweep-port.ts'
import type { RoundVisitOptions } from '../src/server/verify/coding-prove/prove-round-browser.ts'
import type { ProveBrowserPort } from '../src/server/verify/coding-prove/prove-browser.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import type { LivePageWriteSeal } from '../src/server/verify/coding-prove/prove-live-page-write-seal.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { withRenderedLivePages } from './helpers/rendered-live-page.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { unexpectedHandleLivePage } from './helpers/live-page-test-fakes.ts'
import { QUIESCED_HYDRATION, QUIESCED_VISIT_OUTCOME } from './helpers/browser-visit-outcome.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { CANONICAL_LOGIN, type LoginUniverse } from '../src/server/broker-session-isolation.ts'

const APP = 'http://127.0.0.1:9'

const grant = {
  canRead: (origin: string) => origin === APP,
  audit: () => undefined,
  scopePolicy: undefined,
  secrets: [],
} as unknown as Grant

const GUARDED: BrowserRequestGuard = Object.freeze({ kind: 'guarded', consult: () => 'proceed' })

const BARE = { runId: null, origin: APP, pathAndQuery: '/' }

/** Compile-time pins: each `@ts-expect-error` must stay an error or `tsc` fails. */
function illegalUnguardedVisits(runtime: ScopedBrowserRuntime): readonly unknown[] {
  // @ts-expect-error -- an isolated visit request without its request guard is unrepresentable.
  const req: BrowserVisitRequest = { ...BARE, universe: CANONICAL_LOGIN }
  // @ts-expect-error -- grant visit options without a request guard are unrepresentable.
  const opts: ScopedBrowserVisitOptions = {
    ...{ universe: CANONICAL_LOGIN, signal: undefined, onCounter: () => undefined },
    timeoutMs: 1_000,
  }
  // @ts-expect-error -- a runtime visit cannot omit its options (and with them the guard).
  const visit = runtime.visitPage('alice', `${APP}/`)
  return [req, opts, visit]
}
void illegalUnguardedVisits

function recordingGrant(): { runtime: ScopedBrowserRuntime; seen: BrowserVisitRequest[] } {
  const seen: BrowserVisitRequest[] = []
  const port = createBrowserPort({
    openBrowser: async () => ({
      browser: {
        openLivePage: unexpectedHandleLivePage,
        visitPage: async (req: BrowserVisitRequest) => {
          seen.push(req)
          return {
            ...QUIESCED_VISIT_OUTCOME,
            status: 200,
            finalUrl: `${APP}/`,
            title: 't',
            domSnippet: '',
            xhrRequests: [],
            consoleMessages: [],
          } as unknown as BrowserVisitResult
        },
      },
      close: async () => undefined,
    }),
  })
  const runtime = bindScopedBrowserGrant({ port, grant, allowedOrigins: [APP], maxConcurrent: 1 })
  return { runtime, seen }
}

function emptyVisit(url: string): RuntimeBrowserVisitResult {
  return {
    status: 200,
    finalUrl: url,
    title: 't',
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

describe('scoped browser request guard is a required seam member', () => {
  test('the grant forwards the caller guard verbatim for both variants', async () => {
    const { runtime, seen } = recordingGrant()
    await runtime.visitPage('alice', `${APP}/`, {
      universe: CANONICAL_LOGIN,
      requestGuard: GUARDED,
      onCounter: () => undefined,
      signal: undefined,
    })
    await runtime.visitPage('alice', `${APP}/`, {
      universe: CANONICAL_LOGIN,
      requestGuard: UNGUARDED_REQUESTS,
      onCounter: () => undefined,
      signal: undefined,
    })
    assert.equal(seen.length, 2)
    assert.equal(seen[0]!.requestGuard, GUARDED)
    assert.equal(seen[1]!.requestGuard, UNGUARDED_REQUESTS)
  })

  test('the round quiesce wrapper preserves the caller guard', async () => {
    const { runtime, seen } = recordingGrant()
    const round = withBrowserQuiesce(runtime, HOP_LEASE_ONLY, CANONICAL_LOGIN)
    await round.visitPage('alice', `${APP}/`, {
      universe: CANONICAL_LOGIN,
      requestGuard: GUARDED,
      onCounter: () => undefined,
      signal: undefined,
    })
    assert.deepEqual(
      seen.map(r => r.requestGuard),
      [GUARDED],
    )
    assert.ok(seen.every(r => r.quiesceOf === HOP_LEASE_ONLY))
  })

  test('the world of the round wins over the one the options carry', async () => {
    const { runtime, seen } = recordingGrant()
    const dial = {
      ...{ forkId: 'kovo_fork_0000000000000001', loopbackOrigin: 'http://127.0.0.1:10' },
      ...{ canonicalOrigin: APP, s0Epoch: null, templateId: null },
    }
    const onCopy: LoginUniverse = { kind: 'fork', dial }
    // A bare `forkDial` is what the options carried before: it names no world any more.
    const ofCopy = {
      ...{ universe: onCopy, forkDial: dial },
      ...{ requestGuard: UNGUARDED_REQUESTS, signal: undefined },
      onCounter: () => undefined,
    }
    const live = withBrowserQuiesce(runtime, HOP_LEASE_ONLY, CANONICAL_LOGIN)
    await live.visitPage('alice', `${APP}/`, ofCopy)
    const copy = withBrowserQuiesce(runtime, HOP_LEASE_ONLY, onCopy)
    await copy.visitPage('alice', `${APP}/`, { ...ofCopy, universe: CANONICAL_LOGIN })
    assert.deepEqual(
      seen.map(r => r.universe),
      [CANONICAL_LOGIN, onCopy],
    )
  })

  test('a visit the host settles rides the guard of the write seal opened for it', async () => {
    const seen: RoundVisitOptions[] = []
    const port = scopedRenderSweepPort(
      { visitPage: async (_p, url, opts) => (seen.push(opts), emptyVisit(url)) },
      new AbortController().signal,
      () => undefined,
    )
    const seals: LivePageWriteSeal['requestGuard'][] = []
    for (let i = 0; i < 2; i++) {
      const requestGuard: LivePageWriteSeal['requestGuard'] = {
        kind: 'admitted',
        admit: async () => undefined,
        admitTunnel: async () => undefined,
        admitClientMessage: async () => undefined,
      }
      seals.push(requestGuard)
      await port.visit({
        ...{ persona: 'alice', url: `${APP}/`, timeoutMs: 1_000 },
        attestationNonce: 'guard-seal-nonce-0123456789',
        guard: { kind: 'write_seal', requestGuard },
      })
    }
    assert.equal(seen.length, 2)
    assert.ok(seen.every((o, i) => o.requestGuard === seals[i]))
  })

  test('every script page opens with the guard of its own write seal, on every load and action', async () => {
    const opened: BrowserRequestGuard[] = []
    const loads: BrowserRequestGuard[] = []
    const rendered = withRenderedLivePages({
      visitPage: async (_p, url, opts) => (loads.push(opts.requestGuard), emptyVisit(url)),
    })
    const port: ProveBrowserPort = {
      ...rendered,
      openLivePage: (persona, opts) => {
        opened.push(opts.requestGuard)
        return rendered.openLivePage(persona, opts)
      },
    }
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'browser-request-guard',
      targetOrigin: APP,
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
    const out = await host.runExploreScript({
      script: `for (let i = 0; i < 2; i++) {
        const page = await kovo.user('alice').newPage()
        await page.goto('/')
        await page.locator('#go').click()
      }`,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(opened.length, 2)
    assert.ok(opened.every(g => g.kind === 'admitted'))
    assert.notEqual(opened[0], opened[1], 'each page has its own seal')
    const [first, second] = opened
    assert.equal(loads.length, 4)
    assert.ok(loads.every((g, i) => g === (i < 2 ? first : second)))
  })
})

describe('an admitted guard at the WireTap', () => {
  const LAB = 'https://app.lab'
  const PRINCIPAL = `${LAB}/api/users/u-1`
  const publicAddr = { address: '93.184.216.34', family: 4 as const }

  /** One page request through the real WireTap and broker; the transport is the scripted outer edge. */
  async function tapped(
    method: string,
    url: string,
    redirect: { readonly to: string; readonly status: 307 | 308 } | null,
    resourceType: 'document' | 'fetch' = 'document',
  ) {
    const wire: string[] = []
    const broker = new SealedRunBroker({
      resolve: async () => [publicAddr],
      transport: async (at, _addr, _signal, options) => {
        wire.push(`${options?.method ?? 'GET'} ${at.pathname}`)
        const moved = redirect !== null && at.href === url ? redirect : null
        return {
          status: moved?.status ?? 200,
          headers: moved === null ? {} : { location: moved.to },
          body: '',
          bodyBytes: 0,
        }
      },
    })
    const out = { fulfilled: false, aborted: false, denied: [] as string[] }
    const route: WireTapRoute = {
      request: () => ({
        url: () => url,
        method: () => method,
        headers: () => ({ 'content-type': 'text/plain' }),
        postData: () => 'x',
        resourceType: () => resourceType,
        isNavigationRequest: () => resourceType === 'document',
        frame: () => ({ parentFrame: () => null }),
      }),
      abort: async () => void (out.aborted = true),
      fulfill: async () => void (out.fulfilled = true),
    }
    const site: WireTapSite = {
      ...{ broker, tier: 2, allowLocalLab: false, assetScope: undefined, pageOrigin: LAB },
      grant: {
        ...{ canRead: (o: string) => o === LAB, audit: () => undefined },
        isStateChangeApproved: () => STATE_CHANGE_APPROVED,
        ...{ tier: 3, personas: new Map() },
      } as unknown as Grant,
      persona: undefined,
      brokerScope: { runId: 'run-admitted-guard' },
      beforeWireSend: async () => undefined,
      quiesceOf: HOP_LEASE_ONLY,
      requestGuard: {
        kind: 'admitted',
        admit: async hop => {
          if (hop.method !== 'GET' && hop.url === PRINCIPAL) throw new Error('refused')
        },
        admitTunnel: async () => undefined,
        admitClientMessage: async () => undefined,
      },
      ...{ secrets: [], timeoutMs: 2_000, signal: AbortSignal.timeout(2_000) },
      xhrBodyBudget: { chars: 0 },
      onDenied: d => void out.denied.push(d.reason.kind),
      onRecord: () => undefined,
    }
    const context = { addInitScript: async () => undefined, route: async () => undefined }
    const deps = {
      classify: classifyBrowserHttpRequest,
      resolvePersona: resolvePersonaForBrowserRequest,
    }
    await interceptBrowserRequest(route, context, deps, site)
    return { ...out, wire }
  }

  test('a refused request never reaches the broker; an admitted one is fulfilled', async () => {
    const refused = await tapped('POST', PRINCIPAL, null)
    assert.deepEqual(refused.wire, [])
    assert.deepEqual([refused.aborted, refused.denied], [true, ['request_guard']])
    const admitted = await tapped('POST', `${LAB}/notes`, null)
    assert.deepEqual([admitted.wire, admitted.fulfilled], [['POST /notes'], true])
  })

  test('a 307 that would repeat the write at a refused target is never handed to Chromium', async () => {
    const refused = await tapped('POST', `${LAB}/notes`, { to: PRINCIPAL, status: 307 })
    assert.deepEqual([refused.wire, refused.fulfilled], [['POST /notes'], false])
    assert.deepEqual(refused.denied, ['request_guard'])
    const admitted = await tapped('POST', `${LAB}/notes`, {
      to: `${LAB}/other`,
      status: 307,
    })
    assert.equal(admitted.fulfilled, true)
  })

  for (const status of [307, 308] as const)
    test(`a fetch never repeats its write through a ${status} at a refused target`, async () => {
      const refused = await tapped('POST', `${LAB}/notes`, { to: PRINCIPAL, status }, 'fetch')
      assert.deepEqual(refused.wire, ['POST /notes'], 'nothing is sent to the redirect target')
      assert.deepEqual([refused.aborted, refused.fulfilled], [true, false])
      const other = { to: `${LAB}/other`, status }
      const admitted = await tapped('POST', `${LAB}/notes`, other, 'fetch')
      assert.deepEqual(admitted.wire, ['POST /notes'], 'the host follows nothing itself')
      assert.deepEqual([admitted.aborted, admitted.fulfilled], [false, true])
      // Chromium does, and that request is judged like any other (`tests/ui/scan-browser-cors-redirects.test.ts`).
      const followed = await tapped('POST', PRINCIPAL, null, 'fetch')
      assert.deepEqual([followed.wire, followed.aborted], [[], true])
    })
})
