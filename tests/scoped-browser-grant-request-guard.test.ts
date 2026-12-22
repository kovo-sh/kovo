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
import { HOP_LEASE_ONLY } from '../src/server/boundary/browser/wire-tap.ts'
import {
  UNGUARDED_REQUESTS,
  type BrowserRequestGuard,
} from '../src/server/boundary/browser/wire-tap-request-guard.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { RuntimeBrowserVisitResult } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  createProveBrowserApi,
  type ProveBrowserPort,
} from '../src/server/verify/coding-prove/prove-browser.ts'
import { testBrowserCustody } from './helpers/prove-browser-custody.ts'
import {
  unexpectedHandleLivePage,
  unexpectedRuntimeLivePage,
} from './helpers/live-page-test-fakes.ts'
import { QUIESCED_HYDRATION, QUIESCED_VISIT_OUTCOME } from './helpers/browser-visit-outcome.ts'

const APP = 'http://127.0.0.1:9'

const grant = {
  canRead: (origin: string) => origin === APP,
  audit: () => undefined,
  scopePolicy: undefined,
  secrets: [],
} as unknown as Grant

const GUARDED: BrowserRequestGuard = Object.freeze({ kind: 'guarded', consult: () => 'proceed' })

/** Compile-time pins: each `@ts-expect-error` must stay an error or `tsc` fails. */
function illegalUnguardedVisits(runtime: ScopedBrowserRuntime): readonly unknown[] {
  // @ts-expect-error -- an isolated visit request without its request guard is unrepresentable.
  const req: BrowserVisitRequest = { origin: APP, pathAndQuery: '/' }
  // @ts-expect-error -- grant visit options without a request guard are unrepresentable.
  const opts: ScopedBrowserVisitOptions = { timeoutMs: 1_000 }
  // @ts-expect-error -- a runtime visit cannot omit its options (and with them the guard).
  const visit = runtime.visitPage('alice', `${APP}/`)
  // @ts-expect-error -- a runtime session cannot omit its options either.
  const session = runtime.runSession('alice', `${APP}/`, [])
  return [req, opts, visit, session]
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
    await runtime.visitPage('alice', `${APP}/`, { requestGuard: GUARDED })
    await runtime.runSession('alice', `${APP}/`, [], { requestGuard: UNGUARDED_REQUESTS })
    assert.equal(seen.length, 2)
    assert.equal(seen[0]!.requestGuard, GUARDED)
    assert.equal(seen[1]!.requestGuard, UNGUARDED_REQUESTS)
  })

  test('the round quiesce wrapper preserves the caller guard', async () => {
    const { runtime, seen } = recordingGrant()
    const round = withBrowserQuiesce(runtime, HOP_LEASE_ONLY)
    await round.visitPage('alice', `${APP}/`, { requestGuard: GUARDED })
    await round.runSession('alice', `${APP}/`, [], { requestGuard: GUARDED })
    assert.deepEqual(
      seen.map(r => r.requestGuard),
      [GUARDED, GUARDED],
    )
    assert.ok(seen.every(r => r.quiesceOf === HOP_LEASE_ONLY))
  })

  test('a script kovo.browser visit names UNGUARDED_REQUESTS explicitly', async () => {
    const seen: ScopedBrowserVisitOptions[] = []
    const port: ProveBrowserPort = {
      openLivePage: unexpectedRuntimeLivePage,
      visitPage: async (_p, url, opts) => (seen.push(opts), emptyVisit(url)),
      runSession: async (_p, url, _steps, opts) => (seen.push(opts), emptyVisit(url)),
    }
    const api = createProveBrowserApi({
      browserPort: port,
      emitCounter: () => {},
      onCapturedExchange: () => {},
      allowedOrigins: [APP],
      personas: ['alice'],
      custody: testBrowserCustody(),
    })
    await api.visit('alice', '/')
    await api.session('alice', '/', [{ kind: 'click', selector: '#go' }])
    assert.equal(seen.length, 2)
    assert.ok(seen.every(o => o.requestGuard === UNGUARDED_REQUESTS))
  })
})
