/**
 * The Chromium-free page driver of a loopback prove round: a live page's `goto` is one top-level document GET riding
 * the run's real brokered send (a sealed hop of the run fact log), and only an executing inline `<script>` presenting
 * the armed nonce to the attestation binding counts as a callback (the C-8 attestor's counting rules). Bound through the
 * production `createBrowserPort` / `bindScopedBrowserGrant` seams, so only the Chromium page itself is stood in for.
 */
import { createBrowserPort, type BrowserHandle } from '../../src/server/boundary/browser/port.ts'
import {
  bindScopedBrowserGrant,
  withBrowserQuiesce,
} from '../../src/server/boundary/browser/scoped-browser-grant.ts'
import { HOP_LEASE_ONLY } from '../../src/server/boundary/browser/wire-tap.ts'
import type {
  BrowserVisitRequest,
  BrowserVisitResult,
} from '../../src/server/boundary/browser/scoped-browser-types.ts'
import {
  bindDocumentNavigation,
  bindRecordedExchangeId,
  documentLoadOf,
} from '../../src/server/boundary/browser/browser-session-hydration.ts'
import { HOST_EXECUTION_ATTESTATION_BUDGETS } from '../../src/server/core/budgets/run-safety-budgets-witness.ts'
import type { BrokerExchangeResult, Grant } from '../../src/server/boundary/transport/broker.ts'
import type { CodingProveHostOptions } from '../../src/server/verify/coding-prove/prove-host.ts'
import { QUIESCED_VISIT_OUTCOME } from './browser-visit-outcome.ts'
import { unexpectedHandleLivePage } from './live-page-test-fakes.ts'
import { withRenderedLivePages } from './rendered-live-page.ts'

/** The attestation binding an executing payload calls with its nonce. */
export const BINDING = '__kovoAttestExecution'

/** The attestor counts every callback, but keeps the facts of only so many. */
const { maxCallbackTuples } = HOST_EXECUTION_ATTESTATION_BUDGETS

/** Binding calls an executing inline `<script>` makes (escaped markup never executes). */
const bindingCalls = (html: string): string[] =>
  [...html.matchAll(/<script>([^<]*)<\/script>/g)].flatMap(m =>
    [...(m[1] ?? '').matchAll(new RegExp(`${BINDING}\\("([^"]*)"\\)`, 'g'))].map(c => c[1] ?? ''),
  )

/**
 * The C-8 attestor's counting rules over a real brokered page load: the visit's top-level document GET rides the run's
 * brokered send as the viewer (a sealed hop of the run fact log), and only an executing inline script presenting the
 * armed nonce to the binding counts as a callback.
 */
function visitDriver(send: CodingProveHostOptions['send']): BrowserHandle {
  const visitPage = async (req: BrowserVisitRequest, grant: Grant, signal: AbortSignal) => {
    if (!grant.canRead(req.origin)) throw new Error('driver: grant denied origin')
    const url = `${req.origin}${req.pathAndQuery}`
    const page = await send(
      req.persona ?? 'anonymous',
      {
        hopCustody: 'isolated_prove',
        url,
        method: 'GET',
        headers: { accept: 'text/html' },
        round: { kind: 'no_round', reason: 'test' },
        ...(req.universe.kind === 'fork' ? { forkDial: req.universe.dial } : {}),
      },
      signal,
    )
    const html = typeof page.body === 'string' ? page.body : ''
    const calls = req.attestationNonce ? bindingCalls(html) : []
    const okCalls = calls.filter(n => n === req.attestationNonce).length
    const exchange = {
      ...{ method: 'GET', origin: req.origin, finalOrigin: req.origin, redirectOrigins: [] },
      ...{ pathAndQuery: req.pathAndQuery, status: page.status, reqHeaders: {}, respHeaders: {} },
    } as unknown as BrokerExchangeResult
    const start = new URL(req.pathAndQuery, req.origin)
    bindDocumentNavigation(exchange, { kind: 'top_level_document', method: 'GET' }, start, null)
    bindRecordedExchangeId(exchange, page.headers['x-kovo-exchange-id']!)
    const attestedAt = Date.now()
    const result: BrowserVisitResult = {
      ...QUIESCED_VISIT_OUTCOME,
      ...{ origin: req.origin, finalUrl: url, title: '', status: page.status, domSnippet: '' },
      ...{ links: [], forms: [], xhrRequests: [], blockedOrigins: [], consoleMessages: [] },
      postMessageListeners: {
        ...{ count: 0, hasOnMessage: false, handlers: [], observedEvents: 0 },
      },
      ...{ cookieNames: [], localStorageKeys: [], sessionStorageKeys: [] },
      ...(req.attestationNonce
        ? {
            attestation: {
              ...{ nonce: req.attestationNonce, bindingName: BINDING, verified: okCalls > 0 },
              ...{ callbackCount: okCalls, rejectedAttempts: calls.length - okCalls },
              armedNonceRefused: 0,
              shortAlias: { status: 'unattached' },
              binding: { kind: 'attached' },
              priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
              ...{ attestedSinks: [], sinkTagsOmitted: 0 },
              frameOrigin: okCalls > 0 ? req.origin : null,
              attestedAt: okCalls > 0 ? attestedAt : null,
              callbacks: Array.from({ length: Math.min(okCalls, maxCallbackTuples) }, () => ({
                ...{ frameUrl: url, runtimeOrigin: req.origin, attestedAt },
                channel: 'isolated_binding',
              })),
            },
          }
        : {}),
      ...{ domSinkTraces: [], actionResults: [], exchangeIds: [], exchanges: [exchange] },
      documentLoad: documentLoadOf([exchange], { method: 'GET', url: start }, s => s) ?? null,
      durationMs: 1,
    }
    return result
  }
  return { openLivePage: unexpectedHandleLivePage, visitPage }
}

/** The `browserPort` binding of a loopback prove host over its brokered send (`LoopbackProveHostPorts`). */
export function browserBinding(origin: string) {
  return (send: CodingProveHostOptions['send']): CodingProveHostOptions['browserPort'] => {
    const port = createBrowserPort({
      openBrowser: async () => ({ browser: visitDriver(send), close: async () => undefined }),
    })
    const grant = { canRead: () => true, audit: () => undefined, secrets: [] } as unknown as Grant
    const runtime = bindScopedBrowserGrant({ port, grant, allowedOrigins: [origin] })
    return {
      kind: 'bound',
      forRound: (_quiesceOf, universe) =>
        withRenderedLivePages(withBrowserQuiesce(runtime, HOP_LEASE_ONLY, universe)),
      crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
      crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
    }
  }
}
