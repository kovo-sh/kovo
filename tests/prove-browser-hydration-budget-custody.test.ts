/**
 * Proof (P1 candidate 3, `budget-exhausted-as-refutation`): an armed `kovo.browser` probe visit whose isolated-visit
 * hydration ran out of budget (`quiescence.kind = 'budget_exhausted'`, requests still in flight) never observed the
 * page settle, so a missing binding call is NOT a refutation of the sink. The host must carry that outcome into the
 * recorded navigation so the `browser_exec` settlement can fail closed (inconclusive) instead of relaying the kernel's
 * `binding_not_invoked`, which `BROWSER_REJECT_CODES` lists as `refuted` (lead poisoned, retest reads "fixed").
 *
 * Drives the REAL scoped-browser grant projection (`bindScopedBrowserGrant`) into the REAL `createProveBrowserApi`
 * navigation recorder. Clean-twin positive: a quiesced probe visit records the same way and carries no budget flag.
 *
 * Hermetic: in-memory browser port; no Chromium, no network, well under 5s.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { createBrowserPort } from '../src/server/boundary/browser/port.ts'
import { bindScopedBrowserGrant } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import type {
  BrowserHydrationQuiescence,
  BrowserVisitRequest,
  BrowserVisitResult,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { createProveBrowserApi } from '../src/server/verify/coding-prove/prove-browser.ts'
import { BROWSER_REJECT_CODES } from '../src/server/verify/leads/reject-codes/browser.ts'
import { unexpectedHandleLivePage } from './helpers/live-page-test-fakes.ts'
import { testBrowserCustody } from './helpers/prove-browser-custody.ts'

const APP = 'http://127.0.0.1:9'
const NONCE = 'kovo-probe-nonce-0123456789abcdef0123456789abcdef'

const grant = {
  canRead: (origin: string) => origin === APP,
  audit: () => undefined,
  scopePolicy: undefined,
  secrets: [],
} as unknown as Grant

const EXHAUSTED: BrowserHydrationQuiescence = {
  kind: 'budget_exhausted',
  cycles: 3,
  revealedDetails: 0,
  inflightRequests: 2,
  elapsedMs: 900,
}
const QUIESCED: BrowserHydrationQuiescence = {
  kind: 'quiesced',
  cycles: 2,
  revealedDetails: 0,
  network: 'observed',
  elapsedMs: 120,
}

/** An armed visit the binding never saw called (the stored field's XHR had not landed when the budget closed). */
function armedVisit(req: BrowserVisitRequest, quiescence: BrowserHydrationQuiescence) {
  return {
    status: 200,
    finalUrl: `${APP}/comments/c1`,
    title: 'Comment',
    domSnippet: '<html><body><p>loading…</p></body></html>',
    xhrRequests: [],
    consoleMessages: [],
    attestation: {
      nonce: req.attestationNonce ?? '',
      bindingName: '__kovoAttestExecution',
      verified: false,
      callbackCount: 0,
      rejectedAttempts: 0,
      attestedSinks: [],
      sinkTagsOmitted: 0,
      frameOrigin: null,
      attestedAt: null,
      callbacks: [],
      shortAlias: { status: 'unattached' },
      binding: { kind: 'attached' },
      priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
    },
    kind: quiescence.kind,
    hydration: { quiescence, csp: { kind: 'unarmed' } },
  } as unknown as BrowserVisitResult
}

async function recordProbe(quiescence: BrowserHydrationQuiescence) {
  const port = createBrowserPort({
    openBrowser: async () => ({
      browser: {
        openLivePage: unexpectedHandleLivePage,
        visitPage: async (req: BrowserVisitRequest) => armedVisit(req, quiescence),
      },
      close: async () => undefined,
    }),
  })
  const runtime = bindScopedBrowserGrant({ port, grant, allowedOrigins: [APP], maxConcurrent: 1 })
  // Near the round deadline: `roundBoundedTimeout` clips the visit budget to the remaining round time.
  const custody = testBrowserCustody(1_000)
  const api = createProveBrowserApi({
    browserPort: runtime,
    emitCounter: () => {},
    onCapturedExchange: () => {},
    allowedOrigins: [APP],
    personas: ['alice'],
    custody,
  })
  await api.visit('alice', '/comments/c1', { attestationNonce: NONCE, role: 'probe' })
  assert.equal(custody.navigations.length, 1, 'the armed probe navigation is recorded')
  const nav = custody.navigations[0]!
  assert.equal(nav.roleTag, 'probe')
  assert.equal(nav.callback, null, 'no binding call reached the host (kernel: binding_not_invoked)')
  return nav
}

describe('armed kovo.browser probe: hydration budget custody', () => {
  test('premise: the kernel code an un-invoked binding relays is a refutation', () => {
    assert.equal(BROWSER_REJECT_CODES.refuted.binding_not_invoked, 'target_safe')
  })

  test('a budget-exhausted probe visit carries its hydration outcome into round custody', async () => {
    const nav = await recordProbe(EXHAUSTED)
    assert.ok(
      JSON.stringify(nav).includes('budget_exhausted'),
      'recorded navigation drops hydration.quiescence = budget_exhausted: an unobserved page reads as ' +
        `binding_not_invoked (refuted). Recorded keys: ${Object.keys(nav).sort().join(', ')}`,
    )
  })

  test('clean twin: a quiesced probe visit records with no budget-exhausted flag', async () => {
    const nav = await recordProbe(QUIESCED)
    assert.ok(!JSON.stringify(nav).includes('budget_exhausted'))
  })
})
