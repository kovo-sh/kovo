/**
 * Proof (P1 candidate 3, `budget-exhausted-as-refutation`): an armed probe visit whose isolated-visit
 * hydration ran out of budget (`quiescence.kind = 'budget_exhausted'`, requests still in flight) never observed the
 * page settle, so a missing binding call is NOT a refutation of the sink. The host must carry that outcome into the
 * recorded navigation so the `browser_exec` settlement can fail closed (inconclusive) instead of relaying the kernel's
 * `binding_not_invoked`, which refutes the sink on a page rendered without the nonce (lead poisoned, retest reads "fixed").
 *
 * Drives the REAL scoped-browser grant projection (`bindScopedBrowserGrant`) into the REAL render-sweep port
 * and the record the settlement judges. Clean-twin positive: a quiesced probe visit records the same way and carries no budget flag.
 *
 * Hermetic: in-memory browser port; no Chromium, no network, well under 5s.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'

import { createBrowserPort } from '../src/server/boundary/browser/port.ts'
import { bindScopedBrowserGrant } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import type {
  BrowserHydrationQuiescence,
  BrowserVisitRequest,
  BrowserVisitResult,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import { silentUnsettled } from '../src/server/verify/coding-prove/prove-browser-exec-twin-controls.ts'
import type { NonceReflection } from '../src/server/core/coverage/nonce-reflection.ts'
import {
  classifyKernelRejectCode,
  refutedReadingOf,
} from '../src/server/verify/leads/reject-lattice.ts'
import { unexpectedHandleLivePage } from './helpers/live-page-test-fakes.ts'
import { sweptNavigation } from './helpers/armed-navigation-record.ts'
import { realGrant } from './helpers/real-grant.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const APP = 'http://127.0.0.1:9'
const PAGE = `${APP}/comments/c1`
const NONCE = 'kovo-probe-nonce-0123456789abcdef0123456789abcdef'

const grant = (t: TestContext) => realGrant(t, { origins: [APP] }).grant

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
  elapsedMs: 120,
}

/** An armed visit the binding never saw called (the stored field's XHR had not landed when the budget closed). */
function armedVisit(req: BrowserVisitRequest, quiescence: BrowserHydrationQuiescence) {
  return {
    status: 200,
    finalUrl: PAGE,
    title: 'Comment',
    domSnippet: '<html><body><p>loading…</p></body></html>',
    documentLoad: {
      ...{ url: PAGE, finalUrl: PAGE, status: 200 },
      hops: [{ url: PAGE, status: 200 }],
    },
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

async function recordProbe(t: TestContext, quiescence: BrowserHydrationQuiescence) {
  const port = createBrowserPort({
    openBrowser: async () => ({
      browser: {
        openLivePage: unexpectedHandleLivePage,
        visitPage: async (req: BrowserVisitRequest) => armedVisit(req, quiescence),
      },
      close: async () => undefined,
    }),
  })
  const runtime = bindScopedBrowserGrant({
    port,
    grant: grant(t),
    allowedOrigins: [APP],
    maxConcurrent: 1,
  })
  // Near the round deadline: the visit runs under the remaining round time only.
  const target = { persona: 'alice', url: PAGE, nonce: NONCE, role: 'probe' } as const
  const nav = await sweptNavigation(runtime, target, 1_000)
  assert.equal(nav.roleTag, 'probe')
  assert.equal(nav.callback, null, 'no binding call reached the host (kernel: binding_not_invoked)')
  return nav
}

describe('armed probe visit: hydration budget custody', () => {
  test('premise: an un-invoked binding shows the target safe only on a page rendered without the nonce', () => {
    const read = (reflection?: NonceReflection) =>
      refutedReadingOf('binding_not_invoked', 'unattested', reflection)
    assert.equal(classifyKernelRejectCode('binding_not_invoked'), 'refuted')
    // `renderedMarkupCarriesNonce: false`, then `true`, then no host fact at all.
    assert.equal(read('absent'), 'target_safe')
    assert.equal(read('live_markup'), 'attempt_defect')
    assert.equal(read(), 'attempt_defect')
  })

  test('a budget-exhausted probe visit carries its hydration outcome into round custody', async t => {
    const nav = await recordProbe(t, EXHAUSTED)
    assert.ok(
      JSON.stringify(nav).includes('budget_exhausted'),
      'recorded navigation drops hydration.quiescence = budget_exhausted: an unobserved page reads as ' +
        `binding_not_invoked (refuted). Recorded keys: ${Object.keys(nav).sort().join(', ')}`,
    )
    assert.equal(silentUnsettled(nav), true, 'the settlement reads its silence as unobserved')
  })

  test('clean twin: a quiesced probe visit records with no budget-exhausted flag', async t => {
    const nav = await recordProbe(t, QUIESCED)
    assert.ok(!JSON.stringify(nav).includes('budget_exhausted'))
    assert.equal(silentUnsettled(nav), false)
  })
})
