/**
 * Whether an armed page navigation DELIVERED the variant input (`carriesNonceOf`, the fact that separates a
 * reflected/DOM judgement from a stored one) rests only on host facts: URLs the script drove and the WireTap-observed
 * document-load hops. The page's own current URL (`page.url()`) is page-writable (`history.replaceState`), so a page
 * that rewrites its address bar with a nonce it read from persisted state never makes its navigation "carry" it.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  RuntimeBrowserDocumentLoad,
  RuntimeBrowserVisitResult,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { carriesNonceOf } from '../src/server/verify/coding-prove/prove-browser-exec-judged-class.ts'
import { observedLiveRecordOf } from '../src/server/verify/coding-prove/prove-browser-exec-twin-controls.ts'
import { scopedRenderSweepPort } from '../src/server/verify/coding-prove/prove-browser-render-sweep-port.ts'
import type {
  BrowserAttestationRecord,
  BrowserExecNonceMintRecord,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { armedState, liveNavigation } from './helpers/armed-navigation-record.ts'
import { roundVisitsOf, withRenderedLivePages } from './helpers/rendered-live-page.ts'
import { openTestWriteSeal } from './helpers/prove-browser-custody.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'

const ORIGIN = 'https://app.fixture.test'
const NONCE = 'pgRewriteNonce_x4Kq9Lm2Zt7w'
const MINT: BrowserExecNonceMintRecord = {
  handle: '__KOVO_MINT_browserExecNonce_1__',
  runId: 'run-1',
  nonce: NONCE,
  mintedAtMs: 1,
}

const load = (...urls: string[]): RuntimeBrowserDocumentLoad => ({
  url: urls[0]!,
  finalUrl: urls.at(-1)!,
  status: 200,
  hops: urls.map((url, i) => ({ url, status: i === urls.length - 1 ? 200 : 302 })),
})

/** A port result whose `finalUrl` is the page-reported address and `documentLoad` the wire-tap chain. */
function visitResult(
  finalUrl: string,
  documentLoad: RuntimeBrowserDocumentLoad | undefined,
): RuntimeBrowserVisitResult {
  return {
    ...{ status: 200, finalUrl, title: '', domText: '', domHtml: '<p>x</p>' },
    ...{ domHtmlTruncated: false, exchangesOmitted: 0, exchanges: [], console: [], steps: [] },
    hydration: QUIESCED_HYDRATION,
    c8Attested: false,
    c8Attestation: {
      ...{ verified: false, callbackCount: 0, rejectedAttempts: 0, callbacks: [] },
      ...{ frameOrigin: null, attestedAtMs: null, shortAlias: { status: 'unattached' } },
      ...{ binding: { kind: 'attached' } },
      priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
    },
    ...(documentLoad ? { documentLoad } : {}),
  }
}

/** The judged record of a silent live page: what the script drove, then the host's own settled visit of it. */
async function armedRecord(
  path: string,
  result: RuntimeBrowserVisitResult,
): Promise<{ live: BrowserAttestationRecord; judged: BrowserAttestationRecord }> {
  const state = armedState(NONCE)
  const render = async () => result
  const runtime = withRenderedLivePages({ visitPage: render })
  const nav = { persona: 'admin', url: `${ORIGIN}${path}`, nonce: NONCE, role: 'probe' } as const
  const live = await liveNavigation(runtime, nav, state)
  const judged = await observedLiveRecordOf(state, live, 'probe', {
    kind: 'bound',
    port: scopedRenderSweepPort(roundVisitsOf(runtime), state.signal, () => undefined),
    budget: { remainingMs: () => 30_000 },
    log: undefined,
    openWriteSeal: openTestWriteSeal,
    emitCounter: () => undefined,
  })
  return { live, judged }
}

const deliveredIn = (recs: {
  live: BrowserAttestationRecord
  judged: BrowserAttestationRecord
}) => [carriesNonceOf(recs.live, MINT), carriesNonceOf(recs.judged, MINT)]

describe('browser_exec navigation delivery reads host facts, never the page-reported URL', () => {
  it('a page that replaceState-writes the nonce into its own URL did not deliver it (FP counterexample)', async () => {
    const start = `${ORIGIN}/notes/7`
    const rec = await armedRecord(
      '/notes/7',
      visitResult(`${ORIGIN}/notes/7?echo=${NONCE}`, load(start)),
    )
    // Page attribution still sees the page-reported final URL ...
    assert.notEqual(rec.judged, rec.live, 'the host watched the page settle itself')
    assert.equal(rec.judged.finalPageUrl, `${ORIGIN}/notes/7?echo=${NONCE}`)
    // ... but it never counts as delivery of the variant input.
    assert.deepEqual(deliveredIn(rec), [false, false])
  })

  it('no wire-observed document load and a rewritten page URL: still not delivered (fail closed)', async () => {
    const rec = await armedRecord('/notes/7', visitResult(`${ORIGIN}/n?${NONCE}`, undefined))
    assert.deepEqual(deliveredIn(rec), [false, false])
  })

  it('the script-driven start URL carrying the nonce delivers it', async () => {
    const start = `${ORIGIN}/search?q=${NONCE}`
    const rec = await armedRecord(`/search?q=${NONCE}`, visitResult(start, load(start)))
    assert.deepEqual(deliveredIn(rec), [true, true])
  })

  it('a wire-observed server redirect hop carrying the nonce delivers it', async () => {
    const start = `${ORIGIN}/go`
    const landed = `${ORIGIN}/landing?m=${NONCE}`
    const rec = await armedRecord('/go', visitResult(landed, load(start, landed)))
    assert.deepEqual(deliveredIn(rec), [true, true])
  })
})
