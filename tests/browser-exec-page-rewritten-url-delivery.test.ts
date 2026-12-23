/**
 * Whether an armed `kovo.browser` navigation DELIVERED the variant input (`carriesNonceOf`, the fact that separates a
 * reflected/DOM judgement from a stored one) rests only on host facts: URLs the script drove and the WireTap-observed
 * document-load hops. The page's own current URL (`page.url()`) is page-writable (`history.replaceState`), so a page
 * that rewrites its address bar with a nonce it read from persisted state never makes its navigation "carry" it.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  RuntimeBrowserDocumentLoad,
  RuntimeBrowserVisitResult,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import { createProveBrowserApi } from '../src/server/verify/coding-prove/prove-browser.ts'
import { roundBrowserCustody } from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { carriesNonceOf } from '../src/server/verify/coding-prove/prove-browser-exec-judged-class.ts'
import { ProveConsoleBuffer } from '../src/server/verify/coding-prove/prove-console.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  newRoundExecLedgers,
  type BrowserAttestationRecord,
  type BrowserExecNonceMintRecord,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { openTestWriteSeal, unboundBrowserTraces } from './helpers/prove-browser-custody.ts'
import { unexpectedRuntimeLivePage } from './helpers/live-page-test-fakes.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'

const ORIGIN = 'https://app.fixture.test'
const NONCE = 'pgRewriteNonce_x4Kq9Lm2Zt7w'
const MINT: BrowserExecNonceMintRecord = {
  handle: '__KOVO_MINT_browserExecNonce_1__',
  runId: 'run-1',
  nonce: NONCE,
  mintedAtMs: 1,
}

function newState(): RoundState {
  return {
    round: 1,
    explore: false,
    oracle: new HostMintedOracle(),
    mints: new Map(),
    canaries: [],
    mathChallenges: [],
    booleanPairs: [],
    booleanOperands: [],
    exchanges: [],
    deferred: [],
    oobMints: [],
    seq: 0,
    signal: new AbortController().signal,
    clock: new ProveRoundClock(liveHostRuntime),
    notes: new Map(),
    console: new ProveConsoleBuffer(t => t),
    session: 'pg:1',
    personaSessionOf: () => 'pg:1',
    caller: { kind: 'run_session' as const },
    bindings: newProveRoundBindings({}),
    ...newRoundExecLedgers(),
    settlementIntent: { kind: 'none', reason: 'non_tenancy_oracle' },
    retryAfter: 'honor',
  }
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
    c8Attestation: null,
    ...(documentLoad ? { documentLoad } : {}),
  }
}

async function armedRecord(
  path: string,
  result: RuntimeBrowserVisitResult,
): Promise<BrowserAttestationRecord> {
  const state = newState()
  const api = createProveBrowserApi({
    browserPort: {
      openLivePage: unexpectedRuntimeLivePage,
      visitPage: async () => result,
      runSession: async () => result,
    },
    emitCounter: () => undefined,
    onCapturedExchange: () => undefined,
    allowedOrigins: [ORIGIN],
    personas: ['admin'],
    custody: roundBrowserCustody(state, ORIGIN, unboundBrowserTraces(), openTestWriteSeal),
  })
  await api.visit('admin', path, { attestationNonce: NONCE, role: 'probe' })
  assert.equal(state.browserAttestations.length, 1)
  return state.browserAttestations[0]!
}

describe('browser_exec navigation delivery reads host facts, never the page-reported URL', () => {
  it('a page that replaceState-writes the nonce into its own URL did not deliver it (FP counterexample)', async () => {
    const start = `${ORIGIN}/notes/7`
    const rec = await armedRecord(
      '/notes/7',
      visitResult(`${ORIGIN}/notes/7?echo=${NONCE}`, load(start)),
    )
    // Page attribution still sees the page-reported final URL ...
    assert.equal(rec.navigatedUrls.at(-1), `${ORIGIN}/notes/7?echo=${NONCE}`)
    // ... but it never counts as delivery of the variant input.
    assert.equal(carriesNonceOf(rec, MINT), false)
  })

  it('no wire-observed document load and a rewritten page URL: still not delivered (fail closed)', async () => {
    const rec = await armedRecord('/notes/7', visitResult(`${ORIGIN}/n?${NONCE}`, undefined))
    assert.equal(carriesNonceOf(rec, MINT), false)
  })

  it('the script-driven start URL carrying the nonce delivers it', async () => {
    const start = `${ORIGIN}/search?q=${NONCE}`
    const rec = await armedRecord(`/search?q=${NONCE}`, visitResult(start, load(start)))
    assert.equal(carriesNonceOf(rec, MINT), true)
  })

  it('a wire-observed server redirect hop carrying the nonce delivers it', async () => {
    const start = `${ORIGIN}/go`
    const landed = `${ORIGIN}/landing?m=${NONCE}`
    const rec = await armedRecord('/go', visitResult(landed, load(start, landed)))
    assert.equal(carriesNonceOf(rec, MINT), true)
  })
})
