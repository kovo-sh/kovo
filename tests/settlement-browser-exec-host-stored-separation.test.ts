/**
 * Rung-1 (<5s, $0, no network) pin for bh-proof-9499a8723-18: `browser_exec` stored writer / viewer separation is
 * derived from host-observed round facts, never from the script-supplied `vulnClass`. A writer rendering its own
 * persisted input while claiming `xss_dom` / `xss_reflected` (oracle name or `kovo.probe` params) rejects through the
 * untouched kernel's stored separation; a genuine cross-principal stored execution and a genuine write-free DOM
 * execution (the probe navigation carries the payload itself) still confirm. Pre-kernel custody gaps reject with
 * registered, never-refuting host codes.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import {
  mintBrowserExecNonce,
  recordBrowserAttestation,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { ProveConsoleBuffer } from '../src/server/verify/coding-prove/prove-console.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import {
  normalizeRoundParams,
  writeRoundParams,
} from '../src/server/verify/coding-prove/prove-round-params.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  newRoundExecLedgers,
  type BrowserExecNonceMintRecord,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import { browserExecTestHost, settleBrowserExecRound } from './helpers/browser-exec-causal-host.ts'

const ORIGIN = 'http://127.0.0.1:9'
const RUN_ID = 'run-host-stored-separation'
const T0 = 1_796_300_000_000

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
    session: 'r1:1',
    personaSessionOf: () => 'r1:1',
    caller: { kind: 'run_session' as const },
    bindings: newProveRoundBindings({}),
    ...newRoundExecLedgers(),
    settlementIntent: { kind: 'none', reason: 'non_tenancy_oracle' },
    retryAfter: 'honor',
  }
}

/** One recorded accepted (201) note write by `persona`, carrying `handles` (host substitution). */
function write(state: RoundState, persona: string, handles: readonly string[]): void {
  // The wire body carries the host-substituted plaintext of every handle the request carried.
  const text = handles.map(h => state.mints.get(h)?.plaintext ?? h).join(' ') || 'note'
  const body = JSON.stringify({ text })
  const ex: RecordedProveExchange = {
    exchangeId: `ex-${state.exchanges.length + 1}`,
    seq: ++state.seq,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/notes',
    path: '/notes',
    query: {},
    rawRequestUrl: `${ORIGIN}/notes`,
    rawRequestHeaders: {},
    rawRequestBody: body,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: body,
    requestJson: { text },
    status: 201,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"id":7}',
    responseJson: undefined,
    actorPersona: persona,
    actorTenant: 'tenant-a',
    actorRole: null,
    credentialFingerprint: `fp-${persona}`,
    usedHandles: [...handles],
  }
  state.exchanges.push(ex)
}

/** One armed navigation of `url` by `persona`; `fires` = the page called the binding with the armed nonce. */
function visit(
  state: RoundState,
  mint: BrowserExecNonceMintRecord,
  opts: {
    readonly url: string
    readonly role: string
    readonly persona: string
    readonly fires: boolean
  },
): void {
  const startedAtMs = T0 + 1_000 * (state.browserAttestations.length + 1)
  const attestedAtMs = startedAtMs + 100
  const frameUrl = opts.url
  recordBrowserAttestation(state, {
    committedUrls: [opts.url],
    finalPageUrl: null,
    entry: 'visit',
    renderedMarkupCarriesNonce: opts.fires,
    renderedMarkupTruncated: false,
    stepsCarryNonce: false,
    persona: opts.persona,
    roleTag: opts.role,
    attestationNonce: mint.nonce,
    callback: opts.fires ? { frameOrigin: ORIGIN, attestedAtMs, frameUrl } : null,
    callbackCount: opts.fires ? 1 : 0,
    callbacks: opts.fires
      ? [{ frameUrl, runtimeOrigin: ORIGIN, attestedAtMs, channel: 'isolated_binding' }]
      : [],
    documentLoad: {
      url: opts.url,
      finalUrl: opts.url,
      status: 200,
      hops: [
        { url: opts.url, status: 200, exchangeId: `doc-${state.browserAttestations.length + 1}` },
      ],
    },
    rejectedAttempts: 0,
    shortAlias: { status: 'unattached' },
    binding: { kind: 'attached' },
    priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
    startedAtMs,
    endedAtMs: startedAtMs + 500,
    priorExchangeCount: state.exchanges.length,
  })
}

const settle = (state: RoundState, oracle: string) =>
  settleBrowserExecRound(
    state,
    { oracle, script: '' },
    browserExecTestHost(p => `fp-${p}`),
    () => 'low',
  )

/**
 * Stored round: `viewer` renders a benign note (clean twin) BEFORE `writer` plants the minted handle, then renders
 * the planted note (probe).
 */
function storedRound(writer: string, viewer: string, probeQuery = ''): RoundState {
  const state = newState()
  const mint = mintBrowserExecNonce(state, RUN_ID, T0)
  visit(state, mint, { url: `${ORIGIN}/notes/8`, role: 'control', persona: viewer, fires: false })
  write(state, writer, [mint.handle])
  const url = `${ORIGIN}/notes/7${probeQuery.replace('<nonce>', mint.nonce)}`
  visit(state, mint, { url, role: 'probe', persona: viewer, fires: true })
  return state
}

describe('browser_exec host-observed stored separation (bh-proof-9499a8723-18)', () => {
  it('rejects a writer rendering its own stored input under a script-supplied xss_dom / xss_reflected', () => {
    for (const oracle of ['xss_dom', 'xss_reflected']) {
      const out = settle(storedRound('alice', 'alice'), oracle)
      assert.equal(out.confirmed, false, oracle)
      assert.equal(out.reasonCode, 'frame_is_writer_self_render', oracle)
    }
    // The same claim through `kovo.probe`'s `params: { vulnClass }` cannot skip separation either.
    const state = storedRound('alice', 'alice')
    const params = normalizeRoundParams({ vulnClass: 'xss_dom' }, 'kovo.probe', '')
    writeRoundParams(state.bindings, params, 'kovo.probe', '')
    const out = settle(state, 'xss_stored')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'frame_is_writer_self_render')
  })

  it('rejects a self-render whose probe URL also carries the nonce (claimed reflected)', () => {
    const out = settle(storedRound('alice', 'alice', '?q=<nonce>'), 'xss_reflected')
    assert.equal(out.confirmed, false)
    // The planted write makes it stored, and a stored render must not carry the payload itself.
    assert.equal(out.reasonCode, 'stored_render_carries_payload')
  })

  it('judges a probe that executed a nonce it never carried as stored (no observed write rejects)', () => {
    const state = newState()
    const mint = mintBrowserExecNonce(state, RUN_ID, T0)
    visit(state, mint, { url: `${ORIGIN}/notes/7`, role: 'probe', persona: 'alice', fires: true })
    visit(state, mint, {
      url: `${ORIGIN}/notes/8`,
      role: 'control',
      persona: 'alice',
      fires: false,
    })
    const out = settle(state, 'xss_dom')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_stored_write_missing')
  })

  it('confirms a genuine cross-principal stored execution (claimed stored or dom), receipt names xss_stored', () => {
    for (const oracle of ['xss_stored', 'xss_dom']) {
      const out = settle(storedRound('alice', 'bob'), oracle)
      assert.equal(out.confirmed, true, `${oracle}: ${out.hint ?? out.reasonCode}`)
      assert.equal(out.receipt?.['vulnClass'], 'xss_stored')
      assert.deepEqual(out.receipt?.['exchangeIds'], ['ex-1'])
    }
  })

  it('confirms a genuine write-free DOM execution whose probe navigation carries the payload', () => {
    const state = newState()
    const mint = mintBrowserExecNonce(state, RUN_ID, T0)
    const url = `${ORIGIN}/search#${mint.handle}`
    visit(state, mint, { url, role: 'probe', persona: 'alice', fires: true })
    visit(state, mint, { url: `${ORIGIN}/search`, role: 'control', persona: 'alice', fires: false })
    const out = settle(state, 'xss_dom')
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.equal(out.receipt?.['vulnClass'], 'xss_dom')
    assert.deepEqual(out.receipt?.['exchangeIds'], [])
  })

  it('fails closed when a refused write also delivered the nonce (the probe load is not its sole delivery)', () => {
    const state = newState()
    const mint = mintBrowserExecNonce(state, RUN_ID, T0)
    write(state, 'alice', [mint.handle])
    Object.assign(state.exchanges[0]!, { status: 403 })
    const url = `${ORIGIN}/search#${mint.handle}`
    visit(state, mint, { url, role: 'probe', persona: 'alice', fires: true })
    visit(state, mint, { url: `${ORIGIN}/search`, role: 'control', persona: 'alice', fires: false })
    const out = settle(state, 'xss_dom')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'sink_nonce_delivered_off_probe')
  })

  it('rejects pre-kernel custody gaps with registered, never-refuting host codes', () => {
    const noProbe = newState()
    mintBrowserExecNonce(noProbe, RUN_ID, T0)
    const missing = settle(noProbe, 'xss_dom')
    assert.equal(missing.reasonCode, 'browser_exec_missing_probe_navigation')

    const state = storedRound('alice', 'bob')
    const probe = state.browserAttestations[1]!
    state.browserAttestations[1] = Object.freeze({ ...probe, callback: null })
    const unplaced = settle(state, 'xss_stored')
    assert.equal(unplaced.reasonCode, 'browser_exec_callback_provenance_missing')

    for (const out of [missing, unplaced]) {
      assert.equal(out.confirmed, false)
      assert.equal(classifyKernelRejectCode(out.reasonCode), 'inconclusive')
      assert.equal(isKernelRefutation(out.reasonCode), false)
    }
  })
})
