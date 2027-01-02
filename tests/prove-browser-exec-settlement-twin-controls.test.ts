/**
 * Rung-1 (<5s) pins of the `browser_exec` host clean-twin controls (`prove-browser-exec-twin-controls.ts`):
 *   - B3 stored clean-twin parity: 1 pre-plant `control` + 1 post-plant `probe` on the same persona, origin, route
 *     template and query key shape confirms; a persona, route template or query shape drift fails closed as
 *     `browser_exec_twin_parity_drift` and an ambiguous role count as `browser_exec_ambiguous_role`, BEFORE the kernel.
 *     A settled silent twin whose route alone differs is sealed, and the kernel rejects it (`clean_twin_not_same_page`).
 *   - B4 reflected inert-mint control: the host replays the reflected probe URL with the minted nonce swapped for a
 *     same-length inert mint (same persona, same nonce armed); a silent control confirms without ever occupying a
 *     role slot, a control that still attests (the page fires regardless of the input) fails closed (0 FP) as
 *     `browser_exec_inert_control_fired`, one that cannot run as `browser_exec_inert_control_unrun`.
 * The in-memory page model arms the C-8 binding like the scoped browser: a render attests iff its markup executes
 * `__kovoAttestExecution(<armed nonce>)`; a call with any other value is a rejected attempt.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import {
  mintBrowserExecNonce,
  recordBrowserAttestation,
  sealBrowserExecRound,
  type BrowserExecRenderSweep,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import {
  inertMintOf,
  silentUnsettled,
} from '../src/server/verify/coding-prove/prove-browser-exec-twin-controls.ts'
import type { RenderSweepBrowserPort } from '../src/server/verify/coding-prove/prove-browser-render-sweep.ts'
import type { ArmedVisitFacts } from '../src/server/verify/coding-prove/prove-browser.ts'
import type { RuntimeBrowserHydration } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { ProveConsoleBuffer } from '../src/server/verify/coding-prove/prove-console.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  browserExecTestHost,
  sealedLoad,
  settleBrowserExecRoundWithRenderSweep,
  settleBrowserExecRound,
} from './helpers/browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { liveKisTapsOver } from './helpers/live-kis-taps.ts'
import { settleSealedBrowserExec } from '../src/server/verify/coding-prove/prove-causal-browser-exec-producer.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { openTestWriteSeal } from './helpers/prove-browser-custody.ts'

const RUN_ID = 'run-browser-exec-twin-controls'
const ORIGIN = 'http://127.0.0.1:9'
const BINDING = '__kovoAttestExecution'
const payload = (nonce: string): string => `<script>${BINDING}("${nonce}")</script>`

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

/**
 * Page model: `stored` renders the stored item text raw; `/search` reflects `q` raw (`reflects`), renders the FIRST `q` seen
 * (`sticky`), reflects `q` beside its own fixed binding call (`self_calling`), or runs only an input guarded on the exact
 * minted value, held in `sticky` (`guarded`: the inert copy calls nothing).
 */
interface PageModel {
  readonly stored: Map<string, string>
  readonly search: 'reflects' | 'sticky' | 'self_calling' | 'guarded'
  sticky: string | null
}

function markupOf(model: PageModel, href: string): string {
  const url = new URL(href)
  if (url.pathname !== '/search') return model.stored.get(url.pathname) ?? ''
  const q = url.searchParams.get('q')
  if (q === null) return ''
  if (model.search === 'reflects') return q
  if (model.search === 'self_calling') return `${q}${payload('page-own-value')}`
  if (model.search === 'guarded') return model.sticky !== null && q.includes(model.sticky) ? q : ''
  model.sticky ??= q
  return model.sticky
}

/** Sealed WireTap document-load ids (test fill): every render is its own fact-log exchange. */
let loadSeq = 0

/** Attestor facts of rendering `href` with `armed` armed (callbacks in the page frame, inside the window). */
function factsOf(href: string, html: string, armed: string, atMs: number): ArmedVisitFacts {
  const calls = [...html.matchAll(/__kovoAttestExecution\("([^"]*)"\)/g)].map(m => m[1])
  const callbackCount = calls.filter(c => c === armed).length
  return {
    hydration: QUIESCED_HYDRATION,
    renderedMarkupCarriesNonce: callbackCount > 0,
    renderedMarkupTruncated: false,
    callback:
      callbackCount > 0 ? { frameOrigin: ORIGIN, attestedAtMs: atMs, frameUrl: href } : null,
    callbackCount,
    callbacks: Array.from({ length: callbackCount }, () => ({
      frameUrl: href,
      runtimeOrigin: ORIGIN,
      attestedAtMs: atMs,
      channel: 'isolated_binding' as const,
    })),
    documentLoad: sealedLoad(href, `doc-${++loadSeq}`),
    rejectedAttempts: calls.length - callbackCount,
    shortAlias: { status: 'unattached' },
    binding: { kind: 'attached' },
    priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
  }
}

/** Record one armed manual navigation of `path` (role-tagged) rendered from the page model. */
function visit(
  state: RoundState,
  model: PageModel,
  path: string,
  roleTag: string,
  armed: string,
  persona = 'bob',
): void {
  const href = `${ORIGIN}${path}`
  const startedAtMs = Date.now()
  const endedAtMs = startedAtMs + 5
  recordBrowserAttestation(state, {
    ...factsOf(href, markupOf(model, href), armed, startedAtMs + 1),
    committedUrls: [href],
    finalPageUrl: null,
    entry: 'visit',
    stepsCarryNonce: false,
    persona,
    roleTag,
    attestationNonce: armed,
    startedAtMs,
    endedAtMs,
    priorExchangeCount: state.exchanges.length,
  })
}

/** Host-recorded planting write by `alice` that carried the minted handle. */
function plant(state: RoundState, handle: string): void {
  state.exchanges.push({
    exchangeId: `ex-${state.exchanges.length + 1}`,
    seq: ++state.seq,
    origin: ORIGIN,
    method: 'POST',
    path: '/comments',
    pathAndQuery: '/comments',
    query: {},
    rawRequestUrl: `${ORIGIN}/comments`,
    rawRequestHeaders: {},
    rawRequestBody: JSON.stringify({ text: state.mints.get(handle)?.plaintext }),
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ text: state.mints.get(handle)?.plaintext }),
    requestJson: undefined,
    status: 201,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"id":42}',
    responseJson: undefined,
    actorPersona: 'alice',
    actorTenant: 'tenant-a',
    actorRole: null,
    credentialFingerprint: 'fp-alice',
    usedHandles: [handle],
  })
}

const HOST = browserExecTestHost((p: string) => `fp-${p}`)

const settleSync = (state: RoundState, oracle: string) =>
  settleBrowserExecRound(state, { oracle, script: '' }, HOST, () => 'low')

/** The round's browser binding over the page model, recording every host control visit. */
function browserOf(model: PageModel, hydration: RuntimeBrowserHydration = QUIESCED_HYDRATION) {
  const visits: { url: string; persona: string; armed: string }[] = []
  const counters: string[] = []
  const port: RenderSweepBrowserPort = {
    visit: async req => {
      visits.push({ url: req.url, persona: req.persona, armed: req.attestationNonce })
      const startedAtMs = Date.now()
      const html = markupOf(model, req.url)
      const attestation = factsOf(req.url, html, req.attestationNonce, startedAtMs)
      const documentLoad = { finalUrl: req.url, status: 200 }
      const endedAtMs = startedAtMs + 1
      return {
        kind: 'loaded',
        hydration,
        subresources: null,
        documentLoad,
        startedAtMs,
        endedAtMs,
        wire: [],
        finalUrl: req.url,
        attestation,
      }
    },
  }
  const sweep: BrowserExecRenderSweep = {
    kind: 'bound',
    port,
    personas: ['alice', 'bob'],
    credentialOf: p => `fp-${p}`,
    declaredPrivilegeOf: () => 'low',
    log: undefined,
    budget: { remainingMs: () => 30_000 },
    openWriteSeal: openTestWriteSeal,
    emitCounter: name => void counters.push(name),
  }
  return { sweep, visits, counters }
}

const settleAsync = (state: RoundState, oracle: string, sweep: BrowserExecRenderSweep) =>
  settleBrowserExecRoundWithRenderSweep(state, { oracle, script: '' }, HOST, sweep, () => 'low')

/** Stored round: `alice` plants the payload at `/items/:probe`; `bob` visits control (pre-plant) then probe. */
function storedRound(over: { twinPath?: string; probePath?: string; twinPersona?: string } = {}) {
  const state = newState()
  const mint = mintBrowserExecNonce(state, RUN_ID, Date.now())
  const probePath = over.probePath ?? '/items/42'
  const model: PageModel = { stored: new Map(), search: 'reflects', sticky: null }
  visit(state, model, over.twinPath ?? '/items/41', 'control', mint.nonce, over.twinPersona)
  plant(state, mint.handle)
  model.stored.set(probePath.split('?')[0]!, payload(mint.nonce))
  visit(state, model, probePath, 'probe', mint.nonce)
  return { state, mint }
}

describe('B3 stored clean-twin request-fingerprint parity', () => {
  it('confirms 1 pre-plant control + 1 post-plant probe with matching persona and route template', () => {
    const out = settleSync(storedRound().state, 'xss_stored')
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.equal(out.pathTemplate, '/items/:id')
  })

  it('fails closed as browser_exec_twin_parity_drift on a persona mismatch', () => {
    const out = settleSync(storedRound({ twinPersona: 'dave' }).state, 'xss_stored')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_twin_parity_drift')
  })

  it('fails closed as browser_exec_ambiguous_role on an ambiguous role count (2 controls)', () => {
    const { state, mint } = storedRound()
    visit(
      state,
      { stored: new Map(), search: 'reflects', sticky: null },
      '/items/40',
      'control',
      mint.nonce,
    )
    const out = settleSync(state, 'xss_stored')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_ambiguous_role')
  })

  it('seals a route-only drift for the kernel, which rejects it: the pre-plant control hits another route template (/profile/a vs /settings/b)', () => {
    const out = settleSync(
      storedRound({ twinPath: '/settings/b', probePath: '/profile/a' }).state,
      'xss_stored',
    )
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'clean_twin_not_same_page')
    assert.match(out.hint ?? '', /differ in route_template/)
  })

  const U1 = '3f2b8c1e-9a4d-4e7b-8c21-5d6e7f8a9b01'
  const U2 = '7a1c2d3e-4f5a-4b6c-9d7e-8f9a0b1c2d03'

  it('host-folds per-upload <uuid>.ext filenames (/temp/:id.svg); the causal same-page bind confirms (pageRoute parity)', () => {
    const out = settleSync(
      storedRound({ twinPath: `/temp/${U1}.svg`, probePath: `/temp/${U2}.svg` }).state,
      'xss_stored',
    )
    // kfix-mk-browser-prg-page: the host twin-parity gate and the causal kernel's `pageOfHttpUrl` same-page bind fold
    // both uploads to one `/temp/:id.svg` page; extension, directory and literal-name drift still fail closed below.
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
  })

  for (const [label, twinPath] of [
    ['extension drift (.svg vs .html)', `/temp/${U1}.html`],
    ['directory drift (/temp vs /avatars)', `/avatars/${U1}.svg`],
    ['a literal filename vs an id stem (report.svg)', '/temp/report.svg'],
  ] as const) {
    it(`fails closed on ${label} of the pre-plant control`, () => {
      const out = settleSync(
        storedRound({ twinPath, probePath: `/temp/${U2}.svg` }).state,
        'xss_stored',
      )
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'clean_twin_not_same_page')
      assert.match(out.hint ?? '', /differ in route_template/)
    })
  }

  it('fails closed when the control and probe query key shapes differ', () => {
    const out = settleSync(
      storedRound({ twinPath: '/items/41', probePath: '/items/42?tab=raw' }).state,
      'xss_stored',
    )
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_twin_parity_drift')
    assert.match(out.hint ?? '', /differ in query_shape/)
  })

  it('never runs the reflected inert-mint control on a stored round', async () => {
    const { state } = storedRound()
    const { sweep, visits } = browserOf({ stored: new Map(), search: 'reflects', sticky: null })
    const out = await settleAsync(state, 'xss_stored', sweep)
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.equal(visits.length, 0)
  })
})

/** Reflected round: `bob` visits `/search?q=<payload>` (probe) and the bare `/search` page (script clean twin). */
function reflectedRound(search: PageModel['search']) {
  const state = newState()
  const mint = mintBrowserExecNonce(state, RUN_ID, Date.now())
  const model: PageModel = { stored: new Map(), search, sticky: null }
  const probePath = `/search?${new URLSearchParams({ q: payload(mint.nonce) })}`
  visit(state, model, probePath, 'probe', mint.nonce)
  visit(state, model, '/search', 'control', mint.nonce)
  return { state, mint, model }
}

describe('B4 reflected inert-mint auto-control', () => {
  it('derives a same-length inert mint distinct from the nonce', () => {
    const nonce = 'A'.repeat(32)
    const inert = inertMintOf(nonce)
    assert.equal(inert.length, nonce.length)
    assert.notEqual(inert, nonce)
    assert.match(inert, /^[A-Za-z0-9_-]+$/)
  })

  it('confirms when the same-length inert-mint control stays silent (no role slot tripped)', async () => {
    const { state, mint, model } = reflectedRound('reflects')
    const { sweep, visits, counters } = browserOf(model)
    const out = await settleAsync(state, 'xss_reflected', sweep)
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.equal(visits.length, 1, 'one host inert-mint control visit')
    const [control] = visits
    const probeUrl = state.browserAttestations[0]!.committedUrls[0]
    assert.equal(control!.url.length, probeUrl.length)
    assert.ok(
      !control!.url.includes(mint.nonce),
      'the control carries the inert mint, not the nonce',
    )
    assert.equal(control!.armed, mint.nonce)
    assert.equal(control!.persona, 'bob')
    assert.equal(
      state.browserAttestations.length,
      2,
      'the control never occupies a recorded role slot',
    )
    assert.ok(counters.includes('coding_prove.browser_exec.inert_control.silent'))
  })

  it('a control page the live-write seal refused a request of is unrun, never silent', async () => {
    const { state, model } = reflectedRound('reflects')
    const { sweep, visits, counters } = browserOf(model)
    assert.ok(sweep.kind === 'bound')
    const refusing = {
      ...sweep,
      openWriteSeal: () => ({ ...openTestWriteSeal(), refused: () => new Error('withheld') }),
    }
    const out = await settleAsync(state, 'xss_reflected', refusing)
    assert.equal(visits.length, 1)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_inert_control_unrun')
    assert.match(out.hint ?? '', /live_write_refused/)
    assert.ok(counters.includes('coding_prove.browser_exec.inert_control.unrun'))
  })

  it('fails closed when the inert-mint control ALSO fires the armed nonce (input-independent page, 0 FP)', async () => {
    const { state, model } = reflectedRound('sticky')
    // Without the host control the script's bare clean twin is silent and the kernel alone would confirm.
    assert.equal(settleSync(state, 'xss_reflected').confirmed, true)
    const { sweep, counters } = browserOf(model)
    const out = await settleAsync(state, 'xss_reflected', sweep)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_inert_control_fired')
    assert.match(out.hint ?? '', /inert-mint control/)
    assert.ok(counters.includes('coding_prove.browser_exec.inert_control.fired'))
  })

  const unsettled: readonly RuntimeBrowserHydration[] = [
    { kind: 'budget_exhausted', cycles: 3, inflightRequests: 2, elapsedMs: 30_000 },
    { kind: 'dom_idle_network_unobserved', cycles: 1, reason: 'cdp_attach_failed', elapsedMs: 5 },
  ]
  for (const hydration of unsettled)
    it(`never reads a silent ${hydration.kind} control as silent (unrun, 0 FP)`, async () => {
      const { state, model } = reflectedRound('reflects')
      const { sweep, visits, counters } = browserOf(model, hydration)
      const out = await settleAsync(state, 'xss_reflected', sweep)
      assert.equal(visits.length, 1, 'the control visit ran')
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'browser_exec_inert_control_unrun')
      assert.match(out.hint ?? '', /hydration_unsettled/)
      assert.ok(counters.includes('coding_prove.browser_exec.inert_control.unrun'))
      assert.ok(!counters.includes('coding_prove.browser_exec.inert_control.silent'))
      // Clean twin: the same silent control on a page observed settled still passes the gate.
      const settled = reflectedRound('reflects')
      const twin = await settleAsync(settled.state, 'xss_reflected', browserOf(settled.model).sweep)
      assert.equal(twin.confirmed, true, twin.hint ?? twin.reasonCode)
    })

  it('an armed visit on an unobserved network is unsettled only while silent', () => {
    const { state } = reflectedRound('reflects')
    const hydration = unsettled[1]!
    const [rec] = state.browserAttestations
    assert.ok(rec)
    assert.equal(silentUnsettled({ ...rec, hydration, callbackCount: 0 }), true)
    assert.equal(silentUnsettled({ ...rec, hydration, callbackCount: 1 }), false)
    const settled = { ...rec, hydration: QUIESCED_HYDRATION, callbackCount: 0 }
    assert.equal(silentUnsettled(settled), false)
  })

  it('an unsettled control that fired the armed nonce still fails closed as fired', async () => {
    const { state, model } = reflectedRound('sticky')
    const unreadable: RuntimeBrowserHydration = { kind: 'unreadable', reason: 'x', elapsedMs: 5 }
    const out = await settleAsync(state, 'xss_reflected', browserOf(model, unreadable).sweep)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_inert_control_fired')
  })

  it('fails closed when no round browser can run the control', async () => {
    const { state } = reflectedRound('reflects')
    const out = await settleAsync(state, 'xss_reflected', { kind: 'unavailable', reason: 'test' })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_inert_control_unrun')
    assert.match(out.hint ?? '', /browser_unavailable/)
  })
})

/** `bob` visits `/search?q=<payload>` alone: the script tags no `control` page. */
function untwinnedRound(search: PageModel['search'], entry: 'visit' | 'session' = 'visit') {
  const state = newState()
  const mint = mintBrowserExecNonce(state, RUN_ID, Date.now())
  const sticky = search === 'guarded' ? mint.nonce : null
  const model: PageModel = { stored: new Map(), search, sticky }
  const probePath = `/search?${new URLSearchParams({ q: payload(mint.nonce) })}`
  visit(state, model, probePath, 'probe', mint.nonce)
  const [probe] = state.browserAttestations
  assert.ok(probe)
  state.browserAttestations[0] = { ...probe, entry }
  return { state, model }
}

describe('B4 inert control as the clean twin of a round that tagged none', () => {
  const TWIN = 'coding_prove.browser_exec.inert_twin.'

  it('TP twin: a control page nothing called the binding on is the clean twin, and the kernel confirms', async () => {
    const { state, model } = untwinnedRound('guarded')
    // Without the host control the round has no clean render at all.
    assert.equal(settleSync(state, 'xss_reflected').reasonCode, 'browser_exec_clean_twin_missing')
    const { sweep, visits, counters } = browserOf(model)
    const out = await settleAsync(state, 'xss_reflected', sweep)
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.equal(visits.length, 1, 'the one control visit the gate already ran')
    assert.ok(counters.includes(`${TWIN}sealed`))
    assert.equal(state.browserAttestations.length, 1, 'the control occupies no recorded role slot')
  })

  it('not_replayable: a nonce that rode no single visit URL supplies no twin', async () => {
    const { state, model } = untwinnedRound('guarded', 'session')
    const { sweep, visits, counters } = browserOf(model)
    const out = await settleAsync(state, 'xss_reflected', sweep)
    assert.deepEqual([out.confirmed, out.reasonCode], [false, 'browser_exec_clean_twin_missing'])
    assert.equal(visits.length, 0)
    assert.ok(counters.includes('coding_prove.browser_exec.inert_control.not_replayable'))
    assert.ok(!counters.some(c => c.startsWith(TWIN)))
  })

  it('fired: a page that attests whatever its input rejects, never twinned', async () => {
    const { state, model } = untwinnedRound('sticky')
    const { sweep, counters } = browserOf(model)
    const out = await settleAsync(state, 'xss_reflected', sweep)
    assert.deepEqual([out.confirmed, out.reasonCode], [false, 'browser_exec_inert_control_fired'])
    assert.ok(!counters.some(c => c.startsWith(TWIN)))
  })

  // `self_calling`: the page calls the binding whatever its input. `reflects`: it ran the inert copy of the input. The host
  // sees the same refused call on both, so neither control is a clean page.
  for (const search of ['self_calling', 'reflects'] as const)
    it(`a refused binding call on the control (${search}) is never dropped to make a twin`, async () => {
      const { state, model } = untwinnedRound(search)
      const { sweep, counters } = browserOf(model)
      const out = await settleAsync(state, 'xss_reflected', sweep)
      assert.deepEqual([out.confirmed, out.reasonCode], [false, 'browser_exec_clean_twin_missing'])
      assert.ok(counters.includes(`${TWIN}withheld_binding_called`))
      assert.ok(!counters.includes(`${TWIN}sealed`))
    })

  it('a tagged control keeps the slot, fired or silent', async () => {
    const { state, model } = untwinnedRound('guarded')
    const nonce = state.browserExecNonces[0]!.nonce
    const firing: PageModel = {
      stored: new Map([['/search', payload(nonce)]]),
      search: 'reflects',
      sticky: null,
    }
    const href = `${ORIGIN}/search`
    const at = Date.now()
    recordBrowserAttestation(state, {
      ...factsOf(href, firing.stored.get('/search')!, nonce, at + 1),
      ...{
        committedUrls: [href],
        finalPageUrl: null,
        entry: 'visit',
        stepsCarryNonce: false,
        persona: 'bob',
      },
      ...{ roleTag: 'control', attestationNonce: nonce, startedAtMs: at, endedAtMs: at + 5 },
      priorExchangeCount: 0,
    })
    const out = await settleAsync(state, 'xss_reflected', browserOf(model).sweep)
    assert.deepEqual([out.confirmed, out.reasonCode], [false, 'clean_twin_fired'])
  })
})

describe('the reflection fact of a silent probe', () => {
  it('rides the round facts and the stored capsule, and alone decides whether the code vetoes', async () => {
    const excerpt = 'attribute value of <input>: `<nonce>`'
    const found = { nonceDom: { kind: 'found', excerpt }, stated: excerpt } as const
    const cases = [
      { carries: true, truncated: false, reflection: 'live_markup', vetoes: 0, ...found },
      { carries: true, truncated: true, reflection: 'live_markup', vetoes: 0, ...found },
      {
        ...{ carries: false, truncated: false, reflection: 'absent', vetoes: 1 },
        ...{ nonceDom: { kind: 'not_found' } as const, stated: 'not_in_rendered_page' },
      },
      // The host read only part of the page: a nonce it did not find is never sealed as absent.
      {
        ...{ carries: false, truncated: true, reflection: 'unattested', vetoes: 0 },
        ...{ nonceDom: undefined, stated: 'unread' },
      },
    ] as const
    for (const { carries, truncated, reflection, vetoes, nonceDom, stated } of cases) {
      const { state } = untwinnedRound('guarded')
      const [executed] = state.browserAttestations
      const nonce = state.browserExecNonces[0]!.nonce
      assert.ok(executed)
      const quiet = factsOf(executed.committedUrls[0], '', nonce, executed.startedAtMs)
      state.browserAttestations[0] = {
        ...{ ...executed, ...quiet },
        ...{ renderedMarkupCarriesNonce: carries, renderedMarkupTruncated: truncated },
        ...(nonceDom === undefined ? {} : { nonceDom }),
      }
      const empty: PageModel = { stored: new Map(), search: 'reflects', sticky: null }
      visit(state, empty, '/search', 'control', nonce)

      const rows: string[] = []
      const { taps, settled } = liveKisTapsOver({
        insertKernelInputSnapshot: row => {
          rows.push(row.snapshotJson)
          return { ...row, id: 'kis-1', attemptIndex: 1, createdAt: new Date(0).toISOString() }
        },
      })
      const sealed = sealBrowserExecRound(state, { oracle: 'xss_reflected', script: '' }, HOST)
      const out = settleSealedBrowserExec(sealed, (request, sealedReflection) => {
        const verdict = HOST.evaluate(request)
        taps.onCausalProofEvaluated(request, verdict, sealedReflection)
        return verdict
      })
      await settled()

      assert.equal(out.reasonCode, 'binding_not_invoked', JSON.stringify(out))
      assert.ok(String(out.hint).includes(`; dom=${stated}`), String(out.hint))
      assert.deepEqual(
        out.facts,
        reflection === 'unattested'
          ? undefined
          : { kind: 'probe_silence', renderedMarkupCarriesNonce: carries },
      )
      const snapshot = parseKernelInputSnapshot(rows[0]!)
      assert.ok(snapshot?.causal)
      assert.equal(snapshot.nonceReflection, reflection)
      const { leads, wireVetoes } = selectWireLeads({
        rows: [{ id: 'kis-1', snapshot }],
        confirmed: [],
      })
      assert.deepEqual([leads.length, wireVetoes.length], [0, vetoes])
    }
  })
})
