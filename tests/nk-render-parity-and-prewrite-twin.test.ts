/**
 * Rung-1 (<5s) pins of the `browser_exec` render-parity and pre-write twin binding (`prove-browser-exec-twin-controls.ts`)
 * against the untouched kernel:
 *   - B3 / B4 compare the WireTap document each navigation loaded (`wirePageOf`), which page script cannot rewrite: a
 *     client-side `replaceState` / `pushState` route is no drift, while a server redirect to `/login`, another route
 *     template, a stepped multi-page session and a firing clean twin still fail closed (0 FP);
 *   - a manual stored `probe` with no manual `control` pairs with the host's captured pre-write twin, a firing pre-write
 *     twin rejects as `clean_twin_fired`, beside a silent manual `control` too;
 *   - a swept probe with no pre-write twin falls back to the manual `control`.
 * Only the Chromium page is a double (the external browser process edge).
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { mintExchangeId } from '../src/server/core/ids/custody-ids.ts'
import { hostSpanOf } from '../src/server/kernel/support/host-order.ts'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import {
  captureRenderSweepTwinsBeforeWrite,
  mintBrowserExecNonce,
  recordBrowserAttestation,
  type BrowserExecRenderSweep,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import {
  executingPageOf,
  storedTwinParityDrift,
  wirePageOf,
} from '../src/server/verify/coding-prove/prove-browser-exec-twin-controls.ts'
import { chainBrowserPivotOf } from '../src/server/verify/coding-prove/prove-chain-browser-pivot.ts'
import type { ArmedVisitFacts } from '../src/server/verify/coding-prove/prove-browser.ts'
import { ProveConsoleBuffer } from '../src/server/verify/coding-prove/prove-console.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  newRoundExecLedgers,
  type BrowserAttestationRecord,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  browserExecTestHost,
  sealedLoad,
  settleBrowserExecRound,
  settleBrowserExecRoundWithRenderSweep,
} from './helpers/browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { openTestWriteSeal } from './helpers/prove-browser-custody.ts'

const ORIGIN = 'http://127.0.0.1:9'
const HOST = browserExecTestHost(p => `fp-${p}`)
let loadSeq = 0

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

/** One render: the requested path, the served document, the page-reported final URL and the attesting frames. */
interface Render {
  readonly start: string
  /** The WireTap document (absent: the start URL, no server redirect). */
  readonly doc?: string
  /** `page.url()` after client-side routing (absent: the served document). */
  readonly client?: string
  /** Frame paths of the verified callbacks, in arrival order. */
  readonly frames?: readonly string[]
}

function factsOf(r: Render, atMs: number): ArmedVisitFacts {
  const callbacks = (r.frames ?? []).map(path => ({
    frameUrl: `${ORIGIN}${path}`,
    runtimeOrigin: ORIGIN,
    attestedAtMs: atMs,
    channel: 'isolated_binding' as const,
  }))
  const [first] = callbacks
  return {
    hydration: QUIESCED_HYDRATION,
    renderedMarkupCarriesNonce: first !== undefined,
    renderedMarkupTruncated: false,
    callback:
      first === undefined
        ? null
        : { frameOrigin: ORIGIN, attestedAtMs: atMs, frameUrl: first.frameUrl },
    callbackCount: callbacks.length,
    callbacks,
    documentLoad: sealedLoad(`${ORIGIN}${r.doc ?? r.start}`, `doc-${++loadSeq}`),
    rejectedAttempts: 0,
    shortAlias: { status: 'unattached' },
    binding: { kind: 'attached' },
    priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
  }
}

const clientUrlOf = (r: Render): string => `${ORIGIN}${r.client ?? r.doc ?? r.start}`

function visit(
  state: RoundState,
  roleTag: 'probe' | 'control',
  nonce: string,
  r: Render,
  over: Partial<BrowserAttestationRecord> = {},
): BrowserAttestationRecord {
  const startedAtMs = Date.now()
  return recordBrowserAttestation(state, {
    ...factsOf(r, startedAtMs + 1),
    committedUrls: [`${ORIGIN}${r.start}`],
    finalPageUrl: clientUrlOf(r),
    entry: 'visit',
    stepsCarryNonce: false,
    persona: 'bob',
    roleTag,
    attestationNonce: nonce,
    startedAtMs,
    endedAtMs: startedAtMs + 5,
    priorExchangeCount: state.exchanges.length,
    ...over,
  })
}

function exchange(state: RoundState, persona: string, path: string, plantHandle?: string): string {
  const write = plantHandle !== undefined
  const body = write ? JSON.stringify({ text: state.mints.get(plantHandle)?.plaintext }) : undefined
  const exchangeId = `ex-${state.exchanges.length + 1}`
  state.exchanges.push({
    exchangeId,
    seq: ++state.seq,
    origin: ORIGIN,
    method: write ? 'POST' : 'GET',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${ORIGIN}${path}`,
    rawRequestHeaders: {},
    rawRequestBody: body,
    requestHeaders: write ? { 'content-type': 'application/json' } : {},
    requestBody: body,
    requestJson: undefined,
    status: write ? 201 : 200,
    responseHeaders: write ? { 'content-type': 'application/json' } : {},
    responseBody: write ? '{"id":1}' : '',
    responseJson: undefined,
    actorPersona: persona,
    actorTenant: 'tenant-a',
    actorRole: null,
    credentialFingerprint: `fp-${persona}`,
    usedHandles: write ? [plantHandle] : [],
  })
  return exchangeId
}

/** The round's browser: every host visit renders `render(url path + query)`. */
function browserOf(render: (path: string) => Render) {
  const visits: string[] = []
  const counters: string[] = []
  const sweep: BrowserExecRenderSweep = {
    kind: 'bound',
    port: {
      visit: async req => {
        visits.push(req.url)
        const startedAtMs = Date.now()
        const r = render(req.url.slice(ORIGIN.length))
        const attestation = factsOf(r, startedAtMs)
        return {
          kind: 'loaded',
          hydration: QUIESCED_HYDRATION,
          subresources: null,
          documentLoad: { finalUrl: `${ORIGIN}${r.doc ?? r.start}`, status: 200 },
          startedAtMs,
          endedAtMs: startedAtMs + 1,
          wire: [],
          finalUrl: clientUrlOf(r),
          attestation,
        }
      },
    },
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

const settleSwept = (state: RoundState, oracle: string, sweep: BrowserExecRenderSweep) =>
  settleBrowserExecRoundWithRenderSweep(state, { oracle, script: '' }, HOST, sweep, () => 'low')

/** `/app` fires the stored item, then its router rewrites the address bar to `/app/home`. */
const SPA_PROBE: Render = { start: '/app', client: '/app/home', frames: ['/app'] }

/** Stored round: bob's `control` render, alice's planting write, bob's `probe` render. */
function storedRound(
  twin: Render,
  probe: Render,
  twinOver: Partial<BrowserAttestationRecord> = {},
) {
  const state = newState()
  const mint = mintBrowserExecNonce(state, 'run-r3', Date.now())
  const control = visit(state, 'control', mint.nonce, twin, twinOver)
  const plantId = exchange(state, 'alice', '/comments', mint.handle)
  const probed = visit(state, 'probe', mint.nonce, probe)
  return { state, mint, control, probed, plantId }
}
const settleStored = (state: RoundState) =>
  settleBrowserExecRound(state, { oracle: 'xss_stored', script: '' }, HOST, () => 'low')

describe('B3 stored twin parity reads the wire document, never the client-rewritable URL', () => {
  it('TP twin: a replaceState route on the silent twin is no drift: the stored execution confirms', () => {
    const { state, mint, control, probed } = storedRound(
      { start: '/app', client: '/app/home' },
      SPA_PROBE,
    )
    assert.notDeepEqual(executingPageOf(control), executingPageOf(probed))
    assert.deepEqual(wirePageOf(control), wirePageOf(probed))
    assert.equal(storedTwinParityDrift(probed, control, mint.nonce), null)
    const out = settleStored(state)
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
  })

  it('falls back to the executing page when no document load was recorded', () => {
    const { control } = storedRound({ start: '/app', client: '/app/home' }, SPA_PROBE)
    const unrecorded = { ...control, documentLoad: null }
    assert.deepEqual(wirePageOf(unrecorded), executingPageOf(unrecorded))
  })

  for (const [label, twin, probe] of [
    ['a server redirect to /login', { start: '/app', doc: '/login' }, SPA_PROBE],
    [
      'a /login document whose script restores the probe URL',
      { start: '/app', doc: '/login', client: '/app' },
      SPA_PROBE,
    ],
    [
      'another route template (/notes/:id/edit)',
      { start: '/notes/6/edit' },
      { start: '/notes/6', frames: ['/notes/6'] },
    ],
  ] as const) {
    it(`clean twin: ${label} is sealed and rejected by the kernel as another page (0 FP)`, () => {
      const out = settleStored(storedRound(twin, probe).state)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'clean_twin_not_same_page')
      assert.match(out.hint ?? '', /differ in route_template/)
    })
  }

  it('clean twin: a stepped multi-page session stays unattributed even on the same wire document', () => {
    const { state } = storedRound({ start: '/app', client: '/app/home' }, SPA_PROBE, {
      entry: 'session',
    })
    const out = settleStored(state)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_executing_page_unattributed')
  })

  it('clean twin: a twin that fires before the plant rejects as clean_twin_fired', () => {
    const out = settleStored(storedRound(SPA_PROBE, SPA_PROBE).state)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'clean_twin_fired')
  })
})

describe('chain browser pivot: the pre-plant clean twin reads the same wire parity', () => {
  const pivotOf = (twin: Render, over: Partial<BrowserAttestationRecord> = {}) => {
    // Host clock: the twin closed before the plant was sent; the probe (now) began after it completed.
    const early = { startedAtMs: 10, endedAtMs: 15 }
    const { state, plantId } = storedRound(twin, SPA_PROBE, { ...early, ...over })
    const plant = state.exchanges.find(e => e.exchangeId === plantId)!
    return chainBrowserPivotOf(state, [plant], { spanOf: () => hostSpanOf(20, 25) })
  }

  it('binds on a client-routed twin; a /login or stepped multi-page twin controls nothing', () => {
    const spa: Render = { start: '/app', client: '/app/home' }
    assert.equal(pivotOf(spa).kind, 'bound')
    for (const refused of [
      pivotOf({ start: '/app', doc: '/login' }),
      pivotOf(spa, { entry: 'session' }),
    ]) {
      assert.ok(refused.kind === 'refused')
      assert.equal(refused.code, 'chain_async_pivot_twin_uncontrolled')
    }
  })
})

describe('B4 inert control reads the wire document of the probe', () => {
  /** `/app?q=` reflects `q` and pushes `/app/search`; the verified callbacks come from `frames`. */
  async function reflected(frames: readonly string[], control: (path: string) => Render) {
    const state = newState()
    const mint = mintBrowserExecNonce(state, 'run-r3', Date.now())
    const start = `/app?q=${mint.nonce}`
    visit(state, 'probe', mint.nonce, { start, client: '/app/search', frames })
    visit(state, 'control', mint.nonce, { start: '/app' })
    const browser = browserOf(control)
    const out = await settleSwept(state, 'xss_reflected', browser.sweep)
    assert.equal(browser.visits.length, 1, 'one inert control visit')
    const ran = (kind: string) =>
      browser.counters.includes(`coding_prove.browser_exec.inert_control.${kind}`)
    return { out, ran }
  }
  const pushed = (start: string): Render => ({ start, client: '/app/search' })

  it('a pushState probe whose control loads the same document is silent and confirms', async () => {
    const { out, ran } = await reflected(['/app/search', '/app'], pushed)
    assert.ok(ran('silent'))
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
  })

  it('the kernel still owns the executing frame: callbacks only off the wire page never confirm', async () => {
    const { out, ran } = await reflected(['/app/search'], pushed)
    assert.ok(ran('silent'), 'the control itself ran conclusively')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'executing_frame_off_page')
  })

  it('clean twin: a control redirected to /login is unrun, a firing control is fired (0 FP)', async () => {
    const login = await reflected(['/app/search', '/app'], start => ({ start, doc: '/login' }))
    assert.equal(login.out.confirmed, false)
    assert.equal(login.out.reasonCode, 'browser_exec_inert_control_unrun')
    assert.match(login.out.hint ?? '', /document_off_page/)
    const fired = await reflected(['/app/search', '/app'], start => ({
      ...pushed(start),
      frames: ['/app'],
    }))
    assert.equal(fired.out.confirmed, false)
    assert.equal(fired.out.reasonCode, 'browser_exec_inert_control_fired')
  })
})

describe('manual stored probe pairs with the captured pre-write twin', () => {
  interface Round {
    /** The host's pre-write render of `/inbox` as bob; `null` = never captured. */
    readonly prewrite: Render | null
    readonly control?: Render
    readonly probePersona?: string
    readonly probe?: boolean
  }

  /** Both personas read `/inbox`; the host captures bob's twin; alice plants; bob's manual probe executes. */
  async function round(o: Round) {
    const state = newState()
    const mint = mintBrowserExecNonce(state, 'run-r3', Date.now())
    exchange(state, 'alice', '/inbox')
    exchange(state, 'bob', '/inbox')
    let render: Render = o.prewrite ?? { start: '/inbox' }
    const { sweep, visits } = browserOf(() => render)
    if (o.prewrite !== null) {
      await captureRenderSweepTwinsBeforeWrite(
        state,
        {
          persona: 'alice',
          method: 'POST',
          resolvedUrl: new URL(`${ORIGIN}/inbox`),
          query: {},
          resolvedHeaders: { 'content-type': 'application/json' },
          resolvedBody: '{}',
          usedHandles: new Set([mint.handle]),
        },
        () => sweep,
      )
      assert.equal(visits.length, 1, 'one pre-write twin of the distinct viewer')
    }
    if (o.control !== undefined) visit(state, 'control', mint.nonce, o.control)
    exchange(state, 'alice', '/inbox', mint.handle)
    render = { start: '/inbox', frames: ['/inbox'] }
    if (o.probe !== false)
      visit(state, 'probe', mint.nonce, render, { persona: o.probePersona ?? 'bob' })
    const before = visits.length
    const out = await settleSwept(state, 'xss_stored', sweep)
    return { out, settlementVisits: visits.length - before }
  }

  it('confirms with no manual control: the silent pre-write twin takes the slot', async () => {
    const { out, settlementVisits } = await round({ prewrite: { start: '/inbox' } })
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.deepEqual(out.receipt?.['navigationIds'], ['r1:1:nav:1', 'r1:1:sweep:control'])
    assert.equal(settlementVisits, 0, 'the manual probe stays authoritative: nothing is swept')
  })

  it('clean twin: a pre-write twin that fired rejects as clean_twin_fired (0 FP)', async () => {
    const { out } = await round({ prewrite: { start: '/inbox', frames: ['/inbox'] } })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'clean_twin_fired')
  })

  it('never pairs a redirected, uncaptured or other-persona pre-write twin', async () => {
    for (const o of [
      { prewrite: { start: '/inbox', doc: '/login' } },
      { prewrite: null },
      { prewrite: { start: '/inbox' }, probePersona: 'carol' },
    ] satisfies Round[]) {
      const { out } = await round(o)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'browser_exec_clean_twin_missing')
    }
  })

  it('clean twin: a pre-write twin or a manual control that fired rejects beside a silent other one', async () => {
    const prewriteFired = await round({
      prewrite: { start: '/inbox', frames: ['/inbox'] },
      control: { start: '/inbox' },
    })
    assert.equal(prewriteFired.out.confirmed, false)
    assert.equal(prewriteFired.out.reasonCode, 'clean_twin_fired')
    const fired = await round({
      prewrite: { start: '/inbox' },
      control: { start: '/inbox', frames: ['/inbox'] },
    })
    assert.equal(fired.out.confirmed, false)
    assert.equal(fired.out.reasonCode, 'clean_twin_fired')
  })

  it('TP twin: a pre-write twin and a manual control that both stayed silent confirm', async () => {
    const { out } = await round({ prewrite: { start: '/inbox' }, control: { start: '/inbox' } })
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
  })

  it('a swept probe with no pre-write twin falls back to the manual control', async () => {
    const swept = { prewrite: null, probe: false } as const
    const { out, settlementVisits } = await round({ ...swept, control: { start: '/inbox' } })
    assert.equal(settlementVisits, 1)
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.deepEqual(out.receipt?.['navigationIds'], ['r1:1:sweep:probe', 'r1:1:nav:1'])
    const fired = await round({ ...swept, control: { start: '/inbox', frames: ['/inbox'] } })
    assert.equal(fired.out.reasonCode, 'clean_twin_fired')
    assert.equal((await round(swept)).out.reasonCode, 'browser_exec_clean_twin_missing')
  })
})
