/**
 * Rung-1 (<5s) pins of the stored pre-write twin selection (`prove-browser-exec-clean-pages.ts`) and its typed
 * `StoredTwinParityDrift` facts, settled by the untouched kernel:
 *   - the render of the probe's own document wins; else a same-template render at full parity stands in, and any fired
 *     one beats every silent sibling whatever the capture order (0 clean-twin FP);
 *   - a stand-in whose silence proves nothing (rejected calls, never settled) fails the round closed;
 *   - a fired render of the probe's exact document rejects the round whatever a silent control of another page shows;
 *   - a silent manual `control` at parity drift yields to the host twin; a fired one always keeps the slot.
 * Only the Chromium page is a double (the external browser process edge).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RuntimeBrowserHydration } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import {
  captureRenderSweepTwinsBeforeWrite,
  mintBrowserExecNonce,
  recordBrowserAttestation,
  type BrowserExecRenderSweep,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import {
  prewriteTwinOfControl,
  storedTwinParityDrift,
} from '../src/server/verify/coding-prove/prove-browser-exec-twin-controls.ts'
import { capturePrewriteTwins } from '../src/server/verify/coding-prove/prove-browser-render-sweep.ts'
import type { ArmedVisitFacts } from '../src/server/verify/coding-prove/prove-browser.ts'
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
} from './helpers/browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { liveRound, silentSweep } from './helpers/live-witness-round.ts'
import { openTestWriteSeal } from './helpers/prove-browser-custody.ts'

const ORIGIN = 'http://127.0.0.1:9'
const PROBE_PATH = '/items/9'
let loadSeq = 0
const fpOf = (persona: string) => (persona === 'anonymous' ? null : `fp-${persona}`)

/** One render of `path`: verified callbacks, rejected binding calls and the hydration outcome. */
interface Render {
  readonly path: string
  readonly fires?: boolean
  readonly rejected?: number
  readonly hydration?: RuntimeBrowserHydration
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
    session: 'r1:1',
    personaSessionOf: () => 'r1:1',
    caller: { kind: 'run_session' as const },
    bindings: newProveRoundBindings({}),
    ...newRoundExecLedgers(),
    settlementIntent: { kind: 'none', reason: 'non_tenancy_oracle' },
    retryAfter: 'honor',
  }
}

function factsOf(r: Render, atMs: number): ArmedVisitFacts {
  const frameUrl = `${ORIGIN}${r.path}`
  const fired = r.fires === true
  return {
    hydration: r.hydration ?? QUIESCED_HYDRATION,
    renderedMarkupCarriesNonce: fired,
    renderedMarkupTruncated: false,
    callback: fired ? { frameOrigin: ORIGIN, attestedAtMs: atMs, frameUrl } : null,
    callbackCount: fired ? 1 : 0,
    callbacks: fired
      ? [{ frameUrl, runtimeOrigin: ORIGIN, attestedAtMs: atMs, channel: 'isolated_binding' }]
      : [],
    documentLoad: sealedLoad(frameUrl, `doc-${++loadSeq}`),
    rejectedAttempts: r.rejected ?? 0,
    shortAlias: { status: 'unattached' },
    binding: { kind: 'attached' },
    priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
  }
}

function manualVisit(
  state: RoundState,
  roleTag: 'probe' | 'control',
  nonce: string,
  r: Render,
  persona = 'bob',
): void {
  const startedAtMs = Date.now()
  recordBrowserAttestation(state, {
    ...factsOf(r, startedAtMs + 1),
    committedUrls: [`${ORIGIN}${r.path}`],
    finalPageUrl: null,
    entry: 'visit',
    stepsCarryNonce: false,
    persona,
    roleTag,
    attestationNonce: nonce,
    startedAtMs,
    endedAtMs: startedAtMs + 5,
    priorExchangeCount: state.exchanges.length,
  })
}

function exchange(state: RoundState, persona: string, path: string, plantHandle?: string): void {
  const write = plantHandle !== undefined
  const body = write ? JSON.stringify({ text: state.mints.get(plantHandle)?.plaintext }) : undefined
  const headers: Record<string, string> = write ? { 'content-type': 'application/json' } : {}
  state.exchanges.push({
    exchangeId: `ex-${state.exchanges.length + 1}`,
    seq: ++state.seq,
    origin: ORIGIN,
    method: write ? 'POST' : 'GET',
    path: path.split('?')[0]!,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${ORIGIN}${path}`,
    rawRequestHeaders: {},
    rawRequestBody: body,
    requestHeaders: headers,
    requestBody: body,
    requestJson: undefined,
    status: write ? 201 : 200,
    responseHeaders: headers,
    responseBody: write ? '{"id":9}' : '',
    responseJson: undefined,
    actorPersona: persona,
    actorTenant: 'tenant-a',
    actorRole: null,
    credentialFingerprint: fpOf(persona),
    usedHandles: write ? [plantHandle] : [],
  })
}

/**
 * Bob reads every `prewrite` page and the host captures his twins in that order; bob's optional `control` visit; alice
 * plants; bob's manual probe of `/items/9` (or `probePath`) executes.
 */
async function round(o: {
  readonly prewrite: readonly Render[]
  readonly control?: Render & { readonly persona?: string }
  readonly probePath?: string
  /** No manual probe: every post-write sweep visit is served this document instead. */
  readonly sweptDocument?: string
  readonly counters?: string[]
  /** Who plants (absent: alice); `anonymous` rides no credential. */
  readonly writer?: 'alice' | 'anonymous'
}) {
  const writer = o.writer ?? 'alice'
  const state = newState()
  const mint = mintBrowserExecNonce(state, 'run-twin-guards', Date.now())
  for (const r of o.prewrite) exchange(state, 'bob', r.path)
  const visited: string[] = []
  let planted = false
  const sweep: BrowserExecRenderSweep = {
    kind: 'bound',
    port: {
      visit: async req => {
        const r = planted
          ? { path: o.sweptDocument ?? '', fires: true, hydration: QUIESCED_HYDRATION }
          : o.prewrite.find(p => `${ORIGIN}${p.path}` === req.url)
        assert.ok(r, `unexpected host visit ${req.url}`)
        visited.push(r.path)
        const startedAtMs = Date.now()
        return {
          kind: 'loaded',
          hydration: r.hydration ?? QUIESCED_HYDRATION,
          subresources: null,
          documentLoad: { finalUrl: `${ORIGIN}${r.path}`, status: 200 },
          startedAtMs,
          endedAtMs: startedAtMs + 1,
          wire: [],
          finalUrl: `${ORIGIN}${r.path}`,
          attestation: factsOf(r, startedAtMs),
        }
      },
    },
    personas: ['alice', 'bob', 'anonymous'],
    credentialOf: fpOf,
    declaredPrivilegeOf: () => 'low',
    log: undefined,
    budget: { remainingMs: () => 30_000 },
    openWriteSeal: openTestWriteSeal,
    emitCounter: name => void o.counters?.push(name),
  }
  const hop = {
    persona: writer,
    method: 'POST',
    resolvedUrl: new URL(`${ORIGIN}/items`),
    query: {},
    resolvedHeaders: { 'content-type': 'application/json' },
    resolvedBody: '{}',
    usedHandles: new Set([mint.handle]),
  }
  await captureRenderSweepTwinsBeforeWrite(state, hop, () => sweep)
  assert.deepEqual(
    visited,
    o.prewrite.map(r => r.path),
    'every pre-write page was captured',
  )
  if (o.control) manualVisit(state, 'control', mint.nonce, o.control, o.control.persona)
  exchange(state, writer, '/items', mint.handle)
  planted = true
  if (o.sweptDocument === undefined)
    manualVisit(state, 'probe', mint.nonce, { path: o.probePath ?? PROBE_PATH, fires: true })
  const input = { oracle: 'xss_stored', script: '' }
  const host = browserExecTestHost(fpOf)
  const privilege = writer === 'anonymous' ? 'anon' : 'low'
  return settleBrowserExecRoundWithRenderSweep(state, input, host, sweep, () => privilege)
}

type Outcome = Awaited<ReturnType<typeof round>>
const assertRejected = (out: Outcome, reasonCode: string) =>
  assert.deepEqual([out.confirmed, out.reasonCode], [false, reasonCode], out.hint ?? '')
const HOST_TWIN = ['r1:1:nav:1', 'r1:1:sweep:control']

describe('pre-write twin selection: own document, then a fired stand-in, then a silent one', () => {
  it("the probe's own document wins over a same-template sibling, both ways", async () => {
    const silent = await round({
      prewrite: [{ path: '/items/1', fires: true }, { path: PROBE_PATH }],
    })
    assert.equal(silent.confirmed, true, silent.hint ?? silent.reasonCode)
    const fired = await round({
      prewrite: [{ path: '/items/1' }, { path: PROBE_PATH, fires: true }],
    })
    assertRejected(fired, 'clean_twin_fired')
  })

  it('a silent same-template twin stands in when no sibling fired: the round confirms', async () => {
    const out = await round({ prewrite: [{ path: '/items/1' }, { path: '/items/2' }] })
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.deepEqual(out.receipt?.['navigationIds'], HOST_TWIN)
  })

  it('clean twin: one fired sibling beats every silent one in any capture order (0 FP)', async () => {
    const pages = ['/items/1', '/items/2', '/items/3']
    for (const firing of pages) {
      const prewrite = pages.map(path => ({ path, fires: path === firing }))
      assertRejected(await round({ prewrite }), 'clean_twin_fired')
    }
  })

  it('clean twin: a sibling whose silence proves nothing fails closed', async () => {
    const quiet = { path: '/items/1' }
    const rejected = await round({ prewrite: [quiet, { path: '/items/2', rejected: 1 }] })
    assertRejected(rejected, 'clean_twin_fired')
    const hydration = { kind: 'unreadable', reason: 'test', elapsedMs: 1 } as const
    const unsettled = await round({ prewrite: [quiet, { path: '/items/2', hydration }] })
    assertRejected(unsettled, 'browser_exec_twin_hydration_unsettled')
    assert.match(unsettled.hint ?? '', /never settled \(unreadable after 1ms\)/)
  })

  it('a render of another route or query shape never stands in', async () => {
    const out = await round({ prewrite: [{ path: '/feed' }, { path: '/items/1?tab=raw' }] })
    assertRejected(out, 'browser_exec_clean_twin_missing')
  })
})

describe('manual control vs host twin', () => {
  it('a silent control at parity drift yields to the host pre-write twin', async () => {
    for (const control of [{ path: '/feed' }, { path: '/items/1', persona: 'dave' }]) {
      const out = await round({ prewrite: [{ path: '/items/1' }], control })
      assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
      assert.deepEqual(out.receipt?.['navigationIds'], ['r1:1:nav:2', 'r1:1:sweep:control'])
    }
  })

  it('clean twin: the drifted control never yields to a silent sibling of a fired host twin', async () => {
    const prewrite = [{ path: '/items/1' }, { path: '/items/2', fires: true }]
    assertRejected(await round({ prewrite, control: { path: '/feed' } }), 'clean_twin_fired')
  })

  it('clean twin: a fired control is never discarded, with or without drift', async () => {
    const prewrite = [{ path: PROBE_PATH }]
    const same = await round({ prewrite, control: { path: '/items/1', fires: true } })
    assertRejected(same, 'clean_twin_fired')
    const drifted = await round({ prewrite, control: { path: '/feed', fires: true } })
    assertRejected(drifted, 'browser_exec_twin_parity_drift')
  })

  it("clean twin: a silent control of another query never displaces the probe's own fired document", async () => {
    const out = await round({
      probePath: '/files?mode=raw',
      prewrite: [{ path: '/files?mode=raw', fires: true }],
      control: { path: '/files?mode=escaped' },
    })
    assertRejected(out, 'clean_twin_fired')
  })

  it('TP twin: a silent control of another query value holds the slot when the own document never fired', async () => {
    for (const prewrite of [[], [{ path: '/files?id=1' }], [{ path: '/files?id=2' }]]) {
      const control = { path: '/files?id=1' }
      const out = await round({ probePath: '/files?id=2', prewrite, control })
      assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
      assert.deepEqual(out.receipt?.['navigationIds'], ['r1:1:nav:2', 'r1:1:nav:1'])
    }
  })

  it("clean twin: a silent path sibling never displaces the probe's own document that fired before the write", async () => {
    for (const [probePath, path] of [
      [PROBE_PATH, '/items/1'],
      ['/items/9?v=2', '/items/1?v=1'],
    ] as const) {
      const prewrite = [{ path: probePath, fires: true }]
      const out = await round({ probePath, prewrite, control: { path } })
      assertRejected(out, 'clean_twin_fired')
    }
  })

  it("TP twin: a silent path sibling beside the probe's own document that stayed silent confirms", async () => {
    const prewrite = [{ path: PROBE_PATH }]
    const out = await round({ prewrite, control: { path: '/items/1' } })
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
  })

  it('live probe: a fired control beats a silent stand-in, which otherwise holds the slot', async () => {
    // The host twin's document differs from the live probe's only by a server-chosen query: a stand-in.
    const twinAt = { doc: '/feed?v=1' }
    const alone = (await liveRound('bob', 1, undefined, { twinAt })).out
    assert.equal(alone.confirmed, true, alone.hint ?? alone.reasonCode)
    const manualTwin = { persona: 'bob', when: 'before_write', calls: 1 } as const
    const fired = (await liveRound('bob', 1, undefined, { twinAt, manualTwin })).out
    assertRejected(fired, 'clean_twin_fired')
  })
})

describe('StoredTwinParityDrift facts carry both exact fingerprints', () => {
  const page = (pathTemplate: string) => ({ origin: ORIGIN, pathTemplate })
  const probe = { persona: 'bob', page: page('/items/:id'), queryKeys: [] }

  it('names the first drifted dimension beside the reject', async () => {
    const drifted = 'browser_exec_twin_parity_drift'
    for (const [control, dimension, twin, reason] of [
      [{ path: '/items/1', persona: 'dave' }, 'persona', { ...probe, persona: 'dave' }, drifted],
      [
        { path: '/feed' },
        'route_template',
        { ...probe, page: page('/feed') },
        'clean_twin_not_same_page',
      ],
      // The route never hides another difference: only a pair that differs in nothing else reaches the kernel.
      [
        { path: '/feed?a=1' },
        'query_shape',
        { ...probe, page: page('/feed'), queryKeys: ['a'] },
        drifted,
      ],
      [
        { path: '/items/1?b=1&a=2&a=3' },
        'query_shape',
        { ...probe, queryKeys: ['a', 'a', 'b'] },
        drifted,
      ],
    ] as const) {
      const out = await round({ prewrite: [], control })
      assertRejected(out, reason)
      assert.deepEqual(out.facts, { kind: 'stored_twin_parity_drift', dimension, probe, twin })
      assert.match(out.hint ?? '', new RegExp(`differ in ${dimension}`))
    }
  })

  it('a side that names no single page is its own dimension, never a route difference', () => {
    const nav = (path: string, entry: 'visit' | 'session', to: string) => ({
      ...{ persona: 'bob', committedUrls: [`${ORIGIN}${path}`] as const, entry, callback: null },
      ...{ finalPageUrl: `${ORIGIN}${to}`, documentLoad: null },
    })
    const placed = nav('/feed', 'visit', '/feed')
    const unplaced = nav('/feed', 'session', '/items/1')
    for (const pair of [
      [placed, unplaced],
      [unplaced, placed],
    ] as const)
      assert.equal(storedTwinParityDrift(...pair, 'nonce')?.dimension, 'unattributable_page')
  })

  it('a swept render served another route than its twin counts the drifted dimension, unpaired', async () => {
    const counters: string[] = []
    const out = await round({ prewrite: [{ path: PROBE_PATH }], sweptDocument: '/login', counters })
    assert.equal(out.confirmed, false, out.hint ?? '')
    assert.ok(
      counters.includes('coding_prove.browser_render_sweep.twin_parity_drift.route_template'),
      counters.join(),
    )
  })
})

describe('a live control page of another route', () => {
  const round = (bobRead: readonly string[], rejected = 0) => {
    const before = bobRead.map(path => ({ persona: 'bob', method: 'GET', path, status: 200 }))
    const first = { persona: 'alice', method: 'GET', path: '/', status: 200 }
    const controlPage = { calls: 0, rejected, path: '/wallets' }
    return liveRound('bob', 1, undefined, {
      ...{ probePath: '/posts/9', before: [first, ...before], controlPage },
    })
  }

  it("is judged on the host's settled pre-write render of it, and the kernel rejects the pair", async () => {
    const { out } = await round(['/wallets'])
    assertRejected(out, 'clean_twin_not_same_page')
    assert.ok(out.facts?.kind === 'stored_twin_parity_drift')
    assert.equal(out.facts.dimension, 'route_template')
  })

  it('without that render, or once it called the binding, it never reaches the kernel', async () => {
    assertRejected((await round([])).out, 'browser_exec_twin_parity_drift')
    assertRejected((await round(['/wallets'], 1)).out, 'browser_exec_twin_parity_drift')
  })

  it('a render captured after the planting write never stands in for the control', async () => {
    for (const plantedFirst of [false, true]) {
      const state = newState()
      const mint = mintBrowserExecNonce(state, 'run-twin-order', Date.now())
      exchange(state, 'bob', '/feed')
      manualVisit(state, 'control', mint.nonce, { path: '/feed' })
      const control = state.browserAttestations[0]!
      const { sweep } = silentSweep()
      assert.ok(sweep.kind === 'bound')
      if (plantedFirst) exchange(state, 'alice', '/items', mint.handle)
      const host = { ...sweep, exchanges: state.exchanges, attestationNonce: mint.nonce }
      const twins = await capturePrewriteTwins(host, 'alice', 'POST /items')
      assert.ok(twins)
      const held = { nonce: mint.nonce, twins, harmlessSibling: null }
      assert.equal(prewriteTwinOfControl(state, control, held), null, 'not planted after it')
      if (plantedFirst) continue
      exchange(state, 'alice', '/items', mint.handle)
      assert.equal(prewriteTwinOfControl(state, control, held)?.persona, 'bob')
    }
  })
})

describe('an anonymous writer', () => {
  it('TP twin: has the signed-in viewer as a distinct one: the host twin is captured and the round confirms', async () => {
    const out = await round({ writer: 'anonymous', prewrite: [{ path: PROBE_PATH }] })
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.deepEqual(out.receipt?.['navigationIds'], HOST_TWIN)
  })

  it('clean twin: a page that fires before the anonymous write rejects (0 FP)', async () => {
    const prewrite = [{ path: PROBE_PATH, fires: true }]
    assertRejected(await round({ writer: 'anonymous', prewrite }), 'clean_twin_fired')
  })

  it('never has the anonymous visitor nor an unattested label as a viewer', async () => {
    const viewersOf = async (personas: readonly string[], credentialOf = fpOf) => {
      const state = newState()
      const mint = mintBrowserExecNonce(state, 'run-anon', Date.now())
      for (const p of personas) exchange(state, p, '/feed')
      const { sweep, visits } = silentSweep(credentialOf, 0, personas)
      assert.ok(sweep.kind === 'bound')
      const host = { ...sweep, exchanges: state.exchanges, attestationNonce: mint.nonce }
      const twins = await capturePrewriteTwins(host, 'anonymous', 'POST /items')
      return { visits: visits.length, seen: personas.filter(p => (twins?.of(p).size ?? 0) > 0) }
    }
    assert.deepEqual(await viewersOf(['anonymous', 'bob']), { visits: 1, seen: ['bob'] })
    assert.deepEqual(await viewersOf(['anonymous', 'anon']), { visits: 0, seen: [] })
    // An anonymous session the host does hold a credential for is still no second person beside the visitor.
    const held = () => 'fp-shared'
    assert.deepEqual(await viewersOf(['anonymous', 'bob'], held), { visits: 0, seen: [] })
    assert.deepEqual(await viewersOf(['anonymous', 'bob'], () => null), { visits: 0, seen: [] })
  })
})
