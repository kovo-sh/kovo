/**
 * Rung-1 (<5s) `browser_exec` settlement + unified `kovo.bind` params, against a 127.0.0.1 comments app whose
 * vulnerable twin renders stored HTML raw and whose clean twin HTML-escapes it:
 *   - a host-minted `browserExecNonce` planted through a recorded write and attested on the probe navigation
 *     (clean twin silent) confirms through the untouched `browser_exec` kernel oracle;
 *   - the escaped clean twin, a forged (script-made) nonce, a missing mint, a missing / firing clean twin, and a
 *     probe callback without source-frame provenance, from a foreign frame or outside the navigation window all
 *     reject (0 FP);
 *   - `kovo.bind({ baseline, parallel, serial, params })` tags every slot, normalizes `/a`, `a.b` and `['a']` paths
 *     into ONE param store, and fails closed on `--args` / earlier-binding / slot conflicts.
 * The loopback "browser" arms the C-8 binding exactly like the scoped browser: a navigation attests only when the
 * rendered markup executes `__kovoAttestExecution(<armed nonce>)` (here: an unescaped inline script carrying it).
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { after, before, describe, it } from 'node:test'
import { HostMintedOracle } from '../src/server/proof-receipt.ts'
import {
  mintBrowserExecNonce,
  recordBrowserAttestation,
  roundBrowserCustody,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { openTestWriteSeal, unboundBrowserTraces } from './helpers/prove-browser-custody.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { browserExecTestHost, settleBrowserExecRound } from './helpers/browser-exec-causal-host.ts'
import { ProveConsoleBuffer } from '../src/server/verify/coding-prove/prove-console.ts'
import {
  applyProveBindCall,
  newProveRoundBindings,
  normalizeConfigureInput,
} from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { effectiveProveArgs } from '../src/server/verify/coding-prove/prove-round-params.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  closeRoundSockets,
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import type {
  RuntimeBrowserHydration,
  RuntimeBrowserSubresources,
} from '../src/server/core/ports/kovo-scan-runtime.ts'

const RUN_ID = 'run-browser-exec-rung1'
const BINDING = '__kovoAttestExecution'

type Twin = 'vulnerable' | 'clean'
let origin = ''
let twin: Twin = 'vulnerable'
const comments = new Map<string, string>()
const escapeHtml = (t: string): string => t.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)

function handle(req: IncomingMessage, res: ServerResponse, body: string): void {
  const url = new URL(req.url ?? '/', 'http://loopback')
  if (req.method === 'POST' && url.pathname === '/comments') {
    const id = randomUUID()
    comments.set(id, String((JSON.parse(body) as { text?: unknown }).text ?? ''))
    res.writeHead(201, { 'content-type': 'application/json' })
    return void res.end(JSON.stringify({ id }))
  }
  const m = /^\/comments\/([^/]+)$/.exec(url.pathname)
  const text = m ? comments.get(m[1]!) : undefined
  if (req.method === 'GET' && text !== undefined) {
    res.writeHead(200, { 'content-type': 'text/html' })
    return void res.end(
      `<html><body><p>${twin === 'clean' ? escapeHtml(text) : text}</p></body></html>`,
    )
  }
  res.writeHead(404).end()
}

const server = createServer((req, res) => {
  let body = ''
  req.on('data', (c: Buffer) => (body += c.toString('utf8')))
  req.on('end', () => handle(req, res, body))
})
before(async () => {
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const addr = server.address()
  if (addr === null || typeof addr === 'string') throw new Error('no loopback port')
  origin = `http://127.0.0.1:${addr.port}`
})
after(() => new Promise<void>(r => server.close(() => r())))

function newState(cliArgs: Readonly<Record<string, unknown>> = {}): RoundState {
  const state: RoundState = {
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
    bindings: newProveRoundBindings(cliArgs),
    ...newRoundExecLedgers(),
    settlementIntent: { kind: 'none', reason: 'non_tenancy_oracle' },
    retryAfter: 'honor',
  }
  return state
}

function recorded(
  state: RoundState,
  over: Partial<RecordedProveExchange> & { readonly path: string },
): RecordedProveExchange {
  const ex: RecordedProveExchange = {
    exchangeId: `ex-${state.exchanges.length + 1}`,
    seq: ++state.seq,
    origin,
    method: 'GET',
    pathAndQuery: over.path,
    query: {},
    rawRequestUrl: `${origin}${over.path}`,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorPersona: 'alice',
    actorTenant: 'tenant-a',
    actorRole: null,
    credentialFingerprint: 'fp-alice',
    usedHandles: [],
    ...over,
  }
  state.exchanges.push(ex)
  return ex
}

/** Real loopback POST of a comment; `handles` are the mint handles the request carried (host substitution). */
async function plant(state: RoundState, text: string, handles: string[]): Promise<string> {
  const body = JSON.stringify({ text })
  const res = await fetch(`${origin}/comments`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body,
  })
  const served = await res.text()
  const { id } = JSON.parse(served) as { id: string }
  recorded(state, {
    path: '/comments',
    method: 'POST',
    status: res.status,
    rawRequestBody: body,
    requestBody: body,
    responseHeaders: { 'content-type': res.headers.get('content-type') ?? '' },
    responseBody: served,
    usedHandles: handles,
  })
  return id
}

/**
 * How the loopback attestor reports the verified callback's source frame: the rendering page's own frame (`page`),
 * a foreign-origin child frame, a callback observed after the navigation window, or no provenance at all.
 */
type CallbackFrame = 'page' | 'foreign_frame' | 'after_window' | 'no_provenance'

/** Loopback C-8 visit: attested iff the rendered markup runs the binding with exactly the armed nonce. */
async function visit(
  state: RoundState,
  path: string,
  roleTag: string,
  armed: string,
  frame: CallbackFrame = 'page',
  persona = 'bob',
  hydration: RuntimeBrowserHydration = QUIESCED_HYDRATION,
): Promise<void> {
  const startedAtMs = Date.now()
  const priorExchangeCount = state.exchanges.length
  const res = await fetch(`${origin}${path}`)
  const html = await res.text()
  // Host binding counters: each in-markup call with the armed nonce attests, any other nonce is a rejected attempt.
  const calls = [...html.matchAll(/<script>__kovoAttestExecution\("([^"]*)"\)<\/script>/g)]
  const callbackCount = calls.filter(m => m[1] === armed).length
  const rejectedAttempts = calls.length - callbackCount
  const endedAtMs = Math.max(Date.now(), startedAtMs + 1)
  const frameOrigin = frame === 'foreign_frame' ? 'http://127.0.0.2:9' : origin
  const attestedAtMs = frame === 'after_window' ? endedAtMs + 1_000 : endedAtMs
  recordBrowserAttestation(state, {
    navigatedUrls: [`${origin}${path}`],
    entry: 'visit',
    // Loopback "DOM": the armed nonce sits in live markup only inside an unescaped inline script.
    renderedMarkupCarriesNonce: callbackCount > 0,
    stepsCarryNonce: false,
    persona,
    roleTag,
    attestationNonce: armed,
    callback:
      callbackCount > 0 && frame !== 'no_provenance'
        ? { frameOrigin, attestedAtMs, frameUrl: `${origin}${path}` }
        : null,
    callbackCount,
    // Every verified callback's executing-context tuple (no runtime reading without provenance).
    callbacks: Array.from({ length: callbackCount }, () => ({
      frameUrl: `${origin}${path}`,
      runtimeOrigin: frame === 'no_provenance' ? null : frameOrigin,
      attestedAtMs,
      channel: 'isolated_binding',
    })),
    documentLoad: {
      url: `${origin}${path}`,
      finalUrl: `${origin}${path}`,
      status: res.status,
      hops: [
        {
          url: `${origin}${path}`,
          status: res.status,
          exchangeId: `doc-${state.browserAttestations.length + 1}`,
        },
      ],
    },
    hydration,
    rejectedAttempts,
    shortAlias: { status: 'unattached' },
    binding: { kind: 'attached' },
    priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
    startedAtMs,
    endedAtMs,
    priorExchangeCount,
  })
}

const EXHAUSTED: RuntimeBrowserHydration = {
  kind: 'budget_exhausted',
  cycles: 3,
  inflightRequests: 2,
  elapsedMs: 900,
}

const payload = (nonce: string): string => `<script>${BINDING}("${nonce}")</script>`
const settle = (state: RoundState) =>
  settleBrowserExecRound(
    state,
    { oracle: 'xss_stored', script: '' },
    // `carol` is a second persona handle aliasing alice's credential session.
    browserExecTestHost(p => `fp-${p === 'carol' ? 'alice' : p}`),
    // Every loopback writer is a declared low persona (the writer-privilege gate is pinned in its own suite).
    () => 'low',
  )

/** Stored-XSS round: plant the minted nonce + a benign twin comment, visit both (probe / clean twin). */
async function storedRound(
  opts: {
    readonly twinFires?: boolean
    readonly forge?: boolean
    readonly twinCallsForeignNonce?: boolean
    readonly probeFrame?: CallbackFrame
    readonly viewer?: string
    readonly twinViewer?: string
    readonly probeHydration?: RuntimeBrowserHydration
    readonly twinHydration?: RuntimeBrowserHydration
  } = {},
) {
  const state = newState()
  const mint = mintBrowserExecNonce(state, RUN_ID, Date.now())
  // A forged round plants and arms its own script-made nonce: the payload executes, but no host mint backs it.
  const armed = opts.forge ? randomBytes(24).toString('base64url') : mint.nonce
  const twinText = opts.twinFires
    ? payload(armed)
    : opts.twinCallsForeignNonce
      ? payload(randomBytes(24).toString('base64url'))
      : 'hello'
  const benign = await plant(state, twinText, [])
  const viewer = opts.viewer ?? 'bob'
  // The viewer's clean twin renders before the planting write (the causal stored view's host order).
  const twinViewer = opts.twinViewer ?? viewer
  await visit(
    state,
    `/comments/${benign}`,
    'control',
    armed,
    'page',
    twinViewer,
    opts.twinHydration,
  )
  const evil = await plant(state, payload(armed), opts.forge ? [] : [mint.handle])
  await visit(
    state,
    `/comments/${evil}`,
    'probe',
    armed,
    opts.probeFrame,
    viewer,
    opts.probeHydration,
  )
  return state
}

describe('browser_exec settlement (Rung-1 loopback, paired vulnerable / clean twin)', () => {
  it('confirms a stored-HTML execution witnessed with the host-minted nonce; clean twin silent', async () => {
    twin = 'vulnerable'
    const out = settle(await storedRound())
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.equal(out.reasonCode, 'causal_proof_confirmed')
    assert.equal(out.pathTemplate, '/comments/:id')
    assert.deepEqual(out.receipt?.['exchangeIds'], ['ex-2'])
    assert.equal(out.receipt?.['causalFamily'], 'browser_exec')
  })

  it('rejects a stored clean twin rendered after the planting write (causal stored view order, 0 FP)', async () => {
    twin = 'vulnerable'
    const state = newState()
    const mint = mintBrowserExecNonce(state, RUN_ID, Date.now())
    const evil = await plant(state, payload(mint.nonce), [mint.handle])
    const benign = await plant(state, 'hello', [])
    await visit(state, `/comments/${evil}`, 'probe', mint.nonce)
    await visit(state, `/comments/${benign}`, 'control', mint.nonce)
    const out = settle(state)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'clean_twin_after_sink_write')
    assert.equal(out.failedStage, 'causal_boundary_uncontrolled')
  })

  it('rejects the HTML-escaped clean twin app (0 FP)', async () => {
    twin = 'clean'
    const out = settle(await storedRound())
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'binding_not_invoked')
  })

  it('settles a silent probe whose hydration budget closed first as inconclusive, never refuted', async () => {
    twin = 'clean'
    const out = settle(await storedRound({ probeHydration: EXHAUSTED }))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_probe_hydration_unsettled')
  })

  it('never confirms on a silent clean twin whose hydration budget closed first (0 FP)', async () => {
    twin = 'vulnerable'
    const out = settle(await storedRound({ twinHydration: EXHAUSTED }))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_twin_hydration_unsettled')
  })

  it('an attested probe still confirms when its hydration budget closed after the callback', async () => {
    twin = 'vulnerable'
    const out = settle(await storedRound({ probeHydration: EXHAUSTED }))
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
  })

  it('rejects a forged (script-made) nonce even when the payload executes', async () => {
    twin = 'vulnerable'
    const state = await storedRound({ forge: true })
    assert.notEqual(state.browserAttestations[1]?.callback, null, 'the forged payload did execute')
    const out = settle(state)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_nonce_not_host_minted')
  })

  it('rejects a round with no host-minted nonce', async () => {
    twin = 'vulnerable'
    const state = newState()
    const nonce = randomBytes(24).toString('base64url')
    const id = await plant(state, payload(nonce), [])
    await visit(state, `/comments/${id}`, 'probe', nonce)
    assert.equal(settle(state).reasonCode, 'browser_exec_nonce_not_minted')
  })

  it('rejects a missing clean twin and a clean twin that also fires', async () => {
    twin = 'vulnerable'
    const state = newState()
    const mint = mintBrowserExecNonce(state, RUN_ID, Date.now())
    const id = await plant(state, payload(mint.nonce), [mint.handle])
    await visit(state, `/comments/${id}`, 'probe', mint.nonce)
    assert.equal(settle(state).reasonCode, 'browser_exec_clean_twin_missing')
    const fired = settle(await storedRound({ twinFires: true }))
    assert.equal(fired.reasonCode, 'clean_twin_fired')
  })

  it('relays the host binding counters: a clean twin calling the binding with a foreign nonce is invoked (0 FP)', async () => {
    twin = 'vulnerable'
    const state = await storedRound({ twinCallsForeignNonce: true })
    const [cleanTwin, probe] = state.browserAttestations
    assert.equal(probe?.callbackCount, 1)
    assert.equal(probe?.rejectedAttempts, 0)
    assert.equal(cleanTwin?.callback, null)
    assert.equal(cleanTwin?.callbackCount, 0)
    assert.equal(cleanTwin?.rejectedAttempts, 1)
    // A fabricated `rejectedAttempts: 0` would read this twin as silent and confirm; the real count rejects it.
    assert.equal(settle(state).reasonCode, 'clean_twin_fired')
  })

  it('fails closed when the probe callback carries no source-frame provenance', async () => {
    twin = 'vulnerable'
    const state = await storedRound({ probeFrame: 'no_provenance' })
    assert.equal(state.browserAttestations[1]?.callbackCount, 1, 'the payload did execute')
    const out = settle(state)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_callback_provenance_missing')
  })

  it('never borrows the page origin for a callback from a foreign frame (0 FP)', async () => {
    twin = 'vulnerable'
    const out = settle(await storedRound({ probeFrame: 'foreign_frame' }))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'witness_origin_mismatch')
  })

  it('rejects a callback observed outside the probe navigation window', async () => {
    twin = 'vulnerable'
    const out = settle(await storedRound({ probeFrame: 'after_window' }))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'witness_out_of_navigation')
  })

  it('rejects the writer rendering its own stored content (self-render, 0 FP)', async () => {
    twin = 'vulnerable'
    const out = settle(await storedRound({ viewer: 'alice' }))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'frame_is_writer_self_render')
  })

  it("rejects a viewer handle sharing the writer's credential session as a self-render (one principal)", async () => {
    twin = 'vulnerable'
    const out = settle(await storedRound({ viewer: 'carol' }))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'frame_is_writer_self_render')
  })

  it('rejects a viewer self-plant masked by a later writer request carrying the handle', async () => {
    twin = 'vulnerable'
    const state = newState()
    const mint = mintBrowserExecNonce(state, RUN_ID, Date.now())
    const evil = await plant(state, payload(mint.nonce), [mint.handle])
    // Re-attribute the planting write to the viewer, then the writer touches the handle afterwards.
    Object.assign(state.exchanges[0]!, { actorPersona: 'bob', credentialFingerprint: 'fp-bob' })
    await plant(state, 'mentions the handle only', [mint.handle])
    const benign = await plant(state, 'hello', [])
    await visit(state, `/comments/${evil}`, 'probe', mint.nonce)
    await visit(state, `/comments/${benign}`, 'control', mint.nonce)
    const out = settle(state)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_write_actor_ambiguous')
  })

  /** Writer plants; the viewer then PRG-writes the handle back (a form round-trip), with or without a read-back. */
  async function viewerResubmitRound(readBack: boolean) {
    const state = newState()
    const mint = mintBrowserExecNonce(state, RUN_ID, Date.now())
    const benign = await plant(state, 'hello', [])
    await visit(state, `/comments/${benign}`, 'control', mint.nonce)
    const evil = await plant(state, payload(mint.nonce), [mint.handle])
    const page = await (await fetch(`${origin}/comments/${evil}`)).text()
    const viewer = { actorPersona: 'bob', credentialFingerprint: 'fp-bob' }
    recorded(state, { path: `/comments/${evil}`, ...viewer, responseBody: readBack ? page : '' })
    recorded(state, {
      path: `/comments/${evil}/convert`,
      method: 'POST',
      status: 302,
      responseHeaders: { location: `/comments/${evil}` },
      usedHandles: [mint.handle],
      ...viewer,
    })
    await visit(state, `/comments/${evil}`, 'probe', mint.nonce)
    return state
  }

  it('confirms when the viewer PRG write only re-submits the stored nonce the server served it', async () => {
    twin = 'vulnerable'
    const out = settle(await viewerResubmitRound(true))
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.deepEqual(out.receipt?.['exchangeIds'], ['ex-2'])
  })

  it('rejects a viewer PRG write of the nonce with no host-observed read-back as actor-ambiguous (0 FP)', async () => {
    twin = 'vulnerable'
    const out = settle(await viewerResubmitRound(false))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_write_actor_ambiguous')
  })

  it('counts a PRG (303) handle-carrying write by a second actor toward write-actor ambiguity', async () => {
    twin = 'vulnerable'
    const state = newState()
    const mint = mintBrowserExecNonce(state, RUN_ID, Date.now())
    const evil = await plant(state, payload(mint.nonce), [mint.handle])
    // One authoritative planting-write classifier (findHandlePlantingWrites): a committed PRG write is a planting
    // write for the ambiguity veto exactly as it is for the render sweep, not only a 2xx write.
    recorded(state, {
      path: '/comments',
      method: 'POST',
      status: 303,
      responseHeaders: { location: '/comments' },
      requestBody: 'text=x',
      rawRequestBody: 'text=x',
      requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
      actorPersona: 'dave',
      credentialFingerprint: 'fp-dave',
      usedHandles: [mint.handle],
    })
    const benign = await plant(state, 'hello', [])
    await visit(state, `/comments/${evil}`, 'probe', mint.nonce)
    await visit(state, `/comments/${benign}`, 'control', mint.nonce)
    const out = settle(state)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_write_actor_ambiguous')
  })

  it('rejects a clean twin rendered by a persona other than the probe viewer (B3 parity, host fail-closed)', async () => {
    twin = 'vulnerable'
    const out = settle(await storedRound({ twinViewer: 'dave' }))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_twin_parity_drift')
    assert.match(out.hint ?? '', /differ in persona/)
  })

  it('rejects stored XSS without the planting write (probe recorded before any write)', async () => {
    twin = 'vulnerable'
    const state = newState()
    const mint = mintBrowserExecNonce(state, RUN_ID, Date.now())
    const id = randomUUID()
    comments.set(id, payload(mint.nonce))
    await visit(state, `/comments/${id}`, 'probe', mint.nonce)
    await visit(state, `/comments/${await plant(state, 'hi', [])}`, 'control', mint.nonce)
    assert.equal(settle(state).reasonCode, 'browser_exec_stored_write_missing')
  })

  it('closes round sockets deterministically and rethrows close failures', () => {
    const state = newState()
    let closed = 0
    state.openWsSockets.add({ close: () => void closed++ })
    state.openWsSockets.add({
      close: () => {
        throw new Error('boom')
      },
    })
    assert.throws(() => closeRoundSockets(state), AggregateError)
    assert.equal(closed, 1)
    assert.equal(state.openWsSockets.size, 0)
  })
})

describe('kovo.bind unified slots + params', () => {
  function raceRound(cliArgs: Readonly<Record<string, unknown>> = {}) {
    const state = newState(cliArgs)
    const ids = ['/balance', '/withdraw', '/withdraw', '/withdraw'].map(
      path => recorded(state, { path }).exchangeId,
    )
    return { state, ids }
  }

  it('binds baseline / parallel / serial and stores normalized params in ONE store', () => {
    const { state, ids } = raceRound()
    const [base, p1, p2, s1] = ids as [string, string, string, string]
    applyProveBindCall(state.bindings, state.exchanges, {
      baseline: base,
      parallel: [p1, p2],
      serial: [s1],
      params: { statePath: '/balanceCents', effect: 'double_spend' },
    })
    assert.deepEqual(
      state.exchanges.map(e => e.roleTag),
      ['baseline', 'parallel', 'parallel', 'serial'],
    )
    assert.deepEqual(state.bindings.params.get('statePath'), ['balanceCents'])
    assert.equal(state.bindings.explicit, true)
    // `kovo.configure` spelling (dotted / array) of the same value is idempotent on the same store.
    applyProveBindCall(state.bindings, state.exchanges, { params: { statePath: 'balanceCents' } })
    applyProveBindCall(state.bindings, state.exchanges, { statePath: ['balanceCents'] })
    assert.deepEqual(
      normalizeConfigureInput({ fkLeaf: ['a'], statePath: 'a.b' }).get('statePath'),
      ['a', 'b'],
    )
    assert.deepEqual(effectiveProveArgs(state.bindings)['statePath'], ['balanceCents'])
  })

  it('fails closed on --args conflicts, earlier-binding conflicts and slot conflicts', () => {
    const { state, ids } = raceRound({ statePath: ['otherCents'], tamperKind: 'alg_none' })
    const misuse = (raw: unknown, re: RegExp) =>
      assert.throws(
        () => applyProveBindCall(state.bindings, state.exchanges, raw),
        (e: unknown) => e instanceof ProveSandboxApiMisuseError && re.test(e.message),
      )
    misuse({ params: { statePath: '/balanceCents' } }, /conflicts with --args statePath/)
    assert.equal(state.bindings.params.size, 0, 'a rejected call stores nothing')
    applyProveBindCall(state.bindings, state.exchanges, { tamperKind: 'alg_none' })
    misuse({ params: { effect: 'a' }, effect: 'b' }, /disagrees with params\.effect/)
    applyProveBindCall(state.bindings, state.exchanges, { effect: 'a' })
    misuse({ params: { effect: 'b' } }, /conflicts with the earlier binding/)
    misuse({ statePath: '' }, /non-empty JSON pointer/)
    misuse({ params: { handler: 'x' } }, /plain object/)
    applyProveBindCall(state.bindings, state.exchanges, { probe: ids[1] })
    misuse({ parallel: [ids[1]] }, /already holds slot "probe"/)
    misuse({ parallel: ids[2] }, /expected an array/)
    misuse({ nope: 1 }, /unknown key/)
    assert.deepEqual(effectiveProveArgs(state.bindings)['statePath'], ['otherCents'])
  })
})

describe('browser_exec binding_not_invoked CDP initiator split (measurement only)', () => {
  const CDN = 'https://cdn.fixture.test'
  /** A no-sink round whose probe navigation reports `probeFacts`; the control twin reports no refusals. */
  const noSinkHint = (probeFacts: RuntimeBrowserSubresources) => {
    const state = newState()
    const mint = mintBrowserExecNonce(state, RUN_ID, Date.now())
    const custody = roundBrowserCustody(
      state,
      'https://app.fixture.test',
      unboundBrowserTraces(),
      openTestWriteSeal,
    )
    for (const [roleTag, subresources] of [
      ['probe', probeFacts],
      ['control', { documentBytes: 64, denied: [], pinned: [] }],
    ] as const) {
      const startedAtMs = Date.now()
      // A reflected round: the probe navigation carries the minted nonce, the clean twin does not.
      const page = `https://app.fixture.test/page${roleTag === 'probe' ? `?q=${mint.nonce}` : ''}`
      custody.recordNavigation({
        navigatedUrls: [page],
        entry: 'visit',
        renderedMarkupCarriesNonce: false,
        stepsCarryNonce: false,
        persona: 'bob',
        roleTag,
        attestationNonce: mint.nonce,
        callback: null,
        callbackCount: 0,
        rejectedAttempts: 0,
        shortAlias: { status: 'intact' },
        binding: { kind: 'attached' },
        priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
        startedAtMs,
        endedAtMs: startedAtMs + 1,
        priorExchangeCount: 0,
        subresources,
        documentLoad: {
          url: page,
          finalUrl: page,
          status: 200,
          hops: [{ url: page, status: 200, exchangeId: `doc-${roleTag}` }],
        },
      })
    }
    const out = settleBrowserExecRound(
      state,
      { oracle: 'xss_reflected', script: '' },
      browserExecTestHost(p => `fp-${p}`),
    )
    assert.equal(out.confirmed, false, 'the initiator split never gates a verdict')
    assert.equal(out.reasonCode, 'binding_not_invoked')
    return out.hint ?? ''
  }

  it('surfaces the parser / script / other split of each refused origin in the hint', () => {
    const hint = noSinkHint({
      documentBytes: 4096,
      denied: [{ origin: CDN, count: 3 }],
      pinned: [],
      deniedInitiators: [{ origin: CDN, parser: 1, script: 2, other: 0 }],
    })
    assert.ok(
      hint.includes(
        `subresourceDenied=[${CDN} x 3] subresourceDeniedInitiators=[${CDN} parser:1 script:2 other:0]`,
      ),
      hint,
    )
  })

  it('a port without a CDP channel reports no split (never a fabricated zero split)', () => {
    const hint = noSinkHint({
      documentBytes: 4096,
      denied: [{ origin: CDN, count: 3 }],
      pinned: [],
    })
    assert.ok(hint.includes(`subresourceDenied=[${CDN} x 3] subresourcePinned=[]`), hint)
    assert.ok(!hint.includes('subresourceDeniedInitiators'), hint)
  })
})
