/**
 * Prove SDK v2 wave 1 (<5s, no Chromium): what a round's probe is anchored on never decides which claim its cross-site
 * recording makes, and one differential runs its phases in one host order.
 *   - A page opened under a script-execution nonce makes no SSO or CSRF claim and registers no bearer token.
 *   - An SSO recording keeps its claim beside a marked probe, under every `ProbeAnchor`.
 *   - Login CSRF, forged request, framed click and socket are each told apart by a positive CDP fact.
 *   - No kernel request field (`<role>ExchangeId`) is a `kovo.bind` slot.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  viewportPoint,
  type CrossSiteDispatchedClick,
} from '../src/server/boundary/browser/cross-site-cdp-witness.ts'
import type { CrossSiteWsRecord } from '../src/server/boundary/browser/cross-site-ws-recorder.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { ORACLE_SPEC_REGISTRY } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { ANONYMOUS_PERSONA } from '../src/server/verify/coding-prove/persona-aliases.ts'
import { offerCrossSiteTokensBeforeDispatch } from '../src/server/verify/coding-prove/prove-cross-site-redeemed-tokens.ts'
import {
  recordCrossSiteDiffInput,
  recordCrossSitePage,
  type CrossSitePageRecord,
} from '../src/server/verify/coding-prove/prove-cross-site-round-records.ts'
import { crossSiteSurfaceOf } from '../src/server/verify/coding-prove/prove-cross-site-surface.ts'
import {
  modeRoles,
  SINGLE_SLOTS,
} from '../src/server/verify/coding-prove/prove-explicit-binding-keys.ts'
import type { ScriptCallback } from '../src/server/verify/coding-prove/prove-exchange-scope.ts'
import {
  differentialOf,
  newRoundPhaseLedger,
  ownerPlantOf,
  probeAnchorOf,
  type PhaseRecord,
  type ProbeAnchor,
} from '../src/server/verify/coding-prove/prove-phase-ledger.ts'
import {
  NO_CONTROL,
  runControlPhase,
  runProbePhase,
  runSetupPhase,
  type ControlOutcome,
  type PhaseReadbacks,
  type PhaseRun,
  type PhaseSpine,
} from '../src/server/verify/coding-prove/prove-phase-runner.ts'
import type { ProveRedeemedTokenPort } from '../src/server/verify/coding-prove/prove-redeemed-token-custody.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  effectiveProveArgs,
  newRoundParamStore,
  normalizeRoundParams,
  writeRoundParams,
} from '../src/server/verify/coding-prove/prove-round-params.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  crossSiteClaimOf,
  roundMintKindsOf,
} from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { losslessWire, rootWitness } from './helpers/cross-site-session-fake.ts'
import { pageSessionStandIn, witnessStandIn } from './helpers/real-browser-ports.ts'

const TARGET = 'http://app-a.test'
const XS = 'http://xs.test'
const CODE = 'code_Wq7Lm2Xr9Kt4Zb8Nv3'
const CALLBACK = `${TARGET}/sso/callback?code=${CODE}`

type Marked = Exclude<ProbeAnchor, { kind: 'none' }>
const ANCHORS: readonly Marked[] = [
  { kind: 'exchange', exchangeId: 'x9' },
  { kind: 'barrier', armIds: ['x8', 'x9'] },
  { kind: 'cross_site_window', windowId: 'w0' },
]
const probed = (anchor: Marked): PhaseRecord => ({
  phase: 'probe',
  anchor,
  beforeRead: null,
  afterRead: null,
})

function round(over: Partial<RoundState> = {}): RoundState {
  return {
    ...newRoundExecLedgers(),
    session: 'r1:1',
    exchanges: [],
    mints: new Map(),
    oobMints: [],
    deferred: [],
    ...over,
  } as unknown as RoundState
}
const NONCE = { handle: 'n1', runId: 'run', nonce: 'nonce', mintedAtMs: 1 }

interface Hop {
  readonly url: string
  readonly status?: number
  readonly location?: string
  readonly initiator?: string
  readonly redirectFollowUp?: boolean
}
let tick = 0
let chain = 0
const hopOf = ({ url, status = 200, location, initiator = XS, redirectFollowUp = false }: Hop) => ({
  requestId: `chain-${redirectFollowUp ? chain : ++chain}`,
  redirectFollowUp,
  exchange: {
    sealed: true,
    url,
    method: 'GET',
    status,
    frameId: 'F0',
    resourceType: 'document',
    initiatorOrigin: initiator,
    requestHeaders: { kind: 'lossless', lines: [] },
    requestEntity: { kind: 'lossless', mediaType: '', text: '' },
    responseHeaders: {
      kind: 'lossless',
      lines: location === undefined ? [] : [{ name: 'location', value: location }],
    },
    responseEntity: { kind: 'lossless', mediaType: 'text/html', text: '' },
    hostSpan: { sent: ++tick, done: ++tick },
  },
})

interface PageOpts {
  readonly socketFrom?: string
  readonly clicksFrame?: boolean
}
/** A click of the host, after every load, that hit a button in the target's frame. */
const FRAMED_CLICK: CrossSiteDispatchedClick = {
  hitTest: {
    kind: 'hit',
    controlComputed: { nodeName: 'IFRAME', frameId: 'F0' },
    iframeComputed: { nodeName: 'BUTTON', elementId: null },
    top: { hitNodeId: 41, iframeOwnerNodeId: 41, contentFrameId: 'F0' },
    child: { frameId: 'F0', hitNodeId: 77, controlNodeId: 77 },
    controlRendering: { kind: 'computed', opacity: 1 },
  },
  ...{ dispatchedClicksInContext: 1, point: viewportPoint(200, 80), embedderUrl: `${XS}/` },
  ...{ hostSpan: { sent: 1e9, done: 1e9 }, preClickAttachedFrameId: 'F0' },
  ...{ embedderNavigationsAtClick: 0, clickAction: () => null },
}
/** A socket to the target that a page of `initiatorOrigin` opened. */
const socketFrom = (initiatorOrigin: string, browserContextId: string): CrossSiteWsRecord => ({
  kind: 'settled',
  capture: {
    ...{ requestId: 'ws-1', browserContextId, initiatorOrigin, initiator: { kind: 'unattested' } },
    wsUrl: TARGET.replace('http', 'ws'),
    handshakeHeaders: { kind: 'lossless', lines: [] },
    attachedCookies: { kind: 'lossless', cookies: [] },
    handshake: { kind: 'upgraded', status: 101, acceptVerified: true },
    ...{ handshakeSpan: { sent: 1, done: 2 }, frames: [], omitted: 0, end: { kind: 'open' } },
  },
})
function page(
  authenticated: boolean,
  hops: readonly Hop[],
  opts: PageOpts = {},
): CrossSitePageRecord {
  const witness = witnessStandIn({
    messageLog: () => ({ kind: 'complete', messages: [] }),
    dispatchedClicks: () => (opts.clicksFrame ? [FRAMED_CLICK] : []),
  })
  const browserContextId = `ctx-${++tick}`
  const session = pageSessionStandIn({
    ...{ browserContextId, authenticated, witness, witnesses: rootWitness(witness) },
    webSockets: () =>
      opts.socketFrom === undefined ? [] : [socketFrom(opts.socketFrom, browserContextId)],
    wireLog: losslessWire(hops.map(hopOf)),
  })
  return {
    ...{ origin: XS, targetOrigin: TARGET, dial: CANONICAL_DIAL, session, actions: () => [] },
    twinReplay: { routes: new Map(), replay: async () => assert.fail('no page is replayed') },
  }
}

/** The relying party redirected `CODE` to the cross-site origin. */
const receiving = (authenticated = true) =>
  page(authenticated, [
    { url: `${TARGET}/oauth/authorize`, status: 302, location: `${XS}/cb?code=${CODE}` },
    { url: `${XS}/cb?code=${CODE}`, initiator: TARGET, redirectFollowUp: true },
  ])
const forging = (authenticated: boolean, opts: PageOpts = {}) =>
  page(authenticated, [{ url: `${TARGET}/settings/email` }], opts)

const opened = (state: RoundState, ...pages: readonly CrossSitePageRecord[]): RoundState => {
  for (const p of pages) recordCrossSitePage(state, p)
  return state
}
/** One `kovo.diff` window: a signed-out twin page, then the probe page. */
function windowed(state: RoundState, probe: CrossSitePageRecord): RoundState {
  const twin = forging(false)
  opened(state, twin, probe)
  const none = { twinBefore: null, twinAfter: null, victimBefore: null, victimAfter: null }
  recordCrossSiteDiffInput(state, {
    ...none,
    preClickStabilityReadback: null,
    twinPages: [twin],
    ownerPages: [probe],
  })
  return state
}
const claimOf = (state: RoundState) =>
  crossSiteClaimOf({ crossSite: crossSiteSurfaceOf(state), mintKinds: roundMintKindsOf(state) })

/** The digests a round's next anonymous dispatch registers with the run broker. */
function registered(state: RoundState, oracle: string = UNIVERSAL_PROVE_ORACLE): readonly string[] {
  const digests: string[] = []
  const redeemedTokens: ProveRedeemedTokenPort = {
    kind: 'bound',
    register: (_round, _origin, added) => {
      digests.push(...added)
      return { kind: 'registered', registered: added.length, refused: 0, clipped: 0 }
    },
    bindBearer: () => null,
  }
  const core = {
    targetOrigin: TARGET,
    onCounter: undefined,
    wire: { redeemedTokens },
  }
  offerCrossSiteTokensBeforeDispatch(core, oracle, state, state, ANONYMOUS_PERSONA, '/api/me')
  return digests
}
/** An authenticated round exchange whose `Location` minted `CALLBACK`. */
const minting = {
  exchangeId: 'x1',
  actorPersona: 'principal_a',
  origin: TARGET,
  pathAndQuery: '/sso/start',
  responseHeaders: { location: CALLBACK },
  headerCustody: { headerTruncated: false, locationCount: 1 },
} as unknown as RecordedProveExchange

describe('a script-execution nonce makes no cross-site claim', () => {
  it('a forged request or framed click under browserExecNonce claims nothing', () => {
    for (const opts of [{}, { clicksFrame: true }]) {
      const armed = windowed(round({ browserExecNonces: [NONCE] }), forging(true, opts))
      assert.equal(crossSiteSurfaceOf(armed).kind, 'http_mutation')
      assert.equal(claimOf(armed), null)
      assert.notEqual(claimOf(windowed(round(), forging(true, opts))), null, 'TP twin')
    }
  })

  it('registers no bearer token, beside a forged request or a callback', () => {
    for (const probe of [receiving(), forging(true)]) {
      const state = windowed(round({ browserExecNonces: [NONCE] }), probe)
      assert.deepEqual(registered(opened(state, receiving())), [])
    }
  })
})

describe('the probe anchor never decides the cross-site claim', () => {
  it('an SSO callback keeps its claim under every anchor and beside kovo.prove calls', () => {
    for (const anchor of [null, ...ANCHORS]) {
      const state = opened(round(), receiving())
      state.proveCalls.push({
        ...{ probe: 'x9', control: null, setup: null },
        ...{ witness: { kind: 'none' }, twins: { kind: 'none' } },
      })
      if (anchor !== null) state.phases.records.push(probed(anchor))
      assert.equal(claimOf(state), 'sso_callback', anchor?.kind ?? 'no anchor')
      assert.equal(
        registered(state).length,
        1,
        'the captured code may ride the next anonymous read',
      )
    }
  })

  it('a captured token registers mid-round once, and only for a round that can redeem it', () => {
    const state = opened(round(), receiving())
    assert.equal(registered(state).length, 1)
    assert.deepEqual(registered(state), [], 'already offered')
    assert.deepEqual(registered(round()), [], 'no cross-site page')
    assert.deepEqual(registered(opened(round(), receiving()), 'browser_csrf'), [], 'another oracle')
    assert.equal(registered(opened(round(), receiving()), 'browser_sso').length, 1)
  })
})

describe('each cross-site surface needs its own CDP fact', () => {
  const replaying = () => page(false, [{ url: CALLBACK }])

  it('signed-out pages replaying a callback principal_a minted are a login CSRF', () => {
    const state = opened(round({ exchanges: [minting] }), replaying())
    assert.equal(claimOf(state), 'sso_callback')
    const bracketed = windowed(round({ exchanges: [minting] }), replaying())
    assert.equal(claimOf(bracketed), 'sso_callback', 'a window around the replay changes nothing')
  })

  it('the same pages with no minted callback claim no SSO in a window', () => {
    const anonymous = { ...minting, actorPersona: ANONYMOUS_PERSONA }
    for (const exchanges of [[], [anonymous]])
      assert.equal(claimOf(windowed(round({ exchanges }), replaying())), null)
  })

  it('an authenticated probe page is a request, even when the round also minted a callback', () => {
    const state = windowed(round({ exchanges: [minting] }), forging(true))
    opened(state, replaying())
    assert.deepEqual(crossSiteSurfaceOf(state), { kind: 'http_mutation', framedClick: false })
    assert.equal(claimOf(windowed(round(), forging(true, { clicksFrame: true }))), 'framed_click')
  })

  it('a foreign-initiated target socket is a socket; the target page opening its own is none', () => {
    assert.equal(claimOf(windowed(round(), forging(true, { socketFrom: XS }))), 'socket')
    assert.equal(claimOf(windowed(round(), forging(true, { socketFrom: TARGET }))), 'request')
  })

  it('pages that never reached the relying party claim nothing', () => {
    assert.equal(claimOf(round()), null)
    assert.equal(claimOf(opened(round(), page(true, [{ url: `${XS}/` }]))), null)
  })
})

describe('kovo.bind slots', () => {
  it('no kernel request field is a slot, and every role a mode requires still is', () => {
    assert.deepEqual(
      [...SINGLE_SLOTS].filter(s => s.endsWith('ExchangeId')),
      [],
    )
    const modes = ORACLE_SPEC_REGISTRY.flatMap(s => s.modes)
    const aliased = modes.flatMap(m => Object.values(m.roleAliases).flat())
    assert.ok(
      aliased.some(a => a.endsWith('ExchangeId')),
      'the registry still declares them',
    )
    // Only those fields go: every public synonym (`transition` for `probe`) still binds.
    for (const m of modes) {
      const synonyms = Object.values(m.roleAliases).flat()
      for (const name of synonyms.filter(a => !a.endsWith('ExchangeId')))
        assert.ok(modeRoles(m).includes(name), name)
    }
    for (const name of ['transition', 'baselineDenied', 'variedAllowed', 'recheckDenied'])
      assert.ok(SINGLE_SLOTS.has(name), name)
    for (const role of modes.flatMap(m => [...m.requiredRoles, ...m.optionalRoles]))
      assert.ok(
        modes.some(m => modeRoles(m).includes(role)),
        role,
      )
    for (const role of [
      'superiorControl',
      'privilegedControl',
      'twinControl',
      'sourceControlDenied',
    ])
      assert.ok(SINGLE_SLOTS.has(role), role)
  })
})

describe('the phase ledger', () => {
  const at = (exchangeId: string, actorPersona = 'owner') => ({ exchangeId, actorPersona })

  it('a marked request outranks a cross-site window in either order', () => {
    const [exchange, barrier, window] = ANCHORS
    const of = (...as: readonly Marked[]) => probeAnchorOf({ records: as.map(probed) })
    assert.deepEqual(of(), { kind: 'none' })
    assert.deepEqual(of(window!), window)
    assert.deepEqual(of(window!, exchange!), exchange)
    assert.deepEqual(of(barrier!, window!), barrier)
  })

  it('names the one owner plant across repeated setups, never two or another persona', () => {
    const plant = (...planted: readonly ReturnType<typeof at>[]): PhaseRecord => ({
      phase: 'setup',
      planted,
    })
    const control: PhaseRecord = { phase: 'control', exchange: at('c') }
    assert.equal(ownerPlantOf([plant(), plant(at('p')), control]), 'p')
    assert.equal(ownerPlantOf([plant(at('p')), plant(at('q')), control]), null)
    assert.equal(ownerPlantOf([plant(at('p', 'other')), control]), null)
    assert.equal(differentialOf([plant(at('p')), probed(ANCHORS[2]!)]), null)
    assert.equal(differentialOf([plant(at('p')), probed(ANCHORS[0]!)])?.victimSetup, 'p')
  })
})

/** A spine whose phases send the requests their thunk names (`GET /x` / `POST /x`), logged in host order. */
function spineOf() {
  const log: string[] = []
  const spine: PhaseSpine<PhaseRun> = {
    ledger: newRoundPhaseLedger(),
    isStagedProbe: () => false,
    misuse: problem => new Error(problem),
    attribute: (label, run) => {
      const ex = run.recorded.at(-1)
      if (ex === undefined) throw new Error(`${label} sent nothing`)
      return ex
    },
    run: async (label, fn, hooks) => {
      const sent = (fn() as readonly (string | CrossSitePageRecord)[]) ?? []
      const recorded: RecordedProveExchange[] = []
      const crossSitePages: CrossSitePageRecord[] = []
      for (const item of sent) {
        if (typeof item !== 'string') {
          await hooks.beforeCrossSiteClick?.()
          log.push(`${label}: click`)
          crossSitePages.push(item)
          continue
        }
        const [method, path] = item.split(' ')
        if (label === 'probe' && recorded.length === 0) hooks.onProbeHop()
        const ex = {
          ...{ exchangeId: `x${log.length}`, seq: log.length, method, path, actorPersona: 'owner' },
          ...{
            requestHeaders: {},
            requestBody: undefined,
            pathAndQuery: path,
            responseHeaders: {},
            responseBody: '',
          },
        }
        recorded.push(ex as unknown as RecordedProveExchange)
        log.push(`${label}: ${item}`)
      }
      return { value: sent.length, recorded, pageHopIds: new Set<string>(), crossSitePages }
    },
  }
  const probe = (
    fn: ScriptCallback,
    readbacks: PhaseReadbacks,
    control: ControlOutcome = NO_CONTROL,
  ) =>
    runProbePhase(spine, fn, readbacks, control, {
      onBeforeRead: () => void log.push('host: before attributed'),
      onProbeHop: () => void log.push('host: arm'),
      onProbe: async () => void log.push('host: probe attributed'),
    })
  return { log, spine, probe }
}
const READ: ScriptCallback = () => ['GET /state']

describe('the phase runner', () => {
  it('observe brackets the probe on both sides, after repeated setups and the control', async () => {
    const { log, spine, probe } = spineOf()
    await runSetupPhase(
      spine,
      () => ['POST /a'],
      () => false,
    )
    await runSetupPhase(
      spine,
      () => ['POST /b'],
      () => true,
    )
    const observe: PhaseReadbacks = { kind: 'observe', observe: READ }
    const control = await runControlPhase(spine, () => ['POST /denied'], observe, false)
    await probe(() => ['POST /act'], observe, control)
    assert.deepEqual(log, [
      ...['setup: POST /a', 'setup: POST /b', 'control: POST /denied'],
      ...['beforeRead: GET /state', 'host: before attributed'],
      ...['host: arm', 'probe: POST /act', 'host: probe attributed', 'afterRead: GET /state'],
    ])
    assert.deepEqual(differentialOf(spine.ledger.records), {
      ...{ victimSetup: 'x1', control: 'x2', beforeRead: 'x3', probe: 'x6', afterRead: 'x8' },
    })
  })

  it('a lone after keeps B < N < T < R: no host readback separates the denied control from the probe', async () => {
    const { log, spine, probe } = spineOf()
    await runSetupPhase(spine, READ, () => false)
    const after: PhaseReadbacks = { kind: 'split', before: null, after: READ }
    const control = await runControlPhase(spine, () => ['POST /denied'], after, false)
    await probe(() => ['POST /transition'], after, control)
    assert.deepEqual(
      log.filter(l => !l.startsWith('host')),
      [
        'setup: GET /state',
        'control: POST /denied',
        'probe: POST /transition',
        'afterRead: GET /state',
      ],
    )
  })

  it('preparation inside the probe is refused before anything is recorded', async () => {
    const { spine, probe } = spineOf()
    await assert.rejects(
      probe(() => ['GET /prepare', 'POST /act'], { kind: 'none' }),
      (err: Error) => {
        assert.match(err.message, /move preparation into setup/)
        for (const api of ['kovo.setup(', 'user.fetch(', 'kovo.probe('])
          assert.ok(err.message.includes(api), api)
        assert.doesNotMatch(err.message, /\bkovo\.(?!(?:setup|probe)\()/, 'only SDK v2 blocks')
        return true
      },
    )
    assert.deepEqual(spine.ledger.records, [])
  })

  it('a cross-site window reads the owner state once more before its first click only', async () => {
    const { log, spine, probe } = spineOf()
    const [first, second] = [forging(true), forging(true)]
    const observe: PhaseReadbacks = { kind: 'observe', observe: READ }
    const control = await runControlPhase(spine, () => [forging(false)], observe, true)
    log.length = 0
    const out = await probe(() => [first, second], observe, control)
    assert.deepEqual(
      log.filter(l => !l.startsWith('host')),
      [
        ...['beforeRead: GET /state', 'beforeRead: GET /state'],
        ...['probe: click', 'probe: click', 'afterRead: GET /state'],
      ],
    )
    assert.ok(out.kind === 'cross_site' && out.preClickStabilityReadback !== null)
    assert.notEqual(out.preClickStabilityReadback, out.before)
  })

  it('a cross-site arm beside a same-site one is refused', async () => {
    const { spine, probe } = spineOf()
    const none: PhaseReadbacks = { kind: 'none' }
    const same = await runControlPhase(spine, READ, none, false)
    await assert.rejects(
      probe(() => [forging(true)], none, same),
      /but control did not/,
    )
    const crossed = await runControlPhase(spine, () => [forging(false)], none, false)
    await assert.rejects(probe(READ, none, crossed), /but probe did not/)
  })
})

describe('the round param store', () => {
  it('normalizes once, overlays --args and leaves the store untouched on a conflict', () => {
    const store = newRoundParamStore({ leafPath: 'a.b' })
    const write = (raw: unknown) =>
      writeRoundParams(store, normalizeRoundParams(raw, 'kovo.x', 'usage'), 'kovo.x', 'usage')
    write({ leafPath: '/a/b', statePath: 's' })
    assert.deepEqual(effectiveProveArgs(store), { leafPath: ['a', 'b'], statePath: ['s'] })
    assert.throws(() => write({ statePath: 's', leafPath: 'z' }), /conflicts with --args/)
    assert.throws(() => write({ mode: 'm', statePath: 'z' }), /conflicts with the earlier binding/)
    assert.equal(store.params.has('mode'), false)
  })
})
