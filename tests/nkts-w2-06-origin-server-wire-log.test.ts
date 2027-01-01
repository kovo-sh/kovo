/**
 * W2-06 (<5s, no Chromium): a Mode 2 page session never passes a hole off as the whole. `wireLog()` is its only wire
 * accessor, every popup is on `witnesses()` whether or not the host could witness it, and a drain waits for the armed
 * attestor. The real `openCrossSiteOriginPage` runs over a fake browser that stands at the Chromium process edge.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { CrossSiteOriginPageSession } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import {
  openCrossSiteOriginPage,
  type CrossSiteOriginServer,
  type PageWitness,
} from '../src/server/boundary/browser/cross-site-origin-server.ts'
import type { PlaywrightBrowser } from '../src/server/boundary/browser/launch.ts'
import {
  mergeCrossSiteWireLogs,
  type BrowserWitnessGap,
  type CrossSiteWireLog,
} from '../src/server/core/ports/browser-witness.ts'
import {
  completeExchangesOf,
  unseenSinceOf,
  witnessedExchangesOf,
} from '../src/server/verify/coding-prove/cross-site-wire-log.ts'
import { buildCrossSiteMessageDelivery } from '../src/server/verify/coding-prove/prove-browser-exec-message-delivery.ts'
import type { BrowserExecCausalPort } from '../src/server/verify/coding-prove/prove-causal-browser-exec-producer.ts'
import { judgeCrossSiteClickjacking } from '../src/server/verify/coding-prove/prove-cross-site-clickjacking.ts'
import {
  recordCrossSitePage,
  type CrossSitePageRecord,
} from '../src/server/verify/coding-prove/prove-cross-site-round-records.ts'
import { trustedCrossSiteCallbackArtifacts } from '../src/server/verify/coding-prove/prove-cross-site-sso.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { losslessWire, rootWitness, witnessedAs } from './helpers/cross-site-session-fake.ts'
import { realGrant } from './helpers/real-grant.ts'

const CANARY = 'http://kovo-xs-0123456789abcdef.invalid'
const TARGET = 'https://app-a.example'
const PARTNER = 'https://partner.example.test'
const NONCE = 'kovo-nonce-0f1e2d3c4b5a69788796a5b4c3d2e1f0'
const TOKEN = 'pat_Wq7Lm2Xr9Kt4Zb8Nv3'

type Params = Record<string, unknown>
type PopupFault = 'none' | 'attach' | 'attestor' | 'wire'
interface RootFault {
  readonly rootFault?: PopupFault
  readonly onContextClose?: () => void
}

/** One CDP target: answers every command (or refuses it, `refuses`) and replays events to every listener. */
function cdpTarget(targetId: string, refuses: (method: string, params: Params) => boolean) {
  const listeners = new Map<string, ((p: unknown) => void)[]>()
  let rawBinding = ''
  let held: Promise<void> = Promise.resolve()
  const frame = { id: targetId, loaderId: 'L1', url: `${CANARY}/`, securityOrigin: CANARY }
  return {
    emit: (method: string, params: Params) => {
      for (const listener of listeners.get(method) ?? []) listener(params)
    },
    on: (event: string, listener: (p: unknown) => void) =>
      void listeners.set(event, [...(listeners.get(event) ?? []), listener]),
    send: async (method: string, params: Params = {}): Promise<Params> => {
      if (refuses(method, params)) throw new Error(`refused ${method}`)
      if (method === 'Target.getTargetInfo')
        return { targetInfo: { targetId, browserContextId: 'B' } }
      if (method === 'Runtime.addBinding' && params['executionContextName'] === undefined)
        rawBinding = String(params['name'])
      if (method !== 'Page.getFrameTree') return {}
      await held
      return { frameTree: { frame } }
    },
    rawBinding: () => rawBinding,
    /** Leave every later frame-tree read unanswered until the returned release runs. */
    holdFrameTree: () => {
      const gate = Promise.withResolvers<void>()
      held = gate.promise
      return gate.resolve
    },
  }
}
type CdpTarget = ReturnType<typeof cdpTarget>

/** Whether `fault` refuses this command of a popup. The attestor's binding is the only one in no named world. */
const refusedBy =
  (fault: PopupFault) =>
  (method: string, params: Params): boolean =>
    (fault === 'attestor' &&
      method === 'Runtime.addBinding' &&
      params['executionContextName'] === undefined) ||
    (fault === 'wire' && method === 'Network.enable')

/** A page session over a fake browser; `popup(fault)` has Chromium create one popup. */
async function openPage(
  t: TestContext,
  { rootFault = 'none', onContextClose = () => undefined }: RootFault = {},
) {
  const root = cdpTarget('root', refusedBy(rootFault))
  const popups = new Map<string, { readonly fault: PopupFault; readonly cdp: CdpTarget }>()
  const browserCdp = cdpTarget('browser', () => false)
  const browserSession = {
    on: browserCdp.on,
    detach: async () => undefined,
    send: async (method: string, params: Params = {}) => {
      const popup = popups.get(String(params['targetId'] ?? params['sessionId']))
      if (popup === undefined) return {}
      if (method === 'Target.attachToTarget') {
        if (popup.fault === 'attach') throw new Error('refused attach')
        return { sessionId: params['targetId'] }
      }
      const { sessionId } = params
      const { id, method: inner, params: args } = JSON.parse(String(params['message']))
      const answer = (body: Params) =>
        browserCdp.emit('Target.receivedMessageFromTarget', {
          sessionId,
          message: JSON.stringify({ id, ...body }),
        })
      void popup.cdp.send(inner, args).then(
        result => answer({ result }),
        (err: unknown) => answer({ error: { message: String(err) } }),
      )
      return {}
    },
  }
  const page = {
    on: () => undefined,
    url: () => `${CANARY}/`,
    isClosed: () => false,
    evaluate: async () => undefined,
    close: async () => undefined,
  }
  const context = {
    on: () => undefined,
    addCookies: async () => undefined,
    grantPermissions: async () => undefined,
    newPage: async () => page,
    newCDPSession: async () => root,
    browser: () => ({ newBrowserCDPSession: async () => browserSession }),
    close: async () => onContextClose(),
  }
  const { signal } = new AbortController()
  const session = await openCrossSiteOriginPage({
    browser: { newContext: async () => context } as unknown as PlaywrightBrowser,
    server: {
      origin: CANARY,
      proxy: { proxyConfig: { server: 'http://127.0.0.1:1' }, lookupWsHandshake: () => null },
    } as unknown as CrossSiteOriginServer,
    grant: realGrant(t, { environment: 'public', origins: [CANARY] }).grant,
    ...{ persona: null, seeds: [], sessionCookies: [], sessionKey: Buffer.alloc(32, 1) },
    ...{ originSignal: signal, pageSignal: signal },
    forbidRouting: () => undefined,
    onClose: () => undefined,
    registeredSecrets: () => [],
    arming: { kind: 'armed', nonce: NONCE, expectedOrigin: CANARY },
  })
  const popup = (fault: PopupFault) => {
    const targetId = `popup-${popups.size}`
    const cdp = cdpTarget(targetId, refusedBy(fault))
    popups.set(targetId, { fault, cdp })
    browserCdp.emit('Target.targetCreated', {
      targetInfo: { targetId, type: 'page', browserContextId: 'B' },
    })
    /** The popup's own CDP event, as Chromium relays it over the host's child session. */
    const emit = (method: string, params: Params) =>
      browserCdp.emit('Target.receivedMessageFromTarget', {
        sessionId: targetId,
        message: JSON.stringify({ method, params }),
      })
    return { targetId, emit }
  }
  return { session, root, popup }
}

const shapeOf = (w: PageWitness) => [w.kind, w.target]
const unwitnessed: PageWitness = { kind: 'unwitnessed', target: 'popup', detail: 'refused' }

/** The page record and the armed round a delivery is built from; its one page attested an execution. */
function deliveryOver(session: Partial<CrossSiteOriginPageSession>) {
  const callback = {
    ...{ frameUrl: `${TARGET}/embed`, runtimeOrigin: TARGET, attestedAt: 1 },
    ...{ channel: 'isolated_binding', frameId: 'F-1', target: 'page' },
  }
  const attestor = {
    nonce: NONCE,
    settle: async () => ({ kind: 'settled', callbacks: [callback], armedNonceRefused: 0 }),
    snapshot: () => ({
      ...{ callbackCount: 1, rejectedAttempts: 0, binding: { kind: 'attached' } },
      priorNonceCalls: { settled: 0, unsettled: 0 },
    }),
  }
  const state = {
    browserExecNonces: [{ nonce: NONCE }],
    signal: new AbortController().signal,
    deferred: [],
  } as unknown as RoundState
  recordCrossSitePage(state, {
    ...{ origin: CANARY, targetOrigin: TARGET },
    session: {
      browserContextId: 'ctx-1',
      attestation: { kind: 'armed', attestor },
      drain: async () => ({ kind: 'settled' }),
      ...session,
    },
  } as unknown as CrossSitePageRecord)
  return buildCrossSiteMessageDelivery(state, {
    ledgerOf: () => [],
  } as unknown as BrowserExecCausalPort)
}

const message = (origin: string, frameUrl: string, isTrusted = true) => ({
  ...{ isTrusted, origin, frameUrl, dataType: 'string', receivedAt: 5 },
  data: { kind: 'text', text: TOKEN },
  target: 'page',
  receiver: { frameId: 'P', securityOrigin: CANARY, selfOrigin: CANARY, windowName: '' },
})
const silentWitness = {
  omitted: () => 0,
  messageLog: () => ({ kind: 'complete', messages: [] as unknown[] }),
}
const witnessOf = (msg: unknown) => ({
  ...silentWitness,
  messageLog: () => ({ kind: 'complete', messages: [msg] }),
})

describe('openCrossSiteOriginPage: every popup is on the record', () => {
  test('a witnessed popup joins the root page, the log stays whole, and no bare accessor is left', async t => {
    const { session, popup } = await openPage(t)
    popup('none')
    assert.deepEqual(await session.drain(), { kind: 'settled' })
    assert.deepEqual(session.witnesses().map(shapeOf), [
      ['witnessed', 'page'],
      ['witnessed', 'popup'],
    ])
    assert.equal(session.wireLog().kind, 'lossless')
    for (const gone of ['exchanges', 'popupWitnesses']) assert.equal(gone in session, false)
    await session.close()
  })

  for (const [fault, log] of [
    ['attach', 'incomplete'],
    ['wire', 'incomplete'],
    // Its wire was recorded whole; only the executions and messages are unknown.
    ['attestor', 'lossless'],
  ] as const)
    test(`a popup whose ${fault} step fails is unwitnessed, never dropped (log ${log})`, async t => {
      const { session, popup } = await openPage(t)
      popup(fault)
      await session.drain()
      const [, second, ...rest] = session.witnesses()
      assert.ok(second?.kind === 'unwitnessed' && second.detail.includes('refused'))
      assert.equal(rest.length, 0)
      assert.equal(session.wireLog().kind, log)
      await session.close()
    })

  test('a root page whose wire cannot be recorded never opens: no empty log stands in for a silent page', async t => {
    let closed = 0
    const opening = openPage(t, { rootFault: 'wire', onContextClose: () => void (closed += 1) })
    await assert.rejects(opening, /refused Network\.enable/)
    assert.equal(closed, 1, 'its context is closed')
  })

  test('a callback posted into a witnessed popup reaches SSO 3A through the real session', async t => {
    const { session, popup } = await openPage(t)
    const { targetId, emit } = popup('none')
    await session.drain()
    emit('Runtime.executionContextCreated', {
      context: {
        ...{ id: 7, name: 'kovo-cross-site-witness', origin: CANARY },
        auxData: { frameId: targetId },
      },
    })
    const { origin, frameUrl, dataType, data } = message(TARGET, `${CANARY}/cb`)
    emit('Runtime.bindingCalled', {
      ...{ name: '__kovoCrossSitePostMessage', executionContextId: 7 },
      payload: JSON.stringify({
        ...{ isTrusted: true, origin, frameUrl, dataType, data },
        ...{ selfOrigin: CANARY, windowName: '' },
      }),
    })
    const ref = { origin: CANARY, targetOrigin: TARGET, session }
    assert.deepEqual([...trustedCrossSiteCallbackArtifacts([ref])], [TOKEN])
    await session.close()
  })

  test('drain waits for the attestor to judge a call that arrived, and names it when the signal ends first', async t => {
    const { session, root } = await openPage(t)
    root.emit('Runtime.executionContextCreated', {
      context: { id: 3, auxData: { frameId: 'root', isDefault: true } },
    })
    const release = root.holdFrameTree()
    root.emit('Runtime.bindingCalled', {
      ...{ name: root.rawBinding(), executionContextId: 3 },
      payload: JSON.stringify([0, [NONCE, 'binding:attested']]),
    })
    assert.deepEqual(await session.drain(AbortSignal.timeout(20)), {
      kind: 'deadline',
      pending: ['attestation'],
    })
    release()
    assert.deepEqual(await session.drain(), { kind: 'settled' })
    await session.close()
  })
})

describe('readings of a wire log', () => {
  const [a, b] = [{ id: 'a' }, { id: 'b' }]
  const whole = losslessWire([a, b])()
  const overflow: CrossSiteWireLog = { ...whole, kind: 'overflow', omitted: 2, since: 50 }
  const incomplete = (...gaps: [BrowserWitnessGap, ...BrowserWitnessGap[]]): CrossSiteWireLog => ({
    ...whole,
    kind: 'incomplete',
    gaps,
  })
  const popupGap = { kind: 'attach_failed', target: 'popup', detail: 'x' } as const
  const frameGap = { kind: 'attach_failed', target: 'oopif', detail: 'x', since: 40 } as const

  test('only a lossless log is complete; what was witnessed is kept on every arm', () => {
    assert.equal(completeExchangesOf(whole), whole.exchanges)
    for (const log of [overflow, incomplete(popupGap), incomplete(frameGap)]) {
      assert.equal(completeExchangesOf(log), null, log.kind)
      assert.equal(witnessedExchangesOf(log), whole.exchanges, log.kind)
    }
  })

  test('the first unseen request is dated by the earliest hole', () => {
    assert.equal(unseenSinceOf(whole), Infinity)
    assert.equal(unseenSinceOf(overflow), 50)
    assert.equal(unseenSinceOf(incomplete(frameGap)), 40)
    assert.equal(unseenSinceOf(incomplete(frameGap, popupGap)), -Infinity)
    assert.equal(unseenSinceOf(mergeCrossSiteWireLogs([overflow, incomplete(frameGap)])), 40)
  })
})

describe('SSO 3A callbacks delivered in a popup', () => {
  const artifacts = (...popups: PageWitness[]) => [
    ...trustedCrossSiteCallbackArtifacts([
      {
        ...{ origin: CANARY, targetOrigin: TARGET },
        session: {
          wireLog: losslessWire([]),
          witnesses: () => [...rootWitness(silentWitness)(), ...popups],
        } as unknown as CrossSiteOriginPageSession,
      },
    ]),
  ]
  const popup = (msg: unknown) => witnessedAs('popup', witnessOf(msg))

  test('a relying-party message into a cross-site popup is a callback, beside an unwitnessed one too', () => {
    const received = popup(message(TARGET, `${CANARY}/cb`))
    assert.deepEqual(artifacts(received), [TOKEN])
    assert.deepEqual(artifacts(unwitnessed, received), [TOKEN])
  })

  test('no other popup traffic is (0 FP)', () => {
    for (const [why, msg] of [
      ['self-sent', message(CANARY, `${CANARY}/cb`)],
      ['forged', message(TARGET, `${CANARY}/cb`, false)],
      ['another sender', message(PARTNER, `${CANARY}/cb`)],
      ['the relying party posting to a partner frame of its own window', message(TARGET, PARTNER)],
    ] as const)
      assert.deepEqual(artifacts(popup(msg)), [], why)
    assert.deepEqual(artifacts(unwitnessed), [])
  })
})

describe('message delivery over a context with a hole', () => {
  const whole = { wireLog: losslessWire([]), witnesses: rootWitness(silentWitness) }
  const LOSSY = 'browser_exec_message_ledger_lossy'
  const reasonOf = async (session: Partial<CrossSiteOriginPageSession>) => {
    const built = await deliveryOver({ ...whole, ...session })
    return built.kind === 'unarmed' ? built.reason : built.kind
  }

  test('a whole context passes the ledger gate (it stops later, at its missing message)', async () => {
    assert.equal(await reasonOf({}), 'browser_exec_message_unwitnessed')
  })

  test('an overflowed or incomplete log, or an unwitnessed popup, is lossy', async () => {
    const gap = { kind: 'attach_failed', target: 'popup', detail: 'x' } as const
    for (const hole of [
      { wireLog: () => ({ kind: 'overflow', exchanges: [], omitted: 1, since: 9 }) as const },
      { wireLog: () => ({ kind: 'incomplete', exchanges: [], gaps: [gap] }) as const },
      { witnesses: () => [...rootWitness(silentWitness)(), unwitnessed] },
    ])
      assert.equal(await reasonOf(hole), LOSSY)
  })
})

describe('clickjacking over a log with a hole', () => {
  const CLICK_AT = 100
  const framedUrlOver = (hole: (log: CrossSiteWireLog) => CrossSiteWireLog) => {
    const load = {
      redirectFollowUp: false,
      exchange: {
        ...{ sealed: true, loadFailed: false, frameId: 'F', resourceType: 'document' },
        ...{ method: 'GET', url: `${TARGET}/settings`, status: 200 },
        requestHeaders: { kind: 'lossless', lines: [] },
        responseHeaders: { kind: 'lossless', lines: [] },
        hostSpan: { sent: 10, done: 20 },
      },
    }
    const click = {
      ...{ embedderUrl: null, clickAction: () => null, hostSpan: { sent: CLICK_AT, done: 101 } },
      hitTest: {
        kind: 'hit',
        top: { hitNodeId: 1, iframeOwnerNodeId: 1, contentFrameId: 'F' },
        child: { frameId: 'F', hitNodeId: 2, controlNodeId: 2 },
        controlRendering: { kind: 'computed', opacity: 1 },
      },
    }
    const survival = { preClickAttachedFrameId: 'F', postClickAttachedFrameId: 'F' }
    const session = {
      ...{ browserContextId: 'c', authenticated: true, dispatchedInputs: () => 1 },
      wireLog: () => hole(losslessWire([load])()),
      witness: {
        dispatchedClicks: () => [click],
        dialogEventsCount: () => 0,
        frameSurvival: () => ({ ...survival, embedderTopLevelNavigations: 0 }),
      },
    } as unknown as CrossSiteOriginPageSession
    const readback = { lossless: true, stateDigest: 's', hostSpan: { sent: 1, done: 2 } }
    const record = {
      ...{ targetOrigin: TARGET, embedderOrigin: CANARY, twin: null },
      preClickStabilityReadback: readback,
      victim: { session, actions: () => [], beforeReadback: readback, afterReadback: readback },
    }
    return judgeCrossSiteClickjacking(record, evaluate => evaluate()).framedUrl
  }
  const overflowedAt =
    (since: number) =>
    ({ exchanges }: CrossSiteWireLog): CrossSiteWireLog => ({
      ...{ kind: 'overflow', exchanges, omitted: 1, since },
    })

  test('the framed document is named only when no unseen request can precede the click', () => {
    const framed = `${TARGET}/settings`
    assert.equal(
      framedUrlOver(log => log),
      framed,
    )
    assert.equal(framedUrlOver(overflowedAt(CLICK_AT + 1)), framed)
    assert.equal(framedUrlOver(overflowedAt(CLICK_AT)), null)
    const gap = { kind: 'attach_failed', target: 'popup', detail: 'x' } as const
    const popupHole = ({ exchanges }: CrossSiteWireLog): CrossSiteWireLog => ({
      ...{ kind: 'incomplete', exchanges, gaps: [gap] },
    })
    assert.equal(framedUrlOver(popupHole), null)
  })
})
