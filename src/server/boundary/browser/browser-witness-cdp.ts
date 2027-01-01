/**
 * The host's DevTools custody of browser pages (`layer: boundary`). {@link hostCdpSessionOf} holds the ONE session of a
 * page, which every reader of that page shares: a Mode 1 page's readers subscribe to it directly.
 *
 * {@link attachCdpWitnessBus} is the witness bus of one Mode 2 page over that session, with every
 * out-of-process iframe (OOPIF) auto-attached under it, and one ledger of what Chromium itself put on the wire.
 *
 * - Targets: `Target.setAutoAttach` with `waitForDebuggerOnStart`, so an OOPIF is instrumented BEFORE it runs, then
 *   resumed. Child sessions are routed over the page's own session (`flatten: false`, `Target.sendMessageToTarget`):
 *   Playwright's connection drops traffic for flat child sessions it did not create, so a flat waiting target could
 *   never be resumed. A frame nested in an OOPIF on yet another site is not attached.
 * - Hops: every target's events reduce into one ledger (`browser-witness-wire-ledger.ts`).
 * - Drain: waits for every started load and unanswered or unfinished chain in every frame, never on a timer; the
 *   caller's signal bounds it, and the answer ({@link WitnessDrain}) says which of the two ended the wait.
 */
import {
  mergeCrossSiteWireLogs,
  type BrowserWitnessGap,
  type CrossSiteWireLog,
} from '../../core/ports/browser-witness.ts'
import {
  CdpWireLedger,
  cdpObj,
  cdpStr,
  crossSiteHostNow,
  type CdpJson,
  type CdpSend,
  type CdpTargetRun,
  type CdpWitnessSession,
  type CdpWitnessedHop,
  type WirePending,
} from './browser-witness-wire-ledger.ts'
import { CdpChildChannel } from './cdp-child-channel.ts'

const WITNESSED_EVENTS = [
  'Network.requestWillBeSent',
  'Network.requestWillBeSentExtraInfo',
  'Network.responseReceived',
  'Network.responseReceivedExtraInfo',
  'Network.loadingFinished',
  'Network.loadingFailed',
  'Network.webSocketCreated',
  'Network.webSocketWillSendHandshakeRequest',
  'Network.webSocketHandshakeResponseReceived',
  'Network.webSocketFrameSent',
  'Network.webSocketFrameReceived',
  'Network.webSocketFrameError',
  'Network.webSocketClosed',
  'Page.javascriptDialogOpening',
  'Page.frameAttached',
  'Page.frameDetached',
  'Page.frameNavigated',
  'Page.frameStartedLoading',
  'Page.frameStoppedLoading',
  'Runtime.executionContextCreated',
  'Runtime.bindingCalled',
] as const

/** A reader of every target's events. */
export interface CdpWitnessConsumer {
  /** Runs on the page at join, and on every OOPIF before that frame's first script. */
  instrument(session: CdpWitnessSession): Promise<void>
  /** `mainDocument`: the page's main document when the event arrived. */
  onEvent(
    session: CdpWitnessSession,
    method: string,
    params: CdpJson,
    mainDocument: CdpMainDocument,
  ): void
  onDetached(session: CdpWitnessSession): void
}

/**
 * One document committed in the page's main frame. `origin` is `''` until the attach's frame tree names it, and stays so
 * when the document was replaced first (unknown, never guessed): read it late, not when an event arrives.
 */
export interface CdpMainDocument {
  readonly origin: string
}

/**
 * What a drain cut by its signal was still waiting for: an OOPIF's instrumentation, a started load or issued request,
 * a WebSocket handshake, the renderer's word that an answered body ended, a binding call still being judged, or the end
 * of an XHR that was already answered and recorded (`stream`: a streaming transport may never end it).
 */
export type WitnessDrainPending = WirePending | 'attach' | 'websocket' | 'body' | 'attestation'

/** How a drain ended. After `deadline` the record may still grow: what it lacks proves nothing. */
export type WitnessDrain =
  | { readonly kind: 'settled' }
  | {
      readonly kind: 'deadline'
      readonly pending: readonly [WitnessDrainPending, ...WitnessDrainPending[]]
    }

/** The drain outcome of what is still `pending` (nothing: `settled`). */
export function witnessDrainOf(pending: readonly WitnessDrainPending[]): WitnessDrain {
  const [first, ...rest] = new Set(pending)
  return first === undefined ? { kind: 'settled' } : { kind: 'deadline', pending: [first, ...rest] }
}

/** Several drains as one: settled only when every one of them settled. */
export const mergeWitnessDrains = (drains: readonly WitnessDrain[]): WitnessDrain =>
  witnessDrainOf(drains.flatMap(d => (d.kind === 'deadline' ? d.pending : [])))

export interface CdpWitnessBus {
  readonly page: CdpWitnessSession
  /** Every OOPIF attached now. */
  children(): readonly CdpWitnessSession[]
  /** Instrument the page and every attached OOPIF for `consumer`, then feed it every later event. */
  join(consumer: CdpWitnessConsumer): Promise<void>
  /** Every witnessed hop in issue order, sealed iff complete and lossless. */
  hops(): readonly CdpWitnessedHop[]
  wireLog(): CrossSiteWireLog
  /** Requests past the ledger's retention ceiling (counted, never kept). */
  omitted(): number
  /** Every OOPIF attached so far finished its instrumentation and was resumed. */
  attachesSettled(signal: AbortSignal): Promise<WitnessDrain>
  /** Every started load and issued request settled in every frame, and `socketsSettled()` holds; `signal` bounds it. */
  drain(signal: AbortSignal, socketsSettled: () => boolean): Promise<WitnessDrain>
  /**
   * Every body whose load has already ended in a renderer is read, or known to be unreadable: call it around a script's
   * navigation, which discards them. A load still open (a stream) is never waited for; only `signal` bounds the wait.
   */
  settleBodies(signal: AbortSignal): Promise<void>
}

/** The host-held CDP session of a page; page scripts (any world) can never reach or answer it. */
export interface HostCdpSession {
  send(method: string, params?: Readonly<Record<string, unknown>>): Promise<unknown>
  on(event: string, listener: (params: unknown) => void): void
}

/** The open (or opening) session of each page; dropped with the page. */
const pageSessions = new WeakMap<object, Promise<HostCdpSession | null>>()

async function openHostCdpSession(context: unknown, page: object): Promise<HostCdpSession | null> {
  const { newCDPSession } = cdpObj(context)
  if (typeof newCDPSession !== 'function') return null
  const session: unknown = await Reflect.apply(newCDPSession, context, [page])
  const { send, on } = cdpObj(session)
  if (typeof send !== 'function' || typeof on !== 'function') return null
  return {
    send: async (method, params) =>
      Reflect.apply(send, session, params === undefined ? [method] : [method, params]),
    on: (event, listener) => void Reflect.apply(on, session, [event, listener]),
  }
}

/**
 * The page's one host CDP session, opened by its first reader. `null`: its context exposes no CDP channel; a failed open
 * rejects. Only an open session is kept, so a later reader may still open one.
 */
export function hostCdpSessionOf(context: unknown, page: object): Promise<HostCdpSession | null> {
  const held = pageSessions.get(page)
  if (held !== undefined) return held
  const opening = openHostCdpSession(context, page)
  pageSessions.set(page, opening)
  const forget = (): void => void pageSessions.delete(page)
  opening.then(session => session ?? forget(), forget)
  return opening
}

/** The page's one host CDP session; a page that exposes none can carry no witness. */
export async function requiredHostCdpSession(
  context: unknown,
  page: object,
): Promise<HostCdpSession> {
  const session = await hostCdpSessionOf(context, page)
  if (session === null) throw new Error('cross_site_page_exposes_no_cdp_session')
  return session
}

interface MutableSession extends CdpWitnessSession {
  frameId: string | null
  run: CdpTargetRun
}

interface ChildSession {
  readonly session: MutableSession
  readonly channel: CdpChildChannel
  readonly joined: Set<CdpWitnessConsumer>
}

const errorOf = (err: unknown): Error => (err instanceof Error ? err : new Error(String(err)))

/**
 * Open the witness bus of the page behind `cdp` (call before the page navigates; a popup's as soon as Chromium created
 * it). A popup never waits for the host, so a reader that must miss none of its events is one of `first`: its
 * instrumentation leaves with the bus's own first commands, before any answer, and it hears every event from
 * `Network.enable` on, where a later {@link CdpWitnessBus.join} hears only what follows the whole attach.
 */
export async function attachCdpWitnessBus(
  cdp: HostCdpSession,
  browserContextId: string,
  hmac: (value: string) => string,
  first: readonly CdpWitnessConsumer[],
): Promise<CdpWitnessBus> {
  const children = new Map<string, ChildSession>()
  const seeded = { origin: '' }
  let mainDocument: CdpMainDocument = seeded
  const consumers: CdpWitnessConsumer[] = [...first]
  const attaches = new Set<Promise<void>>()
  const waiters = new Set<() => void>()
  const gaps: BrowserWitnessGap[] = []
  let preexisting = true
  const wake = (): void => {
    for (const w of [...waiters]) w()
  }
  const ledger = new CdpWireLedger(browserContextId, hmac, wake)
  const send: CdpSend = async (method, params) => cdpObj(await cdp.send(method, params))
  const on = (event: string, listener: (params: CdpJson) => void): void =>
    cdp.on(event, payload => listener(cdpObj(payload)))
  const root: MutableSession = {
    target: 'page',
    key: 'page',
    targetId: 'page',
    url: '',
    frameId: null,
    run: 'running',
    send,
    on,
  }
  const dispatch = (session: CdpWitnessSession, method: string, params: CdpJson): void => {
    ledger.onEvent(session, method, params)
    if (session === root && method === 'Page.frameNavigated') {
      const frame = cdpObj(params.frame)
      if (cdpStr(frame.parentId) === null)
        mainDocument = { origin: ledger.originOf(cdpStr(frame.id)) }
    }
    for (const consumer of consumers) consumer.onEvent(session, method, params, mainDocument)
    wake()
  }
  /** Network + Page events on, and the target's own frame tree read; resolves to its document's URL. */
  const enable = async (session: MutableSession): Promise<string> => {
    // Page events first, in one flight: no navigation may go unseen between a witnessed request or socket and the tree.
    await Promise.all([session.send('Page.enable'), session.send('Network.enable')])
    const tree = cdpObj((await session.send('Page.getFrameTree')).frameTree)
    session.frameId = ledger.seed(tree)
    return cdpStr(cdpObj(tree.frame).url) ?? ''
  }
  const instrumentOnce = async (
    child: ChildSession,
    consumer: CdpWitnessConsumer,
  ): Promise<void> => {
    if (child.joined.has(consumer)) return
    child.joined.add(consumer)
    await consumer.instrument(child.session)
  }
  const unwitnessed = (targetId: string, since: number, detail: string): void => {
    gaps.push({ kind: 'attach_failed', target: 'oopif', detail, since })
    process.emitWarning(`cross-site witness OOPIF ${targetId}: ${detail}`, {
      code: 'KOVO_CROSS_SITE_OOPIF_WITNESS_GAP',
    })
  }

  for (const event of WITNESSED_EVENTS) on(event, params => dispatch(root, event, params))
  on('Target.receivedMessageFromTarget', params => {
    const child = children.get(cdpStr(params.sessionId) ?? '')
    if (child === undefined) return
    child.channel.receive(params.message, (method, event) => dispatch(child.session, method, event))
  })
  on('Target.detachedFromTarget', params => {
    const sessionId = cdpStr(params.sessionId) ?? ''
    const child = children.get(sessionId)
    if (child === undefined) return
    children.delete(sessionId)
    if (child.session.run === 'paused') child.session.run = 'never_ran'
    ledger.detached(child.session)
    for (const consumer of consumers) consumer.onDetached(child.session)
    child.channel.detached('cross_site_oopif_detached')
    wake()
  })
  on('Target.attachedToTarget', params => {
    const sessionId = cdpStr(params.sessionId)
    const info = cdpObj(params.targetInfo)
    const targetId = cdpStr(info.targetId)
    if (sessionId === null || targetId === null) return
    // The browser process reports a target and a document navigation in order, so a frame reported after a navigation
    // was issued sent nothing unseen before it (until then its requests are the parent session's, and witnessed). One
    // older than the bus (a late-reported popup's) may have sent any time before.
    const attachedAt = preexisting ? Number.NEGATIVE_INFINITY : crossSiteHostNow()
    const channel = new CdpChildChannel(message =>
      send('Target.sendMessageToTarget', { sessionId, message }),
    )
    const running = params.waitingForDebugger === false
    const session: MutableSession = {
      target: 'oopif',
      key: `oopif:${sessionId}`,
      targetId,
      url: cdpStr(info.url) ?? '',
      frameId: null,
      run: running ? 'running' : 'paused',
      send: channel.send,
      on: channel.on,
    }
    const child: ChildSession = { session, channel, joined: new Set() }
    children.set(sessionId, child)
    const late = running && !preexisting
    const instrumented = async (): Promise<void> => {
      const url = await enable(session)
      if (running && session.frameId !== null) ledger.loadUnobserved(session.frameId)
      // Chromium started the frame on its own (a sandboxed `srcdoc`), so its first requests went unseen; the error page
      // of a refused document sends none. A frame older than the bus is a late-reported popup's, whose own first
      // requests are just as unseen.
      if (late && !url.startsWith('chrome-error:'))
        unwitnessed(targetId, attachedAt, 'the frame ran before it could be instrumented')
      for (const consumer of consumers) await instrumentOnce(child, consumer)
    }
    // A failed instrumentation still resumes (recorded, never hung); a frame that detached first never ran unseen.
    const task: Promise<void> = instrumented()
      .catch((err: unknown) => {
        if (children.has(sessionId)) unwitnessed(targetId, attachedAt, errorOf(err).message)
      })
      .then(() => {
        if (session.run === 'paused') session.run = 'running'
        return session.send('Runtime.runIfWaitingForDebugger')
      })
      .then(
        () => undefined,
        (err: unknown) => {
          if (children.has(sessionId)) unwitnessed(targetId, attachedAt, errorOf(err).message)
        },
      )
      .finally(() => {
        attaches.delete(task)
        wake()
      })
    attaches.add(task)
  })
  const enabled = enable(root).then(() => {
    // The tree names the document committed now: one replaced before the answer stays unknown.
    if (mainDocument === seeded) seeded.origin = ledger.originOf(root.frameId)
  })
  await Promise.all([enabled, ...first.map(consumer => consumer.instrument(root))])
  await send('Target.setAutoAttach', {
    autoAttach: true,
    waitForDebuggerOnStart: true,
    flatten: false,
    filter: [{ type: 'iframe', exclude: false }],
  })
  preexisting = false

  const waitUntil = (
    signal: AbortSignal,
    pending: () => readonly WitnessDrainPending[],
  ): Promise<WitnessDrain> =>
    new Promise(resolve => {
      const check = (): void => {
        const outcome = witnessDrainOf(pending())
        if (!signal.aborted && outcome.kind === 'deadline') return
        waiters.delete(check)
        signal.removeEventListener('abort', check)
        resolve(outcome)
      }
      waiters.add(check)
      signal.addEventListener('abort', check, { once: true })
      check()
    })
  const attaching = (): readonly WitnessDrainPending[] => (attaches.size > 0 ? ['attach'] : [])
  return {
    page: root,
    children: () => [...children.values()].map(c => c.session),
    join: async consumer => {
      consumers.push(consumer)
      await consumer.instrument(root)
      await Promise.all([...children.values()].map(c => instrumentOnce(c, consumer)))
    },
    hops: () => ledger.hops(),
    wireLog: () => {
      const exchanges = ledger.hops().map(({ requestId, exchange, redirectFollowUp }) => ({
        requestId,
        exchange,
        redirectFollowUp,
      }))
      const overflow = ledger.overflow()
      const [first, ...rest] = gaps
      const seen: CrossSiteWireLog =
        overflow === null
          ? { kind: 'lossless', exchanges }
          : { kind: 'overflow', exchanges, ...overflow }
      if (first === undefined) return seen
      return mergeCrossSiteWireLogs([
        seen,
        { kind: 'incomplete', exchanges: [], gaps: [first, ...rest] },
      ])
    },
    omitted: () => ledger.omitted(),
    attachesSettled: signal => waitUntil(signal, attaching),
    settleBodies: async signal => {
      const open = ledger.hasOpenChains()
      if (signal.aborted || (!open && !ledger.readingBodies())) return
      // One round trip through each renderer: an end it already reported arrives, and starts its read, before the answer.
      let answered = !open
      if (open) {
        const sessions = [root, ...[...children.values()].map(c => c.session)]
        void Promise.allSettled(
          sessions.map(s => s.send('Runtime.evaluate', { expression: '0' })),
        ).then(() => {
          answered = true
          wake()
        })
      }
      await waitUntil(signal, () => (answered && !ledger.readingBodies() ? [] : ['body']))
    },
    drain: async (signal, socketsSettled) => {
      const pending = (): readonly WitnessDrainPending[] => [
        ...attaching(),
        ...ledger.pending(),
        ...(socketsSettled() ? [] : (['websocket'] as const)),
      ]
      const wire = await waitUntil(signal, pending)
      if (wire.kind === 'deadline' || !ledger.bodiesOpen()) return wire
      if (signal.aborted) return witnessDrainOf(['body'])
      // One round trip through each renderer: a body the page was reading reports its end before the answer.
      let answered = false
      const sessions = [root, ...[...children.values()].map(c => c.session)]
      void Promise.allSettled(
        sessions.map(s => s.send('Runtime.evaluate', { expression: '0' })),
      ).then(() => {
        answered = true
        wake()
      })
      return waitUntil(signal, () => [...pending(), ...(answered ? [] : (['body'] as const))])
    },
  }
}
