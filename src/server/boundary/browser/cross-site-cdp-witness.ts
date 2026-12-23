/**
 * Mode 2 cross-site CDP witness (`layer: boundary`): host-side Chrome DevTools Protocol facts about what Chromium itself
 * did in a cross-site session, never what a page script claims.
 *
 * - OOPIF custody: the page target auto-attaches every out-of-process iframe (`Target.setAutoAttach` with
 *   `waitForDebuggerOnStart` and an `iframe` filter), instruments it BEFORE it runs, then resumes it. The child sessions
 *   are routed over the witness's own CDP session (`flatten: false`, `Target.sendMessageToTarget`): Playwright's
 *   connection drops traffic for flat child sessions it did not create, so a flat waiting target could never be resumed.
 * - Wire facts: `Network.requestWillBeSentExtraInfo` / `Network.responseReceivedExtraInfo` on the page and every OOPIF:
 *   the cookie NAMES Chromium attached or blocked (with its own blocked reasons) and the response status. Cookie values
 *   and header values never leave this module.
 * - Two-stage OOPIF hit-test: `DOM.getNodeForLocation` on the page must land on the iframe element owning a witnessed
 *   OOPIF (`controlComputed`), and the same viewport point translated into that iframe's content box must land on an
 *   element of the cross-site document (`iframeComputed`); the hit control's effective rendered opacity is read through
 *   CDP `DOM` + `CSS.getComputedStyleForNode` (never page JS).
 * - Trusted framed click: `dispatchClick` sends `Input.dispatchMouseEvent` from the host (span `done` stamped right
 *   before `mouseReleased` leaves), and an isolated-world capture `click` listener reports the activation the receiving
 *   frame saw (`isTrusted` + `navigator.userActivation.isActive`); plus `Page.javascriptDialogOpening` and
 *   `Page.frameDetached` / top-level `Page.frameNavigated` frame-survival facts.
 * - `postMessage` witness: a listener in an isolated world (unreachable by page scripts) reports every `message` event
 *   through a world-scoped CDP binding with Chromium's own `e.isTrusted`; a script-dispatched event is `isTrusted: false`.
 */
import type { PlaywrightBrowserContext, PlaywrightLivePage } from './launch.ts'
import type { HostCdpSession } from './scoped-browser-attestor.ts'
import type { HostExecutionAttestor } from './scoped-browser-types.ts'

// kovo-cap: physical:CROSS_SITE_CDP_WITNESS_RECORDS — per-session CDP request / OOPIF / postMessage records (surplus counted).
export const CROSS_SITE_CDP_MAX_RECORDS = 512
// kovo-cap: physical:CROSS_SITE_POST_MESSAGE_BYTES — per-message payload retained from the isolated-world listener (over-ceiling = null).
export const CROSS_SITE_POST_MESSAGE_MAX_BYTES = 64 * 1024

const WITNESS_WORLD = 'kovo-cross-site-witness'
const POST_MESSAGE_BINDING = '__kovoCrossSitePostMessage'
const CLICK_BINDING = '__kovoCrossSiteClick'
const WITNESS_LISTENER_SCRIPT = `(() => {
  const report = globalThis[${JSON.stringify(POST_MESSAGE_BINDING)}];
  if (typeof report === 'function') addEventListener('message', e => {
    let data = null;
    let dataTruncated = false;
    try {
      if (typeof e.data === 'string') data = e.data;
      else if (e.data !== undefined && e.data !== null) data = JSON.stringify(e.data);
    } catch { data = null; }
    if (typeof data === 'string' && data.length > ${CROSS_SITE_POST_MESSAGE_MAX_BYTES}) {
      data = null;
      dataTruncated = true;
    }
    report(JSON.stringify({
      isTrusted: e.isTrusted === true,
      origin: String(e.origin),
      frameUrl: location.href,
      selfOrigin: String(self.origin),
      windowName: String(window.name),
      dataType: typeof e.data,
      data,
      dataTruncated,
    }));
  }, true);
  const reportClick = globalThis[${JSON.stringify(CLICK_BINDING)}];
  if (typeof reportClick === 'function') addEventListener('click', e => {
    reportClick(JSON.stringify({ isTrusted: e.isTrusted === true, userActivation: navigator.userActivation?.isActive === true }));
  }, true);
})();`
const WITNESSED_EVENTS = [
  'Network.requestWillBeSent',
  'Network.requestWillBeSentExtraInfo',
  'Network.responseReceivedExtraInfo',
  'Network.loadingFinished',
  'Network.loadingFailed',
  'Page.javascriptDialogOpening',
  'Page.frameDetached',
  'Page.frameNavigated',
  'Runtime.executionContextCreated',
  'Runtime.bindingCalled',
] as const

export type CdpWitnessTarget = 'page' | 'oopif'

/** One request Chromium put on the wire, as its own DevTools ExtraInfo reported it (names only, never values). */
export interface CdpExtraInfoRequest {
  readonly requestId: string
  readonly target: CdpWitnessTarget
  readonly url: string | null
  readonly method: string | null
  /** Cookies Chromium attached to the request (associated with no blocked reason). */
  readonly attachedCookieNames: readonly string[]
  readonly blockedCookies: readonly { readonly name: string; readonly reasons: readonly string[] }[]
  /** `true` once `Network.requestWillBeSentExtraInfo` arrived for this request. */
  readonly extraInfoSeen: boolean
  readonly responseStatus: number | null
}

export interface CdpOopifTarget {
  readonly targetId: string
  readonly url: string
  /** The witness instrumented the OOPIF before resuming it (`false` = resumed uninstrumented, counted gap). */
  readonly instrumented: boolean
}

export interface CrossSitePostMessage {
  readonly isTrusted: boolean
  readonly origin: string
  readonly frameUrl: string
  readonly dataType: string
  readonly data: string | null
  readonly receivedAt: number
  readonly target: CdpWitnessTarget
  readonly receiver: CrossSiteMessageReceiver
}

/**
 * The receiving frame of one witnessed message, bound host-side: the reporting isolated-world context's CDP frame id
 * and security origin (`Runtime.executionContextCreated`), the listener's own `self.origin` and `window.name` at the
 * event. `unbound`: the context was never reported (or past the record ceiling), so the receiver is unattested.
 */
export type CrossSiteMessageReceiver =
  | {
      readonly kind: 'bound'
      readonly frameId: string
      readonly securityOrigin: string
      readonly selfOrigin: string
      readonly windowName: string
    }
  | { readonly kind: 'unbound' }

/**
 * Whether the witness also arms a host execution attestor on every auto-attached OOPIF (instrumented BEFORE it
 * resumes, so the binding exists before the frame's first script runs).
 */
export type CrossSiteWitnessExecution =
  | { readonly kind: 'armed'; readonly attestor: HostExecutionAttestor }
  | { readonly kind: 'unarmed' }

export type CrossSiteHitTest =
  | {
      readonly kind: 'hit'
      readonly controlComputed: { readonly nodeName: 'IFRAME'; readonly frameId: string }
      readonly iframeComputed: { readonly nodeName: string; readonly elementId: string | null }
      /** Top-frame stage: the hit node (backend id) is the iframe owner whose content frame is `contentFrameId`. */
      readonly top: {
        readonly hitNodeId: number
        readonly iframeOwnerNodeId: number
        readonly contentFrameId: string
      }
      /** Child-frame stage: the hit node (backend id) inside the OOPIF document; the clicked control is that node. */
      readonly child: {
        readonly frameId: string
        readonly hitNodeId: number
        readonly controlNodeId: number
      }
      /** Effective rendered opacity of the hit control (ancestor opacities multiplied; `visibility: hidden` = 0). */
      readonly controlOpacity: number
    }
  | { readonly kind: 'miss'; readonly stage: 'control' | 'iframe'; readonly detail: string }

/** The activation the receiving frame's isolated world saw for a host-dispatched click (`null`: none observed). */
export interface CrossSiteClickAction {
  readonly sealed: true
  readonly hasUserGesture: boolean
  readonly frameId: string
  readonly hostSpan: { readonly sent: number; readonly done: number }
}

/** One host-dispatched click on a cross-site page and its CDP witness facts. */
export interface CrossSiteDispatchedClick {
  readonly hitTest: CrossSiteHitTest
  readonly dispatchedClicksInContext: number
  /** The rounded viewport point (CSS px) the host dispatched the click at. */
  readonly point: { readonly x: number; readonly y: number }
  /** Top-level embedder document URL at dispatch (`Page.getFrameTree`; `null`: unreadable). */
  readonly embedderUrl: string | null
  /** Host clock: `sent` before `mouseMoved`, `done` right before `mouseReleased` leaves the host. */
  readonly hostSpan: { readonly sent: number; readonly done: number }
  readonly preClickAttachedFrameId: string | null
  readonly embedderNavigationsAtClick: number
  /** The first isolated-world `click` the hit child frame reported after `hostSpan.done` (read when called). */
  clickAction(): CrossSiteClickAction | null
}

/** Child-frame survival facts across a click (host-witnessed from CDP). */
export interface CrossSiteFrameSurvival {
  readonly preClickAttachedFrameId: string | null
  readonly postClickAttachedFrameId: string | null
  readonly embedderTopLevelNavigations: number
}

export interface CrossSiteCdpWitness {
  requests(): readonly CdpExtraInfoRequest[]
  oopifTargets(): readonly CdpOopifTarget[]
  postMessages(): readonly CrossSitePostMessage[]
  /** Records past {@link CROSS_SITE_CDP_MAX_RECORDS} (counted, never kept). */
  omitted(): number
  /** Two-stage hit-test of the viewport point through the iframe owning a witnessed OOPIF. */
  hitTest(point: { readonly x: number; readonly y: number }): Promise<CrossSiteHitTest>
  /** Host-dispatched single left click at the viewport `point` (`Input.dispatchMouseEvent`), hit-tested first. */
  dispatchClick(point: {
    readonly x: number
    readonly y: number
  }): Promise<CrossSiteDispatchedClick>
  /** Every host-dispatched click of this context, in dispatch order. */
  dispatchedClicks(): readonly CrossSiteDispatchedClick[]
  /** `Page.javascriptDialogOpening` events witnessed on the page or any OOPIF. */
  dialogEventsCount(): number
  /** Survival of `childFrameId` from `click` until now (attached before and after, no top-level embedder navigation). */
  frameSurvival(childFrameId: string, click: CrossSiteDispatchedClick): CrossSiteFrameSurvival
  /**
   * Wait until every auto-attached OOPIF finished its instrumentation (its frame id is then known), each OOPIF ran one
   * task turn in the witness world (a click's scheduled form submission enters CDP), and no child-frame request is in
   * flight (the recorder only waits on main-frame records); `signal` bounds the wait.
   */
  drain(signal: AbortSignal): Promise<void>
  /** Freeze the frame-survival facts at page teardown: later detaches are the teardown itself, never a frame bust. */
  sealSurvival(): void
}

type Json = Record<string, unknown>
type CdpSend = (method: string, params?: Json) => Promise<Json>

const hostNow = (): number => performance.timeOrigin + performance.now()
const obj = (v: unknown): Json => (typeof v === 'object' && v !== null ? (v as Json) : {})
const str = (v: unknown): string | null => (typeof v === 'string' ? v : null)
const num = (v: unknown): number | null => (typeof v === 'number' ? v : null)
/** `<session>:<id>` of one CDP numeric id (`null`: not a safe integer, so two wire ids never fold into one key). */
const cdpIdKey = (session: string, id: number | null): string | null =>
  id !== null && Number.isSafeInteger(id) ? `${session}:${id}` : null
/** The witness session key of one OOPIF child session. */
const oopifSessionKey = (sessionId: string): string => `oopif:${sessionId}`
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : [])

interface MutableRequest {
  requestId: string
  target: CdpWitnessTarget
  url: string | null
  method: string | null
  attachedCookieNames: string[]
  blockedCookies: { name: string; reasons: string[] }[]
  extraInfoSeen: boolean
  responseStatus: number | null
}

interface ChildTarget {
  readonly targetId: string
  readonly sessionId: string
  readonly send: CdpSend
  /** The OOPIF's own main-frame id (`Page.getFrameTree`), matched against the owning iframe element. */
  frameId: string | null
}

interface ObservedIsolatedClick {
  readonly frameId: string
  readonly isTrusted: boolean
  readonly userActivation: boolean
  readonly receivedAt: number
}

function parseObservedClick(
  payload: string,
  frameId: string,
  receivedAt: number,
): ObservedIsolatedClick | null {
  let raw: unknown
  try {
    raw = JSON.parse(payload)
  } catch {
    return null
  }
  const r = obj(raw)
  if (typeof r.isTrusted !== 'boolean') return null
  return { frameId, isTrusted: r.isTrusted, userActivation: r.userActivation === true, receivedAt }
}

/** Element ancestor chain (root -> node) of `backendNodeId` in a `DOM.getDocument({ depth: -1 })` tree. */
function ancestorBackendIds(node: Json, backendNodeId: number): number[] | null {
  const id = num(node.backendNodeId)
  const isElement = num(node.nodeType) === 1
  if (id === backendNodeId) return isElement ? [backendNodeId] : []
  for (const child of list(node.children)) {
    const found = ancestorBackendIds(obj(child), backendNodeId)
    if (found !== null) return isElement && id !== null ? [id, ...found] : found
  }
  return null
}

/** Effective rendered opacity of `backendNodeId` in `send`'s document via CDP `DOM` + `CSS` (`NaN`: unreadable). */
async function effectiveControlOpacity(send: CdpSend, backendNodeId: number): Promise<number> {
  await send('DOM.enable')
  await send('CSS.enable')
  const root = obj((await send('DOM.getDocument', { depth: -1 })).root)
  const chain = ancestorBackendIds(root, backendNodeId)
  if (chain === null || chain.length === 0) return Number.NaN
  const pushed = await send('DOM.pushNodesByBackendIdsToFrontend', { backendNodeIds: chain })
  const nodeIds = list(pushed.nodeIds).map(num)
  if (nodeIds.length !== chain.length || nodeIds.some(id => id === null || id <= 0))
    return Number.NaN
  let effective = 1
  for (const nodeId of nodeIds) {
    const props = list((await send('CSS.getComputedStyleForNode', { nodeId })).computedStyle).map(
      obj,
    )
    const prop = (name: string) => str(props.find(p => p.name === name)?.value)
    const visibility = prop('visibility')
    if (visibility === 'hidden' || visibility === 'collapse') return 0
    const opacity = Number.parseFloat(prop('opacity') ?? '')
    if (!Number.isFinite(opacity)) return Number.NaN
    effective *= opacity
  }
  return effective
}

function parsePostMessage(
  payload: string,
  target: CdpWitnessTarget,
  receivedAt: number,
  context: { readonly frameId: string; readonly securityOrigin: string } | undefined,
): CrossSitePostMessage | null {
  let raw: unknown
  try {
    raw = JSON.parse(payload)
  } catch {
    return null
  }
  const r = obj(raw)
  const origin = str(r.origin)
  const frameUrl = str(r.frameUrl)
  if (typeof r.isTrusted !== 'boolean' || origin === null || frameUrl === null) return null
  if (r.dataTruncated === true) {
    process.emitWarning(
      `cross-site witness postMessage payload exceeded ${CROSS_SITE_POST_MESSAGE_MAX_BYTES} bytes; omitted fail-closed`,
      { code: 'KOVO_CROSS_SITE_POST_MESSAGE_TRUNCATED' },
    )
  }
  const selfOrigin = str(r.selfOrigin)
  const windowName = str(r.windowName)
  const receiver: CrossSiteMessageReceiver =
    context === undefined || selfOrigin === null || windowName === null
      ? { kind: 'unbound' }
      : { kind: 'bound', ...context, selfOrigin, windowName }
  return {
    isTrusted: r.isTrusted,
    origin,
    frameUrl,
    dataType: str(r.dataType) ?? 'unknown',
    data: str(r.data),
    receivedAt,
    target,
    receiver,
  }
}

/** Install the witness on `page` (call before the page navigates; every listener is host-side). */
export async function attachCrossSiteCdpWitness(
  context: PlaywrightBrowserContext,
  page: PlaywrightLivePage,
  execution: CrossSiteWitnessExecution,
): Promise<CrossSiteCdpWitness> {
  const requests = new Map<string, MutableRequest>()
  const oopifs: CdpOopifTarget[] = []
  const messages: CrossSitePostMessage[] = []
  const isolatedClicks: ObservedIsolatedClick[] = []
  const dispatched: CrossSiteDispatchedClick[] = []
  const children = new Map<string, ChildTarget>()
  const childrenBySession = new Map<string, ChildTarget>()
  const attachedFrames = new Set<string>()
  /** Witness-world execution contexts: `<session>:<contextId>` -> frame id (and its CDP security origin). */
  const contextFrames = new Map<string, string>()
  const contextOrigins = new Map<string, string>()
  /** Host listeners of each OOPIF child session (the armed attestor's `HostCdpSession`), keyed by session key. */
  const childListeners = new Map<string, Map<string, ((params: unknown) => void)[]>>()
  /** Child-frame requests in flight: request id -> witness session key (main-frame ones are the recorder's). */
  const inFlight = new Map<string, string>()
  const settleWaiters = new Set<() => void>()
  const wakeSettled = (): void => {
    for (const w of [...settleWaiters]) w()
  }
  const pendingAttaches = new Set<Promise<void>>()
  const pending = new Map<string, { resolve: (v: Json) => void; reject: (e: Error) => void }>()
  let omitted = 0
  let seq = 0
  let dialogEvents = 0
  let embedderTopLevelNavs = 0
  let mainFrameId: string | null = null
  let survivalSealed = false
  const frameGone = (frameId: string): void => {
    if (!survivalSealed) attachedFrames.delete(frameId)
  }

  const keep = <T>(items: T[], item: T): void => {
    if (items.length >= CROSS_SITE_CDP_MAX_RECORDS) omitted += 1
    else items.push(item)
  }
  const requestOf = (requestId: string, target: CdpWitnessTarget): MutableRequest | null => {
    const known = requests.get(requestId)
    if (known) return known
    if (requests.size >= CROSS_SITE_CDP_MAX_RECORDS) {
      omitted += 1
      return null
    }
    const fresh: MutableRequest = {
      requestId,
      target,
      url: null,
      method: null,
      attachedCookieNames: [],
      blockedCookies: [],
      extraInfoSeen: false,
      responseStatus: null,
    }
    requests.set(requestId, fresh)
    return fresh
  }

  /** One witnessed CDP event from the page or an OOPIF. */
  const onEvent = (
    target: CdpWitnessTarget,
    method: string,
    params: Json,
    session: string,
  ): void => {
    const requestId = str(params.requestId)
    if (method === 'Network.requestWillBeSent' && requestId !== null) {
      const r = requestOf(requestId, target)
      if (target === 'oopif' || str(params.frameId) !== mainFrameId) {
        if (inFlight.size >= CROSS_SITE_CDP_MAX_RECORDS) omitted += 1
        else inFlight.set(requestId, session)
      }
      const request = obj(params.request)
      if (r) Object.assign(r, { url: str(request.url), method: str(request.method) })
    } else if (method === 'Network.requestWillBeSentExtraInfo' && requestId !== null) {
      const r = requestOf(requestId, target)
      if (!r) return
      r.extraInfoSeen = true
      for (const associated of list(params.associatedCookies)) {
        const a = obj(associated)
        const name = str(obj(a.cookie).name)
        if (name === null) continue
        const reasons = list(a.blockedReasons).filter((x): x is string => typeof x === 'string')
        if (reasons.length === 0) r.attachedCookieNames.push(name)
        else r.blockedCookies.push({ name, reasons })
      }
    } else if (method === 'Network.responseReceivedExtraInfo' && requestId !== null) {
      const r = requestOf(requestId, target)
      if (r) r.responseStatus = num(params.statusCode)
    } else if (method === 'Runtime.bindingCalled' && params.name === POST_MESSAGE_BINDING) {
      const key = cdpIdKey(session, num(params.executionContextId))
      const frameId = key === null ? undefined : contextFrames.get(key)
      const securityOrigin = key === null ? undefined : contextOrigins.get(key)
      const bound =
        frameId === undefined || securityOrigin === undefined
          ? undefined
          : { frameId, securityOrigin }
      const observed = parsePostMessage(str(params.payload) ?? '', target, hostNow(), bound)
      if (observed) keep(messages, observed)
    } else if (
      (method === 'Network.loadingFinished' || method === 'Network.loadingFailed') &&
      requestId !== null
    ) {
      // CDP reuses a navigation's request id across the parent and OOPIF sessions: either one settles it.
      if (inFlight.delete(requestId)) wakeSettled()
    } else if (method === 'Runtime.bindingCalled' && params.name === CLICK_BINDING) {
      // The frame is the one owning the reporting isolated-world context (`Runtime.executionContextCreated`).
      const key = cdpIdKey(session, num(params.executionContextId))
      const frameId = key === null ? undefined : contextFrames.get(key)
      const observed =
        frameId === undefined
          ? null
          : parseObservedClick(str(params.payload) ?? '', frameId, hostNow())
      if (observed) keep(isolatedClicks, observed)
    } else if (method === 'Runtime.executionContextCreated') {
      const context = obj(params.context)
      const frameId = str(obj(context.auxData).frameId)
      const key = cdpIdKey(session, num(context.id))
      if (frameId === null || key === null || context.name !== WITNESS_WORLD) return
      if (contextFrames.size >= CROSS_SITE_CDP_MAX_RECORDS) omitted += 1
      else {
        contextFrames.set(key, frameId)
        const origin = str(context.origin)
        if (origin !== null) contextOrigins.set(key, origin)
      }
    } else if (method === 'Page.javascriptDialogOpening') {
      dialogEvents += 1
    } else if (method === 'Page.frameDetached' && params.reason !== 'swap') {
      // `swap` = the local frame became the remote (OOPIF) frame under the same id: not a detach of that frame.
      const id = str(params.frameId)
      if (id !== null) frameGone(id)
    } else if (method === 'Page.frameNavigated' && target === 'page' && !survivalSealed) {
      const frame = obj(params.frame)
      if (frame.parentId === undefined && str(frame.id) === mainFrameId) embedderTopLevelNavs += 1
    }
  }

  const instrument = async (send: CdpSend): Promise<void> => {
    await send('Network.enable')
    await send('Page.enable')
    // `Runtime.bindingCalled` is delivered only to a session with the Runtime domain enabled.
    await send('Runtime.enable')
    await send('Runtime.addBinding', {
      name: POST_MESSAGE_BINDING,
      executionContextName: WITNESS_WORLD,
    })
    await send('Runtime.addBinding', { name: CLICK_BINDING, executionContextName: WITNESS_WORLD })
    await send('Page.addScriptToEvaluateOnNewDocument', {
      source: WITNESS_LISTENER_SCRIPT,
      worldName: WITNESS_WORLD,
      runImmediately: true,
    })
  }

  const root = await context.newCDPSession(page)
  // Untyped CDP passthrough over Playwright's generically typed session: every result / payload is narrowed here.
  const rootSend: CdpSend = async (method, params) =>
    obj(await Reflect.apply(root.send, root, [method, params]))
  const rootOn = (event: string, listener: (params: Json) => void): void => {
    Reflect.apply(root.on, root, [event, (payload: unknown) => listener(obj(payload))])
  }

  const childSend =
    (sessionId: string): CdpSend =>
    (method, params = {}) =>
      new Promise<Json>((resolve, reject) => {
        const id = ++seq
        const key = cdpIdKey(sessionId, id)
        if (key === null) return reject(new Error('cross_site_cdp_id_unsafe'))
        pending.set(key, { resolve, reject })
        const message = JSON.stringify({ id, method, params })
        rootSend('Target.sendMessageToTarget', { sessionId, message }).catch((err: unknown) => {
          pending.delete(key)
          reject(err instanceof Error ? err : new Error(String(err)))
        })
      })

  for (const event of WITNESSED_EVENTS)
    rootOn(event, params => onEvent('page', event, params, 'page'))
  rootOn('Target.receivedMessageFromTarget', params => {
    const sessionId = str(params.sessionId)
    let message: Json
    try {
      message = obj(JSON.parse(str(params.message) ?? ''))
    } catch {
      return
    }
    const id = num(message.id)
    if (sessionId !== null && id !== null) {
      const key = cdpIdKey(sessionId, id)
      const waiter = key === null ? undefined : pending.get(key)
      if (key !== null) pending.delete(key)
      if (message.error !== undefined) waiter?.reject(new Error(JSON.stringify(message.error)))
      else waiter?.resolve(obj(message.result))
    } else {
      const method = str(message.method)
      if (method === null || sessionId === null) return
      const params = obj(message.params)
      onEvent('oopif', method, params, oopifSessionKey(sessionId))
      for (const listener of childListeners.get(oopifSessionKey(sessionId))?.get(method) ?? [])
        listener(params)
    }
  })
  rootOn('Target.detachedFromTarget', params => {
    const sessionId = str(params.sessionId)
    const detached = sessionId === null ? undefined : childrenBySession.get(sessionId)
    if (sessionId !== null) childListeners.delete(oopifSessionKey(sessionId))
    if (detached !== undefined && sessionId !== null) {
      if (detached.frameId !== null) frameGone(detached.frameId)
      childrenBySession.delete(sessionId)
      children.delete(detached.targetId)
      for (const [id, owner] of inFlight)
        if (owner === oopifSessionKey(sessionId)) inFlight.delete(id)
      wakeSettled()
    }
    for (const [key, waiter] of pending) {
      if (sessionId === null || !key.startsWith(`${sessionId}:`)) continue
      pending.delete(key)
      waiter.reject(new Error('cross_site_oopif_detached'))
    }
  })
  rootOn('Target.attachedToTarget', params => {
    const sessionId = str(params.sessionId)
    const info = obj(params.targetInfo)
    const targetId = str(info.targetId)
    if (sessionId === null || targetId === null) return
    const send = childSend(sessionId)
    const resume = () => send('Runtime.runIfWaitingForDebugger')
    if (children.size >= CROSS_SITE_CDP_MAX_RECORDS) {
      omitted += 1
      void resume().catch(reportOopifFailure(targetId))
      return
    }
    const child: ChildTarget = { targetId, sessionId, send, frameId: null }
    children.set(targetId, child)
    childrenBySession.set(sessionId, child)
    // Instrument BEFORE the OOPIF runs, then resume it; a failed instrumentation still resumes (recorded, never hung).
    // The armed attestor registers its listeners first, so the first `Runtime.enable` reports every context to both.
    const task: Promise<void> = armOopif(sessionId, send, targetId)
      .then(() => instrument(send))
      .then(async () => {
        child.frameId = str(obj(obj((await send('Page.getFrameTree')).frameTree).frame).id)
        if (child.frameId !== null) attachedFrames.add(child.frameId)
        keep(oopifs, { targetId, url: str(info.url) ?? '', instrumented: true })
      })
      .catch(err => {
        keep(oopifs, { targetId, url: str(info.url) ?? '', instrumented: false })
        reportOopifFailure(targetId)(err)
      })
      .finally(() => {
        pendingAttaches.delete(task)
        void resume().catch(reportOopifFailure(targetId))
      })
    pendingAttaches.add(task)
  })

  /** The armed attestor over one OOPIF child session (a failed install is a counted gap: its frame never attests). */
  const armOopif = async (sessionId: string, send: CdpSend, targetId: string): Promise<void> => {
    if (execution.kind === 'unarmed') return
    const attestor: HostExecutionAttestor = execution.attestor
    const key = oopifSessionKey(sessionId)
    const listeners = new Map<string, ((params: unknown) => void)[]>()
    childListeners.set(key, listeners)
    const session: HostCdpSession = {
      send: (method, params) => send(method, params === undefined ? undefined : { ...params }),
      on: (event, listener) => {
        listeners.set(event, [...(listeners.get(event) ?? []), listener])
      },
    }
    // A frame whose binding never installed must never report a receipt either (a silent twin there is vacuous):
    // the failure rejects, so the witness listener is never instrumented on it (`instrumented: false`).
    if (!(await attestor.attachToCdp(session, 'oopif')))
      throw new Error(`execution_attestor_install_failed: ${targetId}`)
  }

  await instrument(rootSend)
  mainFrameId = str(obj(obj((await rootSend('Page.getFrameTree')).frameTree).frame).id)
  await rootSend('Target.setAutoAttach', {
    autoAttach: true,
    waitForDebuggerOnStart: true,
    flatten: false,
    filter: [{ type: 'iframe', exclude: false }],
  })

  const nodeAt = async (send: CdpSend, x: number, y: number): Promise<Json> => {
    await send('DOM.getDocument', { depth: 0 })
    const at = await send('DOM.getNodeForLocation', {
      x: Math.round(x),
      y: Math.round(y),
      includeUserAgentShadowDOM: false,
      ignorePointerEventsNone: false,
    })
    const backendNodeId = num(at.backendNodeId)
    return backendNodeId === null
      ? {}
      : { ...obj((await send('DOM.describeNode', { backendNodeId })).node), backendNodeId }
  }

  const hitTest = async (point: { x: number; y: number }): Promise<CrossSiteHitTest> => {
    const owner = await nodeAt(rootSend, point.x, point.y)
    const ownerId = num(owner.backendNodeId)
    const frameId = str(owner.frameId)
    const child =
      frameId === null ? undefined : [...children.values()].find(c => c.frameId === frameId)
    if (owner.nodeName !== 'IFRAME' || frameId === null || ownerId === null || child === undefined)
      return {
        kind: 'miss',
        stage: 'control',
        detail: `control_hit_${String(owner.nodeName ?? 'nothing').toLowerCase()}`,
      }
    const box = obj((await rootSend('DOM.getBoxModel', { backendNodeId: ownerId })).model)
    const [left = 0, top = 0] = list(box.content).map(v => num(v) ?? 0)
    const inner = await nodeAt(child.send, point.x - left, point.y - top)
    const nodeName = str(inner.nodeName)
    const innerId = num(inner.backendNodeId)
    if (nodeName === null || innerId === null || nodeName === 'HTML' || nodeName === '#document')
      return { kind: 'miss', stage: 'iframe', detail: 'iframe_hit_document_root' }
    const attrs = list(inner.attributes).map(a => String(a))
    const idAt = attrs.findIndex((a, i) => i % 2 === 0 && a === 'id')
    return {
      kind: 'hit',
      controlComputed: { nodeName: 'IFRAME', frameId },
      iframeComputed: { nodeName, elementId: idAt >= 0 ? (attrs[idAt + 1] ?? null) : null },
      top: { hitNodeId: ownerId, iframeOwnerNodeId: ownerId, contentFrameId: frameId },
      child: { frameId, hitNodeId: innerId, controlNodeId: innerId },
      controlOpacity: await effectiveControlOpacity(child.send, innerId),
    }
  }

  const activationAfter = (frameId: string, afterMs: number): CrossSiteClickAction | null => {
    const seen = isolatedClicks.find(c => c.frameId === frameId && c.receivedAt > afterMs)
    if (seen === undefined) return null
    return {
      sealed: true,
      hasUserGesture: seen.isTrusted && seen.userActivation,
      frameId,
      hostSpan: { sent: seen.receivedAt, done: seen.receivedAt },
    }
  }

  const dispatchClick = async (point: { readonly x: number; readonly y: number }) => {
    const hit = await hitTest(point)
    const childFrameId = hit.kind === 'hit' ? hit.top.contentFrameId : null
    const preClickAttachedFrameId =
      childFrameId !== null && attachedFrames.has(childFrameId) ? childFrameId : null
    const embedderNavigationsAtClick = embedderTopLevelNavs
    const at = { x: Math.round(point.x), y: Math.round(point.y) }
    const embedderUrl = str(obj(obj((await rootSend('Page.getFrameTree')).frameTree).frame).url)
    const sent = hostNow()
    await rootSend('Input.dispatchMouseEvent', { type: 'mouseMoved', ...at })
    const press = { ...at, button: 'left', clickCount: 1 }
    await rootSend('Input.dispatchMouseEvent', { type: 'mousePressed', ...press })
    // Stamped before `mouseReleased` leaves the host: any activation it causes is received strictly after `done`.
    const done = hostNow()
    await rootSend('Input.dispatchMouseEvent', { type: 'mouseReleased', ...press })
    const record: CrossSiteDispatchedClick = {
      hitTest: hit,
      dispatchedClicksInContext: dispatched.length + 1,
      point: at,
      embedderUrl,
      hostSpan: { sent, done },
      preClickAttachedFrameId,
      embedderNavigationsAtClick,
      clickAction: () => (childFrameId === null ? null : activationAfter(childFrameId, done)),
    }
    dispatched.push(record)
    return record
  }

  /** The latest witness-world context id of `child`'s frame (`null`: none reported yet). */
  const witnessContextOf = (child: ChildTarget): number | null => {
    let latest: number | null = null
    for (const [key, frameId] of contextFrames) {
      const prefix = `${oopifSessionKey(child.sessionId)}:`
      if (frameId === child.frameId && key.startsWith(prefix))
        latest = Number(key.slice(prefix.length))
    }
    return latest
  }

  const drain = async (signal: AbortSignal): Promise<void> => {
    const aborted = new Promise<void>(r =>
      signal.addEventListener('abort', () => r(), { once: true }),
    )
    while (pendingAttaches.size > 0 && !signal.aborted)
      await Promise.race([Promise.allSettled([...pendingAttaches]), aborted])
    // One task turn in each OOPIF's witness world (page scripts cannot stall it). A rejection means the context is
    // already gone: the frame navigated, so its request already entered CDP; either outcome completes the flush.
    const flushes = [...children.values()].map(child => {
      const contextId = witnessContextOf(child)
      if (contextId === null) return Promise.resolve()
      const expression = 'new Promise(r => setTimeout(r, 0))'
      return child
        .send('Runtime.evaluate', { expression, contextId, awaitPromise: true })
        .then(flushEnded, flushEnded)
    })
    await Promise.race([Promise.all(flushes), aborted])
    await Promise.race([
      new Promise<void>(resolve => {
        const check = (): void => {
          if (inFlight.size > 0 && !signal.aborted) return
          settleWaiters.delete(check)
          resolve()
        }
        settleWaiters.add(check)
        check()
      }),
      aborted,
    ])
    settleWaiters.clear()
  }

  return {
    requests: () =>
      [...requests.values()].map(r => ({ ...r, attachedCookieNames: [...r.attachedCookieNames] })),
    oopifTargets: () => [...oopifs],
    postMessages: () => [...messages],
    omitted: () => omitted,
    hitTest,
    dispatchClick,
    dispatchedClicks: () => [...dispatched],
    dialogEventsCount: () => dialogEvents,
    frameSurvival: (childFrameId, click) => ({
      preClickAttachedFrameId: click.preClickAttachedFrameId,
      postClickAttachedFrameId: attachedFrames.has(childFrameId) ? childFrameId : null,
      embedderTopLevelNavigations: embedderTopLevelNavs - click.embedderNavigationsAtClick,
    }),
    drain,
    sealSurvival: () => {
      survivalSealed = true
    },
  }
}

/** A witness-world flush completed, or its context was destroyed by a navigation (both end the task turn). */
const flushEnded = (): void => undefined

function reportOopifFailure(targetId: string): (err: unknown) => void {
  return err =>
    process.emitWarning(
      `cross-site witness OOPIF ${targetId}: ${err instanceof Error ? err.message : String(err)}`,
      {
        code: 'KOVO_CROSS_SITE_OOPIF_WITNESS_GAP',
      },
    )
}
