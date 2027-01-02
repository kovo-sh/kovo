/**
 * Mode 2 cross-site CDP witness (`layer: boundary`): host-side Chrome DevTools Protocol facts about what Chromium itself
 * did in a cross-site session, never what a page script claims.
 *
 * - Transport: the page's CDP witness bus (`browser-witness-cdp.ts`). It instruments every out-of-process iframe (OOPIF)
 *   for this witness BEFORE the frame runs, and its hop ledger is the one record of requests (this module reads the
 *   cookie NAMES Chromium attached or blocked; values never leave the ledger unhashed).
 * - Two-stage OOPIF hit-test: `DOM.getNodeForLocation` on the page must land on the iframe element owning a witnessed
 *   OOPIF (`controlComputed`), and the same viewport point translated into that iframe's content box must land on an
 *   element of the cross-site document (`iframeComputed`), each point read in its own frame's scrolled document; the hit control's effective rendered opacity is read through
 *   CDP `DOM` + `CSS.getComputedStyleForNode` (never page JS).
 * - Trusted framed click: `dispatchClick` sends `Input.dispatchMouseEvent` from the host (span `done` stamped right
 *   before `mouseReleased` leaves), and an isolated-world capture `click` listener reports the activation the receiving
 *   frame saw (`isTrusted` + `navigator.userActivation.isActive`); plus `Page.javascriptDialogOpening` and
 *   `Page.frameDetached` / top-level `Page.frameNavigated` frame-survival facts.
 * - `postMessage` witness: a listener in an isolated world (unreachable by page scripts) reports every `message` event
 *   through a world-scoped CDP binding with Chromium's own `e.isTrusted`; a script-dispatched event is `isTrusted: false`.
 */
import {
  cdpList as list,
  cdpNum as num,
  cdpObj as obj,
  cdpStr as str,
  crossSiteHostNow as hostNow,
  type CdpJson as Json,
  type CdpLoadEnd,
  type CdpSend,
  type CdpWitnessSession,
  type CdpWitnessTarget,
  type CdpWitnessedHop,
} from './browser-witness-wire-ledger.ts'
import {
  mergeWitnessDrains,
  witnessDrainOf,
  type CdpWitnessBus,
  type CdpWitnessConsumer,
  type WitnessDrain,
} from './browser-witness-cdp.ts'
import {
  decodePostMessageData,
  POST_MESSAGE_DATA_READER,
  type PostMessageData,
} from './cross-site-post-message.ts'
import { WitnessRetention } from './witness-retention.ts'
import type { HostExecutionAttestor } from './scoped-browser-types.ts'
import { ownAnswerReason, type OwnAnswerReason } from '../egress/gateway-headers.ts'

export type { CdpWitnessTarget } from './browser-witness-wire-ledger.ts'

const WITNESS_WORLD = 'kovo-cross-site-witness'
const POST_MESSAGE_BINDING = '__kovoCrossSitePostMessage'
const CLICK_BINDING = '__kovoCrossSiteClick'
const WITNESS_LISTENER_SCRIPT = `(() => {
  const readData = ${POST_MESSAGE_DATA_READER};
  const report = globalThis[${JSON.stringify(POST_MESSAGE_BINDING)}];
  if (typeof report === 'function') addEventListener('message', e => {
    report(JSON.stringify({
      isTrusted: e.isTrusted === true,
      origin: String(e.origin),
      frameUrl: location.href,
      selfOrigin: String(self.origin),
      windowName: String(window.name),
      dataType: typeof e.data,
      data: readData(e.data),
    }));
  }, true);
  const reportClick = globalThis[${JSON.stringify(CLICK_BINDING)}];
  if (typeof reportClick === 'function') addEventListener('click', e => {
    reportClick(JSON.stringify({ isTrusted: e.isTrusted === true, userActivation: navigator.userActivation?.isActive === true }));
  }, true);
})();`
/**
 * Who answered one request: the target, the host's own proxy in its place (and why), or nobody as far as the record goes,
 * with what Chromium said of the load. The record of a refused load may trail its failure, so `nobody` alone never proves
 * that the target was silent.
 */
export type CdpResponder =
  | { readonly kind: 'target'; readonly status: number }
  | { readonly kind: 'own_proxy'; readonly why: OwnAnswerReason }
  | { readonly kind: 'nobody'; readonly chromium: CdpLoadEnd }

function responderOf({ exchange: ex, load }: CdpWitnessedHop): CdpResponder {
  if (ex.status === 0) return { kind: 'nobody', chromium: load }
  const lines = ex.responseHeaders.kind === 'lossless' ? ex.responseHeaders.lines : []
  const why = ownAnswerReason(ex.url, Object.fromEntries(lines.map(l => [l.name, l.value])))
  return why === null ? { kind: 'target', status: ex.status } : { kind: 'own_proxy', why }
}

/** One request Chromium put on the wire, as its own DevTools ExtraInfo reported it (names only, never values). */
export interface CdpExtraInfoRequest {
  readonly requestId: string
  readonly target: CdpWitnessTarget
  readonly url: string | null
  readonly method: string | null
  /** Cookies Chromium attached to the request (associated with no blocked reason). */
  readonly attachedCookieNames: readonly string[]
  readonly blockedCookies: readonly { readonly name: string; readonly reasons: readonly string[] }[]
  /** `true` once this hop's own `Network.requestWillBeSentExtraInfo` is known (its redirect chain is answered). */
  readonly extraInfoSeen: boolean
  readonly responder: CdpResponder
}

export interface CrossSitePostMessage {
  readonly isTrusted: boolean
  readonly origin: string
  readonly frameUrl: string
  readonly dataType: string
  readonly data: PostMessageData
  readonly receivedAt: number
  readonly target: CdpWitnessTarget
  readonly receiver: CrossSiteMessageReceiver
}

/**
 * The receiving frame of one witnessed message, bound host-side: the reporting isolated-world context's CDP frame id
 * and security origin (`Runtime.executionContextCreated`), the listener's own `self.origin` and `window.name` at the
 * event. A message whose context was never reported (or is past the retention ceiling) has no attested receiver: it is
 * dropped as a `context_unbound` gap, never logged.
 */
export interface CrossSiteMessageReceiver {
  readonly frameId: string
  readonly securityOrigin: string
  readonly selfOrigin: string
  readonly windowName: string
}

/** Something the frame witness could not see, or saw and could not attest. */
export type WitnessFrameGap =
  /** The OOPIF ran without the witness (or its armed attestor): its messages, clicks and executions are unknown. */
  | {
      readonly kind: 'frame_uninstrumented'
      readonly targetId: string
      readonly url: string
      readonly detail: string
    }
  /** The witness's own listener reported an event the host could not bind to a frame or read. */
  | {
      readonly kind: 'binding_event_dropped'
      readonly binding: 'post_message' | 'click'
      readonly reason: 'context_unbound' | 'malformed_payload'
    }

/**
 * Every message the witness kept. Only `complete` proves a message absent: `partial` lost `omitted` records (dropped
 * binding events, records past the retention ceiling) or has a frame it never watched.
 */
export type CrossSiteMessageLog =
  | { readonly kind: 'complete'; readonly messages: readonly CrossSitePostMessage[] }
  | {
      readonly kind: 'partial'
      readonly messages: readonly CrossSitePostMessage[]
      readonly gaps: readonly WitnessFrameGap[]
      readonly omitted: number
    }

/** One event of the witness's own binding, or why it is not a witnessed fact. */
export type ParsedBindingEvent<T> =
  | { readonly kind: 'ok'; readonly value: T }
  | { readonly kind: 'dropped'; readonly reason: 'context_unbound' | 'malformed_payload' }

/**
 * Whether the witness also arms a host execution attestor on every auto-attached OOPIF (instrumented BEFORE it
 * resumes, so the binding exists before the frame's first script runs).
 */
export type CrossSiteWitnessExecution =
  | { readonly kind: 'armed'; readonly attestor: HostExecutionAttestor }
  | { readonly kind: 'unarmed' }

declare const pointSpace: unique symbol
/** CSS px from a frame's visible top-left corner: what a click is dispatched at and a box model is measured in. */
export type ViewportPoint = Readonly<{ x: number; y: number }> & {
  readonly [pointSpace]: 'viewport'
}
/** CSS px from a frame's document origin, scrolled-off part included: what `DOM.getNodeForLocation` takes. */
type DocumentPoint = Readonly<{ x: number; y: number }> & { readonly [pointSpace]: 'document' }

/** The whole-pixel viewport point Chromium's input events carry. */
export const viewportPoint = (x: number, y: number): ViewportPoint =>
  ({ x: Math.round(x), y: Math.round(y) }) as ViewportPoint

/** `point` in the document of `send`'s frame, by the scroll offset Chromium itself reports for that frame. */
async function documentPointOf(send: CdpSend, point: ViewportPoint): Promise<DocumentPoint> {
  const { pageX, pageY } = obj((await send('Page.getLayoutMetrics')).cssLayoutViewport)
  const [left, top] = [num(pageX), num(pageY)]
  if (left === null || top === null) throw new Error('cross_site_layout_viewport_unreadable')
  return { x: Math.round(point.x + left), y: Math.round(point.y + top) } as DocumentPoint
}

/** How the hit control renders in its own document, or why the host could not tell. */
export type ControlRendering =
  /** Effective opacity: ancestor opacities multiplied, across shadow roots (`visibility: hidden` = 0). */
  | { readonly kind: 'computed'; readonly opacity: number }
  | { readonly kind: 'unreadable'; readonly why: 'node_not_in_tree' | 'style_unreadable' }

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
      readonly controlRendering: ControlRendering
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
  readonly point: ViewportPoint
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
  /** The witnessed `message` events, and whether that list is complete. */
  messageLog(): CrossSiteMessageLog
  /** Requests and witness records lost: past the retention ceiling, or a dropped binding event (counted, never kept). */
  omitted(): number
  /** Two-stage hit-test of the viewport point through the iframe owning a witnessed OOPIF. */
  hitTest(point: ViewportPoint): Promise<CrossSiteHitTest>
  /** Host-dispatched single left click at the viewport `point` (`Input.dispatchMouseEvent`), hit-tested first. */
  dispatchClick(point: ViewportPoint): Promise<CrossSiteDispatchedClick>
  /** Every host-dispatched click of this context, in dispatch order. */
  dispatchedClicks(): readonly CrossSiteDispatchedClick[]
  /** `Page.javascriptDialogOpening` events witnessed on the page or any OOPIF. */
  dialogEventsCount(): number
  /** Survival of `childFrameId` from `click` until now (attached before and after, no top-level embedder navigation). */
  frameSurvival(childFrameId: string, click: CrossSiteDispatchedClick): CrossSiteFrameSurvival
  /**
   * Wait until every auto-attached OOPIF finished its instrumentation (its frame id is then known), each OOPIF ran one
   * task turn in the witness world (a click's scheduled form submission enters CDP), and every load and request that
   * turn started settled; `signal` bounds the wait.
   */
  drain(signal: AbortSignal): Promise<WitnessDrain>
  /** Freeze the frame-survival facts at page teardown: later detaches are the teardown itself, never a frame bust. */
  sealSurvival(): void
}

/** `<session>:<id>` of one CDP numeric id (`null`: not a safe integer, so two wire ids never fold into one key). */
const cdpIdKey = (session: string, id: number | null): string | null =>
  id !== null && Number.isSafeInteger(id) ? `${session}:${id}` : null
interface ObservedIsolatedClick {
  readonly frameId: string
  readonly isTrusted: boolean
  readonly userActivation: boolean
  readonly receivedAt: number
}

const CONTEXT_UNBOUND = { kind: 'dropped', reason: 'context_unbound' } as const
const MALFORMED_PAYLOAD = { kind: 'dropped', reason: 'malformed_payload' } as const

function parseObservedClick(
  payload: string,
  frameId: string | undefined,
  receivedAt: number,
): ParsedBindingEvent<ObservedIsolatedClick> {
  if (frameId === undefined) return CONTEXT_UNBOUND
  let raw: unknown
  try {
    raw = JSON.parse(payload)
  } catch {
    return MALFORMED_PAYLOAD
  }
  const { isTrusted, userActivation } = obj(raw)
  if (typeof isTrusted !== 'boolean' || typeof userActivation !== 'boolean')
    return MALFORMED_PAYLOAD
  return { kind: 'ok', value: { frameId, isTrusted, userActivation, receivedAt } }
}

/** Element ancestor chain (root -> node) of `backendNodeId` in a pierced `DOM.getDocument` tree, shadow roots included. */
function ancestorBackendIds(node: Json, backendNodeId: number): number[] | null {
  const id = num(node.backendNodeId)
  const isElement = num(node.nodeType) === 1
  if (id === backendNodeId) return isElement ? [backendNodeId] : []
  for (const child of [...list(node.shadowRoots), ...list(node.children)]) {
    const found = ancestorBackendIds(obj(child), backendNodeId)
    if (found !== null) return isElement && id !== null ? [id, ...found] : found
  }
  return null
}

/** How `backendNodeId` renders in `send`'s document, via CDP `DOM` + `CSS`. */
async function controlRenderingOf(send: CdpSend, backendNodeId: number): Promise<ControlRendering> {
  await send('DOM.enable')
  await send('CSS.enable')
  const root = obj((await send('DOM.getDocument', { depth: -1, pierce: true })).root)
  const chain = ancestorBackendIds(root, backendNodeId)
  if (chain === null || chain.length === 0) return { kind: 'unreadable', why: 'node_not_in_tree' }
  const pushed = await send('DOM.pushNodesByBackendIdsToFrontend', { backendNodeIds: chain })
  const nodeIds = list(pushed.nodeIds).map(num)
  if (nodeIds.length !== chain.length || nodeIds.some(id => id === null || id <= 0))
    return { kind: 'unreadable', why: 'node_not_in_tree' }
  let opacity = 1
  for (const nodeId of nodeIds) {
    const props = list((await send('CSS.getComputedStyleForNode', { nodeId })).computedStyle).map(
      obj,
    )
    const prop = (name: string) => str(props.find(p => p.name === name)?.value)
    const visibility = prop('visibility')
    if (visibility === 'hidden' || visibility === 'collapse')
      return { kind: 'computed', opacity: 0 }
    const own = Number.parseFloat(prop('opacity') ?? '')
    if (!Number.isFinite(own)) return { kind: 'unreadable', why: 'style_unreadable' }
    opacity *= own
  }
  return { kind: 'computed', opacity }
}

function parsePostMessage(
  payload: string,
  target: CdpWitnessTarget,
  receivedAt: number,
  context: { readonly frameId: string; readonly securityOrigin: string } | undefined,
): ParsedBindingEvent<CrossSitePostMessage> {
  if (context === undefined) return CONTEXT_UNBOUND
  let raw: unknown
  try {
    raw = JSON.parse(payload)
  } catch {
    return MALFORMED_PAYLOAD
  }
  const r = obj(raw)
  const origin = str(r.origin)
  const frameUrl = str(r.frameUrl)
  const selfOrigin = str(r.selfOrigin)
  const windowName = str(r.windowName)
  const data = decodePostMessageData(r.data)
  if (
    typeof r.isTrusted !== 'boolean' ||
    origin === null ||
    frameUrl === null ||
    selfOrigin === null ||
    windowName === null ||
    data === null
  )
    return MALFORMED_PAYLOAD
  return {
    kind: 'ok',
    value: {
      isTrusted: r.isTrusted,
      origin,
      frameUrl,
      dataType: str(r.dataType) ?? 'unknown',
      data,
      receivedAt,
      target,
      receiver: { ...context, selfOrigin, windowName },
    },
  }
}

/** Join the witness to the page's `bus` (call before the page navigates; every listener is host-side). */
export async function attachCrossSiteCdpWitness(
  bus: CdpWitnessBus,
  execution: CrossSiteWitnessExecution,
): Promise<CrossSiteCdpWitness> {
  const frames = crossSiteFrameWitness(execution)
  await bus.join(frames.consumer)
  return frames.over(bus)
}

/**
 * A frame witness before its page's bus exists: a popup's bus opens with `consumer` as one of its first readers, so a
 * message or click of the popup's very first document is witnessed; `over` is the witness read through that bus.
 */
export function crossSiteFrameWitness(execution: CrossSiteWitnessExecution): {
  readonly consumer: CdpWitnessConsumer
  readonly over: (bus: CdpWitnessBus) => CrossSiteCdpWitness
} {
  const gaps: WitnessFrameGap[] = []
  const messages: CrossSitePostMessage[] = []
  const isolatedClicks: ObservedIsolatedClick[] = []
  const dispatched: CrossSiteDispatchedClick[] = []
  const attachedFrames = new Set<string>()
  /** Witness-world execution contexts: `<session>:<contextId>` -> frame id (and its CDP security origin). */
  const contextFrames = new Map<string, string>()
  const contextOrigins = new Map<string, string>()
  const retention = new WitnessRetention('cross-site frame witness')
  let omitted = 0
  let dialogEvents = 0
  let embedderTopLevelNavs = 0
  let survivalSealed = false
  const frameGone = (frameId: string): void => {
    if (!survivalSealed) attachedFrames.delete(frameId)
  }

  const keep = <T>(items: T[], item: T): void => {
    if (retention.admit(JSON.stringify(item))) items.push(item)
    else omitted += 1
  }
  /** Keep what one binding event reported; a dropped one is counted and leaves a gap, never silence. */
  const keepBindingEvent = <T>(
    binding: 'post_message' | 'click',
    items: T[],
    event: ParsedBindingEvent<T>,
  ): void => {
    switch (event.kind) {
      case 'ok':
        return keep(items, event.value)
      case 'dropped': {
        omitted += 1
        const gap = { kind: 'binding_event_dropped', binding, reason: event.reason } as const
        // Past the retention ceiling the count alone still makes the log partial.
        if (retention.admit(JSON.stringify(gap))) gaps.push(gap)
        return
      }
      default:
        return assertNever(event)
    }
  }
  /** One witnessed CDP event from the page or an OOPIF. */
  const onEvent = (source: CdpWitnessSession, method: string, params: Json) => {
    const { target, key: session } = source
    if (method === 'Runtime.bindingCalled' && params.name === POST_MESSAGE_BINDING) {
      const key = cdpIdKey(session, num(params.executionContextId))
      const frameId = key === null ? undefined : contextFrames.get(key)
      const securityOrigin = key === null ? undefined : contextOrigins.get(key)
      const bound =
        frameId === undefined || securityOrigin === undefined
          ? undefined
          : { frameId, securityOrigin }
      const observed = parsePostMessage(str(params.payload) ?? '', target, hostNow(), bound)
      keepBindingEvent('post_message', messages, observed)
    } else if (method === 'Runtime.bindingCalled' && params.name === CLICK_BINDING) {
      // The frame is the one owning the reporting isolated-world context (`Runtime.executionContextCreated`).
      const key = cdpIdKey(session, num(params.executionContextId))
      const frameId = key === null ? undefined : contextFrames.get(key)
      const observed = parseObservedClick(str(params.payload) ?? '', frameId, hostNow())
      keepBindingEvent('click', isolatedClicks, observed)
    } else if (method === 'Runtime.executionContextCreated') {
      const context = obj(params.context)
      const frameId = str(obj(context.auxData).frameId)
      const key = cdpIdKey(session, num(context.id))
      if (frameId === null || key === null || context.name !== WITNESS_WORLD) return
      const origin = str(context.origin)
      if (!retention.admit(key, frameId, origin ?? '')) omitted += 1
      else {
        contextFrames.set(key, frameId)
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
      if (frame.parentId === undefined && str(frame.id) === source.frameId)
        embedderTopLevelNavs += 1
    }
  }

  const installListeners = async (send: CdpSend): Promise<void> => {
    // `Runtime.bindingCalled` is delivered only to a session with the Runtime domain enabled. Sent in one flight: a
    // popup does not wait for the host.
    const bind = (name: string) =>
      send('Runtime.addBinding', { name, executionContextName: WITNESS_WORLD })
    await Promise.all([
      send('Runtime.enable'),
      bind(POST_MESSAGE_BINDING),
      bind(CLICK_BINDING),
      send('Page.addScriptToEvaluateOnNewDocument', {
        source: WITNESS_LISTENER_SCRIPT,
        worldName: WITNESS_WORLD,
        runImmediately: true,
      }),
    ])
  }

  /** The armed attestor over one OOPIF session. */
  const armOopif = async (session: CdpWitnessSession): Promise<void> => {
    if (execution.kind === 'unarmed') return
    const host = {
      send: (method: string, params?: Readonly<Record<string, unknown>>) =>
        session.send(method, params === undefined ? undefined : { ...params }),
      on: session.on,
    }
    // A frame whose binding never installed must never report a receipt either (a silent twin there is vacuous):
    // the failure rejects, so the witness listener is never instrumented on it (a `frame_uninstrumented` gap).
    const armed = await execution.attestor.attachToCdp(host, 'oopif')
    if (armed.kind === 'failed')
      throw new Error(`execution_attestor_install_failed: ${session.targetId}: ${armed.detail}`)
  }
  /** The attestor registers its listeners first, so the first `Runtime.enable` reports every context to both. */
  const instrumentOopif = async (session: CdpWitnessSession): Promise<void> => {
    const { targetId, url } = session
    try {
      await armOopif(session)
      await installListeners(session.send)
      if (session.frameId !== null) attachedFrames.add(session.frameId)
    } catch (err) {
      // Detached while still paused: it never ran a script, so it received no message and no click.
      if (session.run === 'never_ran') return
      // The frame still runs with its requests on the ledger; it just never reports a message or a click.
      const detail = err instanceof Error ? err.message : String(err)
      keep(gaps, { kind: 'frame_uninstrumented', targetId, url, detail })
      reportOopifFailure(targetId)(err)
    }
  }
  const consumer: CdpWitnessConsumer = {
    instrument: session =>
      session.target === 'page' ? installListeners(session.send) : instrumentOopif(session),
    onEvent,
    onDetached: session => {
      if (session.frameId !== null) frameGone(session.frameId)
    },
  }
  const over = (bus: CdpWitnessBus): CrossSiteCdpWitness => {
    const rootSend = bus.page.send

    const nodeAt = async (send: CdpSend, point: DocumentPoint): Promise<Json> => {
      await send('DOM.getDocument', { depth: 0 })
      const at = await send('DOM.getNodeForLocation', {
        x: point.x,
        y: point.y,
        includeUserAgentShadowDOM: false,
        ignorePointerEventsNone: false,
      })
      const backendNodeId = num(at.backendNodeId)
      return backendNodeId === null
        ? {}
        : { ...obj((await send('DOM.describeNode', { backendNodeId })).node), backendNodeId }
    }

    const hitTest = async (point: ViewportPoint): Promise<CrossSiteHitTest> => {
      const owner = await nodeAt(rootSend, await documentPointOf(rootSend, point))
      const ownerId = num(owner.backendNodeId)
      const frameId = str(owner.frameId)
      const child = frameId === null ? undefined : bus.children().find(c => c.frameId === frameId)
      if (
        owner.nodeName !== 'IFRAME' ||
        frameId === null ||
        ownerId === null ||
        child === undefined
      )
        return {
          kind: 'miss',
          stage: 'control',
          detail: `control_hit_${String(owner.nodeName ?? 'nothing').toLowerCase()}`,
        }
      const box = obj((await rootSend('DOM.getBoxModel', { backendNodeId: ownerId })).model)
      const [left = null, top = null] = list(box.content).map(num)
      if (left === null || top === null)
        return { kind: 'miss', stage: 'control', detail: 'control_box_unreadable' }
      // A box model is measured in the viewport, so the difference is a point of the iframe's own viewport.
      const framed = viewportPoint(point.x - left, point.y - top)
      const inner = await nodeAt(child.send, await documentPointOf(child.send, framed))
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
        controlRendering: await controlRenderingOf(child.send, innerId),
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

    const dispatchClick = async (point: ViewportPoint) => {
      const hit = await hitTest(point)
      const childFrameId = hit.kind === 'hit' ? hit.top.contentFrameId : null
      const preClickAttachedFrameId =
        childFrameId !== null && attachedFrames.has(childFrameId) ? childFrameId : null
      const embedderNavigationsAtClick = embedderTopLevelNavs
      const at = { x: point.x, y: point.y }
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
        point,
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
    const witnessContextOf = (child: CdpWitnessSession): number | null => {
      let latest: number | null = null
      for (const [key, frameId] of contextFrames) {
        const prefix = `${child.key}:`
        if (frameId === child.frameId && key.startsWith(prefix))
          latest = Number(key.slice(prefix.length))
      }
      return latest
    }

    const drain = async (signal: AbortSignal): Promise<WitnessDrain> => {
      const aborted = new Promise<void>(r => {
        if (signal.aborted) r()
        else signal.addEventListener('abort', () => r(), { once: true })
      })
      const attached = await bus.attachesSettled(signal)
      // One task turn in each OOPIF's witness world (page scripts cannot stall it). A rejection means the context is
      // already gone: the frame navigated, so its request already entered CDP; either outcome completes the flush.
      let unflushed = 0
      const flushEnded = (): void => void (unflushed -= 1)
      const flushes = bus.children().map(child => {
        const contextId = witnessContextOf(child)
        if (contextId === null) return Promise.resolve()
        unflushed += 1
        const expression = 'new Promise(r => setTimeout(r, 0))'
        return child
          .send('Runtime.evaluate', { expression, contextId, awaitPromise: true })
          .then(flushEnded, flushEnded)
      })
      await Promise.race([Promise.all(flushes), aborted])
      // An unfinished task turn may still issue a request the wire has not seen.
      const flushed = witnessDrainOf(unflushed > 0 ? ['wire'] : [])
      return mergeWitnessDrains([attached, flushed, await bus.drain(signal, () => true)])
    }

    return {
      requests: () =>
        bus.hops().map(hop => {
          const { requestId, target, exchange: ex, blockedCookies } = hop
          const attached = ex.attachedCookies
          return {
            requestId,
            target,
            url: ex.url === '' ? null : ex.url,
            method: ex.method === '' ? null : ex.method,
            attachedCookieNames:
              attached.kind === 'lossless' ? attached.cookies.map(c => c.name) : [],
            blockedCookies,
            extraInfoSeen: attached.kind === 'lossless',
            responder: responderOf(hop),
          }
        }),
      messageLog: () =>
        gaps.length === 0 && omitted === 0
          ? { kind: 'complete', messages: [...messages] }
          : { kind: 'partial', messages: [...messages], gaps: [...gaps], omitted },
      omitted: () => omitted + bus.omitted(),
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
  return { consumer, over }
}

function reportOopifFailure(targetId: string): (err: unknown) => void {
  return err =>
    process.emitWarning(
      `cross-site witness OOPIF ${targetId}: ${err instanceof Error ? err.message : String(err)}`,
      {
        code: 'KOVO_CROSS_SITE_OOPIF_WITNESS_GAP',
      },
    )
}

function assertNever(x: never): never {
  throw new TypeError(`unknown binding event ${JSON.stringify(x)}`)
}
