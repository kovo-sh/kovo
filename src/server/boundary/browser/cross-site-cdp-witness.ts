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
 *   element of the cross-site document (`iframeComputed`).
 * - `postMessage` witness: a listener in an isolated world (unreachable by page scripts) reports every `message` event
 *   through a world-scoped CDP binding with Chromium's own `e.isTrusted`; a script-dispatched event is `isTrusted: false`.
 */
import type { PlaywrightBrowserContext, PlaywrightLivePage } from './launch.ts'

// kovo-cap: physical:CROSS_SITE_CDP_WITNESS_RECORDS — per-session CDP request / OOPIF / postMessage records (surplus counted).
export const CROSS_SITE_CDP_MAX_RECORDS = 512

const WITNESS_WORLD = 'kovo-cross-site-witness'
const POST_MESSAGE_BINDING = '__kovoCrossSitePostMessage'
const POST_MESSAGE_LISTENER = `(() => {
  const report = globalThis[${JSON.stringify(POST_MESSAGE_BINDING)}];
  if (typeof report !== 'function') return;
  addEventListener('message', e => {
    report(JSON.stringify({ isTrusted: e.isTrusted === true, origin: String(e.origin), frameUrl: location.href, dataType: typeof e.data }));
  }, true);
})();`
const WITNESSED_EVENTS = [
  'Network.requestWillBeSent',
  'Network.requestWillBeSentExtraInfo',
  'Network.responseReceivedExtraInfo',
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
  readonly target: CdpWitnessTarget
}

export type CrossSiteHitTest =
  | {
      readonly kind: 'hit'
      readonly controlComputed: { readonly nodeName: 'IFRAME'; readonly frameId: string }
      readonly iframeComputed: { readonly nodeName: string; readonly elementId: string | null }
    }
  | { readonly kind: 'miss'; readonly stage: 'control' | 'iframe'; readonly detail: string }

export interface CrossSiteCdpWitness {
  requests(): readonly CdpExtraInfoRequest[]
  oopifTargets(): readonly CdpOopifTarget[]
  postMessages(): readonly CrossSitePostMessage[]
  /** Records past {@link CROSS_SITE_CDP_MAX_RECORDS} (counted, never kept). */
  omitted(): number
  /** Two-stage hit-test of the viewport point through the iframe owning a witnessed OOPIF. */
  hitTest(point: { readonly x: number; readonly y: number }): Promise<CrossSiteHitTest>
}

type Json = Record<string, unknown>
type CdpSend = (method: string, params?: Json) => Promise<Json>

const obj = (v: unknown): Json => (typeof v === 'object' && v !== null ? (v as Json) : {})
const str = (v: unknown): string | null => (typeof v === 'string' ? v : null)
const num = (v: unknown): number | null => (typeof v === 'number' ? v : null)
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
  readonly send: CdpSend
  /** The OOPIF's own main-frame id (`Page.getFrameTree`), matched against the owning iframe element. */
  frameId: string | null
}

function parsePostMessage(payload: string, target: CdpWitnessTarget): CrossSitePostMessage | null {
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
  return {
    isTrusted: r.isTrusted,
    origin,
    frameUrl,
    dataType: str(r.dataType) ?? 'unknown',
    target,
  }
}

/** Install the witness on `page` (call before the page navigates; every listener is host-side). */
export async function attachCrossSiteCdpWitness(
  context: PlaywrightBrowserContext,
  page: PlaywrightLivePage,
): Promise<CrossSiteCdpWitness> {
  const requests = new Map<string, MutableRequest>()
  const oopifs: CdpOopifTarget[] = []
  const messages: CrossSitePostMessage[] = []
  const children = new Map<string, ChildTarget>()
  const pending = new Map<string, { resolve: (v: Json) => void; reject: (e: Error) => void }>()
  let omitted = 0
  let seq = 0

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
  const onEvent = (target: CdpWitnessTarget, method: string, params: Json): void => {
    const requestId = str(params.requestId)
    if (method === 'Network.requestWillBeSent' && requestId !== null) {
      const r = requestOf(requestId, target)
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
      const observed = parsePostMessage(str(params.payload) ?? '', target)
      if (observed) keep(messages, observed)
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
    await send('Page.addScriptToEvaluateOnNewDocument', {
      source: POST_MESSAGE_LISTENER,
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
        const key = `${sessionId}:${id}`
        pending.set(key, { resolve, reject })
        const message = JSON.stringify({ id, method, params })
        rootSend('Target.sendMessageToTarget', { sessionId, message }).catch((err: unknown) => {
          pending.delete(key)
          reject(err instanceof Error ? err : new Error(String(err)))
        })
      })

  for (const event of WITNESSED_EVENTS) rootOn(event, params => onEvent('page', event, params))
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
      const waiter = pending.get(`${sessionId}:${id}`)
      pending.delete(`${sessionId}:${id}`)
      if (message.error !== undefined) waiter?.reject(new Error(JSON.stringify(message.error)))
      else waiter?.resolve(obj(message.result))
    } else {
      const method = str(message.method)
      if (method !== null) onEvent('oopif', method, obj(message.params))
    }
  })
  rootOn('Target.detachedFromTarget', params => {
    const sessionId = str(params.sessionId)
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
    const child: ChildTarget = { targetId, send, frameId: null }
    children.set(targetId, child)
    // Instrument BEFORE the OOPIF runs, then resume it; a failed instrumentation still resumes (recorded, never hung).
    void instrument(send)
      .then(async () => {
        child.frameId = str(obj(obj((await send('Page.getFrameTree')).frameTree).frame).id)
        keep(oopifs, { targetId, url: str(info.url) ?? '', instrumented: true })
      })
      .catch(err => {
        keep(oopifs, { targetId, url: str(info.url) ?? '', instrumented: false })
        reportOopifFailure(targetId)(err)
      })
      .finally(() => void resume().catch(reportOopifFailure(targetId)))
  })

  await instrument(rootSend)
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
    const frameId = str(owner.frameId)
    const child =
      frameId === null ? undefined : [...children.values()].find(c => c.frameId === frameId)
    if (owner.nodeName !== 'IFRAME' || frameId === null || child === undefined)
      return {
        kind: 'miss',
        stage: 'control',
        detail: `control_hit_${String(owner.nodeName ?? 'nothing').toLowerCase()}`,
      }
    const box = obj(
      (await rootSend('DOM.getBoxModel', { backendNodeId: owner.backendNodeId })).model,
    )
    const [left = 0, top = 0] = list(box.content).map(v => num(v) ?? 0)
    const inner = await nodeAt(child.send, point.x - left, point.y - top)
    const nodeName = str(inner.nodeName)
    if (nodeName === null || nodeName === 'HTML' || nodeName === '#document')
      return { kind: 'miss', stage: 'iframe', detail: 'iframe_hit_document_root' }
    const attrs = list(inner.attributes).map(a => String(a))
    const idAt = attrs.findIndex((a, i) => i % 2 === 0 && a === 'id')
    return {
      kind: 'hit',
      controlComputed: { nodeName: 'IFRAME', frameId },
      iframeComputed: { nodeName, elementId: idAt >= 0 ? (attrs[idAt + 1] ?? null) : null },
    }
  }

  return {
    requests: () =>
      [...requests.values()].map(r => ({ ...r, attachedCookieNames: [...r.attachedCookieNames] })),
    oopifTargets: () => [...oopifs],
    postMessages: () => [...messages],
    omitted: () => omitted,
    hitTest,
  }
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
