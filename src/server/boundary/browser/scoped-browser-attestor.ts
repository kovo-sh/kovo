/**
 * C-8 host execution attestor (`scoped-browser.ts` facade re-exports the runtime surface).
 *
 * Transport: the attached page's one host-held CDP session (`hostCdpSessionOf`, `browser-witness-cdp.ts`) registers a
 * host-minted raw `Runtime.addBinding` plus a main-world shim exposing the long binding (`name(nonce, sink)`) and the
 * 2-char tagged-template alias. Every call arrives as `Runtime.bindingCalled` carrying its `executionContextId`, which
 * is bound AT CALLBACK TIME to the context's `auxData.frameId` (`Runtime.executionContextCreated`). The invoking frame's
 * ancestry (URL chain + Chromium security origin) is then read by that frameId from `Page.getFrameTree`; a context
 * destroyed in between (frame detached / navigated: TOCTOU) or a frameId the tree no longer holds fails closed. The
 * frame is named by the document Chromium committed in it (`frame-committed-url-tracker.ts`), never by the route page
 * script moved it to since.
 *
 * Settled-nonce ledger (C94 M1, `scoped-browser-nonce-ledger.ts`): a run's earlier armed nonces (stored payloads from prior rounds) never count as a
 * rejected call. Each is relayed with its ledger standing so custody exempts it only when it settled strictly before
 * the navigation started; an unsettled (concurrent) nonce stays a quiesce breach.
 */
import { randomBytes } from 'node:crypto'
import { constantTimeStringEqual } from '../../safety-primitives.ts'
import { assertNever } from '../../run-status.ts'
import { HOST_EXECUTION_ATTESTATION_BUDGETS } from '../../core/budgets/run-safety-budgets-witness.ts'
import { hostCdpSessionOf, type HostCdpSession } from './browser-witness-cdp.ts'
import {
  cdpFrameUrl,
  committedUrlOf,
  FrameCommittedUrlTracker,
} from './frame-committed-url-tracker.ts'
import { cdpObj } from './browser-witness-wire-ledger.ts'
import type {
  ArmedNonceRefusal,
  JudgedBindingCall,
  PriorNonceLookup,
} from './scoped-browser-nonce-ledger.ts'
import type {
  AttestedCalls,
  BrowserAttestTarget,
  BrowserDomSinkTrace,
  BrowserExecutionAttestation,
  FrameBoundAttestedCallback,
  PlaywrightPage,
} from './scoped-browser-types.ts'
import type { RuntimeBrowserBindingAttachment } from '../../core/ports/kovo-scan-runtime.ts'
import { custodyErrorDetail } from './browser-custody-failure.ts'
import type { ShortAliasHostExecutionAttestor } from './scoped-browser-isolated-visit.ts'

/** Host-registered C-8 long binding name (the page-visible call `__kovoAttestExecution(nonce, sink)`). */
export const KOVO_EXECUTION_ATTESTATION_BINDING = '__kovoAttestExecution'

const ATTESTATION_SINK_TAG_RE = /^[A-Za-z0-9_.:-]{1,64}$/

/** Alias names `mintShortExecutionBindingName` can mint: `[a-z$]` head, `[a-z0-9]` tail. */
const SHORT_BINDING_RE = /^[a-z$][a-z0-9]$/

/** Shim channel tags on the raw binding payload (`[tag, args]`). */
const LONG_TAG = 0
const SHORT_TAG = 1

// ---------------------------------------------------------------------------------------------
// Host CDP session + callback-time execution-context -> frame binding
// ---------------------------------------------------------------------------------------------

/** Field of a CDP JSON object, `undefined` for a non-object. */
function cdpField(raw: unknown, key: string): unknown {
  return typeof raw === 'object' && raw !== null ? Reflect.get(raw, key) : undefined
}

type FailedAttachment = Extract<RuntimeBrowserBindingAttachment, { kind: 'failed' }>

const attachFailed = (reason: FailedAttachment['reason'], detail: string): FailedAttachment => ({
  kind: 'failed',
  reason,
  detail,
})

/** The attached page's one host CDP session; `null` (no channel, or a failed open) never installs the binding. */
async function attachedPageSession(
  page: PlaywrightPage,
): Promise<HostCdpSession | FailedAttachment> {
  const contextOf: unknown = Reflect.get(page, 'context')
  if (typeof contextOf !== 'function') return attachFailed('no_cdp_session', 'page has no context')
  try {
    const session = await hostCdpSessionOf(Reflect.apply(contextOf, page, []), page)
    return session ?? attachFailed('no_cdp_session', 'context exposes no CDP channel')
  } catch (err) {
    const failed = attachFailed('no_cdp_session', custodyErrorDetail(err))
    console.warn(`C-8 host CDP session unavailable: ${failed.detail}`)
    return failed
  }
}

/** One live execution context, bound to its frame when `Runtime.executionContextCreated` arrived. */
interface ContextFrame {
  readonly frameId: string
  readonly isDefault: boolean
  alive: boolean
}

/** `executionContextId -> auxData.frameId` map maintained from the host session's Runtime events. */
class ExecutionContextFrames {
  private readonly byId = new Map<number, ContextFrame>()

  created(params: unknown): void {
    const ctx = cdpField(params, 'context')
    const id = cdpField(ctx, 'id')
    const aux = cdpField(ctx, 'auxData')
    const frameId = cdpField(aux, 'frameId')
    if (typeof id !== 'number' || typeof frameId !== 'string' || frameId.length === 0) return
    this.byId.set(id, { frameId, isDefault: cdpField(aux, 'isDefault') === true, alive: true })
  }

  destroyed(params: unknown): void {
    const id = cdpField(params, 'executionContextId')
    if (typeof id !== 'number') return
    const ctx = this.byId.get(id)
    if (ctx !== undefined) ctx.alive = false
    this.byId.delete(id)
  }

  cleared(): void {
    for (const ctx of this.byId.values()) ctx.alive = false
    this.byId.clear()
  }

  /** The live main-world context a call came from, read synchronously at callback time; else `null`. */
  bind(executionContextId: unknown): ContextFrame | null {
    if (typeof executionContextId !== 'number') return null
    const ctx = this.byId.get(executionContextId)
    return ctx !== undefined && ctx.alive && ctx.isDefault ? ctx : null
  }
}

/** One `Page.getFrameTree` node: Chromium's own frame id, document URL (+ fragment) and raw security origin. */
interface HostFrameNode {
  readonly id: string
  readonly loaderId: string
  readonly url: string
  readonly securityOrigin: string
  readonly childFrames: readonly HostFrameNode[]
}

/** Strictly parse a CDP `FrameTree`; any malformed node yields `null` (the read fails closed). */
function parseHostFrameNode(raw: unknown): HostFrameNode | null {
  const frame = cdpField(raw, 'frame')
  const id = cdpField(frame, 'id')
  const loaderId = cdpField(frame, 'loaderId')
  const url = cdpFrameUrl(cdpObj(frame))
  const securityOrigin = cdpField(frame, 'securityOrigin')
  const rawChildren = cdpField(raw, 'childFrames') ?? []
  if (typeof id !== 'string' || typeof loaderId !== 'string') return null
  if (url === null || typeof securityOrigin !== 'string') return null
  if (!Array.isArray(rawChildren)) return null
  const childFrames: HostFrameNode[] = []
  for (const child of rawChildren) {
    const node = parseHostFrameNode(child)
    if (node === null) return null
    childFrames.push(node)
  }
  return { id, loaderId, url, securityOrigin, childFrames }
}

/** The path main frame -> `frameId`; `null` when absent or the id is not unique in the tree. */
function ancestryOf(root: HostFrameNode, frameId: string): HostFrameNode[] | null {
  const hits: HostFrameNode[][] = []
  const walk = (node: HostFrameNode, path: HostFrameNode[]): void => {
    const here = [...path, node]
    if (node.id === frameId) hits.push(here)
    for (const child of node.childFrames) walk(child, here)
  }
  walk(root, [])
  return hits.length === 1 ? (hits[0] ?? null) : null
}

/** Invoking frame ancestry bound to the callback's frameId: `unreadable` = detached / navigated / no tree. */
type FrameAncestry =
  | { readonly kind: 'attested'; readonly chain: readonly HostFrameNode[] }
  | { readonly kind: 'unreadable' }

const UNREADABLE: FrameAncestry = { kind: 'unreadable' }

/**
 * Read the callback-time frame's ancestry by frameId. The context must still be alive when the tree answers: a
 * `Runtime.executionContextDestroyed` delivered meanwhile (same ordered session) means the frame detached or
 * navigated after the call, so the tree may describe another document (TOCTOU) and the read fails closed.
 */
async function readFrameAncestry(
  session: HostCdpSession,
  ctx: ContextFrame,
): Promise<FrameAncestry> {
  let root: HostFrameNode | null
  try {
    root = parseHostFrameNode(cdpField(await session.send('Page.getFrameTree'), 'frameTree'))
  } catch (err) {
    console.warn(
      `C-8 host frame-tree read failed: ${err instanceof Error ? err.message : String(err)}`,
    )
    return UNREADABLE
  }
  if (root === null || !ctx.alive) return UNREADABLE
  const chain = ancestryOf(root, ctx.frameId)
  return chain === null ? UNREADABLE : { kind: 'attested', chain }
}

/** A canonical http(s) serialized origin; `"://"` (opaque), `"null"` or any other scheme is not. */
function isHttpOrigin(origin: string): boolean {
  const url = URL.parse(origin)
  return (
    url !== null && (url.protocol === 'http:' || url.protocol === 'https:') && url.origin === origin
  )
}

/**
 * URL-derived origin of the invoking frame over its attested ancestry: http(s) / `blob:` name their own (creator)
 * origin, `about:srcdoc` / `about:blank` inherit the parent's; `data:` / any other scheme / `blob:null` is opaque.
 */
function structuralOrigin(chain: readonly HostFrameNode[]): string | null {
  for (let i = chain.length - 1; i >= 0; i--) {
    const parsed = URL.parse(chain[i]?.url ?? '')
    if (parsed === null) return null
    if (
      parsed.protocol === 'http:' ||
      parsed.protocol === 'https:' ||
      parsed.protocol === 'blob:'
    ) {
      return isHttpOrigin(parsed.origin) ? parsed.origin : null
    }
    if (parsed.protocol !== 'about:') return null
  }
  return null
}

/**
 * The origin a nonce-matched call attests: the invoking frame's Chromium security origin must be an http(s) origin
 * (sandboxed / opaque execution never attests), agree with the URL-derived ancestry origin, and match the visit's
 * expected origin.
 */
function attestedOrigin(
  chain: readonly HostFrameNode[],
  expectedOrigin: string | null,
): string | null {
  const runtime = chain.at(-1)?.securityOrigin ?? ''
  if (!isHttpOrigin(runtime) || structuralOrigin(chain) !== runtime) return null
  return expectedOrigin === null || runtime === expectedOrigin ? runtime : null
}

/**
 * Main-world shim installed on every new document: both page-visible bindings forward `[tag, args]` to the raw host
 * binding. The alias takes only what a tagged template passes, judged as it is called: one argument, the frozen
 * 1-string template object with its own frozen `raw`. A page helper of the same 2-char name called with a string, or
 * with a plain array, presents nothing. The built-ins it judges with are captured before any page script runs.
 */
function bindingShimSource(rawName: string, longName: string, shortName: string | null): string {
  const alias = `
  const { isFrozen, hasOwn } = Object
  const { isArray } = Array
  const single = a => isArray(a) && isFrozen(a) && a.length === 1 && typeof a[0] === 'string'
  globalThis[${JSON.stringify(shortName)}] = function (t) {
    const genuine = arguments.length === 1 && single(t) && hasOwn(t, 'raw') && single(t.raw) && t.raw[0] === t[0]
    raw(stringify([${SHORT_TAG}, genuine ? [t[0]] : null]))
  }`
  return `(() => {
  const raw = globalThis[${JSON.stringify(rawName)}]
  if (typeof raw !== 'function') return
  const stringify = JSON.stringify
  const toArray = Array.from
  globalThis[${JSON.stringify(longName)}] = function () {
    let payload
    try { payload = stringify([${LONG_TAG}, toArray(arguments)]) } catch { payload = stringify([${LONG_TAG}, null]) }
    raw(payload)
  }${shortName === null ? '' : alias}
})()`
}

/** One well-formed call of a page-visible binding, by the binding it came through. */
type BindingChannel =
  | { readonly kind: 'long'; readonly nonce: string; readonly sink: unknown }
  | { readonly kind: 'short_template'; readonly nonce: string }

/** Decode one raw payload (`[tag, args]`); `null`: no nonce was presented the way its binding takes one. */
function decodeBindingPayload(payload: unknown): BindingChannel | null {
  if (typeof payload !== 'string') return null
  let parsed: unknown
  try {
    parsed = JSON.parse(payload)
  } catch {
    return null
  }
  if (!Array.isArray(parsed) || parsed.length !== 2) return null
  const [tag, args] = parsed as [unknown, unknown]
  if (!Array.isArray(args)) return null
  const [nonce, sink] = args as readonly unknown[]
  if (typeof nonce !== 'string') return null
  if (tag === LONG_TAG) return { kind: 'long', nonce, sink }
  return tag === SHORT_TAG ? { kind: 'short_template', nonce } : null
}

// ---------------------------------------------------------------------------------------------
// Attestor
// ---------------------------------------------------------------------------------------------

const FOREIGN_CALL: JudgedBindingCall = { kind: 'foreign_nonce' }

/** Mint a cryptographically random per-probe nonce on the host (never deterministic). */
export function mintExecutionAttestationNonce(): string {
  return `kovo_att_${randomBytes(16).toString('hex')}`
}

/**
 * Create a per-probe host-owned execution attestor. Client-side `console`, `document.title`, DOM markers and main-world
 * flags can never flip `verified` without presenting the exact host-minted nonce through the host CDP binding.
 */
export function createHostExecutionAttestor(options: {
  nonce?: string | undefined
  bindingName?: string
  expectedOrigin?: string | null
  /** Register a 2-char tagged-template alias (`KOVO_SHORT_EXECUTION_ATTESTATION_BINDING`) on attach. */
  shortBindingName?: string | undefined
  /** The run's settled-nonce ledger ({@link NO_PRIOR_NONCES} for a run-less visit). */
  priorNonces: PriorNonceLookup
  /** Host clock stamping each callback (`Date.now` for a visit; Mode 2: `crossSiteHostNow`, its wire records' axis). */
  now: () => number
}): ShortAliasHostExecutionAttestor {
  const providedNonce =
    typeof options.nonce === 'string' && options.nonce.trim().length >= 16
      ? options.nonce.trim()
      : null
  const nonce = providedNonce ?? mintExecutionAttestationNonce()
  const bindingName =
    options.bindingName && /^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(options.bindingName)
      ? options.bindingName
      : KOVO_EXECUTION_ATTESTATION_BINDING
  const shortBindingName =
    options.shortBindingName !== undefined &&
    SHORT_BINDING_RE.test(options.shortBindingName) &&
    options.shortBindingName !== bindingName
      ? options.shortBindingName
      : null
  const expectedOrigin = options.expectedOrigin
    ? (URL.parse(options.expectedOrigin)?.origin ?? null)
    : null
  const rawBindingName = `__kovo_raw_${randomBytes(12).toString('hex')}`

  let binding: RuntimeBrowserBindingAttachment | null = null
  let verified = false
  let callbackCount = 0
  let rejectedAttempts = 0
  let armedNonceRefused = 0
  const warnedRefusals = new Set<ArmedNonceRefusal>()
  let frameOrigin: string | null = null
  let attestedAt: number | null = null
  const attestedSinks: string[] = []
  let sinkTagsOmitted = 0
  const callbacks: FrameBoundAttestedCallback[] = []
  const prior = { settled: 0, unsettled: 0, latestSettledAtMs: null as number | null }
  let shortInstalled = false

  /** Nonce-matched calls awaiting their frame-ancestry read; drained before settling so none is dropped. */
  const inFlightReads = new Set<Promise<unknown>>()
  const trackRead = (read: Promise<unknown>): void => {
    inFlightReads.add(read)
    const untrack = (): void => {
      inFlightReads.delete(read)
    }
    read.then(untrack, untrack)
  }
  const frameBoundCallbacks = (): FrameBoundAttestedCallback[] => callbacks.map(c => ({ ...c }))
  /** Await every in-flight ancestry read (incl. ones arriving meanwhile) until `signal` aborts. */
  const settle = async (signal: AbortSignal): Promise<AttestedCalls> => {
    while (inFlightReads.size > 0 && !signal.aborted) {
      const reads = Promise.allSettled([...inFlightReads])
      await new Promise<void>(resolve => {
        const done = (): void => {
          signal.removeEventListener('abort', done)
          resolve()
        }
        signal.addEventListener('abort', done, { once: true })
        void reads.then(done)
      })
    }
    const pendingReads = inFlightReads.size
    return pendingReads > 0
      ? { kind: 'unsettled', pendingReads, callbacks: frameBoundCallbacks() }
      : { kind: 'settled', callbacks: frameBoundCallbacks(), armedNonceRefused }
  }

  const nonceMatches = (rawNonce: string): boolean =>
    rawNonce.length > 0 && constantTimeStringEqual(rawNonce, nonce)

  const acceptCall = (callback: FrameBoundAttestedCallback, sinkTag: string): void => {
    verified = true
    callbackCount += 1
    if (frameOrigin === null) {
      frameOrigin = callback.runtimeOrigin
      attestedAt = callback.attestedAt
    }
    if (callbacks.length < HOST_EXECUTION_ATTESTATION_BUDGETS.maxCallbackTuples)
      callbacks.push(callback)
    if (!attestedSinks.includes(sinkTag)) {
      if (attestedSinks.length < HOST_EXECUTION_ATTESTATION_BUDGETS.maxSinkTags)
        attestedSinks.push(sinkTag)
      else sinkTagsOmitted += 1
    }
  }

  const commitBindingCall = (call: JudgedBindingCall): void => {
    switch (call.kind) {
      case 'foreign_nonce':
        rejectedAttempts += 1
        return
      case 'armed_nonce_refused':
        rejectedAttempts += 1
        armedNonceRefused += 1
        // Once per cause: page script decides how often it calls.
        if (!warnedRefusals.has(call.why)) console.warn(`C-8 armed-nonce call refused: ${call.why}`)
        warnedRefusals.add(call.why)
        return
      case 'prior':
        if (call.standing.kind === 'unsettled') prior.unsettled += 1
        else {
          prior.settled += 1
          prior.latestSettledAtMs = Math.max(
            prior.latestSettledAtMs ?? 0,
            call.standing.settledAtMs,
          )
        }
        return
      case 'accepted':
        acceptCall(call.callback, call.sinkTag)
        return
      default:
        assertNever(call, 'JudgedBindingCall')
    }
  }

  /** Judge one `Runtime.bindingCalled` at callback time: context -> frame binding, nonce, then ancestry origin. */
  const onBindingCalled = (
    session: HostCdpSession,
    target: BrowserAttestTarget,
    frames: ExecutionContextFrames,
    documents: FrameCommittedUrlTracker,
    params: unknown,
  ): void => {
    if (cdpField(params, 'name') !== rawBindingName) return
    const ctx = frames.bind(cdpField(params, 'executionContextId'))
    const at = options.now()
    const call = decodeBindingPayload(cdpField(params, 'payload'))
    if (call === null || (call.kind === 'short_template' && shortBindingName === null)) {
      commitBindingCall(FOREIGN_CALL)
      return
    }
    if (!nonceMatches(call.nonce)) {
      const standing = options.priorNonces.standingOf(call.nonce)
      commitBindingCall(standing === null ? FOREIGN_CALL : { kind: 'prior', standing })
      return
    }
    if (ctx === null) {
      commitBindingCall({ kind: 'armed_nonce_refused', why: 'context_unbound' })
      return
    }
    const document = documents.recordOf(ctx.frameId)
    const sink = call.kind === 'long' ? call.sink : undefined
    const sinkTag =
      typeof sink === 'string' && ATTESTATION_SINK_TAG_RE.test(sink) ? sink : 'binding:attested'
    const channel = call.kind === 'long' ? 'isolated_binding' : 'isolated_short_binding'
    trackRead(
      readFrameAncestry(session, ctx).then(ancestry => {
        const chain = ancestry.kind === 'attested' ? ancestry.chain : []
        const [pageFrame, frame] = [chain[0], chain.at(-1)]
        const frameUrl = frame === undefined ? null : committedUrlOf(document, frame)
        if (pageFrame === undefined || frame === undefined || frameUrl === null)
          return commitBindingCall({ kind: 'armed_nonce_refused', why: 'ancestry_unreadable' })
        const runtimeOrigin = attestedOrigin(chain, expectedOrigin)
        if (runtimeOrigin === null)
          return commitBindingCall({ kind: 'armed_nonce_refused', why: 'origin_not_admitted' })
        const callback: FrameBoundAttestedCallback = {
          ...{ frameUrl, runtimeOrigin, attestedAt: at, channel, target },
          ...{ frameId: ctx.frameId, pageFrameId: pageFrame.id, routeUrl: frame.url },
        }
        commitBindingCall({ kind: 'accepted', callback, sinkTag })
      }),
    )
  }

  /** The root page is the first `page` target attached; a later popup's receipt is its own caller's to judge. */
  const receiptOf = (
    target: BrowserAttestTarget,
    receipt: RuntimeBrowserBindingAttachment,
  ): RuntimeBrowserBindingAttachment => {
    if (target === 'page') binding ??= receipt
    return receipt
  }

  const snapshot = (): BrowserExecutionAttestation => ({
    binding: binding ?? attachFailed('never_attached', 'the host binding was never installed'),
    nonce,
    bindingName,
    verified,
    callbackCount,
    rejectedAttempts,
    armedNonceRefused,
    attestedSinks: [...attestedSinks],
    sinkTagsOmitted,
    frameOrigin,
    attestedAt,
    callbacks: callbacks.map(c => ({
      frameUrl: c.frameUrl,
      runtimeOrigin: c.runtimeOrigin,
      attestedAt: c.attestedAt,
      channel: c.channel,
    })),
    shortAlias: { status: shortInstalled ? 'intact' : 'unattached' },
    priorNonceCalls: { ...prior },
  })

  return {
    nonce,
    bindingName,
    shortBindingName,
    async attachToPage(page: PlaywrightPage): Promise<RuntimeBrowserBindingAttachment> {
      const session = await attachedPageSession(page)
      return 'kind' in session ? receiptOf('page', session) : this.attachToCdp(session, 'page')
    },
    async attachToCdp(
      session: HostCdpSession,
      target: BrowserAttestTarget,
    ): Promise<RuntimeBrowserBindingAttachment> {
      // Every listener is registered before the first send: `Runtime.enable` reports the existing contexts at once.
      const frames = new ExecutionContextFrames()
      const documents = new FrameCommittedUrlTracker(session)
      session.on('Runtime.executionContextCreated', params => frames.created(params))
      session.on('Runtime.executionContextDestroyed', params => frames.destroyed(params))
      session.on('Runtime.executionContextsCleared', () => frames.cleared())
      session.on('Runtime.bindingCalled', params =>
        onBindingCalled(session, target, frames, documents, params),
      )
      try {
        // One flight, in order: a popup's first document does not wait for these answers.
        const [, , , , tree] = await Promise.all([
          session.send('Runtime.enable'),
          session.send('Page.enable'),
          session.send('Runtime.addBinding', { name: rawBindingName }),
          session.send('Page.addScriptToEvaluateOnNewDocument', {
            source: bindingShimSource(rawBindingName, bindingName, shortBindingName),
            runImmediately: true,
          }),
          session.send('Page.getFrameTree'),
        ])
        documents.seed(cdpObj(tree).frameTree)
      } catch (err) {
        const failed = attachFailed('install_rejected', custodyErrorDetail(err))
        console.warn(`C-8 host binding install failed: ${failed.detail}`)
        return receiptOf(target, failed)
      }
      shortInstalled ||= shortBindingName !== null
      return receiptOf(target, { kind: 'attached' })
    },
    settle,
    snapshot,
    frameBoundCallbacks,
    verifySinks(input = {}): string[] {
      return buildVerifiedTraceSinks({
        attestation: snapshot(),
        executedSentinels: input.executedSentinels,
        title: input.title,
        domSinkTraces: input.domSinkTraces,
      })
    },
  }
}

/**
 * C-8: Build verified `trace.sinks` strictly from host-attested binding callbacks. Never maps unverified
 * `executedSentinels`, `document.title`, `console` messages, or main-world flags without a matching callback nonce.
 */
export function buildVerifiedTraceSinks(input: {
  attestation: BrowserExecutionAttestation | null | undefined
  executedSentinels?: readonly string[] | undefined
  title?: string | null | undefined
  domSinkTraces?: readonly BrowserDomSinkTrace[] | undefined
}): string[] {
  const att = input.attestation
  if (
    !att ||
    att.verified !== true ||
    att.callbackCount < 1 ||
    !att.nonce ||
    att.nonce.length < 16
  ) {
    return []
  }
  const sinks = new Set<string>()
  for (const tag of att.attestedSinks) {
    if (typeof tag === 'string' && ATTESTATION_SINK_TAG_RE.test(tag)) sinks.add(tag)
  }
  if (sinks.size === 0) sinks.add('binding:attested')
  // Only executedSentinels that match the host-minted nonce, and only after a host callback verified it.
  for (const sentinel of input.executedSentinels ?? []) {
    if (typeof sentinel !== 'string' || !sentinel) continue
    if (constantTimeStringEqual(sentinel, att.nonce)) {
      sinks.add('sentinel:attested')
      continue
    }
    const colonIdx = sentinel.lastIndexOf(':')
    if (colonIdx > 0) {
      const prefix = sentinel.slice(0, colonIdx)
      const suffix = sentinel.slice(colonIdx + 1)
      if (constantTimeStringEqual(suffix, att.nonce) && ATTESTATION_SINK_TAG_RE.test(prefix)) {
        sinks.add(`sentinel:${prefix}`)
      }
    }
  }
  return [...sinks]
}

export {
  attachPassiveDialogObserver,
  DIALOG_NONCE_SEEN_EVENT,
  type DialogNonceSeen,
  type ObservedDialog,
  type PassiveDialogObserver,
} from './scoped-browser-dialog-observer.ts'
