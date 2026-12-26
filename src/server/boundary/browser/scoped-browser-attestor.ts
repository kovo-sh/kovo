/**
 * C-8 host execution attestor (`scoped-browser.ts` facade re-exports the runtime surface).
 *
 * Transport: the attached page's one host-held CDP session (`hostCdpSessionOf`, `browser-witness-cdp.ts`) registers a
 * host-minted raw `Runtime.addBinding` plus a main-world shim exposing the long binding (`name(nonce, sink)`) and the
 * 2-char tagged-template alias. Every call arrives as `Runtime.bindingCalled` carrying its `executionContextId`, which
 * is bound AT CALLBACK TIME to the context's `auxData.frameId` (`Runtime.executionContextCreated`). The invoking frame's
 * ancestry (URL chain + Chromium security origin) is then read by that frameId from `Page.getFrameTree`; a context
 * destroyed in between (frame detached / navigated: TOCTOU) or a frameId the tree no longer holds fails closed.
 *
 * Settled-nonce ledger (C94 M1): a run's earlier armed nonces (stored payloads from prior rounds) never count as a
 * rejected call. Each is relayed with its ledger standing so custody exempts it only when it settled strictly before
 * the navigation started; an unsettled (concurrent) nonce stays a quiesce breach.
 */
import { randomBytes } from 'node:crypto'
import { constantTimeStringEqual } from '../../safety-primitives.ts'
import { HOST_EXECUTION_ATTESTATION_BUDGETS } from '../../core/budgets/run-safety-budgets-witness.ts'
import { hostCdpSessionOf, type HostCdpSession } from './browser-witness-cdp.ts'
import { readBeforeAbort, unreadReasonOf } from './page-read-deadline.ts'
import type {
  BrowserAttestTarget,
  BrowserBindingChannel,
  BrowserDomSinkTrace,
  BrowserExecutionAttestation,
  FrameBoundAttestedCallback,
  PlaywrightPage,
  ShortBindingStatus,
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
// Settled-nonce ledger (run-scoped; owned by `ScopedBrowser`)
// ---------------------------------------------------------------------------------------------

/** Ledger standing of a run's other armed nonce when a call presented it. */
export type PriorNonceStanding =
  | { readonly kind: 'settled'; readonly settledAtMs: number }
  | { readonly kind: 'unsettled' }

/** Read side of the ledger handed to one attestor: `null` = not an armed nonce of this run. */
export interface PriorNonceLookup {
  standingOf(rawNonce: string): PriorNonceStanding | null
}

/** A ledger with no armed nonces (a run-less visit): every foreign nonce stays a rejected call (fail closed). */
export const NO_PRIOR_NONCES: PriorNonceLookup = Object.freeze({ standingOf: () => null })

interface LedgerEntry {
  active: number
  settledAtMs: number | null
}

/**
 * Run-keyed ledger of every armed attestation nonce: armed while any visit carrying it is in flight, settled at the
 * host clock its last visit ended. Bounded by the registered `maxLedgerNonces` ceiling: the oldest run is evicted
 * whole (its nonces then read unknown, i.e. rejected calls: fail closed) with truncation telemetry.
 */
export class SettledNonceLedger {
  private readonly runs = new Map<string, Map<string, LedgerEntry>>()
  private size = 0

  /** Arm `nonce` for `runId` now; the returned `settle` (idempotent) records the host clock the visit ended. */
  arm(runId: string | undefined, nonce: string | undefined): { settle(): void } {
    if (runId === undefined || nonce === undefined || nonce.length === 0)
      return { settle: () => undefined }
    let run = this.runs.get(runId)
    let entry = run?.get(nonce)
    if (entry === undefined) {
      this.evictFor(runId)
      run = this.runs.get(runId) ?? new Map<string, LedgerEntry>()
      this.runs.set(runId, run)
      entry = { active: 0, settledAtMs: null }
      run.set(nonce, entry)
      this.size += 1
    }
    const held = entry
    held.active += 1
    held.settledAtMs = null
    let settled = false
    return {
      settle: () => {
        if (settled) return
        settled = true
        held.active -= 1
        if (held.active === 0) held.settledAtMs = Date.now()
      },
    }
  }

  /** The lookup of `runId`'s armed nonces other than `ownNonce` (constant-time compare per entry). */
  lookupFor(runId: string | undefined): PriorNonceLookup {
    if (runId === undefined) return NO_PRIOR_NONCES
    return {
      standingOf: rawNonce => {
        const run = this.runs.get(runId)
        if (run === undefined || rawNonce.length === 0) return null
        for (const [nonce, entry] of run) {
          if (!constantTimeStringEqual(rawNonce, nonce)) continue
          return entry.active > 0 || entry.settledAtMs === null
            ? { kind: 'unsettled' }
            : { kind: 'settled', settledAtMs: entry.settledAtMs }
        }
        return null
      },
    }
  }

  /** Owner teardown: drop every run. */
  clear(): void {
    this.runs.clear()
    this.size = 0
  }

  private evictFor(runId: string): void {
    while (this.size >= HOST_EXECUTION_ATTESTATION_BUDGETS.maxLedgerNonces) {
      const oldest = [...this.runs.keys()].find(id => id !== runId)
      const victim = oldest ?? runId
      const dropped = this.runs.get(victim)?.size ?? 0
      this.runs.delete(victim)
      this.size -= dropped
      console.warn(
        `C-8 settled-nonce ledger ceiling (${HOST_EXECUTION_ATTESTATION_BUDGETS.maxLedgerNonces}) evicted ` +
          `${dropped} nonce(s) of one run; their later calls count as rejected (fail closed).`,
      )
      if (dropped === 0) return
    }
  }
}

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
  readonly url: string
  readonly securityOrigin: string
  readonly childFrames: readonly HostFrameNode[]
}

/** Strictly parse a CDP `FrameTree`; any malformed node yields `null` (the read fails closed). */
function parseHostFrameNode(raw: unknown): HostFrameNode | null {
  const frame = cdpField(raw, 'frame')
  const id = cdpField(frame, 'id')
  const url = cdpField(frame, 'url')
  const fragment = cdpField(frame, 'urlFragment')
  const securityOrigin = cdpField(frame, 'securityOrigin')
  const rawChildren = cdpField(raw, 'childFrames') ?? []
  if (typeof id !== 'string' || typeof url !== 'string' || typeof securityOrigin !== 'string')
    return null
  if (!Array.isArray(rawChildren)) return null
  const childFrames: HostFrameNode[] = []
  for (const child of rawChildren) {
    const node = parseHostFrameNode(child)
    if (node === null) return null
    childFrames.push(node)
  }
  return {
    id,
    url: url + (typeof fragment === 'string' ? fragment : ''),
    securityOrigin,
    childFrames,
  }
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
 * binding. They come from ONE factory, so their source text is identical (the alias collision check relies on it).
 */
function bindingShimSource(rawName: string, longName: string, shortName: string | null): string {
  return `(() => {
  const raw = globalThis[${JSON.stringify(rawName)}]
  if (typeof raw !== 'function') return
  const stringify = JSON.stringify
  const toArray = Array.from
  const mk = tag => function () {
    let payload
    try { payload = stringify([tag, toArray(arguments)]) } catch { payload = stringify([tag, null]) }
    raw(payload)
  }
  globalThis[${JSON.stringify(longName)}] = mk(${LONG_TAG})
  ${shortName === null ? '' : `globalThis[${JSON.stringify(shortName)}] = mk(${SHORT_TAG})`}
})()`
}

/**
 * In-page (main world) collision check, serialized by `page.evaluate`: the alias is still the host shim iff it is a
 * function distinct from, yet source-identical to, the long binding. A page global of that name fails it.
 */
function shortBindingIntactInPage(names: readonly [string, string]): boolean {
  const alias: unknown = Reflect.get(globalThis, names[0])
  const long: unknown = Reflect.get(globalThis, names[1])
  if (typeof alias !== 'function' || typeof long !== 'function' || alias === long) return false
  return Function.prototype.toString.call(alias) === Function.prototype.toString.call(long)
}

/** A 1-element tagged-template strings array yields its one string; any other shape yields `undefined`. */
function taggedTemplateNonce(raw: unknown): string | undefined {
  return Array.isArray(raw) && raw.length === 1 && typeof raw[0] === 'string' ? raw[0] : undefined
}

/** One raw binding payload decoded: channel + presented nonce (+ sink tag on the long binding). */
interface DecodedCall {
  readonly channel: BrowserBindingChannel
  readonly nonce: string | undefined
  readonly sink: unknown
}

function decodeBindingPayload(payload: unknown): DecodedCall | null {
  if (typeof payload !== 'string') return null
  let parsed: unknown
  try {
    parsed = JSON.parse(payload)
  } catch {
    return null
  }
  if (!Array.isArray(parsed) || parsed.length !== 2) return null
  const [tag, args] = parsed as [unknown, unknown]
  const list: readonly unknown[] = Array.isArray(args) ? args : []
  if (tag === LONG_TAG) {
    const nonce = list[0]
    return {
      channel: 'isolated_binding',
      nonce: typeof nonce === 'string' ? nonce : undefined,
      sink: list[1],
    }
  }
  if (tag === SHORT_TAG) {
    return {
      channel: 'isolated_short_binding',
      nonce: taggedTemplateNonce(list[0]),
      sink: undefined,
    }
  }
  return null
}

// ---------------------------------------------------------------------------------------------
// Attestor
// ---------------------------------------------------------------------------------------------

/** One binding call judged at arrival (host clock captured at callback time). */
type JudgedBindingCall =
  | { readonly kind: 'rejected' }
  | { readonly kind: 'prior'; readonly standing: PriorNonceStanding }
  | {
      readonly kind: 'accepted'
      readonly channel: BrowserBindingChannel
      readonly origin: string
      readonly frameUrl: string
      readonly frameId: string
      readonly target: BrowserAttestTarget
      readonly at: number
      readonly sinkTag: string
    }

const REJECTED_CALL: JudgedBindingCall = { kind: 'rejected' }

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
  let frameOrigin: string | null = null
  let attestedAt: number | null = null
  const attestedSinks: string[] = []
  let sinkTagsOmitted = 0
  const callbacks: FrameBoundAttestedCallback[] = []
  const prior = { settled: 0, unsettled: 0, latestSettledAtMs: null as number | null }
  let shortStatus: ShortBindingStatus = 'unattached'
  /** Nonce-matching, frame-admitted alias calls a `collided` check voided: the payload ran, the host refused it. */
  let shortVoidedCalls = 0
  /** Alias calls judged at arrival, awaiting the collision check (bounded by the registered callback-tuple ceiling). */
  const pendingShort: JudgedBindingCall[] = []

  /** Nonce-matched calls awaiting their frame-ancestry read; drained before settling so none is dropped. */
  const inFlightReads = new Set<Promise<unknown>>()
  const trackRead = (read: Promise<unknown>): void => {
    inFlightReads.add(read)
    const untrack = (): void => {
      inFlightReads.delete(read)
    }
    read.then(untrack, untrack)
  }
  /** Await every in-flight ancestry read (incl. ones arriving meanwhile) until the visit deadline `signal` aborts. */
  const drainInFlightReads = async (signal: AbortSignal): Promise<void> => {
    while (inFlightReads.size > 0 && !signal.aborted) {
      const settled = Promise.allSettled([...inFlightReads])
      await new Promise<void>(resolve => {
        const done = (): void => {
          signal.removeEventListener('abort', done)
          resolve()
        }
        signal.addEventListener('abort', done, { once: true })
        void settled.then(done)
      })
    }
  }

  const nonceMatches = (rawNonce: string | undefined): boolean =>
    rawNonce !== undefined && rawNonce.length > 0 && constantTimeStringEqual(rawNonce, nonce)

  const commitBindingCall = (call: JudgedBindingCall): void => {
    if (call.kind === 'rejected') {
      rejectedAttempts += 1
      return
    }
    if (call.kind === 'prior') {
      if (call.standing.kind === 'unsettled') prior.unsettled += 1
      else {
        prior.settled += 1
        prior.latestSettledAtMs = Math.max(prior.latestSettledAtMs ?? 0, call.standing.settledAtMs)
      }
      return
    }
    verified = true
    callbackCount += 1
    if (frameOrigin === null) {
      frameOrigin = call.origin
      attestedAt = call.at
    }
    if (callbacks.length < HOST_EXECUTION_ATTESTATION_BUDGETS.maxCallbackTuples) {
      callbacks.push({
        frameUrl: call.frameUrl,
        runtimeOrigin: call.origin,
        attestedAt: call.at,
        channel: call.channel,
        frameId: call.frameId,
        target: call.target,
      })
    }
    if (!attestedSinks.includes(call.sinkTag)) {
      if (attestedSinks.length < HOST_EXECUTION_ATTESTATION_BUDGETS.maxSinkTags)
        attestedSinks.push(call.sinkTag)
      else sinkTagsOmitted += 1
    }
  }

  /**
   * Route one judged call: the long binding commits at once; an alias call commits when `intact`, queues while
   * `pending`, and fails closed when `collided` or the queue is full. Prior-nonce calls never attest: commit at once.
   */
  const routeCall = (channel: BrowserBindingChannel, call: JudgedBindingCall): void => {
    if (channel === 'isolated_binding' || call.kind === 'prior' || shortStatus === 'intact') {
      commitBindingCall(call)
      return
    }
    if (
      shortStatus === 'pending' &&
      pendingShort.length < HOST_EXECUTION_ATTESTATION_BUDGETS.maxCallbackTuples
    ) {
      pendingShort.push(call)
      return
    }
    rejectedAttempts += 1
    if (shortStatus === 'collided' && call.kind === 'accepted') shortVoidedCalls += 1
  }

  /** Judge one `Runtime.bindingCalled` at callback time: context -> frame binding, nonce, then ancestry origin. */
  const onBindingCalled = (
    session: HostCdpSession,
    target: BrowserAttestTarget,
    frames: ExecutionContextFrames,
    params: unknown,
  ): void => {
    if (cdpField(params, 'name') !== rawBindingName) return
    const ctx = frames.bind(cdpField(params, 'executionContextId'))
    const at = options.now()
    const call = decodeBindingPayload(cdpField(params, 'payload'))
    if (call === null) {
      rejectedAttempts += 1
      return
    }
    if (call.channel === 'isolated_short_binding' && shortBindingName === null) {
      rejectedAttempts += 1
      return
    }
    if (!nonceMatches(call.nonce)) {
      const standing = call.nonce === undefined ? null : options.priorNonces.standingOf(call.nonce)
      routeCall(call.channel, standing === null ? REJECTED_CALL : { kind: 'prior', standing })
      return
    }
    if (ctx === null) {
      routeCall(call.channel, REJECTED_CALL)
      return
    }
    const sinkTag =
      typeof call.sink === 'string' && ATTESTATION_SINK_TAG_RE.test(call.sink)
        ? call.sink
        : 'binding:attested'
    trackRead(
      readFrameAncestry(session, ctx).then(ancestry => {
        const origin =
          ancestry.kind === 'attested' ? attestedOrigin(ancestry.chain, expectedOrigin) : null
        const frameUrl = ancestry.kind === 'attested' ? (ancestry.chain.at(-1)?.url ?? '') : ''
        routeCall(
          call.channel,
          origin === null
            ? REJECTED_CALL
            : {
                ...{ kind: 'accepted', channel: call.channel, origin, frameUrl, at, sinkTag },
                ...{ frameId: ctx.frameId, target },
              },
        )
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
    shortAlias:
      shortStatus === 'collided'
        ? { status: 'collided', voidedCalls: shortVoidedCalls }
        : { status: shortStatus },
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
      session.on('Runtime.executionContextCreated', params => frames.created(params))
      session.on('Runtime.executionContextDestroyed', params => frames.destroyed(params))
      session.on('Runtime.executionContextsCleared', () => frames.cleared())
      session.on('Runtime.bindingCalled', params =>
        onBindingCalled(session, target, frames, params),
      )
      try {
        await session.send('Runtime.enable')
        await session.send('Page.enable')
        await session.send('Runtime.addBinding', { name: rawBindingName })
        await session.send('Page.addScriptToEvaluateOnNewDocument', {
          source: bindingShimSource(rawBindingName, bindingName, shortBindingName),
          runImmediately: true,
        })
      } catch (err) {
        const failed = attachFailed('install_rejected', custodyErrorDetail(err))
        console.warn(`C-8 host binding install failed: ${failed.detail}`)
        return receiptOf(target, failed)
      }
      if (shortBindingName !== null) shortStatus = 'pending'
      return receiptOf(target, { kind: 'attached' })
    },
    async settleShortBinding(
      page: Pick<PlaywrightPage, 'evaluate'>,
      signal: AbortSignal,
    ): Promise<void> {
      // Late-arriving ancestry reads commit (or queue) first, so the snapshot after settling never misses them.
      await drainInFlightReads(signal)
      if (shortStatus !== 'pending' || shortBindingName === null) return
      // A detached / navigated-away / wedged page (the check never settles before `signal` aborts) cannot prove the
      // alias unshadowed: its queued callbacks fail closed.
      const check = await readBeforeAbort(
        () => page.evaluate(shortBindingIntactInPage, [shortBindingName, bindingName] as const),
        signal,
      )
      if (check.kind !== 'read')
        console.warn(`C-8 short binding collision check unreadable: ${unreadReasonOf(check)}`)
      shortStatus = check.kind === 'read' && check.value === true ? 'intact' : 'collided'
      for (const call of pendingShort.splice(0)) {
        if (shortStatus === 'intact') {
          commitBindingCall(call)
          continue
        }
        rejectedAttempts += 1
        if (call.kind === 'accepted') shortVoidedCalls += 1
      }
    },
    snapshot,
    frameBoundCallbacks: () => callbacks.map(c => ({ ...c })),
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
