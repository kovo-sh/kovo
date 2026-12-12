import { randomBytes } from 'node:crypto'
import { containsDestructivePayload } from '../../../replay-spec.ts'
import { constantTimeStringEqual } from '../../safety-primitives.ts'
import { HOST_EXECUTION_ATTESTATION_BUDGETS } from '../../core/budgets/run-safety-budgets-witness.ts'
import type { Grant, RequestBroker } from '../transport/broker.ts'
import {
  formatChromiumSandboxError,
  isChromiumSandboxFailure,
  isInsecureNoSandboxEnabled,
  type PlaywrightChromiumLaunchOptions,
} from './launch.ts'
import { personaSecrets } from '../custody/vault.ts'
import { EgressGateway } from '../egress/gateway.ts'
import type { EgressLoopbackProxy } from '../egress/gateway.ts'
import { filterCookiesForOrigin, originLockInitScript } from './session-seed.ts'
import type { NamedSecret } from '../../redact.ts'
import type {
  BindingRuntimeOrigin,
  BrowserAttestedCallback,
  HostExecutionAttestor,
  PlaywrightBindingSource,
  BrowserExecutionAttestation,
  PlaywrightPage,
  BrowserDomSinkTrace,
  BrowserVisitRequest,
  AssetOriginScope,
  BrowserVisitResult,
  ScopedBrowserOptions,
  ShortBindingStatus,
} from './scoped-browser-types.ts'
import { isBrowserConnectPortAllowed } from './scoped-browser-launch-guards.ts'
import { classifyBrowserHttpRequest, isGrantedLoopbackOrigin } from './scoped-browser-request-policy.ts'
import { runIsolatedVisit } from './scoped-browser-isolated-visit.ts'
import type {
  IsolatedBrowserHost,
  ScopedBrowserVisitHelpers,
  ShortAliasHostExecutionAttestor,
  VisitLoopbackProxyParams,
} from './scoped-browser-isolated-visit.ts'

export type {
  BrowserSameSiteFetchRequest,
  BrowserSessionBundle,
  AssetOriginScope,
  BrowserInteractiveAction,
  BrowserDomSinkTrace,
  BrowserActionOutcome,
  BrowserVisitRequest,
  BrowserFormSummary,
  BrowserXhrRecord,
  BrowserPostMessageSummary,
  BrowserSelectorResult,
  BrowserFetchResult,
  BrowserRedirectSummary,
  BrowserExecutionAttestation,
  BrowserAttestedCallback,
  BindingRuntimeOrigin,
  BrowserVisitResult,
  PlaywrightBindingSource,
  PlaywrightBrowserLike,
  ScopedBrowserOptions,
  PlaywrightWebSocketRoute,
  HostExecutionAttestor,
  BrowserRequestClassification,
} from './scoped-browser-types.ts'
export {
  isBrowserConnectPortAllowed,
  installScopedBrowserEgressGuards,
  launchChromium,
  buildDomSinkHookScript,
} from './scoped-browser-launch-guards.ts'
export {
  BROWSER_HTTPONLY_COOKIE_PLACEHOLDER_PREFIX,
  BROWSER_AUTH_HEADER_PLACEHOLDER_PREFIX,
  BrowserWirePlaceholderVault,
} from './scoped-browser-wire-vault.ts'
export {
  resolvePersonaForBrowserRequest,
  isAssetOriginAllowed,
  isReadOnlyGraphqlOperation,
  classifyBrowserHttpRequest,
} from './scoped-browser-request-policy.ts'
export { formatChromiumSandboxError, isChromiumSandboxFailure, isInsecureNoSandboxEnabled }
export type { PlaywrightChromiumLaunchOptions }
export { filterCookiesForOrigin, originLockInitScript }

/** A cookie lifted from a persona session bundle; `httpOnly` is preserved for real hydration. */
export interface BrowserSeedCookie {
  name: string
  value: string
  domain: string
  path: string
  secure?: boolean
  httpOnly?: boolean
  sameSite?: 'Strict' | 'Lax' | 'None'
  expires?: number
}

// ---------------------------------------------------------------------------------------------
// C-8: Host-minted isolated-world callback attestation (`page.exposeBinding`)
// ---------------------------------------------------------------------------------------------

/** Host-registered Playwright `page.exposeBinding` callback name for isolated execution attestation. */
export const KOVO_EXECUTION_ATTESTATION_BINDING = '__kovoAttestExecution'

const ATTESTATION_SINK_TAG_RE = /^[A-Za-z0-9_.:-]{1,64}$/

/** Alias names `mintShortExecutionBindingName` can mint: `[a-z$]` head, `[a-z0-9]` tail. */
const SHORT_BINDING_RE = /^[a-z$][a-z0-9]$/

/**
 * A 1-element tagged-template strings array (`xy\`<nonce>\``, serialized by `exposeBinding` as `[nonce]`) yields its
 * one string; any other shape (plain string call, interpolated template, empty) yields `undefined` (rejected).
 */
function taggedTemplateNonce(raw: unknown): string | undefined {
  return Array.isArray(raw) && raw.length === 1 && typeof raw[0] === 'string' ? raw[0] : undefined
}

/**
 * In-page (main world) collision check, serialized by `page.evaluate`: the alias is still the host binding iff it is a
 * function distinct from, yet source-identical to, the long binding (both are the same `exposeBinding` wrapper). A page
 * global of that name (UMD / legacy script, a wrapper forwarding to a captured binding) fails it.
 */
function shortBindingIntactInPage(names: readonly [string, string]): boolean {
  const alias: unknown = Reflect.get(globalThis, names[0])
  const long: unknown = Reflect.get(globalThis, names[1])
  if (typeof alias !== 'function' || typeof long !== 'function' || alias === long) return false
  return Function.prototype.toString.call(alias) === Function.prototype.toString.call(long)
}


/** `url()` of a Playwright frame / page handle, or `''` when the handle exposes none. */
function handleUrl(handle: unknown): string {
  if (typeof handle !== 'object' || handle === null || !('url' in handle)) return ''
  if (typeof handle.url !== 'function') return ''
  const raw: unknown = handle.url()
  return typeof raw === 'string' ? raw : ''
}

/** A Playwright frame's `parentFrame()`, or `null` for a main frame / a handle without one. */
function parentFrameOf(frame: unknown): unknown {
  if (typeof frame !== 'object' || frame === null || !('parentFrame' in frame)) return null
  if (typeof frame.parentFrame !== 'function') return null
  const parent: unknown = frame.parentFrame()
  return parent ?? null
}

/** C-8 binding-call frame origin: `unnamed` = the source names no frame URL at all (legacy unbound callers). */
type BindingFrameOrigin =
  | { readonly kind: 'origin'; readonly origin: string }
  | { readonly kind: 'opaque' }
  | { readonly kind: 'unnamed' }

/**
 * The http(s) origin a C-8 binding call executes in. An http(s) frame: its own origin. A `blob:` frame: the creator
 * origin embedded in the blob URL (`blob:null/...` stays opaque). An `about:srcdoc` / `about:blank` frame inherits the
 * nearest ancestor's origin (walking `parentFrame()`, then the page URL). A `data:` frame (or any other scheme) runs in
 * an opaque origin by spec and derives none, so it can never attest the parent page's origin. URL evidence alone cannot
 * see sandbox flags (a sandboxed srcdoc / CSP-sandboxed document still names the parent / target origin), so it only
 * bounds the attested runtime origin ({@link callbackOrigin}).
 */
function bindingFrameOrigin(source: PlaywrightBindingSource | undefined): BindingFrameOrigin {
  let frame: unknown = source?.frame
  let url = handleUrl(frame)
  if (!url) return { kind: 'unnamed' }
  const seen = new Set<unknown>()
  for (;;) {
    if (/^(?:https?|blob):/i.test(url)) {
      let origin = 'null'
      try {
        origin = new URL(url).origin
      } catch {
        return { kind: 'opaque' }
      }
      return /^https?:\/\//.test(origin) ? { kind: 'origin', origin } : { kind: 'opaque' }
    }
    if (!/^about:/i.test(url)) return { kind: 'opaque' }
    seen.add(frame)
    const parent = parentFrameOf(frame)
    const next = parent !== null && !seen.has(parent) ? parent : source?.page
    if (next === undefined || next === null || seen.has(next)) return { kind: 'opaque' }
    frame = next
    url = handleUrl(next)
  }
}

/** A canonical http(s) serialized origin (`self.origin` of a tuple origin); `"null"` / any other scheme is opaque. */
function isHttpOrigin(origin: string): boolean {
  try {
    const url = new URL(origin)
    return (url.protocol === 'http:' || url.protocol === 'https:') && url.origin === origin
  } catch {
    return false
  }
}

/** One `Page.getFrameTree` node: Chromium's own record of a frame's document URL and security origin. */
interface HostFrameNode {
  /** `url` + `urlFragment`: the same form Playwright's `frame.url()` reports. */
  readonly url: string
  /** Raw security origin (`"://"` for an opaque / sandboxed origin). */
  readonly securityOrigin: string
  readonly childFrames: readonly HostFrameNode[]
}

/** The host-held CDP session of an attached page; page scripts (any world) can never reach or answer it. */
interface HostFrameTreeSession {
  send(method: 'Page.getFrameTree'): Promise<unknown>
}

/** Field of a CDP JSON object, `undefined` for a non-object. */
function cdpField(raw: unknown, key: string): unknown {
  return typeof raw === 'object' && raw !== null ? Reflect.get(raw, key) : undefined
}

/** Strictly parse a CDP `FrameTree`; any malformed node yields `null` (the read fails closed). */
function parseHostFrameNode(raw: unknown): HostFrameNode | null {
  const frame = cdpField(raw, 'frame')
  const url = cdpField(frame, 'url')
  const fragment = cdpField(frame, 'urlFragment')
  const securityOrigin = cdpField(frame, 'securityOrigin')
  const rawChildren = cdpField(raw, 'childFrames') ?? []
  if (typeof url !== 'string' || typeof securityOrigin !== 'string' || !Array.isArray(rawChildren)) return null
  const childFrames: HostFrameNode[] = []
  for (const child of rawChildren) {
    const node = parseHostFrameNode(child)
    if (node === null) return null
    childFrames.push(node)
  }
  return { url: url + (typeof fragment === 'string' ? fragment : ''), securityOrigin, childFrames }
}

/** The invoking frame's URL chain, main frame first (`parentFrame()` walk; a cycle yields `null`). */
function frameUrlChain(frame: unknown): string[] | null {
  const chain: string[] = []
  const seen = new Set<unknown>()
  for (let at: unknown = frame; at !== null; at = parentFrameOf(at)) {
    if (seen.has(at)) return null
    seen.add(at)
    chain.unshift(handleUrl(at))
  }
  return chain
}

/**
 * Open the attached page's host-side CDP session (`page.context().newCDPSession(page)`). `null` when the page exposes
 * no CDP channel: every runtime read on it is then `unreadable` (fails closed).
 */
async function openHostFrameTreeSession(page: PlaywrightPage): Promise<HostFrameTreeSession | null> {
  if (!('context' in page) || typeof page.context !== 'function') return null
  const context: unknown = page.context()
  if (typeof context !== 'object' || context === null) return null
  if (!('newCDPSession' in context) || typeof context.newCDPSession !== 'function') return null
  try {
    const session: unknown = await context.newCDPSession(page)
    if (typeof session !== 'object' || session === null) return null
    if (!('send' in session) || typeof session.send !== 'function') return null
    const send = session.send.bind(session)
    return { send: async method => send(method) }
  } catch (err) {
    console.warn(`C-8 host frame-tree session unavailable: ${err instanceof Error ? err.message : String(err)}`)
    return null
  }
}

/**
 * Host-side read of the invoking frame's security origin from Chromium's frame tree (CDP `Page.getFrameTree`), never
 * from main-world `self.origin` (a `[Replaceable]` attribute any page script can overwrite). Opaque origins
 * (`<iframe sandbox="allow-scripts">` incl. `about:srcdoc`, `CSP: sandbox allow-scripts`) read `"://"` and never
 * attest. The frame is located by its URL chain from the main frame; a missing / detached / navigated frame, an
 * ambiguous match (same-URL frames with differing origins), or no host session reads `unreadable` (fails closed).
 */
async function readRuntimeOrigin(
  session: HostFrameTreeSession | null,
  frame: unknown,
): Promise<BindingRuntimeOrigin> {
  const chain = frameUrlChain(frame)
  if (session === null || chain === null) return { kind: 'unreadable' }
  let root: HostFrameNode | null
  try {
    root = parseHostFrameNode(cdpField(await session.send('Page.getFrameTree'), 'frameTree'))
  } catch (err) {
    console.warn(`C-8 host frame-tree read failed: ${err instanceof Error ? err.message : String(err)}`)
    return { kind: 'unreadable' }
  }
  let level: readonly HostFrameNode[] = root !== null && root.url === chain[0] ? [root] : []
  for (const url of chain.slice(1)) level = level.flatMap(node => node.childFrames.filter(c => c.url === url))
  const origins = new Set(level.map(node => node.securityOrigin))
  const [origin] = origins
  return origins.size === 1 && origin !== undefined ? { kind: 'attested', origin } : { kind: 'unreadable' }
}

type CallbackOrigin =
  | { readonly kind: 'rejected' }
  | { readonly kind: 'accepted'; readonly origin: string | null; readonly runtimeOrigin: string | null }

const REJECTED: CallbackOrigin = { kind: 'rejected' }

/**
 * The origin a nonce-matched C-8 callback attests. The URL walk must not name an opaque / foreign origin; the host
 * runtime reading must be an http(s) origin agreeing with it (`"://"` / `"null"` = sandboxed/opaque execution never
 * attests). A source frame exposing `evaluate` (every real Playwright frame) without a reading fails closed; only a
 * structural handle with no `evaluate` settles on URL evidence alone (`runtimeOrigin: null`).
 */
function callbackOrigin(
  source: PlaywrightBindingSource | undefined,
  runtime: BindingRuntimeOrigin | undefined,
  expectedOrigin: string | null,
): CallbackOrigin {
  const structural = bindingFrameOrigin(source)
  if (structural.kind === 'opaque') return REJECTED
  if (runtime === undefined && typeof source?.frame?.evaluate === 'function') return REJECTED
  if (runtime?.kind === 'unreadable') return REJECTED
  const runtimeOrigin = runtime?.kind === 'attested' ? runtime.origin : null
  if (runtimeOrigin !== null && !isHttpOrigin(runtimeOrigin)) return REJECTED
  if (runtimeOrigin !== null && structural.kind === 'origin' && structural.origin !== runtimeOrigin) {
    return REJECTED
  }
  const origin = runtimeOrigin ?? (structural.kind === 'origin' ? structural.origin : null)
  if (origin !== null && expectedOrigin !== null && origin !== expectedOrigin) return REJECTED
  return { kind: 'accepted', origin, runtimeOrigin }
}

/** One binding call judged at arrival (clock + frame URL captured then, so a queued alias call commits unchanged). */
type JudgedBindingCall =
  | { readonly kind: 'rejected' }
  | {
      readonly kind: 'accepted'
      readonly origin: string | null
      readonly runtimeOrigin: string | null
      readonly frameUrl: string
      readonly at: number
      readonly sinkTag: string
    }

const REJECTED_CALL: JudgedBindingCall = { kind: 'rejected' }

/** Mint a cryptographically random per-probe nonce on the host (never deterministic). */
export function mintExecutionAttestationNonce(): string {
  return `kovo_att_${randomBytes(16).toString('hex')}`
}

/**
 * Create a per-probe host-owned execution attestor. Client-side `console`, `document.title`,
 * DOM markers, and main-world global flags (`window.__kovoDomCanary`, `Object.prototype.*`)
 * can never flip `verified` without presenting the exact host-minted nonce through `exposeBinding`.
 */
export function createHostExecutionAttestor(options: {
  nonce?: string | undefined
  bindingName?: string
  expectedOrigin?: string | null
  /** Register a 2-char tagged-template alias (`KOVO_SHORT_EXECUTION_ATTESTATION_BINDING`) on attach. */
  shortBindingName?: string | undefined
} = {}): ShortAliasHostExecutionAttestor {
  const providedNonce = typeof options.nonce === 'string' && options.nonce.trim().length >= 16
    ? options.nonce.trim()
    : null
  const nonce = providedNonce ?? mintExecutionAttestationNonce()
  const bindingName = options.bindingName && /^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(options.bindingName)
    ? options.bindingName
    : KOVO_EXECUTION_ATTESTATION_BINDING
  const shortBindingName =
    options.shortBindingName !== undefined && SHORT_BINDING_RE.test(options.shortBindingName) &&
    options.shortBindingName !== bindingName
      ? options.shortBindingName
      : null
  let expectedOrigin: string | null = null
  if (options.expectedOrigin) {
    try {
      expectedOrigin = new URL(options.expectedOrigin).origin
    } catch {
      expectedOrigin = null
    }
  }

  let verified = false
  let callbackCount = 0
  let rejectedAttempts = 0
  let frameOrigin: string | null = null
  let attestedAt: number | null = null
  const attestedSinks: string[] = []
  let sinkTagsOmitted = 0
  const callbacks: BrowserAttestedCallback[] = []
  let shortStatus: ShortBindingStatus = 'unattached'
  /** Nonce-matching, frame-admitted alias calls a `collided` check voided: the payload ran, the host refused it. */
  let shortVoidedCalls = 0
  /** Alias calls judged at arrival, awaiting the collision check (bounded by the registered callback-tuple ceiling). */
  const pendingShort: JudgedBindingCall[] = []

  const nonceMatches = (rawNonce: unknown): boolean =>
    typeof rawNonce === 'string' && rawNonce.length > 0 && constantTimeStringEqual(rawNonce, nonce)

  /** Judge one binding call at arrival time: nonce, then frame / runtime origin, host clock and frame URL. */
  const judgeBindingCall = (
    source: PlaywrightBindingSource | undefined,
    rawNonce: unknown,
    rawSink?: unknown,
    runtime?: BindingRuntimeOrigin,
  ): JudgedBindingCall => {
    if (!nonceMatches(rawNonce)) return REJECTED_CALL
    // Opaque (sandboxed `"null"`, `data:`, `blob:null`), unreadable, disagreeing, or foreign execution never attests.
    const origin = callbackOrigin(source, runtime, expectedOrigin)
    if (origin.kind === 'rejected') return REJECTED_CALL
    const sinkTag = typeof rawSink === 'string' && ATTESTATION_SINK_TAG_RE.test(rawSink)
      ? rawSink
      : 'binding:attested'
    return {
      kind: 'accepted',
      origin: origin.origin,
      runtimeOrigin: origin.runtimeOrigin,
      frameUrl: handleUrl(source?.frame),
      at: Date.now(),
      sinkTag,
    }
  }

  const commitBindingCall = (call: JudgedBindingCall): { attested: boolean } => {
    if (call.kind === 'rejected') {
      rejectedAttempts += 1
      return { attested: false }
    }
    const at = call.at
    verified = true
    callbackCount += 1
    // `frameOrigin` and `attestedAt` always name the SAME callback (no first-timestamp / last-origin drift).
    if (frameOrigin === null && call.origin !== null) {
      frameOrigin = call.origin
      attestedAt = at
    }
    attestedAt ??= at
    if (callbacks.length < HOST_EXECUTION_ATTESTATION_BUDGETS.maxCallbackTuples) {
      callbacks.push({ frameUrl: call.frameUrl, runtimeOrigin: call.runtimeOrigin, attestedAt: at })
    }
    if (!attestedSinks.includes(call.sinkTag)) {
      if (attestedSinks.length < HOST_EXECUTION_ATTESTATION_BUDGETS.maxSinkTags) attestedSinks.push(call.sinkTag)
      else sinkTagsOmitted += 1
    }
    return { attested: true }
  }

  const handleBindingCall = (
    source: PlaywrightBindingSource | undefined,
    rawNonce: unknown,
    rawSink?: unknown,
    runtime?: BindingRuntimeOrigin,
  ): { attested: boolean } => commitBindingCall(judgeBindingCall(source, rawNonce, rawSink, runtime))

  /**
   * Route one alias call (judged at arrival) by the collision state: `intact` commits it, `pending` queues it, and a
   * `collided` page or a full queue (the registered callback-tuple ceiling) fails it closed as a rejection.
   */
  const routeShortCall = (call: JudgedBindingCall): { attested: boolean } => {
    if (shortStatus === 'intact') return commitBindingCall(call)
    if (shortStatus === 'pending' && pendingShort.length < HOST_EXECUTION_ATTESTATION_BUDGETS.maxCallbackTuples) {
      pendingShort.push(call)
      return { attested: false }
    }
    rejectedAttempts += 1
    if (shortStatus === 'collided' && call.kind === 'accepted') shortVoidedCalls += 1
    return { attested: false }
  }

  const snapshot = (): BrowserExecutionAttestation => ({
    nonce,
    bindingName,
    verified,
    callbackCount,
    rejectedAttempts,
    attestedSinks: [...attestedSinks],
    sinkTagsOmitted,
    frameOrigin,
    attestedAt,
    callbacks: callbacks.map(c => ({ ...c })),
    shortAlias:
      shortStatus === 'collided'
        ? { status: 'collided', voidedCalls: shortVoidedCalls }
        : { status: shortStatus },
  })

  return {
    nonce,
    bindingName,
    shortBindingName,
    handleBindingCall,
    async attachToPage(page: PlaywrightPage): Promise<boolean> {
      if (typeof page.exposeBinding !== 'function') return false
      // Opened before any binding is exposed, so every callback reads the origin through the host session.
      const session = await openHostFrameTreeSession(page)
      await page.exposeBinding(bindingName, (source, rawNonce, rawSink) => {
        const frame = source?.frame
        // A wrong nonce rejects before any frame read; a structural handle with no `evaluate` settles synchronously.
        if (!nonceMatches(rawNonce) || typeof frame?.evaluate !== 'function') {
          return handleBindingCall(source, rawNonce, rawSink)
        }
        return readRuntimeOrigin(session, frame).then(runtime => handleBindingCall(source, rawNonce, rawSink, runtime))
      })
      if (shortBindingName !== null) {
        await page.exposeBinding(shortBindingName, (source, rawStrings) => {
          const aliasNonce = taggedTemplateNonce(rawStrings)
          const frame = source?.frame
          if (!nonceMatches(aliasNonce) || typeof frame?.evaluate !== 'function') {
            return routeShortCall(judgeBindingCall(source, aliasNonce))
          }
          return readRuntimeOrigin(session, frame).then(runtime =>
            routeShortCall(judgeBindingCall(source, aliasNonce, undefined, runtime)))
        })
        shortStatus = 'pending'
      }
      return true
    },
    async settleShortBinding(page: Pick<PlaywrightPage, 'evaluate'>): Promise<void> {
      if (shortStatus !== 'pending' || shortBindingName === null) return
      let intact: unknown = false
      try {
        intact = await page.evaluate(shortBindingIntactInPage, [shortBindingName, bindingName] as const)
      } catch (err) {
        // A detached / navigated-away page cannot prove the alias unshadowed: its queued callbacks fail closed.
        console.warn(`C-8 short binding collision check unreadable: ${err instanceof Error ? err.message : String(err)}`)
        intact = false
      }
      shortStatus = intact === true ? 'intact' : 'collided'
      const queued = pendingShort.splice(0)
      for (const call of queued) {
        if (shortStatus === 'intact') {
          commitBindingCall(call)
          continue
        }
        rejectedAttempts += 1
        if (call.kind === 'accepted') shortVoidedCalls += 1
      }
    },
    snapshot,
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
 * C-8: Build verified `trace.sinks` strictly from host-attested `exposeBinding` callbacks.
 * Never maps unverified `executedSentinels`, `document.title`, `console` messages, or
 * main-world global flags into `trace.sinks` without a matching host-minted binding callback nonce.
 */
export function buildVerifiedTraceSinks(input: {
  attestation: BrowserExecutionAttestation | null | undefined
  executedSentinels?: readonly string[] | undefined
  title?: string | null | undefined
  domSinkTraces?: readonly BrowserDomSinkTrace[] | undefined
}): string[] {
  const att = input.attestation
  if (!att || att.verified !== true || att.callbackCount < 1 || !att.nonce || att.nonce.length < 16) {
    return []
  }
  const sinks = new Set<string>()
  for (const tag of att.attestedSinks) {
    if (typeof tag === 'string' && ATTESTATION_SINK_TAG_RE.test(tag)) sinks.add(tag)
  }
  if (sinks.size === 0) sinks.add('binding:attested')

  // Only include executedSentinels that explicitly match the host-minted binding nonce
  // AND only after the host binding callback itself has already verified the nonce.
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

function collectSecrets(req: BrowserVisitRequest, grant: Grant): NamedSecret[] {
  const out: NamedSecret[] = []
  if (grant.personas) out.push(...personaSecrets(grant.personas))
  if (grant.secrets) out.push(...grant.secrets)
  if (req.secrets) out.push(...req.secrets)
  return out
}

function hasDestructiveInput(text: string): boolean {
  if (containsDestructivePayload(text)) return true
  try {
    const decoded = decodeURIComponent(text.replaceAll('+', ' '))
    if (decoded !== text && containsDestructivePayload(decoded)) return true
  } catch {
    const plusDecoded = text.replaceAll('+', ' ')
    if (plusDecoded !== text && containsDestructivePayload(plusDecoded)) return true
  }
  return false
}

/** Facade-pinned helpers handed to the visit/session sub-modules (they stay here: path-keyed clone/test pins). */
const SCOPED_BROWSER_VISIT_HELPERS: ScopedBrowserVisitHelpers = Object.freeze({
  hasDestructiveInput,
  collectSecrets,
  createHostExecutionAttestor,
  buildVerifiedTraceSinks,
  executionAttestationBinding: KOVO_EXECUTION_ATTESTATION_BINDING,
})

/** Broker-proxied browser: every visit is one-shot isolated (dedicated Chromium + context, torn down after). */
export class ScopedBrowser {
  private readonly broker: RequestBroker
  private readonly options: ScopedBrowserOptions
  /** In-flight isolated visits (each owns a Chromium + loopback proxy); entries leave the set when the visit settles. */
  private readonly inFlight = new Map<AbortController, Promise<unknown>>()
  private closed = false

  constructor(broker: RequestBroker, options: ScopedBrowserOptions = {}) {
    this.broker = broker
    this.options = options
  }

  private assetScopeFor(req: Pick<BrowserVisitRequest, 'assetOrigins'>): AssetOriginScope | undefined {
    const origins = [...(this.options.assetOrigins ?? []), ...(req.assetOrigins ?? [])]
    if (origins.length === 0 && !this.options.assetOriginAllowlist) return undefined
    return {
      ...(origins.length > 0 ? { origins } : {}),
      ...(this.options.assetOriginAllowlist ? { allowlist: this.options.assetOriginAllowlist } : {}),
    }
  }

  private async createVisitLoopbackProxy(params: VisitLoopbackProxyParams): Promise<EgressLoopbackProxy> {
    const { grant, tier, allowLocalLab, assetScope, wireVault, getBlockedOrigins } = params
    return await EgressGateway.createLoopbackProxy({
      allowLocalLab,
      // Same exact-origin loopback rule the WireTap classifier admits (no local-lab needed for a granted port).
      allowLoopbackOrigin: origin => isGrantedLoopbackOrigin(origin, o => grant.canRead(o)),
      // B5 rebind guard: only granted target origins (never asset/third-party names) may resolve non-public.
      allowLocalLabOrigin: origin => grant.canRead(origin),
      ...(grant.scopePolicy ? { scopePolicy: grant.scopePolicy } : {}),
      allowConnectPort: (port, hostname) => isBrowserConnectPortAllowed({
        port,
        hostname,
        grant,
        allowLocalLab,
        assetScope,
      }),
      allowOrigin: (origin, method, url) => {
        const decision = classifyBrowserHttpRequest({
          method: method === 'CONNECT' ? 'GET' : method,
          url: url.href,
          tier,
          canRead: o => grant.canRead(o),
          allowLocalLab,
          assetScope,
          scopePolicy: grant.scopePolicy,
        })
        if (decision.allowed) return true
        if (method === 'CONNECT' && allowLocalLab && url.protocol === 'https:') {
          const httpDecision = classifyBrowserHttpRequest({
            method: 'GET',
            url: url.href.replace(/^https:/i, 'http:'),
            tier,
            canRead: o => grant.canRead(o),
            allowLocalLab,
            assetScope,
            scopePolicy: grant.scopePolicy,
          })
          if (httpDecision.allowed) return true
        }
        return { allowed: false, reason: decision.reason ?? `Browser proxy denied origin "${origin}".` }
      },
      ...(wireVault
        ? {
            transformRequestHeaders: (url, headers) =>
              wireVault.substituteWireHeaders(url, headers, origin => grant.canRead(origin)),
          }
        : {}),
      ...(this.options.proxyResolveHost ? { resolveHost: this.options.proxyResolveHost } : {}),
      onDenied: event => {
        if (event.origin) getBlockedOrigins().add(event.origin)
        try { grant.audit('denied', event.origin || event.url) } catch { /* ignore */ }
      },
    })
  }

  private isolatedHost(): IsolatedBrowserHost {
    return {
      broker: this.broker,
      options: this.options,
      helpers: SCOPED_BROWSER_VISIT_HELPERS,
      assetScopeFor: req => this.assetScopeFor(req),
      createVisitLoopbackProxy: params => this.createVisitLoopbackProxy(params),
    }
  }

  /** One-shot isolated visit: dedicated Chromium + context behind a per-visit loopback proxy, torn down after. */
  async visitPage(req: BrowserVisitRequest, grant: Grant, signal: AbortSignal): Promise<BrowserVisitResult> {
    if (this.closed) throw new Error('ScopedBrowser was closed; no new browser visit can start.')
    const owner = new AbortController()
    const visit = runIsolatedVisit(this.isolatedHost(), req, grant, AbortSignal.any([signal, owner.signal]))
    this.inFlight.set(owner, visit)
    try {
      return await visit
    } finally {
      this.inFlight.delete(owner)
    }
  }

  /**
   * Owner teardown (`Execution.stop()`): rejects new visits, aborts every in-flight visit (its abort handler closes
   * that visit's Chromium + loopback proxy) and waits for them to settle. Idempotent.
   */
  async close(): Promise<void> {
    this.closed = true
    const visits = [...this.inFlight]
    this.inFlight.clear()
    for (const [owner] of visits) owner.abort(new Error('ScopedBrowser was closed during an in-flight visit.'))
    await Promise.allSettled(visits.map(([, visit]) => visit))
  }
}
