/**
 * Structural hydration quiescence + node-bound CDP CSP telemetry of one isolated visit (replaces the fixed post-load
 * sleep). Before navigation {@link attachHydrationCspProbe} subscribes to the page's host CDP session and tracks every
 * in-flight request (`Network.*`) and, on an attestation-armed visit, every `Audits.issueAdded` CSP issue. After the
 * interactive actions {@link awaitHydrationQuiesceAndCsp} runs ONE structural reveal (scroll to the document end,
 * open every closed `<details>`) identically on every arm (any hop it triggers still rides the WireTap, which aborts
 * non-safe ones), then repeats a DOM idle cycle until a cycle on a `complete` document sees zero mutations with zero
 * requests in flight. Explicitly delayed timers are invisible to it (callers keep `waitAfterLoadMs` for those). Every
 * wait is bounded by the visit's own `timeoutMs` minus the snapshot reserve; there is no other window or count cap.
 *
 * A CSP issue counts as `nonceNodeBlocked` ONLY when it is enforced and its `violatingNodeId` resolves (via
 * `DOM.describeNode`, which page script cannot intercept) to a node whose own attributes or own text carry the visit's
 * minted attestation nonce. The channel also counts each request origin's initiators, which
 * {@link withDeniedInitiators} joins onto the visit's refused origins. Telemetry only: none of it confirms, refutes or
 * gates a finding, or admits a request.
 */
import type { RuntimeBrowserSubresources } from '../../core/ports/kovo-scan-runtime.ts'
import type { FirestoreListening } from '../egress/lab-firestore-listening.ts'
import { hostCdpSessionOf, type HostCdpSession } from './browser-witness-cdp.ts'
import { cdpObj } from './browser-witness-wire-ledger.ts'
import type { BrowserCspTelemetry } from '../../core/ports/kovo-scan-runtime-browser.ts'
import type {
  BrowserHydrationQuiescence,
  BrowserHydrationReport,
  PlaywrightPage,
} from './scoped-browser-types.ts'

/** Visit budget kept back for the post-quiescence snapshot (the reserve the replaced settle window already held). */
const HYDRATION_SNAPSHOT_RESERVE_MS = 1_000

const HYDRATION_QUIESCED_COUNTER = 'coding_prove.browser.hydration_quiesced'
const HYDRATION_NOT_QUIESCED_COUNTER = 'coding_prove.browser.hydration_not_quiesced'
const XSS_CSP_BLOCKED_COUNTER = 'coding_prove.browser.xss_csp_blocked'
const CSP_NODE_UNRESOLVED_COUNTER = 'coding_prove.browser.csp_node_unresolved'

/**
 * CDP `Network.ResourceType` of a server-sent event stream: it never "finishes", so it cannot hold quiescence open
 * (WebSockets never emit `Network.requestWillBeSent` at all).
 */
const EVENT_STREAM_RESOURCE_TYPE = 'EventSource'

/** CDP `DOM.Node.nodeType` of a text node. */
const TEXT_NODE_TYPE = 3

/**
 * True when the described node itself carries `nonce`: an attribute value or one of its own text children (an inline
 * `<script>` body). Descendant elements never count, so an ancestor of the payload node never binds.
 */
function describedNodeCarriesNonce(node: unknown, nonce: string): boolean {
  const { attributes, children } = cdpObj(node)
  if (Array.isArray(attributes)) {
    for (let i = 1; i < attributes.length; i += 2) {
      const value: unknown = attributes[i]
      if (typeof value === 'string' && value.includes(nonce)) return true
    }
  }
  if (!Array.isArray(children)) return false
  return children.some(child => {
    const { nodeType, nodeValue: text } = cdpObj(child)
    return nodeType === TEXT_NODE_TYPE && typeof text === 'string' && text.includes(nonce)
  })
}

type DeniedInitiators = NonNullable<RuntimeBrowserSubresources['deniedInitiators']>[number]
type InitiatorCounts = Omit<DeniedInitiators, 'origin'>
const NO_REQUESTS: InitiatorCounts = { parser: 0, script: 0, other: 0 }

/** Host CDP channel of one visit: in-flight request ids, initiators per origin and node-bound CSP issue tallies. */
class CdpHydrationChannel {
  private readonly inflight = new Set<string>()
  /** The requests in which the page waits for news of the lab's Firestore, as long as it is open. */
  private readonly waits = new Map<string, { readonly method: string; readonly url: string }>()
  private readonly pending = new Set<Promise<void>>()
  private issues = 0
  private nonceNodeBlocked = 0
  private resolutionFailures = 0
  private readonly initiators = new Map<string, InitiatorCounts>()
  private readonly session: HostCdpSession
  private readonly nonce: string | null
  private readonly listening: FirestoreListening

  constructor(session: HostCdpSession, nonce: string | null, listening: FirestoreListening) {
    this.session = session
    this.nonce = nonce
    this.listening = listening
  }

  /** One that waits for news counts like any other but while it only listens: an answer that passed the host is not yet in the page. */
  inflightRequests(): number {
    const brings = [...this.waits.values()].filter(
      ({ method, url }) => !this.listening.onlyListens(method, url),
    )
    return this.inflight.size + brings.length
  }

  observeRequest(params: unknown): void {
    const { requestId: id, type, request, initiator } = cdpObj(params)
    const { method, url } = cdpObj(request)
    this.countInitiator(url, cdpObj(initiator).type)
    if (typeof id !== 'string' || type === EVENT_STREAM_RESOURCE_TYPE) return
    const asked = { method: String(method), url: String(url) }
    if (this.listening.awaitedBy(asked.method, asked.url) !== null) this.waits.set(id, asked)
    else this.inflight.add(id)
  }

  /** `parser` = document markup, `script` = a running script inserted it, anything else = `other`. */
  private countInitiator(url: unknown, type: unknown): void {
    const parsed = typeof url === 'string' ? URL.parse(url) : null
    if (parsed === null || (parsed.protocol !== 'http:' && parsed.protocol !== 'https:')) return
    const kind = type === 'parser' || type === 'script' ? type : 'other'
    const counts = this.initiators.get(parsed.origin) ?? NO_REQUESTS
    this.initiators.set(parsed.origin, { ...counts, [kind]: counts[kind] + 1 })
  }

  initiatorsOf(origin: string): InitiatorCounts {
    return this.initiators.get(origin) ?? NO_REQUESTS
  }

  observeSettled(params: unknown): void {
    const id = cdpObj(params).requestId
    if (typeof id !== 'string') return
    this.inflight.delete(id)
    this.waits.delete(id)
  }

  observeIssue(params: unknown): void {
    const issue = cdpObj(cdpObj(params).issue)
    if (issue.code !== 'ContentSecurityPolicyIssue') return
    this.issues += 1
    const details = cdpObj(cdpObj(issue.details).contentSecurityPolicyIssueDetails)
    const backendNodeId = details.violatingNodeId
    if (details.isReportOnly !== false || typeof backendNodeId !== 'number') return
    if (this.nonce === null) return
    const read = this.resolveNode(backendNodeId, this.nonce).finally(() => {
      this.pending.delete(read)
    })
    this.pending.add(read)
  }

  private async resolveNode(backendNodeId: number, nonce: string): Promise<void> {
    try {
      const described = await this.session.send('DOM.describeNode', { backendNodeId, depth: 1 })
      if (describedNodeCarriesNonce(cdpObj(described).node, nonce)) this.nonceNodeBlocked += 1
    } catch (err) {
      // A detached / unreadable violating node is counted (`unresolved`), never treated as bound.
      this.resolutionFailures += 1
      console.warn(`csp violating node unreadable: ${errorText(err)}`)
    }
  }

  /** Drain pending node reads until `window` closes; reads still pending then count as `unresolved`. */
  async settle(window: AbortSignal): Promise<BrowserCspTelemetry> {
    if (this.nonce === null) return { kind: 'unarmed' }
    if (this.pending.size > 0) await raced(Promise.allSettled([...this.pending]), window)
    return {
      kind: 'observed',
      issues: this.issues,
      nonceNodeBlocked: this.nonceNodeBlocked,
      unresolved: this.resolutionFailures + this.pending.size,
    }
  }
}

/** Whether the visit's CSP issues are read: `unavailable` = Chromium refused `Audits`, which costs the telemetry alone. */
type CspIssueFeed =
  | { readonly kind: 'ready' }
  | { readonly kind: 'unavailable'; readonly reason: string }

type HydrationCspProbe =
  | { readonly kind: 'cdp'; readonly channel: CdpHydrationChannel; readonly csp: CspIssueFeed }
  | { readonly kind: 'unavailable'; readonly reason: string }

/**
 * Attach the visit's hydration/CSP CDP channel before navigation. `nonce` is the visit's minted attestation nonce
 * (`null` = unarmed: no CSP listener, quiescence only), `listening` what its browser listens to at the lab's Firestore. A page without a CDP channel reports `unavailable`; a refused
 * `Audits.enable` leaves the request tracking of the visit attached.
 */
export async function attachHydrationCspProbe(
  context: unknown,
  page: object,
  nonce: string | null,
  listening: FirestoreListening,
): Promise<HydrationCspProbe> {
  try {
    const session = await hostCdpSessionOf(context, page)
    if (session === null) return { kind: 'unavailable', reason: 'cdp_session_unavailable' }
    const channel = new CdpHydrationChannel(session, nonce, listening)
    session.on('Network.requestWillBeSent', p => channel.observeRequest(p))
    session.on('Network.loadingFinished', p => channel.observeSettled(p))
    session.on('Network.loadingFailed', p => channel.observeSettled(p))
    await session.send('Network.enable')
    const csp: CspIssueFeed =
      nonce === null ? { kind: 'ready' } : await enableCspIssues(session, channel)
    return { kind: 'cdp', channel, csp }
  } catch (err) {
    return { kind: 'unavailable', reason: `cdp_attach_failed: ${errorText(err)}` }
  }
}

async function enableCspIssues(
  session: HostCdpSession,
  channel: CdpHydrationChannel,
): Promise<CspIssueFeed> {
  try {
    session.on('Audits.issueAdded', p => channel.observeIssue(p))
    await session.send('Audits.enable')
    return { kind: 'ready' }
  } catch (err) {
    return { kind: 'unavailable', reason: `audits_enable_failed: ${errorText(err)}` }
  }
}

/** The visit's CSP tallies, or why the host read none. */
async function cspTelemetryOf(
  probe: HydrationCspProbe,
  window: AbortSignal,
): Promise<BrowserCspTelemetry> {
  if (probe.kind === 'unavailable') return probe
  return probe.csp.kind === 'ready' ? probe.channel.settle(window) : probe.csp
}

/** `report` plus each refused origin's initiator split; unchanged when the visit has no CDP channel. */
export function withDeniedInitiators(
  probe: HydrationCspProbe,
  report: RuntimeBrowserSubresources,
): RuntimeBrowserSubresources {
  if (probe.kind !== 'cdp') return report
  const { channel } = probe
  const deniedInitiators = report.denied.map(({ origin }) => ({
    origin,
    ...channel.initiatorsOf(origin),
  }))
  return { ...report, deniedInitiators }
}

interface HydrationCycle {
  readonly revealed: number
  readonly mutations: number
  /** `document.readyState === 'complete'` at the cycle's end (every `load` handler has run). */
  readonly complete: boolean
}

/**
 * Runs inside the page: on `reveal`, scroll to the document end and open every closed `<details>`; then count DOM
 * mutations across two animation frames and one idle callback (which runs only once no task is queued).
 */
async function pageHydrationCycle(reveal: boolean): Promise<HydrationCycle> {
  let revealed = 0
  if (reveal) {
    for (const details of Array.from(document.querySelectorAll('details:not([open])'))) {
      ;(details as HTMLDetailsElement).open = true
      revealed += 1
    }
    const root = document.scrollingElement
    if (root !== null) window.scrollTo(0, root.scrollHeight)
  }
  let mutations = 0
  const observer = new MutationObserver(records => {
    mutations += records.length
  })
  observer.observe(document, {
    subtree: true,
    childList: true,
    attributes: true,
    characterData: true,
  })
  await new Promise<void>(done => requestAnimationFrame(() => requestAnimationFrame(() => done())))
  await new Promise<void>(done => requestIdleCallback(() => done()))
  mutations += observer.takeRecords().length
  observer.disconnect()
  return { revealed, mutations, complete: document.readyState === 'complete' }
}

function isHydrationCycle(value: unknown): value is HydrationCycle {
  const { revealed, mutations, complete } = cdpObj(value)
  return (
    typeof revealed === 'number' && typeof mutations === 'number' && typeof complete === 'boolean'
  )
}

type Raced<T> =
  | { readonly kind: 'value'; readonly value: T }
  | { readonly kind: 'failed'; readonly reason: string }
  | { readonly kind: 'aborted' }

/** `work` settled, or `aborted` the moment `signal` fires (the abandoned `work` settles into this handler). */
function raced<T>(work: Promise<T>, signal: AbortSignal): Promise<Raced<T>> {
  return new Promise(resolve => {
    const onAbort = () => resolve({ kind: 'aborted' })
    if (signal.aborted) onAbort()
    else signal.addEventListener('abort', onAbort, { once: true })
    work
      .then(
        value => resolve({ kind: 'value', value }),
        (err: unknown) => resolve({ kind: 'failed', reason: errorText(err) }),
      )
      .finally(() => signal.removeEventListener('abort', onAbort))
  })
}

function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}

type HydrationPage = Pick<PlaywrightPage, 'evaluate' | 'url' | 'waitForTimeout'>

async function quiesce(
  page: HydrationPage,
  probe: HydrationCspProbe,
  window: AbortSignal,
  startedAt: number,
): Promise<BrowserHydrationQuiescence> {
  const inflight = () => (probe.kind === 'cdp' ? probe.channel.inflightRequests() : 0)
  let cycles = 0
  let revealedDetails = 0
  let reveal = true
  while (!window.aborted) {
    // Yield a macrotask per cycle: the budget timer and CDP events always get to run between page reads.
    await new Promise<void>(next => setImmediate(next))
    // `String`: the document identity is compared by value (a structural page double may hand back a non-string).
    const documentUrl = String(page.url())
    const cycle = await raced(page.evaluate(pageHydrationCycle, reveal), window)
    if (cycle.kind === 'aborted') break
    if (cycle.kind === 'failed' || !isHydrationCycle(cycle.value)) {
      // A client-side navigation destroyed the cycle's document: the new document is revealed and quiesced afresh.
      if (String(page.url()) !== documentUrl) {
        reveal = true
        continue
      }
      const reason = cycle.kind === 'failed' ? cycle.reason : 'hydration_cycle_result_malformed'
      return { kind: 'unreadable', reason, elapsedMs: Date.now() - startedAt }
    }
    cycles += 1
    revealedDetails += cycle.value.revealed
    reveal = false
    if (cycle.value.complete && cycle.value.mutations === 0 && inflight() === 0) {
      const idle = { cycles, revealedDetails, elapsedMs: Date.now() - startedAt }
      return probe.kind === 'cdp'
        ? { kind: 'quiesced', ...idle }
        : { kind: 'dom_idle_network_unobserved', reason: probe.reason, ...idle }
    }
  }
  return {
    kind: 'budget_exhausted',
    cycles,
    revealedDetails,
    inflightRequests: inflight(),
    elapsedMs: Date.now() - startedAt,
  }
}

/**
 * Await structural hydration quiescence, then settle the node-bound CSP tallies, all within the visit budget
 * (`visitTimeoutMs` from `visitStartedAt`, minus {@link HYDRATION_SNAPSHOT_RESERVE_MS}) and the visit `deadline`.
 * `dwellMs` is the caller's explicit extra post-quiescence dwell (`0` = none), clipped to the same budget.
 */
export async function awaitHydrationQuiesceAndCsp(
  page: HydrationPage,
  probe: HydrationCspProbe,
  opts: {
    readonly deadline: AbortSignal
    readonly visitStartedAt: number
    readonly visitTimeoutMs: number
    readonly dwellMs: number
  },
): Promise<BrowserHydrationReport> {
  const startedAt = Date.now()
  const elapsed = startedAt - opts.visitStartedAt
  const budgetMs = Math.max(0, opts.visitTimeoutMs - elapsed - HYDRATION_SNAPSHOT_RESERVE_MS)
  const window = AbortSignal.any([opts.deadline, AbortSignal.timeout(budgetMs)])
  const quiescence = await quiesce(page, probe, window, startedAt)
  if (opts.dwellMs > 0) await raced(page.waitForTimeout(opts.dwellMs), window)
  return { quiescence, csp: await cspTelemetryOf(probe, window) }
}

/** The visit report's hydration/CSP counters (the grant projection relays them to the round's telemetry sink). */
export function emitHydrationTelemetry(
  report: BrowserHydrationReport,
  onCounter: (name: string, delta?: number) => void,
): void {
  const quiesced = report.quiescence.kind === 'quiesced'
  onCounter(quiesced ? HYDRATION_QUIESCED_COUNTER : HYDRATION_NOT_QUIESCED_COUNTER)
  if (report.csp.kind !== 'observed') return
  if (report.csp.nonceNodeBlocked > 0)
    onCounter(XSS_CSP_BLOCKED_COUNTER, report.csp.nonceNodeBlocked)
  if (report.csp.unresolved > 0) onCounter(CSP_NODE_UNRESOLVED_COUNTER, report.csp.unresolved)
}
