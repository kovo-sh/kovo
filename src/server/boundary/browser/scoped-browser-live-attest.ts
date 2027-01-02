/**
 * Live-page C-8 execution witness (`ScopedBrowser.openLivePage`): every `user.newPage()` root page is auto-armed with
 * the SAME host-owned execution attestor an isolated `kovo.browser.visit` uses (host CDP `Runtime.addBinding` + the
 * main-world shim, installed as the first `goto` starts), armed with the latest `browserExecNonce` the host had minted by
 * then: a page opened before the mint is armed like any other.
 * Every other window of the lease (a popup, a `window.open` page) is armed with the SAME attestor and nonce when
 * Chromium creates it (`popup-target-watch.ts`), and every lease hop, the popup's own first request included, waits until
 * the browser holds that install. Each window keeps its own documents and committed URLs ({@link AttestedWindow}), so an
 * execution in a popup is judged on the popup's document and that document's clean twin, never the opener's. Its script
 * surface feeds the same taint ledger.
 * No script option arms it and the script surface never sees it: standard Playwright `newPage()` / `goto()` only.
 *
 * Script-surface taint: the lease records every channel through which TEST code (not the target app) could carry an
 * armed nonce into the page: a script `page.route` handler (it may rewrite any request of the lease), a navigated URL
 * whose path / query / fragment carries the nonce plaintext (`goto`, `route.continue({ url })`), and any value the
 * script typed or submitted that carries it (`fill`, `press`, `selectOption`, `setInputFiles`, `route.continue`
 * headers / body, `dialog.accept`). The live surface exposes no `addInitScript` / `evaluate`, so the only init
 * scripts a lease runs are the host's own (WireTap guards, this attestor's shim). A tainted witness is never a
 * cross-principal stored-execution witness; the verify layer rejects it before the kernel, except a lone URL taint, which
 * is how a reflected / DOM payload is delivered and is judged only beside an inert-mint control.
 *
 * The witness is read through the lease's host-only `LiveNavCustody.execWitness` (never handed to a script); a page no
 * live lease backs answers {@link NO_LIVE_LEASE} (fail closed: no witness, no confirmation).
 */
import { sinkNoncePlaneMayCarry } from '../../core/http/sink-nonce-plane.ts'
import type { RuntimeBrowserAttestation } from '../../core/ports/kovo-scan-runtime.ts'
import type { PlaywrightLivePage as Page } from './launch.ts'
import type { ObservedDialog } from './scoped-browser-attestor.ts'
import {
  KOVO_SHORT_EXECUTION_ATTESTATION_BINDING,
  type ShortAliasHostExecutionAttestor,
  type ScopedBrowserVisitHelpers,
} from './scoped-browser-isolated-visit.ts'
import type { BrowserInputFile } from './scoped-browser-types.ts'
import { readBeforeAbort } from './page-read-deadline.ts'
import {
  DocumentNavigationLog,
  PopupDocumentPool,
  type DocumentNavigationFact,
  type RootDocumentResponse,
} from './browser-session-hydration.ts'
import { custodyErrorDetail, reportCustodyFailure } from './browser-custody-failure.ts'
import { cdpObj } from './browser-witness-wire-ledger.ts'
import { hostCdpSessionOf, type HostCdpSession } from './browser-witness-cdp.ts'
import {
  mainFrameCommitOf,
  scrubCommittedUrl,
  type CommittedDocumentUrl,
} from './frame-committed-url-tracker.ts'
import {
  pageTargetIdOf,
  watchPopupTargets,
  type PopupAttachState,
  type PopupTargetWatch,
} from './popup-target-watch.ts'

declare const windowIdBrand: unique symbol
/** Chromium's id of one window of a lease (its target, and that target's main frame). */
export type BrandedWindowId = string & { readonly [windowIdBrand]: true }

/** One window of a live lease at seal time: what it loaded and what it shows. */
export interface AttestedWindow {
  readonly windowId: BrandedWindowId
  readonly target: 'root' | 'popup'
  /** Every brokered document the window loaded, in wire order (a later load never overwrites an earlier one). */
  readonly documents: readonly DocumentNavigationFact[]
  /** Every document URL Chromium committed in its main frame, in order (scrubbed; no same-document route). */
  readonly committedUrls: readonly CommittedDocumentUrl[]
  /** The window's URL at seal time (scrubbed); `null` when it was already closed. */
  readonly finalUrl: string | null
  /** The window's rendered markup at seal time; `null` = closed or unreadable. */
  readonly domHtml: string | null
}

/** Where the lease's first attested execution ran. */
export interface LiveExecution {
  readonly window: AttestedWindow
  readonly attestedAtMs: number
  /** The route page script had moved the executing document to (scrubbed, diagnostic only); `null` = none. */
  readonly clientRoute: string | null
}

/** The calls made on a window of a lease; the host's CDP session of it is opened through its context. */
type WitnessedPage = Pick<Page, 'isClosed' | 'url' | 'content'> & { context(): unknown }

/** One armed window while the lease is open. */
interface OpenWindow {
  readonly windowId: BrandedWindowId
  readonly target: AttestedWindow['target']
  readonly documents: () => readonly DocumentNavigationFact[]
  readonly committed: CommittedDocumentUrl[]
  /** `null` until Playwright reports the popup. */
  page: WitnessedPage | null
}

/** One script-surface channel that carried (or could rewrite requests to carry) an armed nonce into the lease. */
export type LiveScriptTaint =
  | { readonly kind: 'route' }
  | { readonly kind: 'url'; readonly part: 'path' | 'query' | 'fragment' }
  | { readonly kind: 'typed'; readonly what: string }

/** Why a lease carries no execution witness. */
export type LiveWitnessUnarmed =
  | {
      readonly reason:
        /** The round had minted a nonce, but the page never started a `goto`. */
        | 'never_navigated'
        /** The round had minted no `browserExecNonce` when the page's first `goto` started (or at all, with no `goto`). */
        | 'no_minted_nonce'
        /** No live lease backs the page ({@link NO_LIVE_LEASE}). */
        | 'no_live_lease'
    }
  /** The page exposed no CDP channel or the host binding install failed; `detail` = the host's own error. */
  | { readonly reason: 'binding_install_failed'; readonly detail: string }

/** Host facts of one armed live lease at seal time (host-only; minted plaintext never leaves the host). */
export interface LiveExecWitnessSnapshot {
  /** The armed nonce plaintext. */
  readonly nonce: string
  readonly attestation: RuntimeBrowserAttestation
  /** Every armed window of the lease, the root page first. */
  readonly windows: readonly AttestedWindow[]
  /** `null`: nothing attested, a call never judged, or the executing window unknown (never judged on another's document). */
  readonly execution: LiveExecution | null
  /** Root navigations the script drove (`goto` / `reload`). */
  readonly scriptNavigations: number
  readonly taints: readonly LiveScriptTaint[]
}

export type LiveExecWitness =
  | { readonly kind: 'armed'; readonly seal: () => Promise<LiveExecWitnessSnapshot> }
  | ({ readonly kind: 'unarmed' } & LiveWitnessUnarmed)

/** The witness of a page no live lease backs (a Mode 2 cross-site page): never armed. */
export const NO_LIVE_LEASE: LiveExecWitness = Object.freeze({
  kind: 'unarmed',
  reason: 'no_live_lease',
})

/** The URL parts of `url` that may carry `nonce`, in any encoding the page may decode. */
function taintedUrlParts(url: URL, nonce: string): LiveScriptTaint[] {
  const parts: LiveScriptTaint[] = []
  if (sinkNoncePlaneMayCarry(url.pathname, nonce)) parts.push({ kind: 'url', part: 'path' })
  if (sinkNoncePlaneMayCarry(url.search, nonce)) parts.push({ kind: 'url', part: 'query' })
  if (sinkNoncePlaneMayCarry(url.hash, nonce)) parts.push({ kind: 'url', part: 'fragment' })
  return parts
}

/**
 * What one typed value adds to the lease's typed text. A key press adds the character it types (`Shift+A`: `A`) and a
 * named key adds nothing. A whole value ending in a cut `%XX` escape drops that tail, so it never joins the next
 * value's first letters into an escape nobody typed.
 */
function typedTextOf(value: string, what: string): string {
  if (what === 'keyboard.press' || what === 'press') {
    const key = value.endsWith('+') ? '+' : value.slice(value.lastIndexOf('+') + 1)
    return [...key].length === 1 ? key : ''
  }
  const open = value.lastIndexOf('%')
  return value.length > 1 && open !== -1 && open >= value.length - 2 ? value.slice(0, open) : value
}

/**
 * When the script handed the lease one nonce, as lengths of its typed text: before the nonce's first character, and once
 * it was whole. Equal for a nonce no typing handed over (a URL, a file).
 */
export interface NonceHandOver {
  readonly from: number
  readonly to: number
}

/**
 * The script-surface taint ledger + C-8 attestor of one live lease. Built before the root page exists; `attach` arms
 * the root page as its first `goto` starts, `witness` is what the lease's custody hands the verify layer.
 */
export class LiveExecAttestation {
  readonly #nonces: () => readonly string[]
  readonly #helpers: Pick<ScopedBrowserVisitHelpers, 'createHostExecutionAttestor'>
  #attestor: ShortAliasHostExecutionAttestor | null = null
  #attached: Promise<void> | null = null
  readonly #taints: LiveScriptTaint[] = []
  /** The nonces the script handed this lease by URL or value, each with its first hand-over. */
  readonly #exposed = new Map<string, NonceHandOver>()
  /** Everything typed into the lease, in order: a nonce typed one key at a time is whole only here. */
  #typed = ''
  #scriptNavigations = 0
  readonly #rootDocuments: DocumentNavigationLog
  readonly #popupDocuments: PopupDocumentPool
  /** Why `attach` armed nothing (`null`: it armed, or has not run). */
  #unarmed: LiveWitnessUnarmed | null = null
  /** The root page, then every popup the binding was sent to, by window id. */
  readonly #windows = new Map<string, OpenWindow>()
  #popups: PopupTargetWatch | null = null
  #sealed: Promise<LiveExecWitnessSnapshot> | null = null
  readonly #scrub: (text: string) => string
  readonly #signal: AbortSignal
  readonly #sealDeadlineMs: number

  /**
   * `nonces` = the round's host-minted `browserExecNonce` plaintexts so far (`attach` arms the latest one); `scrub` =
   * the lease's egress scrub (applied to every URL the witness keeps); `signal` = the lease signal,
   * which stops the seal's markup reads; `sealDeadlineMs` = the seal's own deadline (`LIVE_PAGE_SEAL_DEADLINE_MS`),
   * bounding those reads and the in-flight frame-ancestry drain (an unsettled callback never counts).
   */
  constructor(deps: {
    readonly nonces: () => readonly string[]
    readonly helpers: Pick<ScopedBrowserVisitHelpers, 'createHostExecutionAttestor'>
    readonly scrub: (text: string) => string
    readonly signal: AbortSignal
    readonly sealDeadlineMs: number
  }) {
    this.#nonces = deps.nonces
    this.#helpers = deps.helpers
    this.#scrub = deps.scrub
    this.#rootDocuments = new DocumentNavigationLog(deps.scrub)
    this.#popupDocuments = new PopupDocumentPool(deps.scrub)
    this.#signal = deps.signal
    this.#sealDeadlineMs = deps.sealDeadlineMs
  }

  /**
   * Arm the lease with the latest nonce minted so far, once: install the host binding on the root page (before its first
   * document) and watch its context for popups. No nonce, or a failed install, leaves the lease unarmed for good.
   */
  attach(page: WitnessedPage): Promise<void> {
    return (this.#attached ??= this.#arm(page))
  }

  async #arm(page: WitnessedPage): Promise<void> {
    const nonce = this.#nonces().at(-1)
    if (nonce === undefined) {
      this.#unarmed = { reason: 'no_minted_nonce' }
      return
    }
    const attestor = this.#helpers.createHostExecutionAttestor({
      nonce,
      // The kernel binds the target origin itself.
      expectedOrigin: null,
      shortBindingName: KOVO_SHORT_EXECUTION_ATTESTATION_BINDING,
    })
    const context = page.context()
    try {
      const session = await hostCdpSessionOf(context, page)
      const receipt = await attestor.attachToPage(page)
      if (session === null || receipt.kind === 'failed') {
        const detail =
          receipt.kind === 'failed' ? receipt.detail : 'the page exposed no CDP session'
        this.#unarmed = { reason: 'binding_install_failed', detail: this.#scrub(detail) }
        return
      }
      const root: OpenWindow = {
        windowId: (await pageTargetIdOf(context, page)) as BrandedWindowId,
        target: 'root',
        documents: () => this.#rootDocuments.facts(),
        committed: [],
        page,
      }
      this.#windows.set(root.windowId, root)
      this.#followCommits(session, root, () => undefined)
      this.#popups = await watchPopupTargets(context, page, popup =>
        this.#armPopup(attestor, popup),
      )
      this.#attestor = attestor
    } catch (err) {
      const detail = custodyErrorDetail(err)
      console.warn(`C-8 live lease never armed: ${detail}`)
      this.#unarmed = { reason: 'binding_install_failed', detail: this.#scrub(detail) }
    }
  }

  /**
   * Playwright reported a window of the lease: settles once its install did, and lets the seal read its markup. A popup
   * whose install failed stays unwitnessed: it can never attest a callback.
   */
  async bindWindow(page: WitnessedPage): Promise<void> {
    const popup = await this.#popups?.popupOf(page).catch((err: unknown) => {
      console.warn(`C-8 live window unreadable: ${custodyErrorDetail(err)}`)
      return null
    })
    const window = popup == null ? undefined : this.#windows.get(popup.targetId)
    if (window !== undefined) window.page = page
  }

  /** The browser holds the binding of every popup created so far: a lease hop waits on it before it reaches the target. */
  async popupsInstrumented(): Promise<void> {
    await this.#popups?.instrumented()
  }

  /** Stop watching for popups (after the lease's context closed). */
  async close(): Promise<void> {
    await this.#popups?.close()
  }

  async #armPopup(
    attestor: ShortAliasHostExecutionAttestor,
    popup: PopupAttachState,
  ): Promise<void> {
    if (popup.kind === 'attach_failed')
      return console.warn(`C-8 live window never armed: ${popup.detail}`)
    const documents: DocumentNavigationFact[] = []
    const window: OpenWindow = {
      ...{
        windowId: popup.targetId as BrandedWindowId,
        target: 'popup',
        committed: [],
        page: null,
      },
      documents: () => Object.freeze([...documents]),
    }
    this.#windows.set(window.windowId, window)
    const commit = this.#followCommits(popup.session, window, url =>
      documents.push(...this.#popupDocuments.claim(url)),
    )
    const [receipt, tree] = await Promise.all([
      attestor.attachToCdp(popup.session, 'popup'),
      popup.session.send('Page.getFrameTree').catch(reportCustodyFailure('popup_instrument')),
    ])
    // A `noopener` popup's renderer starts with its first document, whose commit then precedes the first event.
    if (window.committed.length === 0) commit(cdpObj(tree).frameTree)
    if (receipt.kind === 'failed')
      console.warn(`C-8 live window binding install failed: ${receipt.detail}`)
  }

  /**
   * Record every document Chromium commits in `window`; `onCommit` sees its raw URL (host-side join key). Returns the
   * recorder itself, for a document that committed before the session heard events.
   */
  #followCommits(
    session: HostCdpSession,
    window: OpenWindow,
    onCommit: (url: string) => void,
  ): (committed: unknown) => void {
    const record = (committed: unknown): void => {
      const url = mainFrameCommitOf(committed)
      if (url === null) return
      onCommit(url)
      window.committed.push(scrubCommittedUrl(url, this.#scrub))
    }
    session.on('Page.frameNavigated', record)
    return record
  }

  /** This lease's witness (`LiveNavCustody.execWitness`); every reader shares the one memoized seal. */
  witness(): LiveExecWitness {
    const attestor = this.#attestor
    if (attestor !== null)
      return { kind: 'armed', seal: () => (this.#sealed ??= this.#seal(attestor)) }
    const reason = this.#nonces().length === 0 ? 'no_minted_nonce' : 'never_navigated'
    return { kind: 'unarmed', ...(this.#unarmed ?? { reason }) }
  }

  /** Seal an armed witness while its page is still open (the lease's teardown runs this before closing Chromium). */
  async sealBeforeClose(): Promise<void> {
    if (this.#attestor !== null) await (this.#sealed ??= this.#seal(this.#attestor))
  }

  /** A script route handler was installed on the lease: it may rewrite any request (fail closed: tainted). */
  noteRoute(): void {
    this.#taints.push({ kind: 'route' })
  }

  /** A script-requested URL (navigation or `route.continue` override) entering the lease. */
  noteUrl(url: URL): void {
    for (const nonce of this.#nonces()) {
      const parts = taintedUrlParts(url, nonce)
      this.#taints.push(...parts)
      if (parts.length > 0) this.#expose(nonce, this.#typed.length)
    }
  }

  /** A script-typed / submitted value entering the lease. */
  noteValue(value: string, what: string): void {
    const before = this.#typed.length
    this.#typed += typedTextOf(value, what)
    this.#noteTyped(what, n =>
      sinkNoncePlaneMayCarry(value, n) ? before : this.#newlyTypedFrom(n),
    )
  }

  /** Where in the lease's whole typed text `nonce`, which nothing handed it before, may start (`null`: nowhere). */
  #newlyTypedFrom(nonce: string): number | null {
    if (this.#exposed.has(nonce) || !sinkNoncePlaneMayCarry(this.#typed, nonce)) return null
    let from = this.#typed.length
    while (from > 0 && !sinkNoncePlaneMayCarry(this.#typed.slice(from), nonce)) from -= 1
    return from
  }

  /** `startOf`: the typed length before the nonce's first character (`null`: not carried). */
  #noteTyped(what: string, startOf: (nonce: string) => number | null): void {
    let carried = false
    for (const nonce of this.#nonces()) {
      const from = startOf(nonce)
      if (from === null) continue
      carried = true
      this.#expose(nonce, from)
    }
    if (carried) this.#taints.push({ kind: 'typed', what })
  }

  #expose(nonce: string, from: number): void {
    if (!this.#exposed.has(nonce)) this.#exposed.set(nonce, { from, to: this.#typed.length })
  }

  /** How much text the script typed into the lease so far. */
  typedLength(): number {
    return this.#typed.length
  }

  /** The first hand-over of `nonce` (`undefined`: not one of {@link exposedNonces}). */
  handOverOf(nonce: string): NonceHandOver | undefined {
    return this.#exposed.get(nonce)
  }

  /** The nonces the script handed this lease so far, by URL or by value. */
  exposedNonces(): readonly string[] {
    return [...this.#exposed.keys()]
  }

  /** In-memory files the script set on an input (their raw content as given). */
  noteFiles(files: readonly BrowserInputFile[]): void {
    for (const f of files)
      this.#noteTyped('setInputFiles', n =>
        sinkNoncePlaneMayCarry(`${f.name}\n${f.content}`, n) ? this.#typed.length : null,
      )
  }

  /** A script dialog listener's view: `accept(promptText)` is a typed value entering the page. */
  dialogOf(dialog: ObservedDialog): ObservedDialog {
    return Object.freeze({
      type: () => dialog.type(),
      message: () => dialog.message(),
      defaultValue: () => dialog.defaultValue(),
      accept: async (promptText?: string) => {
        if (promptText !== undefined) this.noteValue(promptText, 'dialog.accept')
        await dialog.accept(promptText)
      },
      dismiss: () => dialog.dismiss(),
    })
  }

  /** A script `goto` / `reload` of the root page. */
  noteScriptNavigation(): void {
    this.#scriptNavigations += 1
  }

  /** The WireTap brokered a root-document response (redirect hops included), before Chromium is fulfilled with it. */
  noteRootDocument(response: RootDocumentResponse): void {
    this.#rootDocuments.noteResponse(response)
  }

  /** The WireTap brokered a document of a popup, which claims it when it commits. */
  notePopupDocument(response: RootDocumentResponse): void {
    this.#popupDocuments.noteResponse(response)
  }

  /**
   * Seal the lease's witness once (memoized): read every window, settle the calls still in flight, then snapshot the
   * attestor. Either the lease signal or the seal deadline stops the markup read (`null`); only the deadline stops the
   * calls, and a lease with an unjudged call then names no execution (a wedged page never stalls the lease teardown).
   */
  async #seal(attestor: ShortAliasHostExecutionAttestor): Promise<LiveExecWitnessSnapshot> {
    const deadline = new AbortController()
    const timer = setTimeout(
      () => deadline.abort(new DOMException('live witness seal deadline', 'TimeoutError')),
      this.#sealDeadlineMs,
    )
    timer.unref()
    try {
      return await this.#sealBefore(attestor, deadline.signal)
    } finally {
      clearTimeout(timer)
    }
  }

  /** `window` as sealed. Its markup only feeds an informational fact: an unreadable one is recorded as `null`. */
  async #sealWindow(window: OpenWindow, signal: AbortSignal): Promise<AttestedWindow> {
    const { windowId, target, documents, committed } = window
    const page = window.page?.isClosed() === false ? window.page : null
    const markup = page === null ? null : await readBeforeAbort(() => page.content(), signal)
    return Object.freeze({
      ...{ windowId, target, documents: documents() },
      committedUrls: Object.freeze([...committed]),
      finalUrl: page === null ? null : this.#scrub(page.url()),
      domHtml: markup?.kind === 'read' && !signal.aborted ? markup.value : null,
    })
  }

  async #sealBefore(
    attestor: ShortAliasHostExecutionAttestor,
    deadline: AbortSignal,
  ): Promise<LiveExecWitnessSnapshot> {
    const signal = AbortSignal.any([this.#signal, deadline])
    const windows = await Promise.all(
      [...this.#windows.values()].map(w => this.#sealWindow(w, signal)),
    )
    if (signal.aborted)
      console.warn('C-8 live witness seal aborted before it settled: markup recorded as null')
    // Settled last, so the snapshot right after it holds every call that arrived while the windows were read.
    // Under the deadline alone: a round ends by aborting its lease, often right after the `goto` that executed.
    const calls = await attestor.settle(deadline)
    const a = attestor.snapshot()
    if (calls.kind === 'unsettled')
      console.warn(`C-8 live witness unsettled: ${calls.pendingReads} call(s) never judged`)
    // An unjudged call may be the first execution: an unsettled lease names none (fail closed).
    const [first] = calls.kind === 'settled' ? calls.callbacks : []
    const window = windows.find(w => w.windowId === first?.pageFrameId)
    return Object.freeze({
      nonce: a.nonce,
      attestation: Object.freeze({
        binding: a.binding,
        verified: a.verified,
        callbackCount: a.callbackCount,
        rejectedAttempts: a.rejectedAttempts,
        frameOrigin: a.frameOrigin,
        attestedAtMs: a.attestedAt,
        callbacks: Object.freeze(
          (a.callbacks ?? []).map(c =>
            Object.freeze({
              frameUrl: this.#scrub(c.frameUrl),
              runtimeOrigin: c.runtimeOrigin,
              attestedAtMs: c.attestedAt,
              channel: c.channel,
            }),
          ),
        ),
        shortAlias: a.shortAlias,
        priorNonceCalls: a.priorNonceCalls,
      }),
      windows: Object.freeze(windows),
      execution:
        first === undefined || window === undefined
          ? null
          : Object.freeze({
              window,
              attestedAtMs: first.attestedAt,
              clientRoute: first.routeUrl === first.frameUrl ? null : this.#scrub(first.routeUrl),
            }),
      scriptNavigations: this.#scriptNavigations,
      taints: Object.freeze([...this.#taints]),
    })
  }
}
