/**
 * Live-page C-8 execution witness (`ScopedBrowser.openLivePage`): every `user.newPage()` root page is auto-armed with
 * the SAME host-owned execution attestor an isolated `kovo.browser.visit` uses (host CDP `Runtime.addBinding` + the
 * main-world shim, installed before the first `goto`), armed with the round's latest host-minted `browserExecNonce`.
 * Every other window of the lease (a popup, a `window.open` page, `page.waitForEvent('popup')` /
 * `user.waitForEvent('page')`) is armed with the SAME attestor and nonce the moment Playwright surfaces it
 * ({@link LiveExecAttestation.armWindow}; Playwright surfaces a popup once its initial URL committed, so that first
 * document's synchronous scripts precede the binding: a recall gap, never a confirmation), and every lease hop waits
 * for pending window installs. Its script surface feeds the same taint ledger.
 * No script option arms it and the script surface never sees it: standard Playwright `newPage()` / `goto()` only.
 *
 * Script-surface taint: the lease records every channel through which TEST code (not the target app) could carry an
 * armed nonce into the page: a script `page.route` handler (it may rewrite any request of the lease), a navigated URL
 * whose path / query / fragment carries the nonce plaintext (`goto`, `route.continue({ url })`), and any value the
 * script typed or submitted that carries it (`fill`, `press`, `selectOption`, `setInputFiles`, `route.continue`
 * headers / body, `dialog.accept`). The live surface exposes no `addInitScript` / `evaluate`, so the only init
 * scripts a lease runs are the host's own (WireTap guards, this attestor's shim). A tainted witness is never a
 * cross-principal stored-execution witness; the verify layer rejects it before the kernel.
 *
 * Witnesses are looked up by the lease's host-only {@link LiveNavCustody} (never handed to a script); a custody no
 * real lease armed reads `unarmed` (fail closed: no witness, no confirmation).
 */
import type {
  RuntimeBrowserAttestation,
  RuntimeBrowserDocumentLoad,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { PlaywrightLivePage as Page } from './launch.ts'
import type { ObservedDialog } from './scoped-browser-attestor.ts'
import {
  KOVO_SHORT_EXECUTION_ATTESTATION_BINDING,
  type ShortAliasHostExecutionAttestor,
  type ScopedBrowserVisitHelpers,
} from './scoped-browser-isolated-visit.ts'
import type { LiveNavCustody } from './scoped-browser-live-page-types.ts'
import type { BrowserInputFile } from './scoped-browser-types.ts'
import { readBeforeAbort } from './page-read-deadline.ts'
import { documentHopOf } from './wire-tap-document-load.ts'

/** One script-surface channel that carried (or could rewrite requests to carry) an armed nonce into the lease. */
export type LiveScriptTaint =
  | { readonly kind: 'route' }
  | { readonly kind: 'url'; readonly part: 'path' | 'query' | 'fragment' }
  | { readonly kind: 'typed'; readonly what: string }

/** Why a lease carries no execution witness. */
export type LiveWitnessUnarmedReason =
  /** The round had minted no `browserExecNonce` when the page opened. */
  | 'no_minted_nonce'
  /** The page exposed no CDP channel or the host binding install failed. */
  | 'binding_install_failed'
  /** No live lease armed this custody (a structural custody never reaches a witness). */
  | 'no_live_lease'

/** Host facts of one armed live lease at seal time (host-only; minted plaintext never leaves the host). */
export interface LiveExecWitnessSnapshot {
  /** The armed nonce plaintext. */
  readonly nonce: string
  readonly attestation: RuntimeBrowserAttestation
  /** Every committed root main-frame document URL of the lease, in order (scrubbed like the visit's frame URLs). */
  readonly committedUrls: readonly string[]
  /** The page's URL at seal time (scrubbed); `null` when the page was already closed. */
  readonly finalUrl: string | null
  /** Root navigations the script drove (`goto` / `reload`). */
  readonly scriptNavigations: number
  /** The last brokered root document Chromium committed; `null` = none recorded. */
  readonly documentLoad: RuntimeBrowserDocumentLoad | null
  /** The live page's rendered markup at seal time; `null` = the page was closed or its markup unreadable. */
  readonly domHtml: string | null
  readonly taints: readonly LiveScriptTaint[]
}

export type LiveExecWitness =
  | { readonly kind: 'armed'; readonly seal: () => Promise<LiveExecWitnessSnapshot> }
  | { readonly kind: 'unarmed'; readonly reason: LiveWitnessUnarmedReason }

/** Host-only witness registry keyed by the lease's custody object (dropped with the lease). */
const WITNESS_OF_CUSTODY = new WeakMap<LiveNavCustody, LiveExecWitness>()

/** The execution witness a live lease armed for `custody`; a custody no lease registered reads `unarmed`. */
export function liveExecWitnessOf(custody: LiveNavCustody): LiveExecWitness {
  return WITNESS_OF_CUSTODY.get(custody) ?? { kind: 'unarmed', reason: 'no_live_lease' }
}

/** The URL parts of `url` carrying any of `nonces` (exact plaintext: only host handle substitution produces it). */
function taintedUrlParts(url: URL, nonces: readonly string[]): LiveScriptTaint[] {
  const carries = (text: string) => nonces.some(n => text.includes(n))
  const parts: LiveScriptTaint[] = []
  if (carries(url.pathname)) parts.push({ kind: 'url', part: 'path' })
  if (carries(url.search)) parts.push({ kind: 'url', part: 'query' })
  if (carries(url.hash)) parts.push({ kind: 'url', part: 'fragment' })
  return parts
}

/**
 * The script-surface taint ledger + C-8 attestor of one live lease. Built before the root page exists; `attach` arms
 * the root page before its first `goto`, `register` exposes the witness under the lease's custody.
 */
export class LiveExecAttestation {
  readonly #nonces: readonly string[]
  readonly #attestor: ShortAliasHostExecutionAttestor | null
  readonly #taints: LiveScriptTaint[] = []
  readonly #committed: string[] = []
  #scriptNavigations = 0
  #documentLoad: RuntimeBrowserDocumentLoad | null = null
  #unarmed: LiveWitnessUnarmedReason | null
  #page: Page | null = null
  /** Every window of the lease the binding was installed on (root + popups), with its install outcome. */
  readonly #windows = new Map<
    Page,
    { done: Promise<boolean>; state: 'pending' | 'armed' | 'failed' }
  >()
  #sealed: Promise<LiveExecWitnessSnapshot> | null = null
  readonly #scrub: (text: string) => string
  readonly #signal: AbortSignal
  readonly #sealDeadlineMs: number

  /**
   * `nonces` = the round's host-minted `browserExecNonce` plaintexts at open time (the latest one is armed); `scrub` =
   * the lease's egress scrub (applied to every URL the witness keeps); `signal` = the lease signal and
   * `sealDeadlineMs` = the seal's own deadline (`LIVE_PAGE_SEAL_DEADLINE_MS`), together bounding the seal's in-flight
   * frame-ancestry drain (an unsettled callback never counts), short-alias check and markup read.
   */
  constructor(deps: {
    readonly nonces: readonly string[]
    readonly helpers: Pick<ScopedBrowserVisitHelpers, 'createHostExecutionAttestor'>
    readonly scrub: (text: string) => string
    readonly signal: AbortSignal
    readonly sealDeadlineMs: number
  }) {
    const { nonces, helpers } = deps
    this.#scrub = deps.scrub
    this.#signal = deps.signal
    this.#sealDeadlineMs = deps.sealDeadlineMs
    this.#nonces = Object.freeze([...nonces])
    const nonce = nonces.at(-1)
    this.#unarmed = nonce === undefined ? 'no_minted_nonce' : null
    this.#attestor =
      nonce === undefined
        ? null
        : helpers.createHostExecutionAttestor({
            nonce,
            // The lease's origin is unknown before its first `goto`: the kernel binds the target origin itself.
            expectedOrigin: null,
            shortBindingName: KOVO_SHORT_EXECUTION_ATTESTATION_BINDING,
          })
  }

  /** Install the host binding on the root page (before any navigation); a failed install leaves the lease unarmed. */
  async attach(page: Page): Promise<void> {
    if (this.#attestor === null) return
    this.#page = page
    if (!(await this.#install(this.#attestor, page))) this.#unarmed = 'binding_install_failed'
  }

  /**
   * Arm a non-root window of the lease (popup / `window.open` page) with the same binding and nonce (once per page).
   * A failed install leaves only that window unwitnessed: it can never attest a callback (no confirmation from it).
   */
  async armWindow(page: Page): Promise<void> {
    if (this.#attestor !== null) await this.#install(this.#attestor, page)
  }

  /** Settles once every window install started so far settled: a lease hop waits on it, so no hop issued after a
   * popup surfaced (its own navigations included) is fulfilled before the popup's binding is in place. */
  async windowsArmed(): Promise<void> {
    await Promise.all([...this.#windows.values()].map(w => w.done))
  }

  #install(attestor: ShortAliasHostExecutionAttestor, page: Page): Promise<boolean> {
    const known = this.#windows.get(page)
    if (known !== undefined) return known.done
    const entry = {
      done: Promise.resolve(false),
      state: 'pending' as 'pending' | 'armed' | 'failed',
    }
    entry.done = attestor.attachToPage(page).then(
      ok => {
        entry.state = ok ? 'armed' : 'failed'
        return ok
      },
      (err: unknown) => {
        console.warn(
          `C-8 live window binding install failed: ${err instanceof Error ? err.message : String(err)}`,
        )
        entry.state = 'failed'
        return false
      },
    )
    this.#windows.set(page, entry)
    return entry.done
  }

  /** Expose this lease's witness under its host-only custody. */
  register(custody: LiveNavCustody): void {
    const attestor = this.#attestor
    const witness: LiveExecWitness =
      this.#unarmed !== null || attestor === null
        ? { kind: 'unarmed', reason: this.#unarmed ?? 'no_minted_nonce' }
        : { kind: 'armed', seal: () => (this.#sealed ??= this.#seal(attestor)) }
    WITNESS_OF_CUSTODY.set(custody, witness)
  }

  /** Seal an armed witness while its page is still open (the lease's teardown runs this before closing Chromium). */
  async sealBeforeClose(): Promise<void> {
    if (this.#unarmed === null && this.#attestor !== null)
      await (this.#sealed ??= this.#seal(this.#attestor))
  }

  /** A script route handler was installed on the lease: it may rewrite any request (fail closed: tainted). */
  noteRoute(): void {
    this.#taints.push({ kind: 'route' })
  }

  /** A script-requested URL (navigation or `route.continue` override) entering the lease. */
  noteUrl(url: URL): void {
    this.#taints.push(...taintedUrlParts(url, this.#nonces))
  }

  /** A script-typed / submitted value entering the lease. */
  noteValue(value: string, what: string): void {
    if (this.#nonces.some(n => value.includes(n))) this.#taints.push({ kind: 'typed', what })
  }

  /** In-memory files the script set on an input (their raw content as given). */
  noteFiles(files: readonly BrowserInputFile[]): void {
    for (const f of files) this.noteValue(`${f.name}\n${f.content}`, 'setInputFiles')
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

  /** Chromium committed a new root main-frame document at `url`. */
  noteCommitted(url: string): void {
    this.#committed.push(this.#scrub(url))
  }

  /**
   * The WireTap brokered a root document Chromium commits, recorded under `exchangeRef` (`null` = no run recorder: the
   * hop then carries no exchange id, never a fabricated one).
   */
  noteRootDocument(rawUrl: string, status: number, exchangeRef: string | null): void {
    const url = this.#scrub(rawUrl)
    this.#documentLoad = Object.freeze({
      url,
      finalUrl: url,
      status,
      hops: Object.freeze([Object.freeze(documentHopOf(url, status, exchangeRef))]),
    })
  }

  /**
   * Seal the lease's witness once (memoized): settle the short alias against the live page's own globals (a closed
   * page cannot prove it unshadowed, so its alias calls fail closed), then snapshot the attestor and the markup. The
   * lease signal or the seal deadline aborting first fails closed: unsettled callbacks never count, the alias reads
   * `collided` and the markup `null` (a wedged page never stalls the lease teardown).
   */
  async #seal(attestor: ShortAliasHostExecutionAttestor): Promise<LiveExecWitnessSnapshot> {
    const deadline = new AbortController()
    const timer = setTimeout(
      () => deadline.abort(new DOMException('live witness seal deadline', 'TimeoutError')),
      this.#sealDeadlineMs,
    )
    timer.unref()
    try {
      return await this.#sealBefore(attestor, AbortSignal.any([this.#signal, deadline.signal]))
    } finally {
      clearTimeout(timer)
    }
  }

  /** `evaluate` over every non-failed window of the lease: `true` only when every window answers `true`. */
  #everyWindow(): Pick<Page, 'evaluate'> {
    const windows = [...this.#windows].filter(([, w]) => w.state !== 'failed').map(([p]) => p)
    const evaluate = async (fn: Parameters<Page['evaluate']>[0], arg?: unknown) => {
      const answers = await Promise.all(windows.map(w => w.evaluate(fn, arg)))
      return answers.length > 0 && answers.every(a => a === true)
    }
    return { evaluate: evaluate as Page['evaluate'] }
  }

  async #sealBefore(
    attestor: ShortAliasHostExecutionAttestor,
    signal: AbortSignal,
  ): Promise<LiveExecWitnessSnapshot> {
    const page = this.#page
    const open = page !== null && !page.isClosed()
    // The alias check runs on EVERY window the binding reached: one shadowed (or closed, unreadable) window voids the
    // lease's queued alias calls (a still-pending install counts: it cannot prove its alias intact either).
    if (page !== null) await attestor.settleShortBinding(this.#everyWindow(), signal)
    // Markup only feeds the informational `reflectedInMarkup` fact: an unreadable page is recorded as `null`.
    const markup = open ? await readBeforeAbort(() => page.content(), signal) : null
    if (signal.aborted)
      console.warn('C-8 live witness seal aborted before it settled: markup recorded as null')
    const domHtml = markup?.kind === 'read' && !signal.aborted ? markup.value : null
    const finalUrl = open ? this.#scrub(page.url()) : null
    const a = attestor.snapshot()
    return Object.freeze({
      nonce: a.nonce,
      attestation: Object.freeze({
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
      committedUrls: Object.freeze([...this.#committed]),
      finalUrl,
      scriptNavigations: this.#scriptNavigations,
      documentLoad: this.#documentLoad,
      domHtml,
      taints: Object.freeze([...this.#taints]),
    })
  }
}
