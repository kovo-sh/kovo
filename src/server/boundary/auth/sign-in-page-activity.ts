/**
 * What the sign-in browser sends while its driver performs one step (`layer: boundary`): how the driver knows that a step
 * went out, or that nothing more is coming. It admits and refuses nothing (`form-login-write-guard.ts` does).
 */
import type { AuthBrowserContext, AuthBrowserPage } from './auth-browser-driver.ts'
import { comparableAddress } from './account-address.ts'
import { SIGN_IN_STEP_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import type { HostRuntime, HostTimer } from '../../core/fx/host-runtime.ts'
import { headerCI } from '../../core/http/header-read.ts'

/** The Playwright `Request` surface this follows. */
export interface RoutedSignInRequest {
  url(): string
  resourceType?(): string
  isNavigationRequest?(): boolean
  postDataBuffer?(): Buffer | null
  /** Throws while a navigating popup has no frame yet. */
  frame?(): { parentFrame(): unknown; page?(): unknown }
  redirectedFrom?(): RoutedSignInRequest | null
}

/** The head of an answer. */
export interface SignInResponse {
  request(): RoutedSignInRequest
  status(): number
  headers(): Record<string, string>
}

/** The page whose main frame `request` navigates; null for a frame's navigation or a popup that has no frame yet. */
export function navigatedPage(request: RoutedSignInRequest): { readonly page: unknown } | null {
  if (request.isNavigationRequest?.() !== true) return null
  try {
    const frame = request.frame?.()
    return frame?.parentFrame() === null ? { page: frame.page?.() } : null
  } catch {
    return null
  }
}

/** Whether `request` navigates a whole window: the page, or a popup, which may have no frame yet. */
export function navigatesWindow(request: RoutedSignInRequest): boolean {
  if (request.isNavigationRequest?.() !== true) return false
  try {
    return request.frame?.().parentFrame() === null
  } catch {
    return true
  }
}

/** An answer that opens no document (RFC 9110 §15.3.5, §15.3.6; RFC 6266): the page stays, and never says `load`. */
function opensNoDocument(response: SignInResponse): boolean {
  const status = response.status()
  if (status === 204 || status === 205) return true
  const disposition = headerCI(response.headers(), 'content-disposition')
  return disposition.split(';')[0]?.trim().toLowerCase() === 'attachment'
}

/** The timer source of a sign-in's quiet window. */
export type SignInTimers = Pick<HostRuntime, 'schedule'>

/** What a step types: a page may send an account's address in another case, and a code only as it is. */
type TypedInStep =
  | { readonly kind: 'account'; readonly value: string }
  | { readonly kind: 'exact'; readonly value: string }

export class SignInPageActivity {
  readonly #timers: SignInTimers
  readonly #inFlight = new Set<object>()
  #page: AuthBrowserPage | null = null
  /** The page's own navigation, until its document has loaded: a script yet to run may still send something. */
  #loading: object | null = null
  #typed: TypedInStep | null = null
  #submitted = false
  #sent = false
  #changed: () => void = () => undefined

  constructor(timers: SignInTimers) {
    this.#timers = timers
  }

  attach(context: AuthBrowserContext): void {
    context.on?.('request', request => this.#started(request))
    for (const event of ['requestfinished', 'requestfailed'] as const)
      context.on?.(event, request => {
        this.#inFlight.delete(request)
        if (event === 'requestfailed' && this.#loading === request) this.#loading = null
        this.#changed()
      })
    context.on?.('response', response => {
      if (opensNoDocument(response) && this.#isLoading(response.request())) this.#loaded()
    })
  }

  /** Whether `request` is the page's navigation, or a later hop of it. */
  #isLoading(request: RoutedSignInRequest): boolean {
    for (let hop: RoutedSignInRequest | null = request; hop; hop = hop.redirectedFrom?.() ?? null)
      if (hop === this.#loading) return true
    return false
  }

  #loaded(): void {
    this.#loading = null
    this.#changed()
  }

  /** The sign-in's own page: a popup's navigations say nothing about its steps. */
  attachPage(page: AuthBrowserPage): void {
    this.#page = page
    for (const event of ['load', 'download'] as const) page.on?.(event, () => this.#loaded())
  }

  /** A step starts: what was under way before is not its own. `typed`: the value whose sending means it submitted. */
  begin(typed: TypedInStep | null): void {
    this.#inFlight.clear()
    this.#loading = null
    this.#typed = typed
    this.#submitted = false
    this.#sent = false
  }

  /** The page sent anything at all since the step started. */
  sentAnything(): boolean {
    return this.#sent
  }

  /** The page went elsewhere, or sent the typed value: the step submitted, whoever pressed the button. */
  submitted(): boolean {
    return this.#submitted
  }

  #carriesTyped(request: RoutedSignInRequest): boolean {
    const typed = this.#typed
    if (typed === null) return false
    const read = typed.kind === 'account' ? comparableAddress : (text: string): string => text
    const value = read(typed.value)
    const sent = [request.url(), request.postDataBuffer?.()?.toString() ?? ''].map(read)
    return [value, read(encodeURIComponent(value))].some(as => sent.some(text => text.includes(as)))
  }

  #started(request: RoutedSignInRequest): void {
    this.#sent = true
    const at = navigatedPage(request)
    if (at !== null && at.page === this.#page) {
      // The document that asked for these is going away, and may never say how they ended.
      this.#inFlight.clear()
      this.#submitted = true
      this.#loading = request
    }
    if (this.#carriesTyped(request)) this.#submitted = true
    // An event stream stays open for as long as its page does.
    if (request.resourceType?.() !== 'eventsource') this.#inFlight.add(request)
    this.#changed()
  }

  /** Resolves when `over` aborts, when the loaded page has sent nothing for `silenceMs`, or at `timeoutMs`. */
  async quiet(
    over: AbortSignal,
    timeoutMs: number,
    silenceMs: number = SIGN_IN_STEP_BUDGET.quietSettleMs,
  ): Promise<void> {
    if (over.aborted) return
    const done = Promise.withResolvers<void>()
    const stop = (): void => done.resolve()
    over.addEventListener('abort', stop, { once: true })
    const deadline = this.#timers.schedule(timeoutMs, stop, 'ref')
    let still: HostTimer | undefined
    this.#changed = () => {
      still?.dispose()
      if (this.#inFlight.size === 0 && this.#loading === null)
        still = this.#timers.schedule(silenceMs, stop, 'ref')
    }
    this.#changed()
    try {
      await done.promise
    } finally {
      over.removeEventListener('abort', stop)
      this.#changed = () => undefined
      still?.dispose()
      deadline.dispose()
    }
  }
}
