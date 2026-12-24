/**
 * What the sign-in browser sends while its driver performs one step (`layer: boundary`): how the driver knows that a step
 * went out, or that nothing more is coming. It admits and refuses nothing (`form-login-write-guard.ts` does).
 */
import { SIGN_IN_STEP_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import { navigatedPage, type RoutedSignInRequest } from './form-login-write-guard.ts'
import type { PlaywrightFormContext, PlaywrightFormPage } from './persona-auth-types.ts'

export class SignInPageActivity {
  readonly #inFlight = new Set<object>()
  #page: PlaywrightFormPage | null = null
  /** The page's own navigation, until its document has loaded: a script yet to run may still send something. */
  #loading: object | null = null
  #typed: string | null = null
  #submitted = false
  #changed: () => void = () => undefined

  attach(context: PlaywrightFormContext): void {
    context.on?.('request', request => this.#started(request))
    for (const event of ['requestfinished', 'requestfailed'] as const)
      context.on?.(event, request => {
        this.#inFlight.delete(request)
        if (event === 'requestfailed' && this.#loading === request) this.#loading = null
        this.#changed()
      })
  }

  /** The sign-in's own page: a popup's navigations say nothing about its steps. */
  attachPage(page: PlaywrightFormPage): void {
    this.#page = page
    page.on?.('load', () => {
      this.#loading = null
      this.#changed()
    })
  }

  /** A step starts: what was under way before is not its own. `typed`: the value whose sending means it submitted. */
  begin(typed: string | null): void {
    this.#inFlight.clear()
    this.#loading = null
    this.#typed = typed
    this.#submitted = false
  }

  /** The page went elsewhere, or sent the typed value: the step submitted, whoever pressed the button. */
  submitted(): boolean {
    return this.#submitted
  }

  #started(request: RoutedSignInRequest): void {
    const at = navigatedPage(request)
    if (at !== null && at.page === this.#page) {
      // The document that asked for these is going away, and may never say how they ended.
      this.#inFlight.clear()
      this.#submitted = true
      this.#loading = request
    }
    if (this.#typed !== null && request.postDataBuffer?.()?.includes(this.#typed))
      this.#submitted = true
    // An event stream stays open for as long as its page does.
    if (request.resourceType?.() !== 'eventsource') this.#inFlight.add(request)
    this.#changed()
  }

  /** Resolves when `over` does, when the loaded page has sent nothing for `quietSettleMs`, or at `timeoutMs`. */
  async quiet(over: Promise<unknown>, timeoutMs: number): Promise<void> {
    const done = Promise.withResolvers<void>()
    const deadline = setTimeout(done.resolve, timeoutMs)
    let still: ReturnType<typeof setTimeout> | undefined
    this.#changed = () => {
      clearTimeout(still)
      if (this.#inFlight.size === 0 && this.#loading === null)
        still = setTimeout(done.resolve, SIGN_IN_STEP_BUDGET.quietSettleMs)
    }
    this.#changed()
    try {
      await Promise.race([over, done.promise])
    } finally {
      this.#changed = () => undefined
      clearTimeout(still)
      clearTimeout(deadline)
    }
  }
}
