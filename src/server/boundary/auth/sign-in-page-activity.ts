/**
 * What the sign-in browser sends while its driver performs one step (`layer: boundary`): how the driver knows that a step
 * went out, or that nothing more is coming. It admits and refuses nothing (`form-login-write-guard.ts` does).
 */
import { navigatedPage, type RoutedSignInRequest } from './form-login-write-guard.ts'
import type { PlaywrightFormContext } from './persona-auth-types.ts'

/** No request under way for this long: the page has nothing more to send (Playwright's own `networkidle` interval). */
const QUIET_MS = 500

type ObservedRequest = RoutedSignInRequest & { postDataBuffer?(): Buffer | null }

export class SignInPageActivity {
  readonly #inFlight = new Set<object>()
  #typed: string | null = null
  #submitted = false
  #changed: () => void = () => undefined

  attach(context: PlaywrightFormContext): void {
    context.on?.('request', request => this.#started(request))
    for (const event of ['requestfinished', 'requestfailed'] as const)
      context.on?.(event, request => {
        this.#inFlight.delete(request)
        this.#changed()
      })
  }

  /** A step starts: what was under way before is not its own. `typed`: the value whose sending means it submitted. */
  begin(typed: string | null): void {
    this.#inFlight.clear()
    this.#typed = typed
    this.#submitted = false
  }

  /** The page went elsewhere, or sent the typed value: the step submitted, whoever pressed the button. */
  submitted(): boolean {
    return this.#submitted
  }

  #started(request: ObservedRequest): void {
    // The document that asked for these is going away, and may never say how they ended.
    if (navigatedPage(request) !== null) {
      this.#inFlight.clear()
      this.#submitted = true
    }
    if (this.#typed !== null && request.postDataBuffer?.()?.includes(this.#typed))
      this.#submitted = true
    this.#inFlight.add(request)
    this.#changed()
  }

  /** Resolves when `over` does, when the page has sent nothing for {@link QUIET_MS}, or at `timeoutMs`. */
  async quiet(over: Promise<unknown>, timeoutMs: number): Promise<void> {
    const done = Promise.withResolvers<void>()
    const deadline = setTimeout(done.resolve, timeoutMs)
    let still: ReturnType<typeof setTimeout> | undefined
    this.#changed = () => {
      clearTimeout(still)
      if (this.#inFlight.size === 0) still = setTimeout(done.resolve, QUIET_MS)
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
