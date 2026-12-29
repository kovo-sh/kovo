/**
 * A sign-in whose browser loses a request because the network of the computer changed (`layer: boundary`). Chromium drops what
 * is under way when a network interface comes or goes, as when containers start, and Kovo starts some itself.
 *
 * The browser's own word tells such a drop: no refusal of Kovo's gates, no answer of the app and no other failed connection
 * reads so. While nothing was typed and no write left, the sign-in page is opened again in a new browser. Each further opening
 * needs a further drop, so there is nothing to count. After that nothing is repeated, and the failure says what happened.
 */
import type { AuthBrowserContext } from './auth-browser-driver.ts'
import { canStopSignIn } from './sign-in-blocked-requests.ts'

const NETWORK_CHANGED = 'net::ERR_NETWORK_CHANGED'

/** What a sign-in that failed after such a drop says. It got no verdict on the account. */
export const networkChangedMessage = (loginUrl: string): string =>
  `The network of this computer changed during the sign-in on ${loginUrl}, as it does when containers start or stop, and the ` +
  'browser dropped a request of the sign-in. This says nothing about the account. Try again.'

export class SignInNetwork {
  readonly #nothingDone: () => boolean
  /** The browser of the sign-in that is open now: a drop is that browser's alone. */
  #browser: object | null = null
  #dropped = false
  #mustOpenAgain = Promise.withResolvers<void>()

  /** `nothingDone`: nothing was typed yet, and no write left that may have changed something in the app. */
  constructor(nothingDone: () => boolean) {
    this.#nothingDone = nothingDone
  }

  /**
   * Follows every page, popup and frame of a fresh browser of the sign-in, and none of the one before: what that one lost
   * says nothing here. Call it before a page goes anywhere. `onDrop` runs at each drop.
   */
  attach(context: Pick<AuthBrowserContext, 'on'>, onDrop: () => void): void {
    this.#browser = context
    this.#forget()
    context.on?.('requestfailed', request => {
      if (this.#browser !== context) return
      if (request.failure?.()?.errorText !== NETWORK_CHANGED) return
      if (!canStopSignIn(request.resourceType?.() ?? 'document')) return
      this.#dropped = true
      onDrop()
      if (this.#nothingDone()) this.#mustOpenAgain.resolve()
    })
  }

  #forget(): void {
    if (!this.#dropped) return
    this.#dropped = false
    this.#mustOpenAgain = Promise.withResolvers<void>()
  }

  /** The browser dropped a request the sign-in may have needed, since its page was opened for the last time. */
  dropped(): boolean {
    return this.#dropped
  }

  /** Whether the page has to be opened again, and may be. */
  opensAgain(): boolean {
    return this.#dropped && this.#nothingDone()
  }

  /** Resolves once {@link opensAgain} holds: nobody needs to wait for that page any longer. */
  pageLost(): Promise<void> {
    return this.#mustOpenAgain.promise
  }

  /** What `attempt` comes to, which opens the page itself, on a network that held meanwhile. `startOver` runs before each further one. */
  async whileItHolds<T>(attempt: () => Promise<T>, startOver: () => void): Promise<T> {
    for (;;) {
      const ended = await attempt().then(
        value => ({ kind: 'done', value }) as const,
        (error: unknown) => ({ kind: 'failed', error }) as const,
      )
      if (!this.opensAgain()) {
        if (ended.kind === 'failed') throw ended.error
        return ended.value
      }
      this.#forget()
      startOver()
      console.info(
        JSON.stringify({ type: 'auth.sign_in_page.opened_again', why: 'network_changed' }),
      )
    }
  }
}
