/**
 * A sign-in whose browser loses a request because the network of the computer changed (`layer: boundary`). Chromium drops what
 * is under way when a network interface comes or goes, as when containers start, and Kovo starts some itself.
 *
 * The browser's own word tells such a drop: no refusal of Kovo's gates, no answer of the app and no other failed connection
 * reads so. While nothing was typed and no write left, the sign-in page is opened again in a new browser. Each further opening
 * needs a further drop, so there is nothing to count. After that nothing is repeated, and the failure says what happened.
 *
 * A request that the page made before it sent the password may have brought what the form needs, such as its token. The app
 * then refuses the form for what is missing, so its answer to the password alone proves no refusal of the password.
 */
import type { AuthBrowserContext } from './auth-browser-driver.ts'
import { requestBodySlots } from './observed-sign-in-operation.ts'
import { canStopSignIn } from './sign-in-blocked-requests.ts'
import type { RoutedSignInRequest } from './sign-in-page-activity.ts'

const NETWORK_CHANGED = 'net::ERR_NETWORK_CHANGED'

/** What a sign-in that failed after such a drop says. It got no verdict on the account. */
export const networkChangedMessage = (loginUrl: string): string =>
  `The network of this computer changed during the sign-in on ${loginUrl}, as it does when containers start or stop, and the ` +
  'browser dropped a request of the sign-in. This says nothing about the account. Try again.'

/**
 * The browser of the sign-in that is open now: a drop is that browser's alone. `secretSent`: its page sent the password, which
 * holds whether or not something dropped. `pageLost` outlives a browser that lost nothing: who waits for it hears of the next.
 */
type OpenBrowser = { readonly pageLost: PromiseWithResolvers<void> } & (
  | { readonly kind: 'none' }
  | ({ readonly context: object; readonly secretSent: boolean } & (
      | { readonly kind: 'holds' }
      | { readonly kind: 'dropped'; readonly beforeSecret: boolean }
    ))
)

export class SignInNetwork {
  readonly #nothingDone: () => boolean
  readonly #secrets: () => readonly string[]
  #open: OpenBrowser = { kind: 'none', pageLost: Promise.withResolvers<void>() }
  /** The first request with the password, and every one the page made after it. */
  readonly #sinceSecret = new WeakSet<object>()

  /**
   * `nothingDone`: nothing was typed yet, and no write left that may have changed something in the app. `secrets`: the
   * password and codes typed so far.
   */
  constructor(nothingDone: () => boolean, secrets: () => readonly string[]) {
    this.#nothingDone = nothingDone
    this.#secrets = secrets
  }

  /**
   * Follows every page, popup and frame of a fresh browser of the sign-in, and none of the one before: what that one lost
   * says nothing here. Call it before a page goes anywhere. `onDrop` runs at each drop.
   */
  attach(context: Pick<AuthBrowserContext, 'on'>, onDrop: () => void): void {
    this.#holds(context, false)
    context.on?.('request', request => {
      const open = this.#open
      if (open.kind === 'none' || open.context !== context) return
      if (!open.secretSent && !this.#carriesSecret(request)) return
      this.#open = { ...open, secretSent: true }
      this.#sinceSecret.add(request)
    })
    context.on?.('requestfailed', request => {
      const open = this.#open
      if (open.kind === 'none' || open.context !== context) return
      if (request.failure?.()?.errorText !== NETWORK_CHANGED) return
      if (!canStopSignIn(request.resourceType?.() ?? 'document')) return
      const beforeSecret = this.droppedBeforeSecret() || !this.#sinceSecret.has(request)
      this.#open = { ...open, kind: 'dropped', beforeSecret }
      onDrop()
      if (this.#nothingDone()) this.#open.pageLost.resolve()
    })
  }

  #carriesSecret(request: RoutedSignInRequest & { headers?(): Record<string, string> }): boolean {
    const text = request.postDataBuffer?.()?.toString('utf8') ?? ''
    if (text === '') return false
    const secrets = this.#secrets()
    const requestHeaders = request.headers?.() ?? {}
    const slots = requestBodySlots({ requestBody: { kind: 'text', text }, requestHeaders })
    return slots.some(([, value]) => secrets.includes(value))
  }

  /** From here on nothing was dropped. Only a drop uses up the promise that callers may hold. */
  #holds(context: object, secretSent: boolean): void {
    const { kind, pageLost } = this.#open
    const next = kind === 'dropped' ? Promise.withResolvers<void>() : pageLost
    this.#open = { kind: 'holds', context, secretSent, pageLost: next }
  }

  /** The browser dropped a request the sign-in may have needed, since its page was opened for the last time. */
  dropped(): boolean {
    return this.#open.kind === 'dropped'
  }

  /** One of them was made before the page sent the password, as far as Kovo saw it sent: the form may lack what it brings. */
  droppedBeforeSecret(): boolean {
    return this.#open.kind === 'dropped' && this.#open.beforeSecret
  }

  /** Whether the page has to be opened again, and may be. */
  opensAgain(): boolean {
    return this.dropped() && this.#nothingDone()
  }

  /** Resolves once {@link opensAgain} holds: nobody needs to wait for that page any longer. */
  pageLost(): Promise<void> {
    return this.#open.pageLost.promise
  }

  /** What `attempt` comes to, which opens the page itself, on a network that held meanwhile. `startOver` runs before each further one. */
  async whileItHolds<T>(attempt: () => Promise<T>, startOver: () => void): Promise<T> {
    for (;;) {
      const ended = await attempt().then(
        value => ({ kind: 'done', value }) as const,
        (error: unknown) => ({ kind: 'failed', error }) as const,
      )
      const open = this.#open
      if (open.kind !== 'dropped' || !this.#nothingDone()) {
        if (ended.kind === 'failed') throw ended.error
        return ended.value
      }
      this.#holds(open.context, open.secretSent)
      startOver()
      console.info(
        JSON.stringify({ type: 'auth.sign_in_page.opened_again', why: 'network_changed' }),
      )
    }
  }
}
