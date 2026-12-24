/**
 * What a `form_login` browser may write over HTTP on the app's own origins (`layer: boundary`). A run signs in again with
 * this browser mid-run, so a page's own writes (a long-polling socket fallback, telemetry, a hidden form that submits
 * itself) would reach the sealed live target unjudged. Reads pass. A write passes only on the token of a submit the host
 * itself performs ({@link SignInWrites.withSubmit}): each submit mints one, and the first write after it spends it. What
 * a write carries, and where it goes, is never read: neither tells the sign-in from another write of the same page.
 *
 * A framed form submit is no navigation of the page (Engine.IO's JSONP polling writes that way): it is refused and
 * spends nothing.
 *
 * The route guard sees the page's request and decides; the loopback proxy sees only method and URL, so it forwards a
 * plaintext write only against the single-use pass the guard left for it. A redirect that repeats a write (307 / 308)
 * never comes back to the guard. Over `http:` the proxy sees the repeat, which holds no pass, and refuses it. Over
 * `https:` nothing here sees it: it stays inside the browser's TLS tunnel, so an app that answers the submit with a 307
 * has the browser repeat that one write wherever the app sends it, on any origin the proxy opens a tunnel to.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { assertNever } from '../../../shared/run-status.ts'

/** The Playwright `Request` surface a write is judged by; what a driver does not expose proves nothing. */
export interface RoutedSignInRequest {
  url(): string
  method?(): string
  isNavigationRequest?(): boolean
  frame?(): { parentFrame(): unknown }
}

type SignInPhase =
  /** No submit is under way (the page loads, or the driver types): reads only. */
  | { readonly kind: 'opening' }
  /** The host submitted a step; its one write may still come after the click itself returned. */
  | { readonly kind: 'submitting'; readonly token: 'unspent' | 'spent' }
  /** The sign-in is over while its page is still open: reads only, for good. */
  | { readonly kind: 'signed_in' }
  /** Signed in on a local lab, and the operator's own command drives the page (`persona-checkout.ts`). */
  | { readonly kind: 'operator_step' }

const OPENING: SignInPhase = { kind: 'opening' }

/** A navigation nothing attests to be the page's own: a frame's, or one Playwright has no frame for yet (a popup). */
function isForeignNavigation(request: RoutedSignInRequest): boolean {
  if (request.isNavigationRequest?.() !== true) return false
  try {
    return request.frame?.().parentFrame() !== null
  } catch {
    return true
  }
}

const passOf = (method: string, url: URL): string =>
  `${method.toUpperCase()} ${url.origin}${url.pathname}${url.search}`

/** The writes of ONE scripted sign-in: its driver says what it does, the route guard asks, the proxy redeems. */
export class SignInWrites {
  readonly #allowLocalLab: boolean
  #phase: SignInPhase = OPENING
  /** Plaintext writes the route guard let go and the proxy has not forwarded yet. */
  readonly #passes: string[] = []

  constructor(policy: { readonly allowLocalLab: boolean }) {
    this.#allowLocalLab = policy.allowLocalLab
  }

  /** Called before a value reaches the page: typing is no submit, and it closes the last one. */
  typing(): void {
    this.#assertSigningIn()
    this.#phase = OPENING
  }

  /**
   * Run `action`, the host's own submit of one sign-in step, with a fresh token for its one write. An unspent token
   * stays good after `action` returned (a script may read before it posts) until the driver's next step.
   */
  async withSubmit<T>(action: () => Promise<T>): Promise<T> {
    this.#assertSigningIn()
    const opened: SignInPhase = { kind: 'submitting', token: 'unspent' }
    this.#phase = opened
    try {
      return await action()
    } catch (error) {
      if (this.#phase === opened) this.#phase = OPENING
      throw error
    }
  }

  /** The sign-in completed: from here on the page writes nothing, a write already let go included. */
  markSignedIn(): void {
    this.#assertSigningIn()
    this.#phase = { kind: 'signed_in' }
    this.#passes.length = 0
  }

  /** Only a completed sign-in on a local lab is handed to the operator's command. */
  beginOperatorStep(): void {
    if (!this.#allowLocalLab)
      throw new Error('Only a local-lab persona may use its signed-in page for an operator step.')
    if (this.#phase.kind !== 'signed_in')
      throw new Error(`An operator step follows a completed sign-in, not "${this.#phase.kind}".`)
    this.#phase = { kind: 'operator_step' }
  }

  #assertSigningIn(): void {
    const { kind } = this.#phase
    if (kind === 'signed_in' || kind === 'operator_step')
      throw new Error(`The sign-in is over ("${kind}"): it submits nothing more.`)
  }

  /** Whether the page's request is a read, or the one write of the submit under way (which spends its token). */
  admits(request: RoutedSignInRequest): boolean {
    const method = request.method?.()
    if (!method) return false
    if (isReplaySafeReadMethod(method)) return true
    const phase = this.#phase
    switch (phase.kind) {
      case 'opening':
      case 'signed_in':
        return false
      case 'submitting':
        if (phase.token === 'spent' || isForeignNavigation(request)) return false
        this.#phase = { kind: 'submitting', token: 'spent' }
        return true
      case 'operator_step':
        return true
      default:
        return assertNever(phase)
    }
  }

  /** Right before the browser sends an admitted request. The proxy never sees inside an `https:` tunnel. */
  release(method: string, url: URL): void {
    if (url.protocol === 'http:' && !isReplaySafeReadMethod(method))
      this.#passes.push(passOf(method, url))
  }

  /** The browser gave the request up: a pass the proxy has not redeemed must not wait for another write like it. */
  abandon(method: string, url: URL): void {
    this.#spend(method, url)
  }

  /** Whether the proxy may forward this plaintext request; a write spends its pass. */
  redeem(method: string, url: URL): boolean {
    return isReplaySafeReadMethod(method) || this.#spend(method, url)
  }

  #spend(method: string, url: URL): boolean {
    const at = this.#passes.indexOf(passOf(method, url))
    if (at === -1) return false
    this.#passes.splice(at, 1)
    return true
  }
}
